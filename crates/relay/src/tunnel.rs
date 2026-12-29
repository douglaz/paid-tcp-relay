//! One connection under `/v2/`: the challenge, the checks, the dial, and then bytes both ways.

use crate::{
    auth::{self, Refusal},
    limits::{Flow, Guest, Session},
    lnd::Invoices,
    net::{self, Ending, Io, Watched, Ws, ended, poll_early},
    policy::canonical,
    relay::{Relay, State, held},
    socket::transport,
    timing::{Limits, timing},
};
use futures_util::{SinkExt, StreamExt, future::maybe_done};
use serde_json::json;
use std::{
    collections::VecDeque,
    future::poll_fn,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    pin::{Pin, pin},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::OwnedSemaphorePermit,
    task::yield_now,
    time::{Instant, sleep, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::{Bytes, Error, Message, protocol::CloseFrame};

/// Why a connection ends before OK.
enum Stop {
    /// With the refusal JSON of `WIR-7`.
    Refuse(Refusal),
    /// Without one.
    End(Ending),
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Self {
        Self::Refuse(refusal)
    }
}

impl From<Ending> for Stop {
    fn from(ending: Ending) -> Self {
        Self::End(ending)
    }
}

/// The Close of a relay that ends (`WIR-12`).
const STOPPED: Ending = Ending::Close(1001, "");

/// What a connection was let in for.
struct Claim {
    key: String,
    host: String,
    /// The address its dial went to, once it started.
    address: Option<IpAddr>,
    /// How often the host had been removed from the pass by then.
    removals: u64,
}

/// A connection that got its OK.
struct Opened<'a, T> {
    tcp: T,
    session: Session<'a>,
    claim: Claim,
}

async fn refuse(ws: &mut Ws, refusal: Refusal, within: Duration) {
    net::send_json(ws, json!({"ok": false, "reason": refusal.tunnel_reason()}), within).await;
    let code = if refusal == Refusal::Dial { 1011 } else { 1008 };
    let reason = match refusal {
        Refusal::Pass | Refusal::Destination => refusal.reason(),
        _ => "",
    };
    net::close(ws, (code, reason), false, None, within).await;
}

/// `unsent` is there while a data message is on its way: what the stream had taken before it. `flow` is there after OK.
async fn finish(ws: &mut Ws, ending: Ending, unsent: Option<u64>, flow: Option<&Flow<'_>>, within: Duration) {
    if ws.get_ref().output_failed {
        return;
    }
    ws.get_mut().outlives_output = false;
    let (code, reason) = match ending {
        Ending::ReplyToClose => {
            let _ = timeout(within, ws.flush()).await;
            return;
        }
        Ending::Disconnect => return,
        Ending::Close(code, reason) => (code, reason),
    };
    let begun = unsent.is_some_and(|before| ws.get_ref().taken != before);
    // The end of a pass and a violation of the protocol discard what waits. Once some of a message may be out, the
    // rest would have to go before any Close, so there is none then (`WIR-12`).
    let discards = matches!(code, 1002 | 1008 | 1009);
    if discards && begun {
        return;
    }
    let instead = discards && unsent.is_some();
    net::close(ws, (code, reason), instead, flow, within).await;
}

/// What the destination has not taken yet of the last message, and what it still owes for bandwidth.
#[derive(Default)]
struct Rest {
    data: Bytes,
    owed: [usize; 2],
}

impl Rest {
    fn queue_bytes(&self) -> usize {
        self.data.len() + size_of::<Self>()
    }
}

#[derive(Default)]
struct Upload {
    current: Rest,
    ahead: VecDeque<Rest>,
}

/// Carries bytes both ways. A direction that waits, for its reader or for bandwidth, does not hold up the other;
/// a direction can finish after the other stops writing. The client can end while its upload waits.
async fn bridge(
    ws: &mut Ws,
    tcp: &mut impl Io,
    flow: &Flow<'_>,
    unsent: &mut Option<u64>,
    upload: &mut Upload,
    limits: &Limits,
) -> Ending {
    let (least, mut charged) = (ws.get_ref().least, ws.get_ref().cost);
    ws.get_mut().no_text = true;
    ws.get_mut().outlives_output = true;
    // Held only within one poll.
    let shared = Mutex::new((ws, unsent));
    let (mut from, mut to) = tokio::io::split(tcp);
    // Whether the destination takes nothing more, and whether that is only known from its silence.
    let (broken, stalled) = (AtomicBool::new(false), AtomicBool::new(false));
    let failed = || held(&shared).0.get_ref().output_failed;
    let down = async {
        let send = async {
            let mut buf = [0; 16384];
            loop {
                let mut piece = ReadBuf::new(&mut buf);
                // A connection that has failed comes to an end by itself. A silent one may not, so nothing more is read.
                let read = poll_fn(|cx| match stalled.load(Relaxed) {
                    true => Poll::Ready(Ok(())),
                    false => Pin::new(&mut from).poll_read(cx, &mut piece),
                });
                let read = match read.await.map(|()| piece.filled().len()) {
                    Ok(0) if !broken.load(Relaxed) => return Some(Ending::Close(1000, "")),
                    Ok(0) | Err(_) => return Some(Ending::Close(1011, "")),
                    Ok(read) => read,
                };
                flow.transfer(read.max(least)).await;
                let mut message = Some(Message::binary(buf[..read].to_vec()));
                let sent = poll_fn(|cx| {
                    let (ws, unsent) = &mut *held(&shared);
                    // What the library still holds goes first, so that then the stream takes only this message.
                    ready!(ws.poll_flush_unpin(cx))?;
                    if message.is_some() {
                        ready!(ws.poll_ready_unpin(cx))?;
                    }
                    if let Some(message) = message.take() {
                        **unsent = Some(ws.get_ref().taken);
                        ws.start_send_unpin(message)?;
                        ready!(ws.poll_flush_unpin(cx))?;
                    }
                    **unsent = None;
                    Poll::Ready(Ok::<_, Error>(()))
                });
                if sent.await.is_err() {
                    held(&shared).0.get_mut().output_failed = true;
                }
                if failed() {
                    return None;
                }
            }
        };
        // Looked at first at each wake, because the other direction can fail while this one waits for bandwidth.
        let failure = poll_fn(|_| if failed() { Poll::Ready(()) } else { Poll::Pending });
        tokio::select! { biased;
            () = failure => {}
            ending = send => if let Some(ending) = ending { return ending },
        }
        // The client takes nothing more. It is still heard for its Close, and the destination's output dropped.
        let drain = async {
            let read = |cx: &mut Context<'_>, buf: &mut ReadBuf<'_>| Pin::new(&mut from).poll_read(cx, buf);
            discard(read, flow, least).await;
            std::future::pending::<()>().await;
        };
        let _ = timeout(limits.send_timeout, drain).await;
        Ending::Disconnect
    };
    let read = async |charged: &mut usize| {
        let (data, cost) =
            poll_fn(|cx| poll_upload(held(&shared).0, *charged, limits.message_max_bytes, cx)).await?;
        let rest = Rest { data, owed: [cost - *charged; 2] };
        *charged = cost;
        Ok::<_, Ending>(rest)
    };
    let up = async {
        let Upload { current, ahead } = upload;
        let mut ahead_bytes = 0;
        loop {
            *current = match ahead.pop_front() {
                Some(next) => {
                    ahead_bytes -= next.queue_bytes();
                    next
                }
                None => match read(&mut charged).await {
                    Ok(next) => next,
                    Err(ending) => return ending,
                },
            };
            // After a failure the client is still heard, and its data dropped.
            if broken.load(Relaxed) {
                current.data.clear();
            }
            let mut write = pin!(async {
                let Rest { data, owed } = current;
                flow.settle(owed).await;
                if let Err(e) = to.write_all_buf(data).await {
                    data.clear();
                    broken.store(true, Relaxed);
                    stalled.store(e.kind() == ErrorKind::TimedOut, Relaxed);
                    yield_now().await;
                }
            });
            let fill = async {
                // Leave room for the last whole message that crosses the target. Compact each payload so a
                // short frame cannot hold an entire library read buffer in the queue.
                while ahead_bytes < limits.upload_read_ahead_bytes {
                    let mut next = match read(&mut charged).await {
                        Ok(next) => next,
                        Err(ending) => return ending,
                    };
                    ahead_bytes += next.queue_bytes();
                    next.data = Bytes::copy_from_slice(&next.data);
                    ahead.push_back(next);
                }
                std::future::pending().await
            };
            tokio::select! { biased;
                _ = &mut write => {},
                ending = fill => return ending,
            }
        }
    };
    tokio::select! { ending = down => ending, ending = up => ending }
}

fn poll_upload(
    ws: &mut Ws,
    charged: usize,
    most: usize,
    cx: &mut Context<'_>,
) -> Poll<Result<(Bytes, usize), Ending>> {
    let frame = ws.poll_next_unpin(cx);
    let Watched { cost, text, .. } = *ws.get_ref();
    let data = match frame {
        // The library's own bound also has room for an AUTH, which may be larger.
        Poll::Ready(Some(Ok(Message::Binary(data)))) if data.len() > most => {
            return Poll::Ready(Err(Ending::Close(1009, "")));
        }
        Poll::Ready(Some(Ok(Message::Binary(data)))) => data,
        Poll::Pending if text => return Poll::Ready(Err(Ending::Close(1002, ""))),
        // The library says nothing of a fragment, so the cost can grow without a message.
        Poll::Pending if cost == charged => return Poll::Pending,
        Poll::Pending | Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => {
            Bytes::new()
        }
        Poll::Ready(other) => return Poll::Ready(Err(ended(other))),
    };
    Poll::Ready(Ok((data, cost)))
}

/// Answers a client's Close and brings what came before it to the destination.
async fn reply(mut ws: Ws, mut tcp: impl Io, upload: Upload, flow: &Flow<'_>, limits: &Limits) {
    let least = ws.get_ref().least;
    // The answer waits for no destination, and the destination for no client.
    let answer = async {
        let _ = ws.flush().await;
        drop(ws);
    };
    tokio::join!(answer, deliver(&mut tcp, upload, flow, least, limits.write_stall));
}

/// Lets the destination have the remaining upload and then the end of the stream. What it
/// still sends is read and dropped meanwhile, because it may take nothing until somebody reads that.
async fn deliver(tcp: &mut impl Io, upload: Upload, flow: &Flow<'_>, least: usize, within: Duration) {
    let (mut from, mut to) = tokio::io::split(tcp);
    let mut sent = pin!(async {
        for Rest { mut data, mut owed } in std::iter::once(upload.current).chain(upload.ahead) {
            flow.settle(&mut owed).await;
            loop {
                match to.write_all_buf(&mut data).await {
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    done => break done?,
                }
            }
        }
        loop {
            match to.shutdown().await {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                done => return done,
            }
        }
    });
    let read = |cx: &mut Context<'_>, buf: &mut ReadBuf<'_>| Pin::new(&mut from).poll_read(cx, buf);
    outlast(|cx| sent.as_mut().poll(cx), discard(read, flow, least), within).await;
}

/// Lets the client have what waits for it and then this Close, which it may answer.
async fn farewell(ws: &mut Ws, code: u16, queued: &mut bool, flow: &Flow<'_>, within: Duration) {
    let least = ws.get_ref().least;
    ws.get_mut().no_text = false;
    ws.get_mut().outlives_output = false;
    // Held only within one poll.
    let ws = Mutex::new(ws);
    let mut close = Some(Message::Close(Some(CloseFrame { code: code.into(), reason: "".into() })));
    let mut flushed = false;
    let end = |cx: &mut Context<'_>| {
        let ws = &mut *held(&ws);
        if close.is_some() {
            ready!(ws.poll_ready_unpin(cx)).map_err(std::io::Error::other)?;
        }
        if let Some(close) = close.take() {
            *queued = true;
            ws.start_send_unpin(close).map_err(std::io::Error::other)?;
        }
        // Only once, because a flush that is done begins the bound on writes anew.
        if !flushed {
            ready!(ws.poll_flush_unpin(cx)).map_err(std::io::Error::other)?;
            flushed = true;
        }
        Pin::new(ws.get_mut()).poll_shutdown(cx)
    };
    let read = |cx: &mut Context<'_>, buf: &mut ReadBuf<'_>| Pin::new(held(&ws).get_mut()).poll_read(cx, buf);
    outlast(end, discard(read, flow, least), within).await;
}

/// Reads and drops what still comes, up to its end.
async fn discard(
    mut read: impl FnMut(&mut Context<'_>, &mut ReadBuf<'_>) -> Poll<std::io::Result<()>>,
    flow: &Flow<'_>,
    least: usize,
) {
    // The drain future can be nested inside the tunnel and its caller.
    let mut bytes = vec![0; 16384];
    loop {
        let mut buf = ReadBuf::new(&mut bytes);
        match poll_fn(|cx| read(cx, &mut buf)).await {
            Ok(()) if !buf.filled().is_empty() => flow.transfer(buf.filled().len().max(least)).await,
            _ => return,
        }
    }
}

/// Polls `end` until the socket has sent everything, while `rest` takes what the other side still sends: a socket
/// that is dropped with something unread, or that gets more later, resets the connection, and the other side loses
/// what it has not read yet. While something is left to send, only `write_stall` beneath `end` bounds this. After that
/// nothing tells whether the other side goes on reading, so it has `within` to come to its own end.
async fn outlast(
    mut end: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<()>>,
    rest: impl Future<Output = ()>,
    within: Duration,
) {
    let mut rest = pin!(maybe_done(rest));
    let sent = poll_fn(|cx| {
        let _ = rest.as_mut().poll(cx);
        loop {
            match ready!(end(cx)) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                done => return Poll::Ready(done),
            }
        }
    });
    if sent.await.is_ok() {
        let _ = timeout(within, rest).await;
    }
}

/// Ready once the client closed or began a message before OK.
async fn early(ws: &mut Ws) -> Ending {
    poll_fn(|cx| poll_early(ws, cx)).await
}

/// Sends OK. The input is polled before each attempt to flush it, and `begun` tells whether some of it may
/// be out, because then only dropping the stream keeps the rest back.
fn poll_ok(ws: &mut Ws, begun: &mut bool, cx: &mut Context<'_>) -> Poll<Result<(), Ending>> {
    if let Poll::Ready(ending) = poll_early(ws, cx) {
        return Poll::Ready(Err(ending));
    }
    let gone = |_| Ending::Disconnect;
    if !*begun {
        ready!(ws.poll_ready_unpin(cx)).map_err(gone)?;
        *begun = true;
        ws.start_send_unpin(Message::text(r#"{"ok":true}"#)).map_err(gone)?;
    }
    ws.poll_flush_unpin(cx).map_err(gone)
}

fn policy_close(reason: Refusal) -> Ending {
    Ending::Close(1008, reason.reason())
}

/// How a tunnel ends for the same cause as a connection before OK.
fn after_ok(stop: Stop) -> Ending {
    match stop {
        Stop::Refuse(reason) => policy_close(reason),
        Stop::End(ending) => ending,
    }
}

impl<B: Invoices> Relay<B> {
    /// Whether a connection may still stand, and until when. A block ends it as a removal does, because
    /// `WIR-12` has no other word for it.
    fn standing(&self, state: &State, claim: &Claim) -> Result<u64, Refusal> {
        match self.permitted(state, claim) {
            Ok(_) if claim.address.is_some_and(|ip| state.records.blocked.contains(&ip.to_string())) => {
                Err(Refusal::Destination)
            }
            Err(Refusal::Address) => Err(Refusal::Destination),
            other => other,
        }
    }

    /// The same before the dial, where a block is a refused address (`WIR-7`).
    fn permitted(&self, state: &State, claim: &Claim) -> Result<u64, Refusal> {
        let until = state.allowed(&claim.key, &claim.host, self.now());
        if until != Err(Refusal::Pass) && state.removals(&claim.key, &claim.host) != claim.removals {
            return Err(Refusal::Destination);
        }
        until
    }

    /// Ready once a pending or live connection may no longer stand (`PAS-9`), or the relay ends.
    async fn terminated(&self, claim: &Claim) -> Stop {
        if let Some(reason) = self.unless_stopped(self.refused(claim)).await {
            return reason.into();
        }
        // The policy watcher may still be between clock checks when stopping wakes the tunnel.
        match self.standing(&held(&self.state), claim) {
            Ok(_) => STOPPED.into(),
            Err(reason) => reason.into(),
        }
    }

    async fn refused(&self, claim: &Claim) -> Refusal {
        let mut changes = held(&self.state).changes.subscribe();
        loop {
            let until = match self.standing(&held(&self.state), claim) {
                Ok(until) => until,
                Err(reason) => return reason,
            };
            // Not the whole time at once, so that a clock set forward is noticed.
            let left = Duration::from_secs(until.saturating_sub(self.now()));
            tokio::select! {
                _ = sleep(left.min(self.limits.clock_poll)) => {}
                _ = changes.changed() => {}
            }
        }
    }

    /// Each step of `work` falls before a policy change or after it, and none comes after it.
    async fn in_steps<T>(&self, claim: &Claim, work: impl Future<Output = T>) -> Result<T, Stop> {
        let mut work = pin!(work);
        poll_fn(|cx| {
            let state = held(&self.state);
            match self.standing(&state, claim) {
                Ok(_) => work.as_mut().poll(cx).map(Ok),
                Err(reason) => Poll::Ready(Err(reason.into())),
            }
        })
        .await
    }

    /// The same, and a policy change or the relay's stop ends it at once.
    async fn while_standing<T>(&self, claim: &Claim, work: impl Future<Output = T>) -> Result<T, Stop> {
        tokio::select! { biased;
            stop = self.terminated(claim) => Err(stop),
            result = self.in_steps(claim, work) => result,
        }
    }

    /// Ends an open tunnel with a Close of the relay. That of a stop lets go out what waits, as long as the pass
    /// stands. The others discard it.
    async fn close(&self, claim: &Claim, ws: &mut Ws, ending: Ending, unsent: Option<u64>, flow: &Flow<'_>) {
        let stops = ending == STOPPED;
        let close = finish(ws, ending, unsent, Some(flow), self.limits.send_timeout);
        if stops {
            let _ = self.in_steps(claim, close).await;
        } else {
            close.await;
        }
    }

    /// Serves one connection. `places` are the ones it holds until OK.
    pub async fn tunnel(&self, mut ws: Ws, host: &str, port: &str, places: (OwnedSemaphorePermit, Guest)) {
        let within = self.limits.send_timeout;
        let number = port.parse::<u16>().ok().filter(|n| *n != 0 && n.to_string() == port);
        let Some(number) = number.filter(|_| canonical(host)) else {
            return net::close(&mut ws, (1008, ""), false, None, within).await;
        };
        match self.open_tunnel(&mut ws, host, number).await {
            Ok(opened) => {
                drop(places);
                self.forward(ws, opened).await;
            }
            Err(Stop::Refuse(refusal)) => refuse(&mut ws, refusal, within).await,
            Err(Stop::End(ending)) => finish(&mut ws, ending, None, None, within).await,
        }
    }

    /// Everything from the challenge to OK, in the order of `WIR-6`.
    async fn open_tunnel(
        &self,
        ws: &mut Ws,
        host: &str,
        port: u16,
    ) -> Result<Opened<'_, impl Io + use<B>>, Stop> {
        let challenge = (self.machine.challenge)();
        let opening = json!({"challenge": challenge, "relay": self.url});
        if !net::send_json(ws, opening, self.limits.send_timeout).await {
            return Err(Ending::Disconnect.into());
        }
        let auth = self.unless_stopped(timeout(timing().auth_timeout, net::auth_message(ws))).await;
        let event = auth.ok_or(STOPPED)?.map_err(|_| Refusal::Auth)??;
        // The early-data rule runs from here (`WIR-8`), before any check.
        if let Poll::Ready(ending) = poll_fn(|cx| Poll::Ready(poll_early(ws, cx))).await {
            return Err(ending.into());
        }
        let destination = ["destination", host, &port.to_string()];
        let key = auth::connection(&event, &self.url, &challenge, self.now(), destination)?;
        let mut claim = {
            let state = held(&self.state);
            state.allowed(&key, host, self.now())?;
            let removals = state.removals(&key, host);
            Claim { key, host: host.to_owned(), address: None, removals }
        };

        let check = async {
            if !self.config.covers(port) {
                return Err(Refusal::Port);
            }
            // The lookup has a deadline of its own.
            let answers = self.lookup(&claim.key, host, port).await?;
            self.eligible(&answers).await.map(|_| answers)
        };
        let answers = tokio::select! { biased;
            ending = early(ws) => return Err(ending.into()),
            stop = self.terminated(&claim) => return Err(stop),
            checked = check => checked?,
        };
        // One step (`DST-3`, `WIR-7`). The interfaces are listed first, and before the lock, because
        // that can take a while: then come data that arrived too early (`WIR-8`), the pass and its expiry, the
        // address and the counts, and the dial starts, which it does when it is first polled. So each dial that is
        // counted has started, and each that has started is counted.
        let start = poll_fn(|cx| {
            let admitted = self.admitted(&answers);
            let mut state = held(&self.state);
            if let Poll::Ready(ending) = poll_early(ws, cx) {
                return Poll::Ready(Err(ending.into()));
            }
            self.permitted(&state, &claim)?;
            let to = state.unblocked(&answers, admitted)?;
            let session = self.usage.session(&claim.key, state.active(self.now()))?;
            let now = Instant::now();
            state.pace.start(&claim.key, host, to.ip(), now)?;
            let mut dial = (self.machine.connect)(to);
            let first = dial.as_mut().poll(cx);
            Poll::Ready(Ok::<_, Stop>((to.ip(), session, now + timing().dial_timeout, dial, first)))
        });
        let (address, session, deadline, dial, first) = start.await?;
        claim.address = Some(address);
        let dialed = async {
            match first {
                Poll::Ready(dialed) => dialed,
                Poll::Pending => dial.await,
            }
        };
        let tcp = tokio::select! { biased;
            ending = early(ws) => return Err(ending.into()),
            stop = self.terminated(&claim) => return Err(stop),
            _ = sleep_until(deadline) => return Err(Refusal::Dial.into()),
            dialed = dialed => {
                dialed.and_then(|tcp| transport(tcp, &self.limits, true)).map_err(|_| Refusal::Dial)?
            }
        };
        let mut begun = false;
        let send = poll_fn(|cx| {
            // The lock is held across the attempt, so that a revocation is before the OK or after it.
            let state = held(&self.state);
            self.standing(&state, &claim)?;
            poll_ok(ws, &mut begun, cx).map_err(Stop::from)
        });
        let sent = tokio::select! { biased;
            stop = self.terminated(&claim) => Err(stop),
            _ = sleep_until(deadline) => Err(Refusal::Dial.into()),
            sent = send => sent,
        };
        match sent {
            Ok(()) => Ok(Opened { tcp, session, claim }),
            Err(_) if begun => Err(Ending::Disconnect.into()),
            Err(stop) => Err(stop),
        }
    }

    /// `DST-4` for a whole list of answers, by the last inventory that was read and the interfaces as they are now.
    /// Returns the address to dial.
    fn admitted(&self, answers: &[SocketAddr]) -> Result<SocketAddr, Refusal> {
        // First, because it can take a while, and the inventory can get too old meanwhile.
        let interfaces = (self.machine.interfaces)();
        let inventory = self.inventory().ok();
        self.config.admit(answers, inventory.as_deref(), interfaces, self.now())
    }

    /// The same with the operator's blocks, by the inventory as it is now. If that cannot be read in time, nothing is
    /// known to be safe.
    pub async fn eligible(&self, answers: &[SocketAddr]) -> Result<SocketAddr, Refusal> {
        timeout(timing().dns_timeout, self.read_inventory()).await.map_err(|_| Refusal::Address)?;
        let admitted = self.admitted(answers);
        held(&self.state).unblocked(answers, admitted)
    }

    async fn forward(&self, mut ws: Ws, opened: Opened<'_, impl Io>) {
        let Opened { mut tcp, session, claim } = opened;
        let (mut unsent, mut rest) = (None, Upload::default());
        let flow = &session.flow;
        let ending = self
            .while_standing(&claim, bridge(&mut ws, &mut tcp, flow, &mut unsent, &mut rest, &self.limits))
            .await
            .unwrap_or_else(after_ok);
        match ending {
            Ending::Close(code @ (1000 | 1011), _) => {
                drop(tcp);
                let mut queued = false;
                let normal = farewell(&mut ws, code, &mut queued, flow, self.limits.write_stall);
                if let Err(stop) = self.while_standing(&claim, normal).await
                    && !queued
                {
                    self.close(&claim, &mut ws, after_ok(stop), unsent, flow).await;
                }
            }
            Ending::ReplyToClose => {
                let reply = reply(ws, tcp, rest, flow, &self.limits);
                let _ = self.while_standing(&claim, reply).await;
            }
            ending => {
                drop(tcp);
                self.close(&claim, &mut ws, ending, unsent, flow).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::limit_writes;
    use crate::{
        admin::Admin,
        limits::Usage,
        testing::{HOST, Lab, Node, Signer, VISITOR, pass, relay_socket},
    };
    use tokio::{
        io::{AsyncReadExt, DuplexStream, duplex},
        net::TcpStream,
    };
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

    /// A relay's side of a WebSocket over memory with the write bound beneath it, a client's side, and the
    /// two ends of a destination's stream.
    async fn ends(
        lab: &Lab,
        client: usize,
        tcp: usize,
    ) -> (Ws, WebSocketStream<DuplexStream>, impl Io, DuplexStream) {
        let stall = lab.config.limits.write_stall;
        let ((relay, client), (near, far)) = (duplex(client), duplex(tcp));
        let server = relay_socket(&lab.config, Box::new(limit_writes(relay, stall))).await;
        let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        (server, client, limit_writes(near, stall), far)
    }

    fn claim(key: &str, address: Option<IpAddr>) -> Claim {
        Claim { key: key.into(), host: HOST.into(), address, removals: 0 }
    }

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let (listener, _) = crate::testing::destination().await;
        let near = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    async fn loopback_websocket(lab: &Lab) -> (Ws, WebSocketStream<TcpStream>) {
        let (relay, client) = loopback_pair().await;
        let relay = relay_socket(&lab.config, Box::new(relay)).await;
        let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        (relay, client)
    }

    /// Does something when the relay has finished with the destination.
    struct LastDestination(TcpStream, Box<dyn Fn() + Send + Sync>);

    impl AsyncRead for LastDestination {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for LastDestination {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl Drop for LastDestination {
        fn drop(&mut self) {
            self.1();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_or_a_stop_before_the_destination_close_has_been_queued_gets_its_own_close() {
        let _clock = crate::testing::StoppedClock::new();
        for stop in [false, true] {
            let lab = Lab::new();
            let relay = lab.relay(Node::default());
            let key = Signer::new(1).public();
            relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
            let (ws, mut client) = loopback_websocket(&lab).await;
            let (tcp, mut destination) = loopback_pair().await;
            let (now, stopping) = (lab.world.now.clone(), relay.stopping.clone());
            let last = move || match stop {
                true => drop(stopping.send_replace(true)),
                false => drop(now.fetch_add(86400, Relaxed)),
            };
            let tcp = LastDestination(tcp, Box::new(last));
            let session = relay.usage.session(&key, []).unwrap();
            let opened = Opened { tcp, session, claim: claim(&key, None) };
            destination.shutdown().await.unwrap();
            let wanted = if stop { (1001, String::new()) } else { (1008, "pass".into()) };
            let client = async { assert_eq!(crate::testing::next(&mut client).await, Err(wanted)) };
            tokio::join!(relay.forward(ws, opened), client);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_sends_nothing_more_once_the_pass_has_expired() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let key = Signer::new(1).public();
        relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let (ws, mut client, tcp, mut destination) = ends(&lab, 1000, 65536).await;
        destination.write_all(&[7; 16000]).await.unwrap();
        let session = relay.usage.session(&key, []).unwrap();
        let mut forward = pin!(relay.forward(ws, Opened { tcp, session, claim: claim(&key, None) }));
        let second = Duration::from_secs(1);
        assert!(timeout(second, &mut forward).await.is_err());
        relay.stopping.send_replace(true);
        assert!(timeout(second, &mut forward).await.is_err());
        lab.world.now.fetch_add(86400, Relaxed);
        let mut arrived = Vec::new();
        tokio::join!(forward, async { client.get_mut().read_to_end(&mut arrived).await.unwrap() });
        assert_eq!(arrived.len(), 1000);
    }

    #[tokio::test(start_paused = true)]
    async fn an_expiring_tunnel_keeps_its_policy_reason_at_stop() {
        let _clock = crate::testing::StoppedClock::new();
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let key = Signer::new(1).public();
        relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let (ws, mut client) = loopback_websocket(&lab).await;
        let (tcp, mut destination) = loopback_pair().await;
        let session = relay.usage.session(&key, []).unwrap();
        let mut forward = pin!(relay.forward(ws, Opened { tcp, session, claim: claim(&key, None) }));
        let exchange = async {
            client.send(Message::binary(vec![7])).await.unwrap();
            assert_eq!(destination.read_u8().await.unwrap(), 7);
        };
        tokio::select! { _ = &mut forward => panic!("tunnel ended"), _ = exchange => {} }
        relay.stopping.send_replace(true);
        lab.world.now.fetch_add(86400, Relaxed);
        let client = async {
            assert_eq!(crate::testing::next(&mut client).await, Err((1008, "pass".into())));
        };
        tokio::join!(forward, client);
    }

    struct FailedWrite(std::sync::Arc<tokio::sync::Notify>);

    impl AsyncWrite for FailedWrite {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<std::io::Result<usize>> {
            self.0.notify_one();
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_output_error_still_allows_the_client_to_finish_its_upload() {
        let _clock = crate::testing::StoppedClock::new();
        let lab = Lab::new();
        // What the relay fails to send first: the destination's bytes, or its answer to a ping. Without a Close it
        // does not wait for long.
        for (answers, closes) in [(true, true), (false, true), (false, false)] {
            let failed = std::sync::Arc::new(tokio::sync::Notify::new());
            let (relay, client) = loopback_pair().await;
            let output = FailedWrite(failed.clone());
            let server = relay_socket(&lab.config, Box::new(tokio::io::join(relay, output))).await;
            let mut client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
            let (tcp, mut destination) = loopback_pair().await;
            let peers = async {
                if answers {
                    destination.write_all(b"the answer").await.unwrap();
                    failed.notified().await;
                }
                client.send(Message::Ping(Bytes::new())).await.unwrap();
                if !answers {
                    failed.notified().await;
                }
                client.send(Message::binary(b"the rest".to_vec())).await.unwrap();
                if closes {
                    client.send(Message::Close(None)).await.unwrap();
                }
                let mut received = [0; 8];
                destination.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"the rest");
                if !closes {
                    tokio::time::advance(lab.config.limits.send_timeout).await;
                }
                assert_eq!(destination.read(&mut [0]).await.unwrap(), 0);
                destination.shutdown().await.unwrap();
            };
            let (ending, ()) = tokio::join!(carry(&lab, server, tcp), peers);
            assert_eq!(ending, if closes { "ReplyToClose" } else { "Disconnect" });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_output_error_does_not_wait_for_bandwidth() {
        let mut lab = Lab::new();
        lab.config.limits.session_bytes_per_second = lab.config.limits.message_min_bytes;
        let ((relay, client), (tcp, mut destination)) = (duplex(1024), duplex(16384));
        let output = FailedWrite(Default::default());
        let server = relay_socket(&lab.config, Box::new(tokio::io::join(relay, output))).await;
        let mut client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        // This takes four minutes of bandwidth.
        destination.write_all(&[7; 16384]).await.unwrap();
        let ping = async {
            sleep(Duration::from_secs(1)).await;
            client.send(Message::Ping(Bytes::new())).await.unwrap();
        };
        let start = Instant::now();
        assert_eq!(tokio::join!(carry(&lab, server, tcp), ping).0, "Disconnect");
        assert!(start.elapsed() < lab.config.limits.send_timeout + Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_close_can_follow_several_messages_waiting_for_bandwidth() {
        let mut lab = Lab::new();
        lab.config.limits.session_bytes_per_second = lab.config.limits.message_min_bytes;
        let (wire, mut client) = loopback_websocket(&lab).await;
        let (tcp, mut destination) = loopback_pair().await;
        for byte in b"upload" {
            client.feed(Message::binary(vec![*byte])).await.unwrap();
        }
        client.send(Message::Close(None)).await.unwrap();
        let start = Instant::now();
        let peers = async {
            assert_eq!(client.next().await.unwrap().unwrap(), Message::Close(None));
            assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
            let mut received = Vec::new();
            destination.read_to_end(&mut received).await.unwrap();
            destination.shutdown().await.unwrap();
            assert_eq!(received, b"upload");
        };
        let (ending, ()) = tokio::join!(carry(&lab, wire, tcp), peers);
        assert_eq!(ending, "ReplyToClose");
    }

    /// Carries one tunnel to its end and says what the end was.
    async fn carry(lab: &Lab, mut server: Ws, mut tcp: impl Io) -> String {
        let usage = Usage::new(&lab.config.limits);
        let flow = usage.flow();
        let (mut unsent, mut rest) = (None, Upload::default());
        let ending = bridge(&mut server, &mut tcp, &flow, &mut unsent, &mut rest, &lab.config.limits).await;
        let said = format!("{ending:?}");
        let limits = &lab.config.limits;
        match ending {
            Ending::Close(code @ (1000 | 1011), _) => {
                drop(tcp);
                farewell(&mut server, code, &mut false, &flow, limits.write_stall).await;
            }
            Ending::ReplyToClose => reply(server, tcp, rest, &flow, limits).await,
            ending => {
                drop(tcp);
                finish(&mut server, ending, unsent, Some(&flow), limits.send_timeout).await;
            }
        }
        said
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_tunnel_lives_and_a_close_is_answered_in_kind() {
        let lab = Lab::new();
        let coded = CloseFrame { code: 1000.into(), reason: "done".into() };
        for frame in [None, Some(coded)] {
            let (server, mut client, tcp, mut destination) = ends(&lab, 1024, 1024).await;
            let peer = async {
                sleep(Duration::from_secs(3600)).await;
                client.send(Message::binary(b"after an hour".to_vec())).await.unwrap();
                let mut bytes = [0; 13];
                destination.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"after an hour");
                client.send(Message::Close(frame.clone())).await.unwrap();
                assert_eq!(client.next().await.unwrap().unwrap(), Message::Close(frame));
            };
            tokio::join!(carry(&lab, server, tcp), peer);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_oversized_message_ends_a_tunnel() {
        let mut lab = Lab::new();
        // One limit above what an AUTH may take, and one below.
        for most in [2 * timing().auth_max_bytes, 1000] {
            lab.config.limits.message_max_bytes = most;
            let (server, mut client, tcp, mut destination) = ends(&lab, 4 * most, 2 * most).await;
            let peer = async {
                client.send(Message::binary(vec![1; most])).await.unwrap();
                client.send(Message::binary(vec![0; most + 1])).await.unwrap();
                assert_eq!(crate::testing::next(&mut client).await, Err((1009, String::new())));
            };
            tokio::join!(carry(&lab, server, tcp), peer);
            let mut arrived = Vec::new();
            destination.read_to_end(&mut arrived).await.unwrap();
            assert_eq!(arrived, vec![1; most]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_without_progress_ends_the_tunnel() {
        let lab = Lab::new();
        for stalled_client in [true, false] {
            let (server, mut client, tcp, mut destination) = ends(&lab, 32, 1).await;
            let peer = async {
                if stalled_client {
                    let _ = destination.write_all(&[1; 256]).await;
                    return Some(client);
                }
                client.send(Message::binary(vec![2; 8])).await.unwrap();
                assert_eq!(destination.read_u8().await.unwrap(), 2);
                // The client disappears, and the destination reads no more.
                None
            };
            let start = Instant::now();
            let (said, _held) = tokio::join!(carry(&lab, server, tcp), peer);
            assert!(["Disconnect", "Close(1011, \"\")"].contains(&said.as_str()), "{said}");
            assert!(start.elapsed() < lab.config.limits.write_stall + Duration::from_secs(15));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_progress_is_progress_and_the_last_bytes_come_before_the_close() {
        let lab = Lab::new();
        let (server, mut client, tcp, mut destination) = ends(&lab, 2, 1).await;
        let peers = async {
            client.send(Message::binary(b"slow".to_vec())).await.unwrap();
            for byte in b"slow" {
                sleep(lab.config.limits.write_stall / 2).await;
                assert_eq!(destination.read_u8().await.unwrap(), *byte);
            }
            destination.write_all(b"x").await.unwrap();
            destination.shutdown().await.unwrap();
            assert_eq!(client.next().await.unwrap().unwrap(), Message::binary(vec![b'x']));
            assert_eq!(crate::testing::next(&mut client).await, Err((1000, String::new())));
        };
        tokio::join!(carry(&lab, server, tcp), peers);
    }

    #[tokio::test(start_paused = true)]
    async fn a_destination_that_takes_nothing_more_is_still_read_and_the_client_heard() {
        let lab = Lab::new();
        let answer: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
        for text in [false, true] {
            let (server, mut client, tcp, mut destination) = ends(&lab, 1024, 65536).await;
            let peer = async {
                destination.write_all(&answer).await.unwrap();
                drop(destination);
                client.send(Message::binary(b"too late".to_vec())).await.unwrap();
                // Until the relay has tried to pass that on.
                sleep(lab.config.limits.write_stall / 2).await;
                if text {
                    client.send(Message::text("x")).await.unwrap();
                    return client;
                }
                let mut arrived = Vec::new();
                while let Message::Binary(data) = client.next().await.unwrap().unwrap() {
                    arrived.extend(data);
                }
                assert!(arrived == answer, "{}", arrived.len());
                client
            };
            let said = tokio::join!(carry(&lab, server, tcp), peer).0;
            assert_eq!(said, format!("Close({}, \"\")", if text { 1002 } else { 1011 }));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_close_that_overtakes_a_blocked_upload_leaves_it_whole() {
        let lab = Lab::new();
        let (server, mut client, tcp, mut destination) = ends(&lab, 65536, 1000).await;
        let peer = async {
            client.send(Message::binary(vec![1; 5000])).await.unwrap();
            client.send(Message::Close(None)).await.unwrap();
            // It reads nothing before its own output is taken, and the client reads none of that.
            destination.write_all(&[2; 200_000]).await.unwrap();
            let mut arrived = Vec::new();
            destination.read_to_end(&mut arrived).await.unwrap();
            assert_eq!(arrived, vec![1; 5000]);
            drop(destination);
        };
        let start = Instant::now();
        assert_eq!(tokio::join!(carry(&lab, server, tcp), peer).0, "ReplyToClose");
        assert!(start.elapsed() < lab.config.limits.write_stall);
    }

    #[tokio::test(start_paused = true)]
    async fn a_violation_does_not_wait_for_a_blocked_upload() {
        let lab = Lab::new();
        let (server, mut client, tcp, _destination) = ends(&lab, 65536, 1000).await;
        let peer = async {
            client.send(Message::binary(vec![1; 5000])).await.unwrap();
            sleep(Duration::from_secs(1)).await;
            client.send(Message::text("no text")).await.unwrap();
            assert_eq!(crate::testing::next(&mut client).await, Err((1002, String::new())));
        };
        let start = Instant::now();
        assert_eq!(tokio::join!(carry(&lab, server, tcp), peer).0, "Close(1002, \"\")");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_destination_that_falls_silent_ends_the_tunnel_after_what_the_relay_has_read() {
        let mut lab = Lab::new();
        lab.config.limits.session_bytes_per_second = 100;
        let (server, mut client, tcp, mut destination) = ends(&lab, 65536, 7000).await;
        let peer = async {
            // This takes 80 seconds of bandwidth, and then `write_stall` with nobody to take it.
            client.send(Message::binary(vec![1; 8000])).await.unwrap();
            sleep(Duration::from_secs(100)).await;
            // This takes 70 more, so it still waits when the write is given up.
            destination.write_all(&[2; 7000]).await.unwrap();
            sleep(Duration::from_secs(50)).await;
            destination.write_all(&[3; 100]).await.unwrap();
            assert_eq!(client.next().await.unwrap().unwrap(), Message::binary(vec![2; 7000]));
            assert_eq!(crate::testing::next(&mut client).await, Err((1011, String::new())));
        };
        assert_eq!(tokio::join!(carry(&lab, server, tcp), peer).0, "Close(1011, \"\")");
    }

    #[tokio::test(start_paused = true)]
    async fn neither_end_has_to_read_before_the_other_direction_goes_on() {
        let lab = Lab::new();
        let much: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
        for destination_first in [true, false] {
            let (server, client, tcp, destination) = ends(&lab, 1024, 1024).await;
            let (mut sink, mut stream) = client.split();
            let (mut from, mut to) = tokio::io::split(destination);
            let (sent, read) = (tokio::sync::Notify::new(), tokio::sync::Notify::new());
            let from_client = async {
                for part in much.chunks(10_000) {
                    sink.send(Message::binary(part.to_vec())).await.unwrap();
                }
                sent.notify_one();
            };
            let from_destination = async {
                to.write_all(&much).await.unwrap();
                read.notify_one();
            };
            let at_client = async {
                if !destination_first {
                    sent.notified().await;
                }
                let mut arrived = Vec::new();
                while arrived.len() < much.len() {
                    arrived.extend(stream.next().await.unwrap().unwrap().into_data());
                }
                arrived
            };
            let at_destination = async {
                if destination_first {
                    read.notified().await;
                }
                let mut arrived = vec![0; much.len()];
                from.read_exact(&mut arrived).await.unwrap();
                arrived
            };
            let all = async { tokio::join!(from_client, from_destination, at_client, at_destination) };
            tokio::select! {
                said = carry(&lab, server, tcp) => panic!("{said}"),
                ((), (), one, other) = all => assert!(one == much && other == much),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_carries_little_costs_the_least_amount() {
        let mut lab = Lab::new();
        lab.config.limits.session_bytes_per_second = 6400;
        let empty = |first: u8| [first, 0x80, 0, 0, 0, 0].repeat(1000);
        // Pings, fragments of one message, and whole messages of a destination: a thousand of 64 bytes each.
        for bytes in [empty(0x89), [&[2, 0x80, 0, 0, 0, 0][..], &empty(0)].concat()] {
            let ((relay, mut client), (near, mut far)) = (duplex(1 << 20), duplex(1024));
            let server = relay_socket(&lab.config, Box::new(relay)).await;
            let start = Instant::now();
            let peer = async {
                client.write_all(&bytes).await.unwrap();
                // The end of the message, or one of its own.
                let last = if bytes[0] == 2 { 0x80 } else { 0x82 };
                client.write_all(&[last, 0x81, 0, 0, 0, 0, 7]).await.unwrap();
                assert_eq!(far.read_u8().await.unwrap(), 7);
                let spent = start.elapsed().as_secs_f64();
                assert!((8.0..=10.1).contains(&spent), "{spent}");
            };
            tokio::select! { said = carry(&lab, server, near) => panic!("{said}"), _ = peer => {} }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn after_a_close_the_relay_waits_for_the_answer_but_not_long() {
        let lab = Lab::new();
        let within = lab.config.limits.send_timeout;
        for answers in [true, false] {
            let (mut server, mut client) = crate::testing::sockets(&lab.config, 1 << 20).await;
            let peer = async {
                assert_eq!(crate::testing::next(&mut client).await.unwrap()["reason"], "pass");
                sleep(within / 4).await;
                // What was under way when the refusal came is read and dropped.
                client.send(Message::binary(vec![1; 50_000])).await.unwrap();
                sleep(within / 4).await;
                let close = CloseFrame { code: 1008.into(), reason: "pass".into() };
                assert_eq!(client.next().await.unwrap().unwrap(), Message::Close(Some(close)));
                if answers {
                    client.flush().await.unwrap();
                }
                client
            };
            let start = Instant::now();
            let (_, _client) = tokio::join!(refuse(&mut server, Refusal::Pass, within), peer);
            let wanted = if answers { within / 2 } else { within };
            assert!((wanted..wanted + within / 8).contains(&start.elapsed()), "{:?}", start.elapsed());
        }
        // Nor does it read on without end.
        let (mut server, mut client) = crate::testing::sockets(&lab.config, 4096).await;
        let mut sent = 0;
        let peer = async {
            while client.send(Message::binary(vec![1; 1024])).await.is_ok() {
                sent += 1024;
                sleep(within / 10000).await;
            }
        };
        let start = Instant::now();
        let refused = async {
            refuse(&mut server, Refusal::Pass, within).await;
            drop(server);
        };
        tokio::join!(refused, peer);
        assert!(start.elapsed() < within / 2, "{:?}", start.elapsed());
        let largest = lab.config.limits.message_max_bytes;
        assert!((largest..3 * largest).contains(&sent), "{sent}");
    }

    #[tokio::test]
    async fn early_data_or_a_close_interrupts_a_partial_ok() {
        let lab = Lab::new();
        for (frame, wanted) in [
            (Message::binary(vec![1]), Ending::Close(1002, "")),
            (Message::Close(None), Ending::ReplyToClose),
        ] {
            let (mut server, mut client, _tcp, _destination) = ends(&lab, 8, 1).await;
            let mut begun = false;
            let send = poll_fn(|cx| poll_ok(&mut server, &mut begun, cx));
            tokio::pin!(send);
            assert!(futures_util::FutureExt::now_or_never(send.as_mut()).is_none());
            client.send(frame).await.unwrap();
            assert_eq!(send.await, Err(wanted));
            assert!(begun);
        }
    }

    #[tokio::test]
    async fn a_pass_that_ends_drops_what_still_waits_in_the_websocket() {
        for block in [false, true] {
            let lab = Lab::new();
            let relay = lab.relay(Node::default());
            let key = Signer::new(1).public();
            relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
            // One byte can enter the transport. The rest is still in the WebSocket library.
            let (socket, mut client) = duplex(1);
            let (tcp, mut destination) = duplex(1024);
            let ws = relay_socket(&lab.config, Box::new(socket)).await;
            let session = relay.usage.session(&key, []).unwrap();
            let opened = Opened { tcp, session, claim: claim(&key, Some(HOST.parse().unwrap())) };
            let peer = async {
                destination.write_all(b"queued payload").await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), 0x82);
                // That read makes room for one byte more, which can go before the pass ends.
                if block {
                    relay.administer(Admin::Block(HOST.into())).await.unwrap();
                } else {
                    relay.revoke(&key).await.unwrap();
                }
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
                assert!(rest.len() <= 1, "{rest:?}");
            };
            tokio::join!(relay.forward(ws, opened), peer);
        }
    }

    /// The header of a binary message that no limit has room for.
    const HUGE: [u8; 14] = [0x82, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];

    #[tokio::test]
    async fn a_violation_while_a_message_is_partly_out_ends_the_stream_without_the_rest() {
        for (frame, code) in [(&[0x81, 0x80, 0, 0, 0, 0][..], 1002), (&HUGE, 1009)] {
            let lab = Lab::new();
            let (socket, mut client) = duplex(1);
            let (tcp, mut destination) = duplex(1024);
            let ws = relay_socket(&lab.config, Box::new(socket)).await;
            let peer = async {
                destination.write_all(b"queued payload").await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), 0x82);
                // Of the text the relay takes only the first byte.
                assert!(client.write_all(frame).await.is_ok() || code == 1002);
                // A read makes room for one byte more, which can go before the relay has the whole frame.
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
                assert!(rest.len() <= 2, "{rest:?}");
            };
            let (said, ()) = tokio::join!(carry(&lab, ws, tcp), peer);
            assert_eq!(said, format!("Close({code}, \"\")"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_header_of_a_message_that_is_too_long_holds_nothing_up() {
        let lab = Lab::new();
        let (server, mut client, tcp, mut destination) = ends(&lab, 1024, 1024).await;
        let start = Instant::now();
        let peer = async {
            let whole = [0x82, 0x81, 0, 0, 0, 0, 7];
            client.get_mut().write_all(&[&whole[..], &HUGE].concat()).await.unwrap();
            assert_eq!(destination.read_u8().await.unwrap(), 7);
            assert_eq!(crate::testing::next(&mut client).await, Err((1009, String::new())));
            assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
        };
        tokio::join!(carry(&lab, server, tcp), peer);
    }

    #[tokio::test]
    async fn a_pass_that_ends_before_any_byte_of_a_message_went_out_gets_its_close() {
        for block in [false, true] {
            let lab = Lab::new();
            let relay = lab.relay(Node::default());
            let key = Signer::new(1).public();
            relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
            // The transport has no room from the beginning.
            let (mut socket, mut client) = duplex(1);
            socket.write_all(b"x").await.unwrap();
            let (tcp, mut destination) = duplex(14);
            let ws = relay_socket(&lab.config, Box::new(socket)).await;
            let session = relay.usage.session(&key, []).unwrap();
            let opened = Opened { tcp, session, claim: claim(&key, Some(HOST.parse().unwrap())) };
            let peer = async {
                destination.write_all(b"queued payload").await.unwrap();
                // There is room for this once the relay has the rest, which it then tries to send.
                destination.write_all(b"!").await.unwrap();
                if block {
                    relay.administer(Admin::Block(HOST.into())).await.unwrap();
                } else {
                    relay.revoke(&key).await.unwrap();
                }
                let reason: &[u8] = if block { b"destination" } else { b"pass" };
                let wanted = [b"x\x88", &[2 + reason.len() as u8, 3, 0xf0][..], reason].concat();
                let mut seen = vec![0; wanted.len()];
                client.read_exact(&mut seen).await.unwrap();
                assert_eq!(seen, wanted);
                client.shutdown().await.unwrap();
                assert_eq!(client.read(&mut seen).await.unwrap(), 0);
            };
            tokio::join!(relay.forward(ws, opened), peer);
        }
    }

    #[tokio::test]
    async fn a_removal_ends_what_was_there_even_if_the_host_is_back_at_once() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let key = Signer::new(1).public();
        relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let before = claim(&key, Some(HOST.parse().unwrap()));
        let mut ended = std::pin::pin!(relay.refused(&before));
        assert!(futures_util::FutureExt::now_or_never(ended.as_mut()).is_none());
        // All of this before the connection looks again.
        let (pass, host) = (key.clone(), HOST.to_owned());
        relay.administer(Admin::Remove { pass: pass.clone(), host: host.clone() }).await.unwrap();
        relay.administer(Admin::Allow { pass, host }).await.unwrap();
        relay.action(&Signer::new(1).control(&["record", HOST]), VISITOR).await.unwrap();
        assert!(held(&relay.state).allowed(&key, HOST, relay.now()).is_ok());
        assert_eq!(ended.await, Refusal::Destination);
        let after = Claim { removals: 1, ..claim(&key, None) };
        assert!(relay.standing(&held(&relay.state), &after).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_clock_set_forward_ends_what_has_expired() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let key = Signer::new(1).public();
        relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let claim = claim(&key, None);
        let ended = relay.refused(&claim);
        tokio::pin!(ended);
        assert!(timeout(Duration::from_secs(3600), ended.as_mut()).await.is_err());
        lab.world.now.fetch_add(86400, std::sync::atomic::Ordering::Relaxed);
        let patience = relay.limits.clock_poll * 2;
        assert_eq!(timeout(patience, ended).await, Ok(Refusal::Pass));
    }
}
