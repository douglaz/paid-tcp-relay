//! `serve`: the public listener. It answers `/pass`, carries tunnels below `/v2/`, says at `/healthz` that it
//! answers, and knows no other path.

use crate::{
    config::Config,
    control::{alive, respond},
    lnd::Invoices,
    log,
    machine::Machine,
    net::{self, Io, Watched, Ws},
    operations::RotatingTls,
    relay::Relay,
    socket::transport,
};
use serde_json::json;
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    signal::unix::{SignalKind, signal},
    sync::OwnedSemaphorePermit,
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

pub async fn serve(config: Config) -> Result<(), String> {
    let stop = signals().map_err(|e| format!("the signals to stop cannot be received ({e})"))?;
    let listener = TcpListener::bind(config.listen).await.map_err(|e| {
        format!("listen cannot be bound ({e}). Free the port or choose an available address and port.")
    })?;
    let task = start(listener, &config, Machine::default(), stop)?;
    log(format_args!("serving"));
    task.await.unwrap_or_else(|e| Err(e.to_string()))
}

/// Ready at the first SIGTERM or SIGINT. The process receives both from now on, which the first process of a
/// container does only if it asks for them.
pub fn signals() -> std::io::Result<impl Future<Output = ()>> {
    let (mut terminate, mut interrupt) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    Ok(async move {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
    })
}

/// Serves on `listener` until `stop` is ready, and then ends in good order.
pub fn start(
    listener: TcpListener,
    config: &Config,
    machine: Machine,
    stop: impl Future<Output = ()> + Send + 'static,
) -> Result<JoinHandle<Result<(), String>>, String> {
    let tls = RotatingTls::new(&config.tls, &config.url, machine.trust.as_deref())?;
    let relay = Arc::new(Relay::open(&config.url, &config.paid, &config.limits, machine)?);
    let (ready, admin) = relay.local_listeners()?;
    Ok(tokio::spawn(async move {
        let mut admin = std::pin::pin!(relay.admin(admin));
        let maintenance = async {
            tokio::select! {
                _ = relay.reconcile() => {}
                _ = relay.readiness(ready, &tls) => {}
                _ = relay.refresh(&tls) => {}
                _ = relay.recover_ledger() => {}
                _ = relay.usage.expire() => {}
                _ = relay.watch_resolver() => {}
                _ = relay.backup() => {}
                _ = relay.follow_changes() => {}
                _ = relay.tidy() => {}
            }
        };
        tokio::select! {
            _ = maintenance => return Err("the upkeep of the relay ended".into()),
            _ = &mut admin => return Err("the upkeep of the relay ended".into()),
            never = accept(&relay, &listener, &tls) => match never {},
            _ = stop => {}
        }
        drop(listener);
        let mut ended = std::pin::pin!(relay.stop());
        tokio::select! {
            ended = &mut ended => ended,
            // The operator's command in hand has its answer, or there was none.
            _ = admin => ended.await,
        }
    }))
}

async fn accept(relay: &Arc<Relay>, listener: &TcpListener, tls: &RotatingTls) -> std::convert::Infallible {
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            // Out of file descriptors, for one: wait for connections to end instead of spinning.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let accepted = Instant::now();
        let Ok(total) = relay.usage.total.clone().try_acquire_owned() else { continue };
        let Ok(permit) = relay.usage.handshakes.clone().try_acquire_owned() else { continue };
        let (relay, acceptor) = (relay.clone(), tls.acceptor());
        tokio::spawn(async move {
            relay.connection(tcp, (peer, accepted), acceptor, (total, permit)).await;
        });
        // Its visitor is judged before the next connection takes a place.
        tokio::task::yield_now().await;
    }
}

impl<B: Invoices> Relay<B> {
    async fn connection(
        &self,
        mut tcp: TcpStream,
        (peer, accepted): (SocketAddr, Instant),
        acceptor: tokio_rustls::TlsAcceptor,
        (total, permit): (OwnedSemaphorePermit, OwnedSemaphorePermit),
    ) {
        let visitor = self.unless_stopped(self.visitor(&mut tcp, peer, accepted)).await;
        let Some((visitor, guest)) = visitor.flatten() else { return };
        let Ok(tcp) = transport(tcp, &self.limits, false) else { return };
        let handshake = timeout(self.limits.handshake_timeout, acceptor.accept(tcp));
        let Some(Ok(Ok(mut tls))) = self.unless_stopped(handshake).await else { return };
        let until = Instant::now() + self.limits.request_timeout;
        let Some(head) = self.request_head(&mut tls, until).await else { return };
        if head.starts_with(b"POST /pass HTTP/1.1\r\n") || head.starts_with(b"GET /pass HTTP/1.1\r\n") {
            self.http(&mut tls, &head, visitor, until, || drop((guest, permit, total))).await;
            return;
        }
        let _total = total;
        if alive(&head) {
            let answer = json!({"alive": true});
            let answer = self.unless_stopped(respond(&mut tls, 200, "", &answer));
            let _ = timeout(self.limits.send_timeout, answer).await;
            return;
        }
        let Some((mut ws, path)) = self.upgrade(Box::new(tls), head, until).await else { return };
        let parts: Vec<&str> = path.split('/').collect();
        match parts[..] {
            ["", "v2", "tcp", host, port] => self.tunnel(ws, host, port, (permit, guest)).await,
            _ => net::close(&mut ws, (1008, ""), false, &self.usage.flow(), self.limits.send_timeout).await,
        }
    }

    async fn request_head(&self, stream: &mut impl Io, until: Instant) -> Option<Vec<u8>> {
        let mut head = Vec::new();
        let mut searched = 0;
        let end = loop {
            if let Some(end) = head[searched..].windows(4).position(|end| end == b"\r\n\r\n") {
                break searched + end + 4;
            }
            searched = head.len().saturating_sub(3);
            if head.len() >= self.limits.request_max_bytes {
                return None;
            }
            if timeout_at(until, self.unless_stopped(stream.read_buf(&mut head))).await.ok()??.ok()? == 0 {
                return None;
            }
        };
        (end <= self.limits.request_max_bytes).then_some(head)
    }

    async fn upgrade(&self, stream: Box<dyn Io>, head: Vec<u8>, until: Instant) -> Option<(Ws, String)> {
        // Any other host, or a query, asks for something that is not here.
        let ours = self.addressed(&head);
        let path = OnceLock::new();
        #[allow(clippy::result_large_err)] // the library's signature
        let callback = |request: &Request, response: Response| {
            let ours = ours && request.uri().query().is_none();
            let _ = path.set(if ours { request.uri().path().to_owned() } else { String::new() });
            Ok(response)
        };
        let (read, write) = tokio::io::split(stream);
        let whole: Box<dyn Io> = Box::new(tokio::io::join(std::io::Cursor::new(head).chain(read), write));
        let config = Some(net::ws_config(&self.limits));
        let upgrade = tokio_tungstenite::accept_hdr_async_with_config(Watched::new(whole), callback, config);
        let mut ws = timeout_at(until, upgrade).await.ok()?.ok()?;
        ws.get_mut().watch(&self.limits);
        Some((ws, path.into_inner().unwrap_or_default()))
    }
}
