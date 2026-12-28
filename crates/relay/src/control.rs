//! The control exchange (`WIR-15` to `WIR-20`): how a holder buys a pass, records a host and revokes.

use crate::{
    auth::{self, Refusal},
    ledger::{Invoice, Pass},
    lnd::Invoices,
    net::Io,
    relay::{Relay, State, held, within},
    settings,
    timing::timing,
};
use data_encoding::HEXLOWER_PERMISSIVE;
use serde_json::{Value, json};
use std::{net::IpAddr, sync::Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, timeout, timeout_at},
};

/// An HTTP code and a body. `Err` is `refused` without a reason.
type Answer = Result<(u16, Value), ()>;

fn unavailable(reason: &str) -> (u16, Value) {
    (200, json!({"status": "unavailable", "reason": reason}))
}

/// Marks a key while its invoice is being made.
struct Issuing<'a>(&'a Mutex<State>, &'a str);

impl Drop for Issuing<'_> {
    fn drop(&mut self) {
        held(self.0).issuing.remove(self.1);
    }
}

impl<B: Invoices> Relay<B> {
    /// The answer to a `GET`. The limits hold for the passes already sold, so they stand there whether or not
    /// the relay sells (`WIR-19`).
    pub fn published(&self) -> (u16, Value) {
        let (code, mut offer) = self.offer();
        offer["limits"] = self.config.published_limits(&self.limits);
        (code, offer)
    }

    pub fn offer(&self) -> (u16, Value) {
        if self.sales_open() {
            (200, self.config.offer(&self.limits))
        } else if self.config.sales_enabled {
            unavailable("sales-paused")
        } else {
            unavailable("sales-off")
        }
    }

    /// `status`, or `buy` once its terms were found to be the ones on offer.
    pub async fn purchase(&self, key: &str, buy: bool, visitor: IpAddr) -> Answer {
        if buy && !self.config.sales_enabled {
            return Ok(self.offer());
        }
        let open = self.sales_open();
        let existing = {
            let mut state = held(&self.state);
            if !state.durable {
                return Err(());
            }
            let pass =
                state.records.passes.get(key).filter(|pass| pass.pending.is_some() || pass.began()).cloned();
            if pass.is_none() {
                if state.issuing.contains(key) {
                    return Ok(unavailable("payment-check-in-progress"));
                }
                if !buy || !open {
                    drop(state);
                    return Ok(self.offer());
                }
                let waiting = state.records.passes.values().filter_map(|pass| pass.pending.as_ref());
                let waiting = waiting.filter(|quote| !state.unknown.contains(&quote.hash)).count();
                let waiting = waiting + state.issuing.len();
                if waiting >= self.limits.max_pending || !self.vacancy(&state) {
                    return Ok(unavailable("sales-paused"));
                }
                if !self.usage.purchase(visitor, waiting) {
                    return Ok(unavailable("purchase-limit"));
                }
                state.issuing.insert(key.to_owned());
            }
            pass
        };
        let mut pass = match existing {
            Some(pass) => pass,
            None => {
                let _guard = Issuing(&self.state, key);
                let sats = self.config.price_sat;
                let until = Instant::now() + self.limits.request_timeout;
                let Ok(node) = within(Some(until), self.asking()).await else {
                    return Ok(unavailable("sales-paused"));
                };
                let issued = async { node?.issue(sats).await }.await;
                self.keep_issued(&issued);
                let Ok((hash, invoice)) = self.invoice_result(issued) else {
                    return Ok(unavailable("invoice-unconfirmed"));
                };
                if !self.deliverable() {
                    return Ok(self.offer());
                }
                let quote = Invoice {
                    operator: self.config.operator.clone(),
                    hash,
                    invoice,
                    sats,
                    length: self.config.length_secs,
                };
                self.update(key, |pass, state| {
                    // Much can have happened while the node made the invoice.
                    let free = pass.is_none_or(|pass| pass.pending.is_none() && !pass.began());
                    let good = free && !self.wrong_node() && !state.records.missing.contains(&quote.hash);
                    good.then_some(Pass { pending: Some(quote), ..Pass::default() }).ok_or(())
                })
                .await?
            }
        };
        if let Some(invoice) = &pass.pending {
            match self.settle(key, invoice, None).await {
                Ok(updated) if !self.wrong_node() => pass = updated,
                _ => return Ok(unavailable("payment-unavailable")),
            }
        }
        if let Some(quote) = &pass.pending {
            // A copy without the quote would make a relay that forgot this invoice.
            let copied = self.quote_copied(&quote.hash).await;
            {
                // Much can have happened while the copy was made.
                let state = held(&self.state);
                if !copied
                    || !state.durable
                    || self.wrong_node()
                    || state.records.passes.get(key) != Some(&pass)
                {
                    return Ok(unavailable("payment-unavailable"));
                }
            }
            let terms = settings::terms(quote.length, &quote.operator, quote.sats);
            let body =
                json!({"status": "pending", "id": quote.hash, "invoice": quote.invoice, "terms": terms});
            return Ok((402, body));
        }
        if !buy && !pass.began() {
            return Ok(self.offer());
        }
        let status = if pass.revoked {
            "revoked"
        } else if pass.active(self.now()) {
            "active"
        } else {
            "expired"
        };
        let remaining = timing().max_destinations.saturating_sub(pass.hosts.len());
        Ok((200, json!({"status": status, "expires": pass.expires, "remaining": remaining})))
    }

    /// Adds a host to a pass. It is checked as a dial would be (`DST-4`), and a host already there
    /// needs no check, because each dial makes its own.
    async fn record(&self, key: &str, host: &str) -> Answer {
        let recorded = Ok((200, json!({"status": "recorded"})));
        let refuse = |refusal: Refusal| Ok((403, json!({"status": "refused", "reason": refusal.reason()})));
        {
            let state = held(&self.state);
            let pass =
                state.records.passes.get(key).filter(|p| state.durable && p.active(self.now())).ok_or(())?;
            let (removed, blocked) = (state.is_removed(key, host), state.records.blocked.contains(host));
            if !removed && !blocked && pass.hosts.contains(host) {
                return recorded;
            }
            if !self.usage.record(key) || removed {
                return Err(());
            }
            if blocked {
                return refuse(Refusal::Address);
            }
            if pass.hosts.len() >= timing().max_destinations {
                return Err(());
            }
        }
        let checked = async {
            let answers = self.lookup(key, host, 1).await?;
            self.eligible(&answers).await.map(|_| answers)
        };
        let answers = match checked.await {
            Ok(answers) => answers,
            Err(refusal) => return refuse(refusal),
        };
        self.update(key, |pass, state| {
            // Either may have come while the name was looked up.
            if state.is_removed(key, host) || state.records.blocked.contains(host) || state.blocks(&answers) {
                return Err(());
            }
            let mut pass = pass.filter(|pass| pass.active(self.now())).ok_or(())?;
            pass.hosts.insert(host.to_owned());
            (pass.hosts.len() <= timing().max_destinations).then_some(pass).ok_or(())
        })
        .await?;
        recorded
    }

    pub async fn action(&self, event: &Value, visitor: IpAddr) -> Answer {
        let (key, tag) = auth::control(event, &self.url, self.now()).map_err(|_| ())?;
        let tag: Vec<_> = tag.iter().map(String::as_str).collect();
        let offered = self.config.terms().to_string();
        match tag[..] {
            [_, "status"] => self.purchase(&key, false, visitor).await,
            [_, "buy", terms] if terms == offered => self.purchase(&key, true, visitor).await,
            [_, "revoke"] => {
                self.revoke(&key).await?;
                self.changes_copied().await.then(|| (200, json!({"status": "revoked"}))).ok_or(())
            }
            [_, "record", host] => self.record(&key, host).await,
            _ => Err(()),
        }
    }

    /// Reads the rest of a `POST /pass` by `until`, before it can take a place for its answer.
    async fn post_body(&self, stream: &mut impl Io, head: &[u8], until: Instant) -> Result<Vec<u8>, ()> {
        let end = head.windows(4).position(|w| w == b"\r\n\r\n").ok_or(())? + 4;
        let fields = fields(head).ok_or(())?;
        let length = only_field(&fields, "content-length").ok_or(())?;
        if fields.iter().any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
            || !length.bytes().all(|digit| digit.is_ascii_digit())
        {
            return Err(());
        }
        let length: usize = length.parse().map_err(|_| ())?;
        let mut body = head[end..].to_vec();
        if length > timing().control_max_bytes || body.len() > length {
            return Err(());
        }
        let have = body.len();
        body.resize(length, 0);
        let rest = self.unless_stopped(stream.read_exact(&mut body[have..]));
        timeout_at(until, rest).await.map_err(|_| ())?.ok_or(())?.map_err(|_| ())?;
        Ok(body)
    }

    /// Whether a request names this relay as its host. Authorities compare as WHATWG serializes them
    /// (`WIR-4`): the host percent-decoded and in lowercase, and without the scheme's own port. A head that
    /// `fields` cannot read names nobody.
    pub fn addressed(&self, head: &[u8]) -> bool {
        fn parts(authority: &str) -> Option<(&str, u16)> {
            match authority.split_once(':') {
                None | Some((_, "")) => Some((authority.trim_end_matches(':'), 443)),
                Some((host, port)) if port.bytes().all(|digit| digit.is_ascii_digit()) => {
                    Some((host, port.parse().ok()?))
                }
                Some(_) => None,
            }
        }
        let ours = self.url.strip_prefix("wss://").and_then(|rest| rest.strip_suffix('/')).and_then(parts);
        let named = fields(head).and_then(|fields| only_field(&fields, "host")).and_then(parts);
        ours.zip(named).is_some_and(|(ours, named)| {
            percent_decoded(named.0).eq_ignore_ascii_case(ours.0.as_bytes()) && ours.1 == named.1
        })
    }

    /// Serves `/pass` for a request whose first line named it. One for another authority is not for this
    /// relay, whatever it asks (`WIR-16`).
    pub async fn http(
        &self,
        stream: &mut impl Io,
        head: &[u8],
        visitor: IpAddr,
        until: Instant,
        release: impl FnOnce(),
    ) {
        if self.addressed(head) {
            if head.starts_with(b"GET ") {
                return self.http_answer(stream, Ok(self.published())).await;
            }
            if let Ok(body) = self.post_body(stream, head, until).await
                && let Some(event) = auth::event(&body)
            {
                // A refusal would say that this was decided. Without an answer the client asks again (`WIR-18`).
                let Some(_place) = self.usage.control(visitor) else { return };
                let answering = self.usage.answer();
                release();
                let answer = self.action(&event, visitor).await;
                drop(answering);
                return self.http_answer(stream, answer).await;
            }
        }
        self.http_answer(stream, Err(())).await;
    }

    async fn http_answer(&self, stream: &mut impl Io, answer: Answer) {
        let (code, body) = answer.unwrap_or((403, json!({"status": "refused"})));
        let answer = respond(stream, code, "Access-Control-Allow-Origin: *\r\n", &body);
        let _ = timeout(self.limits.send_timeout, answer).await;
    }
}

/// The header fields of a request's head, or none at all if a line of it is no field: in ASCII, with a name and
/// at once a colon. Readers that differ over such a line would see different requests.
fn fields(head: &[u8]) -> Option<Vec<(&str, &str)>> {
    let end = head.windows(4).position(|end| end == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&head[..end]).ok()?;
    let plain = |byte: u8| byte == b'\t' || (byte.is_ascii() && !byte.is_ascii_control());
    let mut fields = Vec::new();
    for (number, line) in head.split("\r\n").enumerate() {
        if !line.bytes().all(plain) {
            return None;
        }
        if number > 0 {
            let (name, value) = line.split_once(':')?;
            if name.is_empty() || name.contains([' ', '\t']) {
                return None;
            }
            fields.push((name, value.trim()));
        }
    }
    Some(fields)
}

/// The value of a header that must stand there once.
fn only_field<'a>(fields: &[(&'a str, &'a str)], wanted: &str) -> Option<&'a str> {
    let mut found = fields.iter().filter(|(name, _)| name.eq_ignore_ascii_case(wanted));
    found.next().filter(|_| found.next().is_none()).map(|(_, value)| *value)
}

/// A host with each `%` and its two digits read as the byte they stand for, once.
fn percent_decoded(host: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut rest = host.as_bytes();
    while let [first, after @ ..] = rest {
        let coded = after.first_chunk::<2>().filter(|_| *first == b'%');
        let byte = coded.and_then(|digits| HEXLOWER_PERMISSIVE.decode(digits).ok()?.first().copied());
        bytes.push(byte.unwrap_or(*first));
        rest = if byte.is_some() { &after[2..] } else { after };
    }
    bytes
}

/// Whether this is a plain `GET /healthz`. An upgrade of that path is refused like one of any other.
pub fn alive(head: &[u8]) -> bool {
    head.starts_with(b"GET /healthz HTTP/1.1\r\n")
        && fields(head)
            .is_some_and(|fields| !fields.iter().any(|(name, _)| name.eq_ignore_ascii_case("upgrade")))
}

/// One JSON answer, and the end of the connection.
pub async fn respond(stream: &mut (impl AsyncWriteExt + Unpin), code: u16, headers: &str, body: &Value) {
    let body = body.to_string();
    let reply = format!(
        "HTTP/1.1 {code} Response\r\n{headers}Content-Type: application/json\r\nCache-Control: no-store\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}
