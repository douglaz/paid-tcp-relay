//! The control exchange (`WIR-15` to `WIR-20`): how a holder buys a pass, records a host and revokes.

use crate::{
    auth::{self, Refusal},
    dns,
    ledger::{Invoice, Pass},
    lnd::Invoices,
    net::Io,
    relay::{Relay, State, held},
    settings,
    timing::timing,
};
use serde_json::{Value, json};
use std::{net::IpAddr, sync::Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
            let pass = state.book.get(key).filter(|pass| pass.pending.is_some() || pass.began()).cloned();
            if pass.is_none() {
                if state.issuing.contains(key) {
                    return Ok(unavailable("payment-check-in-progress"));
                }
                if !buy || !open {
                    drop(state);
                    return Ok(self.offer());
                }
                let waiting = state.book.values().filter_map(|pass| pass.pending.as_ref());
                let waiting = waiting.filter(|quote| !state.unknown.contains(&quote.hash)).count();
                if state.issuing.len() + waiting >= self.limits.max_pending {
                    return Ok(unavailable("sales-paused"));
                }
                if !self.usage.purchase(visitor) {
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
                let Ok((hash, invoice)) = self.invoice_result(self.invoices.issue(sats).await) else {
                    return Ok(unavailable("invoice-unconfirmed"));
                };
                if !self.deliverable() {
                    return Ok(self.offer());
                }
                let mut state = held(&self.state);
                if !state.durable
                    || self.wrong_node()
                    || state.missing.contains(&hash)
                    || state.book.get(key).is_some_and(|pass| pass.revoked)
                {
                    return Err(());
                }
                let quote = Invoice {
                    operator: self.config.operator.clone(),
                    hash,
                    invoice,
                    sats,
                    length: self.config.length_secs,
                };
                self.commit(&mut state, key, Pass { pending: Some(quote), ..Pass::default() })?
            }
        };
        if let Some(invoice) = &pass.pending {
            if self.wrong_node() {
                return Ok(self.offer());
            }
            let Ok(updated) = self.settle(key, invoice).await else {
                return Ok(unavailable("payment-unavailable"));
            };
            pass = updated;
        }
        if let Some(quote) = &pass.pending {
            // A copy without the quote would make a relay that forgot this invoice.
            let copied = self.quote_copied(&quote.hash).await;
            {
                // Much can have happened while the copy was made.
                let state = held(&self.state);
                if !copied || !state.durable || self.wrong_node() || state.book.get(key) != Some(&pass) {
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
            let pass = state.book.get(key).filter(|p| state.durable && p.active(self.now())).ok_or(())?;
            if state.is_removed(key, host) {
                return Err(());
            }
            if state.blocked.contains(host) {
                return refuse(Refusal::Address);
            }
            if pass.hosts.contains(host) {
                return recorded;
            }
            if pass.hosts.len() >= timing().max_destinations {
                return Err(());
            }
        }
        let checked = async {
            let answers: Vec<_> = dns::resolve(self.machine.resolver, host, 1).await?;
            self.eligible(&held(&self.state), &answers).map(|_| answers)
        };
        let answers = match checked.await {
            Ok(answers) => answers,
            Err(refusal) => return refuse(refusal),
        };
        self.update(key, |pass, state| {
            // Either may have come while the name was looked up.
            if state.is_removed(key, host) || state.blocked.contains(host) || state.blocks(&answers) {
                return Err(());
            }
            let mut pass = pass.filter(|pass| pass.active(self.now())).ok_or(())?;
            pass.hosts.insert(host.to_owned());
            (pass.hosts.len() <= timing().max_destinations).then_some(pass).ok_or(())
        })?;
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
                self.revoke(&key)?;
                self.changes_copied().await.then(|| (200, json!({"status": "revoked"}))).ok_or(())
            }
            [_, "record", host] => self.record(&key, host).await,
            _ => Err(()),
        }
    }

    /// Answers a `POST /pass` whose request head, and perhaps more, has been read.
    async fn post(&self, stream: &mut impl Io, head: &[u8], visitor: IpAddr) -> Answer {
        let end = head.windows(4).position(|w| w == b"\r\n\r\n").ok_or(())? + 4;
        let headers = std::str::from_utf8(&head[..end]).map_err(|_| ())?;
        let length = only_field(headers, "content-length").ok_or(())?;
        if fields(headers, "transfer-encoding").next().is_some()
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
        stream.read_exact(&mut body[have..]).await.map_err(|_| ())?;
        self.action(&auth::event(&body).ok_or(())?, visitor).await
    }

    /// Whether a request names this relay as its host. Authorities compare as WHATWG serializes them
    /// (`WIR-4`): in lowercase and without the scheme's own port.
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
        let head = String::from_utf8_lossy(head);
        let ours = self.url.strip_prefix("wss://").and_then(|rest| rest.strip_suffix('/')).and_then(parts);
        let named = only_field(&head, "host").and_then(parts);
        ours.zip(named).is_some_and(|(ours, named)| ours.0.eq_ignore_ascii_case(named.0) && ours.1 == named.1)
    }

    /// Serves `/pass` for a request whose first line named it. One for another authority is not for this
    /// relay, whatever it asks (`WIR-16`).
    pub async fn http(&self, stream: &mut impl Io, head: &[u8], visitor: IpAddr) {
        let answer = if !self.addressed(head) {
            Err(())
        } else if head.starts_with(b"GET ") {
            Ok(self.published())
        } else {
            self.post(stream, head, visitor).await
        };
        let (code, body) = answer.unwrap_or((403, json!({"status": "refused"})));
        respond(stream, code, "Access-Control-Allow-Origin: *\r\n", &body).await;
    }
}

/// The values of a header, in a request's head or its beginning.
fn fields<'a>(head: &'a str, wanted: &'static str) -> impl Iterator<Item = &'a str> {
    let head = head.split("\r\n\r\n").next().unwrap_or_default();
    let fields = head.lines().filter_map(|line| line.split_once(':'));
    fields
        .filter(move |(name, _)| name.trim_end().eq_ignore_ascii_case(wanted))
        .map(|(_, value)| value.trim())
}

/// The value of a header that must stand there once.
fn only_field<'a>(head: &'a str, wanted: &'static str) -> Option<&'a str> {
    let mut found = fields(head, wanted);
    found.next().filter(|_| found.next().is_none())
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
