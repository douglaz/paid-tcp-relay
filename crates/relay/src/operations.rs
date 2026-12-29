//! What keeps a running relay sound: its certificate, the copies of its ledger, and the readiness it
//! reports on a loopback address.

use crate::{
    admin,
    config::{Tls, mounted_secret},
    control::respond,
    dns,
    ledger::{self, Edit, Pass, Tidied},
    lnd::{InvoiceError, Invoices},
    log,
    net::{self, provider},
    policy::Inventory,
    relay::{NodeState, Relay, held},
    timing::Limits,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener},
    sync::{OwnedMutexGuard, watch},
    time::{Instant, MissedTickBehavior, interval, sleep, timeout, timeout_at},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    },
};

struct Certificate {
    acceptor: TlsAcceptor,
    fingerprint: [u8; 32],
    until: u64,
}

/// The relay's certificate, read again now and then. A new pair replaces the old one only once it is
/// found usable for the relay's own name.
pub struct RotatingTls {
    files: Tls,
    name: ServerName<'static>,
    verifier: Arc<WebPkiServerVerifier>,
    certificate: Mutex<Certificate>,
}

fn bounded(mut input: impl Read) -> Result<Vec<u8>, ()> {
    let mut nonempty = Vec::new();
    input.by_ref().take(65537).read_to_end(&mut nonempty).map_err(|_| ())?;
    (1..=65536).contains(&nonempty.len()).then_some(nonempty).ok_or(())
}

fn pair_paths(files: &Tls) -> std::io::Result<Tls> {
    let Some(parent) = files.cert.parent().filter(|p| Some(*p) == files.key.parent()) else {
        return Ok(files.clone());
    };
    let parent = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    let dir = parent.canonicalize()?;
    let (cert, key) = (files.cert.file_name(), files.key.file_name());
    let (Some(cert), Some(key)) = (cert, key) else {
        return Ok(files.clone());
    };
    let (cert_link, key_link) = (dir.join(cert), dir.join(key));
    let projected = |file: &Path, name: &std::ffi::OsStr| {
        std::fs::read_link(file).is_ok_and(|target| target == Path::new("..data").join(name))
    };
    let dir = match (projected(&cert_link, cert), projected(&key_link, key)) {
        // Kubernetes flips this symlink once, then can unlink the previous directory.
        // If either open loses that race, the candidate is discarded on this poll.
        (true, true) => dir.join(std::fs::read_link(dir.join("..data"))?),
        (false, false) => dir,
        _ => return Err(std::io::ErrorKind::InvalidData.into()),
    };
    Ok(Tls { cert: dir.join(cert), key: dir.join(key) })
}

impl Certificate {
    fn read(
        files: &Tls,
        name: &ServerName<'_>,
        verifier: &WebPkiServerVerifier,
        previous: Option<[u8; 32]>,
    ) -> Result<Option<Self>, ()> {
        let files = pair_paths(files).map_err(|_| ())?;
        let pem = bounded(File::open(&files.cert).map_err(|_| ())?)?;
        let key = bounded(mounted_secret(&files.key).map_err(|_| ())?)?;
        let mut digest = Sha256::new();
        digest.update(Sha256::digest(&pem));
        digest.update(Sha256::digest(&key));
        let fingerprint = digest.finalize().into();
        if previous == Some(fingerprint) {
            return Ok(None);
        }
        let chain = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>().map_err(|_| ())?;
        let (leaf, intermediates) = chain.split_first().ok_or(())?;
        let now = UnixTime::now();
        let parsed_now = i64::try_from(now.as_secs()).map_err(|_| ())?;
        let mut until = u64::MAX;
        for cert in &chain {
            let (remainder, parsed) = x509_parser::parse_x509_certificate(cert).map_err(|_| ())?;
            let validity = parsed.validity();
            if !remainder.is_empty()
                || !validity
                    .is_valid_at(x509_parser::time::ASN1Time::from_timestamp(parsed_now).map_err(|_| ())?)
            {
                return Err(());
            }
            until = until.min(u64::try_from(validity.not_after.timestamp()).map_err(|_| ())?);
        }
        verifier.verify_server_cert(leaf, intermediates, name, &[], now).map_err(|_| ())?;
        let key = PrivateKeyDer::from_pem_slice(&key).map_err(|_| ())?;
        let acceptor = net::acceptor(chain, key).map_err(|_| ())?;
        Ok(Some(Self { acceptor, fingerprint, until }))
    }
}

impl RotatingTls {
    /// `trust` is the PEM bundle the certificate must chain to, in place of the system's.
    pub fn new(files: &Tls, url: &str, trust: Option<&Path>) -> Result<Self, String> {
        let bad_pair = "tls_cert and tls_key are not a current certificate chain for url and its key";
        let uri = url.parse::<http::Uri>().map_err(|_| bad_pair)?;
        let host = uri.host().ok_or(bad_pair)?.to_owned();
        let name = ServerName::try_from(host).map_err(|_| bad_pair)?;
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(net::roots(trust)?), provider())
            .build()
            .map_err(|_| bad_pair)?;
        let certificate =
            Certificate::read(files, &name, &verifier, None).map_err(|_| bad_pair)?.ok_or(bad_pair)?;
        Ok(Self { files: files.clone(), name, verifier, certificate: Mutex::new(certificate) })
    }

    /// Reads the files on another thread. Until a new pair is found usable, the old one serves.
    async fn reload(&self) -> bool {
        let (files, name, verifier) = (self.files.clone(), self.name.clone(), self.verifier.clone());
        let previous = held(&self.certificate).fingerprint;
        let read = move || Certificate::read(&files, &name, &verifier, Some(previous));
        match tokio::task::spawn_blocking(read).await.unwrap_or(Err(())) {
            Ok(Some(new)) => {
                *held(&self.certificate) = new;
                true
            }
            Ok(None) => true,
            Err(()) => false,
        }
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        held(&self.certificate).acceptor.clone()
    }

    fn valid(&self, now: u64) -> bool {
        held(&self.certificate).until > now
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InventoryStatus {
    Current,
    Expiring,
    Expired,
    Invalid,
    /// The file has not been read for `inventory_age`.
    Unread,
}
impl InventoryStatus {
    fn of(inventory: Result<Arc<Inventory>, Self>, now: u64, warning: Duration) -> Self {
        match inventory {
            Err(status) => status,
            Ok(inventory) if inventory.valid_until <= now => Self::Expired,
            Ok(inventory) if inventory.valid_until - now <= warning.as_secs() => Self::Expiring,
            Ok(_) => Self::Current,
        }
    }

    fn message(self, warning: Duration) -> String {
        match self {
            Self::Current => "current".into(),
            Self::Expiring => format!("expires within {} days", warning.as_secs().div_ceil(86400)),
            Self::Expired => "expired".into(),
            Self::Invalid => "invalid".into(),
            Self::Unread => "cannot be read in time".into(),
        }
    }
}

/// The last inventory that was read, if any was.
#[derive(Clone, Default)]
pub struct LastInventory(Arc<Mutex<Option<ReadInventory>>>, Arc<tokio::sync::Mutex<()>>);

/// When the read began, and what came of it.
type ReadInventory = (Instant, Option<Arc<Inventory>>);

impl LastInventory {
    /// `at` is when the read began, because what it returns can be from then.
    pub fn keep(&self, at: Instant, read: Result<Inventory, ()>) {
        *held(&self.0) = Some((at, read.ok().map(Arc::new)));
    }
}

#[derive(Default)]
pub struct Operations {
    tls_reload_failed: AtomicBool,
    backup_status: watch::Sender<Option<bool>>,
    newest_status: watch::Sender<Option<bool>>,
    resolver_status: watch::Sender<Option<bool>>,
    pub inventory: LastInventory,
    copied: Arc<Mutex<Copied>>,
    /// Held by whoever writes `newest.json`.
    pub newest_turn: Arc<tokio::sync::Mutex<()>>,
}

/// What `newest.json` holds.
#[derive(Default)]
struct Copied {
    /// The number of its last change; 0 until this process has written it.
    number: u64,
    /// The payment hashes of its open quotes.
    quotes: BTreeSet<String>,
}

/// What one round through the old records leaves for the next.
#[derive(Default)]
pub struct Round {
    /// The payment hashes of which the node did not say that they ended unpaid. It is not asked again.
    kept: BTreeSet<String>,
}

impl Operations {
    pub fn copied_since_start(&self) -> bool {
        held(&self.copied).number > 0
    }

    /// Keeps whether the last reload of the certificate failed, and tells whether that is news.
    fn fails_now(&self, failed: bool) -> bool {
        !self.tls_reload_failed.swap(failed, Relaxed) && failed
    }
}

const READINESS_HEAD_LIMIT: usize = 1024;

/// Asks a running relay how it is, for a service manager.
pub async fn probe(listen: SocketAddr, check: &str, limits: &Limits) -> Result<(), String> {
    let route = match check {
        "live" => "healthz",
        "ready" => "readyz",
        _ => return Err("--probe must be live or ready".into()),
    };
    let request = format!("GET /{route} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let exchange = async {
        let mut stream = TcpStream::connect(listen).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut reply = String::new();
        stream.take(2048).read_to_string(&mut reply).await?;
        Ok::<_, std::io::Error>(reply)
    };
    let failed = "the relay does not answer on readiness_listen";
    let reply = timeout(limits.handshake_timeout, exchange).await.map_err(|_| failed)?.map_err(|_| failed)?;
    let (head, body) = reply.split_once("\r\n\r\n").ok_or(failed)?;
    let status: Value = serde_json::from_str(body).map_err(|_| failed)?;
    println!("{status}");
    head.starts_with("HTTP/1.1 200 ").then_some(()).ok_or("the relay is not ready".into())
}

impl<B: Invoices> Relay<B> {
    pub fn local_listeners(&self) -> Result<(TcpListener, UnixListener), String> {
        let tcp = std::net::TcpListener::bind(self.config.readiness_listen)
            .and_then(|listener| {
                listener.set_nonblocking(true)?;
                TcpListener::from_std(listener)
            })
            .map_err(|e| format!("readiness_listen cannot be bound ({e})"))?;
        Ok((tcp, admin::listener(&self.config.state_dir)?))
    }

    /// The last inventory that was read, unless that is too long ago. This reads nothing, so that a volume that hangs
    /// holds up nobody.
    pub fn inventory(&self) -> Result<Arc<Inventory>, InventoryStatus> {
        match &*held(&self.operations.inventory.0) {
            Some((at, read)) if at.elapsed() < self.limits.inventory_age() => {
                read.clone().ok_or(InventoryStatus::Invalid)
            }
            _ => Err(InventoryStatus::Unread),
        }
    }

    /// Reads the inventory on another thread, or waits for a read that began after this was called. There is one
    /// at a time, and it goes on when nobody waits for it any more, so a volume that hangs holds one thread.
    pub async fn read_inventory(&self) {
        let (asked, last) = (Instant::now(), self.operations.inventory.clone());
        let turn = last.1.clone().lock_owned().await;
        if held(&last.0).as_ref().is_some_and(|(at, _)| *at > asked) {
            return;
        }
        let path = self.config.inventory_file.clone();
        let read = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let at = Instant::now();
            last.keep(at, Inventory::load(&path));
        });
        let _ = read.await;
    }

    fn inventory_status(&self) -> InventoryStatus {
        InventoryStatus::of(self.inventory(), self.now(), self.limits.inventory_warning)
    }

    pub fn health_details(&self, tls: &RotatingTls) -> (u16, Value) {
        let inventory = self.inventory_status();
        let (durable, ledger_mismatch, no_invoices, missing, unanswered, unreadable, wait) = {
            let state = held(&self.state);
            let missing = state.records.missing.union(&state.unknown).count();
            (
                state.durable,
                state.ledger_mismatch,
                state.no_invoices,
                missing,
                state.unanswered(),
                state.unreadable.len(),
                state.pace.waits(),
            )
        };
        let node = match *self.node.borrow() {
            NodeState::WrongNode => "wrong node",
            _ if no_invoices => "makes no invoices",
            NodeState::Checking => "checking",
            NodeState::Unavailable => "unavailable",
            NodeState::Ready => "verified",
        };
        let interfaces = (self.machine.interfaces)().is_some();
        let tls_valid = tls.valid(self.now());
        let ready = durable
            && tls_valid
            && interfaces
            && matches!(inventory, InventoryStatus::Current | InventoryStatus::Expiring);
        let copies = [&self.operations.backup_status, &self.operations.newest_status].map(|s| *s.borrow());
        let copies = match copies {
            _ if copies.contains(&Some(false)) => "failed",
            [Some(true), Some(true)] => "ok",
            _ => "pending",
        };
        let sales = match (self.config.sales_enabled, self.sales_open()) {
            (false, _) => "off",
            (_, true) => "open",
            _ if !self.vacancy(&held(&self.state)) => "full",
            _ => "paused",
        };
        let tls = match (tls_valid, self.operations.tls_reload_failed.load(Relaxed)) {
            (false, _) => "expired",
            (_, true) => "retained previous pair",
            _ => "ok",
        };
        let details = json!({
            "ready": ready,
            "ledger": match (durable, ledger_mismatch, self.overdue()) {
                (_, true, _) => "differs from disk",
                (false, _, _) => "unavailable",
                (_, _, true) => "slow",
                _ => "ok",
            },
            "copies": copies,
            "dials": match wait {
                Duration::ZERO => "ok".into(),
                // Rounded up, so that a dial at that second is not refused for this.
                _ => format!("waiting until {}", self.now() + wait.as_secs() + 2),
            },
            "inventory": inventory.message(self.limits.inventory_warning),
            "interfaces": if interfaces { "ok" } else { "unavailable" },
            "resolver": match *self.operations.resolver_status.borrow() {
                Some(true) => "ok",
                Some(false) => "unavailable",
                None => "pending",
            },
            "lnd": node,
            "missing_invoices": missing,
            "unanswered_quotes": unanswered,
            "unreadable_quotes": unreadable,
            "sales": sales,
            "tls": tls,
        });
        (if ready { 200 } else { 503 }, details)
    }

    pub async fn recover_ledger(&self) {
        let mut tick = interval(self.limits.maintenance_poll);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            self.recover_ledger_once().await;
        }
    }

    pub async fn readiness(&self, listener: TcpListener, tls: &RotatingTls) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                sleep(Duration::from_millis(100)).await;
                continue;
            };
            let _ = timeout(self.limits.handshake_timeout, async {
                let mut request = [0; READINESS_HEAD_LIMIT];
                let mut len = 0;
                while !request[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut request[len..]).await {
                        Ok(n) if n > 0 => len += n,
                        _ => return,
                    }
                }
                let (code, body) = if request[..len].starts_with(b"GET /readyz HTTP/1.1\r\n") {
                    self.health_details(tls)
                } else if request[..len].starts_with(b"GET /healthz HTTP/1.1\r\n") {
                    (200, json!({"alive": true}))
                } else {
                    (404, json!({}))
                };
                respond(&mut stream, code, "", &body).await;
            })
            .await;
        }
    }

    /// Asks the resolver now and then. A name that is needed is asked for all the same.
    pub async fn watch_resolver(&self) {
        let mut tick = interval(self.limits.resolver_poll);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let answers = dns::answers(self.machine.resolver).await;
            self.operations.resolver_status.send_replace(Some(answers));
        }
    }

    /// Reads again what the operator may have replaced. Each file has a round of its own, so that one on a volume that
    /// hangs holds up neither the other nor the report about it.
    pub async fn refresh(&self, tls: &RotatingTls) {
        let round = || {
            let mut tick = interval(self.limits.maintenance_poll);
            tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
            tick
        };
        let inventory = async {
            let mut tick = round();
            loop {
                tick.tick().await;
                self.read_inventory().await;
            }
        };
        let certificate = async {
            let mut tick = round();
            loop {
                tick.tick().await;
                if self.operations.fails_now(!tls.reload().await) {
                    log(format_args!(
                        "tls_cert and tls_key cannot be used as they are now: the last usable pair stays"
                    ));
                }
            }
        };
        let report = async {
            let (mut tick, mut last) = (round(), InventoryStatus::Current);
            loop {
                tick.tick().await;
                held(&self.state).pace.prune(Instant::now());
                let status = self.inventory_status();
                if status != last && status != InventoryStatus::Current {
                    let message = status.message(self.limits.inventory_warning);
                    log(format_args!("destination inventory {message}"));
                }
                last = status;
            }
        };
        tokio::join!(inventory, certificate, report);
    }

    /// Whether `newest.json` holds a quote. If it does not, this writes it and waits a little.
    pub async fn quote_copied(&self, hash: &str) -> bool {
        self.copied(|copied| copied.quotes.contains(hash), Instant::now() + self.limits.copy_timeout).await
    }

    /// The same for every change up to now.
    pub async fn changes_copied(&self) -> bool {
        self.last_change_copied(Instant::now() + self.limits.copy_timeout).await
    }

    /// The same, with a wait until then.
    pub async fn last_change_copied(&self, until: Instant) -> bool {
        let number = held(&self.state).number();
        self.copied(|copied| copied.number >= number, until).await
    }

    async fn copied(&self, enough: impl Fn(&Copied) -> bool, until: Instant) -> bool {
        let copied = || enough(&held(&self.operations.copied));
        copied() || {
            let _ = timeout_at(until, self.write_newest(&enough)).await;
            copied()
        }
    }

    /// Writes the state as it is now to `newest.json`, unless somebody did while this waited to and that is
    /// `enough`.
    async fn write_newest(&self, enough: impl Fn(&Copied) -> bool) -> bool {
        let turn = self.operations.newest_turn.clone().lock_owned().await;
        enough(&held(&self.operations.copied)) || self.put_newest(turn, |_| ()).await.is_ok()
    }

    /// Writes the state as it is now, but for `changes`, to `newest.json`. That goes on when nobody waits for it
    /// any more. The next one waits for its end, so that an older state never replaces a newer one.
    async fn put_newest(
        &self,
        turn: OwnedMutexGuard<()>,
        changes: impl FnOnce(&mut ledger::Records) + Send + 'static,
    ) -> Result<OwnedMutexGuard<()>, ()> {
        let (starts, mut records) = self.numbered().await?;
        let (dir, copied) = (self.config.backup_dir.clone(), self.operations.copied.clone());
        let written = tokio::task::spawn_blocking(move || {
            changes(&mut records);
            let newest = ledger::Newest::new(starts, records);
            newest.write(&dir)?;
            let number = newest.starts.last().map_or(0, |start| start.number);
            let quotes = newest.passes.values().filter_map(|pass| pass.pending.as_ref());
            let quotes = quotes.map(|quote| quote.hash.clone()).collect();
            *held(&copied) = Copied { number, quotes };
            Ok(turn)
        });
        written.await.map_err(|_| ())?
    }

    /// Looks through the old records now and then, and lets go what nobody needs any more.
    pub async fn tidy(&self) {
        let mut tick = interval(self.limits.tidy_interval);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut round = Round::default();
        loop {
            tick.tick().await;
            // What fails is tried in the next round.
            let _ = self.tidy_once(&mut round).await;
        }
    }

    pub async fn tidy_once(&self, round: &mut Round) -> Result<(), ()> {
        let records = held(&self.state).records.clone();
        let mut old = Vec::new();
        // The row of a key that never had a pass and whose invoice the node says has ended unpaid.
        for (key, pass) in records.passes.iter() {
            let Some(hash) = pass.bound_invoice.as_ref().filter(|_| pass.pending.is_none() && !pass.began())
            else {
                continue;
            };
            // Whoever paid an invoice that the node has lost is known by this row alone.
            if records.missing.contains(hash) || round.kept.contains(hash) {
                continue;
            }
            match async { self.asking().await?.ended(hash).await }.await {
                Ok(true) => old.push(Tidied { key: key.clone(), was: pass.clone(), left: None }),
                Ok(false) | Err(InvoiceError::Missing | InvoiceError::Invalid) => {
                    round.kept.insert(hash.clone());
                }
                error => {
                    let _ = self.invoice_result(error);
                    break;
                }
            }
        }
        // One row stays, because a file without any looks like a lost one.
        old.truncate(records.passes.len() - 1.min(records.passes.len()));
        let forgotten = !old.is_empty();

        // The destinations of a pass that ended a while ago. They do not come back, but a pass goes on when a clock
        // that was wrong is set right. So the newest block has to be that late, too.
        let kept_for = self.limits.ended_hosts.as_secs();
        let over = |pass: &Pass, now: u64| {
            !pass.hosts.is_empty() && pass.began() && pass.expires.saturating_add(kept_for) <= now
        };
        if records.passes.values().any(|pass| over(pass, self.now())) {
            let block = self.newest_block().await.unwrap_or(0);
            // The clock may have been set right while the node answered.
            let now = self.now().min(block);
            for (key, pass) in records.passes.iter().filter(|(_, pass)| over(pass, now)) {
                let left = Some(Pass { hosts: BTreeSet::new(), ..pass.clone() });
                old.push(Tidied { key: key.clone(), was: pass.clone(), left });
            }
        }
        if old.is_empty() {
            return Ok(());
        }
        let old = Arc::new(old);
        // `newest.json` lets a row go first, so that the state never lacks one that the copy has. The write of the
        // state keeps the turn to its end, however long that takes, so that no copy puts the row back before.
        let mut turn = self.operations.newest_turn.clone().lock_owned().await;
        if forgotten {
            let old = old.clone();
            turn = self.put_newest(turn, move |records| records.tidy(&old)).await?;
        }
        self.store(&self.writer().await?.after(turn), Edit::Tidy(old)).await
    }

    /// Keeps `newest.json` at the last change. What fails is tried again.
    pub async fn follow_changes(&self) {
        let mut changes = held(&self.state).changes.subscribe();
        loop {
            changes.borrow_and_update();
            let ok = timeout(self.limits.copy_timeout, self.write_newest(|_| false)).await == Ok(true);
            self.operations.newest_status.send_replace(Some(ok));
            tokio::select! {
                _ = changes.changed() => {}
                _ = sleep(self.limits.maintenance_poll), if !ok => {}
            }
        }
    }

    /// Adds a numbered copy, and the one of today if there is none yet.
    pub async fn copy(&self) -> Result<(), ()> {
        let numbered = timeout(self.limits.ledger_timeout, self.numbered()).await.map_err(|_| ()).flatten();
        let records = {
            let state = held(&self.state);
            state.durable.then(|| state.records.clone())
        };
        let (dir, now) = (self.config.backup_dir.clone(), self.now());
        let (keep, days) = (self.limits.backup_keep, self.limits.backup_days);
        let copied = tokio::task::spawn_blocking(move || {
            ledger::private_dir(&dir)?;
            let ledger::Records { passes, blocked, removed, .. } = records.ok_or(())?;
            ledger::copy(&dir, &ledger::Snapshot { passes, blocked }, &removed, keep)?;
            let (starts, records) = numbered?;
            ledger::Newest::new(starts, records).write_daily(&dir, now, days)
        });
        copied.await.map_err(|_| ())?
    }

    pub async fn backup(&self) {
        let mut tick = interval(self.limits.backup_interval);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let ok = self.copy().await.is_ok();
            self.operations.backup_status.send_replace(Some(ok));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admin::Admin,
        testing::{Dir, INVOICE_LIFETIME, Lab, NOW, Node, Signer, VISITOR, write_private},
    };
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    use std::os::unix::fs::symlink;

    #[tokio::test]
    async fn ledger_recovery_checks_the_volume_and_keeps_a_difference_unready() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let tls = RotatingTls::new(&lab.config.tls, &relay.url, Some(&lab.world.trust)).unwrap();
        let health = || relay.health_details(&tls);
        relay.reconcile_once().await.unwrap();
        // A file replacement may be visible even though the directory sync failed.
        let writer = relay.writer().await.unwrap();
        held(&relay.state).durable = false;
        relay.recover_ledger_once().await;
        assert_eq!(health().0, 503);
        drop(writer);

        let probe = lab.state("passes.json.new");
        std::fs::create_dir(&probe).unwrap();
        relay.recover_ledger_once().await;
        assert_eq!(health().1["sales"], "paused");
        std::fs::remove_dir(probe).unwrap();
        // A removal can be on the disk while the pass in memory still lists the host.
        let key = Signer::new(1).public();
        {
            let records = &mut held(&relay.state).records;
            Arc::make_mut(&mut records.passes).insert(key.clone(), crate::testing::pass(&["a.example"]));
            Arc::make_mut(&mut records.removed).insert(key.clone(), ["a.example".to_owned()].into());
            records.store(&lab.config.paid.state_dir).unwrap();
        }
        relay.recover_ledger_once().await;
        assert_eq!((health().0, health().1["sales"].clone()), (200, json!("open")));
        assert!(held(&relay.state).records.passes[&key].hosts.is_empty());

        held(&relay.state).durable = false;
        write_private(&lab.state("blocked.json"), b"[\"1.1.1.1\"]");
        relay.recover_ledger_once().await;
        assert_eq!(health().1["ledger"], "differs from disk");
        std::fs::remove_file(lab.state("blocked.json")).unwrap();
        relay.recover_ledger_once().await;
        assert_eq!((health().0, health().1["sales"].clone()), (503, json!("paused")));
    }

    /// A directory as Kubernetes projects one: the files lead through one link that is switched at once.
    struct Projected {
        dir: Dir,
        issuer: CertifiedIssuer<'static, KeyPair>,
    }

    impl Projected {
        fn publish(&self, version: &str, cert: &str, key: &KeyPair) {
            let dir = self.dir.folder(version);
            std::fs::write(dir.join("cert"), cert).unwrap();
            write_private(&dir.join("key"), key.serialize_pem());
            let next = self.dir.0.join("..next");
            symlink(version, &next).unwrap();
            std::fs::rename(next, self.dir.0.join("..data")).unwrap();
        }

        /// A certificate for the relay without the one that signed it, and its key.
        fn pair(&self) -> (String, KeyPair) {
            let key = KeyPair::generate().unwrap();
            let params = CertificateParams::new(vec!["relay.example".into()]).unwrap();
            (params.signed_by(&key, &self.issuer).unwrap().pem(), key)
        }
    }

    #[tokio::test]
    async fn a_new_pair_replaces_the_old_one_only_when_it_is_whole() {
        let params = |name: &str| {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
        };
        let root = CertifiedIssuer::self_signed(params("root"), KeyPair::generate().unwrap()).unwrap();
        let issuer =
            CertifiedIssuer::signed_by(params("between"), KeyPair::generate().unwrap(), &root).unwrap();
        let store = Projected { dir: Dir::new(), issuer };
        let path = |name: &str| store.dir.0.join(name);
        std::fs::write(path("root.pem"), root.pem()).unwrap();
        for name in ["cert", "key"] {
            symlink(format!("..data/{name}"), path(name)).unwrap();
        }
        let files = Tls { cert: path("cert"), key: path("key") };
        let (first, second) = (store.pair(), store.pair());
        let whole = |leaf: &str| leaf.to_owned() + &store.issuer.pem();
        store.publish("1", &whole(&first.0), &first.1);
        let open = |url| RotatingTls::new(&files, url, Some(&path("root.pem")));
        assert!(open("wss://other.example/").is_err());
        let tls = open("wss://relay.example/").unwrap();
        let print = || held(&tls.certificate).fingerprint;
        let original = print();
        // Another key than the certificate's, and a chain with a gap.
        store.publish("2", &whole(&second.0), &first.1);
        assert!(!tls.reload().await && print() == original);
        store.publish("3", &second.0, &second.1);
        assert!(!tls.reload().await && print() == original);
        store.publish("4", &whole(&second.0), &second.1);
        assert!(tls.reload().await && print() != original);
    }

    #[tokio::test]
    async fn readiness_tells_what_is_wrong_and_only_the_essential_makes_it_fail() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let tls = RotatingTls::new(&lab.config.tls, &lab.config.url, Some(&lab.world.trust)).unwrap();
        let health = || relay.health_details(&tls);
        relay.reconcile_once().await.unwrap();
        let (code, report) = health();
        assert_eq!((code, &report["sales"], &report["copies"]), (200, &json!("open"), &json!("pending")));
        // Both kinds of copies count.
        let settled = async |status: &watch::Sender<Option<bool>>, wanted: bool| {
            status.subscribe().wait_for(|status| *status == Some(wanted)).await.unwrap();
        };
        let (kept, newest) = (&relay.operations.backup_status, &relay.operations.newest_status);
        tokio::select! { _ = relay.backup() => {}, _ = settled(kept, true) => {} }
        assert_eq!(health().1["copies"], "pending");
        tokio::select! { _ = relay.follow_changes() => {}, _ = settled(newest, true) => {} }
        assert_eq!(health().1["copies"], "ok");
        let blocker = lab.config.paid.backup_dir.join("newest.json.new");
        std::fs::create_dir(&blocker).unwrap();
        tokio::select! { _ = relay.follow_changes() => {}, _ = settled(newest, false) => {} }
        assert_eq!(health().1["copies"], "failed");
        std::fs::remove_dir(blocker).unwrap();

        let hash = "cd".repeat(32);
        Arc::make_mut(&mut held(&relay.state).records.missing).insert(hash.clone());
        held(&relay.state).unknown.extend([hash.clone(), "ab".repeat(32)]);
        relay.invoice_result::<()>(Err(InvoiceError::Unavailable)).unwrap_err();
        // The copies cannot be made while others can read the directory.
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&lab.config.paid.backup_dir, open).unwrap();
        lab.inventory(NOW + 86400);
        relay.read_inventory().await;
        tokio::select! { _ = relay.backup() => {}, _ = settled(kept, false) => {} }
        let (code, report) = health();
        let wanted = json!({
            "ready": true, "ledger": "ok", "copies": "failed", "inventory": "expires within 14 days",
            "interfaces": "ok", "resolver": "pending", "lnd": "unavailable", "missing_invoices": 2,
            "dials": "ok", "unanswered_quotes": 0, "unreadable_quotes": 0, "sales": "paused", "tls": "ok",
        });
        assert_eq!((code, &report), (200, &wanted));

        lab.inventory(NOW);
        relay.read_inventory().await;
        assert_eq!((health().0, &health().1["inventory"]), (503, &json!("expired")));
        lab.inventory(NOW + 86400);
        relay.read_inventory().await;
        assert_eq!(health().0, 200);
        *lab.world.interfaces.lock().unwrap() = None;
        assert_eq!((health().0, &health().1["interfaces"]), (503, &json!("unavailable")));
    }

    #[tokio::test]
    async fn readiness_shows_whether_the_resolver_answers_and_does_not_depend_on_it() {
        use crate::testing::{Name, resolver};
        for (answer, wanted) in [
            (Name::Has(vec![]), "ok"),
            (Name::Fails(hickory_proto::op::ResponseCode::ServFail), "unavailable"),
            (Name::Bogus, "unavailable"),
        ] {
            let mut lab = Lab::new();
            lab.world.resolver = resolver(&[("", answer)]).await;
            let relay = lab.relay(Node::default());
            let tls = RotatingTls::new(&lab.config.tls, &lab.config.url, Some(&lab.world.trust)).unwrap();
            let mut status = relay.operations.resolver_status.subscribe();
            tokio::select! { _ = relay.watch_resolver() => {}, _ = status.changed() => {} }
            let (code, report) = relay.health_details(&tls);
            assert_eq!((code, &report["resolver"]), (200, &json!(wanted)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn after_a_start_with_a_ledger_the_report_says_until_when_dials_wait() {
        let lab = Lab::new();
        let tls = RotatingTls::new(&lab.config.tls, &lab.config.url, Some(&lab.world.trust)).unwrap();
        drop(lab.relay(Node::default()));
        let relay = lab.relay(Node::default());
        let window = crate::timing::timing().window;
        let (code, report) = relay.health_details(&tls);
        let (_, until) = report["dials"].as_str().unwrap().split_once("waiting until ").unwrap();
        let late = until.parse::<u64>().unwrap() - (NOW + window.as_secs());
        assert!(code == 200 && (1..=2).contains(&late), "{report}");
        tokio::time::advance(window).await;
        assert_eq!(relay.health_details(&tls).1["dials"], "ok");
    }

    #[test]
    fn a_failed_reload_is_news_once() {
        let operations = Operations::default();
        let news = [false, true, true, false, true].map(|failed| operations.fails_now(failed));
        assert_eq!(news, [false, true, false, false, true]);
    }

    #[tokio::test]
    async fn a_node_that_makes_no_invoices_shows_and_pauses_the_sales() {
        let lab = Lab::new();
        let tls = RotatingTls::new(&lab.config.tls, &lab.config.url, Some(&lab.world.trust)).unwrap();
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        let shown = || {
            let (code, report) = relay.health_details(&tls);
            (code, ["lnd", "sales"].map(|name| report[name].as_str().unwrap().to_owned()))
        };
        let buy = async || relay.purchase(&Signer::new(1).public(), true, VISITOR).await.unwrap();
        relay.invoices.failing.store(true, Relaxed);
        for _ in 0..2 {
            assert_eq!(buy().await.1["reason"], "invoice-unconfirmed");
            assert_eq!(buy().await.1["reason"], "sales-paused");
            assert_eq!(shown(), (200, ["makes no invoices", "paused"].map(str::to_owned)));
            // The next round of questions lets somebody try again.
            relay.reconcile_once().await.unwrap();
            assert_eq!(shown().1, ["makes no invoices", "open"]);
        }
        relay.invoices.failing.store(false, Relaxed);
        assert_eq!(buy().await.0, 402);
        assert_eq!(shown().1, ["verified", "open"]);
    }

    #[tokio::test]
    async fn an_open_quote_counts_until_the_node_was_clear_about_it() {
        let lab = Lab::new();
        let tls = RotatingTls::new(&lab.config.tls, &lab.config.url, Some(&lab.world.trust)).unwrap();
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        for n in [1, 2] {
            let answer = relay.purchase(&Signer::new(n).public(), true, VISITOR).await.unwrap();
            assert_eq!(answer.0, 402);
        }
        drop(relay);
        let relay = lab.relay(Node::default());
        let counts = || {
            let report = relay.health_details(&tls).1;
            ["unanswered_quotes", "missing_invoices", "unreadable_quotes"]
                .map(|name| report[name].as_u64().unwrap())
        };
        assert_eq!(counts(), [2, 0, 0]);
        // The sweep ends and the node is verified, whatever it says about a single quote.
        for (answer, missing, unreadable) in [
            (Err(InvoiceError::Invalid), 0, 2),
            (Ok(Some(NOW + 86400)), 0, 0),
            (Err(InvoiceError::Missing), 2, 0),
        ] {
            relay.invoices.answers(answer);
            relay.reconcile_once().await.unwrap();
            assert_eq!(relay.health_details(&tls).1["lnd"], "verified");
            assert_eq!(counts(), [2, missing, unreadable], "{answer:?}");
        }
        // The operator decides one, which stays on record for good, and the node knows the other again.
        lab.world.now.fetch_add(INVOICE_LIFETIME + 1, Relaxed);
        relay.administer(Admin::Settle { hash: format!("{:064x}", 1), paid_at: None }).await.unwrap();
        assert_eq!(counts(), [1, 2, 0]);
        relay.invoices.answers(Ok(None));
        relay.reconcile_once().await.unwrap();
        assert_eq!(counts(), [0, 1, 0]);
        relay.invoices.answers(Err(InvoiceError::Invalid));
        relay.reconcile_once().await.unwrap();
        assert_eq!(counts(), [0, 1, 1]);
        // A node that forgets the invoice after that takes its word back.
        relay.invoices.answers(Err(InvoiceError::Missing));
        relay.reconcile_once().await.unwrap();
        assert_eq!(counts(), [1, 2, 0]);
    }
}
