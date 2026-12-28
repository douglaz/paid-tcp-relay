//! The operator's commands to the running relay, over a socket in the state directory. Each is
//! acknowledged only once the relay has it in its own state (`PAS-10`).

use crate::{
    auth::public_key,
    bolt11::payable_until,
    config::Config,
    ledger::{Edit, Invoice, NO_BLOCK, Pass},
    lnd::{InvoiceError, Invoices},
    policy::canonical,
    relay::{Relay, State, Writer, held},
    timing::Limits,
};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::HashMap,
    fs::{self, Permissions},
    io::{BufRead, IsTerminal, Read},
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

const SOCKET: &str = "admin.sock";
const REQUEST_MAX: u64 = 1024;
const REPLY_MAX: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Admin {
    /// The passes that hold a host.
    Find(String),
    /// Retires a pass (`PAS-9`).
    Revoke(String),
    /// Gives a key a pass until a Unix time (`PAS-6`), for an invoice that was paid and whose record was lost.
    Give { pass: String, hash: String, until: u64 },
    /// Refuses a host or an address to every pass.
    Block(String),
    /// Takes that back.
    Unblock(String),
    /// Takes a host off one pass, and ends its tunnels there.
    Remove { pass: String, host: String },
    /// Lets that pass record the host again.
    Allow { pass: String, host: String },
    /// The quotes whose invoice the node has no record of.
    Unknown,
    /// The quotes about which the relay could make nothing of the node's last answer.
    Unreadable,
    /// Ends a quote of either list as paid at a Unix time, or one of the first as never paid (`PAS-11`).
    Settle { hash: String, paid_at: Option<u64> },
}

/// Why a command failed, as the exit code of `admin` tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Why {
    /// What was asked for is not understood.
    Input = 2,
    UnknownKey = 3,
    UnknownDestination = 4,
    OpenQuote = 5,
    /// No relay answers.
    Unreachable = 6,
    /// The change is not stored, or nobody knows whether it is.
    Unstored = 7,
    /// The change is in force, but `newest.json` does not hold it yet.
    Uncopied = 8,
    /// The relay's records speak against it.
    Refused = 9,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failed {
    pub why: Why,
    pub message: String,
}

fn failed(why: Why, message: impl Into<String>) -> Failed {
    Failed { why, message: message.into() }
}

type Reply = Result<Vec<String>, Failed>;

const NO_DESTINATION: &str = "that is no destination as passes record one";
const FAILED: &str = "the change could not be stored";
const SLOW: &str = "the change is not stored yet, because the state volume is slow, and may still take effect: \
                    repeat the command";
const UNCOPIED: &str = "the change is in force, but newest.json does not hold it yet, so a restore could undo it: \
                        repeat the command";
const KNOWN: &str = "nothing was settled: the node would have to say just now that it does not know that invoice or, \
                     for settle-paid, that it is settled for its full price";

/// One exchange on the socket, with the waits for the ledger, its copy and the node that a command can take.
/// A question to the node can have to wait for another about the same quote.
fn patience(limits: &Limits) -> Duration {
    limits.handshake_timeout + 2 * limits.node_timeout + limits.ledger_timeout + limits.copy_timeout
}

pub fn listener(dir: &Path) -> Result<UnixListener, String> {
    let path = dir.join(SOCKET);
    let unavailable = "local administration socket unavailable";
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&path).map_err(|_| unavailable)?,
        Ok(_) => return Err(unavailable.into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(unavailable.into()),
    }
    let listener = UnixListener::bind(&path).map_err(|_| unavailable)?;
    fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|_| unavailable)?;
    Ok(listener)
}

async fn read<T: DeserializeOwned>(stream: &mut UnixStream, limit: u64) -> Result<T, String> {
    let mut request = Vec::new();
    stream.take(limit + 1).read_to_end(&mut request).await.map_err(|e| e.to_string())?;
    if request.len() as u64 > limit {
        return Err("too long".into());
    }
    serde_json::from_slice(&request).map_err(|_| "not understood".into())
}

impl<B: Invoices> Relay<B> {
    pub async fn administer(&self, command: Admin) -> Reply {
        match command {
            Admin::Find(host) => {
                let state = held(&self.state);
                let holders = state.records.passes.iter().filter(|(_, pass)| pass.hosts.contains(&host));
                let holders = holders.map(|(key, _)| key).filter(|key| !state.is_removed(key, &host));
                let mut keys: Vec<_> = holders.cloned().collect();
                keys.sort_unstable();
                Ok(keys)
            }
            Admin::Unknown | Admin::Unreadable => {
                let state = held(&self.state);
                let list = if matches!(command, Admin::Unknown) { &state.unknown } else { &state.unreadable };
                let passes = state.records.passes.iter();
                let quotes = passes.filter_map(|(key, pass)| Some((key, pass.pending.as_ref()?)));
                let listed = quotes.filter(|(_, quote)| list.contains(&quote.hash));
                Ok(listed.map(|(key, quote)| format!("{} {key}", quote.hash)).collect())
            }
            // What the operator refused or decided, and what somebody paid for, must outlast the state directory
            // (`PAS-10`).
            lasting @ (Admin::Revoke(_)
            | Admin::Block(_)
            | Admin::Remove { .. }
            | Admin::Give { .. }
            | Admin::Settle { .. }) => {
                let reply = match lasting {
                    Admin::Settle { hash, paid_at } => self.settle_by_hand(&hash, paid_at).await?,
                    other => self.change(other).await?,
                };
                self.changes_copied().await.then_some(reply).ok_or(failed(Why::Uncopied, UNCOPIED))
            }
            other => self.change(other).await,
        }
    }

    /// What to say of a change that did not get onto the disk.
    fn unstored(&self) -> Failed {
        let state = held(&self.state);
        let message = match (state.durable, state.writing) {
            (false, _) => "the ledger is unavailable until a restart",
            (_, Some(_)) => SLOW,
            _ => FAILED,
        };
        failed(Why::Unstored, message)
    }

    /// The record of a key that has or had a pass.
    fn sold(&self, key: &str) -> Result<Pass, Failed> {
        let state = held(&self.state);
        match state.records.passes.get(key) {
            Some(pass) if pass.pending.is_some() => {
                Err(failed(Why::OpenQuote, "that key has an open quote and no pass yet"))
            }
            Some(pass) if pass.began() => Ok(pass.clone()),
            _ => Err(failed(Why::UnknownKey, "the relay has no pass of that key")),
        }
    }

    /// The pass that `Admin::Give` makes, or nothing if it is there already.
    fn gift(&self, key: &str, hash: &str, until: u64) -> Result<Option<Pass>, Failed> {
        let state = held(&self.state);
        let refused = |message: &str| Err(failed(Why::Refused, message));
        let pass = state.records.passes.get(key).cloned().unwrap_or_default();
        if pass.pending.is_some() || state.issuing.contains(key) {
            return Err(failed(Why::OpenQuote, "that key has an open quote: settle that one"));
        }
        if pass.began() {
            // The operator may have to repeat the command.
            let same = !pass.revoked && pass.expires == until && pass.bound_invoice.as_deref() == Some(hash);
            return if same {
                Ok(None)
            } else {
                refused("that key has or had a pass, and gets no other one")
            };
        }
        let mut others = state.records.passes.iter().filter(|(other, _)| *other != key);
        if others.any(|(_, other)| other.invoice_hash() == Some(hash)) {
            return refused("that invoice belongs to another key");
        }
        // Milliseconds, for one, end up far behind this.
        if until <= self.now() || until > u32::MAX.into() {
            return Err(failed(Why::Input, "the end of the pass must be in Unix seconds and in the future"));
        }
        if !self.usage.spare(state.active(self.now())) {
            return refused("there is no tunnel left for one more pass");
        }
        Ok(Some(Pass { expires: until, bound_invoice: Some(hash.into()), ..Pass::default() }))
    }

    /// Every command that changes the ledger and needs nobody but the relay itself.
    async fn change(&self, command: Admin) -> Reply {
        let writer = self.writer().await.map_err(|()| self.unstored())?;
        let done = |result: Result<(), ()>| result.map(|()| Vec::new()).map_err(|()| self.unstored());
        match command {
            Admin::Revoke(key) => {
                let pass = self.sold(&key)?;
                if pass.revoked {
                    return Ok(Vec::new());
                }
                done(self.store(&writer, Edit::Pass(key, Pass { revoked: true, ..pass })).await)
            }
            Admin::Give { pass, hash, until } => match self.gift(&pass, &hash, until)? {
                Some(gift) => done(self.store(&writer, Edit::Pass(pass, gift)).await),
                None => Ok(Vec::new()),
            },
            Admin::Block(host) if canonical(&host) => {
                if held(&self.state).records.blocked.contains(&host) {
                    return Ok(Vec::new());
                }
                done(self.store(&writer, Edit::Block(host)).await)
            }
            Admin::Unblock(host) => {
                if host == NO_BLOCK || !held(&self.state).records.blocked.contains(&host) {
                    return Err(failed(Why::UnknownDestination, "that destination is not blocked"));
                }
                done(self.store(&writer, Edit::Unblock(host)).await)
            }
            Admin::Remove { pass, host } => {
                if !held(&self.state).is_removed(&pass, &host) {
                    if !self.sold(&pass)?.hosts.contains(&host) {
                        let message = "that pass does not hold that destination";
                        return Err(failed(Why::UnknownDestination, message));
                    }
                    let edit = Edit::Refuse { pass: pass.clone(), host: host.clone() };
                    done(self.store(&writer, edit).await)?;
                }
                // The stored removal decides from here on. If the pass still lists the host, the next start
                // takes it off.
                self.strike(&writer, &pass, &host).await.map(|()| Vec::new()).map_err(|()| {
                    let message = "the destination is refused from now on, but the pass could not be stored \
                                   without it: repeat the command";
                    failed(Why::Unstored, message)
                })
            }
            Admin::Allow { pass, host } => {
                if !held(&self.state).is_removed(&pass, &host) {
                    self.sold(&pass)?;
                    let message = "that destination was not removed from that pass";
                    return Err(failed(Why::UnknownDestination, message));
                }
                // Only a new record brings the host back.
                done(self.strike(&writer, &pass, &host).await)?;
                done(self.store(&writer, Edit::Allow { pass, host }).await)
            }
            Admin::Block(_) => Err(failed(Why::Input, NO_DESTINATION)),
            Admin::Find(_) | Admin::Unknown | Admin::Unreadable | Admin::Settle { .. } => {
                Err(failed(Why::Input, "that changes nothing"))
            }
        }
    }

    /// Takes a removed host off the pass's own record.
    async fn strike(&self, writer: &Writer, key: &str, host: &str) -> Result<(), ()> {
        let pass = held(&self.state).records.passes.get(key).cloned();
        let Some(mut pass) = pass else { return Ok(()) };
        if !pass.hosts.remove(host) {
            return Ok(());
        }
        self.store(writer, Edit::Pass(key.into(), pass)).await
    }

    /// Asks the node about the quote now, and goes on only if it does not know the invoice, or if it says that the
    /// invoice is paid and only the rest of the answer is of no use. An earlier answer may be out of date. Nobody
    /// else decides the quote meanwhile, because this holds its turn.
    async fn settle_by_hand(&self, hash: &str, paid_at: Option<u64>) -> Reply {
        let waiting = |state: &State| -> Option<(String, Invoice)> {
            let passes = state.records.passes.iter();
            let mut quotes = passes.filter_map(|(key, pass)| Some((key, pass.pending.as_ref()?)));
            quotes.find(|(_, quote)| quote.hash == hash).map(|(key, quote)| (key.clone(), quote.clone()))
        };
        let _turn = self.turn(hash, 1).await;
        let found = waiting(&held(&self.state));
        let Some((key, quote)) = found else { return self.settled(hash, paid_at) };
        // An answer that decides or stands takes it off these lists.
        let listed = {
            let state = held(&self.state);
            state.unknown.contains(hash) || state.unreadable.contains(hash)
        };
        if !listed {
            return Err(failed(Why::Refused, KNOWN));
        }
        if paid_at.is_some_and(|at| at == 0 || at > self.now()) {
            return Err(failed(
                Why::Input,
                "the time of payment must be in Unix seconds and not in the future",
            ));
        }
        if paid_at.is_none() {
            let until = payable_until(&quote.invoice)
                .ok_or(failed(Why::Refused, "the relay cannot read that invoice's own time"))?;
            if self.now() <= until {
                let message = format!("that invoice can still be paid until {until}, in Unix seconds");
                return Err(failed(Why::Refused, message));
            }
        }
        let question = async { self.asking().await?.settlement(hash, quote.sats, &quote.invoice).await };
        let answer = question.await;
        let paid = answer == Err(InvoiceError::Unread) && paid_at.is_some();
        if answer != Err(InvoiceError::Missing) && !paid {
            let _ = self.invoice_result(answer);
            return Err(failed(Why::Refused, KNOWN));
        }
        let writer = self.writer().await.map_err(|()| self.unstored())?;
        if self.wrong_node() {
            let message = "another node than the expected one answered meanwhile, and nothing was settled";
            return Err(failed(Why::Refused, message));
        }
        // An earlier command can have decided it meanwhile, once a slow volume had taken that.
        if held(&self.state).quoted(&key, hash) {
            let settle = async {
                match paid_at {
                    None => self.store(&writer, Edit::Missing(hash.into())).await?,
                    Some(_) => drop(held(&self.state).lengths.insert(hash.into(), quote.length)),
                }
                self.conclude(&writer, &key, hash, paid_at.unwrap_or(0)).await
            };
            settle.await.map_err(|()| self.unstored())?;
        }
        self.settled(hash, paid_at)
    }

    /// Whether a quote that is no longer open was decided as this command says. The operator may have to repeat it.
    fn settled(&self, hash: &str, paid_at: Option<u64>) -> Reply {
        let state = held(&self.state);
        let missing = state.records.missing.contains(hash);
        let mut passes = state.records.passes.values();
        let paid = passes.find(|pass| pass.began() && pass.bound_invoice.as_deref() == Some(hash));
        // One from before this start had the length that is sold, as far as anybody can tell now.
        let length = state.lengths.get(hash).copied().unwrap_or(self.config.length_secs);
        match (paid_at, paid) {
            (Some(at), Some(pass)) if at.checked_add(length) == Some(pass.expires) => Ok(Vec::new()),
            (None, None) if missing => Ok(Vec::new()),
            (_, Some(pass)) => {
                let message =
                    format!("that invoice was settled as paid, and its pass ends at {}", pass.expires);
                Err(failed(Why::Refused, message))
            }
            (Some(_), None) if missing => Err(failed(Why::Refused, "that invoice was settled as never paid")),
            _ => Err(failed(Why::UnknownKey, "no quote is waiting for that payment hash")),
        }
    }

    /// Carries out one command after the other until the relay ends, and then the one in hand.
    pub async fn admin(&self, listener: UnixListener) {
        while let Some(accepted) = self.unless_stopped(listener.accept()).await {
            let Ok((mut stream, _)) = accepted else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let _ = timeout(patience(&self.limits), async {
                let request = self.unless_stopped(read(&mut stream, REQUEST_MAX)).await;
                // Until its answer is written.
                let _answering = self.usage.answer();
                let reply = match request {
                    Some(Ok(request)) => self.administer(request).await,
                    Some(Err(error)) => Err(failed(Why::Input, error)),
                    None => Err(failed(Why::Unreachable, "the relay is ending")),
                };
                if let Ok(reply) = serde_json::to_vec(&reply) {
                    let _ = stream.write_all(&reply).await;
                }
            })
            .await;
        }
    }
}

/// The options of `admin` that say what an action is about.
pub const VALUES: [&str; 5] = ["--key", "--destination", "--hash", "--until", "--paid-at"];

/// Where the values of an action come from: an option, or else the next line of the input. Somebody at a terminal
/// is asked for it.
struct Values<R> {
    given: HashMap<String, String>,
    input: R,
    asks: bool,
}

impl<R: BufRead> Values<R> {
    fn value(&mut self, option: &str, question: &str) -> Result<String, String> {
        if let Some(value) = self.given.remove(option) {
            return Ok(value);
        }
        if self.asks {
            eprintln!("{question}:");
        }
        let mut line = String::new();
        let read = self.input.by_ref().take(320).read_line(&mut line);
        match read.map_err(|_| "cannot read the input")? {
            0 => Err(format!("{option} is missing: give it as an option or as a line of the input")),
            _ => Ok(line.trim().into()),
        }
    }

    fn host(&mut self) -> Result<String, String> {
        let host = self.value("--destination", "The exact destination, a DNS name or an address")?;
        canonical(&host).then_some(host).ok_or(NO_DESTINATION.into())
    }

    fn pass(&mut self) -> Result<String, String> {
        let key = self.value("--key", "The public key of the pass, 64 lowercase hex digits")?;
        public_key(&key).map(|_| key).ok_or("that is no public key".into())
    }

    fn hash(&mut self) -> Result<String, String> {
        let hash = self.value("--hash", "The payment hash, 64 lowercase hex digits")?;
        let valid = HEXLOWER.decode(hash.as_bytes()).is_ok_and(|bytes| bytes.len() == 32);
        valid.then_some(hash).ok_or("that is no payment hash".into())
    }

    fn time(&mut self, option: &str, question: &str) -> Result<u64, String> {
        self.value(option, question)?.parse().map_err(|_| "that is no Unix time".into())
    }

    /// What `action` is about, in the order in which the guide lists its values.
    fn command(mut self, action: &str) -> Result<Admin, String> {
        let command = match action {
            "find" => Admin::Find(self.host()?),
            "revoke" => Admin::Revoke(self.pass()?),
            "give" => Admin::Give {
                pass: self.pass()?,
                hash: self.hash()?,
                until: self.time("--until", "When the pass ends, in Unix seconds")?,
            },
            "block" => Admin::Block(self.host()?),
            "unblock" => Admin::Unblock(self.host()?),
            "remove" => Admin::Remove { pass: self.pass()?, host: self.host()? },
            "allow" => Admin::Allow { pass: self.pass()?, host: self.host()? },
            "unknown" => Admin::Unknown,
            "unreadable" => Admin::Unreadable,
            "settle-paid" => Admin::Settle {
                hash: self.hash()?,
                paid_at: Some(self.time("--paid-at", "When it was paid, in Unix seconds")?),
            },
            "settle-unpaid" => Admin::Settle { hash: self.hash()?, paid_at: None },
            _ => return Err(format!("--action must be one of {}", ACTIONS.join(", "))),
        };
        match self.given.keys().next() {
            Some(option) => Err(format!("{action} takes no {option}")),
            None => Ok(command),
        }
    }
}

pub const ACTIONS: [&str; 11] = [
    "find",
    "revoke",
    "give",
    "block",
    "unblock",
    "remove",
    "allow",
    "unknown",
    "unreadable",
    "settle-paid",
    "settle-unpaid",
];

/// Has the running relay carry out `action`. A command line ends up in process lists and shell histories, so what
/// the `given` options do not say is read from the input.
pub async fn run(config: &Config, action: &str, given: HashMap<String, String>) -> Result<(), Failed> {
    let input = std::io::stdin();
    let values = Values { given, asks: input.is_terminal(), input: input.lock() };
    let command = values.command(action).map_err(|error| failed(Why::Input, error))?;
    let lists = matches!(command, Admin::Find(_) | Admin::Unknown);
    let answer = send(&config.paid.state_dir, &command, patience(&config.limits)).await?;
    if lists {
        answer.iter().for_each(|line| println!("{line}"));
    } else {
        println!("Applied.");
    }
    Ok(())
}

pub async fn send(dir: &Path, command: &Admin, within: Duration) -> Reply {
    let data = serde_json::to_vec(command).map_err(|e| failed(Why::Input, e.to_string()))?;
    let connect = UnixStream::connect(dir.join(SOCKET)).await;
    let mut socket = connect.map_err(|e| {
        failed(Why::Unreachable, format!("no relay can be reached at its administration socket ({e})"))
    })?;
    let exchange = async {
        socket.write_all(&data).await.map_err(|e| e.to_string())?;
        socket.shutdown().await.map_err(|e| e.to_string())?;
        read::<Reply>(&mut socket, REPLY_MAX).await
    };
    let reply = timeout(within, exchange).await.map_err(|_| "it takes too long".to_owned()).flatten();
    reply.map_err(|e| {
        failed(Why::Unstored, format!("the relay gave no answer ({e}), so the change may still take effect"))
    })?
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ledger::load,
        lnd::InvoiceError,
        testing::{HOST, INVOICE_LIFETIME, Lab, NOW, Node, Signer, VISITOR, pass},
    };
    use futures_util::FutureExt;
    use std::{collections::BTreeSet, sync::atomic::Ordering::Relaxed};

    #[tokio::test]
    async fn a_removed_host_stays_refused_until_it_is_allowed() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let (holder, other) = (Signer::new(1), Signer::new(2));
        for signer in [&holder, &other] {
            relay.update(&signer.public(), |_, _| Ok(pass(&[HOST, "1.1.1.1"]))).await.unwrap();
        }
        let named = |pass: &Signer| (pass.public(), HOST.to_owned());
        let (key, host) = named(&holder);
        let remove = || Admin::Remove { pass: key.clone(), host: host.clone() };
        let wrong = Admin::Remove { pass: key.clone(), host: "1.0.0.2".into() };
        assert!(relay.administer(wrong).await.is_err());
        relay.administer(remove()).await.unwrap();
        relay.administer(remove()).await.unwrap();
        assert_eq!(relay.administer(Admin::Find(host.clone())).await.unwrap(), [other.public()]);
        let record = holder.control(&["record", HOST]);
        assert_eq!(relay.action(&record, VISITOR).await, Err(()));
        // The same record on another pass, and the rest of this one, stand.
        assert!(relay.action(&other.control(&["record", HOST]), VISITOR).await.is_ok());
        assert_eq!(held(&relay.state).allowed(&key, "1.1.1.1", NOW), Ok(NOW + 86400));
        drop(relay);

        // A stop between the two writes leaves the host in passes.json. The removal still stands.
        let path = lab.state("passes.json");
        let mut book: crate::ledger::Book = load(&path).unwrap().unwrap();
        assert!(!book[&key].hosts.contains(HOST));
        book.get_mut(&key).unwrap().hosts.insert(HOST.into());
        crate::testing::write_private(&path, serde_json::to_vec(&book).unwrap());
        let relay = lab.relay(Node::default());
        assert!(held(&relay.state).allowed(&key, HOST, NOW).is_err());
        assert_eq!(relay.action(&record, VISITOR).await, Err(()));
        let allow = || Admin::Allow { pass: key.clone(), host: host.clone() };
        relay.administer(allow()).await.unwrap();
        assert!(relay.administer(allow()).await.is_err());
        assert_eq!(relay.action(&record, VISITOR).await.unwrap().1["status"], "recorded");
    }

    #[tokio::test]
    async fn a_stored_removal_counts_whatever_became_of_the_pass() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let holder = Signer::new(1);
        let (key, host) = (holder.public(), HOST.to_owned());
        relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        // The next replacement of passes.json cannot be made.
        let blocker = lab.state("passes.json.new");
        fs::create_dir(&blocker).unwrap();
        let remove = Admin::Remove { pass: key.clone(), host: host.clone() };
        assert!(
            relay.administer(remove.clone()).await.unwrap_err().message.contains("is refused from now on")
        );
        let allowed = || held(&relay.state).allowed(&key, HOST, NOW);
        assert_eq!(allowed(), Err(crate::auth::Refusal::Destination));
        assert_eq!(relay.administer(Admin::Find(host.clone())).await, Ok(vec![]));
        // Allowing it again needs the pass without the host first, so that only a new record brings it back.
        let allow = Admin::Allow { pass: key.clone(), host };
        assert!(relay.administer(allow.clone()).await.is_err());
        fs::remove_dir(blocker).unwrap();
        relay.administer(remove).await.unwrap();
        relay.administer(allow).await.unwrap();
        assert_eq!(allowed(), Err(crate::auth::Refusal::Destination));
        assert!(relay.action(&holder.control(&["record", HOST]), VISITOR).await.is_ok());
        assert_eq!(allowed(), Ok(NOW + 86400));
    }

    #[tokio::test]
    async fn a_quote_the_node_does_not_know_stands_until_the_operator_settles_it() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        let keys = [1, 2].map(|n| Signer::new(n).public());
        for key in &keys {
            assert_eq!(relay.purchase(key, true, VISITOR).await.unwrap().0, 402);
        }
        let hashes = [1, 2].map(|n| format!("{n:064x}"));
        let settle = |n: usize, paid_at| Admin::Settle { hash: hashes[n].clone(), paid_at };
        let quote = |n: usize| Invoice {
            operator: "o".into(),
            hash: hashes[n].clone(),
            invoice: "i".into(),
            sats: 1,
            length: 1,
        };
        // While the node knows the invoice, its answer decides.
        assert!(relay.administer(settle(0, Some(NOW - 5))).await.is_err());
        let stands = |n: usize| held(&relay.state).records.passes[&keys[n]].pending.is_some();
        relay.invoices.answers(Err(InvoiceError::Missing));
        relay.reconcile_once().await.unwrap();
        for buy in [true, false] {
            let answer = relay.purchase(&keys[0], buy, VISITOR).await.unwrap().1;
            assert_eq!(answer["reason"], "payment-unavailable");
        }
        assert_eq!(relay.invoices.issued.load(Relaxed), 2);
        let listed: BTreeSet<_> = relay.administer(Admin::Unknown).await.unwrap().into_iter().collect();
        assert_eq!(listed, [0, 1].map(|n| format!("{} {}", hashes[n], keys[n])).into());

        // It did not know it a moment ago. What it says now decides, and so does no answer.
        for answer in [Ok(None), Ok(Some(NOW)), Err(InvoiceError::Unavailable), Err(InvoiceError::Invalid)] {
            relay.invoices.answers(answer);
            for paid_at in [Some(NOW - 5), None] {
                assert!(relay.administer(settle(0, paid_at)).await.is_err() && stands(0), "{answer:?}");
            }
        }
        relay.invoices.answers(Err(InvoiceError::Missing));
        relay.reconcile_once().await.unwrap();

        assert!(relay.administer(settle(0, Some(NOW + 1))).await.is_err());
        assert!(relay.administer(settle(0, Some(0))).await.is_err());
        relay.administer(settle(0, Some(NOW - 5))).await.unwrap();
        // While the invoice's own time runs, the node can still be paid should it come to know it again.
        let until = NOW + INVOICE_LIFETIME;
        for now in [NOW, until] {
            lab.world.now.store(now, Relaxed);
            let error = relay.administer(settle(1, None)).await.unwrap_err();
            assert!(error.message.contains(&until.to_string()) && stands(1), "{error:?}");
        }
        lab.world.now.store(until + 1, Relaxed);
        relay.administer(settle(1, None)).await.unwrap();
        // Who still wanted to ask the node about it need not any more.
        assert!(relay.settle(&keys[1], &quote(1), None).await.unwrap().pending.is_none());
        assert_eq!(relay.administer(Admin::Unknown).await, Ok(vec![]));
        let paid = relay.purchase(&keys[0], false, VISITOR).await.unwrap().1;
        assert_eq!(
            (paid["status"].as_str(), paid["expires"].as_u64()),
            (Some("active"), Some(NOW - 5 + 2_592_000))
        );
        let written: BTreeSet<String> = load(&lab.state("missing.json")).unwrap().unwrap();
        assert_eq!(written, [hashes[1].clone()].into());
        // The unpaid one can buy again, and neither invoice is ever credited to another key.
        relay.invoices.answers(Ok(None));
        assert_eq!(relay.purchase(&keys[1], true, VISITOR).await.unwrap().0, 402);
        let again = Pass { pending: Some(quote(0)), ..Pass::default() };
        let again = relay.update(&Signer::new(3).public(), |_, _| Ok(again)).await;
        assert!(again.is_err());
    }

    #[tokio::test]
    async fn a_quote_whose_answer_cannot_be_read_is_named_and_settled_only_if_the_node_says_it_is_paid() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        let key = Signer::new(1).public();
        assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().0, 402);
        lab.world.now.store(NOW + INVOICE_LIFETIME + 1, Relaxed);
        let hash = format!("{:064x}", 1);
        let settle = |paid_at| relay.administer(Admin::Settle { hash: hash.clone(), paid_at });
        let named = async || relay.administer(Admin::Unreadable).await.unwrap();
        for unread in [InvoiceError::Invalid, InvoiceError::Unread] {
            relay.invoices.answers(Err(unread));
            assert_eq!(named().await, Vec::<String>::new());
            relay.reconcile_once().await.unwrap();
            assert_eq!(named().await, [format!("{hash} {key}")]);
            assert_eq!(relay.administer(Admin::Unknown).await, Ok(vec![]));
            // It is not known to be unpaid, and what the node says now decides whether it is known to be paid.
            assert_eq!(settle(None).await.unwrap_err().why, Why::Refused);
            relay.invoices.answers(Ok(None));
            assert_eq!(settle(Some(NOW)).await.unwrap_err().why, Why::Refused);
            relay.invoices.answers(Err(InvoiceError::Invalid));
            assert_eq!(settle(Some(NOW)).await.unwrap_err().why, Why::Refused);
            if unread == InvoiceError::Invalid {
                relay.invoices.answers(Ok(None));
                relay.reconcile_once().await.unwrap();
            }
        }
        relay.invoices.answers(Err(InvoiceError::Unread));
        assert_eq!(settle(Some(NOW)).await, Ok(vec![]));
        assert_eq!(named().await, Vec::<String>::new());
        assert!(held(&relay.state).records.passes[&key].active(relay.now()));
    }

    #[tokio::test]
    async fn a_quote_is_asked_about_once_at_a_time_and_no_answer_is_lost() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        let key = Signer::new(1).public();
        assert_eq!(relay.purchase(&key, true, VISITOR).await.unwrap().0, 402);
        relay.invoices.answers(Err(InvoiceError::Missing));
        relay.reconcile_once().await.unwrap();
        lab.world.now.store(NOW + INVOICE_LIFETIME + 1, Relaxed);
        // The sweep's answer, that it was paid, is on its way when the operator gives the quote up.
        relay.invoices.answers(Ok(Some(NOW)));
        let mut sweep = std::pin::pin!(relay.reconcile_once());
        assert!(sweep.as_mut().now_or_never().is_none());
        relay.invoices.answers(Err(InvoiceError::Missing));
        let hash = format!("{:064x}", 1);
        let mut by_hand = std::pin::pin!(relay.administer(Admin::Settle { hash, paid_at: None }));
        for _ in 0..3 {
            assert_eq!(by_hand.as_mut().now_or_never(), None);
        }
        // A quote of somebody else waits for neither.
        relay.invoices.answers(Ok(None));
        let other = Signer::new(2).public();
        let other = timeout(Duration::from_secs(5), relay.purchase(&other, true, VISITOR)).await;
        assert_eq!(other.unwrap().unwrap().0, 402);
        let (swept, by_hand) = tokio::join!(sweep, by_hand);
        assert!(swept.is_ok() && by_hand.is_err());
        let state = held(&relay.state);
        assert!(state.records.missing.is_empty() && state.records.passes[&key].active(relay.now()));
    }

    #[tokio::test]
    async fn commands_reach_a_running_relay_and_take_effect_before_they_are_acknowledged() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let key = Signer::new(1).public();
        relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let listener = listener(&lab.config.paid.state_dir).unwrap();
        let commands = async {
            // One value on each line of the input, in the order of the guide.
            let answers = |action: &'static str| {
                let input = format!("{}\n", if action == "revoke" { &key } else { HOST });
                Values { given: HashMap::new(), input: input.as_bytes(), asks: false }.command(action)
            };
            let send = async |command: Admin| {
                send(&lab.config.paid.state_dir, &command, Duration::from_secs(5)).await
            };
            assert_eq!(send(answers("find").unwrap()).await, Ok(vec![key.clone()]));
            assert_eq!(send(answers("block").unwrap()).await, Ok(vec![]));
            assert_eq!(held(&relay.state).allowed(&key, HOST, NOW), Err(crate::auth::Refusal::Address));
            assert_eq!(send(answers("revoke").unwrap()).await, Ok(vec![]));
            assert_eq!(held(&relay.state).allowed(&key, HOST, NOW), Err(crate::auth::Refusal::Pass));
            assert!(send(Admin::Revoke(Signer::new(9).public())).await.is_err());
            assert!(answers("settle-paid").is_err());
            assert!(answers("delete").is_err_and(|error| error.contains("settle-unpaid")));
        };
        tokio::select! { _ = commands => {}, _ = relay.admin(listener) => {} }
        assert_eq!(relay.purchase(&key, false, VISITOR).await.unwrap().1["status"], "revoked");
    }
    #[test]
    fn values_come_from_options_or_from_the_input_and_nothing_is_left_over() {
        let (key, hash) = (Signer::new(1).public(), "ab".repeat(32));
        let command = |action: &str, given: &[(&str, &str)], input: &str| {
            let given = given.iter().map(|(option, value)| (option.to_string(), value.to_string())).collect();
            let values = Values { given, input: input.as_bytes(), asks: false };
            values.command(action).map(|command| serde_json::to_value(command).unwrap())
        };
        let wanted = serde_json::json!({"Give": {"pass": key, "hash": hash, "until": 7}});
        let given = [("--until", "7"), ("--key", key.as_str()), ("--hash", hash.as_str())];
        assert_eq!(command("give", &given, ""), Ok(wanted.clone()));
        assert_eq!(command("give", &[], &format!("{key}\n{hash}\n7\n")), Ok(wanted.clone()));
        assert_eq!(command("give", &given[..1], &format!("{key}\n{hash}")), Ok(wanted));
        for (action, given, input, error) in [
            ("give", &given[1..], "", "--until is missing"),
            ("give", &given[1..], "soon\n", "no Unix time"),
            ("revoke", &given[1..], "", "revoke takes no --hash"),
            ("unblock", &[][..], "A.example\n", "no destination"),
            ("delete", &[][..], "", "settle-unpaid"),
        ] {
            let said = command(action, given, input).unwrap_err();
            assert!(said.contains(error), "{action}: {said}");
        }
    }

    #[tokio::test]
    async fn a_pass_given_by_hand_ends_when_it_was_said_and_its_invoice_buys_no_other() {
        let mut lab = Lab::new();
        lab.config.limits.total_connections = lab.config.limits.unauthenticated_connections + 2;
        let relay = lab.relay(Node::default());
        relay.reconcile_once().await.unwrap();
        let signers = [1, 2, 3, 4, 5].map(Signer::new);
        let keys = signers.each_ref().map(Signer::public);
        let hashes = ["ab", "cd", "ef"].map(|pair| pair.repeat(32));
        let give = |n: usize, hash: usize, until: u64| {
            relay.administer(Admin::Give { pass: keys[n].clone(), hash: hashes[hash].clone(), until })
        };
        let why = |reply: Reply| reply.unwrap_err().why;
        for until in [NOW, (NOW + 86400) * 1000] {
            assert_eq!(why(give(0, 0, until).await), Why::Input);
        }
        // It is there, as often as it is asked for, and it is a pass like any other.
        for _ in 0..2 {
            give(0, 0, NOW + 86400).await.unwrap();
        }
        assert!(relay.action(&signers[0].control(&["record", HOST]), VISITOR).await.is_ok());
        let status = async |n: usize| relay.purchase(&keys[n], true, VISITOR).await.unwrap().1;
        assert_eq!(status(0).await["expires"], NOW + 86400);
        // The invoice is spent, for this key and for others, and so is the key.
        assert_eq!(why(give(1, 0, NOW + 86400).await), Why::Refused);
        assert_eq!(why(give(0, 1, NOW + 2 * 86400).await), Why::Refused);
        lab.world.now.store(NOW + 86400, Relaxed);
        assert_eq!(status(0).await["status"], "expired");
        assert_eq!(why(give(0, 2, NOW + 2 * 86400).await), Why::Refused);
        lab.world.now.store(NOW, Relaxed);
        relay.administer(Admin::Revoke(keys[0].clone())).await.unwrap();
        assert_eq!(why(give(0, 0, NOW + 86400).await), Why::Refused);
        // An open quote is settled and not given away.
        assert_eq!(status(1).await["status"], "pending");
        assert_eq!(why(give(1, 1, NOW + 86400).await), Why::OpenQuote);
        assert_eq!(why(relay.administer(Admin::Revoke(keys[1].clone())).await), Why::OpenQuote);
        // An open quote holds no place, so two more passes fill the two tunnels.
        give(2, 1, NOW + 86400).await.unwrap();
        give(3, 2, NOW + 86400).await.unwrap();
        let hash = "12".repeat(32);
        let more = Admin::Give { pass: keys[4].clone(), hash, until: NOW + 86400 };
        assert_eq!(why(relay.administer(more).await), Why::Refused);
        let last: crate::ledger::Newest =
            load(&lab.config.paid.backup_dir.join("newest.json")).unwrap().unwrap();
        assert!(last.passes[&keys[3]].active(NOW));
    }

    #[tokio::test]
    async fn a_block_taken_back_is_no_lost_record() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let key = Signer::new(1).public();
        relay.update(&key, |_, _| Ok(pass(&[HOST]))).await.unwrap();
        let ask = async |command: Admin| relay.administer(command).await.map_err(|failed| failed.why);
        let unblock = || Admin::Unblock(HOST.into());
        assert_eq!(ask(unblock()).await, Err(Why::UnknownDestination));
        ask(Admin::Block(HOST.into())).await.unwrap();
        relay.copy().await.unwrap();
        assert!(held(&relay.state).allowed(&key, HOST, NOW).is_err());
        ask(unblock()).await.unwrap();
        assert!(held(&relay.state).allowed(&key, HOST, NOW).is_ok());
        for host in [HOST, NO_BLOCK] {
            assert_eq!(ask(Admin::Unblock(host.into())).await, Err(Why::UnknownDestination));
        }
        // Each other failure has a reason of its own, too.
        let unknown = Signer::new(2).public();
        for (command, why) in [
            (Admin::Revoke(unknown.clone()), Why::UnknownKey),
            (Admin::Remove { pass: unknown.clone(), host: HOST.into() }, Why::UnknownKey),
            (Admin::Allow { pass: unknown, host: HOST.into() }, Why::UnknownKey),
            (Admin::Remove { pass: key.clone(), host: "1.0.0.2".into() }, Why::UnknownDestination),
            (Admin::Allow { pass: key.clone(), host: HOST.into() }, Why::UnknownDestination),
            (Admin::Settle { hash: "ab".repeat(32), paid_at: None }, Why::UnknownKey),
        ] {
            assert_eq!(ask(command).await, Err(why));
        }
        drop(relay);
        // The copies still hold the block, and an earlier version reads any empty list as a lost one.
        let blocked: BTreeSet<String> = load(&lab.state("blocked.json")).unwrap().unwrap();
        assert!(!blocked.is_empty() && !blocked.contains(HOST));
        assert_eq!(crate::ledger::lost(&lab.config.paid), Ok(false));
        let nobody = send(&lab.config.paid.state_dir, &unblock(), Duration::from_secs(5)).await;
        assert_eq!(nobody.unwrap_err().why, Why::Unreachable);
    }
}
