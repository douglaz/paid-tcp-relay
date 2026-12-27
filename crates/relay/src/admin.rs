//! The operator's commands to the running relay, over a socket in the state directory. Each is
//! acknowledged only once the relay has it in its own state (`PAS-10`).

use crate::{
    auth::public_key,
    bolt11::payable_until,
    config::Config,
    ledger::{Edit, Invoice, Pass},
    lnd::{InvoiceError, Invoices},
    policy::canonical,
    relay::{Relay, State, Writer, held},
    timing::Limits,
};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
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
    /// Refuses a host or an address to every pass.
    Block(String),
    /// Takes a host off one pass, and ends its tunnels there.
    Remove { pass: String, host: String },
    /// Lets that pass record the host again.
    Allow { pass: String, host: String },
    /// The quotes whose invoice the node has no record of.
    Unknown,
    /// Ends such a quote as paid at a Unix time, or as never paid (`PAS-11`).
    Settle { hash: String, paid_at: Option<u64> },
}

type Reply = Result<Vec<String>, String>;

const FAILED: &str = "the change could not be stored";
const SLOW: &str = "the change is not stored yet, because the state volume is slow, and may still take effect: \
                    repeat the command";
const UNCOPIED: &str = "the change is in force, but newest.json does not hold it yet, so a restore could undo it: \
                        repeat the command";
const KNOWN: &str = "the node has not said just now that it does not know that invoice, and only then can it be \
                     settled by hand";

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
            Admin::Settle { hash, paid_at } => self.settle_by_hand(&hash, paid_at).await,
            Admin::Find(host) => {
                let state = held(&self.state);
                let holders = state.records.passes.iter().filter(|(_, pass)| pass.hosts.contains(&host));
                let holders = holders.map(|(key, _)| key).filter(|key| !state.is_removed(key, &host));
                let mut keys: Vec<_> = holders.cloned().collect();
                keys.sort_unstable();
                Ok(keys)
            }
            Admin::Unknown => {
                let state = held(&self.state);
                let passes = state.records.passes.iter();
                let quotes = passes.filter_map(|(key, pass)| Some((key, pass.pending.as_ref()?)));
                let unknown = quotes.filter(|(_, quote)| state.unknown.contains(&quote.hash));
                Ok(unknown.map(|(key, quote)| format!("{} {key}", quote.hash)).collect())
            }
            // What the operator refused must outlast the state directory (`PAS-10`).
            refusal @ (Admin::Revoke(_) | Admin::Block(_) | Admin::Remove { .. }) => {
                let reply = self.change(refusal).await?;
                self.changes_copied().await.then_some(reply).ok_or(UNCOPIED.into())
            }
            other => self.change(other).await,
        }
    }

    /// What to say of a change that did not get onto the disk.
    fn unstored(&self) -> String {
        let state = held(&self.state);
        match (state.durable, state.writing) {
            (false, _) => "the ledger is unavailable until a restart",
            (_, Some(_)) => SLOW,
            _ => FAILED,
        }
        .into()
    }

    /// Every command that changes the ledger and needs nobody but the relay itself.
    async fn change(&self, command: Admin) -> Reply {
        let writer = self.writer().await.map_err(|()| self.unstored())?;
        let done = |result: Result<(), ()>| result.map(|()| Vec::new()).map_err(|()| self.unstored());
        match command {
            Admin::Revoke(key) => {
                drop(writer);
                let pass = held(&self.state).records.passes.get(&key).cloned();
                if !pass.is_some_and(|pass| pass.pending.is_none() && pass.began()) {
                    return Err("that key has no pass to revoke".into());
                }
                done(self.revoke(&key).await)
            }
            Admin::Block(host) if canonical(&host) => {
                if held(&self.state).records.blocked.contains(&host) {
                    return Ok(Vec::new());
                }
                done(self.store(&writer, Edit::Block(host)).await)
            }
            Admin::Remove { pass, host } => {
                let (removed, listed) = {
                    let state = held(&self.state);
                    let listed = state.records.passes.get(&pass).is_some_and(|p| p.hosts.contains(&host));
                    (state.is_removed(&pass, &host), listed)
                };
                if !removed {
                    if !listed {
                        return Err("that pass does not hold that destination".into());
                    }
                    let edit = Edit::Refuse { pass: pass.clone(), host: host.clone() };
                    done(self.store(&writer, edit).await)?;
                }
                // The stored removal decides from here on. If the pass still lists the host, the next start
                // takes it off.
                self.strike(&writer, &pass, &host).await.map(|()| Vec::new()).map_err(|()| {
                    "the destination is refused from now on, but the pass could not be stored without it: \
                     repeat the command"
                        .into()
                })
            }
            Admin::Allow { pass, host } => {
                if !held(&self.state).is_removed(&pass, &host) {
                    return Err("that destination was not removed from that pass".into());
                }
                // Only a new record brings the host back.
                done(self.strike(&writer, &pass, &host).await)?;
                done(self.store(&writer, Edit::Allow { pass, host }).await)
            }
            Admin::Block(_) => Err("that is no destination as passes record one".into()),
            Admin::Find(_) | Admin::Unknown | Admin::Settle { .. } => Err("that changes nothing".into()),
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

    /// Asks the node about the quote now, and goes on only if it does not know the invoice. An earlier answer
    /// may be out of date. Nobody else decides the quote meanwhile, because this holds its turn.
    async fn settle_by_hand(&self, hash: &str, paid_at: Option<u64>) -> Reply {
        let waiting = |state: &State| -> Result<(String, Pass, Invoice), String> {
            let mut quotes = state
                .records
                .passes
                .iter()
                .filter_map(|(key, pass)| Some((key, pass, pass.pending.as_ref()?)));
            let (key, pass, quote) = quotes
                .find(|(_, _, quote)| quote.hash == hash)
                .ok_or("no quote is waiting for that payment hash")?;
            // Any answer that the node does know it takes it off this list.
            if !state.unknown.contains(hash) {
                return Err(KNOWN.into());
            }
            Ok((key.clone(), pass.clone(), quote.clone()))
        };
        let _turn = self.turn(hash).await;
        let (key, pass, quote) = waiting(&held(&self.state))?;
        if paid_at.is_some_and(|at| at == 0 || at > self.now()) {
            return Err("the time of payment must be in Unix seconds and not in the future".into());
        }
        if paid_at.is_none() {
            let until =
                payable_until(&quote.invoice).ok_or("the relay cannot read that invoice's own time")?;
            if self.now() <= until {
                return Err(format!("that invoice can still be paid until {until}, in Unix seconds"));
            }
        }
        let answer = self.invoices.settlement(hash, quote.sats, &quote.invoice).await;
        if answer != Err(InvoiceError::Missing) {
            let _ = self.invoice_result(answer);
            return Err(KNOWN.into());
        }
        let writer = self.writer().await.map_err(|()| self.unstored())?;
        if self.wrong_node() {
            return Err("the relay changed while the node was asked, and nothing was settled".into());
        }
        let settle = async {
            if paid_at.is_none() {
                self.store(&writer, Edit::Missing(hash.into())).await?;
            }
            self.conclude(&writer, &key, pass, paid_at.unwrap_or(0)).await
        };
        settle.await.map(|_| Vec::new()).map_err(|()| self.unstored())
    }

    pub async fn admin(&self, listener: UnixListener) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let _ = timeout(patience(&self.limits), async {
                let reply = match read(&mut stream, REQUEST_MAX).await {
                    Ok(request) => self.administer(request).await,
                    Err(error) => Err(error),
                };
                if let Ok(reply) = serde_json::to_vec(&reply) {
                    let _ = stream.write_all(&reply).await;
                }
            })
            .await;
        }
    }
}

fn ask(question: &str) -> Result<String, String> {
    eprintln!("{question}:");
    let mut line = String::new();
    std::io::stdin().lock().take(320).read_line(&mut line).map_err(|_| "cannot read the terminal")?;
    Ok(line.trim().into())
}

/// Asks for what `action` is about. The answers come from the terminal, because a command line ends up in
/// process lists and shell histories.
fn command(action: &str, ask: impl Fn(&str) -> Result<String, String>) -> Result<Admin, String> {
    let host = || {
        let host = ask("The exact destination, a DNS name or an address")?;
        canonical(&host).then_some(host).ok_or("that is no destination as passes record one".to_owned())
    };
    let pass = || {
        let key = ask("The public key of the pass, 64 lowercase hex digits")?;
        public_key(&key).map(|_| key).ok_or("that is no public key".to_owned())
    };
    let hash = || {
        let hash = ask("The payment hash, 64 lowercase hex digits")?;
        let valid = HEXLOWER.decode(hash.as_bytes()).is_ok_and(|bytes| bytes.len() == 32);
        valid.then_some(hash).ok_or("that is no payment hash".to_owned())
    };
    Ok(match action {
        "find" => Admin::Find(host()?),
        "revoke" => Admin::Revoke(pass()?),
        "block" => Admin::Block(host()?),
        "remove" => Admin::Remove { pass: pass()?, host: host()? },
        "allow" => Admin::Allow { pass: pass()?, host: host()? },
        "unknown" => Admin::Unknown,
        "settle-paid" => {
            let hash = hash()?;
            let at = ask("When it was paid, in Unix seconds")?;
            Admin::Settle { hash, paid_at: Some(at.parse().map_err(|_| "that is no Unix time")?) }
        }
        "settle-unpaid" => Admin::Settle { hash: hash()?, paid_at: None },
        _ => return Err(format!("--action must be one of {}", ACTIONS.join(", "))),
    })
}

pub const ACTIONS: [&str; 8] =
    ["find", "revoke", "block", "remove", "allow", "unknown", "settle-paid", "settle-unpaid"];

pub async fn run(config: &Config, action: &str) -> Result<(), String> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err("admin requires an interactive terminal".into());
    }
    let command = command(action, ask)?;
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
    let data = serde_json::to_vec(command).map_err(|e| e.to_string())?;
    let exchange = async {
        let mut socket = UnixStream::connect(dir.join(SOCKET)).await?;
        socket.write_all(&data).await?;
        socket.shutdown().await?;
        Ok::<_, std::io::Error>(read::<Reply>(&mut socket, REPLY_MAX).await)
    };
    timeout(within, exchange)
        .await
        .map_err(|_| "the relay did not answer in time")?
        .map_err(|e| format!("the relay's administration socket is unavailable ({e})"))??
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
        assert!(relay.administer(remove.clone()).await.unwrap_err().contains("is refused from now on"));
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
            assert!(error.contains(&until.to_string()) && stands(1), "{error}");
        }
        lab.world.now.store(until + 1, Relaxed);
        relay.administer(settle(1, None)).await.unwrap();
        assert!(relay.administer(settle(1, None)).await.is_err());
        // Who still wanted to ask the node about it need not any more.
        assert!(relay.settle(&keys[1], &quote(1)).await.unwrap().pending.is_none());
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
            let answers = |action: &'static str| {
                let key = key.clone();
                command(action, move |question| {
                    Ok(if question.contains("key") { key.clone() } else { HOST.into() })
                })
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
}
