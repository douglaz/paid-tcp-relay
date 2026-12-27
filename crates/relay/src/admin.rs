//! The operator's commands to the running relay, over a socket in the state directory. Each is
//! acknowledged only once the relay has it in its own state (`PAS-10`).

use crate::{
    auth::public_key,
    config::Config,
    ledger::Pass,
    lnd::Invoices,
    policy::canonical,
    relay::{Relay, State, held},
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
    pub fn administer(&self, command: Admin) -> Reply {
        const FAILED: &str = "the change could not be stored";
        let done = |result: Result<(), ()>| result.map(|()| Vec::new()).map_err(|()| FAILED.into());
        let mut state = held(&self.state);
        if !state.durable {
            return Err("the ledger is unavailable until a restart".into());
        }
        match command {
            Admin::Find(host) => {
                let holders = state.book.iter().filter(|(_, pass)| pass.hosts.contains(&host));
                let mut keys: Vec<_> = holders.map(|(key, _)| key.clone()).collect();
                keys.sort_unstable();
                Ok(keys)
            }
            Admin::Revoke(key) => {
                drop(state);
                self.revoke(&key).map(|()| Vec::new()).map_err(|()| "that key has no pass to revoke".into())
            }
            Admin::Block(host) if canonical(&host) => {
                let mut next = state.blocked.clone();
                if !next.insert(host) {
                    return Ok(Vec::new());
                }
                done(self.store(&mut state, "blocked.json", &next).map(|()| state.blocked = next))
            }
            Admin::Remove { pass, host } => {
                let held = state.book.get(&pass).is_some_and(|pass| pass.hosts.contains(&host));
                if !held && !state.is_removed(&pass, &host) {
                    return Err("that pass does not hold that destination".into());
                }
                done(self.remove(&mut state, &pass, host))
            }
            Admin::Allow { pass, host } => {
                if !state.is_removed(&pass, &host) {
                    return Err("that destination was not removed from that pass".into());
                }
                let mut next = state.removed.clone();
                // The key stays, with no hosts, so that the file never looks like a lost one.
                next.entry(pass).or_default().remove(&host);
                done(self.store(&mut state, "removed.json", &next).map(|()| state.removed = next))
            }
            Admin::Unknown => {
                let quotes = state.book.iter().filter_map(|(key, pass)| Some((key, pass.pending.as_ref()?)));
                let unknown = quotes.filter(|(_, quote)| state.unknown.contains(&quote.hash));
                Ok(unknown.map(|(key, quote)| format!("{} {key}", quote.hash)).collect())
            }
            Admin::Settle { hash, paid_at } => {
                let quote = |pass: &Pass| pass.pending.as_ref().is_some_and(|quote| quote.hash == hash);
                let found = state.book.iter().find(|(_, pass)| quote(pass));
                let Some((key, pass)) = found.map(|(key, pass)| (key.clone(), pass.clone())) else {
                    return Err("no quote is waiting for that payment hash".into());
                };
                if !state.unknown.contains(&hash) {
                    return Err("the node has not said that it does not know that invoice, so its own \
                                answer decides"
                        .into());
                }
                if paid_at.is_some_and(|at| at == 0 || at > self.now()) {
                    return Err("the time of payment must be in Unix seconds and not in the future".into());
                }
                done(self.settle_by_hand(&mut state, &key, pass, hash, paid_at))
            }
            Admin::Block(_) => Err("that is no destination as passes record one".into()),
        }
    }

    /// The removal is stored first. If the relay stops before the pass is, the next start takes the host
    /// off it.
    fn remove(&self, state: &mut State, key: &str, host: String) -> Result<(), ()> {
        let mut next = state.removed.clone();
        if next.entry(key.into()).or_default().insert(host.clone()) {
            self.store(state, "removed.json", &next)?;
            state.removed = next;
        }
        let Some(mut pass) = state.book.get(key).cloned() else { return Ok(()) };
        if pass.hosts.remove(&host) { self.commit(state, key, pass).map(drop) } else { Ok(()) }
    }

    fn settle_by_hand(
        &self,
        state: &mut State,
        key: &str,
        pass: Pass,
        hash: String,
        paid_at: Option<u64>,
    ) -> Result<(), ()> {
        if paid_at.is_none() {
            let mut next = state.missing.clone();
            next.insert(hash.clone());
            self.store(state, "missing.json", &next)?;
            state.missing = next;
        }
        self.conclude(state, key, pass, paid_at.unwrap_or(0))?;
        state.unknown.remove(&hash);
        Ok(())
    }

    pub async fn admin(&self, listener: UnixListener) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let _ = timeout(self.limits.handshake_timeout, async {
                let request = read(&mut stream, REQUEST_MAX).await;
                let reply = request.and_then(|request| self.administer(request));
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
    let answer = send(&config.paid.state_dir, &command, config.limits.handshake_timeout).await?;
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
        ledger::{Invoice, load},
        lnd::InvoiceError,
        testing::{HOST, Lab, NOW, Node, Signer, VISITOR, pass},
    };
    use std::collections::BTreeSet;

    #[tokio::test]
    async fn a_removed_host_stays_refused_until_it_is_allowed() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let (holder, other) = (Signer::new(1), Signer::new(2));
        for signer in [&holder, &other] {
            relay.update(&signer.public(), |_, _| Ok(pass(&[HOST, "1.1.1.1"]))).unwrap();
        }
        let named = |pass: &Signer| (pass.public(), HOST.to_owned());
        let (key, host) = named(&holder);
        let remove = || Admin::Remove { pass: key.clone(), host: host.clone() };
        let wrong = Admin::Remove { pass: key.clone(), host: "1.0.0.2".into() };
        assert!(relay.administer(wrong).is_err());
        relay.administer(remove()).unwrap();
        relay.administer(remove()).unwrap();
        assert_eq!(relay.administer(Admin::Find(host.clone())).unwrap(), [other.public()]);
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
        relay.administer(allow()).unwrap();
        assert!(relay.administer(allow()).is_err());
        assert_eq!(relay.action(&record, VISITOR).await.unwrap().1["status"], "recorded");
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
        assert!(relay.administer(settle(0, Some(NOW - 5))).is_err());
        relay.invoices.answers(Err(InvoiceError::Missing));
        relay.reconcile_once().await.unwrap();
        for buy in [true, false] {
            let answer = relay.purchase(&keys[0], buy, VISITOR).await.unwrap().1;
            assert_eq!(answer["reason"], "payment-unavailable");
        }
        assert_eq!(relay.invoices.issued.load(std::sync::atomic::Ordering::Relaxed), 2);
        let listed: BTreeSet<_> = relay.administer(Admin::Unknown).unwrap().into_iter().collect();
        assert_eq!(listed, [0, 1].map(|n| format!("{} {}", hashes[n], keys[n])).into());

        assert!(relay.administer(settle(0, Some(NOW + 1))).is_err());
        assert!(relay.administer(settle(0, Some(0))).is_err());
        relay.administer(settle(0, Some(NOW - 5))).unwrap();
        relay.administer(settle(1, None)).unwrap();
        assert!(relay.administer(settle(1, None)).is_err());
        // An answer of the node that was on its way meanwhile changes nothing.
        assert!(relay.settle(&keys[1], &quote(1)).await.is_err());
        assert_eq!(relay.administer(Admin::Unknown), Ok(vec![]));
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
        let again = relay.update(&Signer::new(3).public(), |_, _| Ok(again));
        assert!(again.is_err());
    }

    #[tokio::test]
    async fn commands_reach_a_running_relay_and_take_effect_before_they_are_acknowledged() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let key = Signer::new(1).public();
        relay.update(&key, |_, _| Ok(pass(&[HOST]))).unwrap();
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
