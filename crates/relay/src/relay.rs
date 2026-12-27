//! The state of a running relay: the ledger in memory and on disk, and the node its invoices come from.

use crate::{
    auth::{Refusal, public_key},
    ledger::{self, Book, Invoice, Pass, Removed},
    limits::Usage,
    lnd::{InvoiceError, Invoices, Lnd},
    machine::Machine,
    operations::Operations,
    policy::{Inventory, Pace, canonical},
    settings::Settings,
    timing::{Limits, timing},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, Weak},
};
use tokio::sync::{OwnedMutexGuard, watch};

/// Locks shared state. A holder that panicked may have left it half changed, so nobody goes on with it.
pub fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("no holder of this lock panicked")
}

pub struct State {
    pub book: Book,
    /// Cleared when a write may not survive a crash. Nothing is served from a ledger in doubt.
    pub durable: bool,
    /// The starts behind this state. The last one is this process, with the number of the last change.
    pub starts: Vec<ledger::Start>,
    /// The number that `starts.json` holds. It is behind only after a change whose number could not be written,
    /// and until it is, no copy is made.
    pub numbered: u64,
    /// Keys a new invoice is being made for.
    pub issuing: BTreeSet<String>,
    /// Payment hashes given up without the node's word on them, kept for investigation.
    pub missing: BTreeSet<String>,
    /// Payment hashes of quotes the node has no record of, as of its last answer.
    pub unknown: BTreeSet<String>,
    /// Payment hashes of open quotes that the node said, since the start, can still be paid, and
    /// did not forget since.
    pub answered: BTreeSet<String>,
    pub blocked: BTreeSet<String>,
    pub removed: Removed,
    /// By relay key and host, how often the operator removed it since the start. A connection from before a
    /// removal ends, even when the host was recorded again since.
    pub removals: BTreeMap<String, BTreeMap<String, u64>>,
    pub pace: Pace,
    pub changes: watch::Sender<()>,
}

impl State {
    /// The number of the last change.
    pub fn number(&self) -> u64 {
        self.starts.last().map_or(0, |start| start.number)
    }

    /// Checks 3 and 4 of `WIR-6`, and the part of check 5 that is known by name. Returns the pass's
    /// expiry.
    pub fn allowed(&self, key: &str, host: &str, now: u64) -> Result<u64, Refusal> {
        let pass = self.book.get(key).filter(|pass| self.durable && pass.active(now)).ok_or(Refusal::Pass)?;
        // The removal decides, whether or not the pass itself could be stored without the host.
        if !pass.hosts.contains(host) || self.is_removed(key, host) {
            return Err(Refusal::Destination);
        }
        if self.blocked.contains(host) {
            return Err(Refusal::Address);
        }
        Ok(pass.expires)
    }

    pub fn is_removed(&self, key: &str, host: &str) -> bool {
        self.removed.get(key).is_some_and(|hosts| hosts.contains(host))
    }

    pub fn removals(&self, key: &str, host: &str) -> u64 {
        self.removals.get(key).and_then(|hosts| hosts.get(host)).copied().unwrap_or(0)
    }

    /// The open quotes of which nobody knows since the start whether they were paid. While there are any, a
    /// relay restored from a copy may still owe somebody a pass.
    pub fn unanswered(&self) -> usize {
        let quotes = self.book.values().filter_map(|pass| pass.pending.as_ref());
        quotes.filter(|quote| !self.answered.contains(&quote.hash)).count()
    }

    /// Whether the operator blocked one of these addresses.
    pub fn blocks(&self, answers: &[SocketAddr]) -> bool {
        answers.iter().any(|answer| self.blocked.contains(&answer.ip().to_string()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeState {
    Checking,
    Unavailable,
    Ready,
    WrongNode,
}

pub struct Relay<B = Lnd> {
    pub url: String,
    pub config: Settings,
    pub limits: Limits,
    pub machine: Machine,
    pub invoices: B,
    pub state: Mutex<State>,
    pub node: watch::Sender<NodeState>,
    /// By payment hash, the turns of those who ask the node about a quote now.
    turns: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    pub usage: Usage,
    pub operations: Operations,
    /// The state directory, locked against a second process.
    pub directory: File,
}

impl Relay {
    pub fn open(url: &str, config: &Settings, limits: &Limits, machine: Machine) -> Result<Self, String> {
        let invoices = config.invoice_client(limits)?;
        Self::load(url, config, limits, machine, invoices).map_err(|()| {
            if ledger::lost(config) == Ok(true) {
                "the state directory is not the one that newest.json was made from, or is older, or lacks records \
                 that a copy may still hold: restore the copy"
            } else {
                "pass storage unavailable, invalid or already in use"
            }
            .into()
        })
    }
}

impl<B: Invoices> Relay<B> {
    pub fn load(
        url: &str,
        config: &Settings,
        limits: &Limits,
        machine: Machine,
        invoices: B,
    ) -> Result<Self, ()> {
        let dir = &config.state_dir;
        let directory = File::open(dir).map_err(|_| ())?;
        directory.try_lock().map_err(|_| ())?;
        if ledger::lost(config)? {
            return Err(());
        }
        let saved: Option<Book> = ledger::load(&dir.join("passes.json"))?;
        let restart = saved.is_some();
        let mut book = saved.unwrap_or_default();
        let blocked: BTreeSet<String> = ledger::load(&dir.join("blocked.json"))?.unwrap_or_default();
        let removed: Removed = ledger::load(&dir.join("removed.json"))?.unwrap_or_default();
        let missing = ledger::load(&dir.join("missing.json"))?.unwrap_or_default();
        let mut starts = ledger::starts(dir)?;
        ledger::start(&mut starts)?;
        let mut invoices_seen = BTreeSet::new();
        for (key, pass) in &book {
            if public_key(key).is_none()
                || pass.hosts.len() > timing().max_destinations
                || pass.hosts.iter().any(|host| !canonical(host))
                || pass.invoice_hash().is_some_and(|hash| !invoices_seen.insert(hash))
            {
                return Err(());
            }
        }
        if blocked.iter().chain(removed.values().flatten()).any(|host| !canonical(host)) {
            return Err(());
        }
        // A removal stands even if the pass still lists the host, as it does after a stop between the
        // two writes.
        for (key, hosts) in &removed {
            if let Some(pass) = book.get_mut(key) {
                pass.hosts.retain(|host| !hosts.contains(host));
            }
        }
        if !restart {
            ledger::replace(dir, "passes.json", &book)?;
            directory.sync_all().map_err(|_| ())?;
        }
        Ok(Self {
            url: url.into(),
            config: config.clone(),
            limits: limits.clone(),
            machine,
            invoices,
            state: Mutex::new(State {
                book,
                durable: true,
                starts,
                numbered: 0,
                issuing: BTreeSet::new(),
                missing,
                unknown: BTreeSet::new(),
                answered: BTreeSet::new(),
                blocked,
                removed,
                removals: BTreeMap::new(),
                pace: Pace::new(restart, limits.paced_destinations),
                changes: watch::channel(()).0,
            }),
            node: watch::channel(NodeState::Checking).0,
            turns: Mutex::default(),
            usage: Usage::new(limits),
            operations: Operations::default(),
            directory,
        })
    }

    pub fn now(&self) -> u64 {
        (self.machine.clock)()
    }

    /// Replaces one file of the ledger. When the replacement cannot be made, the old one stands. When
    /// it may not survive a crash, the whole ledger is in doubt until a restart.
    pub fn store(&self, state: &mut State, name: &str, data: &impl Serialize) -> Result<(), ()> {
        ledger::replace(&self.config.state_dir, name, data)?;
        state.durable = self.directory.sync_all().is_ok();
        if let Some(start) = state.starts.last_mut() {
            start.number += 1;
        }
        if self.operations.copied_since_start() {
            let excess = state.starts.len().saturating_sub(ledger::STARTS_KEPT);
            state.starts.drain(..excess);
        }
        // The change stands without its number. Only a copy has to wait for that.
        let _ = self.store_number(state);
        state.changes.send_replace(());
        state.durable.then_some(()).ok_or(())
    }

    /// Makes `starts.json` say how far the stored state is. Without that no copy may be made of it.
    pub fn store_number(&self, state: &mut State) -> Result<(), ()> {
        if state.durable && state.numbered != state.number() {
            ledger::replace(&self.config.state_dir, ledger::STARTS, &state.starts)?;
            state.durable = self.directory.sync_all().is_ok();
            state.numbered = state.number();
        }
        state.durable.then_some(()).ok_or(())
    }

    pub fn commit(&self, state: &mut State, key: &str, pass: Pass) -> Result<Pass, ()> {
        if let Some(hash) = pass.invoice_hash()
            && state.book.iter().any(|(other, p)| other != key && p.invoice_hash() == Some(hash))
        {
            return Err(());
        }
        let mut next = state.book.clone();
        next.insert(key.into(), pass.clone());
        self.store(state, "passes.json", &next)?;
        state.book = next;
        Ok(pass)
    }

    /// Changes one pass under the lock, and returns only once the change is durable.
    pub fn update(
        &self,
        key: &str,
        edit: impl FnOnce(Option<Pass>, &State) -> Result<Pass, ()>,
    ) -> Result<Pass, ()> {
        let mut state = held(&self.state);
        if !state.durable {
            return Err(());
        }
        let pass = edit(state.book.get(key).cloned(), &state)?;
        self.commit(&mut state, key, pass)
    }

    /// Passes a node's answer on, and keeps what a failure says about the node itself.
    pub fn invoice_result<T>(&self, result: Result<T, InvoiceError>) -> Result<T, ()> {
        result.map_err(|error| {
            let node = match error {
                InvoiceError::WrongNode => NodeState::WrongNode,
                InvoiceError::Unavailable => NodeState::Unavailable,
                InvoiceError::Invalid | InvoiceError::Missing => return,
            };
            let state = held(&self.state);
            if !self.wrong_node() {
                self.node.send_replace(node);
                if node == NodeState::WrongNode {
                    state.changes.send_replace(());
                }
            }
        })
    }

    pub fn wrong_node(&self) -> bool {
        *self.node.borrow() == NodeState::WrongNode
    }

    pub async fn wait_for_wrong_node(&self) {
        let _ = self.node.subscribe().wait_for(|node| *node == NodeState::WrongNode).await;
    }

    pub async fn reconcile_once(&self) -> Result<(), ()> {
        let observed = self.node.subscribe();
        if self.wrong_node() {
            return Err(());
        }
        self.invoice_result(self.invoices.verify().await)?;
        let pending: Vec<_> = held(&self.state)
            .book
            .iter()
            .filter_map(|(key, pass)| Some((key.clone(), pass.pending.clone()?)))
            .collect();
        for (key, invoice) in pending {
            let _ = self.settle(&key, &invoice).await;
            if self.wrong_node() {
                return Err(());
            }
        }
        // Serialize with failures. A newer node error wins over this sweep.
        let _state = held(&self.state);
        if observed.has_changed().map_err(|_| ())? {
            return Err(());
        }
        self.node.send_replace(NodeState::Ready);
        Ok(())
    }

    pub async fn reconcile(&self) {
        let mut tick = tokio::time::interval(self.limits.settlement_poll);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if self.reconcile_once().await.is_err() && self.wrong_node() {
                return;
            }
        }
    }

    pub fn sales_open(&self) -> bool {
        self.config.sales_enabled
            && held(&self.state).durable
            && *self.node.borrow() == NodeState::Ready
            && self.deliverable()
    }

    /// Whether what the relay knows of its addresses lets a new pass record and dial at all.
    pub fn deliverable(&self) -> bool {
        Inventory::load(&self.config.inventory_file).is_ok_and(|inventory| inventory.valid_until > self.now())
            && (self.machine.interfaces)().is_some()
    }

    /// One question about a quote at a time. Whoever holds the turn asks the node and applies the answer, so
    /// that no answer finds its quote decided by another one meanwhile.
    pub async fn turn(&self, hash: &str) -> OwnedMutexGuard<()> {
        let turn = {
            let mut turns = held(&self.turns);
            turns.retain(|_, turn| turn.strong_count() > 0);
            let turn = turns.get(hash).and_then(Weak::upgrade).unwrap_or_default();
            turns.insert(hash.to_owned(), Arc::downgrade(&turn));
            turn
        };
        turn.lock_owned().await
    }

    /// Asks the node about one quote and records what it says (`PAS-11`). An error means that nobody
    /// can tell, and the quote stands.
    pub async fn settle(&self, key: &str, invoice: &Invoice) -> Result<Pass, ()> {
        let _turn = self.turn(&invoice.hash).await;
        {
            // Whoever had the turn before may have decided it.
            let state = held(&self.state);
            let pass = state.book.get(key).filter(|_| state.durable).ok_or(())?;
            if pass.pending.as_ref().is_none_or(|quote| quote.hash != invoice.hash) {
                return Ok(pass.clone());
            }
        }
        let result = self.invoices.settlement(&invoice.hash, invoice.sats, &invoice.invoice).await;
        if result == Err(InvoiceError::Missing) {
            let mut state = held(&self.state);
            state.unknown.insert(invoice.hash.clone());
            state.answered.remove(&invoice.hash);
        }
        let settlement = self.invoice_result(result)?;
        let mut state = held(&self.state);
        state.unknown.remove(&invoice.hash);
        if !state.durable || self.wrong_node() {
            return Err(());
        }
        let pass = state.book.get(key).cloned().ok_or(())?;
        match settlement {
            Some(at) => self.conclude(&mut state, key, pass, at),
            None => {
                state.answered.insert(invoice.hash.clone());
                Ok(pass)
            }
        }
    }

    /// Ends a quote: paid at `at`, or lapsed unpaid when that is 0.
    pub fn conclude(&self, state: &mut State, key: &str, mut pass: Pass, at: u64) -> Result<Pass, ()> {
        let invoice = pass.pending.take().ok_or(())?;
        pass.expires = match at {
            0 => 0,
            at if at <= self.now() => at.checked_add(invoice.length).ok_or(())?,
            _ => return Err(()),
        };
        state.answered.remove(&invoice.hash);
        pass.bound_invoice = Some(invoice.hash);
        self.commit(state, key, pass)
    }

    /// Ends a pass for good (`PAS-5`, `PAS-9`). A key without one has nothing to revoke, and one that is
    /// revoked already needs no change.
    pub fn revoke(&self, key: &str) -> Result<(), ()> {
        let mut state = held(&self.state);
        let pass = state.book.get(key).filter(|pass| state.durable && pass.pending.is_none());
        let mut pass = pass.filter(|pass| pass.began()).ok_or(())?.clone();
        if !pass.revoked {
            pass.revoked = true;
            self.commit(&mut state, key, pass)?;
        }
        Ok(())
    }
}
