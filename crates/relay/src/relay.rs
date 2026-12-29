//! The state of a running relay: the ledger in memory and on disk, and the node its invoices come from.

use crate::{
    auth::Refusal,
    bolt11::payable_until,
    dns,
    ledger::{self, Edit, Invoice, Pass, Records, Tidied},
    limits::Usage,
    lnd::{InvoiceError, Invoices, Lnd},
    log,
    machine::Machine,
    operations::Operations,
    policy::{Inventory, Pace},
    settings::Settings,
    timing::{Limits, timing},
};
use futures_util::future::join_all;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{
    sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore, watch},
    time::{Instant, timeout_at},
};

/// Ends the wait of somebody who holds a place meanwhile. `None` waits as long as it takes.
pub async fn within<T>(until: Option<Instant>, wait: impl Future<Output = T>) -> Result<T, ()> {
    match until {
        Some(until) => timeout_at(until, wait).await.map_err(|_| ()),
        None => Ok(wait.await),
    }
}

/// Locks shared state. A holder that panicked may have left it half changed, so nobody goes on with it.
pub fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("no holder of this lock panicked")
}

pub struct State {
    pub records: Records,
    /// Cleared when a write may not survive a crash. Nothing is served from a ledger in doubt.
    pub durable: bool,
    /// A recovery comparison found different records or starts on disk.
    pub ledger_mismatch: bool,
    /// The starts behind this state. The last one is this process, with the number of the last change.
    pub starts: Vec<ledger::Start>,
    /// The number that `starts.json` holds. It is behind only after a change whose number could not be written,
    /// and until it is, no copy is made.
    pub numbered: u64,
    /// The starts last read from disk or written there by this process.
    stored_starts: Vec<ledger::Start>,
    /// Keys a new invoice is being made for.
    pub issuing: BTreeSet<String>,
    /// Payment hashes of quotes the node has no record of, as of its last answer.
    pub unknown: BTreeSet<String>,
    /// Payment hashes of open quotes about which the relay could make nothing of the node's last answer.
    pub unreadable: BTreeSet<String>,
    /// Payment hashes of open quotes that the node said, since the start, can still be paid, and
    /// did not forget since. With each, when it said so last.
    pub answered: BTreeMap<String, Instant>,
    /// By payment hash, the length of each pass that the operator settled by hand since the start. The quote that
    /// named it is gone, and a command that is repeated has to find its own result.
    pub lengths: BTreeMap<String, u64>,
    /// Set once the relay has ended its connections. No change begins after that.
    pub closed: bool,
    /// Whether the node failed to make the last invoice it was asked for, although it answers.
    pub no_invoices: bool,
    /// Since when a change is being written.
    pub writing: Option<Instant>,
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

    /// Lets a stored change count. The tunnels that it ends are told.
    fn apply(&mut self, records: Records, edit: &Edit) {
        self.records = records;
        match edit {
            Edit::Pass(_, Pass { pending: None, bound_invoice: Some(hash), .. }) => {
                self.answered.remove(hash);
                self.unknown.remove(hash);
                self.unreadable.remove(hash);
            }
            Edit::Tidy(records) => {
                for quote in records.iter().filter_map(|record| record.was.pending.as_ref()) {
                    self.answered.remove(&quote.hash);
                    self.unknown.remove(&quote.hash);
                    self.unreadable.remove(&quote.hash);
                }
            }
            Edit::Refuse { pass, host } => {
                *self.removals.entry(pass.clone()).or_default().entry(host.clone()).or_default() += 1;
            }
            _ => {}
        }
        if let Some(start) = self.starts.last_mut() {
            start.number += 1;
        }
        self.changes.send_replace(());
    }

    /// Checks 3 and 4 of `WIR-6`, and the part of check 5 that is known by name. Returns the pass's
    /// expiry.
    pub fn allowed(&self, key: &str, host: &str, now: u64) -> Result<u64, Refusal> {
        let pass = self
            .records
            .passes
            .get(key)
            .filter(|pass| self.durable && pass.active(now))
            .ok_or(Refusal::Pass)?;
        // The removal decides, whether or not the pass itself could be stored without the host.
        if !pass.hosts.contains(host) || self.is_removed(key, host) {
            return Err(Refusal::Destination);
        }
        if self.records.blocked.contains(host) {
            return Err(Refusal::Address);
        }
        Ok(pass.expires)
    }

    /// Whether the open quote of a key is still the one with this payment hash.
    pub fn quoted(&self, key: &str, hash: &str) -> bool {
        let pass = self.records.passes.get(key);
        pass.and_then(|pass| pass.pending.as_ref()).is_some_and(|quote| quote.hash == hash)
    }

    pub fn is_removed(&self, key: &str, host: &str) -> bool {
        self.records.removed.get(key).is_some_and(|hosts| hosts.contains(host))
    }

    pub fn removals(&self, key: &str, host: &str) -> u64 {
        self.removals.get(key).and_then(|hosts| hosts.get(host)).copied().unwrap_or(0)
    }

    /// The open quotes of which nobody knows since the start whether they were paid. While there are any, a
    /// relay restored from a copy may still owe somebody a pass.
    pub fn unanswered(&self) -> usize {
        let quotes = self.records.passes.values().filter_map(|pass| pass.pending.as_ref());
        quotes.filter(|quote| !self.answered.contains_key(&quote.hash)).count()
    }

    /// The keys that have a paid pass now. An unpaid quote holds no place.
    pub fn active(&self, now: u64) -> impl Iterator<Item = &str> {
        let passes = self.records.passes.iter();
        passes.filter(move |(_, pass)| pass.active(now)).map(|(key, _)| key.as_str())
    }

    /// What was `admitted` of these answers, unless the operator blocked one of them.
    pub fn unblocked(
        &self,
        answers: &[SocketAddr],
        admitted: Result<SocketAddr, Refusal>,
    ) -> Result<SocketAddr, Refusal> {
        if self.blocks(answers) { Err(Refusal::Address) } else { admitted }
    }

    /// Whether the operator blocked one of these addresses.
    pub fn blocks(&self, answers: &[SocketAddr]) -> bool {
        answers.iter().any(|answer| self.records.blocked.contains(&answer.ip().to_string()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeState {
    Checking,
    Unavailable,
    Ready,
    WrongNode,
}

/// The right to change the ledger. While it is held, nobody else does, so what its holder read stays true. The
/// worker of a change shares it.
pub struct Writer {
    turn: Arc<OwnedMutexGuard<()>>,
    /// The turn of `newest.json`, for a change that was made there first. No copy may be made before the state has
    /// it as well.
    copy: Option<Arc<OwnedMutexGuard<()>>>,
    until: Instant,
}

struct Queue {
    available: Arc<Semaphore>,
    holders: usize,
}

/// A place in a queue, including while waiting to take a turn.
pub struct Turn<'a> {
    queues: &'a Mutex<HashMap<String, Queue>>,
    key: &'a str,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut queues = held(self.queues);
        drop(self.permit.take());
        let queue = queues.get_mut(self.key).expect("a holder keeps its queue");
        queue.holders -= 1;
        if queue.holders == 0 {
            queues.remove(self.key);
        }
    }
}

impl Writer {
    pub fn after(self, copy: OwnedMutexGuard<()>) -> Self {
        Self { copy: Some(copy.into()), ..self }
    }
}

/// Replaces one file of the ledger, and only then lets the change count. When the replacement cannot be made, the
/// old one stands. When it may not survive a crash, the whole ledger is in doubt until a restart.
fn write(state: &Mutex<State>, dir: &Path, directory: &File, edit: Edit, trim: bool) -> Result<(), ()> {
    let records = held(state).records.clone();
    let records = records.write(dir, &edit)?;
    let durable = directory.sync_all().is_ok();
    {
        let mut state = held(state);
        state.durable &= durable;
        state.apply(records, &edit);
        if trim {
            let excess = state.starts.len().saturating_sub(ledger::STARTS_KEPT);
            state.starts.drain(..excess);
        }
    }
    // The change stands without its number. Only a copy has to wait for that.
    let _ = store_number(state, dir, directory);
    durable.then_some(()).ok_or(())
}

/// Makes `starts.json` say how far the stored state is.
fn store_number(state: &Mutex<State>, dir: &Path, directory: &File) -> Result<(), ()> {
    let starts = {
        let state = held(state);
        if !state.durable || state.numbered == state.number() {
            return state.durable.then_some(()).ok_or(());
        }
        state.starts.clone()
    };
    write_number(state, dir, directory, starts)
}

fn write_number(
    state: &Mutex<State>,
    dir: &Path,
    directory: &File,
    starts: Vec<ledger::Start>,
) -> Result<(), ()> {
    ledger::replace(dir, ledger::STARTS, &starts)?;
    let durable = directory.sync_all().is_ok();
    let mut state = held(state);
    state.durable &= durable;
    state.numbered = starts.last().map_or(0, |start| start.number);
    state.stored_starts = starts;
    durable.then_some(()).ok_or(())
}

pub struct Relay<B = Lnd> {
    pub url: String,
    pub config: Settings,
    pub limits: Limits,
    pub machine: Machine,
    pub invoices: B,
    pub state: Arc<Mutex<State>>,
    /// Held by whoever changes the ledger.
    writing: Arc<tokio::sync::Mutex<()>>,
    pub node: watch::Sender<NodeState>,
    /// Set once the relay ends.
    pub stopping: watch::Sender<bool>,
    /// The turns of those who ask now: the node about a quote, by its payment hash, or the resolver for a pass.
    turns: Mutex<HashMap<String, Queue>>,
    pub usage: Usage,
    pub operations: Operations,
    /// The state directory, locked against a second process.
    pub directory: Arc<File>,
}

impl Relay {
    pub fn open(url: &str, config: &Settings, limits: &Limits, machine: Machine) -> Result<Self, String> {
        let invoices = config.invoice_client(limits)?;
        Self::load(url, config, limits, machine, invoices).map_err(|()| {
            if ledger::lost(config) == Ok(true) {
                ledger::LOST
            } else {
                "pass storage unavailable, invalid or already in use: check-config names a damaged entry"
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
        let restart = dir.join("passes.json").try_exists().map_err(|_| ())?;
        let mut records = Records::read(dir).map_err(|_| ())?;
        let stored_starts = ledger::starts(dir)?;
        let mut starts = stored_starts.clone();
        ledger::start(&mut starts)?;
        // A removal stands even if the pass still lists the host, as it does after a stop between the
        // two writes.
        records.exclude_removed();
        if !restart {
            ledger::replace(dir, "passes.json", &records.passes)?;
            directory.sync_all().map_err(|_| ())?;
        }
        let operations = Operations::default();
        operations.inventory.keep(Instant::now(), Inventory::load(&config.inventory_file));
        Ok(Self {
            url: url.into(),
            config: config.clone(),
            limits: limits.clone(),
            machine,
            invoices,
            state: Arc::new(Mutex::new(State {
                records,
                durable: true,
                ledger_mismatch: false,
                starts,
                numbered: 0,
                stored_starts,
                issuing: BTreeSet::new(),
                unknown: BTreeSet::new(),
                unreadable: BTreeSet::new(),
                answered: BTreeMap::new(),
                lengths: BTreeMap::new(),
                closed: false,
                no_invoices: false,
                writing: None,
                removals: BTreeMap::new(),
                pace: Pace::new(restart, limits.paced_destinations),
                changes: watch::channel(()).0,
            })),
            writing: Arc::default(),
            node: watch::channel(NodeState::Checking).0,
            stopping: watch::channel(false).0,
            turns: Mutex::default(),
            usage: Usage::new(limits),
            operations,
            directory: directory.into(),
        })
    }

    pub fn now(&self) -> u64 {
        (self.machine.clock)()
    }

    /// Waits for the change in hand, for as long as a request may wait for the ledger.
    pub async fn writer(&self) -> Result<Writer, ()> {
        let until = Instant::now() + self.limits.ledger_timeout;
        let turn = timeout_at(until, self.writing.clone().lock_owned()).await.map_err(|_| ())?;
        let state = held(&self.state);
        (state.durable && !state.closed).then(|| Writer { turn: turn.into(), copy: None, until }).ok_or(())
    }

    /// Makes one change of the ledger, and returns once it is durable. A worker writes it, so that a slow volume
    /// holds up no connection. The change goes on, and counts, even if nobody waits for its end.
    pub async fn store(&self, writer: &Writer, edit: Edit) -> Result<(), ()> {
        let (turns, state) = ((writer.turn.clone(), writer.copy.clone()), self.state.clone());
        let (dir, directory) = (self.config.state_dir.clone(), self.directory.clone());
        let trim = self.operations.copied_since_start();
        held(&self.state).writing = Some(Instant::now());
        let written = tokio::task::spawn_blocking(move || {
            let _turns = turns;
            let result = write(&state, &dir, &directory, edit, trim);
            held(&state).writing = None;
            result
        });
        timeout_at(writer.until, written).await.map_err(|_| ())?.map_err(|_| ())?
    }

    /// Makes the ledger durable after a write that may not be, if the disk still holds the same: a sync that failed
    /// is not made good by a later one, so every file is written anew. The worker keeps the ledger to itself even if
    /// the caller stops waiting for the volume.
    pub async fn recover_ledger_once(&self) {
        let Ok(turn) = self.writing.clone().try_lock_owned() else { return };
        let (mut records, stored_starts, starts) = {
            let state = held(&self.state);
            if state.durable || state.ledger_mismatch || state.closed {
                return;
            }
            (state.records.clone(), state.stored_starts.clone(), state.starts.clone())
        };
        let (dir, directory, state) =
            (self.config.state_dir.clone(), self.directory.clone(), self.state.clone());
        let _ = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let mut on_disk = Records::read(&dir).map_err(|_| ())?;
            records.exclude_removed();
            on_disk.exclude_removed();
            if records != on_disk || stored_starts != ledger::starts(&dir)? {
                held(&state).ledger_mismatch = true;
                log(format_args!(
                    "the ledger on disk differs from memory: check state_dir before restarting"
                ));
                return Err(());
            }
            records.store(&dir)?;
            write_number(&state, &dir, &directory, starts)?;
            let mut state = held(&state);
            state.records = records;
            state.durable = true;
            state.changes.send_replace(());
            Ok(())
        })
        .await;
    }

    /// Ready once the relay ends.
    pub async fn stopped(&self) {
        let _ = self.stopping.subscribe().wait_for(|stopping| *stopping).await;
    }

    /// What `work` comes to, or nothing if the relay ends first.
    pub async fn unless_stopped<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! { biased;
            _ = self.stopped() => None,
            done = work => Some(done),
        }
    }

    /// Ends the connections, answers the requests in hand, and waits for the last change of the ledger and its copy,
    /// all by one deadline. Fails if any of these is missing then. A client that does not take its answer or its
    /// Close is no failure.
    pub async fn stop(&self) -> Result<(), String> {
        let Limits { stop_timeout, ledger_timeout, copy_timeout, total_connections, .. } = self.limits;
        let start = Instant::now();
        let until = start + stop_timeout;
        self.stopping.send_replace(true);
        let mut answering = self.usage.answering.subscribe();
        let ended = async {
            let _ = self.usage.total.acquire_many(total_connections as u32).await;
            let _ = self.usage.controls.acquire_many(self.limits.control_connections as u32).await;
            let _ = answering.wait_for(|requests| *requests == 0).await;
        };
        // The rest of the time is for the ledger and its copy.
        let _ = timeout_at(start + stop_timeout.saturating_sub(ledger_timeout + copy_timeout), ended).await;
        held(&self.state).closed = true;
        let stored = timeout_at(until, self.writing.lock()).await.map(drop);
        stored.map_err(|_| "it stopped before the state volume had taken the last change of the ledger")?;
        if !self.last_change_copied(until).await {
            return Err("it stopped before newest.json held the last change of the ledger".into());
        }
        if *self.usage.answering.borrow() > 0 {
            return Err("it stopped before every request had its answer".into());
        }
        Ok(())
    }

    /// Whether a change has been on its way to the disk for too long.
    pub fn overdue(&self) -> bool {
        held(&self.state).writing.is_some_and(|since| since.elapsed() >= self.limits.ledger_timeout)
    }

    /// All records, with the starts behind them, once `starts.json` says how far they are. Without that no copy may
    /// be made of them.
    pub async fn numbered(&self) -> Result<(Vec<ledger::Start>, Records), ()> {
        let numbered = || {
            let state = held(&self.state);
            let current = state.durable && state.numbered == state.number();
            current.then(|| (state.starts.clone(), state.records.clone())).ok_or(())
        };
        if let Ok(records) = numbered() {
            return Ok(records);
        }
        let turn = self.writing.clone().lock_owned().await;
        let (dir, directory, state) =
            (self.config.state_dir.clone(), self.directory.clone(), self.state.clone());
        let written = tokio::task::spawn_blocking(move || (store_number(&state, &dir, &directory), turn));
        let (stored, _turn) = written.await.map_err(|_| ())?;
        stored?;
        numbered()
    }

    /// Changes one pass, and returns only once the change is durable.
    pub async fn update(
        &self,
        key: &str,
        edit: impl FnOnce(Option<Pass>, &State) -> Result<Pass, ()>,
    ) -> Result<Pass, ()> {
        let writer = self.writer().await?;
        let pass = {
            let state = held(&self.state);
            edit(state.records.passes.get(key).cloned(), &state)?
        };
        self.store(&writer, Edit::Pass(key.into(), pass.clone())).await?;
        Ok(pass)
    }

    /// Passes a node's answer on, and keeps what a failure says about the node itself.
    pub fn invoice_result<T>(&self, result: Result<T, InvoiceError>) -> Result<T, ()> {
        result.map_err(|error| {
            let node = match error {
                InvoiceError::WrongNode => NodeState::WrongNode,
                InvoiceError::Unavailable => NodeState::Unavailable,
                InvoiceError::Invalid | InvoiceError::Missing => return,
            };
            let _state = held(&self.state);
            let known = self.wrong_node();
            // Each sight of another node counts, so that a probe that began before it cannot end the pause.
            if !known || node == NodeState::WrongNode {
                self.node.send_replace(node);
            }
            if !known && node == NodeState::WrongNode {
                log(format_args!(
                    "the node at lnd_host is not the one expected_node_pubkey names: sales pause"
                ));
            }
        })
    }

    /// Keeps whether the node makes invoices. While it does not, sales pause until the next round of questions, and
    /// then somebody may try again.
    pub fn keep_issued<T>(&self, issued: &Result<T, InvoiceError>) {
        let mut state = held(&self.state);
        match issued {
            Ok(_) => state.no_invoices = false,
            Err(InvoiceError::Invalid | InvoiceError::Missing) => {
                state.no_invoices = true;
                if !self.wrong_node() {
                    self.node.send_replace(NodeState::Unavailable);
                }
            }
            Err(InvoiceError::Unavailable | InvoiceError::WrongNode) => {}
        }
    }

    /// Whether another node than the expected one answered last. Nothing it says about an invoice counts.
    pub fn wrong_node(&self) -> bool {
        *self.node.borrow() == NodeState::WrongNode
    }

    /// Checks the node, and returns the time of the newest block it knows; 0 if it names none.
    pub async fn newest_block(&self) -> Result<u64, ()> {
        self.invoice_result(async { self.asking().await?.verify().await }.await)
    }

    pub async fn reconcile_once(&self) -> Result<(), ()> {
        let mut observed = self.node.subscribe();
        self.newest_block().await?;
        {
            // A failure that came meanwhile wins over this answer.
            let state = held(&self.state);
            if observed.has_changed().map_err(|_| ())? {
                return Err(());
            }
            if self.wrong_node() {
                self.node.send_replace(NodeState::Checking);
                observed.mark_unchanged();
                log(format_args!("the expected node answers again"));
            }
            // Only the first round since the start has to end before the relay sells.
            if state.unanswered() == 0 {
                self.node.send_replace(NodeState::Ready);
                observed.mark_unchanged();
            }
        }
        let mut pending: Vec<_> = held(&self.state)
            .records
            .passes
            .iter()
            .filter_map(|(key, pass)| Some((key.clone(), pass.pending.clone()?)))
            .collect();
        // Those whose time ends first, because they may be about to give their places back.
        pending.sort_by_cached_key(|(_, invoice)| payable_until(&invoice.invoice));
        let (lapsed, mut since) = (Mutex::default(), Instant::now());
        let mut chunks = pending.chunks(self.limits.node_at_once).peekable();
        while let Some(some) = chunks.next() {
            join_all(some.iter().map(|(key, invoice)| self.settle(key, invoice, Some(&lapsed)))).await;
            // Of a node that does not answer, the next round asks again.
            let failed = observed.has_changed().map_err(|_| ())?;
            if failed || chunks.peek().is_none() || since.elapsed() >= self.limits.lapse_interval {
                since = Instant::now();
                let lapsed = std::mem::take(&mut *held(&lapsed));
                // Nothing counts that another node may have said. What is not stored is asked about again.
                if !lapsed.is_empty() {
                    let writer = self.writer().await?;
                    if !self.wrong_node() {
                        let _ = self.store(&writer, Edit::Tidy(lapsed.into())).await;
                    }
                }
            }
            if failed {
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
            let _ = self.reconcile_once().await;
        }
    }

    pub fn sales_open(&self) -> bool {
        self.config.sales_enabled
            && held(&self.state).durable
            && !self.overdue()
            && *self.node.borrow() == NodeState::Ready
            && self.vacancy(&held(&self.state))
            && self.deliverable()
    }

    /// Whether there is room for one more pass, and a tunnel for it.
    pub fn vacancy(&self, state: &State) -> bool {
        let active = || state.active(self.now());
        active().count() < self.limits.active_passes && self.usage.spare(active())
    }

    /// Whether what the relay knows of its addresses lets a new pass record and dial at all.
    pub fn deliverable(&self) -> bool {
        self.inventory().is_ok_and(|inventory| inventory.valid_until > self.now())
            && (self.machine.interfaces)().is_some()
    }

    /// The node, once it may be asked one more question. A relay that ends asks none, so that each request in hand
    /// waits for the node once at most.
    pub async fn asking(&self) -> Result<&B, InvoiceError> {
        let turn = self.unless_stopped(self.usage.question()).await;
        turn.map(|()| &self.invoices).ok_or(InvoiceError::Unavailable)
    }

    /// The addresses of a host. A pass has only so many names looked up at once. The next one waits, and that
    /// counts as time of its lookup.
    pub async fn lookup(&self, key: &str, host: &str, port: u16) -> Result<Vec<SocketAddr>, Refusal> {
        let until = Instant::now() + timing().dns_timeout;
        let of;
        let _turn = match host.parse::<IpAddr>() {
            Ok(_) => None,
            Err(_) => {
                of = format!("names of {key}");
                let turn = timeout_at(until, self.turn(&of, self.limits.lookups_per_pass)).await;
                Some(turn.map_err(|_| Refusal::ResolverTimeout)?)
            }
        };
        dns::resolve(self.machine.resolver, host, port, until).await
    }

    /// One of so many `places` for the same thing. A quote has one: whoever holds it asks the node and applies the
    /// answer, so that no answer finds its quote decided by another one meanwhile.
    pub async fn turn<'a>(&'a self, of: &'a str, places: usize) -> Turn<'a> {
        let available = {
            let mut turns = held(&self.turns);
            let queue = turns
                .entry(of.to_owned())
                .or_insert_with(|| Queue { available: Arc::new(Semaphore::new(places)), holders: 0 });
            queue.holders += 1;
            queue.available.clone()
        };
        let mut turn = Turn { queues: &self.turns, key: of, permit: None };
        turn.permit = Some(available.acquire_owned().await.expect("nobody closes it"));
        turn
    }

    /// Asks the node about one quote and records what it says (`PAS-11`). An error means that nobody
    /// can tell, and the quote stands. One that ended unpaid goes to `lapsed`, for whoever stores many at once
    /// and can wait; a holder waits for `request_timeout` until the node may be asked.
    pub async fn settle(
        &self,
        key: &str,
        invoice: &Invoice,
        lapsed: Option<&Mutex<Vec<Tidied>>>,
    ) -> Result<Pass, ()> {
        self.settle_quote(key, invoice, lapsed, true).await
    }

    async fn settle_quote(
        &self,
        key: &str,
        invoice: &Invoice,
        lapsed: Option<&Mutex<Vec<Tidied>>>,
        reuse_answer: bool,
    ) -> Result<Pass, ()> {
        let until = lapsed.is_none().then(|| Instant::now() + self.limits.request_timeout);
        let _turn = within(until, self.turn(&invoice.hash, 1)).await?;
        {
            // Whoever had the turn before may have decided it.
            let state = held(&self.state);
            let pass = state.records.passes.get(key).filter(|_| state.durable).ok_or(())?;
            if !state.quoted(key, &invoice.hash) {
                return Ok(pass.clone());
            }
            // The word of a moment ago still holds.
            let last = state.answered.get(&invoice.hash);
            if reuse_answer
                && last.is_some_and(|at| at.elapsed() < self.limits.answer_reuse)
                && !self.wrong_node()
            {
                return Ok(pass.clone());
            }
        }
        let node = within(until, self.asking()).await?;
        let question = async { node?.settlement(&invoice.hash, invoice.sats, &invoice.invoice).await };
        let result = question.await;
        {
            let mut state = held(&self.state);
            let open = state.quoted(key, &invoice.hash);
            match result {
                Err(InvoiceError::Missing) if open => {
                    state.unknown.insert(invoice.hash.clone());
                    state.answered.remove(&invoice.hash);
                    state.unreadable.remove(&invoice.hash);
                }
                Err(InvoiceError::Invalid) if open => {
                    state.unreadable.insert(invoice.hash.clone());
                }
                Ok(_) => {
                    state.unknown.remove(&invoice.hash);
                    state.unreadable.remove(&invoice.hash);
                }
                _ => {}
            }
        }
        let settlement = self.invoice_result(result)?;
        if let Some(lapsed) = lapsed.filter(|_| settlement == Some(0)) {
            let was = held(&self.state).records.passes.get(key).cloned().ok_or(())?;
            if was.pending.as_ref().is_none_or(|quote| quote.hash != invoice.hash) {
                return Ok(was);
            }
            let left =
                Pass { pending: None, expires: 0, bound_invoice: Some(invoice.hash.clone()), ..was.clone() };
            held(lapsed).push(Tidied { key: key.into(), was, left: Some(left.clone()) });
            return Ok(left);
        }
        if let Some(at) = settlement {
            return self.conclude(&self.writer().await?, key, &invoice.hash, at).await;
        }
        let mut state = held(&self.state);
        if !state.durable || self.wrong_node() {
            return Err(());
        }
        if state.quoted(key, &invoice.hash) {
            state.answered.insert(invoice.hash.clone(), Instant::now());
        }
        state.records.passes.get(key).cloned().ok_or(())
    }

    /// Ends the quote with this payment hash: paid at `at`, or lapsed unpaid when that is 0. Meanwhile the key can
    /// have another quote or none, and then it keeps what it has.
    pub async fn conclude(&self, writer: &Writer, key: &str, hash: &str, at: u64) -> Result<Pass, ()> {
        let mut pass = {
            let state = held(&self.state);
            let known = state.records.passes.get(key).filter(|_| state.durable && !self.wrong_node());
            known.cloned().ok_or(())?
        };
        let Some(invoice) = pass.pending.take_if(|quote| quote.hash == hash) else { return Ok(pass) };
        pass.expires = match at {
            0 => 0,
            // The clock of the node can be ahead, by as much as that of a holder.
            at if at <= self.now().saturating_add(timing().auth_skew.as_secs()) => {
                at.checked_add(invoice.length).ok_or(())?
            }
            _ => return Err(()),
        };
        pass.bound_invoice = Some(invoice.hash);
        self.store(writer, Edit::Pass(key.into(), pass.clone())).await?;
        Ok(pass)
    }

    /// Ends a pass for good (`PAS-5`, `PAS-9`). A key without one has nothing to revoke, and one that is
    /// revoked already needs no change.
    pub async fn revoke(&self, key: &str) -> Result<(), ()> {
        let open = held(&self.state).records.passes.get(key).and_then(|pass| pass.pending.clone());
        if let Some(invoice) = open {
            self.settle_quote(key, &invoice, None, false).await?;
        }
        let writer = self.writer().await?;
        let pass = held(&self.state).records.passes.get(key).cloned();
        let mut pass = pass.filter(|pass| pass.pending.is_none() && pass.began()).ok_or(())?;
        if !pass.revoked {
            pass.revoked = true;
            self.store(&writer, Edit::Pass(key.into(), pass)).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Lab, Node};

    #[tokio::test(start_paused = true)]
    async fn the_last_holder_gives_back_the_lookup_queue() {
        let lab = Lab::new();
        let relay = lab.relay(Node::default());
        let key = "names of a pass";
        let first = relay.turn(key, 1).await;
        let until = Instant::now();
        assert!(timeout_at(until, relay.turn(key, 1)).await.is_err());
        assert!(held(&relay.turns).contains_key(key));
        drop(first);
        assert!(!held(&relay.turns).contains_key(key));
    }
}
