//! What visitors and passes are using of the limits right now.

use crate::{auth::Refusal, relay::held, timing::Limits};
use std::{
    collections::{HashMap, VecDeque},
    hash::{BuildHasher, Hash, RandomState},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore, watch},
    time::Instant,
};

pub struct Usage {
    limits: Limits,
    pub total: Arc<Semaphore>,
    pub handshakes: Arc<Semaphore>,
    pub controls: Arc<Semaphore>,
    /// How many requests are being answered. One that waits for its client is not.
    pub answering: watch::Sender<usize>,
    visitors: Mutex<Counts>,
    purchases: Mutex<Counts>,
    records: Mutex<Windows<String>>,
    window_opened: Notify,
    guests: Arc<Mutex<Places>>,
    requests: Arc<Mutex<Places>>,
    fronts: Arc<Mutex<Places>>,
    sessions: Mutex<HashMap<String, usize>>,
    bandwidth: tokio::sync::Mutex<Bucket>,
    questions: tokio::sync::Mutex<Bucket>,
}

impl Usage {
    pub fn new(limits: &Limits) -> Self {
        let counts = |length, cap| {
            let windows = || Windows::new(length, limits.visitor_entries);
            Mutex::new(Counts { cap, visitors: windows(), networks: windows() })
        };
        Self {
            limits: limits.clone(),
            total: Arc::new(Semaphore::new(limits.total_connections)),
            handshakes: Arc::new(Semaphore::new(limits.unauthenticated_connections)),
            controls: Arc::new(Semaphore::new(limits.control_connections)),
            answering: watch::channel(0).0,
            visitors: counts(limits.visitor_window, limits.visitor_connections),
            purchases: counts(limits.purchase_window, limits.visitor_purchases),
            records: Mutex::new(Windows::new(limits.record_window, usize::MAX)),
            window_opened: Notify::new(),
            guests: Arc::default(),
            requests: Arc::default(),
            fronts: Arc::default(),
            sessions: Mutex::new(HashMap::new()),
            bandwidth: tokio::sync::Mutex::new(Bucket::new(limits.total_bytes_per_second)),
            questions: tokio::sync::Mutex::new(Bucket::new(limits.node_questions)),
        }
    }

    /// Counts a request as being answered until this is dropped.
    pub fn answer(&self) -> Answering<'_> {
        self.answering.send_modify(|requests| *requests += 1);
        Answering(&self.answering)
    }

    /// A complete control request holds this place through its reply.
    pub fn control(&self, address: IpAddr) -> Option<(Guest, OwnedSemaphorePermit)> {
        let limits = &self.limits;
        let permit = self.controls.clone().try_acquire_owned().ok()?;
        let guest = Guest::hold(
            &self.requests,
            visitor(address),
            network(address),
            (limits.control_connections, limits.control_per_visitor, limits.control_per_network),
            0,
        )?;
        // The count goes first, so that whoever gets the permit finds room.
        Some((guest, permit))
    }

    /// Counts a connection. Only an IPv6 network has so many visitors that it needs a count of its own.
    pub fn visitor(&self, address: IpAddr) -> bool {
        let wide = address.to_canonical().is_ipv6();
        self.charge(&self.visitors, address, wide.then_some(Share::of(self.limits.network_connections)))
    }

    /// A place for a visitor. The last free ones go only to networks that hold none.
    pub fn guest(&self, address: IpAddr) -> Option<Guest> {
        let limits = &self.limits;
        Guest::hold(
            &self.guests,
            visitor(address),
            network(address),
            (
                limits.unauthenticated_connections,
                limits.unauthenticated_per_visitor,
                limits.unauthenticated_per_network,
            ),
            limits.unauthenticated_reserve,
        )
    }

    /// A place for a front that has not named its visitor yet.
    pub fn front(&self, address: IpAddr) -> Option<Guest> {
        Guest::hold(
            &self.fronts,
            address,
            address,
            (usize::MAX, self.limits.unauthenticated_per_visitor, usize::MAX),
            0,
        )
    }

    /// Counts a new invoice while `open` others wait for payment. The last places for one go only to networks that
    /// asked for none lately, and of a network without a count of its own nobody knows that.
    pub fn purchase(&self, address: IpAddr, open: usize) -> bool {
        let scarce = open + self.limits.pending_reserve >= self.limits.max_pending;
        let share = match scarce {
            true => Share { own: 1, joint: 0 },
            false => Share::of(self.limits.network_purchases),
        };
        self.charge(&self.purchases, address, Some(share))
    }

    /// Counts an attempt by an active pass before its result is known.
    pub fn record(&self, key: &str) -> bool {
        let mut records = held(&self.records);
        let (key, now, before) = (key.to_owned(), Instant::now(), records.deadline());
        if !records.room(key.clone(), Share::of(self.limits.record_attempts_per_pass), now) {
            return false;
        }
        records.count(key, now);
        if before != records.deadline() {
            self.window_opened.notify_one();
        }
        true
    }

    fn charge(&self, counts: &Mutex<Counts>, address: IpAddr, of_network: Option<Share>) -> bool {
        let mut counts = held(counts);
        let before = counts.deadline();
        let allowed = counts.take(address, of_network, Instant::now());
        if before != counts.deadline() {
            self.window_opened.notify_one();
        }
        allowed
    }

    /// Waits until the node may be asked one more question. Whoever came first asks first.
    pub async fn question(&self) {
        self.questions.lock().await.take(&mut 1).await;
    }

    pub async fn expire(&self) {
        loop {
            let now = Instant::now();
            let record_deadline = {
                let mut records = held(&self.records);
                records.prune(now);
                records.deadline()
            };
            let next = [&self.visitors, &self.purchases]
                .into_iter()
                .filter_map(|counts| {
                    let mut counts = held(counts);
                    counts.visitors.prune(now);
                    counts.networks.prune(now);
                    counts.deadline()
                })
                .chain(record_deadline)
                .min();
            if let Some(deadline) = next {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {},
                    _ = self.window_opened.notified() => {},
                }
            } else {
                self.window_opened.notified().await;
            }
        }
    }

    /// Whether a tunnel stays free when each of the `active` passes that holds none takes one.
    pub fn spare<'a>(&self, active: impl IntoIterator<Item = &'a str>) -> bool {
        self.spared(&held(&self.sessions), active, 0)
    }

    /// The same with `more` tunnels besides.
    fn spared<'a>(
        &self,
        sessions: &HashMap<String, usize>,
        active: impl IntoIterator<Item = &'a str>,
        more: usize,
    ) -> bool {
        let waiting = active.into_iter().filter(|key| !sessions.contains_key(*key)).count();
        self.limits.tunnels() > sessions.values().sum::<usize>() + waiting + more
    }

    /// One of the connections a pass may hold at once. The first one only needs a free tunnel. Another one leaves
    /// one for each of the `active` passes that holds none, and `first_tunnels` for those that are yet to be paid.
    pub fn session<'a>(
        &self,
        key: &str,
        active: impl IntoIterator<Item = &'a str>,
    ) -> Result<Session<'_>, Refusal> {
        let mut sessions = held(&self.sessions);
        let free = match sessions.get(key) {
            None => self.spared(&sessions, [], 0),
            Some(count) => {
                *count < self.limits.sessions_per_pass
                    && self.spared(&sessions, active, self.limits.first_tunnels)
            }
        };
        if !free {
            return Err(Refusal::Pace);
        }
        *sessions.entry(key.into()).or_default() += 1;
        Ok(Session { key: key.into(), flow: self.flow() })
    }

    /// The bandwidth of one connection.
    pub fn flow(&self) -> Flow<'_> {
        let bandwidth = tokio::sync::Mutex::new(Bucket::new(self.limits.session_bytes_per_second));
        Flow { usage: self, bandwidth }
    }
}

/// Who a limit counts: an IPv4 address, or an IPv6 /64, which one host can hold whole.
fn visitor(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) >> 64 << 64).into()),
        v4 => v4,
    }
}

/// The network around a visitor, which one customer of a provider can have whole: an IPv4 /24 or an IPv6 /48.
fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) >> 80 << 80).into()),
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) >> 8 << 8).into()),
    }
}

/// How often something may happen in a window, by a count of one's own and by one that several have together.
#[derive(Clone, Copy)]
struct Share {
    own: usize,
    joint: usize,
}
impl Share {
    fn of(most: usize) -> Self {
        Self { own: most, joint: most }
    }
}

/// How often visitors, and the networks around them, did one thing lately. It keeps no more of them than `OPR-5`
/// allows: an address, a count and the end of its window, in memory.
struct Counts {
    /// For one visitor.
    cap: usize,
    visitors: Windows<IpAddr>,
    networks: Windows<IpAddr>,
}
impl Counts {
    fn deadline(&self) -> Option<Instant> {
        self.visitors.deadline().into_iter().chain(self.networks.deadline()).min()
    }

    /// Counts once more, unless the visitor or its network has had its share. What is refused counts for neither, so
    /// one visitor uses up nothing of its neighbours' by asking too often.
    fn take(&mut self, address: IpAddr, of_network: Option<Share>, now: Instant) -> bool {
        let (visitor, network) = (visitor(address), network(address));
        let allowed = self.visitors.room(visitor, Share::of(self.cap), now)
            && of_network.is_none_or(|share| self.networks.room(network, share, now));
        if allowed {
            self.visitors.count(visitor, now);
            if of_network.is_some() {
                self.networks.count(network, now);
            }
        }
        allowed
    }
}

pub struct Answering<'a>(&'a watch::Sender<usize>);

impl Drop for Answering<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|requests| *requests -= 1);
    }
}

#[derive(Default)]
struct Places {
    total: usize,
    visitors: HashMap<IpAddr, usize>,
    networks: HashMap<IpAddr, usize>,
}

pub struct Guest {
    places: Arc<Mutex<Places>>,
    visitor: IpAddr,
    network: IpAddr,
}
impl Guest {
    fn hold(
        places: &Arc<Mutex<Places>>,
        visitor: IpAddr,
        network: IpAddr,
        (total, per_visitor, per_network): (usize, usize, usize),
        reserve: usize,
    ) -> Option<Self> {
        let mut counts = held(places);
        let neighbours = counts.networks.get(&network).copied().unwrap_or_default();
        if counts.total >= total
            || counts.visitors.get(&visitor).is_some_and(|count| *count >= per_visitor)
            || neighbours >= per_network
            || (counts.total >= total - reserve && neighbours != 0)
        {
            return None;
        }
        counts.total += 1;
        *counts.visitors.entry(visitor).or_default() += 1;
        *counts.networks.entry(network).or_default() += 1;
        Some(Self { places: places.clone(), visitor, network })
    }
}
impl Drop for Guest {
    fn drop(&mut self) {
        let mut counts = held(&self.places);
        counts.total -= 1;
        release(&mut counts.visitors, &self.visitor);
        release(&mut counts.networks, &self.network);
    }
}

/// Gives one place back, and forgets a holder of none.
fn release<K: Eq + Hash>(places: &mut HashMap<K, usize>, holder: &K) {
    if let Some(count) = places.get_mut(holder) {
        *count -= 1;
        if *count == 0 {
            places.remove(holder);
        }
    }
}

/// Whose count it is.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Holder<K> {
    One(K),
    /// Whoever finds no room and has this number.
    Several(u64),
}

struct Windows<K> {
    length: Duration,
    /// How many have a count of their own at once. The others are spread over as many counts, and nobody outside
    /// can tell who shares one with whom.
    entries: usize,
    spread: RandomState,
    counts: HashMap<Holder<K>, usize>,
    expires: VecDeque<(Instant, Holder<K>)>,
}
impl<K: Clone + Eq + Hash> Windows<K> {
    fn new(length: Duration, entries: usize) -> Self {
        let spread = RandomState::new();
        Self { length, entries, spread, counts: HashMap::new(), expires: VecDeque::new() }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((_, key)) = self.expires.pop_front_if(|(deadline, _)| *deadline <= now) {
            self.counts.remove(&key);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.expires.front().map(|(deadline, _)| *deadline)
    }

    fn holder(&self, key: K) -> Holder<K> {
        let number = self.spread.hash_one(&key) % self.entries as u64;
        let one = Holder::One(key);
        let own = self.counts.len() < self.entries || self.counts.contains_key(&one);
        if own { one } else { Holder::Several(number) }
    }

    /// Whether `key` may count once more.
    fn room(&mut self, key: K, share: Share, now: Instant) -> bool {
        self.prune(now);
        let holder = self.holder(key);
        let most = if matches!(holder, Holder::One(_)) { share.own } else { share.joint };
        self.counts.get(&holder).copied().unwrap_or(0) < most
    }

    fn count(&mut self, key: K, now: Instant) {
        let holder = self.holder(key);
        *self.counts.entry(holder.clone()).or_insert_with(|| {
            self.expires.push_back((now + self.length, holder));
            0
        }) += 1;
    }
}

pub struct Session<'a> {
    key: String,
    pub flow: Flow<'a>,
}

pub struct Flow<'a> {
    usage: &'a Usage,
    bandwidth: tokio::sync::Mutex<Bucket>,
}
impl Flow<'_> {
    /// Waits until so many bytes may pass, in either direction.
    pub async fn transfer(&self, bytes: usize) {
        self.settle(&mut [bytes; 2]).await;
    }

    /// The same for what is `owed` to the connection's own bucket and to the shared one. Whoever stops waiting finds
    /// there what is left.
    pub async fn settle(&self, [own, shared]: &mut [usize; 2]) {
        // Wait for local capacity first, then join the FIFO for the shared bucket.
        // Only the head waits for shared capacity, including for a large frame.
        self.bandwidth.lock().await.take(own).await;
        self.usage.bandwidth.lock().await.take(shared).await;
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let mut sessions = held(&self.flow.usage.sessions);
        release(&mut sessions, &self.key);
    }
}

struct Bucket {
    updated: Instant,
    rate: f64,
    available: f64,
}
impl Bucket {
    fn new(rate: usize) -> Self {
        Self { updated: Instant::now(), rate: rate as f64, available: rate as f64 }
    }

    async fn take(&mut self, bytes: &mut usize) {
        while *bytes > 0 {
            let chunk = (*bytes).min(self.rate as usize);
            let wait = self.wait(chunk, Instant::now());
            if wait.is_zero() {
                self.available -= chunk as f64;
                *bytes -= chunk;
            } else {
                tokio::time::sleep(wait).await;
            }
        }
    }

    fn wait(&mut self, bytes: usize, now: Instant) -> Duration {
        self.available =
            (self.available + now.duration_since(self.updated).as_secs_f64() * self.rate).min(self.rate);
        self.updated = now;
        Duration::from_secs_f64((bytes as f64 - self.available).max(0.0) / self.rate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> Limits {
        Limits::with(Default::default()).unwrap()
    }

    fn usage() -> Usage {
        Usage::new(&defaults())
    }

    #[test]
    fn visitor_windows_and_key_slots_are_bounded() {
        let usage = usage();
        assert_eq!(usage.total.available_permits(), 192);
        assert_eq!((usage.handshakes.available_permits(), defaults().tunnels()), (64, 128));
        let mut slots = Vec::new();
        for _ in 0..defaults().sessions_per_pass {
            slots.push(usage.session("first", []).unwrap());
        }
        assert!(usage.session("first", []).is_err());
        assert!(usage.session("second", []).is_ok());
        slots.pop();
        assert!(usage.session("first", []).is_ok());
        let tunnels = defaults().tunnels();
        slots.extend((slots.len()..tunnels).map(|n| usage.session(&n.to_string(), []).unwrap()));
        assert!(usage.session("another", []).is_err());
        let address = [192, 0, 2, 1].into();
        for _ in 0..defaults().visitor_connections {
            assert!(usage.visitor(address));
        }
        assert!(!usage.visitor(address));
        for _ in 0..defaults().visitor_purchases {
            assert!(usage.purchase(address, 0));
        }
        assert!(!usage.purchase(address, 0));
    }

    #[test]
    fn a_full_table_and_a_crowded_network_leave_room_for_others() {
        let usage = usage();
        let host =
            |network: u128, n: u128| IpAddr::V6(((0x2001_4860 << 96) + (network << 80) + (n << 64)).into());
        let (entries, each) = (defaults().visitor_entries, defaults().network_connections);
        let admitted = (0..entries).filter(|n| usage.visitor(host(0, *n as u128))).count();
        assert_eq!(admitted, each);
        assert!(usage.visitor(host(1, 0)));
        // Many networks fill the table. Whoever is in it has its own count.
        for n in 0..entries - each - 1 {
            usage.visitor(host(2 + (n / each) as u128, n as u128));
        }
        assert_eq!(held(&usage.visitors).visitors.counts.len(), entries);
        assert!(usage.visitor(host(1, 0)));
        // However many others come, there is room for the next one, and nobody gets more than one visitor may.
        let v4 = |n: usize| IpAddr::V4((0x0800_0000 + n as u32).into());
        assert!((0..8 * entries).all(|n| usage.visitor(v4(n))));
        assert!((1..=defaults().visitor_connections).contains(&{
            let one = v4(9 * entries);
            (0..entries).filter(|_| usage.visitor(one)).count()
        }));
        assert!((0..100).filter(|n| usage.visitor(v4(10 * entries + n))).count() > 90);
        let visitors = held(&usage.visitors);
        assert!(visitors.visitors.counts.len() <= 2 * entries);
        // An IPv4 network has no count for connections.
        assert!(visitors.networks.counts.keys().all(|one| matches!(one, Holder::One(IpAddr::V6(_)))));
    }

    #[test]
    fn a_network_without_a_count_of_its_own_gets_no_reserved_place() {
        let mut limits = defaults();
        limits.visitor_entries = 3;
        let (usage, scarce) = (Usage::new(&limits), limits.max_pending - limits.pending_reserve);
        let ask = |network: u8, open: usize| usage.purchase([192, 0, network, 1].into(), open);
        assert!(ask(1, 0) && ask(2, scarce) && !ask(2, scarce) && ask(3, scarce));
        assert!(!ask(4, scarce));
        // While there are others, those beyond the table share as many counts as it has.
        assert_eq!((4..=255).filter(|n| ask(*n, 0)).count(), 3 * limits.visitor_purchases);
    }

    #[test]
    fn who_asks_too_often_takes_nothing_from_the_neighbours() {
        let (usage, most) = (usage(), defaults().visitor_purchases);
        let bought = |last: u8, tries: usize| {
            (0..tries).filter(|_| usage.purchase([192, 0, 2, last].into(), 0)).count()
        };
        assert_eq!((bought(1, 1000), bought(2, 1000)), (most, most));
        assert_eq!(
            (3..=255).map(|last| bought(last, 1)).sum::<usize>(),
            defaults().network_purchases - 2 * most
        );
        assert!(usage.purchase([192, 0, 3, 1].into(), 0));
    }

    #[tokio::test(start_paused = true)]
    async fn five_hundred_networks_leave_places_for_open_quotes_to_others() {
        // Half are an IPv4 /24 and half an IPv6 /48, and each has more visitors than its share needs.
        let address = |network: u32, n: u32| match network % 2 {
            0 => IpAddr::V4(((8 << 24) + (network << 8) + n).into()),
            _ => IpAddr::V6((((0x2001_4860 << 32) + u128::from(network)) << 80 | u128::from(n) << 64).into()),
        };
        let (limits, step) = (defaults(), Duration::from_secs(30));
        // The place of an unpaid quote is free again some rounds of questions after its time.
        let lives = limits.invoice_lifetime + Duration::from_secs(180);
        assert!(lives < limits.purchase_window);
        for burst in [0, 1, 39] {
            let (usage, start) = (usage(), Instant::now());
            let mut open: VecDeque<Instant> = VecDeque::new();
            while start.elapsed() < limits.purchase_window * 4 {
                while open.pop_front_if(|made| made.elapsed() >= lives).is_some() {}
                // Everything at once, or one to begin a window and the rest just before its end.
                let round = (start.elapsed().as_secs() / step.as_secs()) as u32 % 40;
                let most = if burst == 0 || round == burst { usize::MAX } else { 1 };
                for network in 0..500 {
                    let (mut n, mut left) = (0, most);
                    // Each visitor of the network asks until it is refused.
                    while n < 5 && left > 0 && open.len() < limits.max_pending {
                        if usage.purchase(address(network, n), open.len()) {
                            open.push_back(Instant::now());
                            left -= 1;
                        } else {
                            n += 1;
                        }
                    }
                }
                assert!(open.len() < limits.max_pending, "{} at {:?}", open.len(), start.elapsed());
                let other = 1000 + (start.elapsed().as_secs() / step.as_secs()) as u32;
                assert!(usage.purchase(address(other, 0), open.len()));
                tokio::time::advance(step).await;
            }
        }
    }

    #[test]
    fn one_ipv6_network_is_one_visitor() {
        let usage = usage();
        let host = |n: u128| IpAddr::V6(((0x2001_4860 << 96) + n).into());
        for n in 0..defaults().visitor_purchases {
            assert!(usage.purchase(host(n as u128), 0));
        }
        assert!(!usage.purchase(host(1 << 40), 0));
        assert!(usage.purchase(host(1 << 64), 0));
        assert!(usage.purchase([192, 0, 2, 1].into(), 0));
        let held: Vec<_> = (0..defaults().unauthenticated_per_visitor)
            .map(|n| usage.guest(host(n as u128)).unwrap())
            .collect();
        assert!(usage.guest(host(1 << 40)).is_none());
        assert!(usage.guest(host(1 << 64)).is_some());
        drop(held);
        assert!(usage.guest(host(1 << 40)).is_some());
    }

    #[test]
    fn a_front_has_its_own_places_until_it_names_a_visitor() {
        let usage = usage();
        let address = |n: usize| IpAddr::from([192, 0, 2, n as u8]);
        let front = address(200);
        // Many unnamed visitors behind a front do not make the places scarce.
        let _headers: Vec<_> =
            (0..defaults().unauthenticated_per_visitor).map(|_| usage.front(front).unwrap()).collect();
        assert!(usage.front(front).is_none());
        assert!(usage.guest(front).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn both_visitor_records_disappear_at_their_own_deadline_without_traffic() {
        let usage = Arc::new(usage());
        let cleanup = tokio::spawn({
            let usage = usage.clone();
            async move { usage.expire().await }
        });
        let address = [192, 0, 2, 1].into();
        assert!(usage.visitor(address));
        assert!(usage.purchase(address, 0));
        let kept = |counts: &Mutex<Counts>| {
            let counts = held(counts);
            (counts.visitors.counts.len(), counts.networks.counts.len())
        };
        tokio::task::yield_now().await;
        tokio::time::sleep(defaults().visitor_window - Duration::from_millis(1)).await;
        assert_eq!(kept(&usage.visitors), (1, 0));
        tokio::time::sleep(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(kept(&usage.visitors), (0, 0));
        assert_eq!(kept(&usage.purchases), (1, 1));
        tokio::time::sleep(defaults().purchase_window - defaults().visitor_window).await;
        tokio::task::yield_now().await;
        assert_eq!(kept(&usage.purchases), (0, 0));
        cleanup.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_small_waiter_cannot_overtake_a_large_frame() {
        let usage = usage();
        usage.bandwidth.lock().await.available = 0.0;
        let first = usage.session("large", []).unwrap();
        let second = usage.session("small", []).unwrap();
        let large = first.flow.transfer(65536);
        tokio::pin!(large);
        tokio::select! { biased;
            _ = &mut large => panic!("empty aggregate bucket"),
            _ = std::future::ready(()) => {}
        }
        let small = second.flow.transfer(1024);
        tokio::pin!(small);
        tokio::select! { biased;
            _ = &mut small => panic!("small waiter passed the large frame"),
            _ = &mut large => {}
        }
        small.await;
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_stops_waiting_for_bandwidth_owes_only_the_rest() {
        let usage = usage();
        let flow = usage.flow();
        usage.bandwidth.lock().await.available = 0.0;
        let mut owed = [1000; 2];
        assert!(tokio::time::timeout(Duration::ZERO, flow.settle(&mut owed)).await.is_err());
        assert_eq!(owed, [0, 1000]);
        flow.settle(&mut owed).await;
        assert_eq!(owed, [0, 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn both_bandwidth_buckets_charge_data() {
        let usage = usage();
        let session = usage.session("first", []).unwrap();
        let start = Instant::now();
        let frame = 16384;
        for _ in 0..defaults().session_bytes_per_second * 2 / frame {
            session.flow.transfer(frame).await;
        }
        assert!(Instant::now() - start >= Duration::from_secs(1));
        drop(session);
        let tunnels = defaults().tunnels();
        let keys = (0..tunnels).map(|i| i.to_string()).collect::<Vec<_>>();
        let sessions: Vec<_> = keys.iter().map(|key| usage.session(key, []).unwrap()).collect();
        let start = Instant::now();
        for i in 0..defaults().total_bytes_per_second * 2 / frame {
            let index = i % sessions.len();
            sessions[index].flow.transfer(frame).await;
        }
        assert!(Instant::now() - start >= Duration::from_secs(1));
    }
}
