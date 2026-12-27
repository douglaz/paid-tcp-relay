//! What visitors and passes are using of the limits right now.

use crate::{auth::Refusal, relay::held, timing::Limits};
use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    hash::Hash,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore},
    time::Instant,
};

pub struct Usage {
    limits: Limits,
    pub total: Arc<Semaphore>,
    pub handshakes: Arc<Semaphore>,
    visitors: Mutex<Windows<IpAddr>>,
    purchases: Mutex<Windows<IpAddr>>,
    window_opened: Notify,
    guests: Arc<Mutex<HashMap<IpAddr, usize>>>,
    fronts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    sessions: Mutex<HashMap<String, usize>>,
    bandwidth: tokio::sync::Mutex<Bucket>,
}

impl Usage {
    pub fn new(limits: &Limits) -> Self {
        let windows = |length, cap| Mutex::new(Windows::new(length, cap, limits.visitor_entries));
        Self {
            limits: limits.clone(),
            total: Arc::new(Semaphore::new(limits.total_connections)),
            handshakes: Arc::new(Semaphore::new(limits.unauthenticated_connections)),
            visitors: windows(limits.visitor_window, limits.visitor_connections),
            purchases: windows(limits.purchase_window, limits.visitor_purchases),
            window_opened: Notify::new(),
            guests: Arc::default(),
            fronts: Arc::default(),
            sessions: Mutex::new(HashMap::new()),
            bandwidth: tokio::sync::Mutex::new(Bucket::new(limits.total_bytes_per_second)),
        }
    }

    pub fn visitor(&self, addr: IpAddr) -> bool {
        self.charge(&self.visitors, addr)
    }

    /// A place for a visitor. The last free ones go only to visitors that hold none.
    pub fn guest(&self, address: IpAddr) -> Option<Guest> {
        let held: usize = held(&self.guests).values().sum();
        let scarce = held >= self.limits.unauthenticated_connections - self.limits.unauthenticated_reserve;
        let most = if scarce { 1 } else { self.limits.unauthenticated_per_visitor };
        Guest::hold(&self.guests, visitor(address), most)
    }

    /// A place for a front that has not named its visitor yet.
    pub fn front(&self, address: IpAddr) -> Option<Guest> {
        Guest::hold(&self.fronts, address, self.limits.unauthenticated_per_visitor)
    }

    pub fn purchase(&self, addr: IpAddr) -> bool {
        self.charge(&self.purchases, addr)
    }

    fn charge(&self, windows: &Mutex<Windows<IpAddr>>, addr: IpAddr) -> bool {
        let mut windows = held(windows);
        let before = windows.deadline();
        let allowed = windows.take(visitor(addr), Instant::now());
        if before != windows.deadline() {
            self.window_opened.notify_one();
        }
        allowed
    }

    pub async fn expire(&self) {
        loop {
            let now = Instant::now();
            let next = [&self.visitors, &self.purchases]
                .into_iter()
                .filter_map(|windows| {
                    let mut windows = held(windows);
                    windows.prune(now);
                    windows.deadline()
                })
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

    /// Whether a tunnel stays free when each of the `entitled` keys that holds none takes one.
    pub fn spare<'a>(&self, entitled: impl IntoIterator<Item = &'a str>) -> bool {
        self.spared(&held(&self.sessions), entitled)
    }

    fn spared<'a>(
        &self,
        sessions: &HashMap<String, usize>,
        entitled: impl IntoIterator<Item = &'a str>,
    ) -> bool {
        let waiting = entitled.into_iter().filter(|key| !sessions.contains_key(*key)).count();
        self.limits.tunnels() > sessions.values().sum::<usize>() + waiting
    }

    /// One of the connections a pass may hold at once. The first one only needs a free tunnel. Another one leaves
    /// one for each of the `entitled` that holds none.
    pub fn session<'a>(
        &self,
        key: &str,
        entitled: impl IntoIterator<Item = &'a str>,
    ) -> Result<Session<'_>, Refusal> {
        let mut sessions = held(&self.sessions);
        let free = match sessions.get(key) {
            None => self.spared(&sessions, []),
            Some(count) => *count < self.limits.sessions_per_pass && self.spared(&sessions, entitled),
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

pub struct Guest {
    guests: Arc<Mutex<HashMap<IpAddr, usize>>>,
    address: IpAddr,
}
impl Guest {
    fn hold(places: &Arc<Mutex<HashMap<IpAddr, usize>>>, address: IpAddr, most: usize) -> Option<Self> {
        let mut guests = held(places);
        if guests.get(&address).is_some_and(|count| *count >= most) {
            return None;
        }
        *guests.entry(address).or_default() += 1;
        Some(Self { guests: places.clone(), address })
    }
}
impl Drop for Guest {
    fn drop(&mut self) {
        let mut guests = held(&self.guests);
        release(&mut guests, &self.address);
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

struct Windows<K> {
    length: Duration,
    cap: usize,
    entries: usize,
    counts: HashMap<K, usize>,
    expires: VecDeque<(Instant, K)>,
}
impl<K: Copy + Eq + Hash> Windows<K> {
    fn new(length: Duration, cap: usize, entries: usize) -> Self {
        Self { length, cap, entries, counts: HashMap::new(), expires: VecDeque::new() }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((_, key)) = self.expires.pop_front_if(|(deadline, _)| *deadline <= now) {
            self.counts.remove(&key);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.expires.front().map(|(deadline, _)| *deadline)
    }

    fn take(&mut self, key: K, now: Instant) -> bool {
        self.prune(now);
        let full = self.counts.len() >= self.entries;
        let count = match self.counts.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(_) if full => return false,
            Entry::Vacant(entry) => {
                self.expires.push_back((now + self.length, key));
                entry.insert(0)
            }
        };
        if *count >= self.cap {
            return false;
        }
        *count += 1;
        true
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
        // Wait for local capacity first, then join the FIFO for the shared bucket.
        // Only the head waits for shared capacity, including for a large frame.
        self.bandwidth.lock().await.take(bytes).await;
        self.usage.bandwidth.lock().await.take(bytes).await;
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

    async fn take(&mut self, mut bytes: usize) {
        while bytes > 0 {
            let chunk = bytes.min(self.rate as usize);
            let wait = self.wait(chunk, Instant::now());
            if wait.is_zero() {
                self.available -= chunk as f64;
                bytes -= chunk;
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
        assert_eq!(usage.total.available_permits(), 128);
        assert!(usage.handshakes.available_permits() < 128);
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
            assert!(usage.purchase(address));
        }
        assert!(!usage.purchase(address));
        let mut windows = Windows::new(Duration::from_secs(1), 1, defaults().visitor_entries);
        let now = Instant::now();
        for address in 0..defaults().visitor_entries {
            assert!(windows.take(address, now));
        }
        assert!(!windows.take(defaults().visitor_entries, now));
        assert!(windows.take(defaults().visitor_entries, now + Duration::from_secs(1)));
    }

    #[test]
    fn one_ipv6_network_is_one_visitor() {
        let usage = usage();
        let host = |n: u128| IpAddr::V6(((0x2001_4860 << 96) + n).into());
        for n in 0..defaults().visitor_purchases {
            assert!(usage.purchase(host(n as u128)));
        }
        assert!(!usage.purchase(host(1 << 40)));
        assert!(usage.purchase(host(1 << 64)));
        assert!(usage.purchase([192, 0, 2, 1].into()));
        let held: Vec<_> = (0..defaults().unauthenticated_per_visitor)
            .map(|n| usage.guest(host(n as u128)).unwrap())
            .collect();
        assert!(usage.guest(host(1 << 40)).is_none());
        assert!(usage.guest(host(1 << 64)).is_some());
        drop(held);
        assert!(usage.guest(host(1 << 40)).is_some());
    }

    #[test]
    fn the_last_places_go_to_visitors_that_hold_none() {
        let usage = usage();
        let address = |n: usize| IpAddr::from([192, 0, 2, n as u8]);
        let front = address(200);
        // Many unnamed visitors behind a front do not make the places scarce.
        let _headers: Vec<_> =
            (0..defaults().unauthenticated_per_visitor).map(|_| usage.front(front).unwrap()).collect();
        assert!(usage.front(front).is_none());
        let open = defaults().unauthenticated_connections - defaults().unauthenticated_reserve;
        let _held: Vec<_> = (0..open)
            .map(|n| usage.guest(address(n / defaults().unauthenticated_per_visitor)).unwrap())
            .collect();
        assert!(usage.guest(address(0)).is_none());
        let _new = usage.guest(address(100)).unwrap();
        assert!(usage.guest(address(100)).is_none());
        assert!(usage.guest(address(101)).is_some());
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
        assert!(usage.purchase(address));
        tokio::task::yield_now().await;
        tokio::time::sleep(defaults().visitor_window - Duration::from_millis(1)).await;
        assert_eq!(usage.visitors.lock().unwrap().counts.len(), 1);
        tokio::time::sleep(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(usage.visitors.lock().unwrap().counts.is_empty());
        assert_eq!(usage.purchases.lock().unwrap().counts.len(), 1);
        tokio::time::sleep(defaults().purchase_window - defaults().visitor_window).await;
        tokio::task::yield_now().await;
        assert!(usage.purchases.lock().unwrap().counts.is_empty());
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
