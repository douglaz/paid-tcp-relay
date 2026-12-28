//! `DST-3` and `DST-5` through whole connections, on a clock that only the test moves: the cases of `CNF-13`
//! that need no network.

use crate::{
    limits::Usage,
    relay::{Relay, held},
    testing::{
        Held, Lab, Name, Node, Outside, Signer, StoppedClock, attempt, authorize, next, pass, places,
        resolver, sockets,
    },
    timing::timing,
};
use futures_util::FutureExt;
use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, DuplexStream},
    time::advance,
};
use tokio_tungstenite::WebSocketStream;

const FIRST: &str = "8.8.8.8";
const SECOND: &str = "1.1.1.1";
const NAMES: [&str; 4] = ["a.example", "b.example", "c.example", "d.example"];

struct Range {
    lab: Lab,
    relay: Relay<Node>,
    _clock: StoppedClock,
}

impl Range {
    /// A relay with a pass for each of the signers 1 to 5, and names that all lead to `FIRST`.
    async fn new(others: &[(&str, Name)], hosts: &[&str]) -> Self {
        let _clock = StoppedClock::new();
        let mut lab = Lab::new();
        let mut names = NAMES.map(|name| (name, Name::Has(vec![FIRST]))).to_vec();
        names.extend(others.iter().cloned());
        lab.world.resolver = resolver(&names).await;
        let mut relay = lab.relay(Node::default());
        for n in 1..=5 {
            relay.update(&Signer::new(n).public(), |_, _| Ok(pass(hosts))).await.unwrap();
        }
        relay.usage = Usage::new(&relay.limits);
        Self { lab, relay, _clock }
    }

    async fn attempt(&self, signer: u8, host: &str) -> &'static str {
        match attempt(&self.relay, &self.lab.config, &Signer::new(signer), host, 22).await {
            (reason, 1011) if reason == "dial" => "started",
            (reason, 1008) if reason == "pace" => "paced",
            other => panic!("{other:?}"),
        }
    }

    /// Starts one dial of each pair at once, `times` times over, as fast as each budget allows.
    async fn fill(&self, pairs: &[(u8, &str)], address: &str, times: usize) {
        let address: IpAddr = address.parse().unwrap();
        for _ in 0..times {
            for (signer, host) in pairs {
                let now = tokio::time::Instant::now();
                let key = Signer::new(*signer).public();
                held(&self.relay.state).pace.start(&key, host, address, now).unwrap();
            }
            advance(timing().min_spacing).await;
        }
    }

    fn dials(&self) -> usize {
        self.lab.world.dials.lock().unwrap().len()
    }
}

/// Whether one of two started and the other did not. Which one is first to the last place is chance.
fn one_of(both: (&str, &str)) -> bool {
    matches!(both, ("started", "paced") | ("paced", "started"))
}

#[tokio::test(start_paused = true)]
async fn an_address_at_its_ceiling_starts_only_reserved_dials() {
    let range = Range::new(&[], &NAMES).await;
    let greedy: Vec<_> = [1, 2].into_iter().flat_map(|signer| NAMES.map(|name| (signer, name))).collect();
    let each = timing().address_cap / greedy.len();
    assert!(each < timing().window_cap && each * NAMES.len() >= timing().reserved_dials);
    range.fill(&greedy, FIRST, each - 1).await;
    range.fill(&greedy[1..], FIRST, 1).await;
    // One place is left, and two passes that have used their shares want it at once.
    let both = tokio::join!(range.attempt(1, NAMES[0]), range.attempt(2, NAMES[1]));
    assert!(one_of(both) && range.dials() == 1, "{both:?}");
    advance(timing().min_spacing).await;
    for (signer, host) in greedy {
        assert_eq!(range.attempt(signer, host).await, "paced");
    }
    assert_eq!(range.dials(), 1);

    // A pass that has started none has its reserved share, whatever the names.
    assert_eq!(range.attempt(3, NAMES[0]).await, "started");
    advance(timing().min_spacing).await;
    range.fill(&[(3, NAMES[0])], FIRST, timing().reserved_dials - 2).await;
    let both = tokio::join!(range.attempt(3, NAMES[1]), range.attempt(3, NAMES[2]));
    assert!(one_of(both) && range.dials() == 3, "{both:?}");
    // The window slides. A pass that has used its share waits until the oldest rounds of eight have left
    // room under the ceiling again, the reserved dials of the other pass counted in.
    advance(timing().window - timing().min_spacing * (each + timing().reserved_dials) as u32).await;
    let rounds = timing().reserved_dials / 8;
    for _ in 0..rounds {
        assert_eq!(range.attempt(1, NAMES[0]).await, "paced");
        advance(timing().min_spacing).await;
    }
    assert_eq!(range.attempt(1, NAMES[0]).await, "started");
}

#[tokio::test(start_paused = true)]
async fn one_dial_left_in_a_window_goes_to_one_contender() {
    let held_name = Arc::new(Held::default());
    let range =
        Range::new(&[("late.example", Name::Later(held_name.clone(), SECOND))], &["late.example"]).await;
    range.fill(&[(1, "late.example")], SECOND, timing().window_cap - 1).await;
    let mut first = std::pin::pin!(range.attempt(1, "late.example"));
    let mut second = std::pin::pin!(range.attempt(1, "late.example"));
    // Both wait for their name, two questions each, and the first is answered first. The second is let go
    // only once spacing can no longer decide.
    tokio::select! { biased; _ = &mut first => panic!("not held"), _ = held_name.asked(2) => {} }
    tokio::select! { biased; _ = &mut second => panic!("not held"), _ = held_name.asked(4) => {} }
    held_name.permits.add_permits(2);
    assert_eq!((first.await, range.dials()), ("started", 1));
    advance(timing().min_spacing).await;
    held_name.permits.add_permits(2);
    assert_eq!((second.await, range.dials()), ("paced", 1));
}

#[tokio::test(start_paused = true)]
async fn the_first_answer_is_the_only_one_and_ipv4_comes_first() {
    let others = [
        ("two.example", Name::Has(vec![FIRST, SECOND])),
        ("both.example", Name::Has(vec!["2001:4860::1", SECOND])),
    ];
    let range = Range::new(&others, &["two.example", "both.example", "x.example"]).await;
    range
        .fill(
            &[(1, "x.example"), (2, "x.example"), (3, "x.example"), (4, "x.example")],
            FIRST,
            timing().window_cap,
        )
        .await;
    assert_eq!(range.attempt(1, "two.example").await, "paced");
    assert_eq!(range.dials(), 0);
    assert_eq!(range.attempt(1, "both.example").await, "started");
    assert_eq!(range.lab.world.dialed(), [format!("{SECOND}:22")]);
}

#[tokio::test(start_paused = true)]
async fn a_started_dial_counts_whatever_becomes_of_it_and_a_refused_one_does_not() {
    let mut range = Range::new(&[], &[FIRST]).await;
    let signer = Signer::new(1);
    assert_eq!(range.attempt(1, FIRST).await, "started");
    // Another port of the host is no other destination.
    range.relay.config.allowed_ports.insert(443);
    let config = &range.lab.config;
    assert_eq!(attempt(&range.relay, config, &signer, FIRST, 443).await, ("pace".into(), 1008));
    // Had that one counted, this would come too soon.
    advance(timing().min_spacing).await;
    *range.lab.world.outside.lock().unwrap() = Outside::Silent;
    let (server, mut client) = sockets(config, 4096).await;
    let cancelled = async {
        authorize(&mut client, &signer, FIRST, 22).await;
        while range.dials() < 2 {
            tokio::task::yield_now().await;
        }
        client.close(None).await.unwrap();
    };
    tokio::join!(cancelled, range.relay.tunnel(server, FIRST, "22", places(&range.relay)));
    assert_eq!(range.attempt(1, FIRST).await, "paced");
    *range.lab.world.outside.lock().unwrap() = Outside::Refused;
    advance(timing().min_spacing).await;
    assert_eq!(range.attempt(1, FIRST).await, "started");
}

#[tokio::test(start_paused = true)]
async fn a_dial_is_counted_exactly_when_it_starts() {
    let others = [("two.example", Name::Has(vec![FIRST, SECOND]))];
    let mut range = Range::new(&others, &["two.example", FIRST]).await;
    // The answer that is not dialed becomes an address of this machine right after check 5 passed.
    let looks = AtomicUsize::new(0);
    range.relay.machine.interfaces = Box::new(move || match looks.fetch_add(1, Relaxed) {
        0 => Some(vec![]),
        _ => Some(vec![SECOND.parse().unwrap()]),
    });
    let config = range.lab.config.clone();
    let refused = attempt(&range.relay, &config, &Signer::new(1), "two.example", 22).await;
    assert_eq!((refused, range.dials()), (("address".into(), 1008), 0));

    // A message comes in at that same moment, or while the addresses are checked for the last time.
    for moment in [0, 1] {
        let (server, mut ws) = sockets(&config, 4096).await;
        let slot = Arc::new(Mutex::new(None::<WebSocketStream<DuplexStream>>));
        let sent = Arc::new(tokio::sync::Notify::new());
        let (client, looks, done) = (slot.clone(), AtomicUsize::new(0), sent.clone());
        range.relay.machine.interfaces = Box::new(move || {
            if looks.fetch_add(1, Relaxed) == moment {
                let message = [0x82, 0x81, 0, 0, 0, 0, 1];
                let mut client = client.lock().unwrap();
                client.as_mut().unwrap().get_mut().write_all(&message).now_or_never().unwrap().unwrap();
                done.notify_one();
            }
            Some(vec![])
        });
        let authorized = async {
            authorize(&mut ws, &Signer::new(1), FIRST, 22).await;
            *slot.lock().unwrap() = Some(ws);
            sent.notified().await;
            let mut ws = slot.lock().unwrap().take().unwrap();
            assert_eq!((next(&mut ws).await, range.dials()), (Err((1002, String::new())), 0));
        };
        tokio::join!(authorized, range.relay.tunnel(server, FIRST, "22", places(&range.relay)));
    }

    // Only a dial that started takes anything.
    range.relay.machine.interfaces = Box::new(|| Some(vec![]));
    for host in ["two.example", FIRST] {
        assert_eq!(range.attempt(1, host).await, "started");
        assert_eq!(range.attempt(1, host).await, "paced");
    }
    assert_eq!(range.dials(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_slow_last_check_leaves_the_dial_its_time_and_sees_a_pass_that_expired() {
    let mut range = Range::new(&[], &[FIRST]).await;
    *range.lab.world.outside.lock().unwrap() = Outside::Silent;
    let (config, brief) = (range.lab.config.clone(), Duration::from_millis(2));
    // The second look at the interfaces takes as long as a dial may, and the clock goes on by `passed` seconds.
    let slow = |range: &mut Range, passed: u64| {
        let (looks, clock) = (AtomicUsize::new(0), range.lab.world.now.clone());
        range.relay.machine.interfaces = Box::new(move || {
            if looks.fetch_add(1, Relaxed) == 1 {
                let _ = advance(timing().dial_timeout).now_or_never();
                clock.fetch_add(passed, Relaxed);
            }
            Some(vec![])
        });
    };
    slow(&mut range, 0);
    let (server, client) = sockets(&config, 4096).await;
    let client = async {
        // Gone when this ends, so that the relay waits for no Close.
        let mut client = client;
        authorize(&mut client, &Signer::new(1), FIRST, 22).await;
        while range.dials() == 0 {
            tokio::task::yield_now().await;
        }
        let mut answer = std::pin::pin!(next(&mut client));
        advance(timing().dial_timeout - brief).await;
        tokio::task::yield_now().await;
        assert!(answer.as_mut().now_or_never().is_none());
        advance(2 * brief).await;
        assert_eq!(answer.await.unwrap()["reason"], "dial");
    };
    tokio::join!(client, range.relay.tunnel(server, FIRST, "22", places(&range.relay)));
    slow(&mut range, 86400);
    let refused = attempt(&range.relay, &config, &Signer::new(2), FIRST, 22).await;
    assert_eq!((refused, range.dials()), (("pass".into(), 1008), 1));
}

#[tokio::test(start_paused = true)]
async fn after_a_restart_every_pass_waits_a_whole_window() {
    let Range { lab, relay, _clock } = Range::new(&[], &[FIRST]).await;
    drop(relay);
    let relay = lab.relay(Node::default());
    let range = Range { lab, relay, _clock };
    advance(timing().window - Duration::from_millis(1)).await;
    for signer in 1..=5 {
        assert_eq!(range.attempt(signer, FIRST).await, "paced");
    }
    advance(Duration::from_millis(1)).await;
    assert_eq!(range.attempt(5, FIRST).await, "started");
}

#[tokio::test(start_paused = true)]
async fn the_published_pace_is_the_one_measured() {
    let range = Range::new(&[], &[FIRST]).await;
    let (key, address) = (Signer::new(1).public(), FIRST.parse().unwrap());
    let (begin, mut starts) = (tokio::time::Instant::now(), Vec::new());
    while begin.elapsed() <= timing().window {
        let now = tokio::time::Instant::now();
        if held(&range.relay.state).pace.start(&key, FIRST, address, now).is_ok() {
            starts.push(begin.elapsed().as_secs_f64());
        }
        advance(Duration::from_millis(250)).await;
    }
    let published = range.relay.config.offer(&range.relay.limits)["limits"]["dial_pace"].take();
    let figure = |name: &str| published[name].as_u64().unwrap() as usize;
    let gap = starts.windows(2).map(|pair| pair[1] - pair[0]).fold(f64::MAX, f64::min);
    assert_eq!(gap, figure("min_spacing_secs") as f64);
    // All the dials of one window, and the next one just when the first has left it.
    assert_eq!(starts.len(), figure("window_cap") + 1);
    assert_eq!(starts.last(), Some(&(figure("window_secs") as f64)));
    // The test of the ceiling measures these two.
    assert_eq!(
        (figure("address_cap"), figure("reserved_dials")),
        (timing().address_cap, timing().reserved_dials)
    );
}
