//! The same cases for this program and for the Lean model in `formal/`. `compare.sh` runs these tests; they are
//! ignored otherwise, because they need the program `relay-decide`, which asks the definitions that the proofs are
//! about. What a line of a case means is said there.

use crate::{
    auth::{self, Refusal, event_id, public_key},
    ledger::Pass,
    operations::LastInventory,
    policy::{Cidr, Inventory, Pace, REFUSED_V4, REFUSED_V6},
    relay::{Relay, State, held},
    settings::Settings,
    testing::{
        Dir, HOST, Lab, NOW, Name, Node, Outside, Signer, StoppedClock, URL, destination, next, places,
        resolver, sockets,
    },
    timing::{Limits, timing},
};
use data_encoding::HEXLOWER;
use futures_util::SinkExt;
use secp256k1::schnorr;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fmt::Display,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    process::{Command, Stdio},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::time::{Instant, advance};
use tokio_tungstenite::tungstenite::Message;

/// Where every random choice begins. Another number makes other cases.
const SEED: u64 = 20_261_227;

static LIMITS: LazyLock<Limits> = LazyLock::new(|| Limits::with(Default::default()).unwrap());

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }

    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

/// Asks the model about one case on each line.
fn model(cases: &[&str]) -> Result<Vec<String>, String> {
    let program = std::env::var_os("RELAY_MODEL").expect("compare.sh names the model's program");
    let (dir, text) = (Dir::new(), cases.iter().flat_map(|case| [case, "\n"]).collect::<String>());
    let path = dir.0.join("cases");
    std::fs::write(&path, text).unwrap();
    let input = std::fs::File::open(path).unwrap();
    let output = Command::new(program).stdin(input).stderr(Stdio::piped()).output().unwrap();
    if !output.status.success() {
        return Err(String::from_utf8(output.stderr).unwrap());
    }
    Ok(String::from_utf8(output.stdout).unwrap().lines().map(str::to_owned).collect())
}

struct Case {
    what: String,
    line: String,
    /// What this program decides.
    decided: String,
}

impl Case {
    fn new(what: impl Display, line: String, decided: impl Into<String>) -> Self {
        Self { what: what.to_string(), line, decided: decided.into() }
    }
}

/// Fails if the model decides one of the cases differently. `outcomes` are decisions that have to occur, so that
/// cases that lost their point are noticed.
fn compare(name: &str, cases: &[Case], outcomes: &[&str]) {
    let lines: Vec<_> = cases.iter().map(|case| case.line.as_str()).collect();
    let answers = model(&lines).unwrap();
    assert_eq!(answers.len(), cases.len());
    let differing: Vec<_> =
        cases.iter().zip(&answers).filter(|(case, answer)| case.decided != **answer).collect();
    for (Case { what, line, decided }, answer) in differing.iter().take(5) {
        let short = |text: &str| text.chars().take(400).collect::<String>();
        let at = decided.bytes().zip(answer.bytes()).take_while(|(one, other)| one == other).count();
        println!("{what}\n  program: {}\n  model:   {}", short(decided), short(answer));
        println!("  they part at character {at} of the answer to: {}", short(line));
    }
    let (count, all) = (differing.len(), cases.len());
    assert!(count == 0, "the program and the model decide differently in {count} of {all} cases: {name}");
    for outcome in outcomes {
        assert!(answers.iter().any(|answer| answer == outcome), "no case of {name} comes to {outcome}");
    }
    println!("{name}: {all} cases, seed {SEED}, no difference");
}

fn verdict(sound: bool) -> &'static str {
    if sound { "yes" } else { "no" }
}

fn yes(is: bool) -> &'static str {
    if is { "1" } else { "0" }
}

fn text(text: &str) -> String {
    format!("x{}", HEXLOWER.encode(text.as_bytes()))
}

fn list(items: impl IntoIterator<Item = String>, between: &str) -> String {
    let items: Vec<_> = items.into_iter().collect();
    if items.is_empty() { "-".into() } else { items.join(between) }
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).into(),
        IpAddr::V6(ip) => ip.into(),
    }
}

fn address(ip: IpAddr) -> String {
    format!("{}:{}", if ip.is_ipv4() { 4 } else { 6 }, number(ip))
}

/// A range by its first address and the bits after its prefix.
type Range = (IpAddr, u32);

fn range(text: &str) -> Range {
    let (network, bits) = text.split_once('/').unwrap();
    let network: IpAddr = network.parse().unwrap();
    (network, if network.is_ipv4() { 32 } else { 128 } - bits.parse::<u32>().unwrap())
}

/// The address with this number in the family of `like`, if there is one.
fn numbered(like: IpAddr, number: Option<u128>) -> Option<IpAddr> {
    match like {
        IpAddr::V4(_) => Some(Ipv4Addr::from(u32::try_from(number?).ok()?).into()),
        IpAddr::V6(_) => Some(Ipv6Addr::from(number?).into()),
    }
}

/// The first and the last address of a range, and the ones right before and right after it.
fn edges((base, bits): Range) -> impl Iterator<Item = IpAddr> {
    let first = number(base) >> bits << bits;
    let last = first + ((1 << bits) - 1);
    [first.checked_sub(1), Some(first), Some(last), last.checked_add(1)]
        .into_iter()
        .filter_map(move |number| numbered(base, number))
}

/// What a relay knows of the place it runs in.
#[derive(Clone)]
struct Site {
    valid_until: u64,
    own: Vec<IpAddr>,
    interfaces: Option<Vec<IpAddr>>,
    environment: Vec<String>,
    node: (Ipv4Addr, String),
    metadata: Vec<IpAddr>,
}

fn ips(text: &str) -> Vec<IpAddr> {
    text.split_whitespace().map(|ip| ip.parse().unwrap()).collect()
}

impl Site {
    fn new() -> Self {
        Self {
            valid_until: NOW + 1,
            own: ips("11.93.74.4 ::ffff:11.93.74.9 2001:4860::20"),
            interfaces: Some(ips("11.96.0.1 ::ffff:11.96.0.9 2001:4860::40")),
            // The last one is a prefix of a network's own NAT64.
            environment: ["11.93.73.0/24", "2001:4860:1::/48", "2001:4860:64::/96"].map(Into::into).into(),
            node: ([11, 94, 1, 15].into(), "11.94.1.0/24".into()),
            metadata: ips("11.95.0.1 ::ffff:11.95.0.9 2001:4860::60"),
        }
    }

    fn random(random: &mut Random) -> Self {
        let mut any = |v4: bool| -> IpAddr {
            let low = random.next();
            match v4 {
                // Dense, so that ranges and addresses meet.
                true => Ipv4Addr::from(0x0b00_0000 | (low as u32 & 0xffff)).into(),
                false => Ipv6Addr::from(0x2001_4860_u128 << 96 | u128::from(low & 0xffff)).into(),
            }
        };
        let own = [true, true, false].map(&mut any).into();
        let interfaces = Some([true, false].map(&mut any).into());
        let metadata = [true, false].map(&mut any).into();
        let [one, two, three, four] = [true, true, false, false].map(&mut any);
        let IpAddr::V4(node) = any(true) else { unreachable!() };
        let mut bits = |from: usize| from + random.below(17);
        Self {
            own,
            interfaces,
            metadata,
            environment: vec![
                format!("{one}/{}", bits(16)),
                format!("{two}/{}", bits(16)),
                format!("{three}/{}", bits(112)),
                format!("{four}/{}", bits(112)),
            ],
            node: (node, format!("{node}/{}", bits(16))),
            ..Self::new()
        }
    }

    /// Gives all of it to the relay but for the interfaces, which it asks for itself.
    fn configure(&self, settings: &mut Settings) {
        self.write(settings);
        settings.metadata_endpoints = self.metadata.clone();
        settings.lnd_host = self.node.0;
        settings.lnd_service_range = Cidr::parse(&self.node.1).unwrap();
    }

    fn write(&self, settings: &Settings) {
        let Self { valid_until, own, environment, .. } = self;
        let inventory = json!({"valid_until": valid_until, "own": own, "environment": environment});
        std::fs::write(&settings.inventory_file, inventory.to_string()).unwrap();
    }

    fn ranges(&self) -> impl Iterator<Item = Range> {
        let single = |ip: &IpAddr| (ip.to_canonical(), 0);
        let singles = [&self.own, self.interfaces.as_ref().unwrap(), &self.metadata];
        let singles: Vec<_> = singles.into_iter().flatten().map(single).collect();
        singles.into_iter().chain(self.environment.iter().chain([&self.node.1]).map(|text| range(text)))
    }

    /// The policy as the model takes it. An address counts by the family it is in, however it is written, and the
    /// coverage is the one the relay publishes.
    fn words(&self, settings: &Settings, now: u64) -> String {
        let current = self.valid_until > now;
        let addresses = |ips: Vec<IpAddr>| list(ips.iter().map(|ip| address(ip.to_canonical())), ",");
        let own = [&self.own[..], self.interfaces.as_deref().unwrap_or_default(), &[self.node.0.into()]];
        let environment = self.environment.iter().chain([&self.node.1]).map(|text| {
            let (base, bits) = range(text);
            format!("{}/{bits}", address(base))
        });
        let published = settings.published_limits(&LIMITS);
        let ports =
            published["ports"].as_array().unwrap().iter().map(|range| format!("{}-{}", range[0], range[1]));
        let families = published["families"].as_array().unwrap();
        [
            yes(current && !self.own.is_empty() && self.interfaces.is_some()).to_owned(),
            yes(current && !self.environment.is_empty()).to_owned(),
            addresses(own.concat()),
            list(environment, ","),
            addresses(self.metadata.clone()),
            list(ports, ","),
            yes(families.contains(&json!("ipv4"))).to_owned(),
            yes(families.contains(&json!("ipv6"))).to_owned(),
        ]
        .join(" ")
    }
}

/// The IPv6 forms that carry an IPv4 address, those under a listed prefix included.
fn carried(ip: Ipv4Addr) -> [IpAddr; 9] {
    let ip = u128::from(u32::from(ip));
    let at = |prefix: &str, low: u128| (number(prefix.parse().unwrap()) | low).to_be_bytes().into();
    // The layout of a /48: the address goes around the bits 64 to 71.
    let split = (ip >> 16) << 64 | (ip & 0xffff) << 40;
    [
        at("::ffff:0:0", ip),
        at("::", ip),
        at("64:ff9b::", ip),
        at("64:ff9b:1::", ip),
        at("64:ff9b:1::", split),
        at("2002::", ip << 80),
        at("2001::", 0xffff_ffff ^ ip),
        at("2001:4860:64::", ip),
        // The same network beside the listed prefix.
        at("2001:4860:65::", ip),
    ]
}

/// The ranges that the model names, and those of this program.
fn named_ranges() -> Vec<Range> {
    let answer = model(&["ranges"]).unwrap().remove(0);
    let of_the_model = answer.split(' ').map(|word| {
        let (family, rest) = word.split_once(':').unwrap();
        let (base, bits) = rest.split_once('/').unwrap();
        let like = if family == "4" { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        (numbered(like, base.parse().ok()).unwrap(), bits.parse().unwrap())
    });
    of_the_model.chain(REFUSED_V4.into_iter().chain(REFUSED_V6).map(range)).collect()
}

#[test]
#[ignore = "needs the model's program"]
fn addresses() {
    let (mut lab, mut random, mut cases) = (Lab::new(), Random(SEED), Vec::new());
    let settings = &mut lab.config.paid;
    settings.allowed_ports = [22, 53, 80, 81, 82, 443].into();
    let eligible: IpAddr = HOST.parse().unwrap();
    let mut judge = |site: &Site, settings: &Settings, port: u16, answers: &[IpAddr]| {
        let sockets: Vec<_> = answers.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
        let decided = match settings.covers(port) {
            true => {
                let inventory = Inventory::load(&settings.inventory_file).ok();
                settings.admit(&sockets, inventory.as_ref(), site.interfaces.clone(), NOW).map(|to| to.ip())
            }
            false => Err(Refusal::Port),
        };
        // Every refusal is `address` on a connection.
        assert!(decided.err().is_none_or(|why| why.tunnel_reason() == "address"));
        let words = format!("{} {port}", site.words(settings, NOW));
        let what = format!("{answers:?} on port {port}");
        if let [one] = answers {
            let decided = verdict(decided == Ok(*one));
            cases.push(Case::new(&what, format!("target {words} {}", address(*one)), decided));
        }
        let decided = decided.map_or("none".into(), address);
        let answers = list(answers.iter().map(|ip| address(*ip)), ",");
        cases.push(Case::new(what, format!("answers {words} {answers}"), decided));
    };

    let site = Site::new();
    site.configure(settings);
    let ranges: Vec<_> = named_ranges().into_iter().chain(site.ranges()).collect();
    let edge: BTreeSet<_> = ranges.iter().copied().flat_map(edges).collect();
    for ip in &edge {
        // An IPv6 address is not dialed, so that only one beside it shows whether it is forbidden.
        judge(&site, settings, 22, &[*ip]);
        judge(&site, settings, 22, &[eligible, *ip]);
        if let IpAddr::V4(ip) = ip {
            for form in carried(*ip) {
                judge(&site, settings, 22, &[form, eligible]);
            }
        }
    }
    for port in [1, 21, 22, 23, 52, 53, 54, 79, 80, 81, 82, 83, 442, 443, 444, 65535] {
        judge(&site, settings, port, &[eligible]);
    }
    judge(&site, settings, 22, &[]);

    // What has to be known before anything is dialed.
    let unknown: [fn(&mut Site); 6] = [
        |site| site.valid_until = NOW,
        |site| site.valid_until = NOW - 1,
        |site| site.own.clear(),
        |site| site.environment.clear(),
        |site| site.interfaces = None,
        |site| site.interfaces = Some(vec![]),
    ];
    for change in unknown {
        let mut site = Site::new();
        change(&mut site);
        site.configure(settings);
        judge(&site, settings, 22, &[eligible]);
    }

    // Other places, and lists in which any answer can be the forbidden one.
    for _ in 0..40 {
        let site = Site::random(&mut random);
        site.configure(settings);
        let near: Vec<_> = site.ranges().flat_map(edges).collect();
        for ip in &near {
            judge(&site, settings, 22, &[eligible, *ip]);
        }
        for _ in 0..200 {
            let answers: Vec<_> = (0..1 + random.below(4))
                .map(|_| {
                    let (base, bits) = random.one(&ranges);
                    let low = u128::from(random.next()) << 64 | u128::from(random.next());
                    let v4 = Ipv4Addr::from(low as u32);
                    match random.below(8) {
                        0 => v4.into(),
                        1 => Ipv6Addr::from(1 << 125 | low >> 3).into(),
                        2 => random.one(&carried(v4)),
                        3 => numbered(base, Some(number(base) | low & ((1 << bits) - 1))).unwrap(),
                        // Most of the others are eligible or close to a range of this place.
                        4 | 5 => random.one(&near),
                        _ => Ipv4Addr::from(0x0b00_0000 | (low as u32 & 0xffff)).into(),
                    }
                })
                .collect();
            judge(&site, settings, 22, &answers);
        }
    }
    compare("addresses", &cases, &["yes", "no", "none", "4:134744072"]);
}

#[derive(Clone, Copy)]
enum Step {
    Dial { pass: u8, host: u8, port: u16, address: u8 },
    Restart,
    Prune,
}

/// Steps with their time in milliseconds, in the order of time.
#[derive(Default)]
struct Schedule {
    now: u64,
    steps: Vec<(u64, Step)>,
}

impl Schedule {
    fn after(&mut self, wait: u64) -> &mut Self {
        self.now += wait;
        self
    }

    fn step(&mut self, step: Step) -> &mut Self {
        self.steps.push((self.now, step));
        self
    }

    fn dial(&mut self, pass: u8, host: u8, address: u8) -> &mut Self {
        // The port changes all the time, and buys nothing.
        let port = 1 + self.steps.len() as u16;
        self.step(Step::Dial { pass, host, port, address })
    }

    /// Dials with each of the pairs of pass and host, `times` times over, as fast as each budget allows.
    fn fill(&mut self, pairs: &[(u8, u8)], address: u8, times: usize) -> &mut Self {
        for _ in 0..times {
            for (pass, host) in pairs {
                self.dial(*pass, *host, address);
            }
            self.after(SPACING);
        }
        self
    }

    /// The same attempts right before, at and right after a moment.
    fn around(&mut self, moment: u64, attempts: &[(u8, u8, u8)]) -> &mut Self {
        for time in [moment - 1, moment, moment + 1] {
            self.now = time;
            for (pass, host, address) in attempts {
                self.dial(*pass, *host, *address);
            }
        }
        self
    }

    fn line(&self) -> String {
        let steps = self.steps.iter().map(|(at, step)| match step {
            Step::Dial { pass, host, port, address } => format!("{at}:{pass}:{host}:{port}:{address}"),
            Step::Restart => format!("{at}:restart"),
            Step::Prune => format!("{at}:prune"),
        });
        format!("pacing {}", steps.collect::<Vec<_>>().join(" "))
    }

    /// Runs it with this program's counts, on a clock that only this moves.
    async fn run(&self) -> String {
        let (begin, most) = (Instant::now(), LIMITS.paced_destinations);
        let (mut pace, mut said) = (Pace::new(false, most), String::new());
        for (at, step) in &self.steps {
            let wait = Duration::from_millis(*at) - begin.elapsed();
            if !wait.is_zero() {
                advance(wait).await;
            }
            match step {
                Step::Dial { pass, host, address, .. } => {
                    let (pass, host) = (format!("pass {pass}"), format!("host {host}"));
                    let address = Ipv4Addr::new(8, 8, 8, *address).into();
                    said += yes(pace.start(&pass, &host, address, Instant::now()).is_ok());
                }
                Step::Restart => pace = Pace::new(true, most),
                Step::Prune => pace.prune(Instant::now()),
            }
        }
        said
    }
}

const SPACING: u64 = 1000;
const WINDOW: u64 = 900_000;

fn schedules() -> Vec<(String, Schedule)> {
    let (cap, ceiling, reserve) = (timing().window_cap, timing().address_cap, timing().reserved_dials);
    let mut schedules = Vec::new();
    let mut add = |what: &str, build: &dyn Fn(&mut Schedule)| {
        let mut schedule = Schedule::default();
        build(&mut schedule);
        schedules.push((what.to_owned(), schedule));
    };
    add("the spacing of a pass at a host, beside others", &|plan| {
        plan.after(5).dial(1, 1, 1).around(5 + SPACING, &[(1, 1, 2), (1, 2, 1), (2, 1, 1)]);
        plan.around(5 + 2 * SPACING, &[(1, 1, 1), (1, 2, 1), (2, 1, 1)]);
    });
    add("a full window, and the moments at which it slides", &|plan| {
        plan.fill(&[(1, 1), (2, 1)], 1, cap).dial(1, 1, 1).dial(1, 2, 1);
        for n in 0..3 {
            plan.around(WINDOW + n * SPACING, &[(1, 1, 1), (2, 1, 2)]);
        }
    });
    add("a budget that is filled late in one window and again in the next", &|plan| {
        plan.dial(1, 1, 1).after(WINDOW - 100 * SPACING).fill(&[(1, 1)], 1, cap + 50);
        plan.around(2 * WINDOW - 100 * SPACING, &[(1, 1, 1)]);
    });
    add("the ceiling and the reserved shares", &|plan| {
        let greedy = [(1, 1), (1, 2), (2, 1), (2, 2), (3, 1)];
        plan.fill(&greedy, 1, ceiling / greedy.len() - 1).fill(&greedy[1..], 1, 1);
        // One place is left, and then only shares.
        plan.dial(1, 1, 1).after(SPACING).dial(1, 1, 1).dial(3, 1, 1).dial(1, 1, 2);
        plan.fill(&[(4, 1), (4, 2)], 1, reserve / 2 + 1).fill(&[(5, 1)], 1, reserve - 1);
        plan.dial(5, 1, 1).dial(5, 2, 1).dial(5, 3, 2).step(Step::Prune);
        for n in 0..4 {
            plan.around(WINDOW + n * SPACING, &[(1, 1, 1), (4, 1, 1), (6, 1, 1)]);
        }
    });
    add("a restart", &|plan| {
        plan.fill(&[(1, 1), (2, 1)], 1, 3).step(Step::Restart);
        let begin = plan.now;
        plan.dial(1, 1, 1).dial(3, 1, 1).step(Step::Prune).around(begin + WINDOW, &[(1, 1, 1), (3, 1, 1)]);
    });

    let mut random = Random(SEED);
    for n in 0..12 {
        let mut plan = Schedule::default();
        // Half of them begin close to the ceiling of the first address.
        if n % 2 == 0 {
            plan.fill(&[(1, 1), (1, 2), (2, 1), (2, 2)], 1, cap - 1 - random.below(3));
        }
        for _ in 0..600 {
            // Often to the edge of something: a spacing or a window that began earlier.
            let (began, _) =
                plan.steps.get(random.below(plan.steps.len().max(1))).copied().unwrap_or((0, Step::Prune));
            let edge = began + random.one(&[SPACING, SPACING, WINDOW]) + random.next() % 3 - 1;
            let near = plan.now.max(edge.min(plan.now + if random.below(40) == 0 { WINDOW } else { 0 }));
            let wait = random.one(&[0, 0, 1, 334, SPACING - 1, SPACING, SPACING + 1]);
            plan.now =
                if random.below(3) == 0 { near.max(edge.min(plan.now + SPACING)) } else { plan.now + wait };
            match random.below(200) {
                0 if n % 3 == 0 => plan.step(Step::Restart),
                1..5 => plan.step(Step::Prune),
                _ => {
                    let (pass, host) = (1 + random.below(4) as u8, 1 + random.below(3) as u8);
                    plan.dial(pass, host, random.one(&[1, 1, 1, 2]))
                }
            };
        }
        schedules.push((format!("random schedule {n}"), plan));
    }
    schedules
}

#[tokio::test(start_paused = true)]
#[ignore = "needs the model's program"]
async fn pacing() {
    assert_eq!(
        (SPACING, WINDOW),
        (timing().min_spacing.as_millis() as u64, timing().window.as_millis() as u64)
    );
    let mut cases = Vec::new();
    for (what, schedule) in schedules() {
        let decided = schedule.run().await;
        assert!(decided.contains('0') && decided.contains('1'), "{what}: {decided}");
        cases.push(Case::new(what, schedule.line(), decided));
    }
    let dials: usize = cases.iter().map(|case| case.decided.len()).sum();
    compare(&format!("pacing, {dials} dials in all"), &cases, &[]);
}

/// The challenge of every connection here.
const CHALLENGE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The event as the model takes it, with what this program finds about the id and the signature.
fn event_words(event: &Value) -> String {
    let word = |name: &str| text(event[name].as_str().unwrap());
    let tags = event["tags"].as_array().unwrap().iter().map(|tag| {
        let tag = tag.as_array().unwrap();
        if tag.is_empty() {
            "_".into()
        } else {
            list(tag.iter().map(|part| text(part.as_str().unwrap())), ",")
        }
    });
    let verified = || {
        let bytes = |name: &str| HEXLOWER.decode(event[name].as_str()?.as_bytes()).ok();
        let sig = schnorr::Signature::from_byte_array(bytes("sig")?.try_into().ok()?);
        schnorr::verify(&sig, &bytes("id")?, &public_key(event["pubkey"].as_str()?)?).ok()
    };
    let (created_at, kind) = (event["created_at"].as_u64().unwrap(), event["kind"].as_u64().unwrap());
    let hash = text(&HEXLOWER.encode(&event_id(event)));
    let (key, tags, content, id) = (word("pubkey"), list(tags, ";"), word("content"), word("id"));
    format!("{key} {created_at} {kind} {tags} {content} {id} {hash} {}", yes(verified().is_some()))
}

fn context_words(host: &str, port: u16) -> String {
    let seconds =
        [timing().auth_skew, timing().auth_timeout, timing().dial_timeout].map(|time| time.as_secs());
    let [skew, auth, dial] = seconds;
    format!("{} {} {} {port} {skew} {auth} {dial}", text(URL), text(CHALLENGE), text(host))
}

/// One thing wrong with an event, or merely unusual. Two that set the same thing do not go together.
struct Flaw {
    what: &'static str,
    sets: &'static str,
    edit: fn(&mut Value),
}

fn tags(event: &mut Value) -> &mut Vec<Value> {
    event["tags"].as_array_mut().unwrap()
}

/// `relay`, `challenge` and the purpose are the first three tags. What a flaw adds comes after them, and what it
/// takes away becomes a tag of no meaning, so that each stays where it is.
const FLAWS: [Flaw; 26] = {
    const fn flaw(sets: &'static str, what: &'static str, edit: fn(&mut Value)) -> Flaw {
        Flaw { what, sets, edit }
    }
    [
        flaw("kind", "another kind", |event| event["kind"] = 22241.into()),
        flaw("relay", "no relay tag", |event| tags(event)[0][0] = "relays".into()),
        flaw("relay", "two relay tags", |event| tags(event).push(json!(["relay", URL]))),
        flaw("relay", "another relay", |event| tags(event)[0][1] = "wss://relay.example".into()),
        flaw("relay", "a relay tag of three", |event| tags(event)[0] = json!(["relay", URL, ""])),
        flaw("relay", "a relay tag of one", |event| tags(event)[0] = json!(["relay"])),
        flaw("time", "the oldest time", |event| event["created_at"] = (NOW - 600).into()),
        flaw("time", "a time too old", |event| event["created_at"] = (NOW - 601).into()),
        flaw("time", "the latest time", |event| event["created_at"] = (NOW + 600).into()),
        flaw("time", "a time too late", |event| event["created_at"] = (NOW + 601).into()),
        flaw("purpose", "no purpose", |event| tags(event)[2][0] = "other".into()),
        flaw("purpose", "two purposes", |event| {
            let again = tags(event)[2].clone();
            tags(event).push(again);
        }),
        flaw("purpose", "another host or operation", |event| tags(event)[2][1] = "9.9.9.9".into()),
        flaw("purpose", "another port", |event| tags(event)[2][2] = "443".into()),
        flaw("purpose", "a longer purpose", |event| tags(event)[2].as_array_mut().unwrap().push("".into())),
        flaw("challenge", "no challenge", |event| tags(event)[1][0] = "".into()),
        flaw("challenge", "two challenges", |event| {
            let again = tags(event)[1].clone();
            tags(event).push(again);
        }),
        flaw("challenge", "another challenge", |event| tags(event)[1][1] = "c".into()),
        flaw("content", "content", |event| event["content"] = "\u{1}é".into()),
        flaw("more", "a tag of another name", |event| tags(event).push(json!(["client", "x"]))),
        flaw("more", "an empty tag", |event| tags(event).push(json!([]))),
        // From here on after it was signed.
        flaw("id", "another id", |event| event["id"] = "00".repeat(32).into()),
        flaw("id", "an uppercase id", |event| {
            event["id"] = event["id"].as_str().unwrap().to_uppercase().into();
        }),
        flaw("sig", "another signature", |event| event["sig"] = Signer::new(1).sign(&[0; 32]).into()),
        flaw("signer", "another signer", |event| event["pubkey"] = Signer::new(2).public().into()),
        flaw("body", "a tag that was not signed", |event| tags(event).push(json!(["x"]))),
    ]
};
const SIGNED: usize = 21;

/// An event with these three tags and with some of `FLAWS`, by their numbers.
fn flawed(own: Value, flaws: &[usize]) -> Value {
    let signer = Signer::new(1);
    let mut event = signer.event(NOW, own);
    let apply = |event: &mut Value, late: bool| {
        flaws.iter().filter(|n| (**n >= SIGNED) == late).for_each(|n| (FLAWS[*n].edit)(event));
    };
    apply(&mut event, false);
    let id = event_id(&event);
    event["id"] = HEXLOWER.encode(&id).into();
    event["sig"] = signer.sign(&id).into();
    apply(&mut event, true);
    event
}

fn auth_tags(host: &str, port: u16) -> Value {
    json!([["relay", URL], ["challenge", CHALLENGE], ["destination", host, port.to_string()]])
}

/// Nothing, each of so many things, and each two that go together.
fn combinations(count: usize, apart: impl Fn(usize, usize) -> bool) -> Vec<Vec<usize>> {
    let pairs = (0..count).flat_map(|one| (0..one).map(move |other| vec![other, one]));
    let pairs = pairs.filter(|pair| apart(pair[0], pair[1]));
    [vec![]].into_iter().chain((0..count).map(|one| vec![one])).chain(pairs).collect()
}

#[test]
#[ignore = "needs the model's program"]
fn events() {
    let control = |tag: Value| json!([["relay", URL], ["challenge", "pass-control-v1"], tag]);
    let own = [
        ("an AUTH", auth_tags(HOST, 22)),
        ("a control event", control(json!(["pass", "record", "a.example"]))),
        ("a control event for a connection", control(json!(["destination", HOST, "22"]))),
    ];
    let (skew, mut cases) = (timing().auth_skew.as_secs(), Vec::new());
    for (kind, own) in own {
        for flaws in combinations(FLAWS.len(), |one, other| FLAWS[one].sets != FLAWS[other].sets) {
            let event = flawed(own.clone(), &flaws);
            let (words, names) =
                (event_words(&event), flaws.iter().map(|n| FLAWS[*n].what).collect::<Vec<_>>());
            let stands = auth::connection(&event, URL, CHALLENGE, NOW, ["destination", HOST, "22"]);
            let context = context_words(HOST, 22);
            let line = format!("auth {context} {NOW} {words}");
            cases.push(Case::new(format!("{kind} as an AUTH: {names:?}"), line, verdict(stands.is_ok())));
            let stands = auth::control(&event, URL, NOW).is_ok();
            let line = format!("control {} {skew} {NOW} {words}", text(URL));
            cases.push(Case::new(format!("{kind} as a control event: {names:?}"), line, verdict(stands)));
        }
    }
    compare("events", &cases, &["yes", "no"]);
}

#[derive(Clone, Copy, PartialEq)]
enum First {
    Auth,
    Text,
    Binary,
    Nothing,
}

#[derive(Clone, Copy, PartialEq)]
enum Dial {
    Up,
    Refused,
    Silent,
}

/// All that decides one connection up to its OK.
#[derive(Clone)]
struct Scene {
    flaws: Vec<usize>,
    first: First,
    /// What the client sends right after its AUTH.
    early: Option<First>,
    /// Whether the key of the AUTH is the one with the pass.
    holds: bool,
    expires: u64,
    revoked: bool,
    hosts: Vec<&'static str>,
    removed: bool,
    host: &'static str,
    port: u16,
    site: Site,
    /// Whether the pass dialed the host a moment ago.
    spent: bool,
    dial: Dial,
    /// What happens between the checks and the start of the dial.
    late: Option<fn(&mut Scene)>,
}

const NAMES: [(&str, &[&str]); 4] = [
    ("both.example", &["2001:4860::1", HOST]),
    ("mixed.example", &[HOST, "10.0.0.1"]),
    ("v6.example", &["2001:4860::1"]),
    ("empty.example", &[]),
];
const LITERALS: [&str; 3] = [HOST, "10.0.0.1", "2001:4860::1"];

impl Scene {
    fn sound() -> Self {
        Self {
            flaws: vec![],
            first: First::Auth,
            early: None,
            holds: true,
            expires: NOW + 1000,
            revoked: false,
            hosts: NAMES.iter().map(|(name, _)| *name).chain(LITERALS).collect(),
            removed: false,
            host: HOST,
            port: 22,
            site: Site::new(),
            spent: false,
            dial: Dial::Up,
            late: None,
        }
    }

    /// How it stands once the dial would start.
    fn afterwards(&self) -> Self {
        let mut after = self.clone();
        if let Some(change) = self.late {
            change(&mut after);
        }
        after
    }

    fn event(&self) -> Value {
        flawed(auth_tags(self.host, self.port), &self.flaws)
    }

    fn holder(&self) -> String {
        Signer::new(if self.holds { 1 } else { 2 }).public()
    }

    /// IPv4 first (`DST-5`).
    fn answers(&self) -> Vec<IpAddr> {
        let of_a_name = NAMES.iter().find(|(name, _)| *name == self.host).map(|(_, answers)| *answers);
        let mut answers = ips(&of_a_name.unwrap_or(&[self.host]).join(" "));
        answers.sort_by_key(|ip| ip.is_ipv6());
        answers
    }

    fn world(&self, settings: &Settings, now: u64) -> String {
        let hosts =
            self.hosts.iter().filter(|host| !self.removed || **host != self.host).map(|host| text(host));
        [
            now.to_string(),
            text(&self.holder()),
            self.expires.to_string(),
            yes(self.revoked).to_owned(),
            list(hosts, ","),
            self.site.words(settings, now),
            list(self.answers().into_iter().map(address), ","),
            yes(!self.spent).to_owned(),
        ]
        .join(" ")
    }

    fn line(&self, settings: &Settings) -> String {
        let late = |time: Duration| self.afterwards().world(settings, NOW + time.as_secs());
        let mut line =
            format!("connection {} {}", context_words(self.host, self.port), event_words(&self.event()));
        // The model takes the moment of the challenge from the first world.
        let first = match self.first {
            First::Auth => "auth",
            First::Text => "text",
            First::Binary => "binary",
            First::Nothing => "start",
        };
        let early = match self.early {
            Some(First::Text) => "text,",
            Some(_) => "binary,",
            None => "",
        };
        // This program asks for the pace once, with the start of the dial, so that a late change comes before that.
        let checked = Self { spent: self.spent && self.late.is_none(), ..self.clone() };
        line += &format!(" {} {first},{early}checked", checked.world(settings, NOW));
        if self.first == First::Nothing {
            return line + &format!(" {} tick", late(timing().auth_timeout));
        }
        line += &format!(" {} start", late(Duration::ZERO));
        match self.dial {
            Dial::Up => line + ",up",
            Dial::Refused => line + ",failed",
            Dial::Silent => line + &format!(" {} tick", late(timing().dial_timeout)),
        }
    }

    /// Makes it so in a running relay.
    fn set(&self, state: &Mutex<State>, settings: &Settings, inventory: &LastInventory) {
        self.site.write(settings);
        inventory.keep(Instant::now(), Inventory::load(&settings.inventory_file));
        let mut state = held(state);
        let hosts = self.hosts.iter().map(|host| host.to_string()).collect();
        let pass = Pass { expires: self.expires, revoked: self.revoked, hosts, ..Pass::default() };
        state.records.passes = Arc::new([(self.holder(), pass)].into());
        let removed = self.removed.then(|| (self.holder(), [self.host.to_owned()].into()));
        state.records.removed = Arc::new(removed.into_iter().collect());
        state.pace = Pace::new(false, 16);
        if self.spent {
            state.pace.start(&self.holder(), self.host, HOST.parse().unwrap(), Instant::now()).unwrap();
        }
    }
}

/// One thing that is wrong, as `Flaw` is for an event.
type Fault = (&'static str, &'static str, fn(&mut Scene));

const FAULTS: [Fault; 34] = [
    ("message", "text that is no event", |scene| scene.first = First::Text),
    ("message", "binary data for an AUTH", |scene| scene.first = First::Binary),
    ("message", "no AUTH", |scene| scene.first = First::Nothing),
    ("early", "text after the AUTH", |scene| scene.early = Some(First::Text)),
    ("early", "binary data after the AUTH", |scene| scene.early = Some(First::Binary)),
    ("holder", "no pass", |scene| scene.holds = false),
    ("expiry", "a pass that ends this second", |scene| scene.expires = NOW),
    ("expiry", "a pass that ended", |scene| scene.expires = NOW - 1),
    ("revocation", "a revoked pass", |scene| scene.revoked = true),
    ("record", "a host that is not recorded", |scene| scene.hosts = vec!["other.example"]),
    ("removal", "a host that was removed", |scene| scene.removed = true),
    ("port", "a port that is not covered", |scene| scene.port = 80),
    ("port", "the port of the resolver", |scene| scene.port = 53),
    ("host", "a private address", |scene| scene.host = "10.0.0.1"),
    ("host", "an IPv6 address", |scene| scene.host = "2001:4860::1"),
    ("host", "a name with a private address", |scene| scene.host = "mixed.example"),
    ("host", "a name with IPv6 addresses only", |scene| scene.host = "v6.example"),
    ("host", "a name without an address", |scene| scene.host = "empty.example"),
    ("host", "a name in both families", |scene| scene.host = "both.example"),
    ("inventory", "an inventory that ended", |scene| scene.site.valid_until = NOW),
    ("inventory", "an inventory without own addresses", |scene| scene.site.own.clear()),
    ("interfaces", "interfaces that cannot be read", |scene| scene.site.interfaces = None),
    ("pace", "a dial a moment ago", |scene| scene.spent = true),
    ("dial", "a dial that fails", |scene| scene.dial = Dial::Refused),
    ("dial", "a dial without an answer", |scene| scene.dial = Dial::Silent),
    ("late", "a revocation before the dial", |scene| scene.late = Some(|scene| scene.revoked = true)),
    ("late", "an expiry before the dial", |scene| scene.late = Some(|scene| scene.expires = NOW)),
    ("late", "a removal before the dial", |scene| scene.late = Some(|scene| scene.removed = true)),
    ("late", "another dial before the dial", |scene| scene.late = Some(|scene| scene.spent = true)),
    ("late", "an inventory that ends before the dial", |scene| {
        scene.late = Some(|scene| scene.site.valid_until = NOW);
    }),
    ("late", "an address that becomes the relay's own before the dial", |scene| {
        scene.late = Some(|scene| scene.site.interfaces = Some(scene.answers()));
    }),
    ("late", "interfaces that cannot be read before the dial", |scene| {
        scene.late = Some(|scene| scene.site.interfaces = None);
    }),
    ("late", "a revocation and the end of the inventory before the dial", |scene| {
        scene.late = Some(|scene| (scene.revoked, scene.site.valid_until) = (true, NOW));
    }),
    ("late", "a removal and an address of the relay's own before the dial", |scene| {
        scene.late = Some(|scene| (scene.removed, scene.site.interfaces) = (true, Some(scene.answers())));
    }),
];

/// Runs one connection over memory, and says what the client and the destination saw.
async fn connect(lab: &Lab, relay: &mut Relay<Node>, scene: &Scene, up: Outside) -> String {
    let (before, after, looks) = (scene.site.interfaces.clone(), scene.afterwards(), AtomicUsize::new(0));
    let (state, settings, late) = (relay.state.clone(), relay.config.clone(), scene.late.is_some());
    let inventory = relay.operations.inventory.clone();
    scene.set(&state, &settings, &inventory);
    // The relay looks at its interfaces for check 5 and again right before the dial.
    relay.machine.interfaces = Box::new(move || match looks.fetch_add(1, Relaxed) {
        0 => before.clone(),
        _ => {
            if late {
                after.set(&state, &settings, &inventory);
            }
            after.site.interfaces.clone()
        }
    });
    *lab.world.outside.lock().unwrap() = match scene.dial {
        Dial::Up => up,
        Dial::Refused => Outside::Refused,
        Dial::Silent => Outside::Silent,
    };
    lab.world.dials.lock().unwrap().clear();
    let (server, client) = sockets(&lab.config, 1 << 16).await;
    let client = async {
        // Gone when this ends, so that a tunnel ends too.
        let mut client = client;
        let message = |what| match what {
            First::Auth => Some(Message::text(scene.event().to_string())),
            First::Text => Some(Message::text("no event")),
            First::Binary => Some(Message::binary(vec![0])),
            First::Nothing => None,
        };
        let challenge = next(&mut client).await.unwrap();
        assert_eq!(challenge, json!({"challenge": CHALLENGE, "relay": URL}));
        for message in [Some(scene.first), scene.early].into_iter().flatten().filter_map(message) {
            client.feed(message).await.unwrap();
        }
        client.flush().await.unwrap();
        let waited =
            if scene.first == First::Nothing { timing().auth_timeout } else { timing().dial_timeout };
        let answer = {
            let mut answer = std::pin::pin!(next(&mut client));
            loop {
                tokio::select! { biased;
                    answer = &mut answer => break answer,
                    // Only a wait that began is cut short.
                    _ = tokio::task::yield_now() => {
                        let dialing = scene.dial == Dial::Silent && !lab.world.dials.lock().unwrap().is_empty();
                        if scene.first == First::Nothing || dialing {
                            advance(waited).await;
                        }
                    }
                }
            }
        };
        match answer {
            Err((code, _)) => vec![format!("close:{code}")],
            Ok(answer) if answer == json!({"ok": true}) => vec!["ok".to_owned()],
            Ok(answer) => {
                assert_eq!(answer["ok"], false);
                let reason = format!("refuse:{}", answer["reason"].as_str().unwrap());
                vec![reason, format!("close:{}", next(&mut client).await.unwrap_err().0)]
            }
        }
    };
    let port = scene.port.to_string();
    let (seen, ()) = tokio::join!(client, relay.tunnel(server, scene.host, &port, places(relay)));
    let dials = lab.world.dials.lock().unwrap();
    dials.iter().map(|(_, to)| format!("dial:{}", address(to.ip()))).chain(seen).collect::<Vec<_>>().join(" ")
}

#[tokio::test(start_paused = true)]
#[ignore = "needs the model's program"]
async fn connections() {
    let _clock = StoppedClock::new();
    let mut lab = Lab::new();
    let names = NAMES.map(|(name, answers)| (name, Name::Has(answers.to_vec())));
    lab.world.resolver = resolver(&names).await;
    lab.config.paid.allowed_ports = [22, 53, 443].into();
    Site::new().configure(&mut lab.config.paid);
    let mut relay = lab.relay(Node::default());
    relay.machine.challenge = Box::new(|| CHALLENGE.into());
    let (_listener, up) = destination().await;

    // The flaws of an event are faults of a connection too. Two of them are compared above.
    let count = FAULTS.len() + FLAWS.len();
    let sets = |n: usize| if n < FAULTS.len() { FAULTS[n].0 } else { "event" };
    let mut cases = Vec::new();
    for faults in combinations(count, |one, other| sets(one) != sets(other)) {
        let (mut scene, mut what) = (Scene::sound(), Vec::new());
        for n in faults {
            match FAULTS.get(n) {
                Some((_, name, fault)) => {
                    fault(&mut scene);
                    what.push(*name);
                }
                None => {
                    scene.flaws.push(n - FAULTS.len());
                    what.push(FLAWS[n - FAULTS.len()].what);
                }
            }
        }
        if scene.first == First::Text && scene.early.is_some() {
            // The model refuses such a text as it comes. This program checks it like an AUTH, and finds what came with
            // it first. `WIR-8` has room for both.
            continue;
        }
        let decided = connect(&lab, &mut relay, &scene, up).await;
        cases.push(Case::new(format!("{what:?}"), scene.line(&relay.config), decided));
    }
    let refused =
        ["auth", "pass", "destination", "address", "pace"].map(|why| format!("refuse:{why} close:1008"));
    let dialed = ["ok", "refuse:dial close:1011"].map(|end| format!("dial:4:134744072 {end}"));
    let outcomes: Vec<_> = refused.iter().chain(&dialed).map(String::as_str).chain(["close:1002"]).collect();
    compare("connections", &cases, &outcomes);
}

#[test]
#[ignore = "needs the model's program"]
fn a_line_that_is_no_case_ends_the_model() {
    let error = |line: &str| model(&["ranges", line]).unwrap_err();
    for line in ["", "range", "ranges 1", "pacing 5", "target 1 1 - - - 22-22 1 0 22 4:4294967296", "auth x0"]
    {
        assert!(error(line).contains("line 2 is no case"), "{line}");
    }
}
