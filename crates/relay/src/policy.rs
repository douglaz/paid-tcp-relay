//! What the relay dials and how often (`DST-3` to `DST-6`). A dial takes a numeric address only.

use crate::{auth::Refusal, config::dns_name, settings::Settings, timing::timing};
use serde::Deserialize;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    time::Duration,
};
use tokio::time::Instant;

/// The addresses of this deployment, which the operator writes down and dates (`DST-4`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub valid_until: u64,
    own: Vec<IpAddr>,
    environment: Vec<Cidr>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
pub struct Cidr {
    network: IpAddr,
    bits: u32,
}

impl TryFrom<String> for Cidr {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or("invalid IP prefix")
    }
}

impl Cidr {
    pub fn parse(range: &str) -> Option<Self> {
        let (network, bits) = range.split_once('/')?;
        let network: IpAddr = network.parse().ok()?;
        let bits = bits.parse::<u32>().ok()?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        (network.to_canonical() == network && (1..=max).contains(&bits)).then_some(Self { network, bits })
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => (u32::from(n) ^ u32::from(i)) >> (32 - self.bits) == 0,
            (IpAddr::V6(n), IpAddr::V6(i)) => (u128::from(n) ^ u128::from(i)) >> (128 - self.bits) == 0,
            _ => false,
        }
    }
}
fn in_range(ip: IpAddr, range: &str) -> bool {
    Cidr::parse(range).is_some_and(|cidr| cidr.contains(ip))
}

// The IANA special-purpose registries at the revision `DST-6` pins, special allocations refused
// conservatively. What `is_private` has of them is not repeated.
pub const REFUSED_V4: [&str; 14] = [
    "0.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.31.196.0/24",
    "192.52.193.0/24",
    "192.88.99.0/24",
    "192.175.48.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
];

/// Inside `2000::/3`, outside of which nothing is public.
pub const REFUSED_V6: [&str; 5] =
    ["2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20"];

fn public(ip: IpAddr) -> bool {
    let refused = match ip {
        IpAddr::V4(v4) if v4.is_private() => return false,
        IpAddr::V4(_) => &REFUSED_V4[..],
        IpAddr::V6(_) if in_range(ip, "2000::/3") => &REFUSED_V6,
        _ => return false,
    };
    refused.iter().all(|net| !in_range(ip, net))
}

/// Whether `host` is a destination in the one spelling a pass records (`WIR-1`).
pub fn canonical(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.to_string() == host;
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    host.contains('.')
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last.strip_prefix("0x").is_some_and(|n| n.bytes().all(|b| b.is_ascii_hexdigit()))
        && dns_name(host)
}

impl Inventory {
    /// An error if the file cannot be read or is not complete.
    pub fn load(path: &Path) -> Result<Self, ()> {
        let bytes = std::fs::read(path).map_err(|_| ())?;
        let inventory: Self = serde_json::from_slice(&bytes).map_err(|_| ())?;
        let complete = !inventory.own.is_empty() && !inventory.environment.is_empty();
        complete.then_some(inventory).ok_or(())
    }

    /// Whether this is an address of the relay's own or of the environment it runs in.
    fn holds(&self, ip: IpAddr) -> bool {
        self.own.iter().any(|own| own.to_canonical() == ip)
            || self.environment.iter().any(|range| range.contains(ip))
    }
}

/// Endpoints at which a platform tells a machine about itself. A platform can put one at an address that
/// is public by its class, so each is refused by its value. The configuration adds more.
const METADATA_ENDPOINTS: [IpAddr; 6] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V4(Ipv4Addr::new(192, 0, 0, 192)),
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
];

impl Settings {
    /// The address to dial out of a destination's answers (`DST-4`, `DST-5`): the first IPv4 one, if not
    /// one of them all is forbidden. `interfaces` are the addresses on this machine now. Without them, or without an
    /// inventory, nothing is dialed.
    pub fn admit(
        &self,
        answers: &[SocketAddr],
        inventory: Option<&Inventory>,
        interfaces: Option<Vec<IpAddr>>,
        now: u64,
    ) -> Result<SocketAddr, Refusal> {
        let inventory = inventory.ok_or(Refusal::Address)?;
        let interfaces = interfaces.ok_or(Refusal::Address)?;
        let node = |ip| ip == IpAddr::V4(self.lnd_host) || self.lnd_service_range.contains(ip);
        let metadata = |ip| {
            METADATA_ENDPOINTS.contains(&ip)
                || self.metadata_endpoints.iter().any(|listed| listed.to_canonical() == ip)
        };
        let forbidden = |ip: IpAddr| {
            !public(ip)
                || inventory.holds(ip)
                || interfaces.iter().any(|own| own.to_canonical() == ip)
                || node(ip)
                || metadata(ip)
        };
        if inventory.valid_until <= now || answers.is_empty() || answers.iter().any(|a| forbidden(a.ip())) {
            return Err(Refusal::Address);
        }
        answers.iter().find(|a| a.is_ipv4()).copied().ok_or(Refusal::Family)
    }
}

/// Dials started in the last window (DST-3): each pass has its own budget for a recorded host, and
/// every address a ceiling over all passes and names, which leaves each pass a reserved share.
pub struct Pace {
    ready: Instant,
    /// How many budgets are kept at once. A dial that needs one more is refused.
    most: usize,
    budgets: HashMap<(String, String), VecDeque<Instant>>,
    addresses: HashMap<IpAddr, VecDeque<(Instant, String)>>,
}
impl Pace {
    /// After a restart nobody knows what was dialed before, so nothing starts for a whole window.
    pub fn new(restart: bool, most: usize) -> Self {
        let mut ready = Instant::now();
        if restart {
            ready += timing().window.max(timing().min_spacing)
        }
        Self { ready, most, budgets: HashMap::new(), addresses: HashMap::new() }
    }
    /// How long nothing starts yet, whatever is asked for.
    pub fn waits(&self) -> Duration {
        self.ready.saturating_duration_since(Instant::now())
    }
    pub fn prune(&mut self, now: Instant) {
        let old = |at: Instant| now.duration_since(at) >= timing().window;
        self.budgets.retain(|_, dials| {
            while dials.pop_front_if(|at| old(*at)).is_some() {}
            !dials.is_empty()
        });
        self.addresses.retain(|_, dials| {
            while dials.pop_front_if(|(at, _)| old(*at)).is_some() {}
            !dials.is_empty()
        });
    }
    /// Counts one dial by `pass` to its recorded `host` at `address`, or refuses it.
    pub fn start(&mut self, pass: &str, host: &str, address: IpAddr, now: Instant) -> Result<(), Refusal> {
        if now < self.ready {
            return Err(Refusal::Pace);
        }
        self.prune(now);
        let budget = (pass.to_owned(), host.to_owned());
        let within = match self.budgets.get(&budget) {
            Some(dials) => {
                dials.len() < timing().window_cap
                    && dials.back().is_none_or(|at| now.duration_since(*at) >= timing().min_spacing)
            }
            None => self.budgets.len() < self.most,
        };
        let room = self.addresses.get(&address).is_none_or(|dials| {
            dials.len() < timing().address_cap
                || dials.iter().filter(|(_, by)| by == pass).count() < timing().reserved_dials
        });
        if !within || !room {
            return Err(Refusal::Pace);
        }
        self.budgets.entry(budget).or_default().push_back(now);
        self.addresses.entry(address).or_default().push_back((now, pass.to_owned()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Lab, NOW};

    #[test]
    fn a_forbidden_address_is_refused_alone_and_beside_an_eligible_one() {
        let mut lab = Lab::new();
        let inventory = r#"{"valid_until": 1900000000, "own": ["11.93.74.4", "::ffff:11.93.74.5", "2001:4860::2"],
            "environment": ["11.93.73.0/24", "2001:4860:1::/48"]}"#;
        std::fs::write(&lab.config.paid.inventory_file, inventory).unwrap();
        lab.config.paid.lnd_host = [11, 94, 1, 15].into();
        lab.config.paid.lnd_service_range = Cidr::parse("11.94.1.0/24").unwrap();
        lab.config.paid.metadata_endpoints = vec!["11.95.0.1".parse().unwrap()];
        let settings = &lab.config.paid;
        let at = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 22);
        let interfaces: Vec<IpAddr> = ["11.96.0.1", "::ffff:11.96.0.2"].map(|ip| ip.parse().unwrap()).into();
        let inventory = || Inventory::load(&settings.inventory_file).ok();
        let admit = |answers: &[SocketAddr]| {
            settings.admit(answers, inventory().as_ref(), Some(interfaces.clone()), NOW)
        };

        let (eligible, eligible_v6) = (at("11.93.74.8"), at("2001:4860::1"));
        assert_eq!(admit(&[eligible]), Ok(eligible));
        for ip in "0.0.0.0 10.1.2.3 100.64.0.1 127.0.0.1 169.254.169.254 172.16.0.1 192.0.0.1 192.0.2.4 \
                   192.31.196.1 192.52.193.1 192.88.99.1 192.168.0.1 192.175.48.1 198.18.0.1 198.51.100.1 \
                   203.0.113.1 224.0.0.1 240.0.0.1 255.255.255.255 :: ::1 ::ffff:8.8.8.8 64:ff9b::1 100::1 \
                   2001::1 2001:db8::1 2002::1 2620:4f:8000::1 3fff::1 fc00::1 fe80::1 ff00::1 \
                   11.93.74.4 11.93.74.5 2001:4860::2 11.93.73.1 2001:4860:1::1 11.94.1.15 11.94.1.200 \
                   168.63.129.16 100.100.100.200 fd00:ec2::254 11.95.0.1 11.96.0.1 11.96.0.2"
            .split_whitespace()
        {
            assert_eq!(admit(&[at(ip)]), Err(Refusal::Address), "{ip}");
            assert_eq!(admit(&[eligible, at(ip)]), Err(Refusal::Address), "{ip}");
        }
        assert_eq!(admit(&[eligible_v6, eligible, at("11.93.74.9")]), Ok(eligible));
        // A forbidden address refuses the name whatever family the others are of (`DST-5`).
        for ip in ["10.1.2.3", "::1"] {
            assert_eq!(admit(&[eligible_v6, at(ip)]), Err(Refusal::Address), "{ip}");
        }
        assert_eq!(admit(&[eligible_v6]), Err(Refusal::Family));
        assert_eq!(admit(&[]), Err(Refusal::Address));
        // Nothing is known to be safe without the machine's own addresses or a current inventory.
        let current = inventory();
        assert_eq!(settings.admit(&[eligible], current.as_ref(), None, NOW), Err(Refusal::Address));
        let late = settings.admit(&[eligible], current.as_ref(), Some(vec![]), 1_900_000_000);
        assert_eq!(late, Err(Refusal::Address));
        for text in [r#"{"valid_until": 1900000000, "own": [], "environment": ["9.9.9.0/24"]}"#, "{"] {
            std::fs::write(&settings.inventory_file, text).unwrap();
            assert_eq!(admit(&[eligible]), Err(Refusal::Address), "{text}");
        }
        assert!(Cidr::parse("2001:db8::/129").is_none() && Cidr::parse("0.0.0.0/0").is_none());
    }

    #[test]
    fn a_destination_has_one_spelling() {
        for host in ["a.example", "xn--bcher-kva.example", "8.8.8.8", "2001:4860::1"] {
            assert!(canonical(host), "{host}");
        }
        for host in
            "127.1 2130706433 0x7f.0x1 0177.0.0.1 a.b. a%2eb ABC.test localhost [::1] 2001:4860:0::1 a..b \
                     -a.example 1.2.3.0x4"
                .split_whitespace()
        {
            assert!(!canonical(host), "{host}");
        }
    }

    const ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    #[test]
    fn a_pass_has_its_own_spacing_and_a_window_that_slides() {
        let mut pace = Pace::new(true, 8);
        assert_eq!(pace.start("pass", "a", ADDRESS, Instant::now()), Err(Refusal::Pace));
        let (first, spacing, window) = (pace.ready, timing().min_spacing, timing().window);
        for n in 0..timing().window_cap {
            let now = first + spacing * n as u32;
            pace.start("pass", "a", ADDRESS, now).unwrap();
            assert_eq!(pace.start("pass", "a", ADDRESS, now), Err(Refusal::Pace));
            // Another pass with the same host has a spacing and a budget of its own.
            pace.start("other", "a", ADDRESS, now).unwrap();
        }
        let just_before = first + window - Duration::from_millis(1);
        assert_eq!(pace.start("pass", "a", ADDRESS, just_before), Err(Refusal::Pace));
        // Only the first dial has left the window, so only one more fits.
        pace.start("pass", "a", ADDRESS, first + window).unwrap();
        let half = first + window + spacing / 2;
        assert_eq!(pace.start("pass", "a", ADDRESS, half), Err(Refusal::Pace));
        pace.prune(first + window * 3);
        assert!(pace.budgets.is_empty() && pace.addresses.is_empty());
    }

    #[test]
    fn the_budgets_kept_at_once_are_bounded() {
        let mut pace = Pace::new(false, 2);
        let now = pace.ready;
        pace.start("pass", "a", ADDRESS, now).unwrap();
        pace.start("pass", "b", ADDRESS, now).unwrap();
        assert_eq!(pace.start("pass", "c", ADDRESS, now), Err(Refusal::Pace));
        pace.start("pass", "c", ADDRESS, now + timing().window).unwrap();
    }
}
