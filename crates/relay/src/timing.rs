//! Every figure the relay enforces. The specification names some, and `bundle/timing.toml` holds them
//! (`OPR-7`): that file is compiled in, so there is no second copy. The rest are this program's own
//! limits, with their defaults in `limits.toml`; an operator may change those.

use serde::{Deserialize, Deserializer, de::Error};
use std::{sync::OnceLock, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timing {
    #[serde(deserialize_with = "duration")]
    pub auth_skew: Duration,
    #[serde(deserialize_with = "duration")]
    pub min_spacing: Duration,
    #[serde(deserialize_with = "duration")]
    pub window: Duration,
    pub window_cap: usize,
    pub address_cap: usize,
    pub reserved_dials: usize,
    pub max_destinations: usize,
    #[serde(deserialize_with = "duration")]
    pub pass_expiry: Duration,
    #[serde(deserialize_with = "duration")]
    pub auth_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub dial_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub dns_timeout: Duration,
    pub auth_max_bytes: usize,
    pub data_max_bytes: usize,
    pub control_max_bytes: usize,
    pub control_answer_max_bytes: usize,
}

pub fn timing() -> &'static Timing {
    #[derive(Deserialize)]
    struct Bundle {
        relay: Timing,
    }
    static BUNDLE: OnceLock<Bundle> = OnceLock::new();
    let text = include_str!("../../../bundle/timing.toml");
    &BUNDLE.get_or_init(|| toml::from_str(text).expect("the compiled-in bundle is sound")).relay
}

/// `limits.toml` says what each one is.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(deserialize_with = "duration")]
    pub invoice_lifetime: Duration,
    pub active_passes: usize,
    pub max_pending: usize,
    pub pending_reserve: usize,
    #[serde(deserialize_with = "duration")]
    pub settlement_poll: Duration,
    #[serde(deserialize_with = "duration")]
    pub node_timeout: Duration,
    pub node_questions: usize,
    pub node_at_once: usize,
    #[serde(deserialize_with = "duration")]
    pub lapse_interval: Duration,
    #[serde(deserialize_with = "duration")]
    pub answer_reuse: Duration,
    pub lookup_max_bytes: usize,
    pub total_connections: usize,
    pub unauthenticated_connections: usize,
    pub unauthenticated_per_visitor: usize,
    pub unauthenticated_per_network: usize,
    pub unauthenticated_reserve: usize,
    pub sessions_per_pass: usize,
    pub first_tunnels: usize,
    pub control_connections: usize,
    pub control_per_visitor: usize,
    pub control_per_network: usize,
    #[serde(deserialize_with = "duration")]
    pub proxy_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub handshake_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub request_timeout: Duration,
    pub request_max_bytes: usize,
    pub visitor_connections: usize,
    pub network_connections: usize,
    #[serde(deserialize_with = "duration")]
    pub visitor_window: Duration,
    pub visitor_purchases: usize,
    pub network_purchases: usize,
    #[serde(deserialize_with = "duration")]
    pub purchase_window: Duration,
    pub visitor_entries: usize,
    pub lookups_per_pass: usize,
    pub record_attempts_per_pass: usize,
    #[serde(deserialize_with = "duration")]
    pub record_window: Duration,
    pub paced_destinations: usize,
    pub message_max_bytes: usize,
    pub message_min_bytes: usize,
    pub upload_read_ahead_bytes: usize,
    pub session_bytes_per_second: usize,
    pub total_bytes_per_second: usize,
    pub refused_read_bytes: usize,
    #[serde(deserialize_with = "duration")]
    pub write_stall: Duration,
    #[serde(deserialize_with = "duration")]
    pub send_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub clock_poll: Duration,
    #[serde(deserialize_with = "duration")]
    pub keepalive_idle: Duration,
    #[serde(deserialize_with = "duration")]
    pub keepalive_interval: Duration,
    pub keepalive_probes: u32,
    #[serde(deserialize_with = "duration")]
    pub resolver_poll: Duration,
    #[serde(deserialize_with = "duration")]
    pub maintenance_poll: Duration,
    #[serde(deserialize_with = "duration")]
    pub inventory_warning: Duration,
    #[serde(deserialize_with = "duration")]
    pub tidy_interval: Duration,
    #[serde(deserialize_with = "duration")]
    pub ended_hosts: Duration,
    #[serde(deserialize_with = "duration")]
    pub ledger_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub copy_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub stop_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub backup_interval: Duration,
    pub backup_keep: usize,
    pub backup_days: usize,
}

impl Limits {
    /// The defaults, with the operator's own values in place of the ones they name.
    pub fn with(changes: toml::Table) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Defaults {
            legacy_unauthenticated_connections: usize,
            limits: toml::Table,
        }
        let defaults = include_str!("../limits.toml");
        let defaults = toml::from_str::<Defaults>(defaults).expect("the compiled-in limits are sound");
        let mut table = defaults.limits;
        table.insert("message_max_bytes".into(), (timing().data_max_bytes as i64).into());
        let [passes_chosen, reserve_chosen, first_chosen] =
            ["active_passes", "pending_reserve", "first_tunnels"].map(|name| changes.contains_key(name));
        let [guests_chosen, guest_reserve_chosen, visitor_chosen, network_chosen] = [
            "unauthenticated_connections",
            "unauthenticated_reserve",
            "unauthenticated_per_visitor",
            "unauthenticated_per_network",
        ]
        .map(|name| changes.contains_key(name));
        let legacy_split = changes.contains_key("total_connections") && !guests_chosen;
        let [control_visitor_chosen, control_network_chosen] =
            ["control_per_visitor", "control_per_network"].map(|name| changes.contains_key(name));
        for (name, value) in changes {
            let Some(default) = table.get(&name) else {
                return Err(format!("limits.{name} is not a limit of this program"));
            };
            // The value may be a secret pasted in the wrong place, so no message repeats it.
            let fault = match (default, &value) {
                (toml::Value::String(_), toml::Value::String(text)) => seconds(text).err(),
                (toml::Value::String(_), _) => Some(DURATION),
                (_, toml::Value::Integer(_)) => None,
                _ => Some("must be a whole number"),
            };
            if let Some(fault) = fault {
                return Err(format!("limits.{name} {fault}"));
            }
            // Zero turns a limit into a stop, and no count here is meaningful beyond 32 bits.
            if value.as_integer().is_some_and(|count| !(1..=i64::from(u32::MAX)).contains(&count)) {
                return Err(format!("limits.{name} must be from 1 to {}", u32::MAX));
            }
            table.insert(name, value);
        }
        let mut limits: Self = table.try_into().map_err(|_| "[limits] is invalid")?;
        if legacy_split {
            limits.unauthenticated_connections = defaults.legacy_unauthenticated_connections;
        }
        if !guest_reserve_chosen {
            limits.unauthenticated_reserve =
                limits.unauthenticated_reserve.min(limits.unauthenticated_connections / 4);
        }
        if !network_chosen {
            limits.unauthenticated_per_network = limits
                .unauthenticated_per_network
                .max(limits.unauthenticated_per_visitor)
                .min(limits.unauthenticated_connections);
        }
        if !visitor_chosen {
            limits.unauthenticated_per_visitor =
                limits.unauthenticated_per_visitor.min(limits.unauthenticated_per_network);
        }
        if limits.unauthenticated_reserve >= limits.unauthenticated_connections
            || limits.unauthenticated_connections >= limits.total_connections
        {
            return Err("limits: unauthenticated_reserve must be below unauthenticated_connections, \
                        and that below total_connections"
                .into());
        }
        if limits.unauthenticated_per_visitor > limits.unauthenticated_per_network
            || limits.unauthenticated_per_network > limits.unauthenticated_connections
        {
            return Err("limits: unauthenticated_per_visitor must be at most unauthenticated_per_network, \
                        and that at most unauthenticated_connections"
                .into());
        }
        if !control_network_chosen {
            limits.control_per_network =
                limits.control_per_network.max(limits.control_per_visitor).min(limits.control_connections);
        }
        if !control_visitor_chosen {
            limits.control_per_visitor = limits.control_per_visitor.min(limits.control_per_network);
        }
        if limits.control_per_visitor > limits.control_per_network
            || limits.control_per_network > limits.control_connections
        {
            return Err("limits: control_per_visitor must be at most control_per_network, \
                        and that at most control_connections"
                .into());
        }
        // Linux refuses more, and no connection could be served then. The last is the largest window of HTTP/2.
        for (name, chosen, most, unit) in [
            ("keepalive_idle", limits.keepalive_idle.as_secs(), 32767, "s"),
            ("keepalive_interval", limits.keepalive_interval.as_secs(), 32767, "s"),
            ("keepalive_probes", limits.keepalive_probes.into(), 127, ""),
            ("lookup_max_bytes", limits.lookup_max_bytes as u64, 2_147_483_647, ""),
        ] {
            if chosen > most {
                return Err(format!("limits.{name} must be at most {most}{unit}"));
            }
        }
        // A default gives way to what the operator chose, and a choice does not.
        if limits.pending_reserve >= limits.max_pending {
            if reserve_chosen {
                return Err("limits.pending_reserve must be below max_pending".into());
            }
            limits.pending_reserve = limits.max_pending / 4;
        }
        // Every pass has to find a tunnel free.
        if limits.active_passes > limits.tunnels() {
            if passes_chosen {
                return Err(format!(
                    "limits.active_passes must be at most {}, the number of tunnels",
                    limits.tunnels()
                ));
            }
            limits.active_passes = limits.tunnels();
        }
        // More than these are left for the further tunnels of a pass.
        if !first_chosen {
            limits.first_tunnels = limits.first_tunnels.min(limits.tunnels() / 8);
        } else if limits.first_tunnels >= limits.tunnels() {
            return Err(format!(
                "limits.first_tunnels must be below {}, the number of tunnels",
                limits.tunnels()
            ));
        }
        Ok(limits)
    }

    /// How old the last inventory that was read may be. One round that is late is no reason to stop the sales. After
    /// the third the relay cannot know any more what the operator has put there. A dial reads it anew.
    pub fn inventory_age(&self) -> Duration {
        3 * self.maintenance_poll
    }

    /// How many tunnels can be open at once. The rest of the connections is for those that have not reached OK,
    /// so that new visitors get in while every tunnel is taken.
    pub fn tunnels(&self) -> usize {
        self.total_connections - self.unauthenticated_connections
    }
}

const DURATION: &str = "must be a duration: a number and one of s, m, h and d, such as \"15m\"";

fn duration<'de, D: Deserializer<'de>>(input: D) -> Result<Duration, D::Error> {
    seconds(&String::deserialize(input)?).map_err(D::Error::custom)
}

/// A positive whole number of seconds, minutes, hours or days, such as `"15m"`.
fn seconds(text: &str) -> Result<Duration, &'static str> {
    let unit = match text.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86400,
        _ => return Err(DURATION),
    };
    text[..text.len() - 1]
        .parse::<u32>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .filter(|seconds| *seconds > 0)
        .map(|seconds| Duration::from_secs(seconds.into()))
        .ok_or("must be a positive duration that fits 32 bits of seconds")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn figures_come_from_the_bundle_and_limits_from_the_defaults_and_the_operator() {
        let bundle: toml::Table = toml::from_str(include_str!("../../../bundle/timing.toml")).unwrap();
        assert_eq!(bundle["relay"]["window_cap"].as_integer(), Some(timing().window_cap as i64));
        assert_eq!(timing().auth_timeout, Duration::from_secs(5));
        assert_eq!(timing().pass_expiry, Duration::from_secs(30 * 86400));

        let with = |text: &str| Limits::with(toml::from_str(text).unwrap());
        let limits = with("sessions_per_pass = 3\nwrite_stall = \"2m\"").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((limits.sessions_per_pass, limits.write_stall.as_secs()), (3, 120));
        assert_eq!((limits.total_connections, limits.inventory_warning.as_secs()), (192, 1_209_600));
        assert_eq!(
            (limits.active_passes, with("active_passes = 128").ok().unwrap().active_passes),
            (85, 128)
        );
        let small = with("total_connections = 40").ok().unwrap();
        assert_eq!((small.active_passes, small.first_tunnels, limits.first_tunnels), (8, 1, 16));
        assert_eq!(small.unauthenticated_reserve, 8);
        // A choice from before the network had a limit still holds.
        let wide = with("unauthenticated_per_visitor = 30\ncontrol_per_visitor = 20").ok().unwrap();
        assert_eq!((wide.unauthenticated_per_network, wide.control_per_network), (30, 20));
        assert_eq!(with("total_connections = 40\nfirst_tunnels = 7").ok().unwrap().first_tunnels, 7);
        // The longest wait of a request, for the node, the ledger and the copy, and then the end of the ledger.
        let last = limits.ledger_timeout + limits.copy_timeout;
        assert!(limits.stop_timeout > limits.node_timeout.max(timing().dns_timeout) + last + last);
        assert_eq!(
            (limits.pending_reserve, with("max_pending = 256").ok().unwrap().pending_reserve),
            (512, 64)
        );
        for (text, wanted) in [
            ("sessions = 3", "limits.sessions is not a limit"),
            ("window_cap = 900", "limits.window_cap is not a limit"),
            ("sessions_per_pass = 0", "limits.sessions_per_pass must be from 1"),
            ("total_connections = 9999999999", "limits.total_connections must be from 1"),
            ("write_stall = \"0s\"", "must be a positive"),
            ("write_stall = \"\"", "limits.write_stall must be a duration"),
            ("write_stall = 6012345", "limits.write_stall must be a duration"),
            ("write_stall = \"private\"", "limits.write_stall must be a duration"),
            ("write_stall = \"private9s\"", "limits.write_stall must be a positive"),
            ("max_pending = \"private\"", "limits.max_pending must be a whole number"),
            ("max_pending = [\"private\"]", "limits.max_pending must be a whole number"),
            ("max_pending = -6012345", "limits.max_pending must be from 1"),
            ("unauthenticated_reserve = 64", "unauthenticated_reserve must be below"),
            (
                "unauthenticated_per_network = 65",
                "unauthenticated_per_network, and that at most unauthenticated_connections",
            ),
            (
                "unauthenticated_per_visitor = 25\nunauthenticated_per_network = 24",
                "at most unauthenticated_per_network",
            ),
            ("control_per_visitor = 33", "control_per_network, and that at most control_connections"),
            ("total_connections = 32", "and that below total_connections"),
            ("active_passes = 129", "limits.active_passes must be at most 128"),
            ("total_connections = 40\nfirst_tunnels = 8", "limits.first_tunnels must be below 8"),
            ("max_pending = 256\npending_reserve = 256", "limits.pending_reserve must be below"),
            ("keepalive_idle = \"32768s\"", "limits.keepalive_idle must be at most 32767s"),
            ("keepalive_interval = \"10h\"", "limits.keepalive_interval must be at most 32767s"),
            ("keepalive_probes = 128", "limits.keepalive_probes must be at most 127"),
            ("lookup_max_bytes = 2147483648", "limits.lookup_max_bytes must be at most 2147483647"),
        ] {
            let error = with(text).err().unwrap();
            assert!(error.contains(wanted), "{text}: {error}");
            assert!(!error.contains("private") && !error.contains("6012345"), "{error}");
        }
    }
}
