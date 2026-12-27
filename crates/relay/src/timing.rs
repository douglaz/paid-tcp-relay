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
    pub max_pending: usize,
    #[serde(deserialize_with = "duration")]
    pub settlement_poll: Duration,
    #[serde(deserialize_with = "duration")]
    pub node_timeout: Duration,
    pub total_connections: usize,
    pub unauthenticated_connections: usize,
    pub unauthenticated_per_visitor: usize,
    pub unauthenticated_reserve: usize,
    pub sessions_per_pass: usize,
    #[serde(deserialize_with = "duration")]
    pub proxy_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub handshake_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub request_timeout: Duration,
    pub request_max_bytes: usize,
    pub visitor_connections: usize,
    #[serde(deserialize_with = "duration")]
    pub visitor_window: Duration,
    pub visitor_purchases: usize,
    #[serde(deserialize_with = "duration")]
    pub purchase_window: Duration,
    pub visitor_entries: usize,
    pub paced_destinations: usize,
    pub message_max_bytes: usize,
    pub session_bytes_per_second: usize,
    pub total_bytes_per_second: usize,
    #[serde(deserialize_with = "duration")]
    pub write_stall: Duration,
    #[serde(deserialize_with = "duration")]
    pub send_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub keepalive_idle: Duration,
    #[serde(deserialize_with = "duration")]
    pub keepalive_interval: Duration,
    pub keepalive_probes: u32,
    #[serde(deserialize_with = "duration")]
    pub maintenance_poll: Duration,
    #[serde(deserialize_with = "duration")]
    pub inventory_warning: Duration,
    #[serde(deserialize_with = "duration")]
    pub backup_interval: Duration,
    pub backup_keep: usize,
}

impl Limits {
    /// The defaults, with the operator's own values in place of the ones they name.
    pub fn with(changes: toml::Table) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Defaults {
            limits: toml::Table,
        }
        let defaults = include_str!("../limits.toml");
        let mut table =
            toml::from_str::<Defaults>(defaults).expect("the compiled-in limits are sound").limits;
        for (name, value) in changes {
            // Zero turns a limit into a stop, and no count here is meaningful beyond 32 bits.
            if value.as_integer().is_some_and(|count| !(1..=i64::from(u32::MAX)).contains(&count)) {
                return Err(format!("limits.{name} must be from 1 to {}", u32::MAX));
            }
            if table.insert(name.clone(), value).is_none() {
                return Err(format!("limits.{name} is not a limit of this program"));
            }
        }
        let limits: Self =
            table.try_into().map_err(|error| format!("[limits] is invalid: {}", error.message()))?;
        if limits.unauthenticated_reserve >= limits.unauthenticated_connections
            || limits.unauthenticated_connections > limits.total_connections
        {
            return Err("limits: unauthenticated_reserve must be below unauthenticated_connections, \
                        and that at most total_connections"
                .into());
        }
        Ok(limits)
    }
}

/// A positive whole number of seconds, minutes, hours or days, such as `"15m"`.
fn duration<'de, D: Deserializer<'de>>(input: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(input)?;
    let unit = match text.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86400,
        _ => return Err(D::Error::custom("a duration is a number and one of s, m, h and d")),
    };
    text[..text.len() - 1]
        .parse::<u32>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .filter(|seconds| *seconds > 0)
        .map(|seconds| Duration::from_secs(seconds.into()))
        .ok_or_else(|| D::Error::custom("a duration must be positive and fit 32 bits of seconds"))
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
        assert_eq!((limits.total_connections, limits.inventory_warning.as_secs()), (128, 1_209_600));
        for (text, wanted) in [
            ("sessions = 3", "limits.sessions is not a limit"),
            ("window_cap = 900", "limits.window_cap is not a limit"),
            ("sessions_per_pass = 0", "limits.sessions_per_pass must be from 1"),
            ("total_connections = 9999999999", "limits.total_connections must be from 1"),
            ("write_stall = \"0s\"", "must be positive"),
            ("write_stall = \"\"", "a duration is a number"),
            ("write_stall = 60", "[limits] is invalid"),
            ("unauthenticated_reserve = 32", "unauthenticated_reserve must be below"),
        ] {
            let error = with(text).err().unwrap();
            assert!(error.contains(wanted), "{text}: {error}");
        }
    }
}
