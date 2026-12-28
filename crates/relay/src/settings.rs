//! The `[paid]` settings: what is sold, what a pass may reach, and where the relay keeps and learns
//! things.

use crate::{
    ledger,
    lnd::Lnd,
    policy::{Cidr, Inventory},
    timing::{Limits, timing},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub operator: String,
    pub price_sat: u64,
    pub sales_enabled: bool,
    pub allowed_ports: BTreeSet<u16>,
    /// Metadata endpoints of the networks this relay runs in, beside the ones it always refuses
    /// (`DST-4`).
    #[serde(default)]
    pub metadata_endpoints: Vec<IpAddr>,
    #[serde(default)]
    pub proxy_front_networks: Vec<Cidr>,
    #[serde(default = "pass_expiry")]
    pub length_secs: u64,
    pub state_dir: PathBuf,
    pub inventory_file: PathBuf,
    pub backup_dir: PathBuf,
    pub readiness_listen: SocketAddr,
    pub lnd_host: Ipv4Addr,
    pub lnd_service_range: Cidr,
    pub lnd_port: u16,
    pub lnd_tls_server_name: String,
    pub expected_node_pubkey: String,
    pub certificate_file: PathBuf,
    pub macaroon_file: PathBuf,
}

fn pass_expiry() -> u64 {
    timing().pass_expiry.as_secs()
}

impl Settings {
    pub fn check(&self, limits: &Limits) -> Result<(), String> {
        // `serve` makes this check too, and does not start without the directory. A copy that fails after that is
        // reported, and the relay goes on.
        ledger::private_dir(&self.backup_dir).map_err(|()| "backup_dir must be an owner-only directory")?;
        self.invoice_client(limits).map(drop)
    }

    /// The client for the node invoices come from, once the settings are found sound.
    pub fn invoice_client(&self, limits: &Limits) -> Result<Lnd, String> {
        // The bounds of `terms` are `WIR-19`'s.
        if self.operator.trim().is_empty()
            || self.operator.len() > 120
            || self.operator.chars().any(char::is_control)
        {
            return Err("operator must be 1 to 120 bytes, not blank and without control characters".into());
        }
        if !(1..=2_100_000_000_000_000).contains(&self.price_sat)
            || !(1..=u32::MAX.into()).contains(&self.length_secs)
        {
            return Err("invalid price_sat or length_secs".into());
        }
        if self.allowed_ports.contains(&0) || !self.allowed_ports.iter().any(|port| self.covers(*port)) {
            return Err("allowed_ports must list TCP ports from 1 to 65535, and one besides 53".into());
        }
        if !self.lnd_service_range.contains(self.lnd_host.into()) {
            return Err("lnd_service_range must contain lnd_host".into());
        }
        if !self.readiness_listen.ip().is_loopback() {
            return Err("readiness_listen must use a loopback address".into());
        }
        ledger::private_dir(&self.state_dir).map_err(|()| "state_dir must be an owner-only directory")?;
        if let (Ok(state), Ok(backup)) = (self.state_dir.canonicalize(), self.backup_dir.canonicalize())
            && (backup.starts_with(&state) || state.starts_with(&backup))
        {
            return Err("backup_dir must be separate from state_dir".into());
        }
        Inventory::load(&self.inventory_file).map_err(|_| "invalid or incomplete inventory_file")?;
        Lnd::open(self, limits)
    }

    /// Whether the declared tunnel coverage (`DST-2`) has this port. Port 53 is the resolver's and never
    /// part of it.
    pub fn covers(&self, port: u16) -> bool {
        port != 53 && self.allowed_ports.contains(&port)
    }

    /// What a `buy` signs. The members stand in the order `WIR-17` serializes them, so that the text is
    /// the same whether or not `serde_json` sorts.
    pub fn terms(&self) -> Value {
        terms(self.length_secs, &self.operator, self.price_sat)
    }

    /// The offer while the relay sells: the terms, and beside them the limits it enforces (`WIR-19`).
    pub fn offer(&self, limits: &Limits) -> Value {
        json!({"status": "none", "terms": self.terms(), "limits": self.published_limits(limits)})
    }

    pub fn published_limits(&self, limits: &Limits) -> Value {
        let mut ports: Vec<[u16; 2]> = Vec::new();
        for port in self.allowed_ports.iter().copied().filter(|port| self.covers(*port)) {
            match ports.last_mut() {
                Some([_, last]) if port - *last == 1 => *last = port,
                _ => ports.push([port, port]),
            }
        }
        json!({
            "ports": ports,
            "families": ["ipv4"],
            "sessions_per_pass": limits.sessions_per_pass,
            "bytes_per_second": limits.session_bytes_per_second,
            "dial_pace": {
                "min_spacing_secs": timing().min_spacing.as_secs(),
                "window_secs": timing().window.as_secs(),
                "window_cap": timing().window_cap,
                "address_cap": timing().address_cap,
                "reserved_dials": timing().reserved_dials,
            },
        })
    }
}

pub fn terms(length_secs: u64, operator: &str, price_sat: u64) -> Value {
    json!({
        "length_secs": length_secs,
        "max_destinations": timing().max_destinations,
        "operator": operator,
        "price_sat": price_sat,
    })
}

#[cfg(test)]
mod tests {
    use crate::{config::Config, testing::Lab};
    use serde_json::json;
    use std::{fs::Permissions, os::unix::fs::PermissionsExt};

    #[test]
    fn a_check_wants_a_private_directory_for_the_copies() {
        let lab = Lab::new();
        let Config { paid, limits, .. } = &lab.config;
        let wrong = |paid: &super::Settings| {
            paid.check(limits).is_err_and(|error| error == "backup_dir must be an owner-only directory")
        };
        assert!(!wrong(paid));
        std::fs::set_permissions(&paid.backup_dir, Permissions::from_mode(0o755)).unwrap();
        assert!(wrong(paid));
        std::fs::remove_dir(&paid.backup_dir).unwrap();
        assert!(wrong(paid));
    }

    #[test]
    fn the_offer_publishes_the_limits_in_force() {
        let mut config = Lab::new().config;
        config.paid.allowed_ports = [22, 52, 53, 54, 80, 81, 443].into();
        config.limits.sessions_per_pass = 3;
        config.limits.session_bytes_per_second = 1000;
        let limits = config.paid.offer(&config.limits)["limits"].take();
        // Port 53 is never carried, whatever the configuration lists.
        assert_eq!(limits["ports"], json!([[22, 22], [52, 52], [54, 54], [80, 81], [443, 443]]));
        assert_eq!(limits["families"], json!(["ipv4"]));
        assert_eq!((&limits["sessions_per_pass"], &limits["bytes_per_second"]), (&json!(3), &json!(1000)));
    }
}
