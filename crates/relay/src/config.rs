//! The relay's TOML configuration.

use crate::{
    ledger,
    machine::Machine,
    operations::RotatingTls,
    settings::Settings,
    timing::{Limits, timing},
};
use serde::Deserialize;
use std::{
    fs::File,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone)]
pub struct Config {
    /// The public base URL (`WIR-4`, `WIR-14`).
    pub url: String,
    pub listen: SocketAddr,
    pub tls: Tls,
    pub paid: Settings,
    pub limits: Limits,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    url: String,
    listen: SocketAddr,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    paid: Settings,
    #[serde(default)]
    limits: toml::Table,
}

/// Settings of the allowlist mode, which served `/v1/` and is no part of this program.
const REMOVED: [&str; 6] =
    ["client", "direct", "agent", "auth_skew_secs", "max_sessions_per_client", "idle_timeout_secs"];

/// Opens a secret's file, refusing one that anyone but its owner can read.
pub fn owner_only(path: &Path) -> Result<File, String> {
    secret(path, false)
}

/// The same for a mounted secret, which may also belong to root and this process's own group.
pub fn mounted_secret(path: &Path) -> Result<File, String> {
    secret(path, true)
}

fn secret(path: &Path, mounted: bool) -> Result<File, String> {
    use std::os::unix::fs::MetadataExt;
    let named = |e: std::io::Error| format!("{}: {e}", path.display());
    let file = File::open(path).map_err(named)?;
    let metadata = file.metadata().map_err(named)?;
    let mode = metadata.mode() & 0o7777;
    let group_readable = mounted
        && mode == 0o440
        && metadata.uid() == 0
        && metadata.gid() == nix::unistd::Gid::effective().as_raw();
    if !metadata.is_file() || (mode & 0o077 != 0 && !group_readable) {
        return Err(format!(
            "{} must be a regular file with owner-only permissions (chmod 600)",
            path.display()
        ));
    }
    Ok(file)
}

/// A DNS name in `WIR-1`'s form: lowercase A-labels and no trailing dot.
pub fn dns_name(host: &str) -> bool {
    let label = |part: &str| {
        (1..=63).contains(&part.len())
            && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    host.len() <= 253 && host.split('.').all(label)
}

/// Whether `text` is a `wss` origin followed by `/`, as `WIR-14` writes one.
fn base_url(text: &str) -> bool {
    let Some(authority) = text.strip_prefix("wss://").and_then(|rest| rest.strip_suffix('/')) else {
        return false;
    };
    let (host, port) = authority.rsplit_once(':').unwrap_or((authority, "8443"));
    // A URL parser reads a host whose last label is a number as an IPv4 address, and writes it as one.
    let last = host.rsplit('.').next().unwrap_or_default();
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let hex = |text: &str| text.bytes().all(|byte| byte.is_ascii_hexdigit());
    let number = digits(last) || last.strip_prefix("0x").is_some_and(hex);
    dns_name(host)
        && (!number || host.parse::<Ipv4Addr>().is_ok())
        && port.parse::<u16>().is_ok_and(|number| number != 0 && number != 443 && number.to_string() == port)
}

/// A TOML error can quote the value it is about, which may be a secret pasted in the wrong place. This
/// names the place, and the setting when it is a known one.
fn parse_error(text: &str, error: &toml::de::Error) -> String {
    const SETTINGS: [&str; 24] = [
        "url",
        "listen",
        "tls_cert",
        "tls_key",
        "paid",
        "limits",
        "operator",
        "price_sat",
        "sales_enabled",
        "allowed_ports",
        "metadata_endpoints",
        "proxy_front_networks",
        "length_secs",
        "state_dir",
        "inventory_file",
        "backup_dir",
        "readiness_listen",
        "lnd_host",
        "lnd_service_range",
        "lnd_port",
        "lnd_tls_server_name",
        "expected_node_pubkey",
        "certificate_file",
        "macaroon_file",
    ];
    let known = |name: &&str| SETTINGS.contains(name);
    let missing = error.message().strip_prefix("missing field `").and_then(|name| name.strip_suffix('`'));
    if let Some(name) = missing.filter(known) {
        return format!("{name} is missing. Add it; paid.toml.example shows every setting.");
    }
    let before = &text[..error.span().map_or(0, |span| span.start)];
    let line = before.matches('\n').count();
    let setting = text.lines().nth(line).and_then(|line| line.split_once('=')).map(|(name, _)| name.trim());
    match setting.filter(known) {
        Some(name) => format!("{name} is invalid at line {}. Compare paid.toml.example.", line + 1),
        None => format!(
            "line {} is not valid here. Correct the TOML, and use the names in paid.toml.example.",
            line + 1
        ),
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot be read ({e})"))
            .and_then(|text| Self::parse(&text))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let table: toml::Table = toml::from_str(text).map_err(|error| parse_error(text, &error))?;
        let removed: Vec<_> = REMOVED.into_iter().filter(|name| table.contains_key(*name)).collect();
        if !removed.is_empty() {
            return Err(format!(
                "remove {}: the allowlist mode, which this program does not have, is what they were for",
                removed.join(", ")
            ));
        }
        let file: Document = toml::from_str(text).map_err(|error| parse_error(text, &error))?;
        if !base_url(&file.url) {
            return Err("url must be a lowercase wss:// origin and a final slash, with no path and without \
                        port 443, such as wss://relay.example/"
                .into());
        }
        Ok(Self {
            url: file.url,
            listen: file.listen,
            tls: Tls { cert: file.tls_cert, key: file.tls_key },
            paid: file.paid,
            limits: Limits::with(file.limits)?,
        })
    }

    /// What `parse` cannot see: that every file the relay needs is there and usable.
    pub fn check(&self, machine: &Machine) -> Result<(), String> {
        self.paid.check(&self.limits)?;
        if self.paid.offer(&self.limits).to_string().len() > timing().control_answer_max_bytes {
            return Err("allowed_ports has too many separate ranges to publish in the offer".into());
        }
        if (machine.interfaces)().is_none() {
            return Err("this machine's own addresses cannot be listed, and the relay must refuse to dial \
                        them. Under systemd, allow AF_NETLINK in RestrictAddressFamilies"
                .into());
        }
        RotatingTls::new(&self.tls, &self.url, machine.trust.as_deref()).map(drop)
    }

    /// Whether the relay could start with the state directory as it is, and else which entry is damaged.
    pub fn check_state(&self) -> Result<(), String> {
        ledger::check(&self.paid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::LIVE;

    #[test]
    fn a_live_configuration_works_unchanged() {
        let config = Config::parse(LIVE).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.url, "wss://relay.example/");
        assert_eq!((config.paid.price_sat, config.paid.length_secs), (5000, 2_592_000));
        assert_eq!(config.limits.sessions_per_pass, 8);
        let shorter = LIVE.replace("length_secs = 2592000\n", "") + "\n[limits]\nsessions_per_pass = 2\n";
        let config = Config::parse(&shorter).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.paid.length_secs, timing().pass_expiry.as_secs());
        assert_eq!(config.limits.sessions_per_pass, 2);
        let example = include_str!("../../../packaging/paid.toml.example");
        assert!(Config::parse(example).is_ok());
    }

    #[test]
    fn refusals_name_the_setting_and_never_quote_its_value() {
        let refused = |text: &str| Config::parse(text).err().unwrap_or_else(|| panic!("accepted {text}"));
        let removed = refused(&format!(
            "idle_timeout_secs = 600\n{LIVE}\n[[client]]\npubkey = \"k\"\n[[direct]]\ntarget = \"a:22\"\n[[agent]]\n"
        ));
        assert!(removed.starts_with("remove client, direct, agent, idle_timeout_secs: the allowlist mode"));
        let swap = |from: &str, to: &str| refused(&LIVE.replace(from, to));
        assert!(
            swap("price_sat = 5000", "price_sat = \"private\"").starts_with("price_sat is invalid at line")
        );
        let unknown = refused(&LIVE.replace("price_sat = 5000", "price_sat = 5000\nprivate = \"private\""));
        assert!(unknown.contains("is not valid here") && !unknown.contains("private"), "{unknown}");
        assert!(
            refused("url = \"wss://a.example/\"\nlisten = \"0.0.0.0:1\"").starts_with("tls_cert is missing")
        );
        for url in [
            "ws://relay.example/",
            "wss://relay.example",
            "wss://relay.example/x/",
            "wss://relay.example:443/",
            "wss://relay.example:08443/",
            "wss://Relay.example/",
            "wss://u@relay.example/",
            "wss://127.1/",
            "wss://relay.1/",
            "wss://relay.0x1f/",
        ] {
            assert!(swap("wss://relay.example/", url).starts_with("url must be"), "{url}");
        }
        for url in ["wss://relay.example:8443/", "wss://192.0.2.1/", "wss://relay.1a/"] {
            assert!(base_url(url), "{url}");
        }
    }
}
