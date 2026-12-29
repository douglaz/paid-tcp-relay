//! The committed fixtures, from deterministic keys and with zero auxiliary randomness, so that a
//! second run reproduces the first one's bytes. The signatures are real BIP-340 signatures over real
//! NIP-01 event ids: that a fixture verifies is a test, not a picture.

use std::collections::BTreeMap;

use secp256k1::{Keypair, schnorr};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const CREATED_AT: i64 = 1_758_672_000;
const CHALLENGE: &str = "c2VydmVyLWNoYWxsZW5nZS0zMi1ieXRlcy0wMDAwMDE"; // base64url of 32 bytes, no padding
const EARLIER_CHALLENGE: &str = "c2VydmVyLWNoYWxsZW5nZS0zMi1ieXRlcy0wMDAwMDA";
const PRIMARY: &str = "wss://relay.example.net/";
const ALTERNATE: &str = "wss://relay-alt.example.net:8443/";

/// The 250000 sat example of BOLT 11, "a cup of coffee", with its payment hash. It lapsed in 2017.
const INVOICE: &str = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5\
    rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8\
    nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh";
const PAYMENT_HASH: &str = "0001020304050607080900010203040506070809000102030405060708090102";

/// A fixture signer. No key here guards anything: each is the hash of a published label.
fn key(label: &str) -> Keypair {
    let secret = Sha256::digest(format!("paid-tcp-relay fixture {label} 1"));
    Keypair::from_secret_bytes(secret.into()).expect("the hash of this label is a valid scalar")
}

fn holder() -> Keypair {
    key("relay key")
}

/// NIP-01: the hash of the event's own fields. `created_at`, `kind` and `tags` go in as they are.
pub fn event_id(event: &Value) -> [u8; 32] {
    let fields = ["pubkey", "created_at", "kind", "tags", "content"].map(|name| &event[name]);
    let [pubkey, created_at, kind, tags, content] = fields;
    Sha256::digest(json!([0, pubkey, created_at, kind, tags, content]).to_string()).into()
}

fn event(signer: &Keypair, created_at: i64, kind: u32, tags: Value, content: &str) -> Value {
    let mut event = json!({
        "id": null,
        "pubkey": signer.x_only_public_key().0.to_string(),
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
    });
    let id = event_id(&event);
    event["id"] = id.iter().map(|byte| format!("{byte:02x}")).collect::<String>().into();
    event["sig"] = schnorr::sign_with_aux_rand(&id, signer, &[0; 32]).to_string().into();
    event
}

/// The AUTH that answers `challenge` at `relay`.
pub fn auth(relay: &str, challenge: &str) -> Value {
    let tags = json!([["relay", relay], ["challenge", challenge], ["destination", "203.0.113.10", "22"]]);
    event(&holder(), CREATED_AT, 22242, tags, "")
}

fn control(relay: &str, challenge: &str, created_at: i64, operation: &[&str]) -> Value {
    let pass = [&["pass"], operation].concat();
    event(&holder(), created_at, 22242, json!([["relay", relay], ["challenge", challenge], pass]), "")
}

/// A control event that keeps every rule.
fn sound(operation: &[&str]) -> Value {
    control(PRIMARY, "pass-control-v1", CREATED_AT, operation)
}

/// The terms on offer, members in the order a `buy` signs them (WIR-17). A quotation mark and a
/// non-ASCII letter in the operator are the two spellings that text must get right.
fn terms(price_sat: u32) -> Value {
    json!({"length_secs": 2_592_000, "max_destinations": 4, "operator": "Exämple \"Relay\"", "price_sat": price_sat})
}

/// Every answer of WIR-18, in its order: what was asked, the HTTP code and the body.
fn answers() -> Value {
    let terms = terms(250_000);
    let limits = json!({
        "ports": [[22, 22], [443, 443]],
        "families": ["ipv4"],
        "sessions_per_pass": 8,
        "bytes_per_second": 524_288,
        "dial_pace": {"min_spacing_secs": 1, "window_secs": 900, "window_cap": 200, "address_cap": 800, "reserved_dials": 20},
    });
    // Without the members a relay may leave out.
    let fewer_limits = json!({
        "ports": [[1, 65535]],
        "families": ["ipv4", "ipv6"],
        "dial_pace": {"min_spacing_secs": 1, "window_secs": 900, "window_cap": 200},
    });
    let unavailable = |reason| json!({"status": "unavailable", "reason": reason});
    let refused = |reason| json!({"status": "refused", "reason": reason});
    let held = |status| json!({"status": status, "expires": CREATED_AT + 2_592_000, "remaining": 3});

    let offer: &[&str] = &["GET", "status", "buy"];
    let holding: &[&str] = &["status", "buy"];
    let rows = [
        (&["GET"] as &[&str], 200, json!({"status": "none", "terms": terms, "limits": limits})),
        (&["GET"], 200, json!({"status": "none", "terms": terms, "limits": fewer_limits})),
        (offer, 200, json!({"status": "none", "terms": terms})),
        (&["GET"], 200, json!({"status": "unavailable", "reason": "sales-off", "limits": limits})),
        (offer, 200, unavailable("sales-off")),
        (offer, 200, unavailable("sales-paused")),
        (&["buy"], 200, unavailable("purchase-limit")),
        (&["buy"], 200, unavailable("invoice-unconfirmed")),
        (holding, 200, unavailable("payment-check-in-progress")),
        (holding, 200, unavailable("payment-unavailable")),
        (holding, 402, json!({"status": "pending", "id": PAYMENT_HASH, "invoice": INVOICE, "terms": terms})),
        (holding, 200, held("active")),
        (holding, 200, held("expired")),
        // A quote that lapsed unpaid (PAS-11).
        (&["buy"], 200, json!({"status": "expired", "expires": 0, "remaining": 4})),
        (holding, 200, held("revoked")),
        (&["revoke"], 200, json!({"status": "revoked"})),
        (&["record"], 200, json!({"status": "recorded"})),
        (&["record"], 403, refused("address")),
        (&["record"], 403, refused("ipv6-unavailable")),
        (&["record"], 403, refused("lookup-failed")),
        (&["record"], 403, refused("dnssec-failed")),
        (&["record"], 403, refused("resolver-unavailable")),
        (&["record"], 403, refused("resolver-timeout")),
        (&["status", "buy", "record", "revoke"], 403, json!({"status": "refused"})),
    ];
    rows.into_iter().map(|(to, code, body)| json!({"to": to, "code": code, "body": body})).collect()
}

/// A WIR-14 announcement, `offset` seconds after the first.
fn announcement(offset: i64, relays: &[&str]) -> Value {
    let created_at = CREATED_AT + offset;
    let tags = json!([["d", "paid-tcp-relays"], ["expiration", (created_at + 3600).to_string()]]);
    let content = json!({"version": 1, "relays": relays}).to_string();
    event(&key("publisher discovery key"), created_at, 30079, tags, &content)
}

/// `event` with the tags of `other`, and the id and signature it had before.
fn with_tags_of(mut event: Value, other: &Value) -> Value {
    event["tags"] = other["tags"].clone();
    event
}

/// Every committed fixture: its path in the repository and its exact text.
pub fn fixtures() -> BTreeMap<String, String> {
    let primary = auth(PRIMARY, CHALLENGE);
    let challenge = json!({"challenge": CHALLENGE, "relay": PRIMARY});
    // Bases a hostile relay may be dialed at while it passes on the primary's challenge (WIR-5).
    let relaying = [
        "wss://hostile.example.org/",
        "wss://relay.example.net.hostile.example.org/", // the primary's host as a prefix
        "wss://relay.example.net:8443/",                // the primary's host, another port
    ];
    // Refusals under DST-4 and DST-6, including globally reachable registry rows in both families.
    let addresses = [
        "64:ff9b::7f00:1",    // NAT64 of 127.0.0.1
        "64:ff9b::a00:1",     // NAT64 of 10.0.0.1
        "64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254
        "::7f00:1",           // IPv4-compatible
        "2002:7f00:1::",      // 6to4
        "2001:0:7f00:1::",    // Teredo
        "fec0::1",            // deprecated site-local
        "ff0e::1",            // global-scope multicast
        "192.31.196.1",       // AS112-v4
        "2620:4f:8000::1",    // Direct Delegation AS112 Service
    ];
    let record = sound(&["record", "203.0.113.10"]);
    let wrong_terms = sound(&["buy", &terms(249_999).to_string()]);
    let frames = [
        ("control/status.json", sound(&["status"])),
        ("control/buy.json", sound(&["buy", &terms(250_000).to_string()])),
        ("control/record.json", record.clone()),
        ("control/revoke.json", sound(&["revoke"])),
        ("control/answers.json", answers()),
        // Each is one step from an event above that is accepted; WIR-16 or WIR-17 refuses it.
        ("refusals/control/altered.json", with_tags_of(record, &sound(&["record", "203.0.113.11"]))),
        ("refusals/control/wrong-relay.json", control(ALTERNATE, "pass-control-v1", CREATED_AT, &["status"])),
        ("refusals/control/wrong-challenge.json", control(PRIMARY, CHALLENGE, CREATED_AT, &["status"])),
        ("refusals/control/wrong-terms.json", wrong_terms),
        ("refusals/control/stale.json", control(PRIMARY, "pass-control-v1", CREATED_AT - 601, &["status"])),
        ("wire/challenge.json", challenge.clone()),
        ("wire/auth.json", primary.clone()),
        ("wire/ok.json", json!({"ok": true})),
        ("wire/refused.json", json!({"ok": false, "reason": "destination"})),
        ("wire/dial-failed.json", json!({"ok": false, "reason": "dial"})),
        ("wire/v2/primary-challenge.json", challenge.clone()),
        ("wire/v2/primary-auth.json", primary.clone()),
        ("wire/v2/alternate-challenge.json", json!({"challenge": CHALLENGE, "relay": ALTERNATE})),
        ("wire/v2/alternate-auth.json", auth(ALTERNATE, CHALLENGE)),
        // Signed for an earlier connection, its challenge tag then replaced with this connection's
        // while `id` and `sig` stay: the replay WIR-6 step 2 exists to refuse.
        ("refusals/altered-auth.json", with_tags_of(auth(PRIMARY, EARLIER_CHALLENGE), &primary)),
        ("refusals/relayed-challenge.json", json!({"dialed": relaying, "challenge": challenge})),
        ("refusals/addresses.json", json!({"reason": "address", "addresses": addresses})),
        ("discovery/listed.json", announcement(0, &[PRIMARY, ALTERNATE])),
        ("discovery/withdrawn.json", announcement(1, &[])),
        ("discovery/renewed.json", announcement(2, &[PRIMARY, ALTERNATE])),
    ];
    frames.into_iter().map(|(name, frame)| (format!("fixtures/{name}"), pretty(&frame))).collect()
}

/// Indented JSON in ASCII, a final newline included.
fn pretty(value: &Value) -> String {
    let mut text = String::new();
    for c in format!("{value:#}\n").chars() {
        if c.is_ascii() {
            text.push(c);
        } else {
            text.extend(c.encode_utf16(&mut [0; 2]).iter().map(|unit| format!("\\u{unit:04x}")));
        }
    }
    text
}
