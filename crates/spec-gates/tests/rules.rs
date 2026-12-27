//! The fixtures and the rules they exercise: that a vector is what its rule says it is, and that
//! the rule still says so.

use std::collections::BTreeSet;
use std::path::Path;

use regex::Regex;
use secp256k1::{Keypair, XOnlyPublicKey, schnorr};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spec_gates::generate::{CREATED_AT, auth, event_id, fixtures};
use spec_gates::spec::Spec;

const REPOSITORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn text(path: &str) -> String {
    std::fs::read_to_string(format!("{REPOSITORY}/{path}")).unwrap()
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&text(&format!("fixtures/{name}"))).unwrap()
}

fn rule(id: &str) -> String {
    Spec::read(Path::new(REPOSITORY)).unwrap().requirement(id).unwrap().body.clone()
}

fn assert_rule(id: &str, phrases: &[&str]) {
    let body = rule(id).split_whitespace().collect::<Vec<_>>().join(" ");
    for phrase in phrases {
        assert!(body.contains(phrase), "{id} no longer says: {phrase}");
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn verifies(public: &str, message: &[u8], signature: &str) -> bool {
    match (public.parse::<XOnlyPublicKey>(), signature.parse::<schnorr::Signature>()) {
        (Ok(public), Ok(signature)) => schnorr::verify(&signature, message, &public).is_ok(),
        _ => false,
    }
}

fn verifies_event(event: &Value, message: &[u8]) -> bool {
    verifies(event["pubkey"].as_str().unwrap(), message, event["sig"].as_str().unwrap())
}

/// Scheme, host and port of a `wss` base.
fn origin(base: &str) -> (&str, u16) {
    let authority = base.strip_prefix("wss://").unwrap().split('/').next().unwrap();
    authority.split_once(':').map_or((authority, 443), |(host, port)| (host, port.parse().unwrap()))
}

/// The vectors published with BIP-340, unchanged.
#[test]
fn signing_and_verification_match_the_bip340_vectors() {
    let rows: Vec<Vec<&str>> =
        include_str!("bip340-vectors.csv").lines().skip(1).map(|row| row.splitn(8, ',').collect()).collect();
    assert_eq!(rows.len(), 19);
    for row in rows {
        let [index, secret, public, auxiliary, message, signature, valid, _] = row[..] else {
            panic!("{row:?}")
        };
        let message = hex(message);
        assert_eq!(verifies(public, &message, signature), valid == "TRUE", "vector {index}");
        if !secret.is_empty() {
            let signer = Keypair::from_secret_bytes(hex(secret).try_into().unwrap()).unwrap();
            let signed = schnorr::sign_with_aux_rand(&message, &signer, &hex(auxiliary).try_into().unwrap());
            assert_eq!(signed.to_string().to_uppercase(), signature, "vector {index}");
        }
    }
}

#[test]
fn committed_signatures_verify() {
    // Named here, not found by their `sig`: a generator that stopped signing one would hide it.
    let signed = [
        "control/buy.json",
        "control/record.json",
        "control/revoke.json",
        "control/status.json",
        "discovery/listed.json",
        "discovery/renewed.json",
        "discovery/withdrawn.json",
        "refusals/altered-auth.json",
        "refusals/control/altered.json",
        "refusals/control/stale.json",
        "refusals/control/wrong-challenge.json",
        "refusals/control/wrong-relay.json",
        "refusals/control/wrong-terms.json",
        "wire/auth.json",
        "wire/v2/alternate-auth.json",
        "wire/v2/primary-auth.json",
    ];
    let names: Vec<String> = fixtures().into_keys().map(|path| path.replace("fixtures/", "")).collect();
    let found: Vec<&String> = names.iter().filter(|name| fixture(name).get("sig").is_some()).collect();
    assert_eq!(found, signed);
    for name in signed {
        let event = fixture(name);
        let id = hex(event["id"].as_str().unwrap());
        assert!(verifies_event(&event, &id), "{name}");
        assert!(!verifies_event(&event, &[0; 32]), "{name}");
        assert_eq!(event_id(&event)[..] == id[..], !name.contains("altered"), "{name}");
    }
}

/// NIP-01's serialization written out here, so that a changed `event_id` cannot vouch for itself.
#[test]
fn an_event_id_is_the_hash_nip01_defines() {
    let event = fixture("wire/auth.json");
    let challenge = fixture("wire/challenge.json");
    let serialized = format!(
        r#"[0,{},1758672000,22242,[["relay","wss://relay.example.net/"],["challenge",{}],["destination","203.0.113.10","22"]],""]"#,
        event["pubkey"], challenge["challenge"]
    );
    assert_eq!(hex(event["id"].as_str().unwrap()), Sha256::digest(serialized)[..]);
}

#[test]
fn control_vectors_follow_the_wire_rules() {
    assert!(text("bundle/timing.toml").contains("\nauth_skew = \"10m\""));
    let skew = 600;
    // WIR-17's terms text, spelled out by hand so that no serializer is trusted to be right.
    let terms =
        r#"{"length_secs":2592000,"max_destinations":4,"operator":"Exämple \"Relay\"","price_sat":250000}"#;
    assert_eq!(
        serde_json::from_str::<Value>(terms).unwrap(),
        fixture("control/answers.json")[0]["body"]["terms"]
    );
    let challenge = fixture("wire/challenge.json");
    assert_ne!(challenge["challenge"].as_str().unwrap().len(), "pass-control-v1".len());

    let faults = |event: &Value| -> Vec<&str> {
        let tags = &event["tags"];
        let id: String = event_id(event).iter().map(|byte| format!("{byte:02x}")).collect();
        let found = [
            ("altered", event["id"] != id),
            ("wrong-relay", tags[0] != json!(["relay", challenge["relay"]])),
            ("wrong-challenge", tags[1] != json!(["challenge", "pass-control-v1"])),
            ("wrong-terms", tags[2][1] == "buy" && tags[2] != json!(["pass", "buy", terms])),
            ("stale", (event["created_at"].as_i64().unwrap() - CREATED_AT).abs() > skew),
        ];
        found.into_iter().filter(|fault| fault.1).map(|fault| fault.0).collect()
    };
    for operation in ["status", "buy", "record", "revoke"] {
        let event = fixture(&format!("control/{operation}.json"));
        assert_eq!(event["tags"][2][1], operation);
        assert!(faults(&event).is_empty(), "{operation}: {:?}", faults(&event));
    }
    for name in ["altered", "wrong-relay", "wrong-challenge", "wrong-terms", "stale"] {
        assert_eq!(faults(&fixture(&format!("refusals/control/{name}.json"))), [name]);
    }
}

#[test]
fn answer_examples_and_the_rule_name_the_same_statuses_and_reasons() {
    let rule = rule("WIR-18");
    let word = Regex::new(r"`(\w+)`").unwrap();
    let mut listed = BTreeSet::new();
    for m in Regex::new(r"(?m)^\| ([^|]+) \| (\d+) \| `(\w+)` \|").unwrap().captures_iter(&rule) {
        let asked = m[1].replace("any `POST`", "`status` `buy` `record` `revoke`");
        listed.extend(word.captures_iter(&asked).map(|to| format!("{} {} {}", &to[1], &m[2], &m[3])));
    }
    let reasons = Regex::new(r"(?m)^- `([a-z0-9-]+)`:").unwrap();
    let reasons: BTreeSet<String> = reasons.captures_iter(&rule).map(|m| m[1].to_owned()).collect();

    let answers = fixture("control/answers.json");
    let answers = answers.as_array().unwrap();
    let shown = answers.iter().flat_map(|answer| {
        let status = answer["body"]["status"].as_str().unwrap();
        let asked = answer["to"].as_array().unwrap().iter().map(|to| to.as_str().unwrap());
        asked.map(move |to| format!("{to} {} {status}", answer["code"]))
    });
    assert_eq!(shown.collect::<BTreeSet<_>>(), listed);
    // Without an offer, only a `GET` shows the limits (WIR-19).
    let closed = answers.iter().filter(|answer| answer["body"]["status"] == "unavailable");
    let closed: Vec<_> = closed.filter(|answer| answer["body"].get("limits").is_some()).collect();
    assert!(!closed.is_empty() && closed.iter().all(|answer| answer["to"] == json!(["GET"])));
    let given = answers.iter().filter_map(|answer| answer["body"]["reason"].as_str()).map(str::to_owned);
    assert_eq!(given.collect::<BTreeSet<_>>(), reasons);
}

/// WIR-18's three comparisons, reading the invoice itself. It is a historical one, long expired.
#[test]
fn the_pending_answer_matches_the_signed_terms_and_its_invoice() {
    let answers = fixture("control/answers.json");
    let mut bodies = answers.as_array().unwrap().iter().map(|answer| &answer["body"]);
    let body = bodies.find(|body| body["status"] == "pending").unwrap();
    let signed = fixture("control/buy.json")["tags"][2][2].as_str().unwrap().to_owned();
    assert_eq!(body["terms"], serde_json::from_str::<Value>(&signed).unwrap());

    let (prefix, data) = body["invoice"].as_str().unwrap().rsplit_once('1').unwrap();
    let words: Vec<usize> =
        data.chars().map(|c| "qpzry9x8gf2tvdw0s3jn54khce6mua7l".find(c).unwrap()).collect();
    let high = prefix.bytes().map(|c| usize::from(c >> 5));
    let low = prefix.bytes().map(|c| usize::from(c & 31));
    let checksum = high.chain([0]).chain(low).chain(words.iter().copied()).fold(1, |sum, word| {
        let generator = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
        let taken = (0..5).filter(|i| (sum >> 25 >> i) & 1 == 1).map(|i| generator[i]);
        taken.fold((sum & 0x1ff_ffff) << 5 ^ word, |sum, term| sum ^ term)
    });
    assert_eq!(checksum, 1);
    let micro_btc: u64 = prefix.strip_prefix("lnbc").unwrap().strip_suffix('u').unwrap().parse().unwrap();
    assert_eq!(body["terms"]["price_sat"], micro_btc * 100);

    // Past the timestamp; the last 110 words are the signature and the checksum.
    let (mut fields, mut hash) = (&words[7..words.len() - 110], None);
    while let [kind, high, low, rest @ ..] = fields {
        let (field, next) = rest.split_at(high * 32 + low);
        if *kind == 1 {
            hash = Some(field);
        }
        fields = next;
    }
    let bits: String = hash.unwrap().iter().map(|word| format!("{word:05b}")).collect();
    let nibble = |bits: &[u8]| u8::from_str_radix(std::str::from_utf8(bits).unwrap(), 2).unwrap();
    let hash: String = bits.as_bytes()[..256].chunks(4).map(|bits| format!("{:x}", nibble(bits))).collect();
    assert_eq!(body["id"], hash);
}

#[test]
fn altered_auth_is_caught_only_by_recomputing_the_id() {
    assert_rule(
        "WIR-6",
        &[
            "event id the relay recomputes from the received event's own fields",
            "`sig` verifies over that recomputed id",
        ],
    );
    // Everything a relay that trusts the received id would look at is in order...
    let (altered, honest) = (fixture("refusals/altered-auth.json"), fixture("wire/auth.json"));
    let id = hex(altered["id"].as_str().unwrap());
    assert!(verifies_event(&altered, &id));
    assert_eq!(altered["pubkey"], honest["pubkey"]);
    assert_eq!(altered["tags"], honest["tags"]);
    assert_eq!(altered["tags"][1], json!(["challenge", fixture("wire/challenge.json")["challenge"]]));
    // ...and the id is not this event's.
    assert_ne!(event_id(&altered)[..], id[..]);
}

#[test]
fn a_relayed_challenge_is_stopped_only_by_comparing_origins() {
    assert_rule("WIR-4", &["Under `/v1/`, `relay` MUST have the origin that connection was opened under."]);
    assert_rule(
        "WIR-5",
        &[
            "For `/v1/`, before sending AUTH a client MUST require the challenge's `relay` to have the origin it dialed",
            "On mismatch it MUST send no AUTH and terminate.",
        ],
    );
    assert_rule("CNF-3", &["`fixtures/refusals/relayed-challenge.json`"]);
    let vector = fixture("refusals/relayed-challenge.json");
    let frame = &vector["challenge"];
    let [relay, challenge] = ["relay", "challenge"].map(|name| frame[name].as_str().unwrap());
    // A client that signs the frame as received hands over the AUTH the honest relay accepts...
    assert_eq!(*frame, fixture("wire/challenge.json"));
    assert_eq!(auth(relay, challenge), fixture("wire/auth.json"));
    // ...and nothing but the base it dialed tells it so.
    let dialed = vector["dialed"].as_array().unwrap();
    assert!(!dialed.is_empty());
    assert!(dialed.iter().all(|base| origin(base.as_str().unwrap()) != origin(relay)));
}

#[test]
fn an_auth_naming_another_relay_is_refused_under_v1() {
    assert_rule("WIR-6", &["the `relay` tag names this relay (under `/v1/`, by an origin it serves)"]);
    assert_rule("CNF-3", &["`fixtures/wire/v2/alternate-auth.json`"]);
    let tags = ["wire/auth.json", "wire/v2/alternate-auth.json"].map(|name| fixture(name)["tags"].clone());
    let [accepted, other] = tags.each_ref().map(|tags| origin(tags[0][1].as_str().unwrap()));
    assert_ne!(accepted, other);
    let rest = tags.each_ref().map(|tags| &tags.as_array().unwrap()[1..]);
    assert_eq!(rest[0], rest[1], "only the relay tag gives it away");
}

#[test]
fn ipv6_forms_of_ipv4_addresses_are_refused() {
    assert_rule(
        "DST-4",
        &[
            "`64:ff9b::/96`",
            "any other NAT64 prefix",
            "`::/96`",
            "`2002::/16`",
            "`2001::/32`",
            "the NAT64 prefixes its network translates are part of that inventory",
        ],
    );
    assert_rule("DST-6", &["The registries only add refusals.", "`fec0::/10`"]);
    let refused = fixture("refusals/addresses.json");
    assert!(refused["addresses"].as_array().unwrap().contains(&json!("64:ff9b::a9fe:a9fe")));
}

#[test]
fn pacing_is_shared_by_every_port_of_a_host() {
    assert_rule("DST-3", &["different ports of one host MUST share one spacing and one window"]);
    assert_rule("CNF-13", &["across many ports of that host"]);
    assert_rule("OPR-1", &["paced per recorded host"]);
}

#[test]
fn a_dial_counts_against_its_pass_and_its_address() {
    assert_rule(
        "DST-3",
        &[
            "Per pass and recorded host",
            "Per numeric address dialed, over all passes and all names",
            "only a dial within a reserved share may start",
            "The ceiling MUST NOT refuse a pass that has started fewer than `relay.reserved_dials` dials",
            "either the address is below its ceiling or the pass is below its reserved share",
        ],
    );
    assert_rule("DST-5", &["Under both profiles the relay dials one address, the first answer"]);
    let answers = fixture("control/answers.json");
    let mut paces = (answers.as_array().unwrap().iter())
        .filter_map(|answer| answer["body"].get("limits"))
        .map(|limits| limits["dial_pace"].clone());
    let budget = json!({"min_spacing_secs": 1, "window_secs": 900, "window_cap": 200});
    let mut whole = budget.clone();
    whole["address_cap"] = json!(800);
    whole["reserved_dials"] = json!(20);
    assert_eq!(paces.next(), Some(whole.clone()));
    // A client accepts one without the two newer members.
    assert_eq!(paces.next(), Some(budget));
    // The limits of a relay that sells nothing now are no others.
    assert_eq!(paces.next(), Some(whole.clone()));
    assert_eq!(paces.next(), None);
    let rule = rule("WIR-19");
    for member in whole.as_object().unwrap().keys() {
        assert!(rule.contains(&format!("`{member}`")), "WIR-19 does not name {member}");
    }
}

#[test]
fn no_document_sells_a_quota_the_set_does_not_define() {
    assert_rule("PAS-8", &["no rule here meters or caps the bytes"]);
    let sold = Regex::new(r"paid\s+quota|\bbilled\b").unwrap();
    let spec = Spec::read(Path::new(REPOSITORY)).unwrap();
    for document in spec.documents.iter().chain(&spec.adrs) {
        assert!(!sold.is_match(&document.text), "{}", document.path);
    }
}
