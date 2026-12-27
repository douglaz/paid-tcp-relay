//! The signed events a holder sends: the AUTH of a connection (`WIR-5`) and the control event
//! (`WIR-16`). Both are kind 22242 and name this relay, a challenge and one purpose.

use crate::timing::timing;
use data_encoding::HEXLOWER;
use secp256k1::{XOnlyPublicKey, schnorr};
use serde::de::{Deserializer, Error, MapAccess, Visitor};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const AUTH_KIND: u64 = 22242;

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Shape, relay, clock, signature or challenge: checks 1 and 2 of `WIR-6`.
    Auth,
    Pass,
    Destination,
    /// Paced, or the pass holds all the connections it may.
    Pace,
    Address,
    /// A port outside the tunnel coverage this relay declares (`DST-2`).
    Port,
    /// Only addresses of a family outside it.
    Family,
    ResolverUnavailable,
    ResolverTimeout,
    Dnssec,
    Lookup,
    Dial,
}

impl Refusal {
    /// The exact word, which a `record` gets (`WIR-18`).
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::Auth => "auth",
            Refusal::Pass => "pass",
            Refusal::Destination => "destination",
            Refusal::Pace => "pace",
            Refusal::Address | Refusal::Port => "address",
            Refusal::Family => "ipv6-unavailable",
            Refusal::ResolverUnavailable => "resolver-unavailable",
            Refusal::ResolverTimeout => "resolver-timeout",
            Refusal::Dnssec => "dnssec-failed",
            Refusal::Lookup => "lookup-failed",
            Refusal::Dial => "dial",
        }
    }

    /// The word a connection gets. `WIR-7` closes that list, so whatever leaves no address to dial is
    /// `address` there.
    pub fn tunnel_reason(self) -> &'static str {
        match self {
            Refusal::Family
            | Refusal::ResolverUnavailable
            | Refusal::ResolverTimeout
            | Refusal::Dnssec
            | Refusal::Lookup => Refusal::Address.reason(),
            other => other.reason(),
        }
    }
}

/// An x-only BIP-340 public key as this protocol writes it: 64 lowercase hex digits.
pub fn public_key(text: &str) -> Option<XOnlyPublicKey> {
    let bytes = HEXLOWER.decode(text.as_bytes()).ok()?;
    XOnlyPublicKey::from_byte_array(bytes.try_into().ok()?).ok()
}

/// The elements of the only tag called `name`; `None` when there is none, or more than one.
fn only_tag(event: &Value, name: &str) -> Option<Vec<String>> {
    let mut found = event["tags"].as_array()?.iter().filter(|tag| tag[0].as_str() == Some(name));
    let tag = found.next()?;
    if found.next().is_some() {
        return None;
    }
    tag.as_array()?.iter().map(|part| part.as_str().map(str::to_owned)).collect()
}

/// Reads an event: one JSON object. One that repeats a member is none, because its readers could disagree
/// about what was signed.
pub fn event(text: &[u8]) -> Option<Value> {
    struct Members;
    impl<'de> Visitor<'de> for Members {
        type Value = Map<String, Value>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object without repeated members")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut members = Map::new();
            while let Some((name, value)) = map.next_entry()? {
                if members.insert(name, value).is_some() {
                    return Err(A::Error::custom("a member is repeated"));
                }
            }
            Ok(members)
        }
    }
    let mut input = serde_json::Deserializer::from_slice(text);
    let members = input.deserialize_map(Members).ok()?;
    input.end().ok()?;
    Some(members.into())
}

/// What an AUTH and a control event have in common, but for the signature.
fn addressed(event: &Value, relay: &str, now: u64) -> Option<bool> {
    let shape = event["kind"].as_u64() == Some(AUTH_KIND)
        && only_tag(event, "relay")? == ["relay", relay]
        && event["created_at"].as_u64()?.abs_diff(now) <= timing().auth_skew.as_secs();
    Some(shape)
}

fn signer(event: &Value, challenge: &str) -> Option<String> {
    let bound = only_tag(event, "challenge")? == ["challenge", challenge] && signed(event)?;
    bound.then_some(event["pubkey"].as_str()?.to_owned())
}

/// Checks 1 and 2 of `WIR-6` for an AUTH, and nothing they do not name. Returns the signer's key.
pub fn connection(
    event: &Value,
    relay: &str,
    challenge: &str,
    now: u64,
    destination: [&str; 3],
) -> Result<String, Refusal> {
    let shape = || Some(addressed(event, relay, now)? && only_tag(event, "destination")? == destination);
    let shape = shape().is_some_and(|sound| sound && event["content"].is_string());
    shape.then(|| signer(event, challenge)).flatten().ok_or(Refusal::Auth)
}

/// The checks of `WIR-16`, whose event has its seven members and three tags and no more. Returns the
/// signer's key and the `pass` tag.
pub fn control(event: &Value, relay: &str, now: u64) -> Result<(String, Vec<String>), Refusal> {
    const MEMBERS: [&str; 7] = ["id", "pubkey", "created_at", "kind", "tags", "content", "sig"];
    let verified = || {
        let members = event.as_object()?;
        let shape = members.len() == MEMBERS.len()
            && MEMBERS.iter().all(|name| members.contains_key(*name))
            && event["content"] == ""
            && event["tags"].as_array()?.len() == 3
            && addressed(event, relay, now)?;
        let tag = only_tag(event, "pass")?;
        Some((shape.then(|| signer(event, "pass-control-v1"))??, tag))
    };
    verified().ok_or(Refusal::Auth)
}

/// The NIP-01 id over the event's own fields as received.
pub fn event_id(event: &Value) -> [u8; 32] {
    let [pubkey, created_at, kind, tags, content] =
        ["pubkey", "created_at", "kind", "tags", "content"].map(|name| &event[name]);
    Sha256::digest(json!([0, pubkey, created_at, kind, tags, content]).to_string()).into()
}

/// Whether `id` is the recomputed id and `sig` a signature over it by `pubkey`. All three are
/// lowercase hex.
pub fn signed(event: &Value) -> Option<bool> {
    let id = event_id(event);
    let key = public_key(event["pubkey"].as_str()?)?;
    let sig = HEXLOWER.decode(event["sig"].as_str()?.as_bytes()).ok()?.try_into().ok()?;
    let sig = schnorr::Signature::from_byte_array(sig);
    Some(event["id"].as_str()? == HEXLOWER.encode(&id) && schnorr::verify(&sig, &id, &key).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Signer;

    const URL: &str = "wss://relay.example.org/";
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn each_event_answers_to_its_own_rules_and_to_no_others() {
        const HOST: [&str; 3] = ["destination", "a.example", "22"];
        let signer = Signer::new(7);
        let own = |last: Value| signer.event(NOW, json!([["relay", URL], ["challenge", "c1"], last]));
        let controlled = |tags: Value| signer.event(NOW, tags);
        let pass = json!(["pass", "status"]);
        let auth = own(json!(HOST));
        let order = controlled(json!([["relay", URL], ["challenge", "pass-control-v1"], pass]));
        let connects = |event: &Value| connection(event, URL, "c1", NOW, HOST).is_ok();
        let controls = |event: &Value| control(event, URL, NOW).is_ok();
        assert_eq!(connection(&auth, URL, "c1", NOW, HOST), Ok(signer.public()));
        assert_eq!(control(&order, URL, NOW), Ok((signer.public(), vec!["pass".into(), "status".into()])));
        // Neither works as the other (`WIR-20`).
        assert!(!controls(&auth) && !connects(&order));

        let signed_again = |event: &Value, edit: &dyn Fn(&mut Value)| {
            let mut event = event.clone();
            edit(&mut event);
            let id = event_id(&event);
            event["id"] = HEXLOWER.encode(&id).into();
            event["sig"] = signer.sign(&id).into();
            event
        };
        let add = |event: &mut Value, tag: Value| event["tags"].as_array_mut().unwrap().push(tag);
        type Edit<'a> = &'a dyn Fn(&mut Value);
        // Signed over whatever it holds: whether an AUTH with it stands, which no control event does.
        let cases: [(&str, bool, Edit); 11] = [
            ("a tag of another name", true, &|event| add(event, json!(["client", "x"]))),
            ("an eighth member", true, &|event| event["extra"] = 1.into()),
            ("content", true, &|event| event["content"] = "\u{1}x".into()),
            ("no content", false, &|event| event["content"] = Value::Null),
            ("a second relay tag", false, &|event| add(event, json!(["relay", "wss://b.example/"]))),
            ("a second challenge tag", false, &|event| add(event, json!(["challenge", "c0"]))),
            ("a second purpose", false, &|event| {
                let again = event["tags"][2].clone();
                add(event, again)
            }),
            ("another purpose", false, &|event| event["tags"][2] = json!(["other", "a.example", "22"])),
            ("a longer relay tag", false, &|event| event["tags"][0] = json!(["relay", URL, "x"])),
            ("another kind", false, &|event| event["kind"] = 1.into()),
            ("a time in quotes", false, &|event| event["created_at"] = NOW.to_string().into()),
        ];
        for (what, stands, edit) in cases {
            assert_eq!(connects(&signed_again(&auth, edit)), stands, "{what}");
            assert!(!controls(&signed_again(&order, edit)), "{what}");
        }
        for (what, tag) in [("host", json!(["destination", "b.example", "22"])), ("port", json!(HOST[..2]))] {
            assert!(!connects(&own(tag)), "another {what}");
        }

        // Changed after it was signed.
        let upper = |event: &mut Value, name: &str| {
            event[name] = event[name].as_str().unwrap().to_uppercase().into();
        };
        let cases: [(&str, Edit); 6] = [
            ("a tag", &|event| add(event, json!(["client", "x"]))),
            ("an uppercase id", &|event| upper(event, "id")),
            ("an uppercase key", &|event| upper(event, "pubkey")),
            ("an uppercase signature", &|event| upper(event, "sig")),
            ("no signature", &|event| event["sig"] = Value::Null),
            ("another signer", &|event| event["pubkey"] = Signer::new(8).public().into()),
        ];
        for (what, edit) in cases {
            let (mut auth, mut order) = (auth.clone(), order.clone());
            edit(&mut auth);
            edit(&mut order);
            assert!(!connects(&auth) && !controls(&order), "{what}");
        }
        assert!(!connects(&json!([])) && !controls(&json!([])));

        let skew = timing().auth_skew.as_secs();
        for (url, challenge, now, stands) in [
            (URL, "c1", NOW + skew, true),
            (URL, "c1", NOW - skew, true),
            (URL, "c1", NOW + skew + 1, false),
            (URL, "c1", NOW - skew - 1, false),
            (URL, "c2", NOW, false),
            ("wss://other.example/", "c1", NOW, false),
        ] {
            assert_eq!(connection(&auth, url, challenge, now, HOST).is_ok(), stands);
            assert_eq!(control(&order, url, now).is_ok(), stands || challenge == "c2");
        }
    }

    #[test]
    fn an_event_that_repeats_a_member_is_none() {
        let text = Signer::new(7).control(&["status"]).to_string();
        assert_eq!(event(text.as_bytes()), serde_json::from_str(&text).unwrap());
        let repeated = text.replacen('{', r#"{"kind":22242,"#, 1);
        assert!(serde_json::from_str::<Value>(&repeated).is_ok());
        for wrong in [&repeated, &format!("{text}{text}"), "[]", ""] {
            assert_eq!(event(wrong.as_bytes()), None, "{wrong}");
        }
    }
}
