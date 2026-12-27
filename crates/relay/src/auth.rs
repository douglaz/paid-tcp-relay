//! The signed events a holder sends: the AUTH of a connection (`WIR-5`) and the control event
//! (`WIR-16`). Both are kind 22242 and name this relay, a challenge and one purpose.

use crate::timing::timing;
use data_encoding::HEXLOWER;
use secp256k1::{XOnlyPublicKey, schnorr};
use serde_json::{Value, json};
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

/// Checks 1 and 2 of `WIR-6`, and the same ones of `WIR-16`. Returns the signer's key and the
/// `purpose` tag.
pub fn verify(
    event: &Value,
    relay: &str,
    challenge: &str,
    now: u64,
    purpose: &str,
) -> Result<(String, Vec<String>), Refusal> {
    authentic(event, relay, challenge, now, purpose).ok_or(Refusal::Auth)
}

fn authentic(
    event: &Value,
    relay: &str,
    challenge: &str,
    now: u64,
    purpose: &str,
) -> Option<(String, Vec<String>)> {
    const MEMBERS: [&str; 7] = ["id", "pubkey", "created_at", "kind", "tags", "content", "sig"];
    let members = event.as_object()?;
    let shape = members.len() == MEMBERS.len()
        && MEMBERS.iter().all(|name| members.contains_key(*name))
        && event["kind"].as_u64() == Some(AUTH_KIND)
        && event["content"] == ""
        && event["tags"].as_array()?.len() == 3
        && only_tag(event, "relay")? == ["relay", relay]
        && only_tag(event, "challenge")? == ["challenge", challenge]
        && event["created_at"].as_u64()?.abs_diff(now) <= timing().auth_skew.as_secs();
    let tag = only_tag(event, purpose)?;
    (shape && signed(event)?).then_some((event["pubkey"].as_str()?.to_owned(), tag))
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
    fn checks_one_and_two_refuse_every_departure() {
        let signer = Signer::new(7);
        let sign = |tags: Value| signer.event(NOW, tags);
        let good = sign(json!([["relay", URL], ["challenge", "c1"], ["destination", "a.example", "22"]]));
        let check = |event: &Value| verify(event, URL, "c1", NOW, "destination");
        let wanted = ["destination", "a.example", "22"].map(str::to_owned).to_vec();
        assert_eq!(check(&good), Ok((signer.public(), wanted)));
        let skew = timing().auth_skew.as_secs();
        assert!(verify(&good, URL, "c1", NOW + skew, "destination").is_ok());

        let edited = |edit: &dyn Fn(&mut Value)| {
            let mut event = good.clone();
            edit(&mut event);
            event
        };
        let upper = |name: &'static str| {
            edited(&|event| event[name] = event[name].as_str().unwrap().to_uppercase().into())
        };
        for (what, event) in [
            ("a changed destination", edited(&|event| event["tags"][2][1] = "b.example".into())),
            ("an eighth member", edited(&|event| event["extra"] = 1.into())),
            ("an uppercase id", upper("id")),
            ("an uppercase key", upper("pubkey")),
            ("an uppercase signature", upper("sig")),
            ("no signature", edited(&|event| event["sig"] = Value::Null)),
            ("another signer's signature", {
                let other = Signer::new(8).event(NOW, good["tags"].clone());
                edited(&|event| event["sig"] = other["sig"].clone())
            }),
            ("a second challenge tag", {
                sign(json!([["relay", URL], ["challenge", "c1"], ["challenge", "c0"]]))
            }),
            ("a second relay tag", {
                let tags = json!([["relay", URL], ["relay", "wss://b.example/"], ["challenge", "c1"]]);
                sign(tags)
            }),
            ("a fourth tag", {
                let mut tags = good["tags"].clone();
                tags.as_array_mut().unwrap().push(json!(["client", "x"]));
                sign(tags)
            }),
            ("no object", json!([])),
        ] {
            assert_eq!(check(&event), Err(Refusal::Auth), "{what}");
        }
        for (url, challenge, now, purpose) in [
            ("wss://other.example/", "c1", NOW, "destination"),
            (URL, "c2", NOW, "destination"),
            (URL, "c1", NOW + skew + 1, "destination"),
            (URL, "c1", NOW - skew - 1, "destination"),
            (URL, "c1", NOW, "pass"),
        ] {
            assert_eq!(verify(&good, url, challenge, now, purpose), Err(Refusal::Auth));
        }
    }
}
