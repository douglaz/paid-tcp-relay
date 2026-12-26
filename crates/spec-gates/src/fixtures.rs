//! Every JSON example in the set, fenced or standalone, is a test input an implementation can load.
//!
//! The files under `fixtures/` are exactly what `gen-fixtures` writes, byte for byte: a well-formed
//! AUTH with one altered tag no longer matches its signature, and no shape check can see that. Each
//! example keeps the JSON profile of 01-wire-protocol.md and carries real-shaped values. A Mermaid
//! block gets a structural check, because a broken diagram looks fine in the source.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use regex::Regex;
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::spec::{Spec, names, pattern};
use crate::{Report, generate, line_of, read};

const MAX_INTEGER: u64 = (1 << 53) - 1;
const README: &str = "fixtures/README.md";

pub fn check(root: &Path) -> Result<Report, String> {
    let spec = Spec::read(root)?;
    let mut failures = Vec::new();
    let mut present = BTreeSet::new();
    files(root, "fixtures/", &mut present)?;

    let expected = generate::fixtures();
    for (path, text) in &expected {
        match std::fs::read(root.join(path)) {
            Err(e) => failures.push(format!("{path}: missing: {e}")),
            Ok(found) if found != text.as_bytes() => {
                failures.push(format!("{path}: differs from what `spec-gates gen-fixtures` writes"));
            }
            Ok(_) => {}
        }
    }
    for path in present.iter().filter(|path| !expected.contains_key(*path) && *path != README) {
        failures.push(format!("{path}: not produced by `spec-gates gen-fixtures`"));
    }

    let profile = Profile::new();
    let mut examples = 0;
    for path in present.iter().filter(|path| path.ends_with(".json")) {
        examples += 1;
        profile.check(path, &read(root, path)?, &mut failures);
    }
    // Each kind has a scan of its own: a diagram left open must not hide the example after it.
    let [json, mermaid] = ["json", "mermaid"].map(|kind| pattern(&format!(r"(?ms)^```{kind}\s*\n(.*?)^```")));
    let mut diagrams = 0;
    for document in spec.documents.iter().chain(&spec.adrs) {
        let blocks = |fence: &Regex| -> Vec<(String, String)> {
            let found = fence
                .captures_iter(&document.text)
                .filter_map(|m| Some((m.get(0)?.start(), m[1].to_owned())));
            found
                .map(|(at, body)| (format!("{}:{}", document.path, line_of(&document.text, at)), body))
                .collect()
        };
        for (at, body) in blocks(&json) {
            examples += 1;
            profile.check(&at, &body, &mut failures);
        }
        for (at, body) in blocks(&mermaid) {
            diagrams += 1;
            diagram(&at, &body, &mut failures);
        }
    }
    let checked =
        format!("generated files: {} | JSON examples: {examples} | diagrams: {diagrams}", expected.len());
    Ok(Report { checked, failures })
}

/// Everything under `dir` that is not a plain directory. A directory named like a fixture is listed
/// as one.
fn files(root: &Path, dir: &str, found: &mut BTreeSet<String>) -> Result<(), String> {
    for name in names(root, dir)? {
        let path = format!("{dir}{name}");
        let kind = root.join(&path).symlink_metadata().map_err(|e| format!("{path}: {e}"))?;
        if kind.is_dir() && !name.ends_with(".json") {
            files(root, &format!("{path}/"), found)?;
        } else {
            found.insert(path);
        }
    }
    Ok(())
}

/// JSON with an object member that repeats refused, at any depth.
struct Json(Value);

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Reader).map(Json)
    }
}

struct Reader;

impl<'de> Visitor<'de> for Reader {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut array = Vec::new();
        while let Some(Json(item)) = items.next_element()? {
            array.push(item);
        }
        Ok(Value::Array(array))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some((name, Json(value))) = members.next_entry::<String, Json>()? {
            if object.contains_key(&name) {
                return Err(A::Error::custom(format!("duplicate object member {name:?}")));
            }
            object.insert(name, value);
        }
        Ok(Value::Object(object))
    }
}

struct Profile {
    hex32: Regex,
    hex64: Regex,
    coordinate: Regex,
}

impl Profile {
    fn new() -> Self {
        Self {
            hex32: pattern("^[0-9a-f]{64}$"),
            hex64: pattern("^[0-9a-f]{128}$"),
            coordinate: pattern(r"^30402:[0-9a-f]{64}:[^:\s]+$"),
        }
    }

    fn check(&self, at: &str, text: &str, failures: &mut Vec<String>) {
        if text.contains("...") {
            failures.push(format!("{at}: contains a `...` placeholder"));
            return;
        }
        match serde_json::from_str(text) {
            Err(e) => failures.push(format!("{at}: {e}")),
            Ok(Json(value)) => self.walk(at, "$", &value, failures),
        }
    }

    fn walk(&self, at: &str, path: &str, value: &Value, failures: &mut Vec<String>) {
        match value {
            Value::Null | Value::Bool(_) => {}
            Value::Number(number) => {
                let magnitude = number.as_u64().or(number.as_i64().map(i64::unsigned_abs));
                match (magnitude, number.as_f64()) {
                    (Some(0..=MAX_INTEGER), _) => {}
                    (None, Some(float)) if float.abs() <= MAX_INTEGER as f64 => {
                        failures.push(format!("{at}: {path}: non-integer number {number}"));
                    }
                    _ => failures.push(format!("{at}: {path}: number {number} exceeds 2^53-1")),
                }
            }
            Value::String(text) => {
                let name = path.rsplit('.').next().and_then(|leaf| leaf.split('[').next()).unwrap_or(path);
                let (shape, wanted) = match name {
                    "event_id" | "pubkey" | "buyer_pubkey" | "operator_pubkey" | "master_pubkey"
                    | "op_pubkey" | "host_op_pubkey" | "sender_pubkey" | "payment_hash" => {
                        (&self.hex32, "exactly 64 lowercase hex characters")
                    }
                    "sig" => (&self.hex64, "exactly 128 lowercase hex characters"),
                    "listing_id" => (&self.coordinate, "a 30402:<64 hex>:<d> coordinate"),
                    _ => return,
                };
                if !shape.is_match(text) {
                    failures.push(format!("{at}: {path}: {name} must be {wanted}"));
                }
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.walk(at, &format!("{path}[{i}]"), item, failures);
                }
            }
            Value::Object(members) => {
                // A Nostr event's `id` is a hash; any other `id` may be a client's own text.
                let event = members.contains_key("kind") && members.contains_key("sig");
                let id = members.get("id").filter(|_| event);
                if id.is_some_and(|id| !id.as_str().is_some_and(|id| self.hex32.is_match(id))) {
                    failures.push(format!(
                        "{at}: {path}.id: event id must be exactly 64 lowercase hex characters"
                    ));
                }
                for (name, member) in members {
                    self.walk(at, &format!("{path}.{name}"), member, failures);
                }
            }
        }
    }
}

const DIAGRAMS: [&str; 12] = [
    "flowchart",
    "graph",
    "sequenceDiagram",
    "stateDiagram-v2",
    "stateDiagram",
    "erDiagram",
    "classDiagram",
    "journey",
    "gantt",
    "pie",
    "mindmap",
    "timeline",
];

/// Not a parser: a declared diagram type, balanced brackets and balanced quotation marks.
fn diagram(at: &str, body: &str, failures: &mut Vec<String>) {
    let first = body.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or("");
    if !DIAGRAMS.iter().any(|kind| first.starts_with(kind)) {
        failures.push(format!("{at}: mermaid block declares no known diagram type: {first:?}"));
    }
    let count = |mark: char| body.matches(mark).count();
    for (open, close) in [('[', ']'), ('(', ')'), ('{', '}')] {
        // An entity diagram spells cardinality with single braces.
        if count(open) != count(close) && !(open == '{' && first.starts_with("erDiagram")) {
            failures.push(format!("{at}: unbalanced {open}{close}: {} and {}", count(open), count(close)));
        }
    }
    if count('"') % 2 == 1 {
        failures.push(format!("{at}: odd number of double quotation marks"));
    }
}
