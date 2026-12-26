//! Where requirement A says "`B` MUST <clause>" and the clause names concrete machinery in
//! backticks -- a field, a figure, a state -- B's own body must mention at least one of those names.
//! Nobody implementing B reads A, so a duty stated only in A is never built.
//!
//! Deliberately conservative: it fires only when B mentions none of the names, because a partial
//! match is usually a requirement that discharges its duty in its own vocabulary.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::Regex;

use crate::spec::{Requirement, Spec, pattern};
use crate::{Report, line_of};

/// How much of the text after "MUST" is taken for the duty, in characters.
const CLAUSE: usize = 300;

/// Words as frequent in prose as in schemas: a target that mentions one proves nothing.
const NOISE: &str = "where which there these those while would should about after every other under \
    being their whether because within against though rather cannot already before during however \
    instead itself either neither with from that this when then must only each relay";

pub fn check(root: &Path) -> Result<Report, String> {
    let spec = Spec::read(root)?;
    let duty = pattern(r"`(<ID>)`\s+(?:MUST|SHOULD)\b");
    let mut first: BTreeMap<&str, &Requirement> = BTreeMap::new();
    for r in &spec.requirements {
        first.entry(&r.id).or_insert(r);
    }

    let mut failures = Vec::new();
    let mut duties = 0;
    for r in first.values() {
        for m in duty.captures_iter(&r.body) {
            let Some(target) = first.get(&m[1]).filter(|target| target.id != r.id) else {
                continue;
            };
            duties += 1;
            let whole = m.get(0).expect("the whole match");
            let names = names(clause(&r.body[whole.end()..]));
            if !names.is_empty() && !names.iter().any(|name| mentions(&target.body, name)) {
                let line = r.line + line_of(&r.body, whole.start()) - 1;
                failures.push(format!(
                    "{}:{line}: {} gives {} a duty, but {} ({}:{}) mentions none of: {}",
                    r.path,
                    r.id,
                    target.id,
                    target.id,
                    target.path,
                    target.line,
                    names.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
        }
    }
    let checked = format!("requirements: {} | duties given to another: {duties}", first.len());
    Ok(Report { checked, failures })
}

/// The text up to the end of the sentence. A dot inside a name (`relay.window_cap`) does not end it.
fn clause(text: &str) -> &str {
    let mut characters = text.char_indices().peekable();
    let mut taken = 0;
    while let Some((at, c)) = characters.next() {
        let inside = characters.peek().is_some_and(|(_, next)| next.is_alphanumeric() || *next == '_');
        if taken == CLAUSE || (c == '.' && !inside) {
            return &text[..at];
        }
        taken += 1;
    }
    text
}

/// The identifier-shaped words inside backticks: `destroy_committed IS NULL` names one.
fn names(clause: &str) -> BTreeSet<&str> {
    let span = Regex::new("`([^`]+)`").expect("a constant pattern compiles");
    let name = Regex::new(r"\b[a-z][a-z_0-9]{3,}\b").expect("a constant pattern compiles");
    let spans = span.captures_iter(clause).filter_map(|m| m.get(1));
    let names = spans.flat_map(|m| name.find_iter(m.as_str())).map(|m| m.as_str());
    names.filter(|name| !NOISE.split_whitespace().any(|noise| noise == *name)).collect()
}

/// Whether `name` stands in `body` as a whole identifier: `global_window_cap` is not `window_cap`.
fn mentions(body: &str, name: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    body.match_indices(name)
        .any(|(at, _)| !body[..at].ends_with(part) && !body[at + name.len()..].starts_with(part))
}
