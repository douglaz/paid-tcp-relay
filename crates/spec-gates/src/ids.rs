//! Identifiers are append-only (README.md, "Requirement conventions"). Every requirement is defined
//! once, every cited one resolves, no number is missing without being withdrawn, none is both
//! withdrawn and defined, and every cited ADR exists once.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::Regex;

use crate::spec::{Document, HIGH_WATER, Spec, names, pattern};
use crate::{Report, line_of, read};

pub fn check(root: &Path) -> Result<Report, String> {
    let spec = Spec::read(root)?;
    let mut failures = conflict_markers(root, &spec)?;

    let mut defined = BTreeMap::new();
    for r in &spec.requirements {
        let at = format!("{}:{}", r.path, r.line);
        if let Some(first) = defined.get(r.id.as_str()) {
            failures.push(format!("{at}: {} is a duplicate; {first} defines it", r.id));
        } else {
            defined.insert(r.id.as_str(), at);
        }
    }

    let withdrawn = withdrawn(&spec);
    for (id, at) in &withdrawn {
        if let Some(definition) = defined.get(id) {
            failures.push(format!("{at}: {id} is withdrawn, yet {definition} defines it"));
        }
    }

    let cited_id = pattern("`(<ID>)`");
    let cited_adr = pattern(r"ADR-(\d{4})");
    let mut adrs = BTreeSet::new();
    for adr in &spec.adrs {
        if adr_number(adr).is_some_and(|number| !adrs.insert(number)) {
            failures.push(format!("{}: another ADR has the same number", adr.path));
        }
    }
    for document in spec.documents.iter().chain(&spec.adrs) {
        for (id, at) in citations(&cited_id, document) {
            if !defined.contains_key(id) && !withdrawn.contains_key(id) {
                failures.push(format!("{at}: dangling citation of {id}, which nothing defines"));
            }
        }
        for (number, at) in citations(&cited_adr, document) {
            if !adrs.contains(number) {
                failures.push(format!("{at}: ADR-{number} is not in docs/adr/"));
            }
        }
    }

    for (namespace, high_water) in HIGH_WATER {
        sequence(namespace, high_water, &defined, &withdrawn, &mut failures);
    }

    let checked = format!(
        "requirements: {} | documents: {} | ADRs: {} | withdrawn: {}",
        defined.len(),
        spec.documents.len(),
        adrs.len(),
        withdrawn.len()
    );
    Ok(Report { checked, failures })
}

/// The number an ADR's file name starts with.
pub fn adr_number(adr: &Document) -> Option<&str> {
    adr.path.strip_prefix("docs/adr/")?.get(..4)
}

fn citations<'a>(cited: &Regex, document: &'a Document) -> Vec<(&'a str, String)> {
    let found = cited.captures_iter(&document.text).filter_map(|m| m.get(1));
    found.map(|m| (m.as_str(), format!("{}:{}", document.path, line_of(&document.text, m.start())))).collect()
}

/// The README's index of withdrawn ids: what keeps an old citation resolvable once the text is gone.
fn withdrawn(spec: &Spec) -> BTreeMap<&str, String> {
    let row = pattern(r"(?m)^\|\s*`?(<ID>)`?\s*\|");
    let Some(readme) = spec.documents.iter().find(|d| d.path == "README.md") else {
        return BTreeMap::new();
    };
    let index = readme.text.find("Withdrawn identifiers").unwrap_or(readme.text.len());
    let rows = row.captures_iter(&readme.text[index..]).filter_map(|m| m.get(1));
    rows.map(|m| (m.as_str(), format!("README.md:{}", line_of(&readme.text, index + m.start())))).collect()
}

/// Report what is missing or out of place in one namespace's numbers.
fn sequence(
    namespace: &str,
    high_water: u32,
    defined: &BTreeMap<&str, String>,
    withdrawn: &BTreeMap<&str, String>,
    failures: &mut Vec<String>,
) {
    let mut numbers = Vec::new();
    for (id, at) in defined {
        let Some(number) = id.strip_prefix(namespace).and_then(|id| id.strip_prefix('-')) else {
            continue;
        };
        match number.trim_end_matches(|c: char| c.is_ascii_lowercase()).parse::<u32>() {
            Ok(number) => numbers.push((number, id, at)),
            Err(e) => failures.push(format!("{at}: {id} is not numbered usably: {e}")),
        }
    }
    numbers.sort_unstable();
    // One mistyped number would make every number below it missing and bury the finding. An id far
    // above its neighbours is itself the anomaly; the gaps are measured against the rest.
    while let [.., (below, ..), (number, id, at)] = numbers[..]
        && number - below > 50
    {
        failures.push(format!("{at}: {id} is an outlier; the next number below it is {below}"));
        numbers.pop();
    }
    let top = numbers.last().map_or(0, |last| last.0);
    if let Some((_, id, at)) = numbers.last().filter(|_| top > high_water) {
        failures.push(format!("{at}: {id} is above the high-water mark, {high_water}; raise it in spec.rs"));
    }
    let present: BTreeSet<u32> = numbers.iter().map(|entry| entry.0).collect();
    let missing: Vec<String> = (1..=top.max(high_water))
        .filter(|number| !present.contains(number))
        .map(|number| format!("{namespace}-{number}"))
        .filter(|id| !withdrawn.contains_key(id.as_str()))
        .collect();
    if !missing.is_empty() {
        failures.push(format!("number gap, neither defined nor withdrawn: {}", missing.join(", ")));
    }
}

/// A merge once shipped with its markers still in a document, and every other gate was green.
fn conflict_markers(root: &Path, spec: &Spec) -> Result<Vec<String>, String> {
    let marker = pattern(r"(?m)^(?:<<<<<<< |=======$|>>>>>>> )");
    let mut failures = Vec::new();
    let mut look = |path: &str, text: &str| {
        failures.extend(
            marker.find_iter(text).map(|m| format!("{path}:{}: conflict marker", line_of(text, m.start()))),
        );
    };
    for document in spec.documents.iter().chain(&spec.adrs) {
        look(&document.path, &document.text);
    }
    for dir in ["bundle/", "crates/spec-gates/baselines/"] {
        for path in names(root, dir)?.iter().map(|name| format!("{dir}{name}")) {
            if root.join(&path).is_file() {
                look(&path, &read(root, &path)?);
            }
        }
    }
    Ok(failures)
}
