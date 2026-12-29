//! Rules cite a cadence or cap by name and `bundle/timing.toml` alone holds the number (`OPR-7`), so
//! nothing else notices when the two part. The figures defined are exactly the ones cited, each is
//! of its kind and positive (a zero parses, and turns the relay or the bound off), and the copies in
//! the Lean companion are equal.

use std::collections::BTreeMap;
use std::path::Path;

use regex::Regex;

use crate::spec::{Spec, pattern};
use crate::{Report, line_of, read};

const BUNDLE: &str = "bundle/timing.toml";

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Count,
    Duration,
}
use Kind::{Count, Duration};

/// What each figure is: `200` and `"200s"` are one number and two different rules. A new figure is
/// added here in the commit that defines it.
const KINDS: &[(&str, Kind)] = &[
    ("auth_skew", Duration),
    ("min_spacing", Duration),
    ("window", Duration),
    ("window_cap", Count),
    ("address_cap", Count),
    ("reserved_dials", Count),
    ("max_destinations", Count),
    ("pass_expiry", Duration),
    ("auth_timeout", Duration),
    ("dial_timeout", Duration),
    ("dns_timeout", Duration),
    ("auth_max_bytes", Count),
    ("data_max_bytes", Count),
    ("control_max_bytes", Count),
    ("control_answer_max_bytes", Count),
];

/// Where formal/ copies figures, in seconds: the file, the live definition, and what it captures.
const COPIES: [(&str, &str, &[&str]); 3] = [
    (
        "formal/RelayFormal/Pacing.lean",
        r"def specParams : Params where\s+spacing := (\d+)\s+window := (\d+)\s+cap := (\d+)\s+spacing_le :=",
        &["min_spacing", "window", "window_cap"],
    ),
    (
        "formal/RelayFormal/SharedPacing.lean",
        r"def specLimits : Limits where\s+toParams := specParams\s+ceiling := (\d+)\s+reserve := (\d+)\s+structure ",
        &["address_cap", "reserved_dials"],
    ),
    (
        "formal/RelayFormal/Session.lean",
        r"authSkew := (\d+)\s+authTimeout := (\d+)\s+dialTimeout := (\d+)\s+def ",
        &["auth_skew", "auth_timeout", "dial_timeout"],
    ),
];

struct Figure {
    line: usize,
    /// As the bundle spells it, quotation marks included.
    shown: String,
    kind: Kind,
    /// A count as itself and a duration in seconds; `None` for text that is no duration.
    value: Option<u64>,
}

pub fn check(root: &Path) -> Result<Report, String> {
    let spec = Spec::read(root)?;
    let figures = figures(&read(root, BUNDLE)?)?;
    let mut failures = Vec::new();

    let mut cited = BTreeMap::new();
    let citation = pattern(r"`relay\.([a-z_0-9]+)`");
    for document in &spec.documents {
        for m in citation.captures_iter(&document.text).filter_map(|m| m.get(1)) {
            let at = (&document.path, line_of(&document.text, m.start()));
            cited.entry(m.as_str()).or_insert(at);
        }
    }
    for (name, (path, line)) in &cited {
        if !figures.contains_key(*name) {
            failures.push(format!("{path}:{line}: relay.{name} is cited but {BUNDLE} does not define it"));
        }
    }

    for (name, figure) in &figures {
        let at = format!("{BUNDLE}:{}: relay.{name}", figure.line);
        if !cited.contains_key(name.as_str()) {
            failures.push(format!("{at} is defined but no root document cites it"));
        }
        let shown = &figure.shown;
        match KINDS.iter().find(|kind| kind.0 == name) {
            None => failures.push(format!("{at} has no kind in crates/spec-gates/src/timing.rs")),
            Some((_, Count)) if figure.kind != Count => {
                failures.push(format!("{at} = {shown} is not an integer count"))
            }
            Some((_, Duration)) if figure.kind != Duration => {
                failures.push(format!("{at} = {shown} is not a duration string such as \"30s\""));
            }
            Some(_) if figure.value.is_none_or(|value| value == 0) => {
                failures.push(format!("{at} = {shown} is not a positive integer or duration"));
            }
            Some(_) => {}
        }
    }

    for (path, definition, names) in COPIES {
        let want: Vec<String> = (names.iter())
            .map(|name| figures.get(*name).and_then(|f| f.value).unwrap_or(0).to_string())
            .collect();
        let source = live(&read(root, path)?);
        let found: Vec<Vec<&str>> = (pattern(definition).captures_iter(&source))
            .map(|m| m.iter().skip(1).flatten().map(|figure| figure.as_str()).collect())
            .collect();
        if found.len() != 1 || found[0] != want {
            let names = names.join(", ");
            failures.push(format!("{path}: copies {names} as {found:?}, not once as {want:?}"));
        }
    }
    Ok(Report { checked: format!("figures: {}", figures.len()), failures })
}

/// The bundle's figures. It is TOML, held to one table of `name = 200` and `name = "30s"` lines, so
/// that a figure has one spelling and every TOML reader agrees on it.
fn figures(bundle: &str) -> Result<BTreeMap<String, Figure>, String> {
    let comment = r"[ \t]*(?:#[^\x00-\x08\x0B-\x1F\x7F]*)?$";
    let blank = pattern(&format!("^{comment}"));
    let header = pattern(&format!(r"^\[relay\]{comment}"));
    let figure = pattern(&format!(
        r#"^([a-z_0-9]+)[ \t]*=[ \t]*(?:(0|-?[1-9][0-9]*)|"([^"\\\x00-\x1F\x7F]*)"){comment}"#
    ));
    let mut figures = BTreeMap::new();
    let mut inside = false;
    for (line, text) in (1..).zip(bundle.lines()) {
        let refuse = |why: &str| Err(format!("{BUNDLE}:{line}: {why}: {text}"));
        if blank.is_match(text) {
            continue;
        }
        if header.is_match(text) {
            if inside {
                return refuse("a second table");
            }
            inside = true;
            continue;
        }
        let Some(m) = figure.captures(text).filter(|_| inside) else {
            return refuse("neither the [relay] table nor a figure in it");
        };
        let found = match (m.get(2), m.get(3)) {
            (Some(count), _) => Figure {
                line,
                shown: count.as_str().to_owned(),
                kind: Count,
                value: count.as_str().parse().ok(),
            },
            (_, text) => {
                let text = text.map_or("", |text| text.as_str());
                Figure { line, shown: format!("\"{text}\""), kind: Duration, value: seconds(text) }
            }
        };
        if figures.insert(m[1].to_owned(), found).is_some() {
            return refuse("a second definition");
        }
    }
    if figures.is_empty() { Err(format!("{BUNDLE}: no figure in [relay]")) } else { Ok(figures) }
}

fn seconds(duration: &str) -> Option<u64> {
    let unit = match duration.chars().last()? {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return None,
    };
    let number = &duration[..duration.len() - 1];
    if !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number.parse::<u64>().ok()?.checked_mul(unit)
}

/// Lean source with each comment and string blanked: neither defines anything.
fn live(source: &str) -> String {
    // What can start a comment, and the literals that can hide one. Inside a block comment only the
    // block markers count, and they nest.
    let code =
        Regex::new(r#"(?s)"(?:\\.|[^"\\])*"|'\\?"'|--[^\n]*|/-"#).expect("a constant pattern compiles");
    let block = Regex::new("/-|-/").expect("a constant pattern compiles");
    let (mut out, mut at, mut depth) = (String::new(), 0, 0);
    while let Some(m) = if depth == 0 { &code } else { &block }.find_at(source, at) {
        if depth == 0 {
            out.push_str(&source[at..m.start()]);
            out.push(' ');
        }
        match m.as_str() {
            "/-" => depth += 1,
            "-/" => depth -= 1,
            _ => {}
        }
        at = m.end();
    }
    if depth == 0 {
        out.push_str(&source[at..]);
    }
    out
}
