//! The conformance checklist is this set's test suite, so a requirement no item cites is untested,
//! and nothing else says so: it contradicts nothing. The baseline names the requirements allowed to
//! be uncovered. It holds names, not a count: a count lets one requirement lose its item while
//! another gains one. A name leaves it in the commit that covers it.

use std::collections::BTreeSet;
use std::path::Path;

use regex::Regex;

use crate::Report;
use crate::spec::{Spec, baseline, pattern};

const CHECKLIST: &str = "05-conformance-checklist.md";

pub fn check(root: &Path) -> Result<Report, String> {
    let spec = Spec::read(root)?;
    let checklist = spec.documents.iter().find(|d| d.path == CHECKLIST);
    let checklist = checklist.ok_or_else(|| format!("{CHECKLIST}: missing"))?;
    let cited = Cited::by_items(&checklist.text)?;

    let required = || spec.requirements.iter().filter(|r| !r.id.starts_with("CNF-"));
    let all: BTreeSet<&str> = required().map(|r| r.id.as_str()).collect();
    if all.is_empty() {
        return Err("no requirement but the conformance items themselves: nothing to cover".into());
    }
    let uncovered: BTreeSet<&str> = all.iter().copied().filter(|id| !cited.covers(id)).collect();
    let allowed = baseline(root, "coverage", "uncovered_ratcheted")?;

    let mut failures = Vec::new();
    for r in required().filter(|r| uncovered.contains(r.id.as_str()) && !allowed.contains(&r.id)) {
        failures.push(format!(
            "{}:{}: newly uncovered: {}. Give it a conformance item, or add it to the baseline and say why",
            r.path, r.line, r.id
        ));
    }
    for id in allowed.iter().filter(|id| !uncovered.contains(id.as_str())) {
        failures.push(format!("no longer uncovered, drop from the coverage baseline: {id}"));
    }
    let names: Vec<&str> = uncovered.iter().copied().collect();
    let checked = format!("requirements: {} | uncovered: {} ({})", all.len(), names.len(), names.join(", "));
    Ok(Report { checked, failures })
}

/// What the checklist's items cite.
struct Cited {
    ids: BTreeSet<String>,
    /// Namespace, first and last number: `DST-4`-`DST-6` demonstrates DST-5 as surely as its ends.
    ranges: Vec<(String, u32, u32)>,
}

impl Cited {
    fn by_items(checklist: &str) -> Result<Self, String> {
        let item = pattern(r"\*\*CNF-\d+[a-z]?\*\*");
        let bullets = ["- [ ]", "- [x]", "- **"];
        let id = pattern("`(<ID>)`");
        let range = pattern(r"`(<NS>)-(\d+)`\s*[–—-]\s*`(<NS>)-(\d+)`");
        let mut cited = Self { ids: BTreeSet::new(), ranges: Vec::new() };
        // Prose after a section's last item demonstrates nothing, so a heading ends the item.
        let (mut items, mut inside) = (0, false);
        for line in checklist.split('\n') {
            if line.starts_with('#') {
                inside = false;
            }
            if item.is_match(line) && bullets.iter().any(|bullet| line.trim_start().starts_with(bullet)) {
                inside = true;
                items += 1;
            }
            if inside {
                cited.ids.extend(captures(&id, line).map(|[id]| id.to_owned()));
                for [from, low, to, high] in captures(&range, line) {
                    if let (true, Ok(low), Ok(high)) = (from == to, low.parse(), high.parse()) {
                        cited.ranges.push((from.to_owned(), low, high));
                    }
                }
            }
        }
        if items == 0 { Err(format!("{CHECKLIST}: no conformance item")) } else { Ok(cited) }
    }

    fn covers(&self, id: &str) -> bool {
        // `OVR-02` is another identifier than `OVR-2`, and a range names the plain spelling only.
        let number = id.split_once('-').and_then(|(ns, n)| Some((ns, n.parse::<u32>().ok()?, n)));
        let number = number.filter(|(_, n, spelled)| n.to_string() == *spelled);
        self.ids.contains(id)
            || number.is_some_and(|(namespace, n, _)| {
                self.ranges.iter().any(|(ns, low, high)| ns == namespace && (*low..=*high).contains(&n))
            })
    }
}

fn captures<'a, const N: usize>(regex: &'a Regex, line: &'a str) -> impl Iterator<Item = [&'a str; N]> {
    regex.captures_iter(line).map(|m| m.extract().1)
}
