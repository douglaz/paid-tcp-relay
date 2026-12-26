//! The one reader of the requirement documents. README.md, "Requirement conventions", is the
//! human copy of the grammar here.

use std::collections::BTreeSet;
use std::path::Path;

use regex::Regex;

use crate::{line_of, read};

/// Every namespace and the highest number ever minted in it. Without the number, deleting the last
/// requirement leaves no gap. Raise it in the commit that mints an id; never lower it.
pub const HIGH_WATER: [(&str, u32); 6] =
    [("OVR", 6), ("WIR", 20), ("PAS", 11), ("DST", 8), ("OPR", 10), ("CNF", 23)];

pub struct Document {
    pub path: String,
    pub text: String,
}

/// One definition: the line it starts on, and everything up to the next definition in the same document.
pub struct Requirement {
    pub id: String,
    pub path: String,
    pub line: usize,
    pub body: String,
}

pub struct Spec {
    /// The Markdown files at the root, which define the requirements.
    pub documents: Vec<Document>,
    pub adrs: Vec<Document>,
    /// In document order, an id defined twice included twice.
    pub requirements: Vec<Requirement>,
}

impl Spec {
    pub fn read(root: &Path) -> Result<Self, String> {
        // `**WIR-7** ...`, `- [ ] **CNF-1** ...` or `### WIR-7 ...`, at the start of a line.
        let definition = pattern(r"(?m)^(?:[-*]\s+(?:\[[ x]\]\s+)?)?\*\*(<ID>)\*\*|^#{1,6}\s+\**(<ID>)\**");
        let documents = markdown(root, "")?;
        let mut requirements = Vec::new();
        for document in &documents {
            let text = &document.text;
            let found: Vec<_> = definition
                .captures_iter(text)
                .map(|m| {
                    let id = m.get(1).or(m.get(2)).expect("one shape matched");
                    (m.get(0).expect("the whole match").start(), id.as_str())
                })
                .collect();
            for (i, (start, id)) in found.iter().enumerate() {
                let end = found.get(i + 1).map_or(text.len(), |next| next.0);
                requirements.push(Requirement {
                    id: (*id).to_owned(),
                    path: document.path.clone(),
                    line: line_of(text, *start),
                    body: text[*start..end].to_owned(),
                });
            }
        }
        if requirements.is_empty() {
            return Err("no requirement is defined in any root document: nothing to check".into());
        }
        Ok(Self { documents, adrs: markdown(root, "docs/adr/")?, requirements })
    }

    /// The first definition of `id`.
    pub fn requirement(&self, id: &str) -> Option<&Requirement> {
        self.requirements.iter().find(|r| r.id == id)
    }
}

/// The Markdown files directly in `dir` (empty, or ending in `/`), sorted by path.
fn markdown(root: &Path, dir: &str) -> Result<Vec<Document>, String> {
    let mut documents = Vec::new();
    for name in names(root, dir)? {
        if name.ends_with(".md") && !name.starts_with('.') {
            let path = format!("{dir}{name}");
            documents.push(Document { text: read(root, &path)?, path });
        }
    }
    Ok(documents)
}

/// The names in a directory, sorted.
pub fn names(root: &Path, dir: &str) -> Result<Vec<String>, String> {
    let entries = std::fs::read_dir(root.join(dir)).map_err(|e| format!("{dir}: {e}"))?;
    let mut names = Vec::new();
    for entry in entries {
        let name = entry.map_err(|e| format!("{dir}: {e}"))?.file_name();
        names.push(name.into_string().map_err(|name| format!("{dir}{name:?}: not UTF-8"))?);
    }
    names.sort();
    Ok(names)
}

/// A regular expression in which `<ID>` stands for a requirement identifier and `<NS>` for a
/// namespace.
pub fn pattern(source: &str) -> Regex {
    let namespaces = HIGH_WATER.map(|(name, _)| name).join("|");
    let source = source.replace("<ID>", r"(?:<NS>)-\d+[a-z]?").replace("<NS>", &namespaces);
    Regex::new(&source).expect("a constant pattern compiles")
}

/// A ratchet's recorded set. One that is missing or unreadable is an error: an empty default would
/// hide the breakage.
pub fn baseline(root: &Path, name: &str, key: &str) -> Result<BTreeSet<String>, String> {
    let path = format!("crates/spec-gates/baselines/{name}.json");
    let unusable = |why: String| format!("{path}: unusable baseline: {why}");
    let text = std::fs::read(root.join(&path)).map_err(|e| unusable(e.to_string()))?;
    let value: serde_json::Value = serde_json::from_slice(&text).map_err(|e| unusable(e.to_string()))?;
    let entries = value[key].as_array().ok_or_else(|| unusable(format!("no list `{key}`")))?;
    let set: Option<_> = entries.iter().map(|entry| entry.as_str().map(str::to_owned)).collect();
    set.ok_or_else(|| unusable(format!("`{key}` holds something other than text")))
}
