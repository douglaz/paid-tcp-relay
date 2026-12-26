//! A sentence that reports what a requirement says is a checkable claim about a span of text.
//!
//! * A quoted phrase attributed to `X` must stand in X's own body, or in a document or ADR the
//!   sentence names outside the quotation.
//! * "`X` says ..." with no quotation cannot be checked, so a new one is refused. The baseline names
//!   the ones that stand; it may shrink, never grow.
//!
//! Not caught: a wrong summary. "`X` forbids ..." may reverse what X means, and nothing in the
//! sentence tells it from a right one. Demanding a quotation there would fire on legitimate prose,
//! so summary verbs are out of scope and stay a matter for review.

use std::ops::Range;
use std::path::Path;

use regex::Regex;

use crate::ids::adr_number;
use crate::spec::{Spec, baseline, pattern};
use crate::{Report, line_of};

pub fn check(root: &Path) -> Result<Report, String> {
    let spec = Spec::read(root)?;
    let allowed = baseline(root, "citations", "unquoted_attributions")?;
    let grammar = Grammar::new();

    let mut failures = Vec::new();
    let mut attributions = 0;
    for document in &spec.documents {
        for sentence in grammar.sentences(&document.text) {
            let text = &document.text[sentence.clone()];
            let Some(claim) = grammar.claim(text) else {
                continue;
            };
            attributions += 1;
            let id = claim.id;
            let at = format!("{}:{}", document.path, line_of(&document.text, sentence.start + claim.at));
            if claim.quotes.is_empty() {
                if !claim.consults && !allowed.contains(&format!("{}:{id}", document.path)) {
                    failures.push(format!("{at}: reports what {id} says without quoting it"));
                }
                continue;
            }

            let unquoted = grammar.quoted.replace_all(text, " ");
            let named: Vec<&str> =
                grammar.document.captures_iter(&unquoted).map(|m| m.extract::<1>().1[0]).collect();
            let adrs: Vec<&str> =
                grammar.adr.captures_iter(&unquoted).map(|m| m.extract::<1>().1[0]).collect();
            let documents = spec.documents.iter().filter(|d| named.contains(&d.path.as_str()));
            let adrs = spec.adrs.iter().filter(|d| adr_number(d).is_some_and(|n| adrs.contains(&n)));
            let sources: Vec<String> = (spec.requirement(id).map(|r| &r.body).into_iter())
                .chain(documents.chain(adrs).map(|d| &d.text))
                .map(|text| normal(text))
                .collect();
            for quote in claim.quotes {
                let fragments: Vec<&str> =
                    quote.split("...").flat_map(|part| part.split('…')).map(str::trim).collect();
                if !sources.iter().any(|source| fragments.iter().all(|part| source.contains(part))) {
                    failures.push(format!(
                        "{at}: attributes to {id} a phrase {id} does not contain: \"{quote}\""
                    ));
                }
            }
        }
    }
    let checked = format!("attributions: {attributions} | unquoted ones allowed: {}", allowed.len());
    Ok(Report { checked, failures })
}

/// A sentence that reports what `id` says, and the normalised quotations after the verb.
struct Claim<'a> {
    id: &'a str,
    at: usize,
    /// "`X` reads both from this record" means consults, and consulting never carries a quotation.
    consults: bool,
    quotes: Vec<String>,
}

struct Grammar {
    attribution: Regex,
    boundary: Regex,
    document: Regex,
    adr: Regex,
    quoted: Regex,
    historical: Regex,
    teaching: Regex,
    blank_line: Regex,
}

impl Grammar {
    fn new() -> Self {
        Self {
            // The verb form ("`WIR-1` says ...") and the possessive one ("`WIR-1`'s rule that ...").
            attribution: pattern(
                r"`(<ID>)`(?:'s)?\s+(?:own\s+)?(says|said|states|stated|reads|read)\b|`(<ID>)`'s\s+(?:own\s+)?(?:rule|claim|wording|statement|sentence|words|text)\s+that\b",
            ),
            // List items, table rows and paragraphs end a sentence too: one item's attribution must
            // not collect the next item's quotation.
            boundary: pattern(r"[.!?]\s+|\n\s*[-*]\s+|\n\s*\n|\n\|"),
            document: pattern(r"`(\d\d-[a-z-]+\.md|README\.md|CONTEXT\.md|AGENTS\.md)`"),
            adr: pattern(r"ADR-(\d{4})"),
            // Of any length, one cut off by the end of the sentence included. A mark shown as code, `"`,
            // opens nothing.
            quoted: pattern(r#"`["“”]`|“[^”]*(?:”|\z)|"[^"]*(?:"|\z)"#),
            // Wording that was deliberately removed cannot be found in the body.
            historical: pattern(
                r"(?i-u:withdraw|withdrew|until 20|previously|the original|first draft|old (?:item|text|wording)|earlier (?:draft|version|text|wording|revision|note|phrasing)|stood (?:here|there)|used to|no longer|superseded|retired|amended|version one|version two|rewritten|this said|it said|it read|had said|once (?:said|read|contained)|corrected|described it as|merged into|split into|the claim that did not)",
            ),
            // A document that teaches this rule must be able to show the mistake it forbids.
            teaching: pattern(r"(?i-u:is an assertion|is a claim, and|checkable;|for example)"),
            blank_line: pattern(r"\n\s*\n"),
        }
    }

    fn sentences(&self, text: &str) -> Vec<Range<usize>> {
        let mut sentences = Vec::new();
        let mut start = 0;
        for m in self.boundary.find_iter(text) {
            // The punctuation belongs to the sentence it ends, and a `|` to the row it starts.
            let punctuation = usize::from(m.as_str().starts_with(['.', '!', '?']));
            sentences.push(start..m.start() + punctuation);
            start = m.end() - usize::from(m.as_str().ends_with('|'));
        }
        sentences.push(start..text.len());
        sentences
    }

    fn claim<'a>(&self, sentence: &'a str) -> Option<Claim<'a>> {
        let m = self.attribution.captures(sentence)?;
        let at = m.get(0)?.start();
        let quotes = self.quotations(sentence);
        // These words inside a quotation are the claim being checked, so only the prose counts.
        let mut prose = String::new();
        let mut end = 0;
        for (span, _) in &quotes {
            prose.push_str(&sentence[end..span.start]);
            prose.push(' ');
            end = span.end;
        }
        prose.push_str(&sentence[end..]);
        if self.historical.is_match(&prose) || self.teaching.is_match(sentence) {
            return None;
        }
        // A quotation before the verb belongs to whatever introduced it.
        let quotes = quotes.into_iter().filter(|(span, _)| span.start > at).map(|(_, body)| normal(body));
        Some(Claim {
            id: m.get(1).or(m.get(3))?.as_str(),
            at,
            consults: m.get(2).is_some_and(|verb| verb.as_str().starts_with("read")),
            quotes: quotes.filter(|quote| quote.split(' ').count() >= 4).collect(),
        })
    }

    /// Each quotation of 8 to 400 characters: where it stands, marks included, and what is quoted.
    fn quotations<'a>(&self, text: &'a str) -> Vec<(Range<usize>, &'a str)> {
        let mut found = Vec::new();
        let mut at = 0;
        while let Some(open) = text[at..].find(['“', '"']).map(|i| at + i) {
            let straight = text[open..].starts_with('"');
            let (mark, close) = if straight { ('"', '"') } else { ('“', '”') };
            let start = open + mark.len_utf8();
            at = start;
            if let Some(length) = text[start..].find(close) {
                let body = &text[start..start + length];
                if (8..=400).contains(&body.chars().count()) && !(straight && self.blank_line.is_match(body))
                {
                    at = start + length + close.len_utf8();
                    found.push((open..at, body));
                }
            }
        }
        found
    }
}

/// Text without its emphasis, typography, case or line breaks.
fn normal(text: &str) -> String {
    let plain: String = (text.chars().filter(|c| !matches!(c, '*' | '`' | '~')))
        .map(|c| match c {
            '“' | '”' => '"',
            '’' | '‘' => '\'',
            '—' | '–' => '-',
            c => c,
        })
        .collect();
    let words: Vec<&str> = plain.split_whitespace().collect();
    words.join(" ").to_lowercase().trim_matches([' ', '.', ',', ';', ':']).to_owned()
}
