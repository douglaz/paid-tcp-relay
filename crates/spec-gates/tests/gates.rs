//! Each gate is run, as a program, on copies of this repository that are each broken in one way.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;
use spec_gates::GATES;

const REPOSITORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const OVERVIEW: &str = "00-overview.md";
const CHECKLIST: &str = "05-conformance-checklist.md";
const BUNDLE: &str = "bundle/timing.toml";
const PACING: &str = "formal/RelayFormal/Pacing.lean";
const SHARED: &str = "formal/RelayFormal/SharedPacing.lean";
const SESSION: &str = "formal/RelayFormal/Session.lean";
const COVERAGE: &str = "crates/spec-gates/baselines/coverage.json";
const CITATIONS: &str = "crates/spec-gates/baselines/citations.json";
const PARAMS: &str =
    "def specParams : Params where\n  spacing := 1\n  window := 900\n  cap := 200\n  spacing_le := by decide";
const DRIFTED: &str = "def specParams : Params := ⟨1, 900, 201, by decide⟩";

enum Edit {
    /// Add text at the end of a file.
    Add(&'static str, String),
    /// Replace text that must be there.
    Swap(&'static str, &'static str, String),
    Write(&'static str, &'static str),
    Remove(&'static str),
}

/// What a gate must say about the edited copy. A crash fails too, so a rejection names its reason.
enum Want {
    Pass,
    Fail(&'static str),
}
use Want::{Fail, Pass};

fn add(path: &'static str, text: &str) -> Edit {
    Edit::Add(path, format!("\n{text}\n"))
}

fn swap(path: &'static str, old: &'static str, new: &str) -> Edit {
    Edit::Swap(path, old, new.to_owned())
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap().map(Result::unwrap) {
        let (from, to) = (entry.path(), to.join(entry.file_name()));
        if from.is_dir() {
            copy(&from, &to);
        } else {
            fs::copy(&from, &to).unwrap();
        }
    }
}

/// A fresh copy of what the gates read, apart from any other test process's.
fn scratch(name: &str) -> PathBuf {
    let name = format!("{name}-{}", std::process::id());
    let (from, to) = (Path::new(REPOSITORY), Path::new(env!("CARGO_TARGET_TMPDIR")).join(name));
    if to.exists() {
        fs::remove_dir_all(&to).unwrap();
    }
    for dir in ["bundle", "docs/adr", "fixtures", "formal/RelayFormal", "crates/spec-gates/baselines"] {
        copy(&from.join(dir), &to.join(dir));
    }
    for entry in fs::read_dir(from).unwrap().map(Result::unwrap) {
        if entry.path().extension().is_some_and(|extension| extension == "md") {
            fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
    to
}

fn run(root: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output =
        Command::new(env!("CARGO_BIN_EXE_spec-gates")).args(args).current_dir(root).output().unwrap();
    (output.status.code(), String::from_utf8(output.stdout).unwrap())
}

fn check(gate: &str, cases: Vec<(Vec<Edit>, Want)>) {
    for (i, (edits, want)) in cases.into_iter().enumerate() {
        let root = scratch(&format!("{gate}-{i}"));
        for edit in edits {
            let read = |path| fs::read_to_string(root.join(path)).unwrap();
            match edit {
                Edit::Add(path, text) => fs::write(root.join(path), read(path) + &text).unwrap(),
                Edit::Swap(path, old, new) => {
                    let text = read(path);
                    assert!(text.contains(old), "{gate} case {i}: {path} does not hold {old:?}");
                    fs::write(root.join(path), text.replace(old, &new)).unwrap();
                }
                Edit::Write(path, text) => fs::write(root.join(path), text).unwrap(),
                Edit::Remove(path) => fs::remove_file(root.join(path)).unwrap(),
            }
        }
        let (code, output) = run(&root, &[gate]);
        let (status, said) = match want {
            Pass => (0, "failures: 0"),
            Fail(reason) => (1, reason),
        };
        assert!(
            code == Some(status) && output.contains(said),
            "{gate} case {i}, not {status} {said:?}:\n{output}"
        );
        fs::remove_dir_all(&root).unwrap();
    }
}

#[test]
fn ids() {
    let rows = "| Identifier | Was | Why it went |\n|---|---|---|\n";
    let withdraw = |id: &str| swap("README.md", rows, &format!("{rows}| `{id}` | a | b |\n"));
    let undefine = || swap(CHECKLIST, "- [ ] **CNF-23**", "- [ ] CNF-23");
    check(
        "ids",
        vec![
            (vec![add(OVERVIEW, "See `WIR-99`.")], Fail("dangling citation of WIR-99")),
            (
                vec![add("docs/adr/0001-access-is-bought-not-granted.md", "See `WIR-99`.")],
                Fail("dangling citation of WIR-99"),
            ),
            (vec![undefine()], Fail("neither defined nor withdrawn: CNF-23")),
            (vec![undefine(), withdraw("CNF-23")], Pass),
            (vec![withdraw("OVR-1")], Fail("OVR-1 is withdrawn, yet 00-overview.md:")),
            (
                vec![add(CHECKLIST, "- [ ] **CNF-24** New. (`OVR-1`)")],
                Fail("CNF-24 is above the high-water mark"),
            ),
            (vec![add(OVERVIEW, "**OVR-9999** Mistyped.")], Fail("OVR-9999 is an outlier")),
            (vec![add(OVERVIEW, "### OVR-1 - Again")], Fail("OVR-1 is a duplicate; 00-overview.md:")),
            (vec![add(OVERVIEW, "See ADR-0099.")], Fail("ADR-0099 is not in docs/adr/")),
            (
                vec![Edit::Write("docs/adr/0003-z.md", "# Z\n")],
                Fail("0003-z.md: another ADR has the same number"),
            ),
            (vec![add(BUNDLE, "<<<<<<< ours")], Fail("conflict marker")),
            (vec![add(COVERAGE, "=======")], Fail("conflict marker")),
        ],
    );
}

#[test]
fn fixtures() {
    let auth = "fixtures/wire/auth.json";
    let example = |body: &str| {
        vec![add("docs/adr/0001-access-is-bought-not-granted.md", &format!("```json\n{body}\n```"))]
    };
    let diagram = |body: &str| vec![add(OVERVIEW, &format!("```mermaid\n{body}\n```"))];
    check(
        "fixtures",
        vec![
            (
                vec![swap(auth, "203.0.113.10", "203.0.113.11")],
                Fail("FAIL fixtures/wire/auth.json: differs from"),
            ),
            (
                vec![swap(auth, "1758672000", "1758672000.5")],
                Fail("$.created_at: non-integer number 1758672000.5"),
            ),
            (
                vec![Edit::Remove("fixtures/discovery/withdrawn.json")],
                Fail("fixtures/discovery/withdrawn.json: missing"),
            ),
            (
                vec![Edit::Write("fixtures/wire/extra.json", "{}\n")],
                Fail("fixtures/wire/extra.json: not produced by"),
            ),
            (
                vec![Edit::Write("fixtures/wire/notes.txt", "{}\n")],
                Fail("fixtures/wire/notes.txt: not produced by"),
            ),
            (example(r#"{"n": [9007199254740991, -1], "kind": 1, "id": "free text"}"#), Pass),
            (example(r#"{"a": {"b": 1, "b": 2}}"#), Fail("duplicate object member \"b\"")),
            (example("[9007199254740992]"), Fail("$[0]: number 9007199254740992 exceeds 2^53-1")),
            (example("{\"a\": 1"), Fail("EOF while parsing")),
            (example(r#"{"a": "..."}"#), Fail("placeholder")),
            (example(r#"{"pubkey": "ab"}"#), Fail("$.pubkey: pubkey must be exactly 64")),
            (example(r#"{"sig": "ab"}"#), Fail("$.sig: sig must be exactly 128")),
            (example(r#"{"id": "ab", "kind": 1, "sig": null}"#), Fail("$.id: event id must be exactly 64")),
            (example(r#"{"listing_id": "30402:ab:c"}"#), Fail("listing_id must be a 30402")),
            // A diagram left open does not hide the example after it.
            (
                vec![add(OVERVIEW, "```mermaid\ngraph TD\n```json\n{\"n\": 1.5}\n```")],
                Fail("$.n: non-integer number 1.5"),
            ),
            (diagram("graph TD\n  a[\"b\"] --> c"), Pass),
            (diagram("grid\n  a"), Fail("declares no known diagram type")),
            (diagram("graph TD\n  a[b"), Fail("unbalanced []")),
            (diagram("graph TD\n  a[\"b]"), Fail("odd number of double quotation marks")),
        ],
    );
}

#[test]
fn obligations() {
    let duty = |own: &str| {
        add(
            OVERVIEW,
            &format!("**OVR-7** `OVR-8` MUST apply `relay.window_cap`.\n\n**OVR-8** Apply `{own}`."),
        )
    };
    check(
        "obligations",
        vec![
            // A dot inside a name does not end the clause.
            (
                vec![add(OVERVIEW, "**OVR-7** `OPR-1` MUST apply `relay.no_such_cap`.")],
                Fail("mentions none of: no_such_cap"),
            ),
            (vec![duty("global_window_cap")], Fail("mentions none of: window_cap")),
            (vec![duty("relay.window_cap_max")], Fail("mentions none of: window_cap")),
            (vec![duty("relay.window_cap")], Pass),
            (vec![add(OVERVIEW, "**OVR-7** `OPR-8` MUST check the `dial`.")], Fail("mentions none of: dial")),
            (
                vec![add(
                    OVERVIEW,
                    "**OVR-7** `OPR-1` MUST wait and `OPR-8` SHOULD apply `no_such_cap`.\n\n**OPR-1** x `no_such_cap`",
                )],
                Fail("OVR-7 gives OPR-8 a duty"),
            ),
        ],
    );
}

#[test]
fn coverage() {
    let item = "- [ ] **CNF-1** ";
    let cite = |ids: &str| swap(CHECKLIST, item, &format!("{item}({ids}) "));
    let new = || add(OVERVIEW, "**OVR-7** Cited by nothing.\n\n**OVR-8** Nor this.");
    check(
        "coverage",
        vec![
            (vec![new()], Fail("newly uncovered: OVR-7")),
            (vec![new(), cite("`OVR-7`, `OVR-8`")], Pass),
            (vec![new(), cite("`OVR-6`–`OVR-8`")], Pass),
            // A range covers its interior within one namespace only.
            (vec![new(), cite("`OVR-6`–`WIR-8`")], Fail("newly uncovered: OVR-7")),
            (
                vec![add(OVERVIEW, "**OVR-02** Another."), cite("`OVR-1`–`OVR-3`")],
                Fail("newly uncovered: OVR-02"),
            ),
            // One requirement cannot be traded for another, and new coverage shrinks the baseline.
            (
                vec![add(OVERVIEW, "**OVR-7** Cited by nothing."), cite("`WIR-11`")],
                Fail("newly uncovered: OVR-7"),
            ),
            (vec![cite("`WIR-11`")], Fail("drop from the coverage baseline: WIR-11")),
            (vec![cite("`WIR-11`"), swap(COVERAGE, "\"DST-8\",\n    \"WIR-11\"", "\"DST-8\"")], Pass),
            // Prose under a heading belongs to no item.
            (vec![new(), add(CHECKLIST, "## Later\n\n`OVR-7` and `OVR-8`")], Fail("newly uncovered: OVR-7")),
            (vec![Edit::Write(COVERAGE, "{}")], Fail("coverage.json: unusable baseline")),
            (vec![Edit::Write(CHECKLIST, "**CNF-1** in prose")], Fail("no conformance item")),
        ],
    );
}

#[test]
fn citations() {
    let unquoted = || add(OVERVIEW, "`OVR-1` says it is fine to restate.");
    let own = "reachable on **any port**, never on one port alone (`ADR-0003`)"; // DST-2's words
    let other = "the port restriction made it **smaller**"; // ADR-0003's
    let not_there = Fail("attributes to OVR-1 a phrase OVR-1 does not contain");
    check(
        "citations",
        vec![
            (vec![add(OVERVIEW, "`OVR-1` says \"a phrase it has never contained\".")], not_there),
            (vec![unquoted()], Fail("reports what OVR-1 says without quoting it")),
            (vec![unquoted(), swap(CITATIONS, "[]", "[\"00-overview.md:OVR-1\"]")], Pass),
            (vec![add(OVERVIEW, "`OVR-1` reads both from this record.")], Pass),
            (vec![unquoted(), Edit::Write(CITATIONS, "{")], Fail("citations.json: unusable baseline")),
            (vec![unquoted(), Edit::Remove(CITATIONS)], Fail("citations.json: unusable baseline")),
            // An ADR is searched only when the sentence names it, outside the quotation.
            (vec![add(OVERVIEW, &format!("`OVR-1` says, as `ADR-0003` does, \"{other}\"."))], Pass),
            (
                vec![add(OVERVIEW, &format!("`OVR-1` says \"{other}\"."))],
                Fail("\"the port restriction made it smaller\""),
            ),
            (
                vec![add(OVERVIEW, "`OVR-1` says \"the `00-overview.md` permits arbitrary uploads\".")],
                Fail("permits arbitrary uploads\""),
            ),
            (
                vec![add(
                    OVERVIEW,
                    "With `\"` as a mark, `OVR-1` says, as `AGENTS.md` does, “a consumer cites a rule here by identifier”.",
                )],
                Pass,
            ),
            (vec![add(OVERVIEW, &format!("`DST-2` says \"{own}\"."))], Pass),
            (
                vec![add(OVERVIEW, &format!("`DST-2` says \"{own}\" and \"{other}\"."))],
                Fail("made it smaller\""),
            ),
            // Reported history cannot be checked, but its words inside a quotation excuse nothing.
            (vec![add(OVERVIEW, "Until 2025 `OVR-1` said \"words that are long gone\"; no longer.")], Pass),
            (
                vec![add(OVERVIEW, "`OVR-1` says \"a retired pass is still good\".")],
                Fail("\"a retired pass is still good\""),
            ),
            // One list item's claim does not collect the next one's quotation.
            (
                vec![add(OVERVIEW, "- `OVR-1` says so;\n- \"these are somebody else's words\"")],
                Fail("without quoting"),
            ),
        ],
    );
}

#[test]
fn timing() {
    let lean = |new: &str| vec![swap(PACING, PARAMS, new)];
    let commented = format!("-- {}", PARAMS.replace('\n', "\n-- "));
    let drift = |old, new| vec![swap(SESSION, old, new)];
    let mut cases = vec![
        (vec![swap(BUNDLE, "\nwindow_cap =", "\nwindow_limit =")], Fail("relay.window_cap is cited but")),
        (
            vec![swap(BUNDLE, "\nwindow_cap =", "\nwindow_limit =")],
            Fail("relay.window_limit is defined but no root document"),
        ),
        (vec![add(BUNDLE, "fresh = 1"), add(OVERVIEW, "`relay.fresh`")], Fail("relay.fresh has no kind")),
        (
            vec![swap(BUNDLE, "window_cap = 200", "window_cap = 0")],
            Fail("relay.window_cap = 0 is not a positive"),
        ),
        (
            vec![swap(BUNDLE, "window_cap = 200", "window_cap = -5")],
            Fail("relay.window_cap = -5 is not a positive"),
        ),
        (vec![swap(BUNDLE, "\"15m\"", "\"0m\"")], Fail("relay.window = \"0m\" is not a positive")),
        (vec![swap(BUNDLE, "\"5s\"", "\"soon\"")], Fail("relay.auth_timeout = \"soon\" is not a positive")),
        (
            vec![swap(BUNDLE, "\nwindow_cap = 200", "\nwindow_cap = \"200s\"")],
            Fail("relay.window_cap = \"200s\" is not an integer count"),
        ),
        (
            vec![swap(BUNDLE, "\nwindow = \"15m\"", "\nwindow = 900")],
            Fail("relay.window = 900 is not a duration string"),
        ),
        (vec![add(BUNDLE, "window = \"15m\"")], Fail("a second definition")),
        (vec![add(BUNDLE, "[other]")], Fail("neither the [relay] table nor a figure in it: [other]")),
        (lean(&PARAMS.replace("200", "201")), Fail("Pacing.lean: copies min_spacing, window, window_cap")),
        (lean(&PARAMS.replace("200", "200 + 1")), Fail("Pacing.lean: copies")),
        (lean(&format!("{PARAMS}\n{PARAMS}")), Fail("Pacing.lean: copies")),
        (vec![swap(SHARED, "ceiling := 800", "ceiling := 801")], Fail("copies address_cap, reserved_dials")),
        (
            vec![swap(SHARED, "reserve := 20", "reserve := 21")],
            Fail(r#"copies address_cap, reserved_dials as [["800", "21"]], not once as ["800", "20"]"#),
        ),
        (vec![swap(SHARED, "reserve := 20", "reserve := 20 * 2")], Fail("SharedPacing.lean: copies")),
        (drift("dialTimeout := 15", "dialTimeout := 15 * 100"), Fail("Session.lean: copies")),
        (drift("dialTimeout := 15", "dialTimeout := 16"), Fail("Session.lean: copies")),
    ];
    // Only live source defines anything, whatever a comment or a string holds.
    for stale in [
        commented.clone(),
        format!("/- old /- nested -/ {PARAMS} -/"),
        format!("def note := \"/-\"\n{commented}"),
        format!("def note := \"{PARAMS}\""),
    ] {
        cases.push((lean(&format!("{stale}\n{DRIFTED}")), Fail("Pacing.lean: copies")));
        cases.push((lean(&format!("{stale}\n{PARAMS}")), Pass));
    }
    check("timing", cases);
}

/// No gate passes on a tree in which it finds nothing to check.
#[test]
fn empty_input_fails() {
    let root = scratch("empty");
    for entry in fs::read_dir(&root).unwrap().map(|entry| entry.unwrap().path()) {
        if entry.is_file() {
            fs::write(entry, "Prose.\n").unwrap();
        }
    }
    for (gate, ..) in GATES {
        let (code, output) = run(&root, &[gate]);
        assert_eq!(code, Some(1), "{gate}");
        assert!(output.contains("no requirement is defined"), "{gate}:\n{output}");
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_checklist_alone_covers_nothing() {
    let root = scratch("checklist-alone");
    for entry in fs::read_dir(&root).unwrap().map(|entry| entry.unwrap().path()) {
        if entry.is_file() {
            fs::remove_file(entry).unwrap();
        }
    }
    fs::write(root.join(CHECKLIST), "- [ ] **CNF-1** Placeholder\n").unwrap();
    fs::write(root.join(COVERAGE), r#"{"uncovered_ratcheted": []}"#).unwrap();
    let (code, output) = run(&root, &["coverage"]);
    assert!(code == Some(1) && output.contains("nothing to cover"), "{output}");
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn all_runs_every_gate_past_a_failure() {
    let root = scratch("all");
    assert_eq!(run(&root, &["all"]).0, Some(0));
    fs::write(root.join(BUNDLE), "<<<<<<< ours\n").unwrap();
    let (code, output) = run(&root, &["all"]);
    assert_eq!(code, Some(1));
    for (gate, ..) in GATES {
        let status = if ["ids", "timing"].contains(&gate) { "FAIL" } else { "PASS" };
        assert!(output.contains(&format!("\n{status}  {gate}\n")), "{output}");
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_negative_control_needs_the_diagnostic_and_not_just_a_failure() {
    let control = |script| run(Path::new("."), &["expect-fail", "FAIL: x", "sh", "-c", script]).0;
    assert_eq!(control("echo 'FAIL: x' >&2; exit 1"), Some(0));
    assert_eq!(control("echo panicked; exit 1"), Some(1));
    assert_eq!(control("echo 'FAIL: x'; exit 101"), Some(1));
    assert_eq!(control("echo 'FAIL: x'"), Some(1));
}

#[test]
fn the_workflow_is_bounded_and_controls_every_gate() {
    let text = fs::read_to_string(format!("{REPOSITORY}/.github/workflows/gates.yml")).unwrap();
    let (top, jobs) = text.split_once("\njobs:\n").unwrap();
    let (gates, others) = jobs.split_once("\n  formal:\n").unwrap();
    let (formal, relay) = others.split_once("\n  relay:\n").unwrap();
    assert!(gates.starts_with("  gates:\n") && gates.contains("\n    timeout-minutes: 15\n"));
    assert!(formal.contains("\n    timeout-minutes: 45\n") && relay.contains("\n    timeout-minutes: 30\n"));

    let uses = Regex::new(r"uses: (\S+)").unwrap();
    let pins = |job| uses.captures_iter(job).map(|m| m[1].to_owned()).collect::<Vec<_>>();
    assert!(pins(gates) == pins(formal) && pins(gates) == pins(relay));
    let pinned = Regex::new("@[0-9a-f]{40}$").unwrap();
    assert!(pins(gates).len() == 2 && pins(gates).iter().all(|pin| pinned.is_match(pin)));

    // Only a superseded pull request run is cancelled, and no job can write.
    assert!(top.contains("group: gates-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}\n  cancel-in-progress: true"));
    assert!(top.ends_with("\npermissions:\n  contents: read\n") && !jobs.contains("permissions:"));

    let control = Regex::new(r#"expect-fail "[^"]+" \\\n\s+"\$SPEC_GATES" (\w+)\n"#).unwrap();
    let controlled: Vec<&str> = control.captures_iter(gates).map(|m| m.get(1).unwrap().as_str()).collect();
    assert!(GATES.iter().all(|gate| controlled.contains(&gate.0)), "{controlled:?}");

    assert!(formal.contains("lake build && lake env leanchecker RelayFormal"));
    // In the root module, which an audit compiled inside the library cannot see.
    assert!(formal.contains(r"theorem ci_false : False := sorry\n' >> RelayFormal.lean"));
    assert!(formal.contains(r#"expect-fail "ci_false depends on the axiom sorryAx" lake build"#));

    assert!(relay.contains(".#paid-tcp-relay\n") && relay.contains(".#paid-tcp-relay-static\n"));
    assert!(relay.contains(r#"expect-fail "THIRD-PARTY-NOTICES.txt is out of date""#));
}
