# AGENTS.md

A specification and one program that implements it. `00` to `06`, `CONTEXT.md`, `bundle/`, `fixtures/`
and `docs/adr/` are the specification; `crates/spec-gates/` holds the gates that check it, and
`.github/workflows/` runs the same program. This set is written so that a relay, a
client library or a consumer's integration in any language can be checked against it without
reading any other repository, or the program in this one.

`crates/relay/` is the program, `paid-tcp-relay`. The specification decides (`OVR-5`): when the two differ,
change the program, or change the rule first, on its own merits and in its own commit. The program's
status, roadmap and defects are beads, cited against the identifiers here, and never sentences in the
specification.

## Gates

`nix develop --command cargo run --locked -p spec-gates -- all`, before you start and again before
you report done. Run it unpiped — a pipe reports the pipeline's status, not the gate's. Name one gate
instead of `all` to run it alone.

After changing a fixture, a rule a fixture exercises, `bundle/timing.toml`, the workflow or `crates/`, also
run, each under `nix develop --command`: `cargo fmt --all --check`,
`cargo clippy --locked --workspace --all-targets -- -D warnings` and
`cargo test --locked --workspace`. After changing `Cargo.lock`, write the relay's licence texts again with
`cargo run --locked -p notices`. After changing `formal/` or a decision of the relay, compare the two as
`formal/README.md` says.

Green is evidence only because the workflow breaks a document on every run and asserts the gates
reject it — one negative-control step per gate that has one, and `.github/workflows/gates.yml`
holds the list rather than this sentence.

## Writing a requirement

The rule and the record are two edits with two different failure rates. Land the rule; write the
record after.

**Quote the sentence.** A claim about what another requirement says carries that requirement's own
words. `` `WIR-7` says "`OK` therefore means "authorized and connected"" `` is checkable; "`WIR-7`
forbids an early OK" is an assertion.

**Cite the owner.** One rule, one home; everywhere else points at it. This set exists because two
consumers each carried half of the relay's rules and drifted; a consumer cites a rule here by
identifier and never restates it (`OVR-1`). **Arguments have owners too** — re-explaining a rule
in a second document is how a second normative copy gets written.

**Cite the list; let it hold the number.** A count written into prose is wrong the first time either
end moves. Every cadence and cap of the specification lives in `bundle/timing.toml` by name; a rule cites the name
(`OPR-7`).

**No implementation status.** No sentence of the specification says what is built. A requirement no
implementation satisfies is still a requirement; its gap is recorded with that implementation.

**Completion:** every sentence asserting what another requirement says carries its quote, and every
list or count names its source instead of restating it.

## Writing the relay

- **A figure of the specification is read from `bundle/timing.toml`**, which is compiled in. A limit the
  specification does not name goes into `crates/relay/limits.toml` with its default (`OPR-7`).
- **The files in the state directory outlive the program.** An earlier version refuses a member it does not
  know, so new data gets a file of its own. `crates/relay/tests/live/` holds files that version wrote.
- **A test needs no network beyond loopback, no privilege and no waiting.** `Machine` supplies the clock, the
  resolver, the interfaces and the dial; `crates/relay/src/testing.rs` has the stand-ins.
- **The relay prints nothing about a connection** (`OPR-5`), not even in an error message.

## Consumers

tau-web and lnrent cite this set. A change here that alters a frame, a reason, a close code, the
check order or what a pass records is a new protocol revision (`WIR-3`) and both consumers'
pointers are checked against it before it lands. A consumer's own rules — its destinations, its
pins, its trust accounting — are theirs and are never edited from here.

## Agent skills

### Issue tracker

Beads (`br`), local-first in `.beads/`, committed with the specs, prefix `ptr`. See
`docs/agents/issue-tracker.md`. Findings in `06-open-findings.md` are not beads.

### Triage labels

The five default roles as `br` labels. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `CONTEXT.md` and `docs/adr/` at the root. See `docs/agents/domain.md`.

## Conventions with a home already

- Identifiers, withdrawn ids → `README.md`, *Requirement conventions*.
- Vocabulary, overloaded and banned words → `CONTEXT.md`.
- Decisions and what was rejected to reach them → `docs/adr/`.
- Running the program → `docs/operating-the-relay.md`.
- What an implementation must demonstrate → `05-conformance-checklist.md`.
- What is still undecided → `06-open-findings.md`.
- The wire fixtures every implementation loads → `fixtures/wire/` and `fixtures/control/`.
- Every cadence and cap of the specification, by name → `bundle/timing.toml`.
