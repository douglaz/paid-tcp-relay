# paid-tcp-relay

The specification of one product, and a program that implements it: an authenticated WebSocket-to-TCP relay whose access is
bought, not granted. A browser cannot open a TCP socket, so anything that reaches a machine
over SSH from a browser needs a bridge; this is that bridge, made defensible by paid,
key-bound, destination-recorded, paced, revocable passes rather than by an account.

It is written so that a relay, a client library, and a consumer's integration can each be built
in any language and checked against it without reading any other repository. Two consumers
cite it today: [Farseed](https://github.com/douglaz/farseed-spec) (formerly tau-web), whose browser harness
reaches the machines it provisions through it, and
[lnrent](https://github.com/douglaz/lnrent-spec), whose Buyers reach rented units through it.

The repository also holds one implementation, the program in [`crates/relay/`](./crates/relay/). The
numbered documents are the specification, and they decide where the two differ (`OVR-5`).

## Start here

**[`00-overview.md`](./00-overview.md)** — what the relay is, what it never does, and the
reading order. Then, in order:

| | |
|---|---|
| [`01-wire-protocol.md`](./01-wire-protocol.md) | The URL, the three frames, the check order, the two invariants, the control exchange |
| [`02-pass.md`](./02-pass.md) | What is bought, what the key proves, what the relay remembers |
| [`03-destination-policy.md`](./03-destination-policy.md) | What a pass may reach, and what no pass ever reaches |
| [`04-operation.md`](./04-operation.md) | Who runs it, what it retains, what it learns, its timing |
| [`05-conformance-checklist.md`](./05-conformance-checklist.md) | What an implementation must demonstrate |
| [`06-open-findings.md`](./06-open-findings.md) | What is still undecided |

[`CONTEXT.md`](./CONTEXT.md) is the glossary. [`docs/adr/`](./docs/adr/) holds the decisions
and what was rejected to reach them. [`fixtures/wire/`](./fixtures/wire/) holds the handshake
frames every implementation loads, [`fixtures/control/`](./fixtures/control/) the control events and
answers, and
[`fixtures/refusals/`](./fixtures/refusals/) the inputs a relay or client must refuse.
[`bundle/timing.toml`](./bundle/timing.toml) holds every decided cadence and cap by name.
[`formal/`](./formal/) holds a Lean 4 model of the signed events, the connection state machine, the
destination policy and pacing; the prose here is authoritative.

## Run a relay

`paid-tcp-relay` is a single program that sells passes over Lightning and carries the tunnels:

```sh
nix build .#paid-tcp-relay
result/bin/paid-tcp-relay check-config --config paid.toml
result/bin/paid-tcp-relay serve --config paid.toml
```

`nix build .#paid-tcp-relay-static` makes a static x86_64 Linux binary, and `nix build .#image` a container image of it.
**[`docs/operating-the-relay.md`](./docs/operating-the-relay.md)** covers setup, configuration, operator
commands, backup and going back to the version before it. [`packaging/`](./packaging/) has a
configuration to start from.

## Decisions

| ADR | Decision |
|---|---|
| `0001` | Access is bought, not granted, and bound to a relay key; nothing bearer exists |
| `0002` | A consumer's publisher operates its default relay; self-hosting is the destination; bring-your-own is the escape hatch |
| `0003` | Eligible recorded destinations have any-port reachability; per-destination pacing replaces the port restriction |
| `0004` | `/v2/` defines connection binding and termination; `/v1/` is preserved |
| `0005` | Operated-path privacy, explicit environment exclusions and bound conformance evidence |
| `0006` | One HTTPS endpoint and one signed event shape buy, record and revoke |
| `0007` | Each pass has its own dial budget; each address has a ceiling over all passes, with a reserved share for each |

## Where this came from

On 2026-09-24 the relay's rules were carved out of two consumers that had each been carrying
half of one protocol, and the relay became a product of its own:

- **tau-web** contributed the wire protocol (`docs/design/relay-protocol-v1.md`), the pass
  model and destination policy (`CHN-8`, `CHN-10`, `CHN-11`, `CHN-13`–`CHN-16a`), the
  decisions (its ADRs 0019 and 0025) and its conformance items 57–60, 65, 76, 81 and 87. Its Lean
  companion `TauWeb.Relay` modelled the v1 handshake and destination pipeline before
  [`formal/`](./formal/) did (`F4`).
- **lnrent** contributed the admission rule for a rented unit and the no-logging rule
  (its ADR 0028, `VMH-19`, `SEC-38`, `PRV-37`) and the open question of a destination behind a
  Box that connects outbound only (`F43`, now `F1` here).

Each consumer's set now keeps a one-line pointer where a moved rule stood, and cites this set by
identifier for what the relay does.

## Gates

`nix develop --command cargo run --locked -p spec-gates -- all` runs every gate: identifiers
(append-only, dangling, gaps, ADR references), fixtures (JSON profile, hex ids, identical to what
`spec-gates gen-fixtures` writes), obligations (a duty assigned to another requirement), coverage
(requirements exercised by `CNF` items), citations (a quoted claim about what another requirement
says) and timing (every cited figure defined, positive and equal in `formal/`). Run it unpiped. The
program is [`crates/spec-gates/`](./crates/spec-gates/); its tests check the gates themselves, and
the fixtures against the rules they exercise.

`nix develop --command cargo test --locked --workspace` tests the gates and the relay. The relay's tests load
every fixture and need no network and no privilege.

`.github/workflows/gates.yml` runs the gates and the tests, and then breaks a scratch copy on purpose,
once per gate, to prove each gate can fail. Its `formal` job builds the Lean companion, replays the
proofs in the kernel and proves that a `sorry` fails the build. Its `relay` job builds both packages.

## Requirement conventions

Requirements use RFC 2119 keywords: **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, **MAY**.
Each is tagged with a stable identifier so it can be cited in code review, tests and issue
trackers:

| Prefix | Domain |
|---|---|
| `OVR-n` | Overview and scope |
| `WIR-n` | The wire protocol |
| `PAS-n` | The pass |
| `DST-n` | Destination policy |
| `OPR-n` | Operation |
| `CNF-n` | Conformance checklist items |

Findings in `06-open-findings.md` are `F1`… and are not requirements. Their numbers are
append-only too; a finding that closes is marked CLOSED in place, never renumbered.

### Identifiers are append-only. Text is not.

An identifier, once minted, is never reused and never renumbered. The text behind it may be
rewritten wholesale — the identifier names the rule's *place*, not its wording — and git keeps
the history. A rule that stops applying is withdrawn: deleted from the document and listed
below so an older citation still resolves.

### Withdrawn identifiers

Deleted from the documents. Never reused. Listed so an older citation still resolves.

| Identifier | Was | Why it went |
|---|---|---|

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.
