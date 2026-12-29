# Formal companion

A Lean 4 model of the relay's AUTH and control-event checks, connection state machine, destination policy and pacing,
with no dependency beyond the Lean toolchain named in `lean-toolchain`. The prose at the repository
root is authoritative; this directory changes none of it.

    nix shell .#lean
    cd formal
    lake build
    lake env leanchecker RelayFormal

Run from the repository root. The shell and CI use the release selected by `lean-toolchain`, with
the archive digest in [`lean.nix`](./lean.nix) for each supported system. Update the version and the
archive digests together when changing releases.

| Module | Rules |
|---|---|
| `RelayFormal/Auth.lean` | `WIR-4`, `WIR-5`, `WIR-6` checks 1 and 2, `WIR-9` |
| `RelayFormal/Control.lean` | `WIR-16`, `WIR-20`: control events and AUTHs never stand in for each other |
| `RelayFormal/Session.lean` | `WIR-6` to `WIR-8`, `WIR-10`, `WIR-12`, `WIR-13`, `PAS-3`, `PAS-5`, `PAS-9`; `DST-2` and `DST-4` per profile |
| `RelayFormal/OriginBinding.lean` | `WIR-4`, `WIR-5`, `WIR-6` check 1: no AUTH theft between relays |
| `RelayFormal/Destination.lean` | `DST-2`, `DST-4`, `DST-5`, `DST-6` |
| `RelayFormal/Pacing.lean`, `RelayFormal/AlignedWindow.lean` | `DST-3`: one budget, for any key |
| `RelayFormal/SharedPacing.lean` | `DST-3`: the pass budget, the address ceiling and the reserved share on one dial |
| `RelayFormal/Credit.lean` | none: a reference design for metering, which the set does not have |
| `RelayAudit.lean` | none: fails the build on `sorry`, `native_decide` or any added axiom |
| `RelayDecide.lean` | none: reads cases and prints what the definitions above decide |

## The comparison with the relay

    nix shell .#lean --command bash -c 'cd formal && lake build relay-decide'
    nix develop --command sh crates/relay/compare.sh

`crates/relay/src/tests/model.rs` gives the same cases to the relay in `crates/relay/` and to `relay-decide`,
and fails if one is decided differently. It writes down the seed of the random ones. `cargo test` leaves it out,
so that it needs no Lean. It compares:

- **Addresses**: `admitTarget` and `admitAnswers`, at the edges of every range either side names and of the
  inventory's own, with the IPv6 forms that carry an IPv4 address, and random lists of answers.
- **Pacing**: `sharedStep` over whole schedules, restarts and pruning included.
- **Events**: `authOk` and `controlOk`, for each flaw of an event and each two that are about different parts of it.
- **Connections**: `Session.step` up to `OK`: the address dialed, the reason and the close code for each fault
  and for most pairs (not two flaws of one event), and for a change between the checks and the dial.

It shows agreement on these cases and proves nothing about others. It does not compare:

- **Cryptography**: whether a signature verifies, and the event id, come from the relay and are part of the case.
- **What a case takes from the relay or the test**: the declared coverage, as the relay publishes it; whether the
  inventory is current, once its two lists and the interfaces are there; the pace within a connection.
- **Reading**: JSON and events that are not made of texts and whole numbers, paths, and the names in DNS. The
  order of the answers is the one of `DST-5`.
- **What only the model has**: `/v1/`, dials to IPv6, and decoding a NAT64 prefix. The relay refuses such a prefix
  whole, as a range of its environment.
- **What only the relay has**: its limits on places, sessions and budgets kept at once, the operator's blocks, and
  the texts of a Close.
- **Everything after `OK`**, and a Close by the client. Nor text that is no event with more data right behind it:
  the model refuses it as it comes, and the relay can see the data first. `WIR-8` says "A check that has already
  failed keeps its own refusal", which leaves room for both.

[`AUDIT_VS_SPEC.md`](./AUDIT_VS_SPEC.md) lists where the specification is silent, contradicts itself
or admits an unsafe reading, which findings are closed, and what the proofs leave out.
