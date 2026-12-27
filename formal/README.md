# Formal companion

A Lean 4 model of the relay's AUTH and control-event checks, connection state machine, destination policy and pacing,
with no dependency beyond the Lean toolchain named in `lean-toolchain`. The prose at the repository
root is authoritative; this directory changes none of it.

    cd formal
    lake build
    lake env leanchecker RelayFormal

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

[`AUDIT_VS_SPEC.md`](./AUDIT_VS_SPEC.md) lists where the specification is silent, contradicts itself
or admits an unsafe reading, which findings are closed, and what the proofs leave out.
