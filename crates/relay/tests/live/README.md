# Files of the version that ran before this program

`paid.toml` is a configuration of that version, and the JSON files are a state directory and a copy that
its own code wrote. The keys are test keys, the secret of key *n* being 32 bytes of the value *n*:

| Key | What happened to it |
|---|---|
| 1 | bought a pass and recorded one host |
| 2 | bought a pass, recorded a host and revoked |
| 3 | bought a pass and recorded a host that was blocked afterwards |
| 4 | its invoice lapsed unpaid |
| 5 | its invoice was unknown to the node after its time had passed, and is in `missing.json` |
| 6 | waits for payment |
| 7 | its pass expired |

The tests of `crates/relay/src/ledger.rs` and `config.rs` read them.
