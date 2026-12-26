# Protocol vectors

`wire/*.json` retains the original `/v1/` frame vectors byte for byte.
`wire/v2/` contains paired challenge and signed AUTH vectors for two public aliases;
the alternate alias includes a non-default public port. Append
`v2/tcp/203.0.113.10/22` to the selected base for the request. The documentation destination
is a shape vector, not an address admitted by DST-4 or a live deployment input.

`discovery/` contains signed WIR-14 events from a separate deterministic publisher key:
`listed.json`, then `withdrawn.json`, then `renewed.json` in strictly increasing timestamp
order with nondecreasing expiration. They are historical signature/schema inputs, not
currently valid announcements or bundle defaults. Consumer tests control their clocks.
Use the complete signed events for ordering and recovery checks; an empty URL array is a
withdrawal, not a fallback instruction.

`refusals/` contains inputs a relay or client must refuse. `altered-auth.json` answers
`wire/challenge.json`: its `sig` is genuine for its `id`, but its `challenge` tag was replaced
after signing, so only a relay that recomputes the id refuses it (WIR-6, reason `auth`). Test it with
the relay's clock at its `created_at`; outside the allowed skew, the skew check gives the same answer.
`addresses.json` lists addresses that a registry-only classifier can take for global unicast
(DST-4, DST-6, reason `address`); classify them as parsed addresses, not as URL spellings.
`relayed-challenge.json` is a client's input: its `challenge` frame, equal to `wire/challenge.json`,
arrives on a connection opened under one of the `dialed` bases. Signing it as received reproduces
`wire/auth.json`, which passes checks 1 and 2 of WIR-6 at the named relay, so the client must send no
AUTH (WIR-5). Its destination is a documentation address, which a later check refuses (DST-4).

`control/` holds the control exchange (WIR-15 to WIR-20): one signed event for each operation at the
base in `wire/challenge.json`, and `answers.json`, every answer with what it answers, its HTTP code and
its body. The `buy` event's third `pass` element is the terms text of the offer there. The invoice is
the published BOLT 11 example for that price and hash; it is mainnet-shaped and lapsed in 2017.
`refusals/control/` holds events that a relay at that base, offering those terms and with its clock at
the accepted events' `created_at`, answers with 403 and `{"status": "refused"}`: `altered.json` had its
host replaced after signing, `wrong-terms.json` names another price, and `stale.json` is one second
older than `relay.auth_skew` allows. The signatures of all but `altered.json` are sound. The `record`
event passes WIR-16, but its documentation address is then refused as `address`.

`cargo run --locked -p spec-gates -- gen-fixtures` reproduces these files, and the fixture gate fails
when a committed one is missing or differs. Conformance demonstrations under
CNF-3, CNF-5, CNF-21, CNF-22 and CNF-23 supply the refusal, timing, transport and deployment observations;
these static vectors alone do not demonstrate those behaviors.
