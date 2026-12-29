# Audit: the Lean model against the specification text

Specification revision: `95ef2ab`; A-03, A-05, A-06, A-09 and A-11 to A-18 were closed after it. Line numbers refer to that revision; the findings were first
raised against `a32fe8d`. Theorem names are relative to `RelayFormal`. Severity runs from P0 (loss or
compromise) to P3 (no change in behaviour); none is a P0, because this repository holds text and no
running relay.

"Proved" means the Lean theorem holds of the model. "Reading" means a judgement about the prose.
"Closed" means the specification now states a rule and the model, following that rule, has the
property. It says nothing about any implementation.

## Summary

No P1 is open.

| Id | Severity | Status | Finding | Evidence |
|---|---|---|---|---|
| A-01 | P1 | **closed** | NAT64 wrappings of private and metadata addresses | proved |
| A-04 | P1 | **closed** | Pacing per host and port allowed an instant port sweep | proved |
| A-07 | P1 | **closed** | The relay was not told to recompute the event id | proved |
| A-08 | P1 | **closed** for updated clients | `/v1/`: a hostile relay could obtain an AUTH an honest relay accepts | proved |
| A-10 | P2 | **closed** | "Paid quota" and "billed" had no definition | proved, in part reading |
| A-02 | P2 | **closed** | The registries lack multicast, IPv4-compatible and site-local rows | proved |
| A-03 | P2 | **closed** | One cloud metadata endpoint is at a public address, outside every address table | proved |
| A-05 | P2 | **closed** | Pacing scope across passes and across DNS names was unstated | proved |
| A-06 | P2 | **closed** | Sliding or aligned window was unstated; aligned gives twice the cap | proved |
| A-09 | P2 | **closed** | No count was given for the `challenge` tag, so `WIR-9` did not follow from `WIR-6` | proved |
| A-11 | P2 | **closed**, by stating it | `/v1/`: a live connection outlives its pass | proved |
| A-12 | P2 | **closed** | Empty or failed DNS answers had no stated outcome, and check 5 no deadline | reading |
| A-13 | P2 | **closed** | `CNF-3` demanded a "stated reason" for path refusals that have none | reading |
| A-14 | P2 | **closed** | No stated outcome when pace or address fails at dial start, after AUTH was accepted | reading |
| A-15 | P2 | **closed** | Handshake data and occupancy cases with no stated outcome | proved in part |
| A-17 | P1 | **closed** | Not knowing the network's own NAT64 prefixes did not fail closed | proved |
| A-18 | P3 | **closed** | Classification of registry rows marked globally reachable | proved |
| A-19 | P2 | **closed** | Size of a binary message after OK | socket demonstration |
| A-16 | P3 | **closed** | The registry revision `DST-6` requires to be stated was not stated | reading |

## Closed

### A-01. IPv4 behind IPv6 (`03-destination-policy.md:52`, `03-destination-policy.md:86`)

`DST-4` now judges an IPv6 address that stands for an IPv4 one "by the IPv4 address it reaches", and
`DST-6` says "The registries only add refusals".

- `Destination.no_forbidden_ipv4_behind_ipv6`: for every IPv4 address in a class `DST-4` names
  (loopback, link-local, RFC 1918, unspecified and the rest), every listed metadata endpoint and
  every address of the relay's own, no mapped, compatible, NAT64, 6to4 or Teredo form is admitted on
  any port under any policy, and one such DNS answer refuses the connection.
- `Destination.nat64_judged_by_embedded_ipv4`, `Destination.translated_prefix_judged_by_embedded_ipv4`:
  the rule for `64:ff9b::/96` and for any listed prefix of the relay's own network, whether the relay
  refuses `64:ff9b::/96` or decodes it.
- `Destination.embedding_prefix_refused_outright`: `::ffff:0:0/96`, `::/96`, `2002::/16` and
  `2001::/32` are refused whole.
- `Destination.registry_refusals_kept`: nothing the registries refuse is admitted.
- `Destination.refusal_fixture_refused`: the addresses in `fixtures/refusals/addresses.json`.

`Destination.registry_only_admits_every_nat64_wrapping` stays as the reason for the rule: a classifier
that uses the registry alone, as a standard library may, admits all 2^32.

### A-17. The network's own NAT64 prefixes (`03-destination-policy.md:53`)

`DST-4` covers "any other NAT64 prefix its network translates", but such a prefix can be ordinary
global unicast space and nothing in the address shows it. `DST-4` now makes these prefixes part of the
inventory that must be complete and current, so a relay that does not know them refuses.
`Destination.stale_inventory_fails_closed` proves the refusal, and
`Destination.unlisted_nat64_prefix_admits_private` stays as the reason: without the rule, a private
IPv4 address behind an unlisted prefix is admitted.

### A-02. Classes the registries omit (`03-destination-policy.md:86`)

The same text closes this: `DST-6` refuses multicast and `fec0::/10` although no registry row does,
and `DST-4` refuses `::/96`. `Destination.forbidden_ipv4_class_refused` and
`Destination.forbidden_ipv6_class_refused` prove it for every class;
`Destination.registry_only_admits_forbidden_classes` shows why it had to be said.

### A-04. One budget per host (`03-destination-policy.md:29`)

`DST-3` now keeps a pass's budget per recorded host: "Dials to different ports of one host MUST share one
spacing and one window". The theorems hold for any key of that kind, and `DST-3`'s is the pass and the
host (A-05). `Pacing.pass_port_sweep_bound` is the bound for one pass beside all others.

- `Pacing.port_choice_is_irrelevant`: aim every attempt of any schedule at one fixed port instead of
  the ports it chose, and the same attempts are admitted at the same times.
- `Pacing.port_sweep_bound`, `Pacing.port_sweep_takes_time`: `k` distinct ports of a host need
  `k <= m * window_cap` over `m` windows, and more than `k - 1` spacings.
- `Pacing.port_sweep_cap_exact`, `Pacing.published_port_sweep_cap`: the cap is attained and never
  exceeded. With the published figures one pass reaches 200 distinct ports of a host in a window and never
  201.

`Pacing.port_keyed_pacing_admits_instant_sweep` stays as the reason for the rule.

### A-07. The event id (`01-wire-protocol.md:60`)

Check 2 now has the relay recompute the NIP-01 id, and `CNF-3` has an altered-event case.
`Auth.altered_event_rejected_or_collision` proves that a changed event is refused unless its body has
the same hash as the accepted one, and `Auth.accepted_auth_was_signed_by_holder` that an accepted body
is one the holder signed unless it has the same hash as a different body the holder signed.
`Auth.trusting_supplied_id_is_universal_forgery` stays as the reason for the rule.

### A-08. Hostile relay in the middle, `/v1/` (`01-wire-protocol.md:48`, `01-wire-protocol.md:55`)

`WIR-5` now has a `/v1/` client compare origins before it signs, and check 1 names the relay by an
origin it serves.

- `OriginBinding.v1_updated_client_never_signs_cross_relay`: shown a frame for any other origin, the
  client sends no AUTH; what it does sign names only the origin it dialed.
- `OriginBinding.v1_honest_relay_rejects_foreign_origin`: an AUTH that names no origin the relay
  serves is refused as `auth` with 1008 and no dial.
- `OriginBinding.v1_no_cross_relay_theft`: if a connection's challenge reached the holder's clients
  only through other origins, an event authenticates as the holder there only if its body has the same
  hash as a different body the holder signed.
  `OriginBinding.accepted_auth_came_from_holders_connection` is the general form and covers a holder
  and a relay in different profiles.
- `OriginBinding.relayed_challenge_fixture`: the bases in `fixtures/refusals/relayed-challenge.json`.

**Legacy clients stay exposed.** `OriginBinding.v1_legacy_client_remains_vulnerable` is the exact
attack on a client that does not compare. The stolen event is identical to the one an updated client
sends when it dials the honest relay, so no check a relay makes on the event can close this;
`ADR-0004` says the same (`docs/adr/0004-v2-preserves-v1-and-defines-termination.md:27`). Only
updating the client, or `/v2/` with its own comparison (`Auth.v2_client_answer_useless_elsewhere`),
does.

The proofs model a relay that demands exactly one `relay` and one `challenge` tag, as `WIR-6` now does
under both profiles (A-09).

The holder in these theorems (`OriginBinding.CompliantHolder`) signs `kind` 22242 for two purposes, an
AUTH and a control event (`WIR-16`), and the results hold for a key used for both. `Control.lean` keeps
them apart: `Auth.control_event_never_authenticates`, in either profile and on any connection, and
`Auth.auth_never_controls`, whatever challenge the client was shown.
`Auth.control_text_never_authenticates` gets the first from the challenge's length alone.
`Auth.control_event_useless_elsewhere` binds a control event to one public base URL.

### A-10. What a pass buys (`02-pass.md:38`, `02-pass.md:52`, `03-destination-policy.md:105`)

"Paid quota" and "billed" are gone, and `PAS-8` says "no rule here meters or caps the bytes it carries
or the connections it holds open". The model agrees: `Session.pass_does_not_bound_bytes` for bytes,
and `Session.quiet_open_connection_kept` for one open connection. That no rule counts connections
together is a reading. Whether to add a quota is a product question, `F7`, and not a defect.

`Credit.lean` is a separate reference design, **not** a model of this set. It is there in case a
quota is adopted, and shows what one needs: an atomic check and debit
(`Credit.check_then_debit_overdraws`), a guard against negative prices
(`Credit.negative_cost_refused`), checked multiplication (`Credit.wrapping_cost_allows_free_traffic`)
and idempotent settlement (`Credit.settlement_is_idempotent`).

## Closed: address policy

### A-03. A metadata endpoint at a public address (`03-destination-policy.md:49`)

`DST-4` refuses "every other non-global address [...] including metadata endpoints". Azure's
`168.63.129.16` is a metadata and platform endpoint and is globally unicast, so no address class
catches it (`Destination.registry_only_admits_public_metadata_endpoint`). The model lists endpoints
by exact address (`Destination.metadata_endpoint_refused`).

`DST-4` now refuses "by exact address and wherever that address lies, every endpoint on an explicit list
of metadata endpoints". The operator keeps the list: `Destination.listed_endpoint_refused` covers its entries
in either family. Four well-known IPv4 ones are refused under every policy.

### A-18. Registry rows marked globally reachable (`DST-6`)

`DST-6` says "The relay MUST refuse every address under a listed prefix, in either family and also where the
row is marked globally reachable, with one exception: `DST-4` decides on an address under
`64:ff9b::/96`, by the IPv4 address inside it." `Destination.registry_rows_refused` proves for both registries that
no address under a row counts as public address space. A policy may decode the prefix of the exception; the relay
does not, and refuses all of it. `Destination.refusal_fixture_refused` covers the listed AS112 examples in both families.

### A-12. DNS outcomes (`03-destination-policy.md:78`, `01-wire-protocol.md:152`)

`DST-5` covered a forbidden answer only. It now refuses a name that yields no address to check, a failing
or slow resolver included, with `address` and 1008, and names the deadline `relay.dns_timeout`. The
model answers `address` to an empty answer list; it has no resolver and so no DNS clock.

### A-16. No pinned revision (`03-destination-policy.md:85`)

`DST-6` wanted the registries "pinned at a stated revision" and none was stated. It now names 2025-10.

## Closed: pacing

### A-05. Whose budget? (`01-wire-protocol.md:68`, `03-destination-policy.md:29`)

`WIR-6` spoke of "the pass's pacing and window cap" and `DST-3` counted per recorded host. One key does not
serve: `n` passes, or `n` names for one address, have `n` budgets
(`Pacing.pass_keyed_pacing_multiplies`, `Pacing.name_keyed_pacing_multiplies`). `DST-3` now counts a dial
twice, in a budget per pass and recorded host and under a ceiling per address, with a reserved share for
each pass; `ADR-0007` has the reasons. `SharedPacing.lean` models that step. For every reachable state,
whatever the passes do and across restarts and pruning:

- `Pacing.shared_refines_pacing`: the dials that start are ones the pacer of `Pacing.lean` can have
  admitted with the pass and the host as its key. `Pacing.pass_host_spacing` and
  `Pacing.pass_host_window` are its two bounds.
- `Pacing.reserve_is_kept`: outside the wait after a restart, a pass that has started fewer than
  `reserved_dials` dials to an address in the window gets the answer of its own budget, computed from its
  own dials alone.
- `Pacing.address_window_dialers`: no window holds more than `address_cap + passes * reserved_dials` dials
  to an address, `passes` being the number of passes that dialed it in that window, each counted once
  (`Pacing.dialers_nodup`). `Pacing.address_window_by_pass` counts for each pass only what it used of its
  share.

`Pacing.ceiling_without_reserve_locks_out` stays as the reason for the reserved share. Without one, a pass
that keeps its own budget on four names for one address fills the ceiling, and a pass that never dialed is
refused its first dial; with one, the same run is possible and that dial starts.
`Pacing.published_ceiling_needs_the_reserve` has the published figures: 800 dials in 200 seconds.

### A-06. What kind of window? (`03-destination-policy.md:28`)

`DST-3` fitted a sliding window and an aligned counter. The aligned one starts 400 dials within 900
seconds (`Pacing.fixed_window_admits_400_dials_in_900s`), which stays as the reason for the rule.
`DST-3` now says "The window slides". `Pacing.paced_window` proves the cap in every interval, across
restarts and pruning.

### A-14. Failure at dial start (`03-destination-policy.md:33`, `03-destination-policy.md:63`)

A connection can pass all six checks and fail one again when its dial starts. `WIR-7` now has the relay
refuse at once with `pace` or `address` and 1008, which is what the model does
(`Session.queued_dial_rechecks_every_answer` for the address).

## Closed: handshake and session

### A-09. Tag counts (`01-wire-protocol.md:55`, `01-wire-protocol.md:60`)

Check 2 did not count `challenge` tags, nor check 1 `relay` tags under `/v1/`. A relay that looks for
*some* matching `challenge` tag accepts one event on two connections
(`Auth.repeated_challenge_tag_replays`, which stays as the reason). `WIR-6` now demands exactly one of
each, and `Auth.no_cross_session_replay` holds without a reading of the model's own.

### A-11. `/v1/` connections outlive the pass (`02-pass.md:20`, `02-pass.md:56`)

`PAS-3` refuses an expired pass at AUTH. Closing live connections at expiry is `PAS-9`, `/v2/` only, and
a `/v1/` connection opened a second before expiry forwards for ever
(`Session.v1_forwards_after_expiry`). That is `/v1/`'s behaviour and stays; `PAS-9` now says so plainly.
`PAS-5` closes `/v1/` connections on revocation, now with a stated code
(`Session.revocation_terminates`: 1008). Under `/v2/`, `Session.v2_no_effect_without_live_pass` holds.

### A-13. Path refusals (`05-conformance-checklist.md:42`, `01-wire-protocol.md:24`)

`CNF-3` wanted a stated reason for an unparseable path and an unserved prefix, and `WIR-7` has none that
fits. `WIR-2` and `WIR-3` now close with 1008 and send neither a challenge nor JSON, and `CNF-3` follows.

### A-15. Unstated cases (`01-wire-protocol.md:77`, `01-wire-protocol.md:114`)

- Client data after the AUTH message and before OK, text under `/v1/` and data that arrives while the
  AUTH is still being checked included: `WIR-8` now closes with 1002 and starts no dial. The model has a
  phase for an AUTH under check, and `Session.early_client_data_closes_1002` covers it in both profiles.
- `/v1/` demands no AUTH deadline, so a relay may hold a silent unauthenticated connection for ever
  (`Session.v1_unauthenticated_occupancy_unbounded`). `WIR-13` now allows it the `/v2/` deadlines and
  tells a client to expect them. Under `/v2/` they are required (`Session.v2_deadlines_enforced`).

### A-19. Binary messages after OK (`WIR-8`)

`WIR-8` says "the relay MUST take a binary message of up to `relay.data_max_bytes` bytes,
counting the payload of all its fragments together, and the client MUST keep each binary message within
that figure". `CNF-3` exercises the limit and Close 1009
on sockets. Message assembly and the data-phase size check are outside the model.

## Destination policy per profile

`DST-2` lets a hosting profile narrow its tunnel coverage, and `DST-4` lets it exclude environment
addresses, under `/v2/` only (`03-destination-policy.md:18`, `03-destination-policy.md:66`); "`/v1/`
gains no optional environment-exclusion predicate" (`03-destination-policy.md:75`). The model follows
this (`Session.policyFor`):

- `Session.dialed_address_meets_dst4`: in both profiles, only addresses `DST-4` admits without those
  options are dialed.
- `Session.v2_dial_respects_options`: under `/v2/`, no dial leaves the declared coverage, enters an
  excluded range or happens while the environment inventory is not current.
- `Session.v1_step_ignores_options`: under `/v1/`, the options never change what a connection does.
- `Session.options_refuse_under_v2_only`: each option refuses under `/v2/` what `/v1/` admits in the
  same world.

`DST-5` says what an uncovered family does to a name with answers in both: "The uncovered answers MUST
pass `DST-4` all the same".

- `Destination.dns_any_forbidden_answer_refused`: a forbidden answer refuses the name, covered or not.
- `Destination.first_covered_answer_dialed`: if none is forbidden, the first covered one is dialed, whatever
  uncovered ones come before it.
- `Destination.uncovered_answers_refused`: a name with uncovered answers only is refused.

So a relay that serves both prefixes does not protect an excluded public environment address, or keep
to its declared coverage, against a `/v1/` connection. The `Destination` theorems about exclusions and
coverage are about a policy that has them, and so about `/v2/`. Registration-time use of the exclusions
is not modelled.

## Consequences worth knowing

These follow from the rules as written and are not defects.

- **A full port scan takes one pass over 81 hours.** All 65535 ports of one recorded host cannot be dialed
  inside 327 windows of 15 minutes (`Pacing.full_port_sweep_exceeds_327_windows`). `ADR-0003` opened all ports
  for an outside-in scan; a consumer planning one needs this number.
- **A restart can stop dialing for a window.** The conservative refusal `DST-3` asks for is sound if
  the relay waits one `relay.window` after losing its state, 15 minutes at the published figure. The
  theorems do not claim that a shorter wait is unsound.

## What the proofs do not cover

- SHA-256 and BIP-340 are parameters. Results are "or these two bodies collide" and "given that
  signatures verify only for bodies the holder signed". No axiom is assumed. The two bodies are named,
  the received one and one the holder signed or the relay accepted, because "some collision exists" is
  true of every fixed-length hash. That such a pair is infeasible to find for SHA-256 is not proved.
  `OriginBinding.no_cross_relay_theft_under_checksum` and its two neighbours apply the results to an
  8-bit checksum, which has collisions: only the colliding event gets through.
- URL parsing is a parameter too (`Crypto.originOf`), shared by client and relay. If the two disagree
  about a URL's origin, the A-08 theorems do not apply. That a hostile relay cannot answer for the
  honest relay's origin is TLS's job and is not modelled.
- A-08 assumes the key signs `kind` 22242 only as `WIR-5` and `WIR-16` say. What a control event does to
  a pass (`PAS-11`, `WIR-20`), the terms text and the answers are not modelled, and `Auth.controlOk`
  does not look inside the `pass` tag.
- Challenge freshness is a hypothesis (`WIR-4` demands it); randomness is not modelled.
- JSON parsing, IDNA, canonical address text, certificates, discovery (`WIR-14`), logging
  (`OPR-5`) and firewalling (`DST-7`) are out of scope.
- The IPv4 address inside a translated prefix comes from a parameter (`Translated.embedded`). The A-01
  theorems hold for the address it returns; that it is the one the network reaches is assumed.
- `Session.lean` answers every client Close with 1000. `WIR-12`'s answer under `/v2/`, the client's own
  code or an empty Close, is not modelled.
- `Session.lean` decides pass expiry and deadlines when an input arrives, a timer tick included. That
  an implementation wakes up in time is not proved.
- `Session.lean` asks an abstract pacer; `Pacing.lean` and `SharedPacing.lean` prove one. The two are not
  composed.
- The answers of a name reach the model already in `DST-5`'s order, IPv4 before IPv6. That a relay puts them
  in it is not modelled; `CNF-13` tests it.
- `SharedPacing.lean` takes the address a dial counts under as given. That an IPv6 form is counted as the
  IPv4 address it reaches, and that the address is the one dialed, is not modelled there.
- Pacing assumes a monotone clock and one serialized pacer, as `DST-3` requires across replicas.
- The two `fixtures/refusals/` vectors named under A-01 and A-08 were transcribed by hand; a change to
  those files does not fail this build.
- The registry rows behind A-01 to A-03 were transcribed offline and cross-checked with CPython 3.14.
  Check them against the live registries before editing `DST-6`.
- The proofs are about the model. That the relay in `crates/relay/` decides like it is tested, not proved, and
  [`README.md`](./README.md) says for what. The compiler of Lean is trusted there.
