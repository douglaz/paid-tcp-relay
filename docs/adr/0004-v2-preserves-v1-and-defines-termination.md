# 0004 — /v2/ defines connection binding and termination; /v1/ is preserved

**Status:** accepted 2026-10-25. Rules: WIR-1, WIR-3–WIR-8, WIR-12–WIR-14, PAS-9,
DST-3 and OPR-10.

## Decision

The changed wire behavior uses `/v2/`, preserving `/v1/`. Each connection binds one public
base URL, including non-default public ports, byte for byte across challenge and AUTH.
Additional application data during dialing cancels the connection; endpoints discard data
of the wrong type or phase. Browser clients use the permitted application code 4002.
Normal EOF and observed TCP failures have distinct outcomes. AUTH and dialing have named
phase bounds; quiet healthy payload streams have no idle eviction.

Revocation, hand retirement, expiry and destination removal terminate affected pending and
live `/v2/` connections immediately. Hand retirement remains distinct from a signed
revocation. Pacing is consumed at dial initiation and is not refunded for a started failure
or cancellation. Publisher discovery has an independent signed format and does not change
holder pass identity or reset shared state across names.

## December 26 `/v1/` amendment

`/v1/` left the client's origin comparison unstated, so a hostile relay could use a holder's AUTH
at an honest relay that holds a pass for the same key. `WIR-5` now requires the comparison under
both profiles, and `WIR-4` has a `/v1/` relay name the origin the connection was opened under. No
frame, reason, close code or check order changes, so `WIR-3` needs no new prefix. A client that
does not compare stays exposed: the honest relay cannot tell the two cases apart.

The value a `/v1/` relay sends can change, so the order of upgrades matters. A relay reached under an
alias that names its primary origin in every challenge worked with a client that did not compare; an
updated client that dials the alias sends no AUTH. Such a relay is updated before its clients.

The same day settled what `/v1/` had left unstated: early text and data sent while an AUTH is checked,
the tag counts, a refusal at dial start, a refused path, the code for revocation, and the deadlines a
relay may apply. Each names an outcome where the text named none, or allows one a relay already had. No
stated frame, reason, close code or check order changes, so these need no new prefix either.

`WIR-5`'s size bound is the one exception to `WIR-3`, and `WIR-3` names it. An AUTH over
`relay.auth_max_bytes` was once checked, and accepted or refused with JSON and 1008; now the connection
ends unchecked. A relay needs some bound to be safe, and a new prefix for it would leave `/v1/` with none.
No tag that `WIR-5` asks for comes near that size; a client that fills the message
with anything else must keep it under the bound.

## Alternatives

Mutating `/v1/` would violate the revision boundary. A browser cannot request close code
1002 through its application API. Payload-idle eviction would end healthy quiet terminals.
Counting an admitted but unstarted dial would consume a slot without a connection attempt.
A new URL cannot safely imply a new identity, a key migration or permission to forget limits.

## Consumer boundary

A consumer selects its profile explicitly and owns its discovery validity, trust accounting,
recovery format and pins. Existing `/v1/` consumers may retain that profile while reviewing
`/v2/` adoption; publishing this specification does not silently upgrade them.
