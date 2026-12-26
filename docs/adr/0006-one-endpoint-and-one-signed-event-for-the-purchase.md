# 0006 — One HTTPS endpoint and one signed event shape buy, record and revoke

**Status:** accepted 2026-12-26. Rules: `WIR-15`–`WIR-20`, `PAS-4`, `PAS-5`, `PAS-11`. Closes `F2`.

## Decision

A relay serves its offer at `GET /pass` and takes every operation as one signed event at `POST /pass`,
on the origin of its public base URL. The event is the AUTH's shape and `kind` with the fixed
challenge `pass-control-v1` and one `pass` tag. A purchase signs the exact terms. One key buys one pass,
and no event is single use, because each operation is safe to repeat.

The wire describes an exchange already in use, so passes and clients that exist stay valid.

## Why

A client already holds the code that signs an AUTH and a relay the code that checks one. Reusing both
leaves one signature format to get right. The fixed challenge is what keeps the two uses apart: it can
never be a connection's challenge. [`formal/`](../../formal/) proves that neither event passes as the
other.

Signing the terms makes the price the holder saw the price they agreed to. The signed text needs one
spelling, so it is the RFC 8785 form, which sorted compact JSON already gives for these four members.

## Rejected

**A separate event kind for control.** Cleaner to read, and it would invalidate every client and event
in use. The challenge text and the tags already separate the two.

**A nonce or a one-time challenge for each operation.** It costs a round trip and a store of what was
issued or seen, and buys nothing while every operation is safe to repeat. The clock bound
`relay.auth_skew` limits how long an event can be sent again.

**A path for each operation**, such as `/pass/record`. The operation would sit outside the signature, or
be stated twice and compared.

**A JSON body beside an authorization header.** The header forces a CORS preflight on every browser
request, and a body outside the event would need its own binding to the signature.

**Renewing a key.** Extending a pass under its old key lets old events apply to the new period, and links
two purchases that `PAS-2` keeps apart. A holder buys again with a new key.

**Starting the period when the relay notices the payment.** It would give back the time lost while a relay
is down. It would also let a relay restored from an old copy start a paid period again, and make `expires`
depend on when somebody asked. Settlement is one recorded moment. The signed `length_secs` counts from it,
so an operator who offers a very short length sells one that can run out before it is noticed.

**Putting the limits into the terms.** Clients sign the whole object and compare its members, so a fifth
member breaks them. `limits` stands beside it, unsigned.

**A distinct reason for every refusal.** Only a refused host carries one, because the holder can act on
it. For the rest, `status` tells a holder what they may know about their own key.

## Consequences

- A lost answer costs nothing: the client asks `status`, or repeats itself.
- A new control format takes a new challenge text, and a relay can serve both.
- A buyer trusts the operator to credit a payment. The protocol proves neither payment nor refusal to
  anybody else.
- A holder cannot remove one host. Revoking the pass is the only signed way to narrow it.
