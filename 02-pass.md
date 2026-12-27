# 02 — The pass

What is bought, what the key proves, what the relay remembers. Moved from tau-web's `CHN-15`,
`CHN-16`, `STG-18` and ADR 0025 on 2026-09-24; the decision and its rejected alternatives are
`ADR-0001`.

**PAS-1** Access is **bought, not granted** (`ADR-0001`). A holder asks the relay for access,
naming a relay key's public half; the relay answers `402` with a Lightning invoice over ordinary
HTTPS; the holder's own wallet pays it; the relay observes its own invoice settle and binds a
**pass** to that key. No email, no password, no reset flow, no identity: obtaining a pass MUST
require nothing the holder supplies beyond the key. `WIR-15` to `WIR-20` own the wire, and `PAS-11`
what a key can buy.

**PAS-2** A **relay key** is a secp256k1 keypair the holder chose or derived, one per purchase.
Its public half is what the relay binds a pass to; its private half signs the AUTH (`WIR-5`) and
every control event (`WIR-16`): a purchase, a status request, a destination record (`PAS-4`) and a
revocation (`PAS-5`). The relay MUST NOT link two passes by
their keys, and MUST hold nothing that could. What it can link is the destination set
(`OPR-6`).

**PAS-3** A pass is the relay's record for one key: the destinations the key may reach, when
the pass expires, and how fast it may dial (`DST-3`). That pace is the pass's own, shared with no other
pass; the ceiling of an address is the relay's and no part of the record. **The pass is what the relay
remembers; the key is what the holder proves.** Nothing bearer exists: there is no string a holder
presents, so there is nothing to store, leak or paste. A relay MUST refuse a key with no pass,
an expired pass, or a revoked pass with reason `pass` (`WIR-7`).

**PAS-4** A pass's **destination record is the authorization**, not a separate system. A pass
is bought before the destinations exist, so its record grows as the holder adds them; each
addition MUST carry the relay key's signature, so nobody but the key holder can widen a pass.
The record is read at the host and not at the port (`DST-2`). The message is `WIR-17`'s `record`; an
operator MAY record by hand (`PAS-6`). A host the operator removed from a pass MUST stay refused for
`record` under that pass until the operator allows it again, so an event signed before the removal
cannot undo it.

**PAS-5** Revocation is a message signed by the pass's key. A revoked pass MUST close its live
connections and refuse new ones immediately. Under `/v1/` those connections close with code 1008,
after the refusal JSON with reason `pass` when `OK` has not been sent and with no JSON after it;
`WIR-12` owns the `/v2/` close. What revocation protects is money and attribution:
`DST-2` says "For those eligible destinations, the relay's view MUST equal the world's: a relay
that forwards only port 22 makes every machine behind it show exactly one open port to a consumer
that probes which ports answer, which is a check that cannot fail and is worse than no check."
A pass in the wrong hands reaches nothing the public internet does not; it uses up the
holder's dial pace (`DST-3`) and gets the holder's pass blamed for the traffic. The message is `WIR-17`'s `revoke`.

**PAS-6** A relay operator MAY record a pass by hand — a key's public half, its destination set
and **an expiry** — for a holder enrolled out of band. A hand-recorded pass MUST NOT be
unbounded, and every other rule applies to it unchanged: `WIR-6` runs the same checks, and
`DST-4` refuses the same addresses. Hand recording is how a consumer's first stage enrols
before the purchase flow exists; it is not a second access system.

**PAS-7** A relay that serves only its own operator MAY charge nobody; `PAS-1`'s purchase then
does not arise, and the operator records passes under `PAS-6`. Payment is a property of a relay
offered to others, not of the protocol.

**PAS-8** A pass's expiry and its number of recorded destinations are bounds the relay's
operator sets and MUST publish to holders before purchase, so a holder knows what a pass buys.
A pass buys its recorded destinations and a dial pace until it expires; no rule here meters or caps
the bytes it carries or the connections it holds open (`F7`).
Of that pace, other passes can never take the reserved share `DST-3` keeps for each pass at each address.
Beyond it, a dial also needs room under the address's ceiling, which all passes share.
The defaults are `relay.pass_expiry` and `relay.max_destinations`. An operator MAY set others; the
figures it publishes in its terms (`WIR-19`) are the ones that hold for a pass bought under them.

**PAS-9** **/v2/ retirement and removal.** A hand-removed pass is retired, distinct from a
PAS-5 signed revocation. Under `/v2/`, revocation, retirement and reaching the recorded expiry
MUST terminate all affected pending and live connections immediately under WIR-12. Removing
a destination from a pass MUST do the same for that host on every port. There is no grace
period or wait for the next payload or handshake. New attempts are refused by WIR-6's pass
or destination check. Hand removal does not demonstrate the signed revocation exchange.

**A `/v1/` connection may outlive its pass.** There, revocation alone ends a live connection
(`PAS-5`). One opened before the pass expired, was retired or lost that host goes on forwarding until
one side closes it; only a new connection is refused. A consumer that needs access to end when the
pass does uses `/v2/`.

**PAS-10** **/v2/ edit acknowledgment.** An edit MUST be acknowledged only when the running
relay reports its inclusion in authoritative state. Writing a configuration store or receiving deployment-tool apply success is insufficient;
a failed reload MUST NOT acknowledge success. No particular reload transport or administrative
protocol is selected here.

**PAS-11** **One key buys one pass.** The first `buy` a relay accepts from a key makes a quote: one
invoice and the terms it was issued under. The relay MUST store the quote before it shows the
invoice, MUST NOT hold two payable invoices for one key, and MUST NOT credit one settled invoice to two
keys. Once it sees that invoice settled the key has an active pass, and the pass expires `length_secs`
of the quoted terms after the time of settlement, even if sales have closed or the offer has changed
since. After that:

| State of the key | A repeated `buy` | `status` |
|---|---|---|
| invoice unpaid | the same invoice | the same invoice |
| active, expired or revoked | that state, and no invoice | that state |
| retired (`PAS-9`) | `revoked`, and no invoice | `revoked` |
| invoice lapsed unpaid | `expired` with `expires` 0 if this `buy` finds the lapse; otherwise a new invoice | `none`, or `unavailable` while sales are not open |

A key whose pass was recorded by hand (`PAS-6`) is answered by the state of that pass, in the same way.
An invoice has lapsed only when the relay's Lightning node reports that it ended unpaid and can no longer
be paid. The clock alone does not make it lapse, and neither does a missing record: a node restored from
an older copy can have forgotten an invoice that was paid. While a payment may still be under way, or the
node cannot be read or does not know the invoice, the relay MUST keep the quote, MUST NOT issue another
invoice for the key, and answers `payment-unavailable` when it cannot tell. The operator MAY settle such a
case by hand once they have established what happened.

`expires` 0 says that no pass ever began, so the key can still buy one. A `buy` is judged against the
terms on offer now and only while the relay sells: with sales off, or after the terms changed, it can be
answered `unavailable` or `refused` whatever the key holds. `status` is how a holder learns the state.

A revoked, retired or expired key MUST NOT become active again, whatever it signs or pays. A holder who
wants access again buys it with a new key (`PAS-2`), which also keeps an old event from meaning anything
for the new pass. Expiry is judged by the relay's clock, which the operator keeps right; a clock that was
wrong and is corrected does not end or revive a pass by itself, and the corrected time decides. A key with
no pass yet has nothing to revoke: a `revoke` is refused while the invoice is unpaid, and accepted for an
expired pass. The same event can arrive again after the payment and revoke the new pass. So a client that
has signed a `revoke` for a key MUST NOT pay an invoice for that key, and one that has started such a
payment MUST NOT sign a `revoke` until it has seen the pass `active` or learned that the payment failed,
unless its holder accepts losing what was paid.
