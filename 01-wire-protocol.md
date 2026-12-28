# 01 — The wire protocol

Three messages, then bytes; and beside them the HTTPS exchange that buys a pass. The handshake was
moved from tau-web's `docs/design/relay-protocol-v1.md` on 2026-09-24, where it was the normative companion to `CHN-15`, `CHN-16`, `CHN-16a` and its conformance item 87.
The frames under `fixtures/wire/` are the byte-level contract.

## Profiles

The original `/v1/` profile is preserved. The `/v2/` profile uses the unchanged rules below
except where a requirement explicitly selects `/v2/` behavior. WIR-12 applies only to `/v2/`, and
WIR-13 binds only a `/v2/` relay; WIR-14 defines optional public discovery, and WIR-15 to WIR-20 the
control exchange, independently of the wire revision.
A client chooses its revision explicitly; there is no automatic revision downgrade.

## The destination

**WIR-1** The destination rides in the WebSocket URL path: `wss://<relay>/v1/tcp/<host>/<port>`.
`host` is a DNS name — lowercase, IDNA A-labels, no trailing dot — or a numeric address in
canonical text form: dotted-decimal IPv4, or RFC 5952 IPv6 without brackets. Nothing else: no
percent-decoding, no scope identifiers, no alternate numeric spellings. `port` is a strict
decimal integer, 1–65535, no leading zeros.
For `/v2/` the path is `wss://<relay>/v2/tcp/<host>/<port>`, with the same host and port grammar.
Its public base URL has WIR-14's form, including a non-default public port where configured.

**WIR-2** A path that does not parse under `WIR-1` MUST be refused before any other check, with
close code 1008. There is one grammar, so the authorization check and the dialer cannot parse
the same string differently; after parsing, `DST-4`'s normalization and refusal rules run on the
result. The relay completes the WebSocket upgrade, sends neither a challenge nor refusal JSON, and
closes: none of `WIR-7`'s reasons describes a path.

**WIR-3** The path prefix `/v1/` is the protocol revision. A relay MUST refuse a prefix it does
not serve with close code 1008 before any other check, in the way `WIR-2` gives for a path that does
not parse. A revision that changes a frame, a
reason string, a close code or the check order is a new prefix, never a mutation of `/v1/`. There is one
exception, made under both prefixes: `WIR-5`'s size bound ends an oversized AUTH before the checks and
without their refusal, where the text once had them run (`ADR-0004`).
The `/v2/` prefix selects this set's second profile; serving it does not mutate or remove `/v1/`.

## The handshake

**WIR-4** On open, the relay MUST send one text frame, the **challenge**: a JSON object
`{"challenge": "<32 random bytes, base64url, no padding>", "relay": "<relay URL>"}`. The
challenge MUST be fresh per connection and never reused. Under `/v1/`, `relay` MUST have the origin that connection was opened under. For each `/v2/` connection the relay MUST select, from its configured public base URLs in WIR-14's URL form, the public base URL R under which that connection was opened, preserving any non-default public port, and copy R byte for byte into `relay`. R's authority MUST equal the externally requested authority after WHATWG origin serialization, including default-port elision. The mapping is configured for every served public authority and MUST NOT be inferred from the relay's listening socket or select another alias. Multiple served aliases do not enlarge that connection's accepted AUTH names.

**WIR-5** The client MUST answer with one text frame, the **AUTH**: a NIP-42-shaped Nostr event
signed by the relay key (`PAS-2`): `kind` 22242; tags `["relay", "<relay URL>"]`,
`["challenge", "<challenge>"]`, `["destination", "<host>", "<port>"]`; `created_at` within
`relay.auth_skew` (`bundle/timing.toml`) of the relay's clock; `id` the NIP-01 event id;
`sig` a BIP-340 signature over it. The destination tag MUST equal the URL path.

The AUTH message, all its fragments together, MUST be at most `relay.auth_max_bytes` bytes. The
relay MUST NOT check a larger one or dial for it, and ends the connection without refusal JSON. It
SHOULD close with code 1009, and MAY drop the connection without a Close, because many WebSocket
libraries enforce such a bound themselves and leave the relay no message to answer.

For `/v2/`, the AUTH `relay` tag MUST equal the challenge's `relay` byte for byte. Before sending AUTH, a client MUST require the challenge's `relay` to equal the public base URL it dialed. On mismatch it MUST send no AUTH and terminate; a browser application client uses close code 4002.

For `/v1/`, before sending AUTH a client MUST require the challenge's `relay` to have the origin it
dialed, compared as WHATWG URL origins, and the AUTH `relay` tag MUST have that origin. On
mismatch it MUST send no AUTH and terminate. A client that signs whatever `relay` it is sent lets
a hostile relay pass on another relay's challenge and open a connection there on the holder's pass.

**WIR-6** The relay MUST run these checks, in this order, and stop at the first failure:

1. **shape** — `kind` is 22242, there is exactly one `relay` tag and the `relay` tag names this relay (under `/v1/`, by an origin it serves),
   `created_at` is within skew, exactly one `destination` tag and it equals the path. For `/v2/`, the shape check is:
   `kind` is 22242, exactly one `relay` tag is present and its value equals this connection's
   configured public base URL R byte for byte, `created_at` is within skew, exactly one
   `destination` tag and it equals the path;
2. **signature** — `id` equals the NIP-01 event id the relay recomputes from the received
   event's own fields, `sig` verifies over that recomputed id for the event's `pubkey`, and there
   is exactly one `challenge` tag and it equals this connection's challenge. A signature checked
   against the `id` as received binds none of the tags, and a relay that looks for *some* matching
   `challenge` tag accepts one event on two connections;
3. **pass** — that key holds a pass that is unexpired and not revoked (`PAS-3`, `PAS-5`);
4. **destination** — the destination is in that pass's recorded set (`PAS-4`: the record is
   the authorization);
5. **address** — `DST-4` admits the address;
6. **pace** — this pass may start a dial to that host and address now (`DST-3`).

**WIR-7** A failed check MUST produce one text frame `{"ok": false, "reason": "<reason>"}` and
close code 1008, **before any dial**, with `reason` one of `auth` (checks 1–2), `pass`,
`destination`, `address`, `pace`. When every check passes the relay dials, and once the TCP
connection is up sends one text frame `{"ok": true}`. A dial that fails after the checks passed
MUST produce `{"ok": false, "reason": "dial"}` and close code 1011. `OK` therefore means
"authorized and connected".

`DST-3` and `DST-4` are applied again when the dial starts, which can be later than checks 5 and 6.
A failure there is a failed check and not a failed dial: under both profiles the relay MUST refuse
at once, before `OK`, with reason `pace` or `address` and close code 1008.

**WIR-8** For `/v1/`: after `OK`, every frame in both directions MUST be a binary frame carrying raw TCP. A
text frame after `OK`, or a binary frame before it, MUST close the connection with code 1002.
A text frame that follows the AUTH and arrives before `OK` MUST do the same: the relay starts no
dial for that connection and cancels one already started. The rule binds the client too. A client
that receives a text frame after `OK` MUST discard it, MUST NOT pass it to whatever reads the
stream, and MUST terminate the connection, with code 1002 where its API permits that code; a
browser application client uses 4002. Either side closing the WebSocket closes the TCP connection.

Under both profiles the relay's early-data rule begins when the AUTH message is complete, not when
it is accepted. Data that arrives while the relay is still checking the AUTH closes with 1002, without
refusal JSON and without a dial. A check that has already failed keeps its own refusal.

For `/v2/`, after OK application data in both directions MUST be binary WebSocket messages
containing raw TCP. Control frames remain permitted and are not TCP payload. A receiver MUST
discard text data after OK or binary data before OK and terminate the connection. The relay
and a client whose API permits it use code 1002; a browser application client uses 4002.
Fragmentation does not change the application message type. The first frame of such a message decides: the relay
waits for no more of it, and neither its size nor its encoding changes the code. Either side closing the WebSocket
closes the TCP connection; WIR-12 owns the other termination outcomes.

After OK under `/v2/`, the client MUST keep each binary message within `relay.data_max_bytes`
bytes, counting the payload of all its fragments together. An operator MAY declare a different
bound for its relay, which the client uses in place of the default. The relay discards a message
over its bound and ends the connection with Close code 1009 and an empty reason, subject to the
termination rules of `WIR-12`.

**WIR-9** A replayed AUTH fails at `WIR-6` step 2, because its challenge is not this
connection's. What the relay learns of a connection is `OPR-6`'s to state. Of the bytes it never
sees plaintext, because the SSH or TLS session inside them is pinned end to end by the
consumer (`OVR-2`).

## The two invariants

**WIR-10** Nothing MUST be dialed before the AUTH is accepted (`WIR-6` complete), and no
application byte MUST be forwarded before `OK` has been sent. These are two invariants, not one:
`OK` is sent *after* the dial succeeds, so "no dial before `OK`" names an order the protocol does
not have, and a relay and a test could each satisfy it while enforcing different things. The
shorthand was carried in tau-web until 2026-09-16 and is retained here only so nobody
re-derives it.

## Not in v1

**WIR-11** v1 does not carry: multiplexing several TCP streams over one socket (`F3`); a DNS
destination resolving to more than one address — v1 dials the first admitted answer and
refuses if any answer is forbidden (`DST-5`); the purchase, recording and revocation messages
of `PAS-1`, `PAS-4` and `PAS-5`, which travel over HTTPS (`WIR-15`) and never on a connection; and any
destination kind but public unicast (`F1`).

The same exclusions apply to `/v2/`: it does not add purchase, destination-recording or signed
revocation messages, multiplexing, additional address kinds or multiple-address dialing.

## /v2/ termination and deadlines

**WIR-12** Under `/v2/`, additional client application data received after accepted AUTH and
before OK MUST be discarded and close the WebSocket with code 1002, without a JSON refusal.
The relay MUST NOT send OK for that connection. It MUST cancel a pending dial and close a
late successful TCP connection without forwarding application bytes. `WIR-8` extends this to data
that arrives before the AUTH is accepted. An initiated dial
continues to count under DST-3 even if cancelled or failed; an unstarted dial consumes no slot.
This rule does not prohibit WebSocket control frames.
Every terminal outcome, including a client Close during dialing, cancels pending work and
closes a late successful TCP connection; the connection MUST NOT subsequently send OK.

TCP EOF, including a destination's write-half-close, terminates the whole relay connection;
the protocol has no separate half-close signal. On normal EOF, forward already-read TCP bytes
before sending Close with code 1000 and an empty reason. TCP reset and read/write errors close
with 1011 and an empty reason. A client needing write-EOF closes the WebSocket. A received
client Close is answered with its close code when present and an empty Close when absent;
never transmit the reserved observed values 1005 or 1006.

After OK, every application byte that the relay received before a client's Close MUST still be written to the
TCP connection, followed by the end of the relay's own direction, so that the destination reads all of it and then
EOF. Meanwhile the relay reads and discards what the destination still sends, because otherwise the
TCP connection could be reset and the destination lose what it has not read. The relay MAY give the TCP connection up
once the destination takes hardly any bytes, or does not end its own direction in reasonable time after the relay's
EOF. The connection counts against every limit until then, and a policy termination ends it at once.

The answer to the client's Close says that the relay has received everything before that Close. It does not say that the
destination has received it, or done anything with it, and the relay does not wait for either before
it answers. A client that has to know asks the destination within the stream, before it closes. A client whose transport
ends without the answer cannot tell whether the relay received the Close or what came before it.

`PAS-9` says "Under `/v2/`, revocation, retirement and reaching the recorded expiry
MUST terminate all affected pending and live connections immediately under WIR-12".
For that policy termination, mark each affected pending or live connection terminal,
stop forwarding and discard queued payload, cancel pending dials and close late successful
connections. Serialize policy termination with dial initiation and OK transmission so a
terminal connection neither starts another dial nor sends OK. Close with 1008 and the UTF-8
Close reason `pass` for revocation, retirement or expiry, or `destination` for host removal.
Before OK, also send the WIR-7 refusal JSON with that reason; after OK, send no JSON into the byte
stream. When a data message has been sent in part, the relay ends the transport without a Close,
because the rest of that message would have to go out first. A later policy termination is distinct
from a failed admission check and does not claim that an already initiated dial never happened.
Policy termination and protocol violations discard bytes; the normal-EOF drain does not apply to
them.

A relay that is being stopped SHOULD close each connection with 1001 and an empty reason, before OK without
a refusal JSON, because no check has failed and the pass stands. It MAY discard bytes that wait.

These are sent Close outcomes, not delivery guarantees. A browser observes a code and reason
only if it receives that Close; an empty received Close is observed as 1005, and a lost transport
without one as 1006. The closing handshake determines `wasClean`; the chosen code alone does not.

**WIR-13** Under `/v2/`, enforce `relay.auth_timeout` from challenge transmission until receipt
of complete AUTH. If that deadline expires, send the WIR-7 `auth` refusal JSON and close with
1008 without dialing. Enforce `relay.dial_timeout` from accepted AUTH through OK transmission;
on expiry send the WIR-7 `dial` refusal JSON and close with 1011 without OK. Cancel a pending
dial and close a late successful connection without forwarding bytes. These bounds cover
unauthenticated occupancy and accepted-AUTH pending connection resources respectively; the DNS
deadline is `DST-5`'s, and there is no additional closing-handshake deadline: this set gives no figure for how long
the relay waits after its own Close. After a normal EOF, or a failure of the TCP connection, a client that goes on
taking bytes MUST get those before the Close and the Close itself, even if that takes long. The relay MAY end the
transport when such a client takes hardly any bytes for a time, or has been sent everything and does not answer the
Close in reasonable time. After any other Close it MAY do so sooner, whatever still waits. A policy termination
ends each of these waits.
The relay MUST NOT evict a connection merely for having no application payload; this profile
adds no payload-idle deadline or periodic ping requirement.

A `/v1/` relay MAY enforce the same two deadlines, with the same figures and the same answers, so that
a silent connection does not hold its resources without end. A `/v1/` client MUST expect either
answer.

## The control exchange

How a holder buys a pass, records a destination and revokes, over ordinary HTTPS. It belongs to neither
wire prefix and adds no frame to either; its version is its `challenge` text (`WIR-20`). What the
operations do to a pass is `PAS-1`, `PAS-4`, `PAS-5` and `PAS-11`'s to state.

**WIR-15** **The endpoint.** A relay that offers passes for sale, or holds a pass for anyone but its
own operator, MUST serve `GET /pass` and `POST /pass`. Passes recorded by hand (`PAS-6`) count, because
their holders revoke there. They stand at the origin of its public base URL: for base `wss://<authority>/` the URL is `https://<authority>/pass`,
with no query. A relay with several bases serves it at each. One that serves only its operator (`PAS-7`) MAY leave it out. `GET` answers with the offer, which is
`sales-off` at a relay that sells none. `POST`
carries one signed event (`WIR-16`) as its whole body, UTF-8 JSON of at most `relay.control_max_bytes`
bytes, with exactly one `Content-Length` header and no transfer coding. The relay MUST serve this over
HTTP/1.1, MUST ignore the request's `Content-Type`, and MUST NOT redirect.

Every answer, a refusal included, MUST carry one JSON object as `Content-Type: application/json`, with
`Content-Length`, `Access-Control-Allow-Origin: *` and `Cache-Control: no-store`, and MUST be at most
`relay.control_answer_max_bytes` bytes. A browser client MUST send the body as text with no header of
its own, `Content-Type: application/json` included, and without credentials. The request then needs no
CORS preflight, and a relay need not answer `OPTIONS`.

**WIR-16** **The control event.** Every `POST` carries an event of the same NIP-01 shape as the AUTH
(`WIR-5`), signed by the relay key: exactly the members `id`, `pubkey`, `created_at`, `kind`, `tags`,
`content` and `sig`; `kind` 22242; `content` empty; and exactly three tags, in any order:
`["relay", "<public base URL>"]`, `["challenge", "pass-control-v1"]` and one `pass` tag (`WIR-17`).
The hex values are lowercase.

The relay MUST refuse the event, and change nothing, unless all of this holds: it has that shape;
its `relay` tag equals, byte for byte, the public base URL in `WIR-14`'s form at whose origin the
request arrived; `created_at` is within `relay.auth_skew` of the relay's clock on either side; and
`id` and `sig` pass as in `WIR-6` check 2, over the event id the relay recomputes from the received
fields. The event's `pubkey` names the pass; no other identifier is sent.

**WIR-17** **The operations.** The `pass` tag is one of these, with no further element:

| Tag | Asks the relay to |
|---|---|
| `["pass", "status"]` | report the state of this key |
| `["pass", "buy", "<terms text>"]` | sell this key a pass on those terms |
| `["pass", "record", "<host>"]` | add one host to this key's destination record |
| `["pass", "revoke"]` | revoke this key's pass |

The **terms text** is the offer's `terms` object (`WIR-19`) as RFC 8785 serializes it: its members in
the order `length_secs`, `max_destinations`, `operator`, `price_sat`, no whitespace, plain decimal
integers, and in the string only `"` and `\` escaped, each by a backslash, with every other character
as itself. The relay MUST compare it byte for byte with the terms it offers at that moment and refuse a
`buy` that differs, so a holder never buys at a price they did not sign. `<host>` has `WIR-1`'s host
grammar and names no port, because the record is read at the host (`DST-2`).

**WIR-18** **The answers.** These are all the answers there are. `status` is a member of every one.

| To | HTTP code | `status` | Other members |
|---|---|---|---|
| `GET`, `status`, `buy` | 200 | `none` | `terms`; `limits` may stand beside it (`WIR-19`) |
| `GET`, `status`, `buy` | 200 | `unavailable` | `reason`; in answer to a `GET`, `limits` may stand beside it (`WIR-19`) |
| `status`, `buy` | 402 | `pending` | `id`, `invoice`, `terms` |
| `status`, `buy` | 200 | `active` | `expires`, `remaining` |
| `status`, `buy` | 200 | `expired` | `expires`, `remaining` |
| `status`, `buy`, `revoke` | 200 | `revoked` | `expires` and `remaining` may be present |
| `record` | 200 | `recorded` | none |
| `record` | 403 | `refused` | `reason`, when the host was refused for its address or name |
| any `POST` | 403 | `refused` | none |

`expires` is Unix seconds, `remaining` is how many more hosts the pass can record, `invoice` is a BOLT 11
invoice, `id` is its payment hash as 64 lowercase hex characters, and `terms` in a `pending` answer are
the ones that invoice was issued under. `none` in answer to a `buy` means that sales opened while it was
being judged: no invoice was made, and the client asks again. `reason` with `unavailable` is one of:

- `sales-off`: the operator is not selling;
- `sales-paused`: the relay sells but cannot do so now;
- `purchase-limit`: the requester's network address has asked for too many new invoices lately;
- `payment-check-in-progress`: an invoice for this key is being issued;
- `invoice-unconfirmed`: the relay could not confirm a new invoice, and shows none;
- `payment-unavailable`: this key has an invoice and the relay cannot read whether it was paid. The
  invoice stands.

A `GET` is answered with the first two only. `reason` with `refused` is one of:

- `address`: the host does not parse, or the relay's address policy refuses the name or an address of
  it (`DST-4`);
- `ipv6-unavailable`: the host has only IPv6 addresses and the relay does not carry IPv6;
- `lookup-failed`: the name does not exist, has no address, or its answer is unusable;
- `dnssec-failed`: the name fails DNSSEC validation;
- `resolver-unavailable`: the relay's resolver cannot be reached;
- `resolver-timeout`: the resolver did not answer within `relay.dns_timeout`.

`refused` without `reason` covers everything else: an event `WIR-16` refuses, terms that differ, a key
without the pass the operation needs, a full record, a host the operator removed, and a relay that
cannot store the change. The relay does not say which. These reasons are not `WIR-7`'s, and never
appear on a connection.

A client MUST ignore a member it does not know. An answer that never arrives, or that is not in the
table for what it asked, proves nothing; the client asks again (`WIR-20`). A client MUST NOT pay a
`pending` invoice unless its `terms` equal the ones it signed, the invoice's amount is `price_sat`
and the invoice's payment hash is `id`.

**WIR-19** **Terms and limits.** `terms` is what a `buy` signs and holds exactly four members:
`operator`, a string of 1 to 120 UTF-8 bytes, not blank and with no control character; `price_sat`, 1 to
2100000000000000; `length_secs`, how long the pass runs from settlement, 1 to 4294967295; and
`max_destinations`, 1 to 4294967295. A client signs the whole object, so a fifth member would break
every client that knows four. Anything new about an offer goes beside `terms`.

The answer to `GET /pass` SHOULD also carry `limits` beside `terms`, never inside it: what the
operator applies on this relay, in a form a client can read. Its members are:

- `ports`: the covered ports (`DST-2`), as an ascending array of `[first, last]` ranges, both ends
  included. Every port is `[[1, 65535]]`;
- `families`: the address families carried, `"ipv4"`, `"ipv6"` or both;
- `sessions_per_pass`: connections one pass may hold at once;
- `bytes_per_second`: the rate of one connection, both directions together;
- `dial_pace`: the figures `DST-3` applies. `min_spacing_secs`, `window_secs` and `window_cap` are the
  pass budget's; `address_cap` and `reserved_dials` are those of the address ceiling and the reserved
  share, in the same window.

While sales are off or paused, the answer to `GET /pass` MAY carry `limits` beside `reason`: the passes
already sold go on, and that is where their holders read what the relay carries.

A `limits` object MUST carry `ports`, `families` and `dial_pace`, and MUST leave out either of the
other two that the relay does not bound. `dial_pace` SHOULD carry `address_cap` and `reserved_dials`.
A client MUST accept one without them, and a client that does not know them ignores them (`WIR-18`).
`ports` and `families` state the coverage of `/v2/` where the relay serves it, and of `/v1/` where it serves only that; under `/v1/`
every port is covered (`DST-2`). `limits` is a
statement and not a term of sale: nobody signs it, and it may change.

**WIR-20** **Repetition and separation.** A control event is not single use: nothing in it is fresh but
`created_at`, and the relay keeps no list of events seen. An event may therefore arrive again while
`relay.auth_skew` allows it, and each operation MUST be safe to repeat:

- `status` asks for nothing to change;
- `buy` leaves a key with at most one payable invoice and one pass (`PAS-11`), so a repeat returns
  what exists, and a new invoice costs nothing until its holder pays it;
- `record` adds a host to a set, and a host already there is answered `recorded` even when the record
  is full. The holder has no message that removes a host, so an old event undoes nothing of theirs,
  and it cannot restore a host the operator removed (`PAS-4`);
- `revoke` is final, and a repeat is answered `revoked`. One refused because the key had no pass yet can
  still take effect later, which is why its signer does not pay for that key (`PAS-11`).

A control event and an AUTH share a `kind` and a key, and neither works as the other. A `WIR-4`
challenge is 43 characters long and `pass-control-v1` is not, so the two can never be equal; besides, a
control event has no `destination` tag, which `WIR-6` check 1 demands, and an AUTH has no `pass` tag,
which `WIR-16` demands. A control format that changes an event, an operation, the terms or an answer
takes a new `challenge` text, which MUST NOT have a `WIR-4` challenge's length. New members in an answer
outside `terms` do not need one.

## Publisher discovery

**WIR-14** **Public relay announcement.** The announcement is a public NIP-01 addressable event with application-defined kind `30079`, publisher public key P, and address `30079:P:paid-tcp-relays`. Kind `30079` is application-defined. It is not a standardized TCP-relay-list kind or a globally reserved number. The event MUST have exactly one `["d","paid-tcp-relays"]` tag and exactly one `["expiration","E"]` tag; E is unsigned decimal Unix seconds and MUST exceed `created_at`. Each required tag MUST have exactly two elements. An event with any other tag MUST be rejected. The content is a JSON string encoding exactly `{"version":1,"relays":[R,...]}`: `version` is integer 1 and `relays` is an ordered array of distinct strings. Reject duplicate JSON member names, extra members and wrong types. An empty array withdraws the publisher default.

Each R MUST equal the WHATWG URL serialization of a `wss` origin followed by `/`, with no credentials, other path, query or fragment. Non-default ports are permitted. R is the public base URL, not the complete WebSocket request URL; `/v2/` connections append `v2/tcp/<host>/<port>` to R. The event format version, wire prefix and consumer recovery-payload version are independent. NIP-01 supplies the signed event and addressability; the expiration tag follows NIP-40, with client validity and retained ordering owned by the consumer. NIP-65 Nostr read/write relay lists and NIP-78 private application data are not this public TCP-relay announcement.
