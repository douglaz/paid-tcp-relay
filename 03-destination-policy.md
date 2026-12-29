# 03 — Destination policy

What a pass may reach, and what no pass ever reaches. Moved from tau-web's `CHN-8`, `CHN-16`,
`CHN-16a` and ADR 0025's amendment on 2026-09-24; the any-port decision is `ADR-0003`.

**DST-1** A pass reaches only the destinations recorded against it (`PAS-4`). A destination not
in the record MUST be refused with reason `destination` (`WIR-7`) before any dial.

**DST-2** A recorded destination eligible under DST-4 is reachable on **any port**, never on
one port alone (`ADR-0003`). For those eligible destinations, the relay's view MUST equal the
world's: a relay that forwards only port 22 makes every machine behind it show exactly one open
port to a consumer that probes which ports answer, which is a check that cannot fail and is
worse than no check. The record is read at the host; the port is the holder's to choose per connection. A DST-4 exclusion
MUST be reported as unavailable coverage, never as closed ports or a successful outside-in
verification. Managing or scanning an excluded target requires an eligible external route;
no equal-view claim is available until that route is demonstrated.

Under `/v2/`, a consumer hosting profile MAY declare a narrower **tunnel coverage**: the ports its
relay carries and, at most, one address family it does not. The declaration MUST be public. The
relay MUST refuse a port or family outside it before any dial, evaluated with `WIR-6` check 5 and
refused with the existing reason `address`, with no change to frame, reason string, close code,
check order or pass record. The record is still read at the host. Omitted coverage MUST be
reported as unavailable in the same way as a DST-4 exclusion, and supports no equal-view claim
until an eligible external route for it is demonstrated. For a DNS name with answers in both families, see
DST-5. For why this is an exception and not the
rule, see `ADR-0003`.

**DST-3** Dials to a recorded destination MUST be **paced**: each pass has a budget of its own, and
each address has a ceiling over all passes, which leaves every pass a reserved share. All three count
started dials, and `bundle/timing.toml` holds their figures (`OPR-7`).

1. **Pass budget.** Per pass and recorded host: at least `relay.min_spacing` between dials, and at most
   `relay.window_cap` dials per `relay.window`. Dials to different ports of one host MUST share one
   spacing and one window, so changing the port never buys another dial. Another pass's dials MUST NOT
   count here, not even toward the spacing.
2. **Address ceiling.** Per numeric address dialed, over all passes and all names: once
   `relay.address_cap` dials have started in the current `relay.window`, only a dial within a reserved
   share may start. It sets no spacing.
3. **Reserved share.** The ceiling MUST NOT refuse a pass that has started fewer than
   `relay.reserved_dials` dials to that address, under whatever names, in the current window. Those dials
   still count toward the ceiling.

So a dial starts only if the pass budget allows it, and either the address is below its ceiling or the
pass is below its reserved share. Any other is refused with reason `pace` (`WIR-7`).

The pass budget is kept per recorded host, as the record is. The ceiling and the reserved share are kept
per address, the checked one the relay connects to (`DST-5`): several names for one address, of one pass
or of several, share its ceiling, and one pass's names share one reserved share. An IPv6 address that
stands for an IPv4 one counts as the IPv4 address it reaches, as `DST-4` judges it.

The window slides: a dial counts from its start until `relay.window` later, so no interval of that
length, one end included, holds more than `relay.window_cap` dials of one pass to one host. A counter
reset at fixed times does not satisfy this. For an address, no such interval holds more than
`relay.address_cap` dials and `relay.reserved_dials` more for each pass that dialed it.

Take all counts, and consume the spacing and the window slots, in one atomic step when
the dial starts, not when check 6 admits an unstarted reservation. Serialize concurrent
attempts at initiation, across passes too, so they cannot exceed any bound. Failed or cancelled initiated
dials are not refunded. Pacing is what makes a wide port range useless as a scanning service;
together with `DST-1`, a cap on the number of recorded destinations (`PAS-8`), payment (`PAS-1`)
and revocation (`PAS-5`), it is what keeps the relay from being the open proxy `OPR-1` forbids.
For why there are two bounds and a reserved share, see `ADR-0007`.

Restart MUST NOT refund consumed spacing, window capacity or room under a ceiling. `OPR-5` says
"Event-derived values may exist only in memory, as current-window pacing state and as the visitor counts of
a limit, and MUST NOT be exported to a collector or store." When restart loses event-derived pacing state, refuse
conservatively until every bound can be met, for every pass and address. The reserved share does not shorten that
wait: the relay no longer knows who has used it. Concurrent replicas and OPR-10 aliases or domain
moves MUST NOT multiply or reset these limits. Discard event-derived state when its current
window no longer needs it; neither logs nor backups may preserve past-window dial history.

**DST-4** At registration and again on **every outbound connection**, the relay MUST accept
only public unicast destinations. It MUST refuse loopback, private, link-local, unspecified,
multicast, broadcast, documentation, reserved and every other non-global address in IPv4 and
IPv6, including metadata endpoints, IPv4-mapped IPv6 and alternate numeric spellings after
normalization, and MUST refuse every address belonging to the relay host itself, including its
public ones. Unknown address forms fail closed. The refusal is reason `address` (`WIR-7`).
The relay MUST also refuse, by exact address and wherever that address lies, every endpoint on an
explicit list of metadata endpoints: a platform can serve one at a globally unicast address, which no
address class catches. The operator maintains that list for the networks its relay runs in.
An IPv6 address that stands for an IPv4 one is judged by the IPv4 address it reaches: the relay
MUST refuse an address under `64:ff9b::/96`, or under any other NAT64 prefix its network
translates, unless this rule admits the embedded IPv4 address too, and MUST refuse
IPv4-compatible (`::/96`), 6to4 (`2002::/16`) and Teredo (`2001::/32`) addresses outright.
Destination authorization never grants access to the relay's private network, and a
hand-recorded pass (`PAS-6`) obeys the same rule.

For a containerized relay, its own addresses include the assigned pod/workload addresses,
underlying node addresses and relay service/public front-door addresses, including public
addresses and both families. The effective self-address inventory MUST be complete and current
before accepting a registration or admitting a dial; missing, stale or incomplete knowledge fails closed with `address`.
For every relay that dials IPv6, containerized or not, the NAT64 prefixes its network translates are
part of that inventory, as is the fact that there are none: such a prefix can be ordinary global
unicast space, and nothing in an address shows it. The relay MUST decode the IPv4 address by the
prefix length its network uses.
Recheck against current inventory before a queued dial starts. An injected test inventory is
not evidence of deployed completeness.

Under `/v2/`, a consumer hosting profile MAY declare additional operated-environment addresses
or ranges forbidden, including public addresses. The relay MUST apply that set at registration
and every dial, including current inventory at queued dial initiation and all DST-5 answers,
with the existing `address` refusal. A required environment inventory that is missing, stale or
incomplete fails closed. Exclusions cover whole destination hosts, never selected ports, and
MUST be limited to hosting/environment targets, never unrelated public destinations. Other
public cluster workloads are not automatically the relay's own host; their exclusion is an
explicit profile choice. `WIR-6` check 5 reads "**address** — `DST-4` admits the address;".
Evaluate the configurable predicate there, with no change to frame, reason string, close code,
check order or pass record. `/v1/` gains no optional
environment-exclusion predicate.

**DST-5** For a DNS destination the relay MUST resolve through its own resolver, MUST refuse the
connection if **any** answer is forbidden by `DST-4`, and MUST connect to the checked numeric
address with no second resolution inside the dialer. The check applies to retries and to
refreshed DNS results; a redirect or an alternate target is a new destination requiring the same
authorization and the same check. Under both profiles the relay dials one address, the first answer: IPv4
answers come before IPv6 ones, each in the order the resolver gave them. Check 6 of `WIR-6` is for that address: a dial its
ceiling refuses is not tried at the next answer.

Where a declared tunnel coverage (`DST-2`) leaves out an address family, that one address is the first
answer in the covered family. The uncovered answers MUST pass `DST-4` all the same, so one forbidden
answer in either family refuses the name. A name whose answers are all in the uncovered family is refused
as an address of that family is.

A name that yields no address to check is refused with reason `address` and close code 1008: it does
not exist, its answer holds no address, the resolver fails, or the resolver has not answered within
`relay.dns_timeout`. None of these is reason `dial`, because no dial has started.

**DST-6** The address tables the relay classifies by MUST be the IANA special-purpose address
registries, pinned at a stated revision; an update to them is a reviewed policy change, never
an unattended refresh. The pinned revision is 2025-10, for the IPv4 and the IPv6 registry; it is
stated here and nowhere else. The registries only add refusals. An address they omit is not
thereby admitted: multicast and deprecated site-local (`fec0::/10`) addresses are still refused as
`DST-4` directs. The relay MUST refuse every address under a listed prefix, in either family and also where the
row is marked globally reachable, with one exception: `DST-4` decides on an address under
`64:ff9b::/96`, by the IPv4 address inside it.

**DST-7** The relay host SHOULD deny non-global, self and adopted profile-environment routes
at its egress firewall as defence in depth. For application destination checks, see DST-4.
A consumer MAY require this independent barrier for its own hosting profile.

An adopted barrier MUST declare effective coverage in both families, host/node exceptions,
routing/NAT and any permitted infrastructure flows by exact endpoint or declared public range,
protocol and port, including whether the tunnel connector's network identity can use each flow.
An infrastructure flow usable by that identity is outside the independent-denial guarantee; it
MUST NOT be described as universal denial or made safe merely by naming its purpose. It never
authorizes a tunnel destination. No broad private-subnet or all-port exception qualifies as
least-privilege infrastructure. Preserve the tunnel coverage of DST-2 to eligible public
destinations. Desired policy objects alone do not establish enforcement.

**DST-8** The relay cannot verify that a recorded destination belongs to the holder, and is not
asked to. What bounds the residual is economic, and is stated so that nobody mistakes it for a
cryptographic bound: a pass buys a capped, paced, revocable, paid view of a handful of
addresses, where the same money rents a machine with none of those limits. A tool strictly
worse than what an attacker already has does not attract them.
Dials to one address are bounded for each pass and for all passes together (`DST-3`). More passes buy more
of them, by one reserved share each and at the price of a pass each.
