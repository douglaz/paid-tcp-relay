# 05 — Conformance checklist

What an implementation must demonstrate before it sells a pass. Each item names the
requirement it proves and is written so it can become a test. Moved from tau-web's conformance items
57, 58, 59, 60, 65, 76, 81 and 87 on 2026-09-24, with
lnrent's `SEC-38` logging clause; tau-web's numbering is not preserved.

## Evidence records

The checklist and fixtures define demonstrations and data, not an executable suite. The relay
implementation owns its executable conformance suite and record; a consumer integration owns
its separate client-observable record against the live public base. Each record MUST identify
the specification revision/profile, implementation commit, build inputs/artifact digest,
intended/effective configuration digest as applicable, exact commands/status, cases, controls,
observation points and exclusions.

Keep source/static intent, isolated executable results, isolated network enforcement,
effective deployment inspection with bounded controlled canaries, and live-public-base client
results distinct. Local results do not discharge deployment/live assertions. A live record MUST
cite a deployment record binding its public base to the running artifact digest and effective
configuration; equality of source commits alone is insufficient. Reference correctly bound
records rather than repeating an assertion at an observation point that cannot establish it.
For every required assertion, record passing evidence at its required observation point or an
explicit pending status and named admission blocker. Missing mandatory deployment/live evidence
blocks the relevant admission; local results may still be recorded honestly.

Changes to the effective image, network path/policy, capture/collection components, address
inventory, TLS or relevant retained state invalidate affected deployment evidence and require
re-demonstration. Test instrumentation MUST be confined to synthetic traffic. Retained bounded
verdict/configuration/control records MUST NOT contain real-holder topology.

## Build and gate

- [ ] **CNF-1** The implementation builds from a clean checkout with pinned dependencies and no
      network-dependent manual step. (`OVR-5`)
- [ ] **CNF-2** Every gate below fails when the property it guards is deliberately broken —
      verified once, by hand, so that a green run means something. (`OVR-5`)

## The handshake

- [ ] **CNF-3** Under `/v1/`, a connection receives a fresh challenge; an unknown key, a replayed signature and a
      mismatched destination tag are each refused with the stated reason and close code before any
      dial; the order challenge, AUTH, OK holds; a binary frame before OK, a text frame between AUTH
      and OK, or a text frame after OK closes the socket with 1002; a failed
      dial answers `dial` with 1011 and no OK. (`WIR-1`, `WIR-2`, `WIR-3`, `WIR-4`, `WIR-5`,
      `WIR-6`, `WIR-7`, `WIR-8`, `WIR-9`)

      Under both profiles, an unparseable path and an unserved prefix close with 1008 and send neither
      a challenge nor JSON. An AUTH with a second `relay` tag, or a second `challenge` tag, is refused
      as auth/1008 whichever of the two matches. An AUTH message larger than `relay.auth_max_bytes`
      ends the connection with no JSON and no dial. Data sent while a slow DNS answer holds up the
      AUTH check closes with 1002, no JSON and no dial. Pace, or an address, that fails only when the
      dial starts is refused then as pace/1008 or address/1008. A client that receives text after OK
      passes none of it on and terminates. A `/v1/` client handles both `WIR-13` answers.
      (`WIR-2`, `WIR-3`, `WIR-5`, `WIR-6`, `WIR-7`, `WIR-8`, `WIR-13`)

      Under both profiles, answer the challenge in `fixtures/wire/challenge.json` with
      `fixtures/refusals/altered-auth.json`, whose `challenge` tag was replaced under a retained
      `id` and `sig`: it is refused as auth/1008 before any dial. Set the relay's clock to the
      fixture's `created_at`, or the skew check refuses it first and nothing is shown. As the control,
      `fixtures/wire/auth.json` on the same relay and clock passes checks 1 and 2 and is refused
      later, for another reason. (`WIR-6`, `WIR-9`)
      A relay served only at that challenge's origin likewise refuses
      `fixtures/wire/v2/alternate-auth.json`, which names another relay. A client that dialed any
      base in `fixtures/refusals/relayed-challenge.json` and receives its challenge frame sends no
      AUTH and terminates; one that dialed the frame's own `relay` answers. (`WIR-4`, `WIR-5`)

      Under `/v2/`, exercise the same handshake and admission refusals. `WIR-8` says
      "A receiver MUST discard text data after OK or binary data before OK and terminate the
      connection" and "The relay and a client whose API permits it use code 1002; a browser
      application client uses 4002". Demonstrate each direction and confirm discarded data
      never reaches the stream consumer. After OK, include text that is longer than any limit, that is no UTF-8, and
      of which only the first fragment comes.
      Control frames and fragmented binary messages remain usable. Under `/v2/`, send binary messages
      of `relay.data_max_bytes` and of one byte more than the relay's own bound, each in one frame and in
      fragments. Observe the delivered bytes of the first, and 1009 with nothing delivered for the second. Send extra client text and
      binary data during a delayed accepted-AUTH dial: no OK or bytes, 1002, dial cancellation
      and late-success closure (WIR-12). Exercise both an unstarted cancellation and a started
      failed/cancelled dial against DST-3's pacing counters, including concurrent attempts.

      Demonstrate normal TCP EOF and write-half-close draining already-read bytes before 1000;
      reset and read/write failures closing 1011; client Close with and without a code; and no
      half-open surviving stream. Close after an upload that the destination reads slowly, while it sends bytes that
      nobody reads: it gets the whole upload and then EOF. Likewise end a TCP connection behind a client that reads
      slowly and still sends: it gets every byte and then the 1000. One that reads nothing keeps no resources for
      ever. Do not demand a sent reserved code or infer `wasClean` from the code. Policy termination does not drain queued bytes. Bound AUTH and delayed dialing
      with the named WIR-13 values, observing the corresponding JSON refusal, close and no OK;
      late dial success remains closed. A healthy payload-quiet connection is not idle-evicted.
      Stop the relay while one connection waits for its OK and another is open. `WIR-12` says "A relay that is
      being stopped SHOULD close each connection with 1001 and an empty reason, before OK without a refusal JSON,
      because no check has failed and the pass stands." Record what each client observed. Another close needs a
      recorded reason, and it is not a refusal. The pass works again after the start.
      (`WIR-12`, `WIR-13`, `DST-3`)

      Under `/v2/`, verify WIR-4, WIR-5 and WIR-6 URL binding using two configured aliases. A connection opened under each alias receives that alias as its advertised public base, and matching AUTH succeeds. AUTH for another alias is refused as auth/1008 before dialing. A client receiving a challenge whose relay differs from its dialed base sends no AUTH; the browser closes with 4002. Include a non-default public port and WHATWG default-port elision.
- [ ] **CNF-4** `WIR-10` says "Nothing MUST be dialed before the AUTH is accepted (`WIR-6`
      complete), and no application byte MUST be forwarded before `OK` has been sent."
      Watch the relay's outbound connections during a refused AUTH; separately send bytes before
      OK and observe that none reach the destination. Two tests, not one. The outbound-initiation observer MUST detect a deliberately early
      attempt even if no destination accepts it; an empty destination listener or a client
      refusal/timeout is not that observation. Include a positive destination-byte observation
      control separately. (`WIR-10`)
- [ ] **CNF-5** The fixtures under `fixtures/wire/` load as the frames `01-wire-protocol.md`
      defines, and the AUTH fixture's signature verifies for its `pubkey`. (`WIR-4`, `WIR-5`,
      `WIR-7`, `OVR-6`)
      Verify the signed events in `fixtures/discovery/` against WIR-14 as well, including
      their event ids and signatures and empty withdrawal. (`WIR-14`)

## Access

- [ ] **CNF-6** An unpaid caller is refused. The relay is not usable without a valid, unexpired,
      unrevoked pass bound to the key that signs the challenge: verified with a key that has no
      pass, one whose pass has expired, one whose pass is revoked, and a correct key with a
      replayed challenge signature, each refused; an unauthenticated open to an arbitrary
      destination is refused before any dial. (`PAS-1`, `PAS-3`, `WIR-6`, `OPR-1`)
- [ ] **CNF-7** Obtaining a pass requires no account, no email address and no identifier the
      holder supplies beyond a public key: verified by buying one end to end without contacting
      the operator, and by buying two and confirming the relay holds nothing that links their
      keys. (`PAS-1`, `PAS-2`)
- [ ] **CNF-8** Recording a destination against a pass requires that pass's key's signature:
      verified by submitting a destination without one and with another key's, both refused.
      (`PAS-4`, `WIR-16`)
- [ ] **CNF-9** A revoked pass stops working immediately, including on a connection already
      open: verified by revoking — a message signed by the pass's key — while a session is live
      and confirming the socket closes, under `/v1/` with 1008, and a reconnect is refused. Under `/v2/`, also retire
      a pass by hand and remove a destination while dialing and after OK, including a quiet
      connection and late dial success. Observe immediate terminal state, no further bytes or
      OK, 1008 with `pass` or `destination`, pre-OK refusal JSON and no post-OK JSON. The one ending without
      that Close is the one `WIR-12` names: "When a data message has been sent in part, the relay ends the
      transport without a Close, because the rest of that message would have to go out first." Removal of
      a host affects every port and leaves unrelated destinations usable. Hand retirement does
      not count as the signed-revocation demonstration. `PAS-10` says "An edit MUST be
      acknowledged only when the running relay reports its inclusion in authoritative state."
      Exercise retirement/removal acknowledgments, failed reload refusal to acknowledge,
      cancelled pending work and unchanged unrelated destinations; reject acknowledgment based
      solely on store/apply success.
      (`PAS-5`, `PAS-9`, `PAS-10`, `WIR-12`)
- [ ] **CNF-10** A hand-recorded pass carries an expiry and is refused after it, and obeys every
      other check unchanged. Under `/v2/`, reach expiry during a pending dial and an open quiet
      session: apply WIR-12 immediately, retain started-dial pacing, and refuse reconnects.
      (`PAS-6`, `PAS-7`, `PAS-9`, `WIR-12`)
- [ ] **CNF-11** The pass's expiry and destination cap are published to a holder before
      purchase. (`PAS-8`)

## Destinations

- [ ] **CNF-12** `DST-2` says "A recorded destination eligible under DST-4 is reachable on
      **any port**, never on one port alone (`ADR-0003`)." Attempt an undeclared destination on
      the SSH port and on another, both refused, and an eligible recorded destination on a
      non-SSH port, which succeeds. For a profile that declares a narrower tunnel coverage, instead
      show success on a covered port, and refusal with `address` and no dial on an uncovered port
      and, where one is omitted, for the omitted address family. Check that the omission is
      reported as unavailable coverage. (`DST-1`, `DST-2`)
- [ ] **CNF-13** Exercise DST-3 by driving a probe tool flat out on one pass at one recorded destination,
      on one port and then across many ports of that host,
      and measuring the rate the relay actually allows against
      `relay.min_spacing`, `relay.window` and `relay.window_cap`, including clock/window
      boundaries: a full cap just before any boundary and another just after it must fail.
      Cover initiation accounting, concurrent attempts and failed/cancelled initiated dials. For every served profile, test restart, concurrent
      replicas, aliases and domain moves against every bound. Lose in-memory counters and
      verify conservative refusal until safe. Inspect expiration of old state and backups;
      reject retained past-window dial history. (`DST-3`, `OPR-5`, `OPR-7`, `OPR-10`)

      Record one host on two passes and drive both flat out at once: each gets its own spacing and
      its own full window, and neither slows the other. Then bring one address to `relay.address_cap`
      from several passes and under several names, of one pass and of different ones, and where the relay
      carries NAT64 also in its IPv6 form. Each probe of the ceiling has a valid AUTH, an
      eligible address, and room in its own pass budget for the name it uses, spacing included, so that
      only the ceiling can refuse it. A pass that has used its reserved share there is refused with `pace`
      and code 1008, under any of its names, and no dial starts. A pass that has started none, and one that
      is one dial short of `relay.reserved_dials`, each start a dial, and it is counted. Over the whole run
      no window holds more dials to the address than `DST-3` allows.

      Test atomicity where the starts can be observed and contenders released together, against an address
      of the tester's own. In each case exactly one dial starts: the address one dial below
      `relay.address_cap` and two passes that have used their shares; the address at its ceiling and one
      pass, one dial short of its share, on two names at once; one pass with one dial left under
      `relay.window_cap` on one name. Spacing alone can decide that last case, so repeat it on a controlled
      clock: hold the second contender at the start of its dial until the first has started and
      `relay.min_spacing` has passed, with the earlier dials still in the window. It is refused. Where both
      prefixes are served, repeat every case with one contender on each.

      Serve a name with two addresses, bring the one `DST-5` puts first to its ceiling, keep the other
      eligible and below its own, and use a pass whose share at the first is used: it is refused with
      `pace` and code 1008, and neither address receives a dial. Where the relay carries both families,
      let the resolver return the IPv6 address before the IPv4 one, and check also that an unpaced dial
      goes to the IPv4 one.

      After a restart a pass that never dialed is refused as well, until the wait is over. Where `limits`
      is published, its `dial_pace` is what was measured. (`DST-3`, `DST-5`, `PAS-3`, `WIR-6`, `WIR-19`)
- [ ] **CNF-14** Exercise DST-4, DST-5 and DST-6 at registration and every dial. Check refusal
      of loopback, private and link-local IPv4 and IPv6, metadata endpoints, IPv4-mapped IPv6,
      alternate numeric spellings, every address in `fixtures/refusals/addresses.json` both as a
      literal and as a DNS answer, and the relay host's own addresses. Include assigned pod/workload, underlying node and service/public front-door
      addresses in both families, missing/stale/incomplete inventories, a NAT64 prefix the relay's
      network translates in public unicast space, both listed and left undeclared, and an inventory change
      before a queued dial starts. Under `/v2/`, also exercise adopted environment-exclusion
      sets, including public addresses and DNS answers, whole-host refusal across ports and
      unrelated public positive controls. Check reporting against DST-2: "A DST-4 exclusion
      MUST be reported as unavailable coverage, never as closed ports or a successful outside-in
      verification." Refuse a public DNS name changing to a private address, mixed public and
      private answers, and retries. Where the tunnel coverage leaves out a family, serve a name with admitted
      answers in both and observe the dial to the first covered one, add a forbidden answer in either
      family and observe address/1008 with no dial, and the same for a name with uncovered answers only.
      Refuse as address/1008, with no dial, a name that does not exist,
      one with an empty answer, a failing resolver and one slower than `relay.dns_timeout`. Refuse
      every address on the operator's metadata list, one of them globally unicast. Observe numeric dialer targets and successful public controls on
      SSH and another port, or on the covered ports where a narrower tunnel coverage is declared.
      Application-policy demonstrations are unconditional. Separately demonstrate independent
      firewall enforcement where adopted or required by a consumer; explicitly record omissions otherwise. In an
      isolated enforcement setup, bypass the application guard and attempt forbidden, self and
      adopted environment routes in both families, with public controls on the covered ports.
      Attempt declared infrastructure endpoints and neighboring addresses/ports to verify exact
      coverage, recording whether the connector identity can use each exception. Check each
      exception against DST-7: "An infrastructure flow usable by that identity is outside the
      independent-denial guarantee; it MUST NOT be described as universal denial or made safe
      merely by naming its purpose."
      Deliberately opening a forbidden rule must be detected. Local namespace/firewall evidence
      covers that setup, not a future deployment's enforcement, host exceptions or routing/NAT.
      Effective deployment inventory and enforcement require their own bound evidence.
      (`DST-2`, `DST-4`, `DST-5`, `DST-6`, `DST-7`)
- [ ] **CNF-15** A relay offered for self-hosting refuses a migration that would leave its host
      without an external relay route, verified by attempting one. (`OPR-4`)

## Operation

- [ ] **CNF-16** `OPR-5` says "The relay MUST keep no connection log." Inspect every declared
      operated observation, collection and retention sink and downstream
      copy after synthetic successful, refused and sparse single-attempt traffic. Include
      operated resolver/L4/host collectors, source-IP/time-only records, labels, exemplars,
      successive samples, joins, rotations and backups. Compare retained state with OPR-5;
      check current-window pacing storage and attempt collector exports and persistence.
      Deliberately enabling any retained event-derived metric, an event record or
      a reconstructing series must fail the check, even without identifying labels. Declare
      outside observers separately. Static and isolated checks do not certify historical absence or deployment silence; inspect the
      effective deployed operated path separately. (`OPR-5`)
- [ ] **CNF-17** The relay carries a pinned session as ciphertext and can read nothing of it:
      verified by inspecting what the relay observes for a tunnelled session. (`OVR-2`, `WIR-9`)
- [ ] **CNF-18** The relay is not reachable by a client whose stack could make the call itself,
      and a consumer's documentation names the relay's operator and what it learns. (`OPR-2`,
      `OPR-3`, `OPR-6`)
- [ ] **CNF-19** The relay answers `wss://` under a browser-accepted certificate, and a plain
      `ws://` origin is refused. (`OPR-8`)
- [ ] **CNF-20** A consumer offering first-use trust states the hostile-relay residual where it
      offers it. (`OPR-9`, `OVR-1`, `OVR-3`, `OVR-4`)

- [ ] **CNF-21** Where OPR-10 discovery is offered, fetch and verify its public WIR-14 event anonymously, including from the independently hosted mirror; demonstrate a domain move or concurrent aliases preserving pass, destination, expiry, retirement and pacing state. Verify that each replacement withdrawal and expiration renewal advances `created_at` without future-dating, that no successor expires before a superseded announcement, and that a withdrawal is publicly retrievable. Exercise the consumer's expiration refusal without claiming a permanent remote tombstone. (`WIR-14`, `OPR-10`)

## The control exchange

- [ ] **CNF-22** At `https://<authority>/pass` of each public base, a browser page on another origin reads the
      offer and posts each operation with no preflight. Every answer, refusals included, carries the
      headers `WIR-15` names. With the relay's clock at their `created_at`, the four events in
      `fixtures/control/` pass `WIR-16`; each event in `fixtures/refusals/control/` is answered 403 and
      `refused` with no `reason`, and changes nothing. So are a body over `relay.control_max_bytes`, a
      fourth tag, an eighth member and a tag with one element too many. Every answer the relay gives
      matches a row of `WIR-18` and the shapes in `fixtures/control/answers.json`. The offer's
      `limits`, where published, matches what the relay enforces and stands outside `terms`. Send each
      `fixtures/control/` event as an AUTH, and `fixtures/wire/auth.json` to `/pass`: both are refused.
      A client given a `pending` answer with other terms, another amount or another payment hash does
      not offer it for payment. (`WIR-15`, `WIR-16`, `WIR-17`, `WIR-18`, `WIR-19`, `WIR-20`)
- [ ] **CNF-23** One key's purchase, driven through each row of `PAS-11`: a repeated `buy` returns the same invoice
      while it is unpaid, across a restart and under concurrent requests; one settlement credits one
      key; `expires` is the settlement time plus the quoted length, also when the price changed or
      sales closed before payment; an expired and a revoked key get no invoice and never become active
      again; a lapsed invoice leaves the key able to buy, and one past its expiry does not while a payment
      is still under way or the node has no record of the invoice: the answer is `payment-unavailable` when the
      relay cannot tell. A retired pass is answered `revoked`. A client that signed a `revoke` for a key does
      not pay for that key, and one whose payment is under way signs no `revoke`. Every control event is sent twice, and the
      second changes nothing, except that a second `buy` after a confirmed lapse makes a new invoice; at most
      one invoice is ever payable. Recording an already recorded host on a full pass succeeds and a further
      host is refused. After the operator removes a host, the `record` event that added it is refused
      until the operator allows the host again. (`PAS-4`, `PAS-5`, `PAS-11`, `WIR-20`)
