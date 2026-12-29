# Operating the relay

`paid-tcp-relay` is the relay of this specification as one program ([`crates/relay/`](../crates/relay/)).
It serves the tunnels of `/v2/` and the purchases of `/pass`, says at `/healthz` that it answers, and serves
nothing else. The numbered documents decide what it does on the wire. This page is about running it.

- [What it needs](#what-it-needs) · [Build](#build) · [Set up](#set-up) · [Configuration](#configuration)
- [Watch it](#watch-it) · [Operator commands](#operator-commands) · [Payments that need a decision](#payments-that-need-a-decision)
- [Backup and restore](#backup-and-restore) · [Going back to the earlier version](#going-back-to-the-earlier-version)

## What it needs

- **A DNS name and a certificate that browsers trust** for it (`OPR-8`). The program terminates TLS itself.
- **A clock that is right**, kept so by NTP or the like. Expiry is judged by it (`PAS-11`).
- **An LND node** that makes the invoices, reached over gRPC with a pinned certificate. Its clock has to be right, too:
  the relay takes no time of payment that is more than `relay.auth_skew` ahead of its own clock.
- **A validating resolver** on `127.0.0.1:1053`, TCP. The program asks no other one (`DST-5`).
- **Two private directories**, one for the state and one for its copies, best on separate volumes.
- **An inventory** of the addresses that are the relay's own or belong to its environment (`DST-4`).

One process serves one origin. A second one on the same state directory refuses to start.

## Build

```sh
nix build .#paid-tcp-relay          # x86_64 Linux
nix build .#paid-tcp-relay-static   # the same, with no shared libraries
nix build .#image                   # that one as a container image
```

The first two leave the program at `result/bin/paid-tcp-relay`. `paid-tcp-relay licenses` prints the licence texts of
everything linked into it.

### In a container

`docker load < result` loads the image. It holds the static program, the licence texts under `/licenses`, and the
certificate authorities of Mozilla's list (MPL-2.0), against which the program checks its own certificate at each
start. There is no shell. It serves with `paid.toml` in `/etc/paid-tcp-relay` as user and group 65532, needs no
capability, and runs on a read-only root:

- Mount `paid.toml` and the files it names at `/etc/paid-tcp-relay`, read-only, and the secrets with mode 0600 for
  that user.
- Mount a volume each for `state_dir` and `backup_dir`, owned by that user and with mode 0700.
- Let it share its network with the resolver, which it asks on its own loopback address. The health answers are on
  that address too: `docker exec NAME /bin/paid-tcp-relay health --config paid.toml --probe ready`.
- Relative paths in `paid.toml` count from `/etc/paid-tcp-relay`, the directory the program starts in. The volumes are
  elsewhere, so give `state_dir` and `backup_dir` as absolute paths.
- When the resolver starts together with the relay, `resolver` in the health answer can say `unavailable` for the first
  minute. The relay asks again every `resolver_poll`, and a name that is needed is asked for all the same.
- Listen on a port above 1023.
- Give it longer than `stop_timeout` to stop, as in `docker stop --time 20`. The 10 seconds that Docker gives by itself
  are too short.

## Set up

1. Create a user for the relay. Give it a state directory and a copy directory, both with mode 0700.
2. Write `paid.toml` from [`packaging/paid.toml.example`](../packaging/paid.toml.example), with
   `sales_enabled = false`.
3. Provide the files it names: certificate and key, inventory, node certificate and macaroon. A secret has
   mode 0600, or belongs to root and the relay's group with mode 0440.
4. Start the resolver with [`packaging/unbound.conf`](../packaging/unbound.conf) or a like configuration.
   It must validate DNSSEC, return private addresses unchanged, and log no question. Its head says how to make the
   root anchor, which the resolver then keeps up to date.
5. Run `paid-tcp-relay check-config --config paid.toml`. It names what is missing or unusable, and a damaged
   entry of the ledger by its key, such as a quote without a length, an amount or a payment hash. It changes nothing.
6. Run `paid-tcp-relay serve --config paid.toml`.
   [`packaging/paid-tcp-relay.service`](../packaging/paid-tcp-relay.service) does it under systemd.
7. When `paid-tcp-relay health --config paid.toml --probe ready` succeeds and shows `"lnd":"verified"`, set
   `sales_enabled = true` and start it again.

SIGTERM and SIGINT stop the program. It accepts nothing new, closes tunnels under `WIR-12`, answers the
requests to `/pass` and the operator's command it has in hand, finishes the ledger and its newest copy, and exits with 0.
An affected tunnel uses the policy Close if its pass or destination ends with the stop. A tunnel that still stands
uses 1001.
It puts no new question to the node meanwhile, so a request that needs one is answered `payment-unavailable`, and its
client asks again after the start.

All of that has one deadline, `stop_timeout`, so whatever runs the program must wait longer than that before it kills
it. The relay reserves `ledger_timeout` plus `copy_timeout` for the final ledger and copy. Set `stop_timeout` higher
than their sum to give requests in hand time to finish. A value at or below the sum gives those requests zero grace.
The default has room for a node, a `state_dir` and a `backup_dir` that each take as long as they may. The exit code is 2,
and a message says which, when by then

- `state_dir` did not take the last change,
- `newest.json` does not hold the last change, or
- a request was still being answered.

A client that is idle, or does not take its answer, is no failure.

Every change of `paid.toml` takes a restart. A restart ends the open tunnels, and for one whole pacing window
afterwards no tunnel starts, because the program does not store what it dialed before (`DST-3`). The member `dials` of
the [health answer](#watch-it) says until when.

### The Lightning node

Make a macaroon that allows these methods and no others:

```sh
lncli bakemacaroon uri:/lnrpc.Lightning/AddInvoice uri:/lnrpc.Lightning/LookupInvoice \
  uri:/lnrpc.Lightning/GetInfo
```

`certificate_file` holds the exact certificate the node presents, and `expected_node_pubkey` the node's
identity. The program checks both each time it asks about an invoice. When the node changes its certificate, replace
the file and start the relay again.

Keep `gc-canceled-invoices-on-startup` and `gc-canceled-invoices-on-the-fly` off at the node. A quote ends
unpaid only when the node still reports its invoice as cancelled (`PAS-11`).

While the node does not answer, or another node answers in its place, tunnels go on and sales pause. Nothing that
another node says about an invoice counts. An open quote is answered `payment-unavailable` until the expected node is
back, and the program goes on by itself then.

### The inventory

`inventory_file` is JSON. `valid_until` is in Unix seconds, `own` lists single addresses and `environment`
lists ranges:

```json
{
  "valid_until": 1790000000,
  "own": ["198.51.100.7", "2001:db8::7"],
  "environment": ["10.0.0.0/8", "fd00::/8"]
}
```

List every address of the workload, the node, the service and the public front in `own`, and the pod and
service pools, the control plane and shared services in `environment`. Neither may be empty. The program adds
the addresses on its machine's own interfaces, which it lists again before each dial. Without a valid, current
inventory it records and dials nothing. Replace the file by renaming a new one over it, before a change of
addresses and before `valid_until`. The program reads it again without a restart: before each dial and each record, and
every `maintenance_poll` for the health answer and the sales. If its volume hangs, a dial or a record waits as long as
for a name, `relay.dns_timeout`, and is then refused with `address`. After three times `maintenance_poll` without a
read, 15 seconds by default, the health answer is not ready and the sales pause. Open tunnels go on.

Metadata endpoints of the platform go into `metadata_endpoints`. The usual ones are built in.

### The certificate

`tls_cert` is the full chain and `tls_key` its key. The program checks the pair against the system's trust
bundle, or the one `SSL_CERT_FILE` names. It reads a renewed pair without a restart, and keeps the last usable
one until the new one is complete. In Kubernetes, mount both files from one projected volume.

### In front of the relay

With no front, leave `proxy_front_networks` empty. Behind a layer 4 front, list the front's networks there. The
program then requires a PROXY v2 header from those addresses and accepts one from nobody else. The front must
allow quiet connections and use TCP keepalive on its own side.

Limit the traffic of the workload as well.
[`egress-network-policy.yaml.example`](../packaging/egress-network-policy.yaml.example) and
[`ingress-network-policy.yaml.example`](../packaging/ingress-network-policy.yaml.example) are starting points.

No front, resolver, host or collector may keep a record of connections (`OPR-5`). Look at error logs too. The
program itself writes no line about a connection.

## Configuration

`paid.toml` begins with the public origin and the listener:

| Setting | Meaning |
|---|---|
| `url` | the public origin, `wss://` and a final slash, with no path |
| `listen` | the address and port to serve on |
| `tls_cert`, `tls_key` | the certificate chain and its key |

`[paid]` holds what is sold and what it depends on:

| Setting | Meaning |
|---|---|
| `operator` | the name holders see and sign in the terms (`OPR-3`) |
| `price_sat`, `length_secs` | the price and the length of a pass; without `length_secs`, the specification's default |
| `sales_enabled` | whether new passes are sold; passes already sold and open invoices go on either way |
| `allowed_ports` | the ports a pass reaches, published in the offer (`DST-2`); port 53 is never one |
| `metadata_endpoints` | more metadata addresses to refuse (`DST-4`) |
| `proxy_front_networks` | the fronts that send PROXY v2 |
| `state_dir`, `backup_dir` | the state and its copies |
| `inventory_file` | the inventory |
| `readiness_listen` | a loopback address for the health answers |
| `lnd_host`, `lnd_port`, `lnd_tls_server_name` | the node's gRPC endpoint and the name in its certificate |
| `lnd_service_range` | the range around `lnd_host`; no pass reaches any address in it |
| `expected_node_pubkey`, `certificate_file`, `macaroon_file` | the node's identity, certificate and macaroon |

`[limits]` changes limits that the specification does not name.
[`crates/relay/limits.toml`](../crates/relay/limits.toml) lists them all with their defaults:

```toml
[limits]
total_connections = 256
```

The figures the specification names come from [`bundle/timing.toml`](../bundle/timing.toml). They are part of
the program, and no setting changes them (`OPR-7`).

`unauthenticated_connections` of the `total_connections` are for new connections, from acceptance through OK
or while reading an HTTP request. The rest is how many tunnels can be open at once, and one more is refused as
`pace`. The defaults give 64 places to new connections and 128 to tunnels. An explicit `total_connections`
without `unauthenticated_connections` keeps the previous allocation of 32 places for new connections.
Every tunnel takes two sockets, so raise the limit of open files with `total_connections`.
[`docs/load-figures.md`](load-figures.md) says what one machine carried, and how to measure yours.

One IPv4 address or IPv6 /64 shares `unauthenticated_per_visitor` places. One IPv4 /24 or IPv6 /48 shares
`unauthenticated_per_network` places. The defaults of 12 and 24 let several clients start together behind one
provider while leaving room for other networks. The last `unauthenticated_reserve` places, 16 by default,
go to networks with no connection in hand. Clients sharing an address or network may have to retry once a
connection makes room. A front that supplies no visitor address shares one visitor count across those requests.
Until its PROXY header is here, a connection counts for the address of its front, which holds
`unauthenticated_per_visitor` of them at most.

`check-config` requires the visitor limit to fit within the network limit, the network limit within the places
for new connections, and the reserve below those places. Default limits shrink to fit a smaller pool,
and the default reserve takes at most a quarter of it. A visitor limit of your own above the default network limit
raises that with it.

A complete `POST /pass` moves to its own places while the relay answers it, including waits for the node,
the resolver and the ledger. `control_connections`, `control_per_visitor` and `control_per_network` bound
those requests at 32, 8 and 16 by default. The visitor limit fits within the network limit, which fits
within the total. A request beyond a share is closed without an answer, so the client asks again. The relay waits for
requests in hand on stop. Include the control places when budgeting sockets for the relay.

Each active pass can try to add destinations `record_attempts_per_pass` times per `record_window`, 32 times
per minute by default. The relay counts attempts before it knows their result. An already recorded host
can be confirmed without using a place in the window. When the window is full, the relay answers further
attempts with HTTP 403 and `{"status":"refused"}`. The count stays in memory for that pass's current
window and carries no visitor address or destination.

Two rules keep a tunnel for each active pass. Both count paid passes only: an unpaid quote holds no place.

- **At `active_passes` the sales pause.** A new key is answered `sales-paused` then, and also while no tunnel is left
  for one more pass.
- **A pass that holds a tunnel gets another only from what is left over.** It is refused with `pace` while the free
  tunnels are no more than the active passes that hold none and `first_tunnels` together.

So `active_passes` cannot be above the number of tunnels, and `check-config` refuses such a value. Without a value of
your own it follows a smaller number of tunnels by itself. The closer it is to that number, the more passes you can
sell and the fewer tunnels one pass can count on beyond its first.

A quote that was shown can always be paid, so quotes that are paid at the same time can take the number of passes above
`active_passes`. `first_tunnels` is for them: further tunnels leave that many free, so as many passes can be paid at
once and each finds a tunnel. When more are paid at once while all the other tunnels are taken, those beyond that number
are refused with `pace` for now. They get the next tunnels that end, before any pass that holds one already, and their
clients have to ask again for that. The room fills up again as tunnels end, before anyone gets a further one. No tunnel
is ended to make room. Once there are more active passes than tunnels, not
every pass can have one at the same time. The sales go on once enough passes have expired.

Without a value of your own, `first_tunnels` is at most an eighth of the tunnels. It has to be below their number. The
higher it is, the more passes can be paid at once, and the fewer further tunnels there are.

### Open quotes

A holder's signed `revoke` checks an open quote at the node once, within the same time limits as
`status`. If the node confirms payment, the relay records the payment and then revokes the pass.

At most `max_pending` invoices wait for payment at a time. A visitor, which is one IPv4 address or one IPv6 /64, gets
`visitor_purchases` new ones in each `purchase_window`, and the network around it, an IPv4 /24 or an IPv6 /48,
`network_purchases`. More are answered `purchase-limit`. An attempt counts also when the node then makes no invoice.
The relay keeps these counts in memory, for the window only (`OPR-5`).

The last `pending_reserve` places are for networks that asked for no invoice within `purchase_window`. While only those
are left, each network gets one new invoice in a window, so buyers behind one shared network may have to wait for each
other. The relay counts at most `visitor_entries` networks by themselves in a window. The others are spread over as many
counts, each for all networks that fall to it, and get none of the last places, because the relay cannot tell which of
them asked before. Two things to keep when you change these figures:

- `purchase_window` stays longer than `invoice_lifetime`. Otherwise one network can hold more than one of the last
  places.
- `max_pending` follows `node_questions`. The relay asks the node about every open quote in turn, at that rate, so with
  the defaults a round about all of them takes 82 seconds. A holder who asks for `status` does not wait for the round.

`session_bytes_per_second` is for one connection, both directions together, and `total_bytes_per_second` for all of
them. A WebSocket frame smaller than `message_min_bytes`, such as a ping or an empty message, costs that much, and
so does a smaller piece from a destination. The directions of a tunnel do not wait for each other, but a write that
makes no progress for `write_stall` ends the tunnel.

`message_max_bytes` sets the maximum payload of one client binary message after OK, including every
fragment. It defaults to `relay.data_max_bytes` in [the timing bundle](../bundle/timing.toml). A smaller value
does not conform to `WIR-8`, because clients send messages up to that figure.

While an upload waits for bandwidth or for the destination to take bytes, the relay reads ahead for the client's
Close. The queue counts payload and entry storage against `upload_read_ahead_bytes`. The relay pauses reads after
the last whole message reaches or crosses that threshold. For each tunnel whose upload waits, reckon with
memory for two messages, the one that is being written and the one that crossed the threshold, and for up to three
times the threshold, because the queue keeps the room that it once needed. An abrupt end releases the tunnel when
detected.
If sending to the client fails, the relay keeps listening for its Close for up to `send_timeout` and discards
destination output meanwhile. A WebSocket Close still lets the preceding upload finish while the relay reads
and discards any remaining destination output.

When one side ends a tunnel, the other one still gets everything that came before (`WIR-12`, `WIR-13`): the destination
after a client's Close, and the client, with the Close at the end, after the destination's. Until that is done and the
other side has ended too, the tunnel keeps its place among `total_connections` and `sessions_per_pass`. A side that
takes nothing for `write_stall`, or that has been sent everything and does not end for that long, is
dropped. A slow one that takes 64 KiB or more in that time is not, however much is left. One that takes less can be.
What counts is what leaves the relay's own socket, so a front in between that is full counts as a side that takes
nothing until it takes more itself.

If policy ends a tunnel while the relay prepares a Close for the destination's end, the policy reason
goes out while there is still room to choose the Close under `WIR-12`.

After a refusal, a violation of the protocol or the end of a pass, the relay waits up to `send_timeout` for the client's
answer to its Close, so that the client learns the reason. When a pass ends in the middle of a busy download, the client
often sees the connection end without the 1008: a message counts as sent in part once the encryption has taken its first
byte, whether the network has or not, and no Close can follow then (`WIR-12`). `status` tells the holder why. When
the clock is set forward, the tunnels of a pass that has expired by it end within `clock_poll`.

`check-config` and `serve` refuse a `keepalive_idle` or `keepalive_interval` above 32767 seconds and more than 127
`keepalive_probes`, because the system takes no more.

## Watch it

`paid-tcp-relay health --config paid.toml --probe live` succeeds while the process answers, and `--probe ready`
while it can serve tunnels. `readiness_listen` answers the same as `GET /healthz` and `GET /readyz`. Of
these two, the public listener has only `GET /healthz`, for whoever wants to know from outside whether the relay
answers. It says nothing about the relay's state, and not that a tunnel can be opened now.

| Member | Good value | Otherwise |
|---|---|---|
| `ledger` | `ok` | `unavailable`: the state may have an unsynced change. Check the volume. `differs from disk`: inspect the ledger and use [Backup and restore](#backup-and-restore) before restarting. `slow`: a change has been on its way to `state_dir` for longer than `ledger_timeout` |
| `inventory` | `current` | replace the inventory. `cannot be read in time`: look at the volume of `inventory_file` |
| `interfaces` | `ok` | the machine's addresses cannot be listed: allow `AF_NETLINK` |
| `resolver` | `ok` | the resolver does not answer, or cannot resolve: no name can be reached, only numeric destinations |
| `tls` | `ok` | the new pair is unusable, or the certificate has expired |
| `lnd` | `verified` | the node does not answer, or is another one. `makes no invoices`: it answers, but made none when a buyer last asked. Each such failure pauses the sales for up to `settlement_poll`, and the next invoice that it makes clears this |
| `sales` | `open`, or `off` as configured | `paused` until the parts above are good; `full` while there is no room for another pass: see [Configuration](#configuration) |
| `dials` | `ok` | `waiting until` a Unix time: the relay has started with a ledger, and nothing is dialed for one pacing window (`DST-3`). It is ready and sells meanwhile, and tunnels are refused with `pace` |
| `copies` | `ok` | `backup_dir` could not be written: until it can, no buyer is shown a new invoice |
| `missing_invoices` | `0` | see [Payments that need a decision](#payments-that-need-a-decision); it can stay above `0` for good |
| `unanswered_quotes` | `0` | open quotes about which the node has said nothing conclusive since the start: see [Backup and restore](#backup-and-restore) |
| `unreadable_quotes` | `0` | open quotes about which the relay could make nothing of the node's last answer; a count that stays needs a look: see [Payments that need a decision](#payments-that-need-a-decision) |

The node, the resolver, the copies and a slow ledger do not make the relay unready, so watch those members as well.
After a state write of uncertain durability, the relay looks at the volume every `maintenance_poll`. It checks the
records and starts on disk against memory, writes and syncs the files of the ledger anew, and then its change number.
Only after that it becomes ready and can resume sales. A difference keeps it unready with sales paused.

A slow volume under `state_dir` holds up no tunnel. Only what needs a change waits for it: a purchase, a record, a
revocation and the operator's commands. Each waits for `ledger_timeout` and is then refused, while the change goes on
and counts once it is stored. Until then nothing is sold.

## Operator commands

Run these on the relay's machine, as its user. `Applied.` means that the running relay has the change and has stored
it (`PAS-10`).

```sh
paid-tcp-relay admin --config paid.toml --action ACTION
```

At a terminal each asks for what it needs. A script gives the values in the order of the table on standard input, one
on each line, or as options. Options end up in process lists, and at a terminal in the shell history.

```sh
printf '%s\n' "$key" "$host" | paid-tcp-relay admin --config paid.toml --action remove
```

| Action | Values | Effect |
|---|---|---|
| `find` | `--destination` | lists the passes that hold a destination |
| `revoke` | `--key` | retires a pass and ends its tunnels; its key is answered `revoked` from then on, for good (`PAS-9`) |
| `give` | `--key`, `--hash`, `--until` | gives a key a pass until that time (`PAS-6`), for an invoice that was paid and whose record was lost |
| `block` | `--destination` | refuses a destination, name or address, to every pass and ends the tunnels to it |
| `unblock` | `--destination` | takes a block back |
| `remove` | `--key`, `--destination` | takes one destination off one pass and ends its tunnels there (`PAS-9`); the pass cannot record it again |
| `allow` | `--key`, `--destination` | lets that pass record that destination again |
| `unknown` | | lists quotes whose invoice the node does not know |
| `unreadable` | | lists quotes about which the relay could make nothing of the node's last answer |
| `settle-paid` | `--hash`, `--paid-at` | decides a quote whose invoice the node does not know: paid at that time |
| `settle-unpaid` | `--hash` | decides a quote whose invoice the node does not know: never paid |

A `--key` is the public half of a relay key and a `--hash` a payment hash, both as 64 lowercase hex digits. Times are in
Unix seconds. `find` reads the passes. It cannot tell whether or when anyone connected.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 2 | a value or an option is wrong or missing |
| 3 | the relay has no pass of that key, or no quote for that payment hash |
| 4 | the pass does not hold that destination, or it was not removed or blocked |
| 5 | the key has an open quote |
| 6 | no relay can be reached |
| 7 | the change is not stored, or it is not known whether it is: repeat the command |
| 8 | the change is in force, but `newest.json` does not hold it yet: repeat the command |
| 9 | the relay's records or the node speak against it, as the message says |

`give` refuses a payment hash that the ledger holds for another key, and a key that ever had a pass (`PAS-11`). It
refuses as well when no tunnel is left for one more pass. It goes beyond `active_passes`, and sales then pause for
longer. While the relay has a quote for the invoice, use `settle-paid` instead.

`revoke`, `give`, `remove`, `block`, `settle-paid` and `settle-unpaid` take effect at once, and are `Applied.` only when
`newest.json` holds them as well. If that copy cannot be written in time, the command says that the change is in force
and asks you to repeat it. Do so until it is `Applied.`: a restore before then would undo the change. A holder's own
`revoke` is refused in that case, although the pass has ended, and can be repeated too.

A `settle-paid` that is repeated needs the same `--paid-at`. With another one, or after the other decision, it is refused
with 9 and nothing changes. After a restart the relay compares the time by the present `length_secs`. If that was
changed meanwhile, the refusal names the end of the pass, by which you can check it yourself.

## Payments that need a decision

The node can have no record of an invoice, for example after it was restored. The quote then stays, its buyer is
answered `payment-unavailable`, and `missing_invoices` counts it (`PAS-11`). Decide each one:

1. `--action unknown` lists the payment hash and the public key of each.
2. Find out from the node's older data or the buyer's proof of payment whether it was paid, and when.
3. `--action settle-paid` asks for the time of payment and starts the pass at that time. `--action settle-unpaid`
   ends the quote, and the buyer can buy again.

`settle-unpaid` is refused until the invoice's own time has passed, and the refusal names that time. Until then the
buyer can still pay it, should the node come to know it again. A payment that began in time can end later. So look at
the node before you use it:

- `lncli lookupinvoice HASH` must not find the invoice. If it does, the relay settles the quote by itself.
- No payment for that hash may be under way: `HASH` is in no `pending_htlcs` of `lncli listchannels`, and
  `lncli pendingchannels` shows no closing channel that may still carry it.
- No payment for that hash may have been settled: look in the node's older data and logs, too.

The relay asks the node at that moment. It takes the decision only if the node answers that it does not know the
invoice. Otherwise nothing changes. Quotes that ended unpaid in this way are kept in `missing.json`, and
`missing_invoices` goes on counting them.

The node can also know the invoice and give an answer that the relay cannot use. It takes answers of up to
`lookup_max_bytes` about an invoice, 4 MiB by default. The quote stays then, too, its buyer is answered
`payment-unavailable`, and `unreadable_quotes` counts it. One such answer can be the end of a connection, and the next
round takes the quote off the count. If it stays:

1. `--action unreadable` lists the payment hash and the public key of each.
2. Look the invoice up on the node, by `lncli lookupinvoice` for one.
3. Look for what makes the answer unusable: a changed `lnd_host`, something between the two, or an answer longer than
   that, for which you raise the limit. The relay settles the quote by itself as soon as it gets an answer that it can
   use, and nothing else settles it, because no part of such an answer proves a payment.

## Backup and restore

The state directory holds these files:

| File | Content |
|---|---|
| `passes.json` | the passes and the open quotes |
| `blocked.json` | the blocked destinations; `0.0.0.0`, which is refused anyway, once every block was taken back |
| `removed.json` | the destinations taken off single passes |
| `missing.json` | the payment hashes of invoices the node did not know |
| `starts.json` | a random mark for each start of the program, at least the last 256, and how many changes were stored by then |

Two things go away by themselves:

- **The row of a key whose invoice ended unpaid.** It goes once the node reports the invoice as cancelled. A row stays
  for good when its key ever had a pass, or when the node does not know the invoice. The last row of all stays too,
  because the program takes an empty file for a lost one.
- **The destinations of a pass that ended**, `ended_hosts` after its expiry, revoked or not. The newest block that the
  Lightning node knows has to be that late as well, so a wrong clock alone removes none, and while the node does not
  answer they stay. The pass stays on record as ended, and its key never gets another one (`PAS-11`). The copies hold
  the destinations until they are replaced.

The program writes three kinds of copies to `backup_dir`:

| File | Content | Written |
|---|---|---|
| `newest.json` | all five files, as its members `passes`, `blocked`, `removed`, `missing` and `starts` | after every change |
| `ledger-N.json`, `removed-N.json` | the passes and the blocks; the removals, if there are any | at each start and at `backup_interval`; the last `backup_keep` stay |
| `daily-N.json` | the same as `newest.json` | first of each day, with the last `backup_days` through today kept. Copies dated later stay outside the count |

A buyer is shown an invoice only once `newest.json` holds its quote. So it knows every invoice that anyone can pay.
Keep the copies on another volume, and as private as the state. The holder has no copy of a pass: what is lost here
is lost to its buyer.

To restore:

1. Stop the relay and set `sales_enabled = false`. Keep the old state directory, and a second copy of `backup_dir`.
2. Make the new state directory from `newest.json`:

   ```sh
   umask 077
   mkdir new-state
   for part in passes blocked removed missing starts; do jq -e ".$part" newest.json > "new-state/$part.json"; done
   ```
3. Point `state_dir` to it and start the relay. Sales are still off.
4. Wait until `--probe ready` shows `"lnd":"verified"` and `"unanswered_quotes":0`. The node has then said of every
   open quote whether it was paid, ended or can still be paid. While the count stays above `0`, the node does not
   know some of them, and you [decide those](#payments-that-need-a-decision), or it gives no valid answer, and
   `unreadable_quotes` counts them. `missing_invoices` does not matter here: it also counts what was decided by
   hand, for good.
5. Set `sales_enabled = true` and start the relay again.

**If `newest.json` is missing or is not valid JSON**, the second choice is the `ledger-N.json` with the highest number
that is valid. In step 2, write its `passes` and `blocked` to files of those names, copy `removed-N.json` of the same
number to `removed.json`, if there is one, and take `missing.json` from the old state directory, or else `missing` from
the newest `daily-N.json`. Leave `starts.json` out. Move an unusable `newest.json` out of `backup_dir`.
If the numbered copies are no good either, take a `daily-N.json` in place of `newest.json` in step 2, and move the
unusable files out of `backup_dir`. There `N` is the day of the copy, counted from 1 January 1970; `ls -l` shows the
dates. The newest has the highest `N`, unless the clock was ahead for a while. In that case compare `starts`: of two
copies the newer one also lists the `id` of the other's last entry, and if both end with the same `id`, it has the
higher `number` there. Such a copy lacks everything that happened after it was made:

- **Quotes and passes.** The relay does not know an invoice made since, although it can be paid, and it would sell the
  same key another one. Before step 5, wait until the time of every invoice made before the stop has passed, and until
  no payment to such an invoice is under way: none of their hashes is in the `pending_htlcs` of `lncli listchannels`, and
  `lncli pendingchannels` shows no closing channel that may still carry one. Only then look at the node for paid
  invoices that no pass or quote in the copy names, and settle those with their buyers: `give` makes the pass.
- **Records.** Holders have to record destinations again that they added since.
- **Revocations, removals and blocks.** A pass revoked since is active again. Repeat the ones you know of.

The program refuses to start when the state directory is older than `newest.json`, when it is one that was set aside for
a restore and `newest.json` comes from the restored one, or when it lacks records that a copy holds. So such a directory
or an empty volume never replaces good copies. Do not start a directory that was set aside before the restored relay
has written its first `newest.json` (`"copies":"ok"`): until then the two look the same. To begin again without the old records, move
all the copies away first.

## Going back to the earlier version

This program takes over the state directory and the configuration of the paid relay that ran before it
(`farseed-relay`), and that version still opens the files this one writes. To change in either direction, stop one,
wait until it has ended, and start the other on the same `paid.toml`, `state_dir` and `backup_dir`. Keep a copy
of the state directory from before the change.

The commands `paid-admin` and `paid-health` still work here for one release, beside `admin` and `health`. The
earlier program read no environment variable for the paid relay but `SSL_CERT_FILE`, which keeps its name.
Settings of its allowlist mode are refused by name. `GET /healthz` on the public listener answers as it did there.

Before going back:

1. Take `[limits]` and `metadata_endpoints` out of `paid.toml`, and give `length_secs` a value. The earlier version
   requires the last and refuses the others. An older version of this program also refuses a limit that it does
   not know, such as `upload_read_ahead_bytes`: take out that one alone.
2. Note the content of `removed.json`. The earlier version does not read it. The destinations stay off their
   passes, but a holder can record one again there. Block a destination that must stay refused.
3. Leave `removed.json`, `starts.json` and the `removed-N.json` and `daily-N.json` files where they are. When this program
   runs again, it takes those destinations off the passes once more.
4. Move `newest.json` out of `backup_dir`. The earlier version leaves it alone and does not keep it up to date, so it
   would not be the newest state for long. This program writes it anew when it starts. This step guards a later restore
   against an outdated copy. No start needs it, so it can be left out where there is no shell to do it with, as in the
   container: the earlier version does not read the file, and this program finds that the state follows from it.

Once the earlier version has run, restore nothing from a `newest.json` of before, neither for it nor when you come back
to this program. The copy lacks what the earlier version sold, and that version does not count its changes, so this
program could not notice. A start on the state directory as the earlier version left it replaces the copy.

A quote decided by hand stays decided in both versions.
