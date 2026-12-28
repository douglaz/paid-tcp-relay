# Load figures

What one relay carries, and which defaults of [`crates/relay/limits.toml`](../crates/relay/limits.toml) that supports.
Measure your own machine, in about a minute after the build:

```sh
nix develop --command sh crates/relay/load.sh
```

Client, relay and destination all run on that machine, over loopback, and no other one is contacted. The relay is a
process of its own with one thread, as in service. Its two bandwidth limits are lifted for the tunnels, and its state is
on a disk. For the open quotes a stand-in for the Lightning node answers at once. Not measured: a real network, the
resolver and a real node.

## Measured on 2026-12-27

A desktop with a 16-core processor of 2024, ext4 on an NVMe disk. The measurement had 8 of the 32 threads, and other
work kept the machine busy, so an idle one does better. Processor time depends less on that than time by the clock.

| | 128 tunnels, the default | 1,000 tunnels |
|---|---|---|
| Handshakes per second: TLS, upgrade, AUTH, dial and OK | 518 | 606 |
| Processor time for each | 0.86 ms | 0.96 ms |
| Carried, all tunnels together, counting each byte once per direction | 96 MiB/s | 361 MiB/s |
| Of one processor | 16 % | 77 % |
| Memory of the process: at the start, after carrying | 10, 20 MiB | 11, 108 MiB |

With 128 tunnels the echo was the limit and not the relay: each tunnel waits for its bytes to come back before it sends
more. The memory with 1,000 tunnels was between 57 and 113 MiB after carrying in several runs on that day.

| `/pass`, each request on a connection of its own | 1,000 rows | 10,000 rows |
|---|---|---|
| `status`, median and 99 of 100 | 2.9 ms, 3.3 ms | 2.8 ms, 3.8 ms |
| `record`, which stores a change, median and 99 of 100 | 28 ms, 32 ms | 40 ms, 58 ms |
| Memory of the process | 16 MiB | 44 MiB |

`record` waits mostly for the disk. An earlier run had 328 ms for 99 of 100 with 10,000 rows.

| 2,048 open quotes, the default `max_pending`, a file of 1.1 MiB | All stay open | All paid at once | All ended unpaid at once |
|---|---|---|---|
| Questions to the node per second | 28 | 25 | 25 |
| `status` of one of them, median and 99 of 100 | 200 ms, 241 ms | 200 ms, 247 ms | not measured |
| `record` of a pass, median and 99 of 100 | 37 ms, 42 ms | 61 ms, 133 ms | 31 ms, 51 ms |
| Of one processor | 5 % | 18 % | 5 % |
| Written to the disk per second | nothing | 48 MiB | 2 MiB |
| Memory of the process | not measured | 24 MiB | 21 MiB |

`status` asks the node about that quote, and waits for its turn among the questions of the round. A paid quote is stored
at once and by itself, so 2,048 of them take the disk about 80 seconds. Those that ended unpaid are stored together.
The figure of 28 includes the second's worth of questions that may come at once.

## What they say about the defaults

- **`total_connections = 192`** leaves 128 tunnels, far below what the program can carry. With 1024 it still needs less
  than one processor and stays within the 512 MiB of
  [`packaging/paid-tcp-relay.service`](../packaging/paid-tcp-relay.service), whose `LimitNOFILE` also has room for that:
  192 connections and the 32 places of `control_connections` take 352 sockets, and with 1024 they take 2,048.
- **`total_bytes_per_second = 8388608`** takes about 2 % of one processor. What it protects is the line of the machine,
  so set it by that.
- **`unauthenticated_connections = 64`** was not measured. The measurement had 256 such places and opened 128 connections
  at a time, so it shows what a handshake costs, about a millisecond of processor time, and not how many arrive at once.
  For the rest of the time that a connection holds its place, it waits for its client, the network, the resolver and the
  destination. When clients are refused there, raise the number together with `total_connections`.
- **`ledger_timeout = "2s"`** leaves room for a disk many times slower, also with 10,000 rows.
- **`active_passes = 85`** follows from the tunnels and not from the ledger, which holds many times that.
- **`max_pending = 2048`** follows from `node_questions = 25`: more open quotes make a round longer, and not the node
  busier. A change takes no longer than with 10,000 rows, except while very many are paid at once.
