# Load figures

What one relay carries, and which defaults of [`crates/relay/limits.toml`](../crates/relay/limits.toml) that supports.
Measure your own machine, in about a minute after the build:

```sh
nix develop --command sh crates/relay/load.sh
```

Client, relay and destination all run on that machine, over loopback, and no other one is contacted. The relay is a
process of its own with one thread, as in service. Its two bandwidth limits are lifted for the tunnels, and its state is
on a disk. Not measured: a real network, the resolver and the Lightning node.

## Measured on 2026-12-27

A desktop with an AMD Ryzen 9 9950X (16 cores, 2024), ext4 on an encrypted NVMe disk, Linux 7.4. The measurement had 8 of
the 32 threads, and other work kept the machine busy at a load of about 50, so an idle one does better. Processor time
depends less on that than time by the clock.

| | 96 tunnels, the default | 1,000 tunnels |
|---|---|---|
| Handshakes per second: TLS, upgrade, AUTH, dial and OK | 418 | 508 |
| Processor time for each | 1.15 ms | 1.14 ms |
| Carried, all tunnels together, counting each byte once per direction | 70 MiB/s | 289 MiB/s |
| Of one processor | 16 % | 72 % |
| Memory of the process: at the start, with all tunnels open, after carrying | 10, 16, 16 MiB | 10, 57, 57 MiB |

With 96 tunnels the echo was the limit and not the relay: each tunnel waits for its bytes to come back before it sends
more. An earlier run on the same day ended at 113 MiB with 1,000 tunnels.

| `/pass`, each request on a connection of its own | 1,000 rows | 10,000 rows |
|---|---|---|
| `status`, median and 99 of 100 | 3.1 ms, 4.8 ms | 3.2 ms, 5.3 ms |
| `record`, which stores a change, median and 99 of 100 | 41 ms, 49 ms | 50 ms, 61 ms |
| Memory of the process | 17 MiB | 72 MiB |

`record` waits mostly for the disk. The earlier run had 328 ms for 99 of 100 with 10,000 rows.

## What they say about the defaults

- **`total_connections = 128`** is far below what the program can carry. With 1024 it still needs less than one
  processor and stays within the 512 MiB of [`packaging/paid-tcp-relay.service`](../packaging/paid-tcp-relay.service),
  whose `LimitNOFILE` also has room for that.
- **`total_bytes_per_second = 8388608`** takes about 2 % of one processor. What it protects is the line of the machine,
  so set it by that.
- **`unauthenticated_connections = 32`** is enough: a connection needs its place for about a millisecond of work, and
  otherwise only for the time its client and the network take.
- **`ledger_timeout = "2s"`** leaves room for a disk many times slower, also with 10,000 rows.
- **`active_passes = 64`** follows from the tunnels and not from the ledger, which holds many times that.
