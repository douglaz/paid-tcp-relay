# 0007 — A dial budget per pass, a ceiling per address, and a reserved share between them

**Status:** accepted 2026-12-27. Rule: `DST-3`; aligned with it are `WIR-6`, `WIR-19`, `PAS-3`, `PAS-8`,
`DST-8`, `OPR-1`, `OPR-5` and `OPR-10`. Amends `ADR-0003`, which left open whose budget a dial counts
against.

## Decision

Two bounds count started dials in one sliding window. The **pass budget** is kept per pass and recorded
host and holds the spacing and the window cap. The **address ceiling** is kept per numeric address, over
all passes and all names. The ceiling never refuses a pass its **reserved share** of dials to an address.
`DST-3` states the rule and `bundle/timing.toml` the figures.

## Why

A pass is sold with a pace, so what it buys must not depend on who else bought one. That asks for a budget
per pass, spacing included: with a spacing shared by all passes, one pass that dials steadily leaves the
others no moment to dial, and no cap is ever reached.

An address did not buy anything. What it receives should not grow with every pass that names it, nor with
every name it has. That asks for a count per address, taken over passes and names.

The two conflict where many dials meet at one address, and the reserved share settles it. One pass cannot
bring an address to its ceiling through one recorded host, because `relay.window_cap` is below
`relay.address_cap`. It can through several names for that address, and so can several passes.

[`formal/`](../../formal/) proves the three properties for every order of dials, restarts included: a pass
keeps its spacing and window, no other pass can take its reserved share, and an address receives at most
the ceiling and one reserved share for each pass that dialed it.

## Rejected

**One budget for a host, shared by all passes.** It bounds what a host receives best. It also lets any
holder who records the host use up everybody's dials to it, for the price of one pass.

**A budget for each pass alone.** No holder can affect another. The dials an address receives then grow by
a full window cap with every pass and every name, and nothing the relay counts would show it.

**A ceiling without a reserved share.** It bounds the address exactly, and passes that keep to their own
budgets can still fill it and refuse everybody else the first dial. `formal/` holds that run, with one
pass and four names.

**A spacing per address.** It would lock passes out in the way a shared spacing does, and the ceiling
already bounds the count.

**A reason of its own for the ceiling.** `WIR-3` says "A revision that changes a frame, a reason string, a
close code or the check order is a new prefix". The remedy is the same for both bounds, to wait.

## What this gives up

- The bound on an address is not one number. It grows by a reserved share with each pass that dials the
  address. Each costs the price of a pass, which is the bound `DST-8` already accepts.
- A holder who needs more than the reserved share while others hold the address at its ceiling is
  refused. They have the reserved share and no more until the others' dials leave the window.
- Beyond its reserved share, and outside the wait after a restart, a pass refused although its own budget
  has room can tell that the address is at its ceiling. The dials may be others', or its own under other names. The answer says neither.

## Consequences

- No frame, reason, close code or check order changes, and a pass record holds what it did, so `WIR-3`
  needs no new prefix. A client that does not know the two new members of `dial_pace` ignores them.
- A dial counts from its start under both profiles, as the bounds are on started dials. The text had said so
  of `/v2/` only.
- Pace needs the address, which check 5 yields before check 6 (`WIR-6`). `DST-5` therefore says which answer
  is dialed, under both profiles: a relay that tried the next one would decide the same dial differently.
- The times kept per address are pacing state like the others: in memory, for the current window only
  (`OPR-5`), and shared by replicas and aliases (`OPR-10`). After a restart the wait covers them too.
