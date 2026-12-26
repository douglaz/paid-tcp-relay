#!/usr/bin/env python3
"""Timing-bundle gate.

Rules cite a cadence or cap by name and `bundle/timing.toml` alone holds the number (`OPR-7`),
so nothing else notices when the two part. This gate checks that:

  * the `[relay]` keys are exactly the `relay.<name>` figures the root documents cite
  * every figure is of its key's kind: `200` and `"200s"` are one number and two different rules
  * every figure is positive: a zero cap or timeout parses, and turns the relay or the bound off
  * the figures copied into the Lean companion are the bundle's, in one live definition each

Conflict markers in `bundle/` are check_ids.py's.

Exit status 0 = clean, 1 = failures.
"""

import re
import sys
import tomllib

from check_ids import docs, read

BUNDLE = "bundle/timing.toml"
CITED_RE = re.compile(r"`relay\.([a-z_0-9]+)`")
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

# What each figure is. A new key is added here in the commit that defines it.
COUNT, DURATION = "an integer count", 'a duration string such as "30s"'
KINDS = {
    "auth_skew": DURATION,
    "min_spacing": DURATION,
    "window": DURATION,
    "window_cap": COUNT,
    "max_destinations": COUNT,
    "pass_expiry": DURATION,
    "auth_timeout": DURATION,
    "dial_timeout": DURATION,
    "dns_timeout": DURATION,
    "auth_max_bytes": COUNT,
    "control_max_bytes": COUNT,
    "control_answer_max_bytes": COUNT,
}

# Where formal/ copies figures, in seconds: file -> (pattern, the names it captures in order).
LEAN = {
    "formal/RelayFormal/Pacing.lean": (
        r"def specParams : Params where\s+spacing := (\d+)\s+window := (\d+)\s+cap := (\d+)\s+spacing_le :=",
        ("min_spacing", "window", "window_cap")),
    "formal/RelayFormal/Session.lean": (
        r"authSkew := (\d+)\s+authTimeout := (\d+)\s+dialTimeout := (\d+)\s+def ",
        ("auth_skew", "auth_timeout", "dial_timeout")),
}
# What can start a comment in Lean code, and the literals that can hide one. Inside a block
# comment only the block markers count, and they nest.
LEAN_CODE_RE = re.compile(r'''"(?:\\.|[^"\\])*"|'\\?"'|--[^\n]*|/-''', re.S)
LEAN_BLOCK_RE = re.compile(r"/-|-/")


def live(source):
    """Lean source with each comment and string blanked: neither defines anything."""
    out, at, depth = [], 0, 0
    while m := (LEAN_BLOCK_RE if depth else LEAN_CODE_RE).search(source, at):
        if not depth:
            out.append(source[at:m.start()])
        depth += {"/-": 1, "-/": -1}.get(m[0], 0)
        at = m.end()
    return " ".join(out + ([] if depth else [source[at:]]))


def figure(value):
    """A count as itself and a duration in seconds; 0 for anything that is neither."""
    if type(value) is int:
        return value
    m = re.fullmatch(r"([0-9]+)([smhd])", str(value))
    return int(m[1]) * SECONDS[m[2]] if m else 0


def problems(table, cited, lean):
    for name in sorted(cited - table.keys()):
        yield f"relay.{name} is cited but {BUNDLE} does not define it"
    for name in sorted(table.keys() - cited):
        yield f"relay.{name} is defined but no root document cites it"
    for name, value in table.items():
        kind = KINDS.get(name)
        if kind is None:
            yield f"relay.{name} has no kind in tools/check_timing.py"
        elif type(value) is not (int if kind is COUNT else str):
            yield f"relay.{name} = {value!r} is not {kind}"
        elif figure(value) <= 0:
            yield f"relay.{name} = {value!r} is not a positive integer or duration"
    for path, (pattern, names) in LEAN.items():
        want = tuple(str(figure(table.get(name))) for name in names)
        found = re.findall(pattern, live(lean[path]))
        if found != [want]:
            yield f"{path} copies {', '.join(names)} as {found}, not {want}"


def main():
    text = "\n".join(map(read, docs()[0]))
    try:
        table = tomllib.loads(read(BUNDLE)).get("relay", {})
    except tomllib.TOMLDecodeError as e:
        print(f"FAIL {BUNDLE}: {e}")
        return 1
    found = list(problems(table, set(CITED_RE.findall(text)), {path: read(path) for path in LEAN}))
    for problem in found:
        print(f"FAIL {problem}")
    print(f"timing figures checked: {len(table)} | failures: {len(found)}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
