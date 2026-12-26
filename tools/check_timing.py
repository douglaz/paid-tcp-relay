#!/usr/bin/env python3
"""Timing-bundle gate.

Rules cite a cadence or cap by name and `bundle/timing.toml` alone holds the number (`OPR-7`),
so nothing else notices when the two part. This gate checks that:

  * the `[relay]` keys are exactly the `relay.<name>` figures the root documents cite
  * every figure is positive: a zero cap or timeout parses, and turns the relay or the bound off
  * the figures copied into the Lean companion are the bundle's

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

# Where formal/ copies figures, in seconds: file -> (pattern, the names it captures in order).
LEAN = {
    "formal/RelayFormal/Pacing.lean": (
        r"def specParams : Params := ⟨(\d+), (\d+), (\d+),",
        ("min_spacing", "window", "window_cap")),
    "formal/RelayFormal/Session.lean": (
        r"authSkew := (\d+)\s+authTimeout := (\d+)\s+dialTimeout := (\d+)",
        ("auth_skew", "auth_timeout", "dial_timeout")),
}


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
        if figure(value) <= 0:
            yield f"relay.{name} = {value!r} is not a positive integer or duration"
    for path, (pattern, names) in LEAN.items():
        want = tuple(str(figure(table.get(name))) for name in names)
        found = re.findall(pattern, lean[path])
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
