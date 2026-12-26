#!/usr/bin/env python3
"""Requirement-identifier gate.

Enforces the README's append-only convention mechanically:

  * every requirement id is defined exactly once      (duplicate ids)
  * every cited id is defined somewhere               (dangling citations)
  * no id is missing from a namespace's sequence      (renumbering / gaps)
  * every cited ADR exists on disk                    (bad ADR references)

Identifiers are append-only. Deleting a requirement is permitted -- the gap in
the sequence IS the tombstone -- so a withdrawn id may be absent, but it must be
listed in the README's withdrawn-identifier index, which this gate checks.

Run from anywhere; it locates the repository root from its own path.
Exit status 0 = clean, 1 = failures.
"""

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAMESPACES = ["OVR", "WIR", "PAS", "DST", "OPR", "CNF"]
NS = "|".join(NAMESPACES)

# A requirement is *defined* in one of three shapes the set actually uses:
#   **DMP-7** ...                 (most namespaces)
#   - [ ] **CNF-1** ...           (conformance items)
#   ### DEF-1 - ...               (defect prohibitions, as headings)
# The other gates import this grammar; README's "Requirement conventions" table is
# the human copy.
DEF_RE = re.compile(
    r"^(?:[-*]\s+(?:\[[ x]\]\s+)?)?\*\*((?:%s)-\d+[a-z]?)\*\*"
    r"|^#{1,6}\s+\**((?:%s)-\d+[a-z]?)\**" % (NS, NS),
    re.M,
)
CITE_RE = re.compile(r"`((?:%s)-\d+[a-z]?)`" % NS)
ADR_RE = re.compile(r"`?ADR-(\d{4})`?")
WITHDRAWN_RE = re.compile(r"^\|\s*`?((?:%s)-\d+[a-z]?)`?\s*\|" % NS, re.M)


def read(path, errors="strict"):
    with open(path, errors=errors) as f:
        return f.read()


def docs():
    os.chdir(ROOT)
    return sorted(glob.glob("*.md")), sorted(glob.glob("docs/adr/*.md"))


def definitions(root_md):
    """(identifier, file) for every definition, in document order."""
    return [(m.group(1) or m.group(2), f) for f in root_md for m in DEF_RE.finditer(read(f))]


MARKER_RE = re.compile(r"^(<<<<<<< |=======$|>>>>>>> )", re.M)


def conflict_markers(files):
    """A merge once shipped with its markers still in a document; every other gate was green."""
    return [f for f in files if os.path.isfile(f) and MARKER_RE.search(read(f, "replace"))]


def main():
    root_md, adr_md = docs()
    markers = conflict_markers(root_md + adr_md + sorted(glob.glob("tools/*")))
    print(f"CONFLICT MARKERS: {markers or 'none'}")

    defined, dupes = {}, []
    for rid, f in definitions(root_md):
        if rid in defined:
            dupes.append((rid, defined[rid], f))
        else:
            defined[rid] = f

    text = "\n".join(read(f) for f in root_md + adr_md)
    cited = set(CITE_RE.findall(text))

    # An id may be cited after deletion only if the README records it as
    # withdrawn. That index is what keeps an old citation resolvable once the
    # text is gone (the gap in the sequence is the tombstone, not a paragraph).
    readme = read("README.md") if "README.md" in root_md else ""
    withdrawn = set(WITHDRAWN_RE.findall(readme.partition("Withdrawn identifiers")[2]))

    dangling = sorted(cited - defined.keys() - withdrawn)

    # A single mistyped identifier (**API-9999**) would otherwise make every
    # integer below it "missing" and bury the real finding under 20KB of noise.
    # An id far above its neighbours is itself the anomaly, so report it as one
    # and compute gaps against the rest.
    gaps, outliers = {}, {}
    for ns in NAMESPACES:
        nums = sorted(
            int(re.match(r"[A-Z]+-(\d+)", k).group(1))
            for k in defined
            if k.startswith(ns + "-")
        )
        if not nums:
            continue
        while len(nums) > 1 and nums[-1] - nums[-2] > 50:
            outliers.setdefault(ns, []).append(nums.pop())
        missing = [
            n for n in range(1, nums[-1] + 1)
            if n not in nums and f"{ns}-{n}" not in withdrawn
        ]
        if missing:
            gaps[ns] = missing if len(missing) <= 20 else (
                missing[:20] + [f"... and {len(missing) - 20} more"]
            )

    adrs = {os.path.basename(p)[:4] for p in adr_md}
    bad_adrs = set(ADR_RE.findall(text)) - adrs

    print(f"requirements: {len(defined)} | md files: {len(root_md)} | ADRs: {len(adrs)}")
    print(f"withdrawn ids indexed: {len(withdrawn)}")
    print("DUPES:", dupes or "none")
    print("DANGLING:", dangling or "none")
    print("NUMBER GAPS:", gaps or "none")
    print("OUTLIER IDS:", outliers or "none")
    print("BAD ADR REFS:", sorted(bad_adrs) or "none")

    return 1 if (markers or dupes or dangling or gaps or outliers or bad_adrs) else 0


if __name__ == "__main__":
    sys.exit(main())
