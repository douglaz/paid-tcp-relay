#!/usr/bin/env python3
"""Conformance-coverage gate.

The conformance checklist IS this project's test suite -- there is no code. So
the question "which requirements does nothing ever demonstrate?" is the same
question as "what is untested?", and it is not answerable by reading: a
requirement with no conformance item contradicts nothing, so every review pass
walks straight past it.

This gate measures it. A requirement is COVERED when at least one CNF item
cites it. `coverage-baseline.json` names the requirements allowed to be uncovered; any other
uncovered requirement fails. It holds names, not a count: a count lets one requirement lose
its item while another gains one. A name leaves the baseline in the commit that covers it: left
behind, it would excuse losing that coverage again.

The baseline exists because the sibling provisiond specification recorded this
failure twice: a session adding requirements faster than conformance items,
noticed only when somebody counted. A specification that grows faster than its
checklist is getting less testable, not more finished.

Exit status 0 = the uncovered requirements are exactly the baseline's, 1 = they are not.
"""

import json
import os
import re
import sys

from check_ids import CITE_RE, NAMESPACES, NS, ROOT, baseline, definitions, docs, read

BASELINE = os.path.join(ROOT, "tools", "coverage-baseline.json")
CHECKLIST = "05-conformance-checklist.md"

CNF_ITEM_RE = re.compile(r"\*\*(CNF-\d+[a-z]?)\*\*")
# A checklist item citing `DUR-23`-`DUR-25` demonstrates DUR-24 as surely as the two it names.
# Without this the interior of every cited range reads as uncovered, which inflated the figure
# by eleven and buried the requirements that genuinely have no conformance item in the noise.
# Ranges are credited only within one namespace and only when the endpoints ascend.
RANGE_RE = re.compile(r"`((?:%s))-(\d+)`\s*[–—-]\s*`(?:%s)-(\d+)`" % (NS, NS))


def cited(line):
    found = set(CITE_RE.findall(line))
    for namespace, low, high in RANGE_RE.findall(line):
        if int(low) < int(high):
            found.update(f"{namespace}-{n}" for n in range(int(low), int(high) + 1))
    return found


def measure():
    reqs = {rid for rid, _ in definitions(docs()[0]) if not rid.startswith("CNF-")}

    # Attribute every line of the checklist to the CNF item it belongs to, then
    # collect what that item cites.
    #
    # `current` MUST be cleared at every heading. Without that reset it stays
    # set after the final item in a section, so every subsequent line — the tier
    # assignments, "Before production", the blocking-count discussion — is
    # credited to whichever item happened to precede it, and a requirement named
    # only in prose counts as demonstrated. That bug shipped on 2026-08-31 and
    # inflated the reported figure by eight points; found by a cross-model review
    # the same day. A gate that overstates coverage is worse than no gate,
    # because the ratchet then guards a number nobody earned.
    covered, current = set(), None
    for line in read(CHECKLIST).split("\n"):
        if line.startswith("#"):
            current = None
        m = CNF_ITEM_RE.search(line)
        if m and (line.lstrip().startswith(("- [ ]", "- [x]", "- **"))):
            current = m.group(1)
        if current:
            covered.update(cited(line))

    return len(reqs), sorted(reqs - covered, key=lambda s: (len(s), s))


def main():
    total, uncovered = measure()
    cov = total - len(uncovered)
    pct = 100 * cov // total if total else 0

    print(f"requirements: {total} | covered by >=1 CNF item: {cov} ({pct}%)")
    print(f"uncovered (ratcheted): {len(uncovered)}")
    for ns in NAMESPACES:
        items = [k for k in uncovered if k.startswith(ns + "-")]
        if items:
            print(f"  {ns}: {' '.join(items)}")

    base = baseline(BASELINE, "uncovered_ratcheted")
    new = [rid for rid in uncovered if rid not in base]
    resolved = sorted(base - set(uncovered))
    if new:
        print(f"\nFAIL: newly uncovered: {' '.join(new)}. A requirement needs a conformance "
              f"item, or add it to the baseline deliberately and say why.")
    if resolved:
        print(f"\nFAIL: no longer uncovered, drop from the baseline: {' '.join(resolved)}")
    if new or resolved:
        return 1

    print("\nOK: the uncovered requirements are exactly the baseline's")
    return 0


if __name__ == "__main__":
    if "--write-baseline" in sys.argv:
        uncovered = measure()[1]
        stamp = sys.argv[sys.argv.index("--write-baseline") + 1]
        with open(BASELINE, "w") as f:
            json.dump({"uncovered_ratcheted": uncovered, "recorded": stamp,
                       "note": "May shrink. Add only deliberately, with a reason."},
                      f, indent=2)
            f.write("\n")
        print(f"baseline written: {len(uncovered)} uncovered, {stamp}")
        sys.exit(0)
    sys.exit(main())
