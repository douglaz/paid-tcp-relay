#!/usr/bin/env bash
# expect-fail.sh TEXT COMMAND... -- a negative control. COMMAND must exit 1 and print TEXT.
#
# The text is the point: a gate that crashes also exits 1, and that proves nothing.

set -uo pipefail

want="$1"; shift
out="$("$@" 2>&1)"
rc=$?
printf '%s\n' "$out"
if [ "$rc" -ne 1 ] || [[ "$out" != *"$want"* ]]; then
  echo "::error::exit $rc from '$*'; wanted exit 1 and the text: $want"
  exit 1
fi
echo "correctly rejected: $want"
