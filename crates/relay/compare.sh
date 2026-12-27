#!/bin/sh
# compare.sh [MODEL]: gives the same cases to this program and to the Lean model, and fails if the two decide one of
# them differently. MODEL is the model's program, which `lake build relay-decide` makes in formal/.
# formal/README.md says what is compared and what is not.
set -eu
RELAY_MODEL="$(realpath -e "${1:-"$(dirname "$0")/../../formal/.lake/build/bin/relay-decide"}")"
export RELAY_MODEL
cd "$(dirname "$0")/../.."
# 1 says that they differ, which is what a control of this looks for.
cargo test --locked --package paid-tcp-relay --lib -- --ignored --nocapture tests::model:: || exit 1
