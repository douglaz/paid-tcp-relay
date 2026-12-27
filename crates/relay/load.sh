#!/bin/sh
# load.sh : measures what one relay carries on this machine, in about a minute after the build. Client, relay and
# destination all run here, over loopback, and no other machine is contacted. The state is written below target/,
# so that its writes go to a disk. docs/load-figures.md says what the figures mean.
set -eu
cd "$(dirname "$0")/../.."
mkdir -p target/load
# Both ends of each tunnel are here, so this takes many open files.
ulimit -n "$(ulimit -H -n)"
TMPDIR="$PWD/target/load" cargo test --release --locked --package paid-tcp-relay --lib -- \
  --ignored --exact tests::figures::figures --nocapture
