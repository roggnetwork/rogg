#!/bin/sh
# Benchmark only: run packed test binaries, then systests on release binaries.
cd "$(dirname "$0")/.."
export RUST_TEST_THREADS="$1"
export BGPGGD_BIN="$PWD/bsd-tests/release/bgpggd" GGSH_BIN="$PWD/bsd-tests/release/ggsh"
failed=0
for t in bsd-tests/tests/*/*; do
    pkg=$(basename "$(dirname "$t")")
    echo "Running $t"
    (cd "$pkg" && "../$t" --nocapture) || failed=1
done
export BGPGGD="$BGPGGD_BIN" GGSH="$GGSH_BIN"
./systests/basic.sh || failed=1
./systests/ggsh.sh || failed=1
exit $failed
