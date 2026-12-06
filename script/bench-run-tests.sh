#!/bin/sh
# Benchmark only: run packed test binaries, then systests on the packed bins.
# Usage: bench-run-tests.sh <dir> [systest...]
cd "$(dirname "$0")/.."
dir="$PWD/$1"; shift
chmod -R +x "$dir"
export BGPGGD_BIN="$dir/bin/bgpggd" GGSH_BIN="$dir/bin/ggsh"
failed=0
for t in "$dir"/tests/*/*; do
    pkg=$(basename "$(dirname "$t")")
    echo "Running $t"
    (cd "$pkg" && "$t" --nocapture) || failed=1
done
export BGPGGD="$BGPGGD_BIN" GGSH="$GGSH_BIN"
for s in "$@"; do
    "./systests/$s" || failed=1
done
echo "tests done, failed=$failed"
exit $failed
