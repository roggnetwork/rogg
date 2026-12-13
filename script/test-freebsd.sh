#!/usr/bin/env sh
# Run the FreeBSD CI tests. Run as root after script/setup-freebsd.sh.
set -e

cd "$(dirname "$0")/.."
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
export PATH="$HOME/.cargo/bin:$PATH"

# Lint runs on Linux.
cargo build --bin rogg-bgpd --bin ggsh
cargo nextest run --workspace --exclude loadtests --no-fail-fast
cargo build --release --bin rogg-bgpd --bin ggsh
./systests/basic.sh
./systests/ggsh.sh
