#!/usr/bin/env bash
# Run the FreeBSD CI tests in a Lima VM (default: freebsd).
# Usage: ./script/test-freebsd-lima.sh [vm]
set -euo pipefail

VM=${1:-freebsd}
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# The VM sees the home dir read-only, so copy the checkout to its disk.
# One copy per checkout, each with its own target dir.
DIR="/root/src/$(basename "$REPO_ROOT")"

limactl shell --workdir / "$VM" sudo sh -c "pkg info -q rsync || pkg install -y rsync; mkdir -p $DIR"
rsync -a --delete --exclude /target/ --exclude /.git/ --rsync-path="sudo rsync" \
    -e "ssh -F $HOME/.lima/$VM/ssh.config" "$REPO_ROOT/" "lima-$VM:$DIR/"
limactl shell --workdir / "$VM" sudo sh -c "$DIR/script/setup-freebsd.sh >/dev/null && $DIR/script/test-freebsd.sh"
