---
title: Contributing
weight: 11
---

How to set up a dev environment, build and test rogg. Coding rules, commit
messages and PR conventions are in [AGENTS.md](../../AGENTS.md). They apply to
humans too.

## Setup

rogg needs Linux or FreeBSD to run its full test suite. On macOS, use a
Linux VM (see below).

```bash
rustup toolchain install   # installs the version pinned in rust-toolchain.toml
make setup                 # installs protoc >= 3.15 if it's missing
make                       # release build
```

## Build and test

```bash
make lint    # clippy, warnings are errors
make test    # lint, all tests with cargo-nextest, then the system tests
make ci      # make test + Linux system tests (needs sudo), same as CI
cargo test -p rogg --test bgp_collision   # one integration test file
```

ggsh tests run the real `rogg-bgpd` and `ggsh` binaries. `make test` builds them
first. If you run `cargo test -p ggsh` directly, build them first with
`cargo build --bin rogg-bgpd --bin ggsh`.

See [testing.md](testing.md) for how to write tests.

## macOS

Integration tests bind `127.0.0.2` and up, which macOS doesn't allow, and
the socket code in `rogg/src/net` is Linux and FreeBSD only (clippy reports
dead code on macOS). So lint and test in a Linux VM. Unit tests
(`cargo test -p rogg --lib`) and `cargo fmt` work on the Mac.

[Lima](https://lima-vm.io) works well. Create an Ubuntu VM with your home
directory mounted writable, so the VM sees your checkout at the same path:

```bash
brew install lima
limactl start --name=rogg --cpus=8 --memory=16 --mount-writable template:ubuntu
```

Install the toolchain in the VM:

```bash
limactl shell rogg
sudo apt-get install -y build-essential pkg-config libssl-dev unzip curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
source ~/.cargo/env
cd ~/path/to/rogg   # your Mac checkout, same path
rustup toolchain install
make setup
```

Then run any command in the VM from your checkout on the Mac:

```bash
limactl shell --workdir "$PWD" rogg make ci
```

### Fast builds in the VM

Your home directory is shared into the VM over virtiofs, which is slow for
cargo's many small files. With `target/` in the shared checkout, a rebuild
after a one-line change takes about two minutes. Put the target dir in RAM
instead and it takes about ten seconds. Add this to `~/.profile` in the VM:

```bash
# Per-checkout cargo target dir in RAM.
if top=$(git rev-parse --show-toplevel 2>/dev/null); then
    export CARGO_TARGET_DIR=/dev/shm/target/$(basename "$top")
fi

# Drop RAM target dirs with no build (debug or release) in 2 days.
for dir in /dev/shm/target/*/; do
    [ -d "$dir" ] || continue
    find "$dir" -maxdepth 2 -name .cargo-lock -mtime -2 | grep -q . || rm -rf "$dir"
done
```

Each checkout or worktree gets its own target dir, and the Mac keeps using
`target/` in the checkout. Notes:

- A target dir is 5-6 GB. `/dev/shm` is half the VM's RAM by default. When
  it fills up, builds fail with "No space left on device" or the linker is
  killed. The loop above deletes target dirs not built in 2 days.
- `/dev/shm` is emptied when the VM restarts, so the next build is a clean
  one (under a minute on 8 CPUs).
