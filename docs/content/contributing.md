---
title: Contributing
weight: 11
---

How to set up a dev environment, build and test rogg. Coding rules, commit
messages and PR conventions are in [AGENTS.md](../../AGENTS.md). They apply to
humans too.

## Where to run things

CI lints and tests on Linux, and runs the tests on FreeBSD. Do the same
before you push:

- **Linux**: run everything natively, see below.
- **macOS**: edit, run git and `cargo fmt` on the Mac. Lint and test in a
  Linux VM ([macOS](#macos)). Integration tests bind `127.0.0.2` and up,
  which macOS doesn't allow, and clippy reports dead code in the Linux and
  FreeBSD only socket code.
- **FreeBSD**: CI's FreeBSD job catches socket code that only works on
  Linux. Run it locally with `make test-freebsd` ([FreeBSD](#freebsd)),
  at least when you change socket code.

## Setup

On Linux, install a C toolchain, `pkg-config`, OpenSSL headers, `unzip`,
`curl` and [rustup](https://rustup.rs). On Ubuntu:

```bash
sudo apt-get install -y build-essential pkg-config libssl-dev unzip curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
```

Then, in your checkout:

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

Use a Linux VM with [Lima](https://lima-vm.io). Create an Ubuntu VM named
`rogg` with your home directory mounted writable, so the VM sees your
checkout at the same path:

```bash
brew install lima
limactl start --name=rogg --cpus=8 --memory=16 --mount-writable template:ubuntu
```

Install the toolchain in the VM, as in [Setup](#setup):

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
limactl shell --workdir "$PWD" rogg make lint
limactl shell --workdir "$PWD" rogg make ci
limactl shell --workdir "$PWD" rogg cargo test -p rogg --test bgp_collision
```

The VM may be stopped after a reboot. Start it with `limactl start rogg`.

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

## FreeBSD

`make test-freebsd` runs CI's FreeBSD job (all tests and the system tests)
in a Lima VM named `freebsd`. It copies your checkout into the VM, sets the
VM up the first time, and runs the tests as root, which TCP-MD5 needs.
Create the VM once:

```bash
limactl start --name=freebsd --cpus=8 --memory=12 template:freebsd
make test-freebsd
```

The first run installs Rust and cargo-nextest and builds everything, which
takes a while. Later runs only rebuild what changed. Each checkout gets its
own copy in the VM. Pass another VM name with
`./script/test-freebsd-lima.sh <vm>`.

Notes:

- On Apple Silicon the VM is arm64. rustup has no arm64 FreeBSD toolchain,
  so the VM uses FreeBSD's `rust-nightly` package instead of the pinned
  version. It's close to the pin, but a build error that CI doesn't have
  can come from the different compiler.
- Lima downloads the image from FreeBSD's archive mirror, which can be very
  slow. To use the main mirror, pass the image to `limactl start`:
  `--set '.images=[{"location":"https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/aarch64/Latest/FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-zfs.raw.xz","arch":"aarch64"}]'`.

On a FreeBSD machine, run the same steps as root from your checkout:

```bash
./script/setup-freebsd.sh   # packages, Rust, loopback aliases, TCP-MD5
./script/test-freebsd.sh
```

Run `setup-freebsd.sh` again after a reboot: the loopback aliases and
sysctls don't persist.
