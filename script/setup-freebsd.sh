#!/usr/bin/env sh
# Setup FreeBSD for running tests.
# Run as root before running tests.
set -e

# rsync copies the checkout into a Lima VM.
pkg install -y bash protobuf curl gmake sudo rsync

NEXTEST_VERSION=0.9.152
if [ "$(uname -m)" = amd64 ]; then
    # Install Rust with rustup so the version comes from rust-toolchain.toml
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
    (cd "$(dirname "$0")/.." && "$HOME/.cargo/bin/rustup" toolchain install)

    # cargo-nextest has no FreeBSD package; use the release binary.
    NEXTEST_SHA256=0b2bcb3ad7887140e6ca7a42a0277c14eaa2931aad080b5ca3796ce917c346df
    NEXTEST_TAR=/tmp/cargo-nextest.tar.gz
    curl --proto '=https' --tlsv1.2 -sSfL -o "$NEXTEST_TAR" \
        "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$NEXTEST_VERSION/cargo-nextest-$NEXTEST_VERSION-x86_64-unknown-freebsd.tar.gz"
    [ "$(sha256 -q "$NEXTEST_TAR")" = "$NEXTEST_SHA256" ]
    tar xzf "$NEXTEST_TAR" -C "$HOME/.cargo/bin"
elif [ ! -x "$HOME/.cargo/bin/cargo-nextest" ]; then
    # rustup has no arm64 FreeBSD toolchain, and nextest has no arm64
    # FreeBSD binary. rust-nightly is the closest package to the pinned
    # version. nextest's usdt feature doesn't build on arm64.
    pkg install -y rust-nightly
    cargo install cargo-nextest --version "$NEXTEST_VERSION" --locked --no-default-features
fi

# Loopback aliases for tests (FreeBSD requires explicit aliases unlike Linux)
jot 19 2 | xargs -I{} ifconfig lo0 alias 127.0.0.{}

# TCP-MD5 support (modules may already be loaded)
kldload ipsec 2>/dev/null || true
kldload tcpmd5 2>/dev/null || true

# FreeBSD defaults to v6only=1, which prevents an IPv6 socket bound to ::
# from accepting IPv4 connections. Tests bind to :: and expect to accept
# IPv4 peers via v4-mapped addresses (e.g. ::ffff:127.0.0.1), so disable it.
sysctl net.inet6.ip6.v6only=0

# Clear any stale security associations
setkey -F
