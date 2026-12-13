# AGENTS.md

Guidance for AI coding agents working in this repository. For user-facing
docs, see [README.md](README.md) and [docs/](docs/README.md).

## Project

rogg is a routing stack in Rust: a Cargo workspace (`Cargo.toml`) with these
crates:

- `rogg` - the routing library and the daemon binaries. One module and
  cargo feature per protocol. Users import this crate.
  - `src/bgp` - BGP (`rogg::bgp`). `mod.rs` re-exports the `Server` handle,
    configs and route types for library users.
    - `wire` - wire format: OPEN/UPDATE/NOTIFICATION/ROUTE-REFRESH codecs,
      communities, multiprotocol, BGP-LS.
    - `peer` - per-peer FSM, one file per state (`state_*.rs`).
    - `table` - BGP's route tables: Adj-RIB-In / Loc-RIB / Adj-RIB-Out,
      path IDs (ADD-PATH), stale paths (graceful restart / LLGR).
    - `server` - the server loop, config application, route propagation,
      management ops. `server/handle.rs` is the `Server` handle.
    - `policy`, `rpki` (RTR), `bmp`, `grpc`.
  - Shared by all protocols:
    - `src/conf` - the `rogg.conf` config language: parser and BGP config
      model.
    - `src/net` - `IpNetwork`, the prefix trie (`prefix`) and per-OS
      socket code (`linux.rs` / `bsd.rs`).
    - `src/telemetry` - metric sinks (CloudWatch EMF, JSON, Prometheus).
  - `src/bin/rogg-bgpd.rs` - the BGP daemon.
  - `tests/` - integration tests, one file per area, prefixed by protocol
    (`bgp_*.rs`). They run in-process servers and talk BGP to them. Shared
    helpers are in `tests/utils`.
  - `examples/` - library examples, built by `make lint`.
- `ggsh` - the "gg shell" CLI that talks to `rogg-bgpd` over gRPC. `tests/`
  spawn a real `rogg-bgpd` subprocess.
- `proto/bgp.proto` - the gRPC API, compiled by `rogg/build.rs`.
- `docker/` - Dockerfile and compose file.
- `systests/` - shell system tests against release binaries (`linux.sh`
  needs root).
- `loadtests/` - load tests against a release `rogg-bgpd` (excluded from
  `make test`).
- `script/` - protoc setup, cross builds, license headers, FreeBSD setup and tests.

`rogg-bgpd` takes `--config rogg.conf` (brace-delimited). Routing config has
no CLI flags. `ggsh` is the operator shell, e.g. `ggsh show bgp summary`.

## Direction

- rogg is a routing stack made of several protocol daemons in one repo.
- BGP is the first daemon and the current focus.
- More daemons will follow, e.g. a RIB manager, OSPF and BFD.
- `rogg::conf`, `rogg::net`, `rogg::telemetry`, `ggsh` and `proto/` are
  shared by all daemons.
- Each protocol is a module of the `rogg` crate (`rogg::bgp`, later
  `rogg::ospf`) and a daemon binary named `rogg-<protocol>d` (`rogg-bgpd`,
  later `rogg-ospfd`). There is no crate per protocol.
- One release tarball and one Docker image (`roggnetwork/rogg`) carry all
  daemons. Once there is a second protocol, the image's entrypoint starts
  the daemons for the `service` blocks in `rogg.conf`.

## Docs

- [docs/content/architecture.md](docs/content/architecture.md) - BGP internals: server and
  peer tasks, FSM, collisions, RIB and ADD-PATH, BMP, telemetry.
- [docs/content/testing.md](docs/content/testing.md) - how to write tests, test helpers,
  `FakePeer`.
- [docs/content/contributing.md](docs/content/contributing.md) - dev setup, building and
  testing, macOS via a Lima VM.
- User docs: [docs/content/configuration.md](docs/content/configuration.md),
  [docs/content/policy.md](docs/content/policy.md), [docs/content/cli-reference.md](docs/content/cli-reference.md),
  [docs/content/metrics.md](docs/content/metrics.md), [docs/content/library.md](docs/content/library.md).

Read the relevant one before changing that area. Update it when you change
behavior it describes. In `docs/`, write what a human would write: short,
plain, and without every detail. Readers care about behavior, not code:
don't name source files, functions or types, and don't describe how the
code works or what a file contains. Pointing at examples and test helpers
is fine.

## Commands

You need `protoc` >= 3.15. `make setup` installs it if it's missing. `make test`
runs tests with `cargo-nextest` and installs it if it's missing.

```bash
make                # setup + cargo build --release
make lint           # clippy, warnings are errors
make test           # lint, all workspace tests with nextest, then systest and systest-ggsh
make ci             # make test + systest-linux (needs sudo), same as CI
make test-freebsd   # CI's FreeBSD tests in the Lima VM "freebsd"
make fmt            # cargo fmt
make systest        # basic system tests (also systest-ggsh, systest-linux)
make loadtest       # load tests, release build, single-threaded
make build version=v0.6.3-dev platform=linux/arm64   # cross build into release/<version>/
make docs            # preview docs/ at localhost:1313 (needs hugo, go)
make docs-deploy     # publish docs.roggnetwork.com from the latest release (ref=master to test)
```

To run a subset of tests, run `cargo test` directly:

```bash
cargo test -p rogg --test bgp_collision
cargo test -p rogg --lib bgp::table::
cargo test -p ggsh --test bgp      # needs target/debug/rogg-bgpd: cargo build --bin rogg-bgpd --bin ggsh
```

ggsh tests find the binaries via `ROGG_BGPD_BIN` / `GGSH_BIN`, or fall back to
`{debug,release}` in the target dir the test was built into (so
`CARGO_TARGET_DIR` works). If you change the daemon, rebuild it before you run
ggsh tests, or they test a stale binary.

`script/test-repeat.sh [runs]` runs the suite repeatedly to find flaky tests.

`make test` takes minutes. During development, run the tests you need
directly. Before you push, run `make ci` on the exact commit you push,
including after a rebase.

`make lint` and `make ci` must pass on Linux. On macOS, run them in a
Linux VM, see [docs/content/contributing.md](docs/content/contributing.md). On a macOS
host, clippy fails on dead code in the Linux/BSD-only paths in `src/net`, and
the socket tests need Linux.

## Coding rules

- Never use `expect` or `unwrap` in production code. The daemon must not
  crash. (Tests are fine.)
- Put imports at the top of the file, not inline, and don't use fully
  qualified paths instead of imports. Imports used only by tests go at the
  top of the test module.
- No single-letter variable names like `s = server()`.
- Keep comments short and to the point. No divider comments
  (`// -------`), no long explanations. Don't quote RFC paragraphs. Cite them,
  e.g. `RFC 4271 Section 9.1.2`.
- Say what a thing is, don't overexplain or justify it. Leave out where it
  comes from, which fn sets it, when to call it, and what the code already
  shows. Write `/// Resolved import policies.`
- Don't refer to rogg in the third person in comments (`rogg sends ...`).
  Write `we send ...`.
- Use plain ASCII in comments and docs: write `Section`, not `§`, and `->`,
  not unicode arrows.

## Conventions

- Run `make fmt`, and make sure `make lint` passes
  (`-D warnings`).
- New `.rs` files start with the Apache 2.0 license header used in existing
  files, with the **current year**: `Copyright <year> rogg Authors`.
  `script/license.sh` adds it to files that are missing it. Older files say
  `bgpgg Authors`. Leave those as they are.
- Commit messages are a short imperative sentence with no prefix, e.g.
  `Fix attr extended length for route propagation`. PRs are squash-merged
  into one commit (GitHub appends `(#NN)`).
- Keep PR descriptions simple: one or two sentences on what changed and why.
  Add bullets only for things a reviewer can't see in the diff. Don't list
  every change, restate the code, or explain how you tested unless it was
  unusual.
- Add or update tests alongside behavior changes. Protocol behavior gets an
  integration test in `rogg/tests`. ggsh commands get one in `ggsh/tests`.
- Don't bump versions by hand. The Release workflow sets the version in
  `Cargo.toml`, commits `Release vX.Y.Z`, and tags. Nightlies are cut
  automatically.

## Testing rules

- Always write tests. Keep them simple and table-driven. Don't split a test
  into many functions unless you need to.
- Fold a new case into an existing test when it fits cleanly, e.g. a table
  row or a few lines. If it doesn't, add a new test.
- Don't use `sleep()` to wait for something. Use `poll_until()` to wait for a
  condition, or `poll_while()` to check that one stays true.
- Use `FakePeer` when you need exact control over the FSM or want to send
  malformed messages.

See [docs/content/testing.md](docs/content/testing.md) for the helpers.

## Gotchas

- **Cross-platform**: CI runs the tests on Linux and on FreeBSD (in a slow
  QEMU VM, `NEXTEST_TEST_THREADS=2`). Put OS-specific socket code behind
  `src/net/{linux,bsd}.rs` and `cfg(target_os)`. Don't assume Linux-only
  APIs. Tests with timing assumptions must be generous, or they flake on BSD.
  When you change socket code, run `make test-freebsd` before you push.
- **Wire encoding**: for bugs in what we send (e.g. attribute lengths,
  capabilities), the fix is on the encode/transmit path. Peers will reset the
  session with a NOTIFICATION on malformed bytes. Cover both encode and decode
  with tests, and check RFC limits (e.g. use the extended-length flag when an
  attribute is over 255 bytes).
- **Proto changes**: edit `proto/bgp.proto`. The Rust code is generated at
  build time. Large `oneof` variants are boxed in `rogg/build.rs`. Add new
  ones there if clippy complains about large enum variants.
- **Release binaries** are built with `cross` (musl, static) for Linux
  x86_64/aarch64/armv7/i686 and FreeBSD. See `Cross.toml` and
  `script/build.sh`.
