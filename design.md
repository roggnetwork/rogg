# Config rework design

Design for the config rework epic. It lands on the `epic/config` branch one
PR at a time. Remove this file when the epic merges into master, and move
anything that should last into `docs/content/architecture.md`.

`docs/` already describes the end state for users.

## Problem

- Two writers. A person edits `rogg.conf`, and the daemon regenerates it on
  save, which drops `#` comments.
- Configure mode takes an exclusive flock on `rogg.conf.lock` and stores a
  session UUID in it. Commit, save, rollback and about 12 handlers check
  it. ggsh must run on the same host as the file.
- Imperative calls (`add_peer`, `disable_peer`, `add_policy`, ...) change
  only memory until `SaveConfig`. The running config and the file drift,
  and a restart drops changes.
- Commit applies first and writes the file after. If the write fails, the
  runtime and the file disagree. Applying also stops halfway on the first
  error.

## Decisions

- Config changes only through the API: the Rust handle, gRPC and ggsh.
- The daemon is the only writer of `rogg.conf`. Nobody edits it while the
  daemon runs.
- Changes made through the API are saved to `rogg.conf`, so they survive a
  restart. Rejected: keeping them only in memory and having the caller
  replay them after a restart, like GoBGP.
- Plain text in the `rogg.conf` language, kept as written.
  Rejected: SQLite. Policy as tables is too complex, and plain text is
  better for people and AI.
- The order of lines, `#` comments and blank lines are kept.
- One `/etc/rogg/rogg.conf` for all daemons (`--config` overrides). Each
  daemon replaces only its own `service` block, found by brace matching.
  The rest of the file stays byte for byte.
- The config hash covers only the daemon's own block, so another
  daemon's write doesn't conflict.
- Each daemon serves gRPC only on a Unix socket,
  `/run/rogg/rogg-<protocol>d.sock` as root, else
  `$XDG_RUNTIME_DIR/rogg/` or `/tmp/rogg-<uid>/` (`--grpc-socket` overrides).
  ggsh tries the user's socket, then the root one, so it needs no
  discovery. File permissions decide who can use it. Remote clients
  forward the socket over SSH. Rejected: the discovery file
  `/run/rogg/rogg-bgpd.json`, and gRPC over TCP (`grpc-listen-addr`),
  which has no authentication.
- `asn`, `router-id` and `listen-addr` don't change at runtime: they
  affect every session. The operator stops the daemon, edits the file and
  starts it.
- Routes are added and removed in batches, with one write per batch:
  `AddRouteStream`, a new `RemoveRouteStream`, and `add_routes` and
  `remove_routes` on the Rust handle. A single `AddRoute` is a batch of
  one.

## Model

What's saved is what the router was told: peers, policies, sets, BMP, RPKI
and announced routes. What it learned (RIBs, sessions) isn't saved. As a
library, BGP keeps config in memory unless it's given a config file.

Every config change, one call or a whole document, runs as one management
op on the server loop:

1. Check: parse, validate everything, resolve references (sets, policies)
   and plan the effects (peer add, remove, reset). Report all errors at
   once. Nothing has changed yet.
2. Write: tmp file, fsync, rename. Keep the old file as `rogg.conf.prev`.
3. Apply in memory. A valid config is never rejected here. Runtime
   failures, such as BMP and RPKI connects or a listener bind, are logged
   as state, not reported as config errors.

A crash at any point leaves the file and the restarted daemon agreeing.

There are two ways to change config:

- Single calls: `add_peer`, `remove_peer`, `add_policy`, ... Each one is
  saved.
- `ApplyConfig(text, expected_hash)` replaces the whole block. It's rejected
  (gRPC ABORTED) unless the running config still has `expected_hash`.
  `GetConfig` returns the text and its hash. Both stream 64 KiB chunks,
  with no size cap.

A peer change resets the session only for fields that need it.
`admin-down`, `graceful-shutdown` and policy assignment apply to the live
session.

### ggsh configure

- `configure` fetches the config with `GetConfig`. There is no lock.
- `set` and `delete` edit a local copy. ggsh keeps the commands typed.
- `commit` calls `ApplyConfig`. On a conflict ggsh fetches the new config,
  replays the commands on it, shows the diff and asks to commit again.
- `exit` without commit discards the copy.
- ggsh never touches the file, so it works remotely.

### Comments and order

The AST keeps the order of the lines and their comments, and the writer
prints them that way.

### Removed

`SaveConfig`, `CommitConfig`, `GetRunningConfig`, `RollbackConfig`,
`ListConfigSnapshots`, session UUIDs, the `rogg.conf.lock` session lock,
snapshot rotation (`rogg.N.conf`), `ggsh show config history`,
`ggsh --config`, the discovery file `rogg-bgpd.json` (`StatusFile`),
`--runtime-dir` and `grpc-listen-addr`. Undo is `rogg.conf.prev` or `ApplyConfig`.

## Plan

One PR per step into `epic/config`.

1. Commit checks, writes, then applies. Also rebuilds the policy context,
   so policy and set edits take effect.
2. Apply can't fail. Live peer changes keep the session.
3. Every config call saves. Remove `SaveConfig`.
4. Versioned `GetConfig` and `ApplyConfig` replace the locks and
   snapshots. The daemon splices only its own block.
5. Keep `#` comments.
6. gRPC only on a Unix socket. Remove the discovery file, `--runtime-dir`
   and `grpc-listen-addr`.
7. Save routes: `originate` with path attributes, and BGP-LS routes.
   Batch calls write once per batch. Syntax still open.

Every write holds a short flock on `rogg.conf.lock` (empty, no UUID)
around read, splice, write and rename, with a 5 s timeout, so daemons
sharing the file don't lose each other's writes. With a second daemon,
ggsh configure across daemons does one `ApplyConfig` per daemon, in order.
It's not atomic across daemons.

Later, only if needed: commit-confirmed, git history of the config,
create-or-update calls that report what changed.
