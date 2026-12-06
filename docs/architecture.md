# bgpgg architecture

Internals of the bgpgg crate (`bgpgg/src/`). For the workspace layout, see
[AGENTS.md](../AGENTS.md).

Struct and enum names below are real. For their fields, read the code: it
changes faster than this document.

## Server and peer tasks

```
                         +-----------+
                         |  Server   |  peers: HashMap<IpAddr, PeerInfo>
                         +-----------+
               AddPeer      |     |      incoming TCP
                  v         |     |         v
             spawn peer ----+     +---- PeerOp::TcpConnectionAccepted
                  \                     /
                   v                   v
                  +----------------------+
                  |  Peer task (forever) |
                  +----------------------+
                   |         |          |
                 Idle     Connect    OpenSent / OpenConfirm / Established
                          Active
```

- There is one task per peer (`Peer`, `peer/mod.rs`). It runs forever and
  survives connection failures. It owns every TCP connection for that peer.
- The server (`server/mod.rs`) owns the peer map. It spawns a peer task for
  each configured peer (at startup, on `AddPeer`, and on config reload).
- The server never handles a collision itself. When it accepts a connection
  (`accept_incoming_connection`), it forwards it to the peer task with
  `PeerOp::TcpConnectionAccepted`.
- Server and peer tasks talk over channels:
  - `PeerOp` (`peer/mod.rs`), server -> peer: send UPDATE or ROUTE-REFRESH,
    start, stop, shutdown, statistics queries, accepted connections.
  - `ServerOp` (`server/ops.rs`), peer -> server: state changes, handshake
    done, received routes (`PeerUpdate`), disconnects, route refresh,
    graceful restart / LLGR timers.
  - `MgmtOp` (`server/ops_mgmt.rs`), gRPC -> server: management requests.
- `PeerInfo` (`server/mod.rs`) is the server's view of a peer: admin state,
  import/export policies, Adj-RIB-In, Adj-RIB-Out, and the session state the
  task last reported (`ConnectionState`).
- `SessionType` (`Ebgp` / `Ibgp`) is set after OPEN by comparing ASNs. It
  changes attribute handling (LOCAL_PREF, NEXT_HOP, AS_PATH prepend).
- `PeerCapabilities` holds what was negotiated in OPEN: multiprotocol, route
  refresh (and enhanced), 4-byte ASN, graceful restart, ADD-PATH, LLGR,
  extended next hop (RFC 8950).
- Export NEXT_HOP (`build_export_next_hop` in `peer/outgoing.rs`): eBGP and
  next-hop-self use the session's local address, iBGP and route server
  clients keep the path's next hop. A next hop that doesn't fit the route's
  family is not sent: an IPv4 route takes an IPv6 next hop only if the peer
  negotiated extended next hop, and then goes in MP_REACH_NLRI.

### Message flow

```
Server                              Peer task
   |-- PeerOp::ManualStart ----------->|
   |                                   |-- TCP connect, send OPEN -->
   |<-- ServerOp::PeerStateChanged ----|
   |                                   |<-- receive OPEN (collision check)
   |<-- ServerOp::PeerHandshakeComplete|
   |<-- ServerOp::PeerConnectionInfo --|   (for BMP)
   |                                   |<-- receive KEEPALIVE
   |<-- ServerOp::PeerStateChanged ----|   (Established)
   |-- PeerOp::SendUpdate ------------>|-- send UPDATE -->
   |<-- ServerOp::PeerUpdate ----------|<-- receive UPDATE
   |-- PeerOp::Shutdown -------------->|-- send NOTIFICATION -->
   |<-- ServerOp::PeerDisconnected ----|
```

The peer task batches received routes (`pending_routes`) and sends them to
the server in one `PeerUpdate`. One batch can hold routes from several
UPDATE messages, so `handle_peer_update` validates each attribute set
(`Arc<PathAttrs>`, one per UPDATE) separately (`withdraw_invalid_routes`),
not the batch as a whole.

## FSM

```
    Idle --(ManualStart / AutomaticStart)--> Connect
    Connect --(dial fails)--> Active --(ConnectRetry expires)--> Connect
    Connect / Active --(TCP up)--> OpenSent
    OpenSent --(receive OPEN)--> OpenConfirm
    OpenConfirm --(receive KEEPALIVE)--> Established
```

- Session teardown (hold timer, NOTIFICATION, TCP loss) goes to Idle. The
  task reconnects after the idle hold time.
- A failed dial goes to Active, not Idle. The task keeps waiting for the
  peer's dial and redials on ConnectRetry. This differs from RFC 4271.
- States live in `peer/state_*.rs`. Transitions are in `peer/fsm.rs`.

### Damping (RFC 4271 8.1.1)

With `damp_peer_oscillations`, the idle hold time grows on each consecutive
down: `base * 2^count`, with the exponent capped at 6 and the result capped
at 120s (`MAX_IDLE_HOLD_TIME`). Downs caused by collision resolution don't
count. See `get_idle_hold_time` in `peer/mod.rs`.

### Passive mode

With `passive_mode`, the peer never dials. It waits for the remote peer to
connect.

## Connection collision (RFC 4271 6.8)

The peer task resolves collisions itself. State in `Peer`:

- `conn` - the primary connection
- `conn_dialed` - true if we dialed `conn`
- `conn_pending` - an accepted connection held during a collision

All inbound-connection policy is one match in `on_conn_accepted`
(`peer/states.rs`):

- Idle, auto-restart armed (idle hold set, not manually stopped): accept and
  restart now, instead of making the peer wait out our idle hold.
- Idle otherwise (admin down, manual stop): refuse (RFC 4271 8.2.2).
- Connect / Active with no connection: adopt it.
- Connect / Active / OpenSent, `conn` was dialed, nothing held yet: hold it
  as `conn_pending`.
- Any other case up to OpenConfirm: drop it.
- Established with graceful restart negotiated: adopt it and drop the old
  session without NOTIFICATION, so routes stay (RFC 4724). Without GR:
  reject with CEASE (Connection Rejected).

Resolution:

1. The peer's first OPEN, on either connection, decides. The remote BGP ID is
   the same on both. `local_wins_collision` (`peer/messages.rs`): higher BGP
   ID wins. On a tie, higher ASN wins (RFC 6286).
2. If we win, drop `conn_pending`. If we lose, send CEASE (Connection
   Collision Resolution) on the dialed connection and promote `conn_pending`.
3. If the dialed connection dies while a candidate is held, the candidate is
   promoted (`promote_pending_after_conn_loss`).

## RIB and ADD-PATH (RFC 7911)

- `Path` (`rib/path.rs`) carries `local_path_id` (ours, for sending),
  `remote_path_id` (from the peer), shared attributes (`Arc<PathAttrs>`), a
  stale flag (graceful restart) and the RPKI state.
- Path IDs come from `BitmapPathIdAllocator`.
- Best path: `Path::best_path_cmp` (`rib/path.rs`).
- Each peer has its own `AdjRibOut` (`rib/rib_out.rs`), keyed by family,
  prefix and path ID. It records what was sent, so withdrawals are correct
  when paths change.
- `propagate_routes` (`server/propagate.rs`) takes a `RouteDelta`. Peers
  without ADD-PATH get best-path changes only. ADD-PATH peers get every
  changed path. This includes the peer that caused the change; split horizon
  is applied per path on export.
- ADD-PATH is negotiated in OPEN (capability 69). When it is on, each NLRI
  has a 4-byte path ID. `MessageFormat.add_path` holds the families
  that use it.
- Config: `add-path-send all` in a peer's `family` block. `add-path-receive`
  is only settable over gRPC (`AddPeer` / `UpdatePeer`).

## UPDATE error handling (RFC 7606)

Malformed attributes don't reset the session. Each error is classified as
`PathAttrError` (`bgp/msg_update_types.rs`):

- `TreatAsWithdraw` - for ORIGIN, AS_PATH, NEXT_HOP and similar. The whole
  UPDATE becomes withdrawals.
- `Discard` - for most optional attributes. Drop the attribute, keep the
  route.

LOCAL_PREF from an eBGP peer is ignored. A malformed LOCAL_PREF is
treat-as-withdraw.

## BMP (RFC 7854)

bgpgg is a BMP client: it connects to external collectors (default port
11019).

```
Peer task --ServerOp--> Server --Arc<BmpOp> (broadcast)--> BMP task per collector
```

- The server keeps `bmp_tasks` and calls `broadcast_bmp` on BGP events.
  `BmpOp` is `PeerUp`, `PeerDown` or `RouteMonitoring`.
- Each BMP task (`bmp/task.rs`) turns `BmpOp` into BMP messages, sends
  Initiation on start and Termination on shutdown, and sends Statistics
  Reports if configured.
- Writes are batched: up to 100 messages or 100ms (`MAX_BATCH_SIZE`,
  `MAX_BATCH_TIME`), serialized into one `write_all()`.
- `BmpDestination::TcpClient` reconnects with backoff: 1s, 2s, 4s, up to 30s.
- When a collector is added on a running daemon, it gets PeerUp for each
  established peer, then each peer's Adj-RIB-In as Route Monitoring
  (`server/ops_mgmt.rs`).

Config:

```
service bgp {
  bmp-server 127.0.0.1:11019 {
    statistics-timeout 60   # seconds; omit to disable
  }
}
```

## Telemetry

The `telemetry` crate has a free function, `telemetry::metric(...)`. Sinks
render each call:

- `JsonSink` - JSON lines
- `EmfSink` - CloudWatch Embedded Metric Format
- no `telemetry` block in config - each call is a no-op (one atomic load)

`BgpServer` owns a `Telemetry` handle. `bgpggd` builds its runtime with
`telemetry::bound_runtime(handle)`, which binds the handle to every worker
thread and to the `block_on` thread (where the server loop runs). On an
unbound thread, `metric()` is a no-op. Each test server binds its own
handle, and `TestServer.metrics` captures what it emits.

Config maps to a sink in `build_telemetry_sink` (`server/config.rs`). Hot
reload swaps it with `telemetry::set_sink`.

### Metric names are a public contract

Dashboards and alarms depend on metric names and dimensions, so a rename is a
breaking change.

- All names are constants in `bgpgg/src/metrics.rs`. Emit with the constant,
  never a string literal. Tests assert on the raw strings on purpose.
- Every metric has a `RouterId` dimension.
- Names are PascalCase and end in their unit (`Count`, `Seconds`,
  `Milliseconds`, `Bytes`). Cumulative counters end in `Total`.
- Event metrics are emitted where the event happens. Current-state gauges and
  the message counters are emitted on the server's 60s timer.

### Prometheus

`telemetry { prometheus { listen 127.0.0.1:9273 } }` enables a pull
endpoint. `prometheus {}` defaults to `127.0.0.1:9273`. It is
unauthenticated, so keep it on loopback unless the network is trusted.

- The renderer and HTTP listener live in `telemetry/src/prometheus.rs`.
- bgpgg's side (`bgpgg/src/server/prometheus.rs`) gets a snapshot with
  `ServerOp::GetMetricsSnapshot` and peer counters with
  `collect_peer_statistics`.
- Names come from `metrics::prometheus_name`: snake_case with a `bgpgg_`
  prefix (`PeerCount` -> `bgpgg_peer_count`). Dimensions become snake_case
  labels.
- Hot reload restarts the listener when the address changes
  (`reconfigure_prometheus`).

## Library API (planned)

Goal: rogg is programmable. A Rust program imports rogg, runs the protocols
it needs (BGP now, OSPF, BFD and others later) in its own process, and drives
them with typed calls and events. It doesn't need the daemons or gRPC. This
section is the design. Most of it is not built yet. It covers the whole
workspace, not only bgpgg.

The user's program is the router. rogg gives it parts (a protocol, a RIB) and
the program wires them together. There is no central object that owns them.

```rust
// BGP alone, no RIB.
let bgp = rogg::bgp::Server::start(bgp_config).await?;
bgp.add_peer(peer_config).await?;
bgp.announce(route).await?;

let mut events = bgp.subscribe();
while let Ok(event) = events.recv().await {
    match event {
        bgp::Event::PeerUp { .. } => {}
        bgp::Event::BestPathChanged { .. } => {}
        _ => {}
    }
}
bgp.shutdown().await;

// Protocols that share a RIB, wired by the program.
let rib = rogg::rib::Rib::start(rib_config).await?;
let bgp = rogg::bgp::Server::start(bgp_config).with_rib(rib.client()).await?;
let ospf = rogg::ospf::Ospf::start(ospf_config).with_rib(rib.client()).await?;
```

Use cases this has to serve, most need only one part:

- route server or route injector: BGP only
- BGP/BMP collector or looking glass: BGP only, no RIB
- controller that peers with BGP and computes paths itself
- test harness with many BGP speakers in one process
- full router: several protocols, a RIB, a FIB

### Today

`bgpggd` is already a thin wrapper: it builds a `BgpServer`, runs
`server.run()` and serves `BgpGrpcService` on `server.mgmt_tx`. Tests run
servers in-process the same way. The engine embeds. What's missing is an API:

- `BgpServer::from_config` builds a server from a `BgpConfig` value with no
  file: commit applies in memory, save and rollback fail. `BgpServer::new`
  reads `rogg.conf` and persists to it. (Step 1, done.)
- `bgpgg::Server::start(config)` (or `BgpServer::start`) binds, spawns the
  server on the caller's runtime and returns a handle. `Server::shutdown`,
  or dropping the last handle, sends Cease to peers and stops the tasks.
  `bgpggd` does this on SIGTERM/SIGINT. `run()` still exists for callers
  that drive the future.
- `bgpgg::Server` (`server/handle.rs`, from `BgpServer::handle`) has one
  async method per management op. `BgpGrpcService` wraps it and only
  converts proto types. `MgmtOp` is internal. Handlers return
  `bgpgg::Error`, and `From<Error> for Status` picks the gRPC code. (Step 2.)
- There are no events (step 4). A program that reacts to peer or route
  changes has to poll `peers()` / `routes()`.
- Policy is config only. There is no Rust hook.
- Telemetry is bound per thread (`telemetry::bound_runtime`). On a caller's
  own runtime, `metric()` is a no-op.
- Shared types live in bgpgg: `IpNetwork` is in `bgpgg/src/net`. Another
  protocol can't use them without depending on BGP.
- Every module is `pub`, so internals and API look the same to a user.
- `conf` is already multi-protocol: `Root` holds a list of `Service` blocks,
  and writeback keeps the blocks of other daemons.

### Parts

```
             Rust program                  bgpggd / ospfd / ribd
         (wires parts itself)            (each wraps one part, gRPC)
          |        |        |                      |
          v        v        v                      v
   bgp::Server ospf::Server rib::Rib  <---  same handles
          |        |        |
      BGP task OSPF task  RIB task
          \________|________/
          RibClient (optional)
```

- **Every protocol has the same shape.** A crate per protocol (`bgpgg`,
  later `ospf`, `bfd`, ...) exposes:
  - `start(config) -> Handle`: spawns the protocol on the caller's tokio
    runtime. Returns once sockets are bound.
  - a cloneable `Handle`: one async method per operation, typed errors,
    `subscribe()` for that protocol's `Event`s, `shutdown()`.
  - a gRPC service that wraps the `Handle` and only converts proto <-> Rust
    types. The Rust API can't fall behind gRPC.
  - its own internal op enum (`MgmtOp` for BGP), which is not public.
- **A shared `Protocol` trait** covers what every protocol has in common:
  name, start from its `conf` service block, apply a new config (hot
  reload), shutdown. Code that manages protocols generically (the daemons,
  the `rogg.conf` helper below) uses it. Protocol-specific calls stay on the
  protocol's own `Handle`.
- **Each part stands alone.** BGP runs without a RIB and keeps its own
  Loc-RIB as it does today. Nothing requires another part to be running.
- **The RIB is a part you can attach.** Protocols never talk to each other
  directly. With a RIB attached, a protocol pushes its best routes through a
  `RibClient`. The RIB picks across protocols (admin distance), publishes
  changes and programs the FIB if asked. Redistribution (OSPF -> BGP and
  back) is a RIB subscription plus policy. The program can inject routes with
  its own source and watch the RIB too.
- **Same boundary in one process or many.** `RibClient` is a trait with two
  implementations: in-process channels (library) and gRPC (`bgpggd` talks to
  `ribd`). Protocol code doesn't know which one it has. BFD works the same
  way: protocols register sessions through a client and get up/down events.
- **Events.** Each part publishes its own `Event` enum on a
  `tokio::sync::broadcast` channel: BGP peer state and Loc-RIB best-path
  changes, OSPF neighbors and SPF results, RIB best-route changes. The
  program subscribes to the parts it cares about. A slow subscriber gets
  `Lagged` and resyncs with a get call. It never blocks a protocol. Events
  are sent only when there are subscribers.
- **Config.** Each part starts from its typed config (`BgpConfig`, ...)
  built in code. The config path is optional. Without one,
  commit/save/rollback return an error.
- **Shared crates.** Types every protocol needs (`IpNetwork`, next hop,
  route source, admin distance, AFI) move out of bgpgg into a small shared
  crate. `conf`, `telemetry` and `proto/` are already shared.
- **`rogg` facade crate.** Re-exports the curated API: `rogg::bgp`,
  `rogg::rib`, later `rogg::ospf`. A cargo feature per part, so a BGP-only
  user doesn't compile OSPF. Internal modules move to `pub(crate)` over
  time.
- **No globals.** Several instances of any part in one process must work
  (tests already run many BGP servers). The library emits `tracing` events
  and never installs a subscriber. Telemetry is set per instance, not by
  thread binding.
- **Policy hooks (later).** A sync trait per protocol, called on import and
  export after config policies. It runs on the protocol task, so it must be
  fast and must not block. Open questions: ordering with config policies,
  and route refresh when hook logic changes. RIB redistribution gets the same
  kind of hook.

### gRPC on top of the handle

```
ggsh / remote --gRPC--> BgpGrpcService --+
                        (convert only)   |
                                         v
Rust program --------------------------> Server (handle) --MgmtOp--> server loop
```

| Layer | Owns |
|---|---|
| `Server` handle | the API, typed errors, semantic checks, streams, shutdown |
| `server/` | state and behavior, no proto imports |
| `grpc/convert.rs` | proto <-> Rust types, `Error -> Status` |
| `grpc/service.rs` | parse, call the handle, convert back |
| `grpc/client.rs` | remote client for ggsh and tests |

- An RPC is: convert the request, call the handle, convert the result. The
  oneshot/send/match boilerplate lives once, in the handle.
- Conversions are `TryFrom` / `From` impls. `impl From<Error> for Status`
  maps error kinds to status codes in one place.
- Streaming RPCs map over a stream the handle returns.
- Validation is split by who can get it wrong. gRPC checks wire format: a
  string parses as an IP, a required field is set, an enum is in range. The
  handle and server check meaning: next hop family, duplicate peer, missing
  policy, `PeerConfig::validate`. Library users get the second kind too.
- A shared `BgpApi` trait over `Server` and the remote `BgpClient` is possible
  later. Not now: async traits with streams are awkward, and nobody needs it
  yet.

### Extras

Conveniences on top of the parts. Not needed to use them.

- **Start from `rogg.conf`.** Parse the file, start each `Service` block's
  part, attach them to a RIB if one is configured. This is what a
  single-process "all daemons in one" binary would use.
- **Merged events.** One stream over several parts' events, for programs
  that want a single loop.

### Steps

All steps go in one PR, one commit per step, so each can be reviewed on its
own. BGP goes first, and the shared pieces get pulled out as it does, so the
second protocol only has to fill them in.

1. `BgpServer` starts from a `BgpConfig` value. Optional config path. Done.
2. `Server` handle with `start` and `shutdown`. Move `BgpGrpcService` onto
   it. One error type, `bgpgg::Error`, for `start` and every call. Done.
3. Easy to use from code: `add_peer(PeerConfig)` with the address only in the
   config, typed addresses in `BgpConfig` (`SocketAddr`, `IpAddr`),
   `BgpConfig::new(asn, router_id)` with defaults and builder setters. An
   example in `bgpgg/examples/` that CI builds.
4. BGP events: `Server::subscribe()` on a broadcast channel. Peer state
   changes, peer up/down with reason, best-path changes. Nothing is sent
   without subscribers. A lagged subscriber resyncs with a get call. The
   example waits for peer up instead of polling.
5. No per-thread globals: telemetry is set per instance, so metrics work on
   the caller's runtime. The library never installs a `tracing` subscriber.
6. Shared types crate. `Protocol` trait, implemented by BGP.
7. `rogg` facade crate: `rogg::bgp::{Server, Config, PeerConfig, Error,
   Event}`, so users import one crate. A cargo feature per part. Internal
   bgpgg modules become `pub(crate)`. The example moves here. User docs.
8. RIB part with `RibClient` (in-process first). BGP pushes Loc-RIB best
   paths to it when attached.
9. Rust policy hooks.
