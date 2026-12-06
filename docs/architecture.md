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
