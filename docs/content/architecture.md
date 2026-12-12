---
title: BGP Architecture
weight: 13
---

How the BGP daemon works inside. For the repository layout, see
[AGENTS.md](../../AGENTS.md).

## The big picture

The daemon is a set of tasks that talk over channels:

```
   ggsh / gRPC clients
          |
          v
   +-------------+        +-----------------+
   |   Server    |------->| BMP task        |  one per BMP collector
   |             |        +-----------------+
   | all RIBs,   |
   | peer list,  |<------>+-----------------+
   | policies    |        | Peer task       |  one per configured peer
   +-------------+        +-----------------+
                                 |
                              TCP to the peer
```

- **The server** owns everything that is shared: the RIBs, the list of
  peers, policies and config. It is one task, so nothing in it needs locks.
  It applies received routes, picks best paths and decides what each peer
  is sent.
- **A peer task** runs one BGP session: connecting, the OPEN handshake,
  keepalives, reading and writing messages. It runs as long as the peer is
  configured and reconnects after failures. It holds no routes.
- **A BMP task** streams events to one monitoring collector.
- **gRPC** requests (from `ggsh` or a program) become messages to the
  server.

A peer task sends the server what it received, and the server sends the
peer task what to send out. Received routes are batched, so one message to
the server can carry several UPDATEs.

## How a route flows

```
 UPDATE from peer A                                    UPDATE to peer B
        |                                                     ^
        v                                                     |
 +--------------+   checks,    +---------+   export     +---------------+
 | A's          |------------->| Loc-RIB |------------->| B's           |
 | Adj-RIB-In   |   import     |         |   policy     | Adj-RIB-Out   |
 +--------------+   policy     +---------+              +---------------+
  what A sent us                 every route,              what we sent B
                                 best path first
```

1. A route arrives from peer A and is stored as received in A's
   **Adj-RIB-In**.
2. It is checked: AS path loops, our own next hop, first AS, route
   reflector loops. A route that fails is treated as withdrawn.
3. A's **import policy** accepts, changes or rejects it.
4. Accepted routes go into the **Loc-RIB**. It holds every route from every
   peer plus our own, and keeps the best path first for each prefix.
5. When the best path for a prefix changes, each other peer's **export
   policy** decides what to send. B's **Adj-RIB-Out** records what was sent
   to B, so we know what to withdraw later.

The server holds all of these tables.

### Keeping Adj-RIB-In and Loc-RIB in step

Every path from a peer in the Loc-RIB also exists in that peer's
Adj-RIB-In. The Adj-RIB-In can hold more, such as routes the import policy
rejected.

The rule holds because a peer's routes change in exactly one place, and
that place always changes both tables together: the Adj-RIB-In first, then
the same paths in the Loc-RIB. This covers UPDATEs, sessions going down,
peers being removed, stale routes (below) and policy re-runs after RPKI
changes. The fuzz tests check the rule after every step.

Stale-route handling depends on it: it finds a peer's paths through its
Adj-RIB-In, so a Loc-RIB path missing there would never be removed.

### Address families

Each table keeps one map per address family: IPv4 unicast, IPv6 unicast
and BGP-LS. The Loc-RIB also keeps a prefix tree, so RPKI changes can find
every route covered by a prefix. Adding a family means adding one more map.

### Best path

Paths are ranked by the usual BGP rules (RFC 4271 Section 9.1.2.2). MED is
only compared between paths from the same neighbor AS, so paths are ranked
within each neighbor AS first, then merged.

### ADD-PATH (RFC 7911)

With ADD-PATH, a peer can send several paths for one prefix, each with a
path ID, and we can send several to it.

- Peers without ADD-PATH are sent only best-path changes.
- Peers with ADD-PATH are sent every path that changed.
- We give each path our own ID for sending. The peer's ID is kept so its
  withdrawals find the right path.
- Configure sending with `add-path-send all` in a peer's `family` block.
  Receiving can only be turned on over gRPC.

### Stale routes (GR, LLGR, route refresh)

Graceful restart (RFC 4724), long-lived graceful restart (RFC 9494) and
enhanced route refresh (RFC 7313) all work the same way: keep a peer's
routes while it sends them again, then remove the ones it didn't resend.

```
 1. mark    all of A's routes in a family are marked stale
 2. resend  A sends its routes again; each resent route is fresh
 3. sweep   routes still stale are removed
```

- **Graceful restart** marks when the session drops and sweeps when the
  peer sends End-of-RIB or the restart timer expires.
- **LLGR** keeps stale routes longer at low preference. When it starts,
  routes tagged NO_LLGR are dropped and the rest are tagged LLGR_STALE.
- **Route refresh** marks when the peer sends a BoRR and sweeps on EoRR or
  when the stale timer expires.

The stale mark is kept only in the peer's Adj-RIB-In. A sweep walks that
peer's routes and removes the same paths from the Loc-RIB. Its cost depends
on the size of the peer's table, not the whole Loc-RIB.

## Peer sessions

### States

```
 Idle --start--> Connect --dial fails--> Active --retry--> Connect
 Connect / Active --TCP up--> OpenSent --OPEN--> OpenConfirm --KEEPALIVE--> Established
```

- Any failure (hold timer, NOTIFICATION, TCP loss) goes back to Idle. The
  peer task reconnects after the idle hold time.
- A failed dial goes to Active, not Idle: we keep listening for the peer
  and redial on the retry timer. This differs from RFC 4271.
- With damping on, the idle hold time doubles on each consecutive failure,
  up to 120 seconds (RFC 4271 Section 8.1.1). Failures from collisions
  don't count.
- A passive peer never dials. It waits for the peer to connect.

### Collisions (RFC 4271 Section 6.8)

Both sides can dial at once, which gives two connections for one peer. The
peer task owns both and picks one:

- An incoming connection is handed to the peer task, never handled by the
  server.
- While our own dialed connection is still opening, an incoming one is held
  as a candidate.
- When the peer's first OPEN arrives, the side with the higher BGP ID wins
  (higher ASN on a tie, RFC 6286). The losing connection gets a CEASE.
- If the dialed connection dies first, the held one takes over.
- An incoming connection while Established replaces the old session if
  graceful restart was negotiated, so the routes are kept. Otherwise it is
  rejected.

## Errors in UPDATEs (RFC 7606)

A malformed attribute doesn't reset the session:

- Bad ORIGIN, AS_PATH, NEXT_HOP and similar: the routes in the UPDATE are
  treated as withdrawn.
- Most bad optional attributes: the attribute is dropped and the route
  kept.
- LOCAL_PREF from an eBGP peer is ignored.
- Routes for an address family that wasn't negotiated are dropped before
  they are parsed. An unknown AFI or SAFI code still resets the session.

## NEXT_HOP on export

- eBGP peers, and peers with `next-hop-self`, get our own address.
- iBGP peers and route server clients get the route's next hop unchanged.

Our own address comes from the session. For the other family, we use the
first address of that family on the session's interface, skipping loopback,
link-local and multicast addresses:

| | IPv4 session | IPv6 session |
|---|---|---|
| IPv4 routes | session address | first IPv4 address on the interface |
| IPv6 routes | first IPv6 address on the interface | session address |

- On an IPv6 session with extended next hop (RFC 8950), IPv4 routes get
  the IPv6 address.
- If we have no address in a route's family, eBGP keeps the route's next
  hop, and a `next-hop-self` peer isn't sent the route.
- A dual-stack listener reports IPv4 sessions as `::ffff:a.b.c.d`. We store
  them as plain IPv4.

## BMP (RFC 7854)

The daemon connects to BMP collectors (default port 11019) and streams:

- Peer Up and Peer Down when sessions change.
- Route Monitoring for routes as they are received.
- Statistics, if `statistics-timeout` is set.

A collector added while the daemon runs first gets Peer Up for every
established peer, then each peer's current routes. Messages are batched
(up to 100 messages or 100 ms). A lost collector is retried with backoff,
up to 30 seconds.

```
service bgp {
  bmp-server 127.0.0.1:11019 {
    statistics-timeout 60   # seconds; omit to disable
  }
}
```

## Metrics

Metrics go to a sink chosen in the `telemetry` config block: JSON lines,
CloudWatch EMF, or a Prometheus endpoint. Without the block they cost
nothing. Each server has its own sink, so several servers in one process
report separately.

- Metric names and dimensions are a public contract: dashboards and alarms
  depend on them, so renaming one is a breaking change.
- Names are PascalCase and end in their unit (`Count`, `Seconds`, `Bytes`).
  Counters that only grow end in `Total`. Every metric has a `RouterId`
  dimension.
- Prometheus uses snake_case names with a `bgpgg_` prefix
  (`PeerCount` -> `bgpgg_peer_count`). Its endpoint has no authentication,
  so keep it on loopback unless the network is trusted.
- Event metrics are emitted when the event happens. Gauges are emitted
  every 60 seconds.

## Library API

rogg is meant to be used from Rust programs as well as through the daemons.
A program imports rogg, runs the protocols it needs in its own process and
drives them with typed calls, without the daemons or gRPC.

```rust
let bgp = rogg::bgp::Server::start(config).await?;
bgp.add_peer(peer_config).await?;
bgp.announce(route).await?;
bgp.shutdown().await;
```

### What exists

- BGP starts from a config built in code. A config file is optional.
- The server handle has one async method per operation, with typed errors.
  The gRPC service is a thin layer over the same handle, so the Rust API
  can't fall behind gRPC.
- `rogg-bgpd` is a thin wrapper: it starts a server and serves gRPC on it.
- Several servers can run in one process. The library never installs a
  logger or other global state.

### The plan

The program is the router: rogg gives it parts and the program wires them
together.

- **Every protocol looks the same**: start it from its config, get a
  handle, call methods on it, shut it down. A shared trait covers what all
  protocols have in common (start, reload config, shut down).
- **Each part stands alone.** BGP runs without anything else. A route
  server or BMP collector needs only BGP.
- **A RIB can be attached.** Each protocol publishes its best routes as a
  stream. The RIB consumes the streams, picks across protocols and can
  program the kernel. Protocols never talk to each other or to the RIB
  directly: the program connects them.
- **Same boundary in one process or many.** A stream is a Rust stream in
  one process and a gRPC stream between daemons.
- **Policy hooks** in Rust may come later, run after config policies.

Remaining steps, each when something needs it:

1. Move types every protocol shares (next hop, route source, address
   family) out of the BGP module, and add the shared protocol trait. With
   the second protocol.
2. Add the RIB part, fed by BGP's best route stream. With the RIB
   manager.
3. Rust policy hooks, when someone needs them.
