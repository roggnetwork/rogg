---
title: RIB Architecture
weight: 14
---

Design for the RIB manager: interfaces, route selection and kernel route
programming. Not built yet. It extends step 7 of the
[library API](architecture.md#steps) design.

## Overview

```
bgp::Server ---best routes---> rib::Rib task ---> FIB task ---> kernel
            <--next hop state--  - table per source    Linux: netlink
                                 - select by distance  BSD: routing socket
                                 - resolve next hops   your own Fib
                                 <-- kernel listener (links, addresses, routes)
```

- `rogg::rib` (`rogg/src/rib/`) is a module behind a `rib` cargo feature.
  It runs as its own task with a cloneable handle, like `bgp::Server`.
- BGP and the RIB don't know each other. BGP publishes its best routes as
  a stream, and the RIB consumes it. The program, or the daemon, connects
  them.
- The RIB keeps every source's route per prefix (BGP, kernel, connected,
  later static and OSPF), selects one, resolves its next hops and sends the
  result to the FIB task.
- The RIB also owns interfaces: it is the one place that tracks the
  kernel's links and addresses for every protocol.
- BGP works without a RIB, as it does today.

## Library use

```rust
let fib = rogg::rib::NetlinkFib::new(254)?;
let rib = rogg::rib::Rib::start(rib::Config::default(), fib).await?;
let bgp = rogg::bgp::Server::start(bgp_config).await?;
rib.add_source(Source::Bgp, bgp.watch_best_routes().await?);
```

- `Rib` handle: `add_source(source, stream)`, `add_route` and
  `remove_route` for the program's own routes, `routes`, `watch` (selected
  routes), `watch_next_hops`, `interfaces`, `watch_interfaces`.
- `Fib` is a public trait. A program can install routes somewhere other
  than the kernel (a DPDK or P4 dataplane, a controller) with its own
  implementation.
- `bgp.watch_best_routes()` is useful alone too: a program can program its
  own FIB from BGP without the RIB.
- Each part also has a gRPC service. `rogg-ribd` watches `rogg-bgpd` over
  gRPC the same way.

## Best route stream

`bgp::Server::watch_best_routes()` returns a stream that starts with every
best route and then sends changes.

- BGP never waits on a subscriber. Each subscriber has a pending map,
  prefix -> latest best route (or withdraw). `propagate_routes` writes the
  `RouteDelta.best_changed` prefixes into it and wakes the subscriber.
- The subscriber takes the whole map at once. A slow subscriber gets fewer,
  bigger batches with only the latest state per prefix, and its memory is
  bounded by the table size. No unbounded queue.
- A subscriber that starts late, or the RIB after a restart, gets the full
  table first.
- Next hop state flows back the same way: the RIB's `watch_next_hops`
  stream, consumed by BGP.

## Interfaces

- The kernel listener keeps a table of links (name, index, up or down) and
  their addresses.
- Each address adds a connected route, removed when the address goes away
  or its link goes down.
- `watch_interfaces` streams link and address changes to protocols, the
  same way as the other streams: full table first, then changes. OSPF and
  BFD need it to run on an interface.
- Router ID: picked from interface addresses for protocols that have none
  configured.
- Later, when needed: configuring addresses on interfaces.

`rogg::net` keeps the stateless OS code: netlink and routing socket
encoding, interface lookups, socket options. Both the RIB and BGP use it.
BGP alone keeps its one-shot interface lookups through `rogg::net`.

## Selection

Per prefix:

1. Connected beats everything else.
2. Lower admin distance wins: connected 0, kernel 0, static 1, eBGP 20,
   OSPF 110, iBGP 200. Kernel routes are routes someone else added (for
   example `ip route add`). They win.
3. Lower metric wins at equal distance.
4. Routes without a usable next hop are not selected.

## Processing

- Changes mark a prefix dirty. A prefix is queued once, however many
  updates arrive before it runs, so a flapping prefix costs one pass.
- Dirty prefixes run in batches, connected and kernel changes first, BGP
  last. Next hops then resolve against an up to date IGP view.
- The RIB never waits on the kernel.

## FIB

- `Fib` trait: replace a route, delete a route, dump our routes. One
  implementation per OS, plus `FakeFib` (in memory) for tests.
- It runs in its own task. The RIB sends it ops and gets results back, and
  keeps a state per route: queued, installed or failed. Failures are shown
  in ggsh, not dropped.
- Netlink writes are batched: many messages per `sendmsg`, with errors
  matched to requests by sequence number. A full table is about 1M routes.
- Each source uses its standard kernel protocol ID (`rtm_protocol`: BGP 186,
  OSPF 188, static 196), so `ip route` shows `proto bgp`. We never touch
  routes with other IDs. Table 254 (main) by default.
- If the listener sees one of our routes deleted by someone else, we
  install it again.
- BSD uses the `PF_ROUTE` socket. It may start as a stub, but it must
  build: CI runs on FreeBSD.

## Next hop resolution

The kernel rejects a route whose gateway is not directly reachable. eBGP
next hops usually are, iBGP next hops usually are not. For each next hop the
RIB finds the longest match among its selected routes and installs the
gateways of that route instead. Rules:

- Single-hop eBGP: the next hop must be on a connected subnet. No
  recursion.
- iBGP and multihop eBGP: resolve through any selected route, BGP routes
  included (BGP-only data centers, RFC 7938).
- Never resolve through the default route, unless configured.
- A next hop can't resolve through the route it belongs to. Resolution
  chains that loop are not installed.
- A next hop marked on-link only needs its interface up.

This is why the RIB is needed even with BGP as the only protocol.

## Next hop tracking

BGP tells the RIB which next hops it uses and consumes the RIB's
`watch_next_hops` stream: an update whenever one becomes reachable,
unreachable or changes metric. BGP then
marks paths with unreachable next hops invalid and uses the IGP metric in
best path selection (RFC 4271 Section 9.1.2.2). Today BGP treats every next
hop as reachable.

## Restart

- On startup, dump our routes from the kernel. Without graceful restart,
  delete them. With it, keep them and delete the ones not added again
  within a timer.
- When a protocol with graceful restart goes away (a BGP restart in the
  library, a client disconnect for `rogg-ribd`), keep its routes as stale
  and sweep them when it says it is done or the timer expires, like
  `bgp/rib/stale.rs`.

## Testing

- Integration tests in `rogg/tests` use `FakeFib` and check what got
  installed. No root needed, so they run on Linux and FreeBSD CI.
- Netlink against a real kernel goes in `systests/linux.sh`, in a network
  namespace.

## Out of scope

MPLS, EVPN, policy-based routing, multiple network namespaces.

## Steps

Each step is needed by the next one.

1. `Fib` trait, `FakeFib`, batched netlink, BSD stub.
2. `bgp.watch_best_routes()`. `rib::Rib` consumes it and installs the
   routes as they are, so only on-link next hops work (eBGP). `rogg-bgpd`
   starts the RIB when `rogg.conf` has a RIB block. Integration test with
   `FakeFib`.
3. Kernel listener: interfaces, addresses, connected and kernel routes.
   Selection by distance, next hop resolution. iBGP routes install.
4. Next hop tracking in BGP.
5. Startup cleanup and graceful restart.
6. Later, when needed: ECMP, kernel nexthop objects (one kernel op when a
   shared next hop changes, Linux 5.3+), VRF and table IDs, `rogg-ribd`,
   redistribution, `watch_interfaces` for protocols, router ID.
