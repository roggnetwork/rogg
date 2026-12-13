---
title: Configuration
weight: 2
---

## Configuration File

rogg uses a custom configuration language stored in `rogg.conf`. The default path is `/etc/rogg/rogg.conf`. Override with `--config`:

```bash
rogg-bgpd --config /path/to/rogg.conf
```

The daemon rewrites the file on every config change: a `ggsh` [configure mode](cli-reference.md#configure-mode) commit, and gRPC calls that change config such as `AddPeer`, `DisablePeer` or `AddPolicy`. Each write keeps the file it replaced as `rogg.conf.prev`.

All daemons share one `rogg.conf`, one `service` block each. A daemon rewrites only its own block and leaves the rest of the file as it is. Edit the file by hand only while the daemon is stopped: the next config change overwrites the block.

The daemon keeps your lines in their order, with their `#` comments and blank lines.

## Files and Paths

| Path | Purpose |
|---|---|
| `/etc/rogg/rogg.conf` | Daemon configuration. Override with `rogg-bgpd --config <path>`. |
| `/etc/rogg/rogg.conf.prev` | The file as it was before the last write. |
| `/etc/rogg/rogg.conf.lock` | Empty. A daemon locks it while it writes `rogg.conf`, so daemons sharing the file don't overwrite each other's changes. A write waits up to 5 seconds for the lock, then fails. |
| `/run/rogg/rogg-bgpd.sock` | gRPC socket when the daemon runs as root. As another user it's `$XDG_RUNTIME_DIR/rogg/rogg-bgpd.sock`, or `/tmp/rogg-<uid>/rogg-bgpd.sock` without `XDG_RUNTIME_DIR`. Owner and group can use it. Override with `rogg-bgpd --grpc-socket <path>`. |
| `${XDG_STATE_HOME:-$HOME/.local/state}/rogg/ggsh_history` | Per-user `ggsh` command history. |

## Syntax

```
# Comments start with '#' and run to end of line.
service <kind> {
  <key> <value>
  <block> <name> { ... }
}
```

- Whitespace and blank lines are insignificant; one statement per line.
- Strings containing spaces or special characters must be double-quoted: `sys-descr "rogg edge router"`.
- A quoted string ends on the same line. There is no escape for `"`, so a value can't contain one. Control characters other than whitespace are rejected.
- Boolean settings take the literal `true` or `false`.
- A value of `service bgp { ... }` is the only currently supported service.

## Server Settings

Top-level settings inside `service bgp { ... }`:

```
service bgp {
  asn 65000                          # Required: local ASN
  router-id 1.1.1.1                  # Required: IPv4 router ID
  listen-addr 0.0.0.0:179            # Optional: BGP listen address
  log-level info                     # Optional: error|warn|info|debug|trace
  hold-time 180                      # Optional: BGP hold time (seconds)
  connect-retry 30                   # Optional: connect retry interval (seconds)
  cluster-id 1.1.1.1                 # Optional: route reflector cluster ID
  sys-name "rogg router"            # Optional: BMP system name
  sys-descr "BGP daemon"             # Optional: BMP system description
  enhanced-rr-stale-ttl 360          # Optional: RFC 7313 stale TTL (seconds)
}
```

`listen-addr` is only where we accept connections. A `listen-addr` of `[::]` accepts both IPv4 and IPv6 peers. To set the source IP of the connections we open, use `local-addr` on the peer.

`asn`, `router-id` and `listen-addr` can't change while the daemon runs, since they affect every session. To change them, stop the daemon, edit `rogg.conf` and start it again. Everything else can change at runtime.

## Peer Block

```
peer upstream1 {
  addr 192.168.1.1
  remote-as 65001
  port 179
  passive false
  idle-hold-time-secs 30
  damp-peer-oscillations true
  md5-key-file /etc/rogg/peer1.key
  ttl-min 255
  local-addr 10.0.0.1
  next-hop-self false
  graceful-shutdown false
  rr-client false
  rs-client false
  enforce-first-as true
  send-rpki-community false
  tunnel-encap-accept false
  tunnel-encap-send false
  admin-down false
  add-path-receive false
  max-prefix 5000
  add-path-send disabled

  graceful-restart {
    enabled true
    restart-time 120
  }

  llgr {
    stale-time 3600
    family ipv4 unicast
  }

  family ipv4 unicast {
    import policy from-customers
    export policy to-upstreams
    max-prefix 1000 action terminate
    add-path-send all
  }
}
```

The block header is the peer's name, which ggsh uses to refer to it. Names and addresses must be unique.

To peer with an IPv6 link-local address, add the interface it is on after a `%`, as in `fe80::1%eth0`. We dial out of that interface and accept connections from that address only on it.

| Key | Value | Description |
|---|---|---|
| `addr` | IP | Required. Peer address, with `%<interface>` for a link-local address. |
| `remote-as` | ASN | Required. Peer ASN. |
| `port` | u16 | TCP port (default 179). |
| `md5-key-file` | path | TCP MD5 key file (RFC 2385). Mode 600 recommended. |
| `ttl-min` | u8 | RFC 5082 GTSM minimum TTL. |
| `local-addr` | IP | Source IP of our connections to the peer. Unset, the OS picks it. |
| `passive` | bool | Do not initiate connections. |
| `next-hop-self` | bool | Rewrite NEXT_HOP to self when advertising. |
| `rr-client` | bool | Treat peer as a route reflector client (RFC 4456). |
| `rs-client` | bool | Treat peer as a route server client (RFC 7947). |
| `graceful-shutdown` | bool | Tag outbound routes with GRACEFUL_SHUTDOWN community (RFC 8326). |
| `enforce-first-as` | bool | Reject UPDATE if peer ASN is not first in AS_PATH (default `true`). |
| `send-rpki-community` | bool | Attach RPKI Origin Validation State extended community (RFC 8097). |
| `extended-next-hop` | bool | Negotiate IPv4 routes with IPv6 next hops (RFC 8950). |
| `tunnel-encap-accept` | bool | Keep the Tunnel Encapsulation attribute and Encapsulation extended community on received routes (default `false`). See [Tunnel Encapsulation](tunnel-encapsulation.md). |
| `tunnel-encap-send` | bool | Keep them on sent routes (default `false`). |
| `admin-down` | bool | Administratively disable the peer. |
| `idle-hold-time-secs` | u64 | Idle hold time before retry. |
| `delay-open-time-secs` | u64 | Delay before sending OPEN. |
| `damp-peer-oscillations` | bool | Exponential backoff on flaps. |
| `min-route-advertisement-interval-secs` | u64 | MRAI. |
| `allow-automatic-stop` | bool | FSM `AutomaticStop` enabled. |
| `send-notification-without-open` | bool | Send NOTIFICATION before OPEN. |
| `add-path-receive` | bool | Accept multiple paths per prefix (RFC 7911). |
| `max-prefix` | `<N> [action terminate\|discard]` | Prefix limit for families without their own. |
| `add-path-send` | `all\|disabled` | ADD-PATH send mode for families without their own. |

`graceful-restart { ... }` sets Graceful Restart (RFC 4724): `enabled` (default `true`) and `restart-time` in seconds (default 120, at most 4095).

`llgr { ... }` sets Long-Lived Graceful Restart (RFC 9494): `enabled` (default `true`), `stale-time` in seconds, and one `family <afi> <safi>` line per family. LLGR needs Graceful Restart. An `llgr` block in `service bgp` applies to every peer without its own.

Changing a peer resets its session, except for its name, `admin-down`, `graceful-shutdown` and policy assignment, which apply to the running session.

A peer cannot be both `rr-client` and `rs-client`. `rs-client` is also incompatible with receiving multiple paths (route servers use send-only ADD-PATH per RFC 7947).

### Family Block

`family <afi> <safi> { ... }` enables an address family on a peer and attaches per-family directives. Supported families: `ipv4 unicast`, `ipv6 unicast`, `ls link-state`, `ls link-state-vpn`. Other families are rejected.

| Directive | Description |
|---|---|
| `import policy <name>` | Apply named policy to inbound updates. |
| `export policy <name>` | Apply named policy to outbound updates. |
| `max-prefix <N>` | Drop the session when more than N prefixes are received. |
| `max-prefix <N> action terminate` | Same as `max-prefix <N>`. |
| `max-prefix <N> action discard` | Silently ignore prefixes beyond N, keep session up. |
| `add-path-send all` | Advertise all available paths (RFC 7911). |
| `add-path-send disabled` | Send only the best path (default). |

`max-prefix` counts the prefixes kept in the peer's Adj-RIB-In. Routes treated as withdraw (an AS_PATH with our AS, a CLUSTER_LIST with our cluster ID, a failed `enforce-first-as` check, our own address as NEXT_HOP) don't count.

For BGP-LS, enable `family ls link-state` on the peer.

## Originate

Inject a static route into Loc-RIB:

```
service bgp {
  ...
  originate 10.0.0.0/24 nexthop 192.168.1.1
  originate 2001:db8::/32 nexthop fe80::1
  originate 10.1.0.0/24 nexthop 192.168.1.1 origin egp as-path "65010 65020 {65030 65040}" med 50 local-pref 200 community 65000:100
  originate 10.10.0.0/16 nexthop 192.168.1.1 tunnel-encap edge-tunnels
}
```

After `nexthop`, a line can set any of these path attributes:

| Attribute | Value |
|---|---|
| `link-local` | IPv6 link-local next hop, sent beside an IPv6 `nexthop` |
| `origin` | `igp` (default), `egp` or `incomplete` |
| `as-path` | Quoted. Plain ASNs are a sequence, `{}` a set, `()` a confederation sequence, `[]` a confederation set |
| `med`, `local-pref` | Number |
| `atomic-aggregate` | No value |
| `aggregator` | `<asn>:<ipv4>` |
| `community` | Comma-separated, `65000:100` or decimal |
| `ext-community` | Comma-separated, e.g. `rt:65000:1`, or raw hex `0x...` |
| `large-community` | Comma-separated, `65000:1:2` |
| `originator-id` | IPv4 address |
| `cluster-list` | Comma-separated IPv4 addresses |
| `tunnel-encap` | Name of a `tunnel-set`, whose IP-in-IP tunnels are attached (see [Tunnel Encapsulation](tunnel-encapsulation.md)) |

AddRoute and RemoveRoute change these lines: an added route is saved as an `originate` line (replacing the line for the same prefix), and a removed one loses its line, so routes added through the API survive a restart. BGP-LS routes are saved the same way as `originate-ls` blocks, see [BGP-LS](#bgp-ls).

## RPKI Cache

Connect to RPKI-to-Router (RTR) caches for origin validation (RFC 6811, RFC 8210):

```
rpki-cache 10.0.0.2:323 {
  preference 0
  transport tcp
  retry-interval 600
  refresh-interval 3600
  expire-interval 7200
}

rpki-cache rpki-cache.example.com:22 {
  preference 1
  transport ssh
  ssh-username rpki
  ssh-private-key-file /etc/rogg/rpki.key
  ssh-known-hosts-file /etc/rogg/known_hosts
}
```

Caches are organized into preference tiers. Only caches in the lowest tier are active at startup; if every cache in the active tier goes down, rogg-bgpd fails over to the next tier. Per-peer `send-rpki-community true` attaches the validation result to outbound routes.

## BMP Server

Stream BGP events to an external BMP collector (RFC 7854):

```
bmp-server 127.0.0.1:11019 {
  statistics-timeout 60
}
```

`statistics-timeout 0` disables the periodic statistics report.

## BGP-LS

RFC 9552 BGP Link-State carries IGP topology information over BGP. Enable AF on each peer with `family ls link-state` and configure the global block:

```
bgp-ls {
  instance-id 1
  max-ls-entries 100000
}
```

`instance-id` is the Identifier of the BGP-LS routes we originate. `max-ls-entries` caps the BGP-LS routes we keep (default 0, no limit).

### Originate BGP-LS routes

An `originate-ls` block originates one BGP-LS route. The type is `node`, `link`, `prefix-v4` or `prefix-v6`:

```
originate-ls link {
  protocol ospfv2
  nexthop 10.0.0.1
  local-node {
    as 65001
    igp-router-id 0x0a000001
  }
  remote-node {
    as 65001
    igp-router-id 0x0a000002
  }
  link {
    local-id 1
    remote-id 2
    ipv4-interface 10.0.0.1
    ipv4-neighbor 10.0.0.2
  }
  attribute {
    igp-metric 10
    max-bandwidth 125000000
    srlg 1,2
    tlv 1099 0x0a0b
  }
}
```

| Line or block | Value |
|---|---|
| `protocol` | Required. `isis-l1`, `isis-l2`, `ospfv2`, `direct`, `static`, `ospfv3` or a number |
| `nexthop`, `link-local` | Next hop, `0.0.0.0` when left out. `link-local` as for `originate` |
| `local-node`, `remote-node` | `as`, `bgp-ls-id`, `ospf-area-id`, `igp-router-id` (hex). `remote-node` is for links only |
| `link` | Links only. `local-id` and `remote-id` (together), `ipv4-interface`, `ipv4-neighbor`, `ipv6-interface`, `ipv6-neighbor`, `multi-topology-id` |
| `prefix` | Prefixes only. `multi-topology-id`, `ospf-route-type`, `ip-reachability` (e.g. `10.1.0.0/16`) |
| `attribute` | The BGP-LS attribute, one TLV per line, in order. Leave the block out to send no attribute |

The `attribute` block takes the node, link and prefix attributes of RFC 9552 Section 5.3: `node-flags`, `node-opaque`, `node-name`, `isis-area-id`, `local-ipv4-router-id`, `local-ipv6-router-id`, `remote-ipv4-router-id`, `remote-ipv6-router-id`, `admin-group`, `max-bandwidth`, `max-reservable-bandwidth`, `unreserved-bandwidth` (8 values), `te-default-metric`, `link-protection`, `mpls-protocol-mask`, `igp-metric`, `srlg`, `link-opaque`, `link-name`, `igp-flags`, `route-tag`, `extended-route-tag`, `prefix-metric`, `ospf-forwarding-address` and `prefix-opaque`. Bandwidths are in bytes per second. Lists are comma-separated, and opaque values and router IDs are hex (`0x...`).

The sub-blocks also take `tlv <type> <hex>` lines, for TLVs without a keyword.

## Telemetry

Emit operational metrics to a sink. `json` and `cloudwatch-emf` are push sinks
and mutually exclusive; `prometheus` is a pull endpoint and can run alongside
either:

```
telemetry {
  cloudwatch-emf {
    namespace Rogg/Bgpgg
  }
  prometheus {
    listen 127.0.0.1:9273
  }
}
```

Use `telemetry { json {} }` for plain JSON lines, or `prometheus {}` to default
the listener to `127.0.0.1:9273`. See [Metrics](metrics.md) for the sink
formats and the full metric reference.

## Policy and Sets

See [Policy](policy.md) for `policy`, `prefix-list`, `neighbor-set`, `as-path-set`, `community-set`, `ext-community-set`, `large-community-set`, and `tunnel-set` blocks.

## Complete Example

```
service bgp {
  asn 65000
  router-id 1.1.1.1
  listen-addr 0.0.0.0:179
  log-level info

  peer upstream1 {
    addr 192.168.1.1
    remote-as 65001
    md5-key-file /etc/rogg/peer1.key

    family ipv4 unicast {
      import policy from-customers
      export policy to-upstreams
      max-prefix 1000 action discard
    }
  }

  peer spine1 {
    addr fe80::1%eth0
    remote-as 65002
  }

  originate 10.0.0.0/24 nexthop 192.168.1.1

  rpki-cache 10.0.0.2:323 {
    preference 0
  }

  bmp-server 127.0.0.1:11019 {
    statistics-timeout 60
  }

  telemetry {
    cloudwatch-emf {
      namespace Rogg/Bgpgg
    }
    prometheus {
      listen 127.0.0.1:9273
    }
  }

  prefix-list customer-prefixes {
    10.0.0.0/8
    192.168.0.0/16
  }

  policy from-customers {
    match customer-prefixes accept
    default reject
  }
}
```
