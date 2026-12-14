---
title: ggsh Reference
weight: 4
---

`ggsh` is the gg shell - an interactive tool for inspecting and reconfiguring a running `rogg-bgpd`. It only speaks gRPC to the daemon. It never reads or writes `rogg.conf`: the daemon owns the file.

## Invocation

```bash
ggsh                                       # Interactive
ggsh show bgp summary                      # One-shot
echo show bgp routes | ggsh                # Piped
```

By default, ggsh connects to a daemon you started yourself, or else to one running as root, through its socket (see [Files and Paths](configuration.md#files-and-paths)). To use another socket:

```bash
ggsh --bgp-addr unix:/tmp/peer1.sock show bgp summary
```

The daemon only serves local clients. To manage a remote router, forward its socket over SSH:

```bash
ssh -N -L /tmp/router1.sock:/run/rogg/rogg-bgpd.sock router1 &
ggsh --bgp-addr unix:/tmp/router1.sock show bgp summary
```

## Modes

ggsh has three modes, shown in the prompt:

| Prompt | Mode | Entered by |
|---|---|---|
| `ggsh>` | Operational | Default |
| `ggsh(config)>` | Configure (root) | `configure` |
| `ggsh(config-bgp)>` | Configure / BGP service | `service bgp` (from `(config)`) |

`exit` (or Ctrl-D) pops one level. From `(config)`, `exit` discards the candidate. From operational, it quits ggsh.

Tab completion and inline help are available at every level. Hitting Tab on a partial command lists valid continuations with help text.

## Operational Commands

```
show bgp summary                        # Peer table overview
show bgp info                           # Server info (ASN, router-id, uptime)
show bgp peers                          # List peers
show bgp peers <peer>                   # Peer detail, by name or address
show bgp peers <peer> in [afi safi]     # Adj-RIB-In for a peer
show bgp peers <peer> out [afi safi]    # Adj-RIB-Out for a peer
show bgp routes [afi safi]              # Loc-RIB
show bgp routes <prefix>                # Routes for a specific prefix

show rpki caches                        # RPKI cache status
show rpki roa                           # ROA table
show rpki validate <prefix> origin <asn>

show version
```

AFIs accepted in show commands: `ipv4`, `ipv6`, `ls`. SAFIs: `unicast`, `multicast`.

Routes with tunnels ([Tunnel Encapsulation](tunnel-encapsulation.md)) show one line per tunnel:

```
ggsh> show bgp routes 10.10.0.0/16
  10.10.0.0/16
    via 192.0.2.1  lp 100  path 65001
        communities: color:10 encap:ip-in-ip(7)
        tunnel: ip-in-ip  endpoint 10.0.0.10  color 10  ds 46
        tunnel: ip-in-ip  endpoint next-hop  protocol mpls
        tunnel: type 8  sub-tlv 50

Total routes: 1
```

`encap:ip-in-ip(7)` (other types `encap:<type>`) is the Encapsulation extended community: a tunnel of that type to the next hop. Tunnel parameters show as received, in order. Ones rogg doesn't read show as `sub-tlv <code>`, and so do all parameters of tunnel types other than IP-in-IP. See [Tunnel Encapsulation](tunnel-encapsulation.md) for which parameters count.

`show bgp peers <peer>` shows `Tunnel Encap: accept in, send out` (or `filter in`, `filter out`) from the peer's settings.

## Configure Mode

`configure` fetches the daemon's running config, and editing happens against an in-memory candidate copy of it. `commit` sends the whole candidate to the daemon, which validates it, writes `rogg.conf`, then applies it. If validation or the write fails, nothing changes. `exit` discards the candidate.

There is no lock: several ggsh sessions and gRPC clients can change config at once. If the config changed since `configure`, `commit` fails, ggsh fetches the new config, replays the commands you typed on it and shows the diff. Review it and `commit` again.

```
ggsh> configure
ggsh(config)> service bgp
ggsh(config-bgp)> asn 65000
ggsh(config-bgp)> router-id 1.1.1.1
ggsh(config-bgp)> peer upstream1 addr 192.168.1.1
ggsh(config-bgp)> peer upstream1 remote-as 65001
ggsh(config-bgp)> peer upstream1 family ipv4 unicast import policy customers
ggsh(config-bgp)> commit
ggsh>
```

### Settings

```
asn <ASN>
router-id <IPv4>
listen-addr <host:port>
log-level <error|warn|info|debug|trace>
hold-time <seconds>
connect-retry <seconds>
cluster-id <IPv4>
sys-name <string>
sys-descr <string>
enhanced-rr-stale-ttl <seconds>
```

### Originate

```
originate <prefix> nexthop <addr>
originate <prefix> nexthop <addr> tunnel-encap <tunnel-set>
```

### Peer

```
peer <name> addr <ip>[%<interface>]
peer <name> remote-as <ASN>
peer <name> port <u16>
peer <name> md5-key-file <path>
peer <name> ttl-min <u8>
peer <name> local-addr <ip>
peer <name> next-hop-self <bool>
peer <name> passive <bool>
peer <name> rr-client <bool>
peer <name> rs-client <bool>
peer <name> graceful-shutdown <bool>
peer <name> enforce-first-as <bool>
peer <name> send-rpki-community <bool>
peer <name> extended-next-hop <bool>
peer <name> tunnel-encap-accept <bool>
peer <name> tunnel-encap-send <bool>
peer <name> admin-down <bool>
peer <name> add-path-receive <bool>
peer <name> family <afi> <safi> import policy <policy>
peer <name> family <afi> <safi> export policy <policy>
```

### Policy and Sets

```
policy <name> match <set-name> <accept|reject>
policy <name> default <accept|reject>
prefix-list <name> <prefix>
```

### Service Blocks

```
bmp-server <host:port> statistics-timeout <seconds>

rpki-cache <host:port> preference <u8>
rpki-cache <host:port> transport <tcp|ssh>
rpki-cache <host:port> ssh-username <user>
rpki-cache <host:port> ssh-private-key-file <path>
rpki-cache <host:port> ssh-known-hosts-file <path>
rpki-cache <host:port> retry-interval <seconds>
rpki-cache <host:port> refresh-interval <seconds>
rpki-cache <host:port> expire-interval <seconds>

bgp-ls instance-id <u64>
bgp-ls max-ls-entries <u32>

telemetry json                                 # JSON sink (mutually exclusive with cloudwatch-emf)
telemetry cloudwatch-emf namespace <namespace> # CloudWatch EMF sink
telemetry prometheus                           # Prometheus endpoint, default 127.0.0.1:9273
telemetry prometheus listen <host:port>        # Prometheus endpoint, explicit address
```

See [Metrics](metrics.md) for the sink formats and metric reference.

### Removing State

`unset` mirrors the set surface and drops the value, an entry, or a whole block:

```
unset asn                             # Remove a top-level setting
unset originate <prefix>              # Stop originating
unset peer <name>                     # Remove an entire peer
unset peer <name> remote-as           # Clear one peer setting
unset peer <name> family <afi> <safi> # Remove a family block
unset policy <name>                   # Remove a policy
unset prefix-list <name>              # Remove a prefix-list
unset prefix-list <name> <prefix>     # Remove one entry
unset bmp-server <addr>
unset rpki-cache <addr>
unset bgp-ls
unset telemetry                       # Remove all telemetry sinks
```

### Inspection

```
show diff               # Candidate vs running config
show running-config     # The daemon's running config
show candidate          # The in-memory candidate (config-bgp only)
```

### Commit Constraints

A commit that changes `asn`, `router-id` or `listen-addr` is rejected. Stop the daemon, edit `rogg.conf` and start it again instead. A commit that changes a peer's settings resets that peer's session. Changes to the peer's name, `admin-down`, `graceful-shutdown` and a family's import or export policy apply to the running session without a reset.

## Scripting

ggsh accepts commands as positional arguments or on stdin and exits with a non-zero status on parse or execution errors:

```bash
ggsh show bgp summary
echo show bgp routes | ggsh
ggsh <<EOF
configure
service bgp
peer peer2 addr 10.0.0.2
peer peer2 remote-as 65001
peer peer2 port 179
commit
exit
exit
EOF
```

Errors during interactive sessions print a message and continue; in one-shot mode they exit non-zero.

## Files

See [Configuration / Files and Paths](configuration.md#files-and-paths) for `rogg.conf`, the daemon's socket, and where ggsh stores its command history.
