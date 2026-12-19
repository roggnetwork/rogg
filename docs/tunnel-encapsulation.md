---
title: Tunnel Encapsulation
weight: 7
---

A route can say how to reach its destination through a tunnel: "send
packets for 10.1.0.0/16 to 10.0.0.10 in an IP-in-IP tunnel". BGP carries
this in the Tunnel Encapsulation attribute (path attribute 23, RFC 9012)
and in the Encapsulation extended community. ggrt understands IP-in-IP
tunnels: it checks, shows and passes them on, and policy can add or remove
them.

## What ggrt Supports

- The Tunnel Encapsulation attribute on IPv4 and IPv6 unicast routes, with
  IP-in-IP tunnels (type 7).
- The Encapsulation extended community (`encapsulation:<type>` in config,
  `encap:ip-in-ip(7)` or `encap:<type>` in ggsh): a tunnel of that type to
  the route's next hop, with no other parameters.
- The Color extended community (`color:<N>`) is shown and passed on, and
  policy can match and set it like any extended community.

Other tunnel types (VXLAN, GRE, MPLS-in-UDP, ...) are passed on unchanged,
byte for byte. ggrt shows them by type number, and policy can match or
remove them by type number, but ggrt doesn't check, decode or attach them.

Not supported:

- Labeled unicast, VPN and EVPN routes. ggrt doesn't carry these families.
- The old Encapsulation SAFI (7, RFC 5512). RFC 9012 deprecates it.
- Forwarding into tunnels. ggrt doesn't create tunnel interfaces or
  install tunnel routes in the kernel, and the attribute doesn't affect
  route selection (RFC 9012 Section 7.1 needs forwarding).
- Checking that a tunnel endpoint belongs to the AS that originated the
  route (RFC 9012 Section 3.1.1, optional).

## IP-in-IP Tunnels

Each tunnel in the attribute has a type and a few parameters. For IP-in-IP
ggrt reads:

| Parameter | Meaning |
|---|---|
| Endpoint | The address to send the tunnel to, IPv4 or IPv6. `next-hop` means the route's next hop. Every tunnel has exactly one. |
| Protocol | The payload types allowed in the tunnel: IPv4, IPv6, or both when absent. |
| Color | One or more colors. ggrt shows them and policy matches them. |
| DS | The DS (DSCP) byte for the outer IP header. |

Other parameters are kept and passed on.

## Receiving and Passing On

ggrt passes the attribute on as it received it, byte for byte, including
tunnel types and parameters it doesn't read. The exceptions come from
RFC 9012 Section 13:

- An IP-in-IP tunnel whose endpoint is missing, given twice, has the wrong
  length, or is an address that can't be a destination (for example
  0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4, the documentation ranges such as
  192.0.2.0/24, ::1, ff00::/8) is dropped from the attribute.
- If no tunnels are left, the attribute's lengths don't add up, or it
  isn't marked transitive, the route is treated as withdrawn (RFC 7606).
  The session stays up.
- A parameter that is malformed or means nothing for IP-in-IP (a Protocol
  Type of MPLS) is ignored but passed on.
- If DS appears more than once, only the first counts. The tunnel is kept
  and every DS is passed on (RFC 9012 Section 13).

`ggsh show bgp routes` and the gRPC API show parameters as received, including
ones that don't count.

## Filtering

The attribute tells routers where to send traffic, so it must not leak out
of the network it was meant for (RFC 9012 Section 11). By default ggrt
removes the attribute, whatever tunnels it carries, and the Encapsulation
extended community, on every session, iBGP included:

- from received routes, before anything else looks at them, and
- from sent routes.

Turn it on per peer:

```
peer partner {
  address 192.0.2.2
  remote-as 65002
  tunnel-encap-accept true   # keep them on routes from this peer
  tunnel-encap-send true     # keep them on routes to this peer
}
```

Turn them on for the iBGP sessions that carry tunnels, and for eBGP peers
only inside the same administration, for example the ASes of one operator.
`ggsh show bgp peers <peer>` shows the settings. Route server clients
(`rs-client`) follow the same rule.

Before this, ggrt treated attribute 23 as an unknown attribute and passed
it to every peer. Sessions that relied on that need both settings.

## Adding Tunnels With Policy

IP-in-IP tunnels are defined in a `tunnel-set`, then attached by policy or
to an originated route:

```
tunnel-set edge-tunnels {
  tunnel ip-in-ip {
    endpoint 10.0.0.10
    color 10
    ds 46
  }
  tunnel ip-in-ip {
    endpoint next-hop
  }
}

policy to-edge {
  statement tunnel-edge-prefixes {
    match prefix-set edge-prefixes
    set tunnel-encap edge-tunnels
    accept
  }
  default accept
}

originate 10.10.0.0/16 nexthop 192.0.2.1 tunnel-encap edge-tunnels
```

`set tunnel-encap` replaces the route's tunnels. A tunnel with only an
endpoint of `next-hop` is sent as the Encapsulation extended community, as
RFC 9012 Section 4.1 requires. See [Policy](policy.md) for the match and set
clauses.

`endpoint next-hop` follows the next hop as it is sent: with
`next-hop-self`, the tunnel ends at this router. ggrt doesn't rewrite
endpoints.
