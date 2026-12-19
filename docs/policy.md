---
title: Policy
weight: 3
---

Policies decide which routes are accepted from a peer and which are advertised back. They live inside `service bgp { ... }` and reference reusable defined-sets (prefix lists, neighbor sets, AS-path patterns, communities).

## Defined Sets

```
prefix-list internal-prefixes {
  10.0.0.0/8
  10.0.0.0/8 ge 16 le 24
  192.168.0.0/16 exact
}

neighbor-set upstream-neighbors {
  192.168.1.1
  192.168.1.2
}

as-path-set upstream-asns {
  "^65001$"
  "_65000_"
}

community-set no-export-communities {
  65000:100
  no-export
}

ext-community-set rt-set {
  rt:65000:100
}

large-community-set lc-set {
  65000:100:200
}

tunnel-set edge-tunnels {
  tunnel ip-in-ip {
    endpoint 10.0.0.10
    color 10
  }
  tunnel ip-in-ip {
    endpoint next-hop
  }
}
```

`prefix-list` entries can take an optional masklength qualifier:

- `<prefix> exact` - match only the exact masklength.
- `<prefix> ge N` / `le M` - match masklengths in the given range.

A `tunnel-set` is not matched against: it lists the tunnels that `set tunnel-encap` and `originate` attach. Only `tunnel ip-in-ip` blocks are allowed. Each takes:

| Line | Description |
|---|---|
| `endpoint <addr\|next-hop>` | Required. Tunnel egress endpoint. |
| `color <N>` | Color, may repeat. |
| `protocol <ipv4\|ipv6>` | Allowed payload, may repeat. Both when absent. |
| `ds <N>` | DS byte of the outer IP header. |

An endpoint in a special-purpose block that can't be a destination (RFC 6890, such as loopback or documentation addresses) is a config error. A `tunnel-set` can't be named `remove` or `remove-type`.

See [Tunnel Encapsulation](tunnel-encapsulation.md).

## Policy Blocks

The shorthand form covers the common case of "match a set, decide":

```
policy import-from-customer {
  match internal-prefixes accept
  default reject
}
```

For richer logic, use `statement` blocks:

```
policy import-from-customer {
  statement prefer-customer {
    match prefix-set internal-prefixes
    match neighbor-set upstream-neighbors invert
    match rpki valid
    set local-pref 200
    set community add 65000:100
    accept
  }
  statement drop-invalid {
    match rpki invalid
    reject
  }
  default reject
}
```

A policy is evaluated top to bottom; the first statement whose match clauses all hold decides the route. If no statement matches, the policy's `default` action applies.

Each kind of `match` clause can appear once per statement. To require several communities, use a `community-set` with `all`. `set community`, `set ext-community` and `set large-community` can repeat and apply in order, e.g. remove one extended community and then add another. Other `set` clauses appear once.

### Match Clauses

| Clause | Description |
|---|---|
| `match prefix-set <name> [any\|all\|invert]` | Match against a `prefix-list`. |
| `match neighbor-set <name> [any\|all\|invert]` | Match against a `neighbor-set`. |
| `match as-path-set <name> [any\|all\|invert]` | Match against an `as-path-set`. |
| `match community-set <name> [any\|all\|invert]` | Match against a `community-set`. |
| `match ext-community-set <name> [any\|all\|invert]` | Match against an `ext-community-set`. |
| `match large-community-set <name> [any\|all\|invert]` | Match against a `large-community-set`. |
| `match prefix <CIDR>` | Inline prefix match. |
| `match neighbor <addr>` | Inline neighbor match. |
| `match has-asn <ASN>` | AS_PATH contains ASN. |
| `match route-type <ebgp\|ibgp\|local>` | |
| `match community <AA:NN>` | Inline community match. |
| `match rpki <valid\|invalid\|not-found>` | RFC 8097 origin validation state. |
| `match tunnel-encap` | Route has a tunnel (Tunnel Encapsulation attribute or Encapsulation extended community). |
| `match tunnel-type ip-in-ip` | Route has an IP-in-IP tunnel. |
| `match tunnel-color <N>` | Route has an IP-in-IP tunnel with this color. |
| `match afi-safi <afi-safi>` | |
| `match ls-nlri-type <type>` | BGP-LS NLRI type. |
| `match ls-protocol-id <id>` | |
| `match ls-instance-id <N>` | |
| `match ls-node-as <ASN>` | |
| `match ls-node-router-id <addr>` | |

The `any` / `all` / `invert` modifier on set matches:

- `any` (default) - at least one element matches.
- `all` - every element matches.
- `invert` - no element matches.

### Set Clauses

| Clause | Description |
|---|---|
| `set local-pref <N>` | Set LOCAL_PREF. |
| `set local-pref force <N>` | Set LOCAL_PREF unconditionally. |
| `set med <N>` | Set MED. |
| `set med remove` | Strip MED. |
| `set community <add\|remove\|replace> <AA:NN>...` | Edit COMMUNITIES. |
| `set ext-community <add\|remove\|replace> <...>` | Edit extended communities. |
| `set large-community <add\|remove\|replace> <GA:LD1:LD2>...` | Edit large communities. |
| `set rpki-state <valid\|invalid\|not-found>` | Override RPKI state. |
| `set tunnel-encap <tunnel-set>` | Replace the route's tunnels with those of a `tunnel-set`. |
| `set tunnel-encap remove` | Remove all tunnels: the attribute and Encapsulation extended communities. |
| `set tunnel-encap remove-type ip-in-ip` | Remove IP-in-IP tunnels. |

### Disposition

Each statement ends with `accept` or `reject`. The policy's `default <accept|reject>` line decides routes not matched by any statement.

## Attaching Policies

Policies bind to a peer's address family:

```
peer customer1 {
  addr 192.168.1.1
  remote-as 65001

  family ipv4 unicast {
    import policy import-from-customer
    export policy to-upstreams
  }
}
```

Each family takes one `import` and one `export` policy. Setting it again through `ggsh configure` replaces the previous binding.

The Tunnel Encapsulation attribute is removed before the import policy runs and after the export policy runs, unless the peer has `tunnel-encap-accept` or `tunnel-encap-send` (see [Tunnel Encapsulation](tunnel-encapsulation.md#filtering)). An export policy can't send tunnels to a peer without `tunnel-encap-send true`.
