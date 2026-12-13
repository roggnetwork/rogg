# Tunnel Encapsulation design

Design for Tunnel Encapsulation (RFC 9012), IP-in-IP only.
It lands on the `bgptunattr` branch one PR at a time. Remove this file
when the epic merges into master, and move anything that should last into
`docs/content/architecture.md`.

`docs/content/tunnel-encapsulation.md` and the pages it links describe the
end state for users.

## Problem

- Today attribute 23 is an unknown optional transitive attribute
  (`PathAttrValue::Unknown`). We pass it to every peer, eBGP included.
  Section 11 says a speaker that understands it must filter it on eBGP by
  default.
- Nothing validates it (Section 13), shows it, or lets policy set it.
- The Color and Encapsulation extended communities parse and print
  (`wire/ext_community.rs`) but nothing acts on them.

## Scope

- Tunnel types: IP-in-IP (7) is the only type we recognize. Every other
  type is unrecognized in the sense of Section 13: kept as raw bytes,
  passed on unchanged, not validated, matched and removed by policy only
  by type code.
- IP-in-IP sub-TLVs we decode: Tunnel Egress Endpoint (6, Section 3.1),
  Protocol Type (2, Section 3.4.1), Color (4, Section 3.4.2), DS (7,
  Section 3.3.1). Others are kept raw.
- Families: IPv4 and IPv6 unicast. On other families (BGP-LS) we decode
  the attribute but don't validate it, and pass it on unchanged.
- Best path is unaffected. No forwarding into tunnels, so Section 7.1
  waits for forwarding.

## Decisions

- Received attributes go back out byte for byte. Every sub-TLV keeps its
  raw value; the decoded form is a view of it.
- IP-in-IP tunnels with a bad egress endpoint are removed on receipt,
  before the path enters Adj-RIB-In. Everything else is kept.
- One per-peer pair of settings, `tunnel-encap-accept` and
  `tunnel-encap-send`, covers both the attribute (any tunnel type) and the
  Encapsulation extended community. Default off for every session, iBGP
  included.
- An Encapsulation extended community counts as a barebones tunnel
  (Section 4.1) for policy matches and ggsh.

## Wire type

New file `wire/tunnel_encap.rs`.

```rust
pub struct TunnelEncap {
    pub tunnels: Vec<Tunnel>,
}

pub struct Tunnel {
    pub tunnel_type: u16,          // const IP_IN_IP = 7
    sub_tlvs: Vec<SubTlv>,         // in received order
}

pub struct SubTlv {
    code: u8,
    raw: Vec<u8>,                  // value bytes, the source of truth
    value: SubTlvValue,            // decoded view of `raw`
}

pub enum SubTlvValue {
    EgressEndpoint(TunnelEndpoint),// 6, reserved bytes stay in raw
    ProtocolType(u16),             // 2
    Color(u32),                    // 4, 0x030b + flags + color
    Ds(u8),                        // 7
    Ignored,                       // malformed, or meaningless for IP-in-IP
    Raw,                           // not decoded: other codes, other tunnel types
}

pub enum TunnelEndpoint { NextHop, Addr(IpAddr), Other { afi: u16 } }
```

- Sub-TLVs are split for every tunnel type (the framing is generic,
  Section 2), but decoded only in IP-in-IP tunnels.
- `SubTlv` fields are private. Constructors (`Tunnel::ip_in_ip(endpoint)`,
  `.with_color(10)`, `.with_protocol(..)`, `.with_ds(..)`) encode the value
  into `raw`. Encoding always writes `raw`, so reserved bytes, flags and
  unknown sub-TLVs go back out unchanged.
- `Tunnel::ip_in_ip()` returns a view for IP-in-IP tunnels: the endpoint,
  colors, protocols and DS that count (first of each once-only sub-TLV,
  `Ignored` skipped). `None` for other types.
- Sub-TLV length is 1 octet for codes 0-127, 2 for 128-255 (Section 2).
- Library: `PathAttrs::tunnel_encap`, `TunnelEncap::new(tunnels)`.
- Fuzz target `fuzz_targets/tunnel_encap.rs`: decode, then check that
  encoding gives back the input.

## Where it lives

- `attr_type_code::TUNNEL_ENCAPSULATION = 23` and
  `PathAttrValue::TunnelEncap(TunnelEncap)`. It leaves `unknown_attrs`.
- `PathAttrs::tunnel_encap: Option<Arc<TunnelEncap>>`. The paths built from
  one UPDATE share one `Arc`, like the rest of `PathAttrs`. We don't intern
  attributes elsewhere, so no interning here either. Policy that changes it
  makes a new `TunnelEncap`.
- Encoding: optional transitive, extended length when over 255 bytes,
  Partial as received, like every recognized optional transitive
  attribute (`PathAttrs::partial_attrs`). A tunnel attached by policy to a
  learned route sets Partial; on a route we originate it is clear (RFC 4271
  Section 5).

## Validation

Runs once per received UPDATE, after decoding, only for unicast NLRI.

Treat-as-withdraw (RFC 7606), via `PathAttrError::TreatAsWithdraw`:

- a TLV or sub-TLV length that overruns its container, or a TLV whose last
  sub-TLV doesn't end at the TLV's end (Section 13, any tunnel type);
- Transitive flag clear (Section 13). The existing flag check does this
  once 23 is a known attribute;
- no valid TLV left after removal (Section 13), or no TLV at all. A TLV of
  another tunnel type counts as valid: Section 13 says it must not make
  the attribute malformed.

IP-in-IP TLVs removed before propagation (Sections 3.1 and 13):

- no Tunnel Egress Endpoint, or more than one. Section 13 says "use the
  first" of once-only sub-TLVs, but for unicast "not exactly one endpoint"
  is malformed; the second is specific, so it wins;
- an endpoint of the wrong length for its address family (6, 10, 22);
- an address in an RFC 6890 block with Forwardable or Destination false.
  There is no setting to allow them. The table goes in `net` next to the
  other address checks.

Kept, but not used (`SubTlvValue::Ignored`, Section 13):

- an endpoint with an address family other than 0, 1, 2. It is
  "unrecognized" (Section 3.1); we count it as the one endpoint and keep
  the tunnel, so it propagates;
- a Protocol Type other than IPv4 or IPv6 (IP-in-IP is "X-in-Y",
  Section 3.4.1), or 0xFFFF;
- a Color whose first two octets aren't 0x030b, or of a length other
  than 8; a DS of a length other than 1;
- later copies of DS (once-only: use the first, keep all).

Removed tunnels are logged at debug. BMP pre-policy Adj-RIB-In shows the attribute
after removal. The AS check of Section 3.1.1 is a MAY: not done.

## Scoping

- Applies to the whole attribute, whatever tunnel types it carries.
- `PeerConfig::tunnel_encap_accept: bool` and `tunnel_encap_send: bool`,
  default `false`. Section 11 only requires the filter by default on eBGP;
  we also filter on iBGP so there is one rule: tunnels go only where
  configured.
- Incoming: the decoder skips type 23 when the session doesn't accept it
  (a flag in `MessageFormat`), so a filtered attribute is never parsed and
  can't cause treat-as-withdraw ("neither processed nor distributed").
  Encapsulation extended communities are dropped after decoding, before
  import policy.
- Outgoing: `build_export_attrs` drops `tunnel_encap` and Encapsulation
  extended communities after export policy. The filter wins over policy.
- `rs-client` doesn't change the default. The RS rule "preserve
  everything" must not bypass this filter.
- Color extended communities are not filtered (Section 11 names only the
  attribute and the Encapsulation community).
- gRPC `SessionConfig` and `Peer` get both as bools.
- Release note: attribute 23 is no longer passed to any peer by default;
  set both settings on the sessions that carry tunnels, iBGP included.
- Scoping can land before validation: the incoming filter needs only the
  type code, the outgoing one filters `unknown_attrs` until validation
  lands.

## gRPC and ggsh

```proto
message TunnelEncapTlv {                // RFC 9012 Section 2
    uint32 tunnel_type = 1;
    repeated TunnelEncapSubTlv sub_tlvs = 2;
}

message TunnelEncapSubTlv {             // RFC 9012 Section 3
    oneof sub_tlv {
        Unknown unknown = 1;            // sub_tlv_type, sub_tlv_value
        TunnelEgressEndpointSubTlv tunnel_egress_endpoint = 2;  // address_family, address
        ProtocolTypeSubTlv protocol_type = 3;                   // ethertype
        ColorSubTlv color = 4;                                  // color_value
        DsFieldSubTlv ds_field = 5;                             // ds_value
    }
}
```

- `Path.tunnel_encap = 20`, `AddIpRouteRequest.tunnel_encap = 13`.
- Output: sub-TLVs as received, in order, repeats included. IP-in-IP
  sub-TLVs we decode are typed; other codes, malformed ones, endpoints of
  an unknown address family and sub-TLVs of other tunnel types are
  `unknown`. The endpoint has the RFC fields `address_family` (0 = next
  hop) and `address`; Reserved and Color Flags are left out. Messages and fields
  use the RFC 9012 names. Clients apply RFC 9012 Section 13 (first DS counts, etc.).
  New sub-TLVs (Encapsulation, UDP port, ...) are new oneof variants.
- Input: IP-in-IP tunnels only (other types are refused, as in config).
  Exactly one `tunnel_egress_endpoint` is required.
- ggsh: one `tunnel:` line per tunnel under the path, as in
  `docs/content/cli-reference.md`: `ip-in-ip` or `type <N>`, then the
  sub-TLVs as received, `sub-tlv <code>` for unknown ones. The
  Encapsulation extended community prints
  as `encap:ip-in-ip(7)` for IP-in-IP, `encap:<N>` for other types.
- Peer detail prints `Tunnel Encap: accept in, send out` from the
  settings.

## Policy and origination

- `tunnel-set <name> { tunnel ip-in-ip { ... } }` in `conf`: a nested
  block with `endpoint`, `color`, `protocol`, `ds` lines as in
  `docs/content/policy.md`. Any other tunnel type is a config error.
  Becomes a `DefinedSet::TunnelSet` holding a ready `Vec<Tunnel>`.
- Conditions: `TunnelEncap` (has any tunnel, attribute or community),
  `TunnelType(u16)` (any kept tunnel or community of that type code),
  `TunnelColor(u32)` (a Color that counts in an IP-in-IP tunnel).
- Actions: `SetTunnelEncap(Arc<TunnelSet>)` replaces the attribute and
  removes Encapsulation communities; `RemoveTunnelEncap`;
  `RemoveTunnelType(u16)` removes TLVs and communities of that type code.
- Barebones tunnels (endpoint `next-hop`, nothing else) are sent as an
  Encapsulation extended community, never as a TLV (Section 4.1 MUST).
  The rest go in the attribute.
- `originate <prefix> nexthop <addr> tunnel-encap <set>` and
  `AddIpRouteRequest.tunnel_encap`.
- next-hop-self: endpoints of `next-hop` follow the next hop we send.
  We don't rewrite them. Documented.

## Order

```
design
  decode, encode, validate -> gRPC, ggsh
                           -> policy, origination
  scoping (needs only the design)
```
