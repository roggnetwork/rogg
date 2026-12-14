// Copyright 2026 bgpgg Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! BGP-specific AST types and parsing for the rogg config language.
//!
//! ## Grammar (BGP scope)
//!
//! ```text
//! bgp_body     = (setting | peer | policy | prefix_list | bmp_server | rpki_cache)*
//! peer         = "peer" NAME '{' (setting | family)* '}'
//! family       = "family" AFI SAFI '{' family_dir* '}'
//! family_dir   = ("export" | "import") "policy" NAME
//! policy       = "policy" NAME '{' policy_rule* '}'
//! policy_rule  = "match" NAME ACTION | "default" ACTION
//! prefix_list  = "prefix-list" NAME '{' PREFIX* '}'
//! bmp_server   = "bmp-server" ADDR '{' bmp_directive* '}'
//! bmp_directive = "statistics-timeout" N
//! rpki_cache   = "rpki-cache" ADDR '{' rpki_directive* '}'
//! rpki_directive = "preference" N | "transport" ("tcp" | "ssh")
//!                | "ssh-username" NAME | "ssh-private-key-file" PATH
//!                | "ssh-known-hosts-file" PATH
//!                | "retry-interval" N | "refresh-interval" N | "expire-interval" N
//! setting      = KEY VALUE NEWLINE
//! ```

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::conf::bgp::{parse_peer_addr, Afi, Safi, TransportType};
use crate::conf::language::{
    expect_open_brace, expect_word, finish_statement, lines, parse_err, parse_items, peek_kind,
    push_block, remove_stmts, set_stmt, skip_newlines, stmts, stmts_mut, take_word, write_block,
    Item, ParseError, Token, TokenKind,
};

/// Body of `service bgp { ... }`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BgpServiceBody {
    pub items: Vec<Item<BodyStmt>>,
}

/// A statement of `service bgp { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyStmt {
    Setting(Setting),
    Peer(PeerBlock),
    Policy(PolicyBlock),
    PrefixList(PrefixListBlock),
    NeighborSet(NeighborSetBlock),
    AsPathSet(AsPathSetBlock),
    CommunitySet(CommunitySetBlock),
    ExtCommunitySet(ExtCommunitySetBlock),
    LargeCommunitySet(LargeCommunitySetBlock),
    TunnelSet(TunnelSetBlock),
    BmpServer(BmpServerBlock),
    RpkiCache(RpkiCacheBlock),
    BgpLs(BgpLsBlock),
    Telemetry(TelemetryBlock),
    OriginateLs(OriginateLsBlock),
    Llgr(LlgrBlock),
}

impl BgpServiceBody {
    pub fn settings(&self) -> impl Iterator<Item = &Setting> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::Setting(value) => Some(value),
            _ => None,
        })
    }

    pub fn peers(&self) -> impl Iterator<Item = &PeerBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::Peer(value) => Some(value),
            _ => None,
        })
    }

    pub fn peers_mut(&mut self) -> impl Iterator<Item = &mut PeerBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BodyStmt::Peer(value) => Some(value),
            _ => None,
        })
    }

    pub fn policies(&self) -> impl Iterator<Item = &PolicyBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::Policy(value) => Some(value),
            _ => None,
        })
    }

    pub fn policies_mut(&mut self) -> impl Iterator<Item = &mut PolicyBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BodyStmt::Policy(value) => Some(value),
            _ => None,
        })
    }

    pub fn prefix_lists(&self) -> impl Iterator<Item = &PrefixListBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::PrefixList(value) => Some(value),
            _ => None,
        })
    }

    pub fn prefix_lists_mut(&mut self) -> impl Iterator<Item = &mut PrefixListBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BodyStmt::PrefixList(value) => Some(value),
            _ => None,
        })
    }

    pub fn neighbor_sets(&self) -> impl Iterator<Item = &NeighborSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::NeighborSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn as_path_sets(&self) -> impl Iterator<Item = &AsPathSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::AsPathSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn community_sets(&self) -> impl Iterator<Item = &CommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::CommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn ext_community_sets(&self) -> impl Iterator<Item = &ExtCommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::ExtCommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn large_community_sets(&self) -> impl Iterator<Item = &LargeCommunitySetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::LargeCommunitySet(value) => Some(value),
            _ => None,
        })
    }

    pub fn tunnel_sets(&self) -> impl Iterator<Item = &TunnelSetBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::TunnelSet(value) => Some(value),
            _ => None,
        })
    }

    pub fn bmp_servers(&self) -> impl Iterator<Item = &BmpServerBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::BmpServer(value) => Some(value),
            _ => None,
        })
    }

    pub fn bmp_servers_mut(&mut self) -> impl Iterator<Item = &mut BmpServerBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BodyStmt::BmpServer(value) => Some(value),
            _ => None,
        })
    }

    pub fn rpki_caches(&self) -> impl Iterator<Item = &RpkiCacheBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::RpkiCache(value) => Some(value),
            _ => None,
        })
    }

    pub fn rpki_caches_mut(&mut self) -> impl Iterator<Item = &mut RpkiCacheBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BodyStmt::RpkiCache(value) => Some(value),
            _ => None,
        })
    }

    pub fn bgp_ls_blocks(&self) -> impl Iterator<Item = &BgpLsBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::BgpLs(value) => Some(value),
            _ => None,
        })
    }

    pub fn bgp_ls_blocks_mut(&mut self) -> impl Iterator<Item = &mut BgpLsBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BodyStmt::BgpLs(value) => Some(value),
            _ => None,
        })
    }

    pub fn telemetry_blocks(&self) -> impl Iterator<Item = &TelemetryBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::Telemetry(value) => Some(value),
            _ => None,
        })
    }

    pub fn telemetry_blocks_mut(&mut self) -> impl Iterator<Item = &mut TelemetryBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            BodyStmt::Telemetry(value) => Some(value),
            _ => None,
        })
    }

    pub fn originate_ls(&self) -> impl Iterator<Item = &OriginateLsBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            BodyStmt::OriginateLs(value) => Some(value),
            _ => None,
        })
    }

    /// The `bgp-ls` block.
    pub fn bgp_ls(&self) -> Option<&BgpLsBlock> {
        self.bgp_ls_blocks().next()
    }

    /// The `llgr` block.
    pub fn llgr(&self) -> Option<&LlgrBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BodyStmt::Llgr(value) => Some(value),
            _ => None,
        })
    }

    /// The `telemetry` block.
    pub fn telemetry(&self) -> Option<&TelemetryBlock> {
        self.telemetry_blocks().next()
    }
}

/// Typed config setting. Values are parsed at parse time.
/// Boolean settings (next-hop-self, passive, etc.) take "true" or "false".
#[derive(Debug, Clone, PartialEq)]
pub enum Setting {
    Asn(u32),
    RouterId(Ipv4Addr),
    ListenAddr(String),
    LogLevel(String),
    HoldTime(u16),
    ConnectRetry(u64),
    ClusterId(Ipv4Addr),
    SysName(String),
    SysDescr(String),
    EnhancedRrStaleTtl(u64),
    Address(String),
    RemoteAs(u32),
    Port(u16),
    Md5KeyFile(String),
    TtlMin(u8),
    LocalAddr(IpAddr),
    NextHopSelf(bool),
    Passive(bool),
    RrClient(bool),
    RsClient(bool),
    GracefulShutdown(bool),
    Originate(Box<OriginateRoute>),
    DelayOpenTimeSecs(u64),
    IdleHoldTimeSecs(u64),
    DampPeerOscillations(bool),
    AllowAutomaticStop(bool),
    SendNotificationWithoutOpen(bool),
    MinRouteAdvertisementIntervalSecs(u64),
    EnforceFirstAs(bool),
    SendRpkiCommunity(bool),
    ExtendedNextHop(bool),
    TunnelEncapAccept(bool),
    TunnelEncapSend(bool),
    AdminDown(bool),
    AddPathReceive(bool),
}

/// Static route origination entry: `originate <prefix> nexthop <addr>
/// [<attribute> <value>]...`.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct OriginateRoute {
    pub prefix: String,
    pub nexthop: String,
    /// RFC 2545 link-local next hop, sent beside the global `nexthop`.
    pub link_local: Option<Ipv6Addr>,
    pub origin: RouteOrigin,
    pub as_path: Vec<AsSegment>,
    pub med: Option<u32>,
    pub local_pref: Option<u32>,
    pub atomic_aggregate: bool,
    /// ASN and address.
    pub aggregator: Option<(u32, Ipv4Addr)>,
    pub communities: Vec<u32>,
    /// Kept as text, e.g. `rt:65000:1` or `0x...`.
    pub ext_communities: Vec<String>,
    /// Global administrator and the two local data parts.
    pub large_communities: Vec<(u32, u32, u32)>,
    pub originator_id: Option<Ipv4Addr>,
    pub cluster_list: Vec<Ipv4Addr>,
    /// Name of a tunnel-set.
    pub tunnel_encap: Option<String>,
}

/// ORIGIN of an `originate` entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RouteOrigin {
    #[default]
    Igp,
    Egp,
    Incomplete,
}

/// AS_PATH segment of an `originate` entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AsSegment {
    pub segment_type: AsSegmentType,
    pub asns: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AsSegmentType {
    Sequence,
    Set,
    ConfedSequence,
    ConfedSet,
}

impl AsSegmentType {
    /// Brackets around the ASNs. None for a sequence.
    fn brackets(self) -> Option<(char, char)> {
        match self {
            AsSegmentType::Sequence => None,
            AsSegmentType::Set => Some(('{', '}')),
            AsSegmentType::ConfedSequence => Some(('(', ')')),
            AsSegmentType::ConfedSet => Some(('[', ']')),
        }
    }
}

impl fmt::Display for OriginateRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "originate {} nexthop {}",
            quote_word(&self.prefix),
            quote_word(&self.nexthop)
        )?;
        if let Some(addr) = &self.link_local {
            write!(f, " link-local {}", addr)?;
        }
        match self.origin {
            RouteOrigin::Igp => {}
            RouteOrigin::Egp => write!(f, " origin egp")?,
            RouteOrigin::Incomplete => write!(f, " origin incomplete")?,
        }
        if self.as_path.iter().any(|seg| !seg.asns.is_empty()) {
            write!(f, " as-path \"{}\"", format_as_path(&self.as_path))?;
        }
        if let Some(med) = self.med {
            write!(f, " med {}", med)?;
        }
        if let Some(local_pref) = self.local_pref {
            write!(f, " local-pref {}", local_pref)?;
        }
        if self.atomic_aggregate {
            write!(f, " atomic-aggregate")?;
        }
        if let Some((asn, addr)) = &self.aggregator {
            write!(f, " aggregator {}:{}", asn, addr)?;
        }
        write_list(f, "community", &self.communities, |value| {
            format!("{}:{}", value >> 16, value & 0xFFFF)
        })?;
        write_list(f, "ext-community", &self.ext_communities, |value| {
            value.clone()
        })?;
        write_list(
            f,
            "large-community",
            &self.large_communities,
            |(ga, ld1, ld2)| format!("{}:{}:{}", ga, ld1, ld2),
        )?;
        if let Some(id) = &self.originator_id {
            write!(f, " originator-id {}", id)?;
        }
        write_list(f, "cluster-list", &self.cluster_list, |id| id.to_string())?;
        if let Some(name) = &self.tunnel_encap {
            write!(f, " tunnel-encap {}", quote_word(name))?;
        }
        Ok(())
    }
}

/// ` <keyword> a,b,c`, or nothing for an empty list.
fn write_list<T>(
    f: &mut fmt::Formatter<'_>,
    keyword: &str,
    values: &[T],
    format: impl Fn(&T) -> String,
) -> fmt::Result {
    if values.is_empty() {
        return Ok(());
    }
    let values: Vec<String> = values.iter().map(format).collect();
    write!(f, " {} {}", keyword, quote_word(&values.join(",")))
}

/// Plain ASNs print as a sequence; `{}` a set, `()` a confed sequence, `[]`
/// a confed set. Empty segments are left out.
fn format_as_path(segments: &[AsSegment]) -> String {
    let mut parts = Vec::new();
    for seg in segments.iter().filter(|seg| !seg.asns.is_empty()) {
        let asns: Vec<String> = seg.asns.iter().map(|asn| asn.to_string()).collect();
        match seg.segment_type.brackets() {
            None => parts.push(asns.join(" ")),
            Some((open, close)) => parts.push(format!("{}{}{}", open, asns.join(" "), close)),
        }
    }
    parts.join(" ")
}

/// The inverse of `format_as_path`. Adjacent plain ASNs join one sequence.
fn parse_as_path(text: &str) -> Result<Vec<AsSegment>, String> {
    let invalid = |why: &str| format!("invalid as-path '{}': {}", text, why);
    let mut segments: Vec<AsSegment> = Vec::new();
    let mut open: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(&ch) = chars.peek() {
        let bracket = match ch {
            '{' => Some((AsSegmentType::Set, '}')),
            '(' => Some((AsSegmentType::ConfedSequence, ')')),
            '[' => Some((AsSegmentType::ConfedSet, ']')),
            _ => None,
        };
        if let Some((segment_type, close)) = bracket {
            chars.next();
            if open.is_some() {
                return Err(invalid("nested segment"));
            }
            open = Some(close);
            segments.push(AsSegment {
                segment_type,
                asns: vec![],
            });
        } else if matches!(ch, '}' | ')' | ']') {
            chars.next();
            if open.take() != Some(ch) {
                return Err(invalid("unmatched closing bracket"));
            }
            if segments.last().is_some_and(|seg| seg.asns.is_empty()) {
                return Err(invalid("empty segment"));
            }
        } else if ch.is_whitespace() {
            chars.next();
        } else if ch.is_ascii_digit() {
            let mut digits = String::new();
            while let Some(&digit) = chars.peek() {
                if !digit.is_ascii_digit() {
                    break;
                }
                digits.push(digit);
                chars.next();
            }
            let asn: u32 = digits.parse().map_err(|_| invalid("ASN out of range"))?;
            let in_sequence = open.is_none()
                && segments
                    .last()
                    .is_some_and(|seg| seg.segment_type == AsSegmentType::Sequence);
            match segments.last_mut() {
                Some(seg) if open.is_some() || in_sequence => seg.asns.push(asn),
                _ => segments.push(AsSegment {
                    segment_type: AsSegmentType::Sequence,
                    asns: vec![asn],
                }),
            }
        } else {
            return Err(invalid("unexpected character"));
        }
    }
    if open.is_some() {
        return Err(invalid("unclosed segment"));
    }
    Ok(segments)
}

/// A comma-separated list.
fn parse_list<T>(value: &str, parse: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    value.split(',').map(parse).collect()
}

/// `AA:NN` or a decimal value.
fn parse_community(value: &str) -> Option<u32> {
    if let Ok(number) = value.parse::<u32>() {
        return Some(number);
    }
    let (high, low) = value.split_once(':')?;
    let high = high.parse::<u16>().ok()?;
    let low = low.parse::<u16>().ok()?;
    Some((high as u32) << 16 | low as u32)
}

/// `GA:LD1:LD2`.
fn parse_large_community(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split(':').map(|part| part.parse::<u32>().ok());
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(Some(ga)), Some(Some(ld1)), Some(Some(ld2)), None) => Some((ga, ld1, ld2)),
        _ => None,
    }
}

/// `<asn>:<ipv4>`.
fn parse_aggregator(value: &str) -> Option<(u32, Ipv4Addr)> {
    let (asn, addr) = value.split_once(':')?;
    Some((asn.parse().ok()?, addr.parse().ok()?))
}

/// `originate-ls <type> { ... }` block: a BGP-LS route we originate. Its
/// Identifier is the `bgp-ls` instance-id.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct OriginateLsRoute {
    pub nlri_type: LsNlriKind,
    /// Protocol-ID, RFC 9552 Section 5.2.
    pub protocol: u8,
    pub nexthop: IpAddr,
    /// RFC 2545 link-local next hop, sent beside the global `nexthop`.
    pub link_local: Option<Ipv6Addr>,
    pub local_node: LsNodeBlock,
    /// Link NLRI only.
    pub remote_node: LsNodeBlock,
    /// Link NLRI only.
    pub link: LsLinkBlock,
    /// Prefix NLRI only.
    pub prefix: LsPrefixBlock,
    /// TLVs of the BGP-LS attribute, in order. None for no attribute.
    pub attribute: Option<Vec<LsAttrItem>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LsNlriKind {
    Node,
    Link,
    PrefixV4,
    PrefixV6,
}

impl LsNlriKind {
    fn as_str(self) -> &'static str {
        match self {
            LsNlriKind::Node => "node",
            LsNlriKind::Link => "link",
            LsNlriKind::PrefixV4 => "prefix-v4",
            LsNlriKind::PrefixV6 => "prefix-v6",
        }
    }
}

/// Protocol-ID names, RFC 9552 Section 5.2.
const LS_PROTOCOLS: [(u8, &str); 6] = [
    (1, "isis-l1"),
    (2, "isis-l2"),
    (3, "ospfv2"),
    (4, "direct"),
    (5, "static"),
    (6, "ospfv3"),
];

/// A TLV kept as type and raw value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LsTlvEntry {
    pub tlv_type: u16,
    pub value: Vec<u8>,
}

/// `local-node` / `remote-node` block: Node Descriptor sub-TLVs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LsNodeBlock {
    pub as_number: Option<u32>,
    pub bgp_ls_id: Option<u32>,
    pub ospf_area_id: Option<u32>,
    pub igp_router_id: Option<Vec<u8>>,
    pub tlvs: Vec<LsTlvEntry>,
}

/// `link` block: Link Descriptor TLVs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LsLinkBlock {
    /// Link Local and Remote Identifiers.
    pub ids: Option<(u32, u32)>,
    pub ipv4_interface: Option<Ipv4Addr>,
    pub ipv4_neighbor: Option<Ipv4Addr>,
    pub ipv6_interface: Option<Ipv6Addr>,
    pub ipv6_neighbor: Option<Ipv6Addr>,
    pub multi_topology_id: Vec<u16>,
    pub tlvs: Vec<LsTlvEntry>,
}

/// `prefix` block: Prefix Descriptor TLVs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LsPrefixBlock {
    pub multi_topology_id: Vec<u16>,
    pub ospf_route_type: Option<u8>,
    /// IP Reachability Information: prefix length and prefix bytes.
    pub ip_reachability: Option<Vec<u8>>,
    pub tlvs: Vec<LsTlvEntry>,
}

/// One TLV of the BGP-LS attribute, RFC 9552 Section 5.3. Bandwidths are
/// IEEE floats kept as their bits.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum LsAttrItem {
    NodeFlags(u8),
    NodeOpaque(Vec<u8>),
    NodeName(String),
    IsisAreaId(Vec<u8>),
    LocalIpv4RouterId(Ipv4Addr),
    LocalIpv6RouterId(Ipv6Addr),
    RemoteIpv4RouterId(Ipv4Addr),
    RemoteIpv6RouterId(Ipv6Addr),
    AdminGroup(u32),
    MaxBandwidth(u32),
    MaxReservableBandwidth(u32),
    UnreservedBandwidth([u32; 8]),
    TeDefaultMetric(u32),
    LinkProtection(u16),
    MplsProtocolMask(u8),
    IgpMetric(u32),
    Srlg(Vec<u32>),
    LinkOpaque(Vec<u8>),
    LinkName(String),
    IgpFlags(u8),
    RouteTag(Vec<u32>),
    ExtendedRouteTag(Vec<u64>),
    PrefixMetric(u32),
    OspfForwardingAddress(IpAddr),
    PrefixOpaque(Vec<u8>),
    Tlv(LsTlvEntry),
}

impl fmt::Display for LsAttrItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let join = |values: Vec<String>| values.join(",");
        match self {
            LsAttrItem::NodeFlags(val) => write!(f, "node-flags {}", val),
            LsAttrItem::NodeOpaque(val) => write!(f, "node-opaque {}", format_hex(val)),
            LsAttrItem::NodeName(val) => write!(f, "node-name {}", quote_word(val)),
            LsAttrItem::IsisAreaId(val) => write!(f, "isis-area-id {}", format_hex(val)),
            LsAttrItem::LocalIpv4RouterId(val) => write!(f, "local-ipv4-router-id {}", val),
            LsAttrItem::LocalIpv6RouterId(val) => write!(f, "local-ipv6-router-id {}", val),
            LsAttrItem::RemoteIpv4RouterId(val) => write!(f, "remote-ipv4-router-id {}", val),
            LsAttrItem::RemoteIpv6RouterId(val) => write!(f, "remote-ipv6-router-id {}", val),
            LsAttrItem::AdminGroup(val) => write!(f, "admin-group {}", val),
            LsAttrItem::MaxBandwidth(val) => write!(f, "max-bandwidth {}", format_float(*val)),
            LsAttrItem::MaxReservableBandwidth(val) => {
                write!(f, "max-reservable-bandwidth {}", format_float(*val))
            }
            LsAttrItem::UnreservedBandwidth(vals) => write!(
                f,
                "unreserved-bandwidth {}",
                join(vals.iter().map(|val| format_float(*val)).collect())
            ),
            LsAttrItem::TeDefaultMetric(val) => write!(f, "te-default-metric {}", val),
            LsAttrItem::LinkProtection(val) => write!(f, "link-protection {}", val),
            LsAttrItem::MplsProtocolMask(val) => write!(f, "mpls-protocol-mask {}", val),
            LsAttrItem::IgpMetric(val) => write!(f, "igp-metric {}", val),
            LsAttrItem::Srlg(vals) => write!(f, "srlg {}", join(to_strings(vals))),
            LsAttrItem::LinkOpaque(val) => write!(f, "link-opaque {}", format_hex(val)),
            LsAttrItem::LinkName(val) => write!(f, "link-name {}", quote_word(val)),
            LsAttrItem::IgpFlags(val) => write!(f, "igp-flags {}", val),
            LsAttrItem::RouteTag(vals) => write!(f, "route-tag {}", join(to_strings(vals))),
            LsAttrItem::ExtendedRouteTag(vals) => {
                write!(f, "extended-route-tag {}", join(to_strings(vals)))
            }
            LsAttrItem::PrefixMetric(val) => write!(f, "prefix-metric {}", val),
            LsAttrItem::OspfForwardingAddress(val) => {
                write!(f, "ospf-forwarding-address {}", val)
            }
            LsAttrItem::PrefixOpaque(val) => write!(f, "prefix-opaque {}", format_hex(val)),
            LsAttrItem::Tlv(tlv) => write!(f, "tlv {} {}", tlv.tlv_type, format_hex(&tlv.value)),
        }
    }
}

/// `originate-ls <type> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct OriginateLsBlock {
    pub nlri_type: LsNlriKind,
    pub items: Vec<Item<OriginateLsStmt>>,
}

/// A statement of an `originate-ls` block.
#[derive(Debug, Clone, PartialEq)]
pub enum OriginateLsStmt {
    Protocol(u8),
    Nexthop(IpAddr),
    LinkLocal(Ipv6Addr),
    LocalNode(Vec<Item<LsNodeStmt>>),
    RemoteNode(Vec<Item<LsNodeStmt>>),
    Link(Vec<Item<LsLinkStmt>>),
    Prefix(Vec<Item<LsPrefixStmt>>),
    Attribute(Vec<Item<LsAttrItem>>),
}

/// A statement of a `local-node` or `remote-node` block.
#[derive(Debug, Clone, PartialEq)]
pub enum LsNodeStmt {
    As(u32),
    BgpLsId(u32),
    OspfAreaId(u32),
    IgpRouterId(Vec<u8>),
    Tlv(LsTlvEntry),
}

/// A statement of a `link` block.
#[derive(Debug, Clone, PartialEq)]
pub enum LsLinkStmt {
    LocalId(u32),
    RemoteId(u32),
    Ipv4Interface(Ipv4Addr),
    Ipv4Neighbor(Ipv4Addr),
    Ipv6Interface(Ipv6Addr),
    Ipv6Neighbor(Ipv6Addr),
    MultiTopologyId(Vec<u16>),
    Tlv(LsTlvEntry),
}

/// A statement of a `prefix` block.
#[derive(Debug, Clone, PartialEq)]
pub enum LsPrefixStmt {
    MultiTopologyId(Vec<u16>),
    OspfRouteType(u8),
    /// Prefix length and prefix bytes, and whether the prefix is IPv6.
    IpReachability(Vec<u8>, bool),
    Tlv(LsTlvEntry),
}

impl OriginateLsBlock {
    /// The route the block describes.
    pub fn route(&self) -> OriginateLsRoute {
        let mut route = OriginateLsRoute {
            nlri_type: self.nlri_type,
            protocol: 0,
            nexthop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            link_local: None,
            local_node: LsNodeBlock::default(),
            remote_node: LsNodeBlock::default(),
            link: LsLinkBlock::default(),
            prefix: LsPrefixBlock::default(),
            attribute: None,
        };
        for stmt in stmts(&self.items) {
            match stmt {
                OriginateLsStmt::Protocol(value) => route.protocol = *value,
                OriginateLsStmt::Nexthop(value) => route.nexthop = *value,
                OriginateLsStmt::LinkLocal(value) => route.link_local = Some(*value),
                OriginateLsStmt::LocalNode(items) => route.local_node = node_block(items),
                OriginateLsStmt::RemoteNode(items) => route.remote_node = node_block(items),
                OriginateLsStmt::Link(items) => route.link = link_block(items),
                OriginateLsStmt::Prefix(items) => route.prefix = prefix_block(items),
                OriginateLsStmt::Attribute(items) => {
                    route.attribute = Some(stmts(items).cloned().collect())
                }
            }
        }
        route
    }
}

impl From<&OriginateLsRoute> for OriginateLsBlock {
    fn from(route: &OriginateLsRoute) -> Self {
        let mut stmts = vec![OriginateLsStmt::Protocol(route.protocol)];
        if route.nexthop != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
            stmts.push(OriginateLsStmt::Nexthop(route.nexthop));
        }
        if let Some(addr) = route.link_local {
            stmts.push(OriginateLsStmt::LinkLocal(addr));
        }
        let node = node_stmts(&route.local_node);
        if !node.is_empty() {
            stmts.push(OriginateLsStmt::LocalNode(lines(node)));
        }
        let node = node_stmts(&route.remote_node);
        if !node.is_empty() {
            stmts.push(OriginateLsStmt::RemoteNode(lines(node)));
        }
        let link = link_stmts(&route.link);
        if !link.is_empty() {
            stmts.push(OriginateLsStmt::Link(lines(link)));
        }
        let v6 = route.nlri_type == LsNlriKind::PrefixV6;
        let prefix = prefix_stmts(&route.prefix, v6);
        if !prefix.is_empty() {
            stmts.push(OriginateLsStmt::Prefix(lines(prefix)));
        }
        if let Some(attribute) = &route.attribute {
            stmts.push(OriginateLsStmt::Attribute(lines(attribute.iter().cloned())));
        }
        OriginateLsBlock {
            nlri_type: route.nlri_type,
            items: lines(stmts),
        }
    }
}

fn node_block(items: &[Item<LsNodeStmt>]) -> LsNodeBlock {
    let mut node = LsNodeBlock::default();
    for stmt in stmts(items) {
        match stmt {
            LsNodeStmt::As(value) => node.as_number = Some(*value),
            LsNodeStmt::BgpLsId(value) => node.bgp_ls_id = Some(*value),
            LsNodeStmt::OspfAreaId(value) => node.ospf_area_id = Some(*value),
            LsNodeStmt::IgpRouterId(value) => node.igp_router_id = Some(value.clone()),
            LsNodeStmt::Tlv(tlv) => node.tlvs.push(tlv.clone()),
        }
    }
    node
}

fn link_block(items: &[Item<LsLinkStmt>]) -> LsLinkBlock {
    let mut link = LsLinkBlock::default();
    let mut local_id = 0;
    let mut remote_id = 0;
    for stmt in stmts(items) {
        match stmt {
            LsLinkStmt::LocalId(value) => local_id = *value,
            LsLinkStmt::RemoteId(value) => remote_id = *value,
            LsLinkStmt::Ipv4Interface(value) => link.ipv4_interface = Some(*value),
            LsLinkStmt::Ipv4Neighbor(value) => link.ipv4_neighbor = Some(*value),
            LsLinkStmt::Ipv6Interface(value) => link.ipv6_interface = Some(*value),
            LsLinkStmt::Ipv6Neighbor(value) => link.ipv6_neighbor = Some(*value),
            LsLinkStmt::MultiTopologyId(value) => link.multi_topology_id = value.clone(),
            LsLinkStmt::Tlv(tlv) => link.tlvs.push(tlv.clone()),
        }
    }
    if stmts(items).any(|stmt| matches!(stmt, LsLinkStmt::LocalId(_))) {
        link.ids = Some((local_id, remote_id));
    }
    link
}

fn prefix_block(items: &[Item<LsPrefixStmt>]) -> LsPrefixBlock {
    let mut prefix = LsPrefixBlock::default();
    for stmt in stmts(items) {
        match stmt {
            LsPrefixStmt::MultiTopologyId(value) => prefix.multi_topology_id = value.clone(),
            LsPrefixStmt::OspfRouteType(value) => prefix.ospf_route_type = Some(*value),
            LsPrefixStmt::IpReachability(value, _) => prefix.ip_reachability = Some(value.clone()),
            LsPrefixStmt::Tlv(tlv) => prefix.tlvs.push(tlv.clone()),
        }
    }
    prefix
}

fn node_stmts(node: &LsNodeBlock) -> Vec<LsNodeStmt> {
    let mut stmts = Vec::new();
    if let Some(asn) = node.as_number {
        stmts.push(LsNodeStmt::As(asn));
    }
    if let Some(id) = node.bgp_ls_id {
        stmts.push(LsNodeStmt::BgpLsId(id));
    }
    if let Some(area) = node.ospf_area_id {
        stmts.push(LsNodeStmt::OspfAreaId(area));
    }
    if let Some(id) = &node.igp_router_id {
        stmts.push(LsNodeStmt::IgpRouterId(id.clone()));
    }
    stmts.extend(node.tlvs.iter().cloned().map(LsNodeStmt::Tlv));
    stmts
}

fn link_stmts(link: &LsLinkBlock) -> Vec<LsLinkStmt> {
    let mut stmts = Vec::new();
    if let Some((local, remote)) = link.ids {
        stmts.push(LsLinkStmt::LocalId(local));
        stmts.push(LsLinkStmt::RemoteId(remote));
    }
    if let Some(addr) = link.ipv4_interface {
        stmts.push(LsLinkStmt::Ipv4Interface(addr));
    }
    if let Some(addr) = link.ipv4_neighbor {
        stmts.push(LsLinkStmt::Ipv4Neighbor(addr));
    }
    if let Some(addr) = link.ipv6_interface {
        stmts.push(LsLinkStmt::Ipv6Interface(addr));
    }
    if let Some(addr) = link.ipv6_neighbor {
        stmts.push(LsLinkStmt::Ipv6Neighbor(addr));
    }
    if !link.multi_topology_id.is_empty() {
        stmts.push(LsLinkStmt::MultiTopologyId(link.multi_topology_id.clone()));
    }
    stmts.extend(link.tlvs.iter().cloned().map(LsLinkStmt::Tlv));
    stmts
}

fn prefix_stmts(prefix: &LsPrefixBlock, v6: bool) -> Vec<LsPrefixStmt> {
    let mut stmts = Vec::new();
    if !prefix.multi_topology_id.is_empty() {
        stmts.push(LsPrefixStmt::MultiTopologyId(
            prefix.multi_topology_id.clone(),
        ));
    }
    if let Some(route_type) = prefix.ospf_route_type {
        stmts.push(LsPrefixStmt::OspfRouteType(route_type));
    }
    if let Some(bytes) = &prefix.ip_reachability {
        stmts.push(LsPrefixStmt::IpReachability(bytes.clone(), v6));
    }
    stmts.extend(prefix.tlvs.iter().cloned().map(LsPrefixStmt::Tlv));
    stmts
}

impl fmt::Display for OriginateLsBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header = format!("originate-ls {}", self.nlri_type.as_str());
        write_block(f, &header, &self.items)
    }
}

impl fmt::Display for OriginateLsStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OriginateLsStmt::Protocol(id) => {
                let protocol = LS_PROTOCOLS
                    .iter()
                    .find(|(known, _)| known == id)
                    .map_or_else(|| id.to_string(), |(_, name)| name.to_string());
                write!(f, "protocol {}", protocol)
            }
            OriginateLsStmt::Nexthop(addr) => write!(f, "nexthop {}", addr),
            OriginateLsStmt::LinkLocal(addr) => write!(f, "link-local {}", addr),
            OriginateLsStmt::LocalNode(items) => write_block(f, "local-node", items),
            OriginateLsStmt::RemoteNode(items) => write_block(f, "remote-node", items),
            OriginateLsStmt::Link(items) => write_block(f, "link", items),
            OriginateLsStmt::Prefix(items) => write_block(f, "prefix", items),
            OriginateLsStmt::Attribute(items) => write_block(f, "attribute", items),
        }
    }
}

impl fmt::Display for LsTlvEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tlv {} {}", self.tlv_type, format_hex(&self.value))
    }
}

impl fmt::Display for LsNodeStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LsNodeStmt::As(value) => write!(f, "as {}", value),
            LsNodeStmt::BgpLsId(value) => write!(f, "bgp-ls-id {}", value),
            LsNodeStmt::OspfAreaId(value) => write!(f, "ospf-area-id {}", value),
            LsNodeStmt::IgpRouterId(value) => write!(f, "igp-router-id {}", format_hex(value)),
            LsNodeStmt::Tlv(tlv) => write!(f, "{}", tlv),
        }
    }
}

impl fmt::Display for LsLinkStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LsLinkStmt::LocalId(value) => write!(f, "local-id {}", value),
            LsLinkStmt::RemoteId(value) => write!(f, "remote-id {}", value),
            LsLinkStmt::Ipv4Interface(addr) => write!(f, "ipv4-interface {}", addr),
            LsLinkStmt::Ipv4Neighbor(addr) => write!(f, "ipv4-neighbor {}", addr),
            LsLinkStmt::Ipv6Interface(addr) => write!(f, "ipv6-interface {}", addr),
            LsLinkStmt::Ipv6Neighbor(addr) => write!(f, "ipv6-neighbor {}", addr),
            LsLinkStmt::MultiTopologyId(ids) => {
                write!(f, "multi-topology-id {}", to_strings(ids).join(","))
            }
            LsLinkStmt::Tlv(tlv) => write!(f, "{}", tlv),
        }
    }
}

impl fmt::Display for LsPrefixStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LsPrefixStmt::MultiTopologyId(ids) => {
                write!(f, "multi-topology-id {}", to_strings(ids).join(","))
            }
            LsPrefixStmt::OspfRouteType(value) => write!(f, "ospf-route-type {}", value),
            LsPrefixStmt::IpReachability(bytes, v6) => {
                write!(f, "ip-reachability {}", format_reachability(bytes, *v6))
            }
            LsPrefixStmt::Tlv(tlv) => write!(f, "{}", tlv),
        }
    }
}

fn to_strings<T: ToString>(values: &[T]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// `0x` and lowercase hex digits.
fn format_hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{:02x}", byte)).collect();
    format!("0x{}", digits)
}

fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let digits = text.strip_prefix("0x")?;
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    (0..digits.len())
        .step_by(2)
        .map(|idx| u8::from_str_radix(digits.get(idx..idx + 2)?, 16).ok())
        .collect()
}

/// An IEEE float as a decimal, or its bits in hex when the decimal doesn't
/// parse back to the same bits.
fn format_float(bits: u32) -> String {
    let text = f32::from_bits(bits).to_string();
    match text.parse::<f32>() {
        Ok(value) if value.to_bits() == bits => text,
        _ => format!("0x{:08x}", bits),
    }
}

fn parse_float(text: &str) -> Option<u32> {
    match text.strip_prefix("0x") {
        Some(digits) => u32::from_str_radix(digits, 16).ok(),
        None => text.parse::<f32>().ok().map(f32::to_bits),
    }
}

/// Whether a word prints and parses back unchanged.
pub(crate) fn is_printable_word(word: &str) -> bool {
    !word.contains(|ch: char| ch == '"' || ch.is_control())
}

/// Each statement of `items` quoted where needed.
fn quoted(items: &[Item<String>]) -> Vec<Item<String>> {
    items
        .iter()
        .map(|item| match item {
            Item::Stmt(word) => Item::Stmt(quote_word(word)),
            Item::Comment(text) => Item::Comment(text.clone()),
            Item::Newline => Item::Newline,
        })
        .collect()
}

/// A word, quoted when it is empty or has spaces or config syntax characters.
fn quote_word(word: &str) -> String {
    if word.is_empty() || word.contains(|ch: char| ch.is_whitespace() || "#{}".contains(ch)) {
        format!("\"{}\"", word)
    } else {
        word.to_string()
    }
}

/// IP Reachability Information as `<addr>/<len>`, or hex when the bytes
/// aren't a prefix of that family.
fn format_reachability(bytes: &[u8], v6: bool) -> String {
    let max_len = if v6 { 128 } else { 32 };
    let Some((&len, prefix)) = bytes.split_first() else {
        return format_hex(bytes);
    };
    if len > max_len || prefix.len() != (len as usize).div_ceil(8) {
        return format_hex(bytes);
    }
    let mut octets = [0u8; 16];
    octets[..prefix.len()].copy_from_slice(prefix);
    if v6 {
        format!("{}/{}", Ipv6Addr::from(octets), len)
    } else {
        let addr = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        format!("{}/{}", addr, len)
    }
}

fn parse_reachability(text: &str) -> Option<Vec<u8>> {
    if text.starts_with("0x") {
        return parse_hex(text);
    }
    let (addr, len) = text.split_once('/')?;
    let len: u8 = len.parse().ok()?;
    let (octets, max_len) = match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(addr) => (addr.octets().to_vec(), 32),
        IpAddr::V6(addr) => (addr.octets().to_vec(), 128),
    };
    if len > max_len {
        return None;
    }
    let mut bytes = vec![len];
    bytes.extend_from_slice(&octets[..(len as usize).div_ceil(8)]);
    Some(bytes)
}

/// `peer <NAME> { addr <ADDRESS> ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerBlock {
    pub name: String,
    pub items: Vec<Item<PeerStmt>>,
}

/// A statement of a peer block.
#[derive(Debug, Clone, PartialEq)]
pub enum PeerStmt {
    Setting(Setting),
    Family(FamilyBlock),
    /// `max-prefix N [action terminate|discard]`, for families without one.
    MaxPrefix {
        limit: u32,
        action: MaxPrefixActionKind,
    },
    /// `add-path-send all|disabled`, for families without one.
    AddPathSend(AddPathSendMode),
    GracefulRestart(GracefulRestartBlock),
    Llgr(LlgrBlock),
}

impl PeerBlock {
    pub fn settings(&self) -> impl Iterator<Item = &Setting> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            PeerStmt::Setting(value) => Some(value),
            _ => None,
        })
    }

    pub fn families(&self) -> impl Iterator<Item = &FamilyBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            PeerStmt::Family(value) => Some(value),
            _ => None,
        })
    }

    pub fn families_mut(&mut self) -> impl Iterator<Item = &mut FamilyBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            PeerStmt::Family(value) => Some(value),
            _ => None,
        })
    }

    /// The peer-wide `max-prefix`.
    pub fn max_prefix(&self) -> Option<(u32, MaxPrefixActionKind)> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PeerStmt::MaxPrefix { limit, action } => Some((*limit, *action)),
            _ => None,
        })
    }

    /// The peer-wide `add-path-send`.
    pub fn add_path_send(&self) -> Option<AddPathSendMode> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PeerStmt::AddPathSend(mode) => Some(*mode),
            _ => None,
        })
    }

    pub fn graceful_restart(&self) -> Option<&GracefulRestartBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PeerStmt::GracefulRestart(block) => Some(block),
            _ => None,
        })
    }

    pub fn llgr(&self) -> Option<&LlgrBlock> {
        stmts(&self.items).find_map(|stmt| match stmt {
            PeerStmt::Llgr(block) => Some(block),
            _ => None,
        })
    }

    /// Set `setting`, in place of the one for the same key.
    pub fn set(&mut self, key: PeerKey, setting: Setting) {
        set_stmt(
            &mut self.items,
            PeerStmt::Setting(setting),
            |stmt| matches!(stmt, PeerStmt::Setting(old) if key.matches(old)),
        );
    }

    /// Remove the setting for `key`. Returns whether there was one.
    pub fn unset(&mut self, key: PeerKey) -> bool {
        remove_stmts(
            &mut self.items,
            |stmt| matches!(stmt, PeerStmt::Setting(old) if key.matches(old)),
        )
    }

    /// The `family` block for `afi` and `safi`, added if there is none.
    pub fn family_mut(&mut self, afi: Afi, safi: Safi) -> Option<&mut FamilyBlock> {
        let is_family = |family: &FamilyBlock| family.afi == afi && family.safi == safi;
        if !self.families().any(is_family) {
            let family = FamilyBlock {
                afi,
                safi,
                items: Vec::new(),
            };
            push_block(&mut self.items, PeerStmt::Family(family));
        }
        self.families_mut().find(|family| is_family(family))
    }
}

/// `family <afi> <safi> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct FamilyBlock {
    pub afi: Afi,
    pub safi: Safi,
    pub items: Vec<Item<FamilyDirective>>,
}

impl FamilyBlock {
    /// The directives of the block.
    pub fn directives(&self) -> impl Iterator<Item = &FamilyDirective> {
        stmts(&self.items)
    }
}

/// Directive inside a family block.
#[derive(Debug, Clone, PartialEq)]
pub enum FamilyDirective {
    ExportPolicy(String),
    ImportPolicy(String),
    /// `max-prefix N [action terminate|discard]`. Action defaults to
    /// terminate (matches `MaxPrefixSetting`'s default).
    MaxPrefix {
        limit: u32,
        action: MaxPrefixActionKind,
    },
    /// `add-path-send all|disabled` — RFC 7911 send mode override.
    AddPathSend(AddPathSendMode),
}

/// `action` qualifier on `max-prefix`. Maps to `conf::bgp::MaxPrefixAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxPrefixActionKind {
    Terminate,
    Discard,
}

/// `add-path-send` value. Maps to `conf::bgp::AddPathSend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddPathSendMode {
    All,
    Disabled,
}

/// `graceful-restart { ... }` block (RFC 4724).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GracefulRestartBlock {
    pub items: Vec<Item<GracefulRestartStmt>>,
}

/// A statement of a `graceful-restart` block.
#[derive(Debug, Clone, PartialEq)]
pub enum GracefulRestartStmt {
    Enabled(bool),
    /// Seconds.
    RestartTime(u16),
}

impl GracefulRestartBlock {
    pub fn enabled(&self) -> Option<bool> {
        stmts(&self.items).find_map(|stmt| match stmt {
            GracefulRestartStmt::Enabled(value) => Some(*value),
            _ => None,
        })
    }

    pub fn restart_time(&self) -> Option<u16> {
        stmts(&self.items).find_map(|stmt| match stmt {
            GracefulRestartStmt::RestartTime(value) => Some(*value),
            _ => None,
        })
    }
}

/// `llgr { ... }` block (RFC 9494).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LlgrBlock {
    pub items: Vec<Item<LlgrStmt>>,
}

/// A statement of an `llgr` block.
#[derive(Debug, Clone, PartialEq)]
pub enum LlgrStmt {
    Enabled(bool),
    /// Seconds.
    StaleTime(u32),
    Family(Afi, Safi),
}

impl LlgrBlock {
    pub fn enabled(&self) -> Option<bool> {
        stmts(&self.items).find_map(|stmt| match stmt {
            LlgrStmt::Enabled(value) => Some(*value),
            _ => None,
        })
    }

    pub fn stale_time(&self) -> Option<u32> {
        stmts(&self.items).find_map(|stmt| match stmt {
            LlgrStmt::StaleTime(value) => Some(*value),
            _ => None,
        })
    }

    pub fn families(&self) -> impl Iterator<Item = (Afi, Safi)> + '_ {
        stmts(&self.items).filter_map(|stmt| match stmt {
            LlgrStmt::Family(afi, safi) => Some((*afi, *safi)),
            _ => None,
        })
    }
}

/// `policy <name> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyBlock {
    pub name: String,
    pub items: Vec<Item<PolicyRule>>,
}

impl PolicyBlock {
    /// The rules of the policy.
    pub fn rules(&self) -> impl Iterator<Item = &PolicyRule> {
        stmts(&self.items)
    }
}

/// Rule inside a policy block. Two surfaces coexist: shorthand `match SET
/// ACTION` / `default ACTION` for the common case, and full `statement
/// { ... }` blocks for the rest of `StatementConfig`.
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyRule {
    /// `match <prefix-set> <accept|reject>` shorthand.
    Match { set_name: String, action: String },
    /// `default <accept|reject>` shorthand.
    Default { action: String },
    /// Full statement block.
    Statement(StatementBlock),
}

/// Full statement block with arbitrary match clauses, set clauses, and a
/// final disposition. Mirrors `conf::bgp::StatementConfig`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StatementBlock {
    pub name: Option<String>,
    pub items: Vec<Item<StatementStmt>>,
}

/// A statement of a policy `statement { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub enum StatementStmt {
    Match(MatchClause),
    Set(SetClause),
    Disposition(Disposition),
}

impl StatementBlock {
    pub fn matches(&self) -> impl Iterator<Item = &MatchClause> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            StatementStmt::Match(value) => Some(value),
            _ => None,
        })
    }

    pub fn sets(&self) -> impl Iterator<Item = &SetClause> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            StatementStmt::Set(value) => Some(value),
            _ => None,
        })
    }

    /// The `accept` or `reject` of the statement.
    pub fn disposition(&self) -> Option<Disposition> {
        stmts(&self.items).find_map(|stmt| match stmt {
            StatementStmt::Disposition(disposition) => Some(*disposition),
            _ => None,
        })
    }
}

/// Match clause inside a statement block. Each variant maps to a single
/// `ConditionsConfig` field.
#[derive(Debug, Clone, PartialEq)]
pub enum MatchClause {
    PrefixSet(MatchSetRef),
    NeighborSet(MatchSetRef),
    AsPathSet(MatchSetRef),
    CommunitySet(MatchSetRef),
    ExtCommunitySet(MatchSetRef),
    LargeCommunitySet(MatchSetRef),
    Prefix(String),
    Neighbor(String),
    HasAsn(u32),
    RouteType(String),
    Community(String),
    Rpki(RpkiValidationKind),
    AfiSafi(String),
    LsNlriType(String),
    LsProtocolId(String),
    LsInstanceId(u64),
    LsNodeAs(u32),
    LsNodeRouterId(String),
    /// Has a tunnel: the attribute or an Encapsulation extended community.
    TunnelEncap,
    /// `ip-in-ip`.
    TunnelType(String),
    TunnelColor(u32),
}

/// Reference to a defined-set in a match clause.
#[derive(Debug, Clone, PartialEq)]
pub struct MatchSetRef {
    pub set_name: String,
    pub option: MatchOptionKind,
}

/// `any` (default), `all`, or `invert` modifier on a defined-set match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchOptionKind {
    Any,
    All,
    Invert,
}

/// RFC 6811 RPKI validation states recognized in match / set clauses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpkiValidationKind {
    Valid,
    Invalid,
    NotFound,
}

/// Set clause inside a statement block. Each variant maps to a single
/// `ActionsConfig` field.
#[derive(Debug, Clone, PartialEq)]
pub enum SetClause {
    LocalPref(u32),
    Med(MedSet),
    Community(CommunityOp),
    ExtCommunity(CommunityOp),
    LargeCommunity(CommunityOp),
    SetRpkiState(RpkiValidationKind),
    TunnelEncap(TunnelEncapSet),
}

/// `set tunnel-encap <tunnel-set|remove|remove-type <type>>`.
#[derive(Debug, Clone, PartialEq)]
pub enum TunnelEncapSet {
    /// Name of a tunnel-set.
    Set(String),
    Remove,
    /// `ip-in-ip`.
    RemoveType(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum MedSet {
    Set(u32),
    Remove,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommunityOp {
    pub op: CommunityOpKind,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityOpKind {
    Add,
    Remove,
    Replace,
}

/// Final disposition of a statement: `accept` or `reject`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Accept,
    Reject,
}

/// `prefix-list <name> { ... }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct PrefixListBlock {
    pub name: String,
    pub items: Vec<Item<PrefixListEntry>>,
}

impl PrefixListBlock {
    /// The entries of the prefix list.
    pub fn prefixes(&self) -> impl Iterator<Item = &PrefixListEntry> {
        stmts(&self.items)
    }
}

/// One entry in a `prefix-list` block. The optional `range` lets an
/// operator widen or narrow the match: `prefix exact` matches only the
/// configured masklen; `prefix ge N le M` matches masklens in `[N, M]`.
#[derive(Debug, Clone, PartialEq)]
pub struct PrefixListEntry {
    pub prefix: String,
    pub range: Option<MasklengthRange>,
}

/// Optional masklength qualifier on a prefix-list entry.
#[derive(Debug, Clone, PartialEq)]
pub enum MasklengthRange {
    /// `prefix exact` -- matches only the prefix's own masklen.
    Exact,
    /// `prefix [ge N] [le M]` -- at least one of `ge`/`le` is `Some`.
    /// `ge` defaults to the prefix's masklen; `le` defaults to the AFI max.
    Range { ge: Option<u8>, le: Option<u8> },
}

/// `neighbor-set <name> { ADDR; ADDR }` block. Entries are IP literals
/// (parsing accepts any token; the runtime validates the address shape).
#[derive(Debug, Clone, PartialEq)]
pub struct NeighborSetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `as-path-set <name> { "REGEX"; "REGEX" }` block. Entries are
/// quote-wrapped regex strings; parser strips the quotes.
#[derive(Debug, Clone, PartialEq)]
pub struct AsPathSetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `community-set <name> { AA:NN; AA:NN }` block. Entry shape is a
/// 32-bit community in `AA:NN` notation; parser stores it as a token.
#[derive(Debug, Clone, PartialEq)]
pub struct CommunitySetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `ext-community-set <name> { rt:AA:NN; soo:AA:NN }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct ExtCommunitySetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `large-community-set <name> { GA:LD1:LD2 }` block.
#[derive(Debug, Clone, PartialEq)]
pub struct LargeCommunitySetBlock {
    pub name: String,
    pub items: Vec<Item<String>>,
}

/// `tunnel-set <name> { tunnel ip-in-ip { ... } }` block (RFC 9012).
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelSetBlock {
    pub name: String,
    pub items: Vec<Item<TunnelBlock>>,
}

impl TunnelSetBlock {
    pub fn tunnels(&self) -> impl Iterator<Item = &TunnelBlock> {
        stmts(&self.items)
    }
}

/// `tunnel ip-in-ip { ... }` block of a tunnel-set. IP-in-IP is the only
/// tunnel type a tunnel-set takes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TunnelBlock {
    pub items: Vec<Item<TunnelStmt>>,
}

/// A statement of a `tunnel ip-in-ip` block.
#[derive(Debug, Clone, PartialEq)]
pub enum TunnelStmt {
    Endpoint(TunnelEndpointConfig),
    Color(u32),
    Protocol(TunnelProtocol),
    Ds(u8),
}

/// Tunnel egress endpoint of a `tunnel` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelEndpointConfig {
    NextHop,
    Addr(IpAddr),
}

/// Payload of an IP-in-IP tunnel (RFC 9012 Section 3.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelProtocol {
    Ipv4,
    Ipv6,
}

impl TunnelBlock {
    pub fn endpoint(&self) -> Option<TunnelEndpointConfig> {
        stmts(&self.items).find_map(|stmt| match stmt {
            TunnelStmt::Endpoint(endpoint) => Some(*endpoint),
            _ => None,
        })
    }

    pub fn colors(&self) -> impl Iterator<Item = u32> + '_ {
        stmts(&self.items).filter_map(|stmt| match stmt {
            TunnelStmt::Color(color) => Some(*color),
            _ => None,
        })
    }

    pub fn protocols(&self) -> impl Iterator<Item = TunnelProtocol> + '_ {
        stmts(&self.items).filter_map(|stmt| match stmt {
            TunnelStmt::Protocol(protocol) => Some(*protocol),
            _ => None,
        })
    }

    pub fn ds(&self) -> Option<u8> {
        stmts(&self.items).find_map(|stmt| match stmt {
            TunnelStmt::Ds(ds) => Some(*ds),
            _ => None,
        })
    }
}

/// `bmp-server <ADDR> { ... }` block. Mirrors `conf::bgp::BmpConfig`.
#[derive(Debug, Clone, PartialEq)]
pub struct BmpServerBlock {
    pub addr: String,
    pub items: Vec<Item<BmpServerStmt>>,
}

/// A statement of a `bmp-server` block.
#[derive(Debug, Clone, PartialEq)]
pub enum BmpServerStmt {
    StatisticsTimeout(u64),
}

impl BmpServerBlock {
    /// The `statistics-timeout` of the block.
    pub fn statistics_timeout(&self) -> Option<u64> {
        stmts(&self.items).next().map(|stmt| match stmt {
            BmpServerStmt::StatisticsTimeout(value) => *value,
        })
    }
}

/// `bgp-ls { ... }` block. Mirrors operational fields of `conf::bgp::BgpLsConfig`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct BgpLsBlock {
    pub items: Vec<Item<BgpLsStmt>>,
}

/// A statement of a `bgp-ls` block.
#[derive(Debug, Clone, PartialEq)]
pub enum BgpLsStmt {
    InstanceId(u64),
    MaxLsEntries(u32),
}

impl BgpLsStmt {
    /// The key this statement sets.
    pub fn key(&self) -> BgpLsKey {
        match self {
            BgpLsStmt::InstanceId(_) => BgpLsKey::InstanceId,
            BgpLsStmt::MaxLsEntries(_) => BgpLsKey::MaxLsEntries,
        }
    }
}

impl BgpLsBlock {
    /// The `instance-id` of the block.
    pub fn instance_id(&self) -> Option<u64> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpLsStmt::InstanceId(value) => Some(*value),
            _ => None,
        })
    }

    /// The `max-ls-entries` of the block.
    pub fn max_ls_entries(&self) -> Option<u32> {
        stmts(&self.items).find_map(|stmt| match stmt {
            BgpLsStmt::MaxLsEntries(value) => Some(*value),
            _ => None,
        })
    }
}

/// `telemetry { ... }` block. Mirrors `conf::bgp::TelemetryConfig`.
/// `json` and `cloudwatch-emf` are mutually exclusive (both render metrics to
/// the same stdout stream); enforced at parse time.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TelemetryBlock {
    pub items: Vec<Item<TelemetryStmt>>,
}

/// A statement of a `telemetry` block.
#[derive(Debug, Clone, PartialEq)]
pub enum TelemetryStmt {
    Json(JsonBlock),
    CloudwatchEmf(CloudwatchEmfBlock),
    Prometheus(PrometheusBlock),
}

impl TelemetryBlock {
    pub fn json_blocks(&self) -> impl Iterator<Item = &JsonBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            TelemetryStmt::Json(value) => Some(value),
            _ => None,
        })
    }

    pub fn cloudwatch_emf_blocks(&self) -> impl Iterator<Item = &CloudwatchEmfBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            TelemetryStmt::CloudwatchEmf(value) => Some(value),
            _ => None,
        })
    }

    pub fn prometheus_blocks(&self) -> impl Iterator<Item = &PrometheusBlock> {
        stmts(&self.items).filter_map(|stmt| match stmt {
            TelemetryStmt::Prometheus(value) => Some(value),
            _ => None,
        })
    }

    pub fn prometheus_blocks_mut(&mut self) -> impl Iterator<Item = &mut PrometheusBlock> {
        stmts_mut(&mut self.items).filter_map(|stmt| match stmt {
            TelemetryStmt::Prometheus(value) => Some(value),
            _ => None,
        })
    }

    /// Whether the block has a `json` block.
    pub fn json(&self) -> bool {
        self.json_blocks().next().is_some()
    }

    /// The `cloudwatch-emf` block.
    pub fn cloudwatch_emf(&self) -> Option<&CloudwatchEmfBlock> {
        self.cloudwatch_emf_blocks().next()
    }

    /// The `prometheus` block.
    pub fn prometheus(&self) -> Option<&PrometheusBlock> {
        self.prometheus_blocks().next()
    }
}

/// `json { }` sub-block of telemetry. It has no statements.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct JsonBlock {
    pub items: Vec<Item<NoStmt>>,
}

/// The statements of a block that has none.
#[derive(Debug, Clone, PartialEq)]
pub enum NoStmt {}

/// `cloudwatch-emf { ... }` sub-block of telemetry.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CloudwatchEmfBlock {
    pub items: Vec<Item<CloudwatchEmfStmt>>,
}

/// A statement of a `cloudwatch-emf` block.
#[derive(Debug, Clone, PartialEq)]
pub enum CloudwatchEmfStmt {
    Namespace(String),
}

impl CloudwatchEmfBlock {
    /// The `namespace` of the block.
    pub fn namespace(&self) -> Option<&str> {
        stmts(&self.items).next().map(|stmt| match stmt {
            CloudwatchEmfStmt::Namespace(value) => value.as_str(),
        })
    }
}

/// `prometheus { ... }` sub-block of telemetry. `listen` defaults to
/// 127.0.0.1:9273 when omitted.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PrometheusBlock {
    pub items: Vec<Item<PrometheusStmt>>,
}

/// A statement of a `prometheus` block.
#[derive(Debug, Clone, PartialEq)]
pub enum PrometheusStmt {
    Listen(String),
}

impl PrometheusBlock {
    /// The `listen` of the block.
    pub fn listen(&self) -> Option<&str> {
        stmts(&self.items).next().map(|stmt| match stmt {
            PrometheusStmt::Listen(value) => value.as_str(),
        })
    }
}

/// `rpki-cache <ADDR> { ... }` block. Mirrors `conf::bgp::RpkiCacheConfig`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RpkiCacheBlock {
    pub addr: String,
    pub items: Vec<Item<RpkiCacheStmt>>,
}

/// A statement of an `rpki-cache` block.
#[derive(Debug, Clone, PartialEq)]
pub enum RpkiCacheStmt {
    Preference(u8),
    Transport(TransportType),
    SshUsername(String),
    SshPrivateKeyFile(String),
    SshKnownHostsFile(String),
    RetryInterval(u64),
    RefreshInterval(u64),
    ExpireInterval(u64),
}

impl RpkiCacheStmt {
    pub fn key(&self) -> RpkiCacheKey {
        match self {
            RpkiCacheStmt::Preference(_) => RpkiCacheKey::Preference,
            RpkiCacheStmt::Transport(_) => RpkiCacheKey::Transport,
            RpkiCacheStmt::SshUsername(_) => RpkiCacheKey::SshUsername,
            RpkiCacheStmt::SshPrivateKeyFile(_) => RpkiCacheKey::SshPrivateKeyFile,
            RpkiCacheStmt::SshKnownHostsFile(_) => RpkiCacheKey::SshKnownHostsFile,
            RpkiCacheStmt::RetryInterval(_) => RpkiCacheKey::RetryInterval,
            RpkiCacheStmt::RefreshInterval(_) => RpkiCacheKey::RefreshInterval,
            RpkiCacheStmt::ExpireInterval(_) => RpkiCacheKey::ExpireInterval,
        }
    }

    /// Parse the statement for `key` from its value.
    pub fn parse(key: RpkiCacheKey, value: &str) -> Result<RpkiCacheStmt, String> {
        let name = key.as_str();
        Ok(match key {
            RpkiCacheKey::Preference => RpkiCacheStmt::Preference(parse_value(name, Some(value))?),
            RpkiCacheKey::Transport => RpkiCacheStmt::Transport(parse_value(name, Some(value))?),
            RpkiCacheKey::SshUsername => RpkiCacheStmt::SshUsername(value.to_string()),
            RpkiCacheKey::SshPrivateKeyFile => RpkiCacheStmt::SshPrivateKeyFile(value.to_string()),
            RpkiCacheKey::SshKnownHostsFile => RpkiCacheStmt::SshKnownHostsFile(value.to_string()),
            RpkiCacheKey::RetryInterval => {
                RpkiCacheStmt::RetryInterval(parse_value(name, Some(value))?)
            }
            RpkiCacheKey::RefreshInterval => {
                RpkiCacheStmt::RefreshInterval(parse_value(name, Some(value))?)
            }
            RpkiCacheKey::ExpireInterval => {
                RpkiCacheStmt::ExpireInterval(parse_value(name, Some(value))?)
            }
        })
    }
}

impl RpkiCacheBlock {
    /// The statement for `key`.
    pub fn get(&self, key: RpkiCacheKey) -> Option<&RpkiCacheStmt> {
        stmts(&self.items).find(|stmt| stmt.key() == key)
    }

    pub fn preference(&self) -> Option<u8> {
        match self.get(RpkiCacheKey::Preference) {
            Some(RpkiCacheStmt::Preference(value)) => Some(*value),
            _ => None,
        }
    }

    pub fn transport(&self) -> Option<TransportType> {
        match self.get(RpkiCacheKey::Transport) {
            Some(RpkiCacheStmt::Transport(value)) => Some(value.clone()),
            _ => None,
        }
    }

    pub fn ssh_username(&self) -> Option<&str> {
        match self.get(RpkiCacheKey::SshUsername) {
            Some(RpkiCacheStmt::SshUsername(value)) => Some(value),
            _ => None,
        }
    }

    pub fn ssh_private_key_file(&self) -> Option<&str> {
        match self.get(RpkiCacheKey::SshPrivateKeyFile) {
            Some(RpkiCacheStmt::SshPrivateKeyFile(value)) => Some(value),
            _ => None,
        }
    }

    pub fn ssh_known_hosts_file(&self) -> Option<&str> {
        match self.get(RpkiCacheKey::SshKnownHostsFile) {
            Some(RpkiCacheStmt::SshKnownHostsFile(value)) => Some(value),
            _ => None,
        }
    }

    pub fn retry_interval(&self) -> Option<u64> {
        match self.get(RpkiCacheKey::RetryInterval) {
            Some(RpkiCacheStmt::RetryInterval(value)) => Some(*value),
            _ => None,
        }
    }

    pub fn refresh_interval(&self) -> Option<u64> {
        match self.get(RpkiCacheKey::RefreshInterval) {
            Some(RpkiCacheStmt::RefreshInterval(value)) => Some(*value),
            _ => None,
        }
    }

    pub fn expire_interval(&self) -> Option<u64> {
        match self.get(RpkiCacheKey::ExpireInterval) {
            Some(RpkiCacheStmt::ExpireInterval(value)) => Some(*value),
            _ => None,
        }
    }
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Setting::Asn(v) => write!(f, "asn {}", v),
            Setting::RouterId(v) => write!(f, "router-id {}", v),
            Setting::ListenAddr(v) => write!(f, "listen-addr {}", quote_word(v)),
            Setting::LogLevel(v) => write!(f, "log-level {}", quote_word(v)),
            Setting::HoldTime(v) => write!(f, "hold-time {}", v),
            Setting::ConnectRetry(v) => write!(f, "connect-retry {}", v),
            Setting::ClusterId(v) => write!(f, "cluster-id {}", v),
            Setting::SysName(v) => write!(f, "sys-name {}", quote_word(v)),
            Setting::SysDescr(v) => write!(f, "sys-descr {}", quote_word(v)),
            Setting::EnhancedRrStaleTtl(v) => write!(f, "enhanced-rr-stale-ttl {}", v),
            Setting::Address(v) => write!(f, "addr {}", quote_word(v)),
            Setting::RemoteAs(v) => write!(f, "remote-as {}", v),
            Setting::Port(v) => write!(f, "port {}", v),
            Setting::Md5KeyFile(v) => write!(f, "md5-key-file {}", quote_word(v)),
            Setting::TtlMin(v) => write!(f, "ttl-min {}", v),
            Setting::LocalAddr(v) => write!(f, "local-addr {}", v),
            Setting::NextHopSelf(v) => write!(f, "next-hop-self {}", v),
            Setting::Passive(v) => write!(f, "passive {}", v),
            Setting::RrClient(v) => write!(f, "rr-client {}", v),
            Setting::RsClient(v) => write!(f, "rs-client {}", v),
            Setting::GracefulShutdown(v) => write!(f, "graceful-shutdown {}", v),
            Setting::Originate(r) => write!(f, "{}", r),
            Setting::DelayOpenTimeSecs(v) => write!(f, "delay-open-time-secs {}", v),
            Setting::IdleHoldTimeSecs(v) => write!(f, "idle-hold-time-secs {}", v),
            Setting::DampPeerOscillations(v) => write!(f, "damp-peer-oscillations {}", v),
            Setting::AllowAutomaticStop(v) => write!(f, "allow-automatic-stop {}", v),
            Setting::SendNotificationWithoutOpen(v) => {
                write!(f, "send-notification-without-open {}", v)
            }
            Setting::MinRouteAdvertisementIntervalSecs(v) => {
                write!(f, "min-route-advertisement-interval-secs {}", v)
            }
            Setting::EnforceFirstAs(v) => write!(f, "enforce-first-as {}", v),
            Setting::SendRpkiCommunity(v) => write!(f, "send-rpki-community {}", v),
            Setting::TunnelEncapAccept(v) => write!(f, "tunnel-encap-accept {}", v),
            Setting::TunnelEncapSend(v) => write!(f, "tunnel-encap-send {}", v),
            Setting::ExtendedNextHop(v) => write!(f, "extended-next-hop {}", v),
            Setting::AdminDown(v) => write!(f, "admin-down {}", v),
            Setting::AddPathReceive(v) => write!(f, "add-path-receive {}", v),
        }
    }
}

impl fmt::Display for FamilyDirective {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FamilyDirective::ExportPolicy(name) => write!(f, "export policy {}", quote_word(name)),
            FamilyDirective::ImportPolicy(name) => write!(f, "import policy {}", quote_word(name)),
            FamilyDirective::MaxPrefix { limit, action } => write_max_prefix(f, *limit, *action),
            FamilyDirective::AddPathSend(mode) => write!(f, "add-path-send {}", mode),
        }
    }
}

fn write_max_prefix(
    f: &mut fmt::Formatter<'_>,
    limit: u32,
    action: MaxPrefixActionKind,
) -> fmt::Result {
    match action {
        MaxPrefixActionKind::Terminate => write!(f, "max-prefix {}", limit),
        MaxPrefixActionKind::Discard => write!(f, "max-prefix {} action discard", limit),
    }
}

impl fmt::Display for AddPathSendMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddPathSendMode::All => write!(f, "all"),
            AddPathSendMode::Disabled => write!(f, "disabled"),
        }
    }
}

impl fmt::Display for GracefulRestartBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "graceful-restart", &self.items)
    }
}

impl fmt::Display for GracefulRestartStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GracefulRestartStmt::Enabled(value) => write!(f, "enabled {}", value),
            GracefulRestartStmt::RestartTime(value) => write!(f, "restart-time {}", value),
        }
    }
}

impl fmt::Display for LlgrBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "llgr", &self.items)
    }
}

impl fmt::Display for LlgrStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LlgrStmt::Enabled(value) => write!(f, "enabled {}", value),
            LlgrStmt::StaleTime(value) => write!(f, "stale-time {}", value),
            LlgrStmt::Family(afi, safi) => {
                write!(f, "family {} {}", afi.as_config_str(), safi.as_config_str())
            }
        }
    }
}

impl fmt::Display for PolicyRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyRule::Match { set_name, action } => {
                write!(f, "match {} {}", quote_word(set_name), quote_word(action))
            }
            PolicyRule::Default { action } => write!(f, "default {}", quote_word(action)),
            PolicyRule::Statement(block) => write!(f, "{}", block),
        }
    }
}

impl fmt::Display for FamilyBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header = format!(
            "family {} {}",
            self.afi.as_config_str(),
            self.safi.as_config_str()
        );
        write_block(f, &header, &self.items)
    }
}

impl fmt::Display for PolicyBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("policy {}", quote_word(&self.name)),
            &self.items,
        )
    }
}

impl fmt::Display for StatementBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write_block(f, &format!("statement {}", quote_word(name)), &self.items),
            None => write_block(f, "statement", &self.items),
        }
    }
}

impl fmt::Display for StatementStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StatementStmt::Match(clause) => write!(f, "{}", clause),
            StatementStmt::Set(clause) => write!(f, "{}", clause),
            StatementStmt::Disposition(Disposition::Accept) => write!(f, "accept"),
            StatementStmt::Disposition(Disposition::Reject) => write!(f, "reject"),
        }
    }
}
impl fmt::Display for MatchSetRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.option {
            MatchOptionKind::Any => write!(f, "{}", quote_word(&self.set_name)),
            MatchOptionKind::All => write!(f, "{} all", quote_word(&self.set_name)),
            MatchOptionKind::Invert => write!(f, "{} invert", quote_word(&self.set_name)),
        }
    }
}

impl fmt::Display for MatchClause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MatchClause::PrefixSet(r) => write!(f, "match prefix-set {}", r),
            MatchClause::NeighborSet(r) => write!(f, "match neighbor-set {}", r),
            MatchClause::AsPathSet(r) => write!(f, "match as-path-set {}", r),
            MatchClause::CommunitySet(r) => write!(f, "match community-set {}", r),
            MatchClause::ExtCommunitySet(r) => write!(f, "match ext-community-set {}", r),
            MatchClause::LargeCommunitySet(r) => write!(f, "match large-community-set {}", r),
            MatchClause::Prefix(s) => write!(f, "match prefix {}", quote_word(s)),
            MatchClause::Neighbor(s) => write!(f, "match neighbor {}", quote_word(s)),
            MatchClause::HasAsn(v) => write!(f, "match has-asn {}", v),
            MatchClause::RouteType(s) => write!(f, "match route-type {}", quote_word(s)),
            MatchClause::Community(s) => write!(f, "match community {}", quote_word(s)),
            MatchClause::Rpki(v) => write!(f, "match rpki {}", rpki_validation_to_str(*v)),
            MatchClause::AfiSafi(s) => write!(f, "match afi-safi {}", quote_word(s)),
            MatchClause::LsNlriType(s) => write!(f, "match ls-nlri-type {}", quote_word(s)),
            MatchClause::LsProtocolId(s) => write!(f, "match ls-protocol-id {}", quote_word(s)),
            MatchClause::LsInstanceId(v) => write!(f, "match ls-instance-id {}", v),
            MatchClause::LsNodeAs(v) => write!(f, "match ls-node-as {}", v),
            MatchClause::LsNodeRouterId(s) => {
                write!(f, "match ls-node-router-id {}", quote_word(s))
            }
            MatchClause::TunnelEncap => write!(f, "match tunnel-encap"),
            MatchClause::TunnelType(s) => write!(f, "match tunnel-type {}", quote_word(s)),
            MatchClause::TunnelColor(v) => write!(f, "match tunnel-color {}", v),
        }
    }
}

impl fmt::Display for SetClause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SetClause::LocalPref(value) => write!(f, "set local-pref {}", value),
            SetClause::Med(MedSet::Set(v)) => write!(f, "set med {}", v),
            SetClause::Med(MedSet::Remove) => write!(f, "set med remove"),
            SetClause::Community(op) => write_community_set(f, "community", op),
            SetClause::ExtCommunity(op) => write_community_set(f, "ext-community", op),
            SetClause::LargeCommunity(op) => write_community_set(f, "large-community", op),
            SetClause::SetRpkiState(v) => {
                write!(f, "set rpki-state {}", rpki_validation_to_str(*v))
            }
            SetClause::TunnelEncap(TunnelEncapSet::Set(name)) => {
                write!(f, "set tunnel-encap {}", quote_word(name))
            }
            SetClause::TunnelEncap(TunnelEncapSet::Remove) => write!(f, "set tunnel-encap remove"),
            SetClause::TunnelEncap(TunnelEncapSet::RemoveType(s)) => {
                write!(f, "set tunnel-encap remove-type {}", s)
            }
        }
    }
}

fn write_community_set(f: &mut fmt::Formatter<'_>, keyword: &str, op: &CommunityOp) -> fmt::Result {
    let op_str = match op.op {
        CommunityOpKind::Add => "add",
        CommunityOpKind::Remove => "remove",
        CommunityOpKind::Replace => "replace",
    };
    write!(f, "set {} {}", keyword, op_str)?;
    for v in &op.values {
        write!(f, " {}", quote_word(v))?;
    }
    Ok(())
}

fn rpki_validation_to_str(v: RpkiValidationKind) -> &'static str {
    match v {
        RpkiValidationKind::Valid => "valid",
        RpkiValidationKind::Invalid => "invalid",
        RpkiValidationKind::NotFound => "not-found",
    }
}

impl fmt::Display for PrefixListBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("prefix-list {}", quote_word(&self.name)),
            &self.items,
        )
    }
}
impl fmt::Display for PrefixListEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.range {
            None => write!(f, "{}", quote_word(&self.prefix)),
            Some(MasklengthRange::Exact) => write!(f, "{} exact", quote_word(&self.prefix)),
            Some(MasklengthRange::Range { ge, le }) => {
                write!(f, "{}", quote_word(&self.prefix))?;
                if let Some(g) = ge {
                    write!(f, " ge {}", g)?;
                }
                if let Some(l) = le {
                    write!(f, " le {}", l)?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for NeighborSetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("neighbor-set {}", quote_word(&self.name)),
            &quoted(&self.items),
        )
    }
}

impl fmt::Display for AsPathSetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // AS-path patterns can contain whitespace; quote them so each one
        // stays a single token.
        let items: Vec<Item<String>> = self
            .items
            .iter()
            .map(|item| match item {
                Item::Stmt(pattern) => Item::Stmt(format!("\"{}\"", pattern)),
                Item::Comment(text) => Item::Comment(text.clone()),
                Item::Newline => Item::Newline,
            })
            .collect();
        write_block(
            f,
            &format!("as-path-set {}", quote_word(&self.name)),
            &items,
        )
    }
}

impl fmt::Display for CommunitySetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("community-set {}", quote_word(&self.name)),
            &quoted(&self.items),
        )
    }
}

impl fmt::Display for ExtCommunitySetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("ext-community-set {}", quote_word(&self.name)),
            &quoted(&self.items),
        )
    }
}

impl fmt::Display for LargeCommunitySetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("large-community-set {}", quote_word(&self.name)),
            &quoted(&self.items),
        )
    }
}

impl fmt::Display for TunnelSetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("tunnel-set {}", quote_word(&self.name)),
            &self.items,
        )
    }
}

impl fmt::Display for TunnelBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "tunnel ip-in-ip", &self.items)
    }
}

impl fmt::Display for TunnelStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelStmt::Endpoint(endpoint) => write!(f, "endpoint {}", endpoint),
            TunnelStmt::Color(color) => write!(f, "color {}", color),
            TunnelStmt::Protocol(protocol) => write!(f, "protocol {}", protocol),
            TunnelStmt::Ds(ds) => write!(f, "ds {}", ds),
        }
    }
}

impl fmt::Display for TunnelEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelEndpointConfig::NextHop => write!(f, "next-hop"),
            TunnelEndpointConfig::Addr(addr) => write!(f, "{}", addr),
        }
    }
}

impl FromStr for TunnelEndpointConfig {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "next-hop" {
            return Ok(TunnelEndpointConfig::NextHop);
        }
        s.parse()
            .map(TunnelEndpointConfig::Addr)
            .map_err(|_| "expected an address or next-hop".to_string())
    }
}

impl fmt::Display for TunnelProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelProtocol::Ipv4 => write!(f, "ipv4"),
            TunnelProtocol::Ipv6 => write!(f, "ipv6"),
        }
    }
}

impl FromStr for TunnelProtocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ipv4" => Ok(TunnelProtocol::Ipv4),
            "ipv6" => Ok(TunnelProtocol::Ipv6),
            _ => Err("expected ipv4 or ipv6".to_string()),
        }
    }
}

impl fmt::Display for BgpLsBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "bgp-ls", &self.items)
    }
}

impl fmt::Display for BgpLsStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BgpLsStmt::InstanceId(value) => write!(f, "instance-id {}", value),
            BgpLsStmt::MaxLsEntries(value) => write!(f, "max-ls-entries {}", value),
        }
    }
}

impl fmt::Display for TelemetryBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "telemetry", &self.items)
    }
}

impl fmt::Display for TelemetryStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TelemetryStmt::Json(block) => write_block(f, "json", &block.items),
            TelemetryStmt::CloudwatchEmf(block) => write_block(f, "cloudwatch-emf", &block.items),
            TelemetryStmt::Prometheus(block) => write_block(f, "prometheus", &block.items),
        }
    }
}

impl fmt::Display for NoStmt {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {}
    }
}

impl fmt::Display for CloudwatchEmfStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CloudwatchEmfStmt::Namespace(value) => write!(f, "namespace {}", quote_word(value)),
        }
    }
}

impl fmt::Display for PrometheusStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrometheusStmt::Listen(value) => write!(f, "listen {}", quote_word(value)),
        }
    }
}

impl fmt::Display for BmpServerBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("bmp-server {}", quote_word(&self.addr)),
            &self.items,
        )
    }
}

impl fmt::Display for BmpServerStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BmpServerStmt::StatisticsTimeout(value) => write!(f, "statistics-timeout {}", value),
        }
    }
}

impl fmt::Display for RpkiCacheBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(
            f,
            &format!("rpki-cache {}", quote_word(&self.addr)),
            &self.items,
        )
    }
}

impl fmt::Display for RpkiCacheStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key = self.key().as_str();
        match self {
            RpkiCacheStmt::Preference(value) => write!(f, "{} {}", key, value),
            RpkiCacheStmt::Transport(value) => write!(f, "{} {}", key, value.as_config_str()),
            RpkiCacheStmt::SshUsername(value)
            | RpkiCacheStmt::SshPrivateKeyFile(value)
            | RpkiCacheStmt::SshKnownHostsFile(value) => write!(f, "{} {}", key, quote_word(value)),
            RpkiCacheStmt::RetryInterval(value)
            | RpkiCacheStmt::RefreshInterval(value)
            | RpkiCacheStmt::ExpireInterval(value) => write!(f, "{} {}", key, value),
        }
    }
}

impl fmt::Display for PeerBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, &format!("peer {}", quote_word(&self.name)), &self.items)
    }
}

impl fmt::Display for PeerStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerStmt::Setting(setting) => write!(f, "{}", setting),
            PeerStmt::Family(family) => write!(f, "{}", family),
            PeerStmt::MaxPrefix { limit, action } => write_max_prefix(f, *limit, *action),
            PeerStmt::AddPathSend(mode) => write!(f, "add-path-send {}", mode),
            PeerStmt::GracefulRestart(block) => write!(f, "{}", block),
            PeerStmt::Llgr(block) => write!(f, "{}", block),
        }
    }
}

impl fmt::Display for BgpServiceBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_block(f, "service bgp", &self.items)
    }
}

impl fmt::Display for BodyStmt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyStmt::Setting(stmt) => write!(f, "{}", stmt),
            BodyStmt::Peer(stmt) => write!(f, "{}", stmt),
            BodyStmt::Policy(stmt) => write!(f, "{}", stmt),
            BodyStmt::PrefixList(stmt) => write!(f, "{}", stmt),
            BodyStmt::NeighborSet(stmt) => write!(f, "{}", stmt),
            BodyStmt::AsPathSet(stmt) => write!(f, "{}", stmt),
            BodyStmt::CommunitySet(stmt) => write!(f, "{}", stmt),
            BodyStmt::ExtCommunitySet(stmt) => write!(f, "{}", stmt),
            BodyStmt::LargeCommunitySet(stmt) => write!(f, "{}", stmt),
            BodyStmt::TunnelSet(stmt) => write!(f, "{}", stmt),
            BodyStmt::BmpServer(stmt) => write!(f, "{}", stmt),
            BodyStmt::RpkiCache(stmt) => write!(f, "{}", stmt),
            BodyStmt::BgpLs(stmt) => write!(f, "{}", stmt),
            BodyStmt::Llgr(stmt) => write!(f, "{}", stmt),
            BodyStmt::Telemetry(stmt) => write!(f, "{}", stmt),
            BodyStmt::OriginateLs(stmt) => write!(f, "{}", stmt),
        }
    }
}
impl Setting {
    /// Parse a typed Setting from a keyword and optional value word. Line-free;
    /// config-file callers attach line context, ggsh uses the message directly.
    pub fn parse(key: &str, value: Option<&str>) -> Result<Setting, String> {
        Ok(match key {
            "asn" => Setting::Asn(parse_value(key, value)?),
            "router-id" => Setting::RouterId(parse_value(key, value)?),
            "listen-addr" => Setting::ListenAddr(parse_value(key, value)?),
            "log-level" => Setting::LogLevel(parse_value(key, value)?),
            "hold-time" => Setting::HoldTime(parse_value(key, value)?),
            "connect-retry" => Setting::ConnectRetry(parse_value(key, value)?),
            "cluster-id" => Setting::ClusterId(parse_value(key, value)?),
            "sys-name" => Setting::SysName(parse_value(key, value)?),
            "sys-descr" => Setting::SysDescr(parse_value(key, value)?),
            "enhanced-rr-stale-ttl" => Setting::EnhancedRrStaleTtl(parse_value(key, value)?),
            "addr" => Setting::Address(parse_value(key, value)?),
            "remote-as" => Setting::RemoteAs(parse_value(key, value)?),
            "port" => Setting::Port(parse_value(key, value)?),
            "md5-key-file" => Setting::Md5KeyFile(parse_value(key, value)?),
            "ttl-min" => Setting::TtlMin(parse_value(key, value)?),
            "local-addr" => Setting::LocalAddr(parse_value(key, value)?),
            "next-hop-self" => Setting::NextHopSelf(parse_value(key, value)?),
            "passive" => Setting::Passive(parse_value(key, value)?),
            "rr-client" => Setting::RrClient(parse_value(key, value)?),
            "rs-client" => Setting::RsClient(parse_value(key, value)?),
            "graceful-shutdown" => Setting::GracefulShutdown(parse_value(key, value)?),
            "originate" => {
                return Err(
                    "originate must be written as 'originate <prefix> nexthop <addr>'".to_string(),
                )
            }
            "delay-open-time-secs" => Setting::DelayOpenTimeSecs(parse_value(key, value)?),
            "idle-hold-time-secs" => Setting::IdleHoldTimeSecs(parse_value(key, value)?),
            "damp-peer-oscillations" => Setting::DampPeerOscillations(parse_value(key, value)?),
            "allow-automatic-stop" => Setting::AllowAutomaticStop(parse_value(key, value)?),
            "send-notification-without-open" => {
                Setting::SendNotificationWithoutOpen(parse_value(key, value)?)
            }
            "min-route-advertisement-interval-secs" => {
                Setting::MinRouteAdvertisementIntervalSecs(parse_value(key, value)?)
            }
            "enforce-first-as" => Setting::EnforceFirstAs(parse_value(key, value)?),
            "send-rpki-community" => Setting::SendRpkiCommunity(parse_value(key, value)?),
            "tunnel-encap-accept" => Setting::TunnelEncapAccept(parse_value(key, value)?),
            "tunnel-encap-send" => Setting::TunnelEncapSend(parse_value(key, value)?),
            "extended-next-hop" => Setting::ExtendedNextHop(parse_value(key, value)?),
            "admin-down" => Setting::AdminDown(parse_value(key, value)?),
            "add-path-receive" => Setting::AddPathReceive(parse_value(key, value)?),
            other => return Err(format!("unknown setting '{}'", other)),
        })
    }
}

/// Parse a value of type `T` for the given keyword. `T`'s `FromStr` impl validates;
/// the Setting variant's inner type decides `T` via inference.
fn parse_value<T>(key: &str, value: Option<&str>) -> Result<T, String>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    let val = value.ok_or_else(|| format!("{} requires a value", key))?;
    val.parse::<T>()
        .map_err(|err| format!("invalid {} '{}': {}", key, val, err))
}

pub(crate) fn parse_bgp_body(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<BgpServiceBody, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "service bgp", |key, line, tokens, pos| {
        let stmt = match key {
            "peer" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::Peer(parse_peer_block(name, tokens, pos)?)
            }
            "policy" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::Policy(parse_policy_block(name, tokens, pos)?)
            }
            "prefix-list" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::PrefixList(parse_prefix_list_block(name, tokens, pos)?)
            }
            "neighbor-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::NeighborSet(NeighborSetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "as-path-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::AsPathSet(AsPathSetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::CommunitySet(CommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "ext-community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::ExtCommunitySet(ExtCommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "large-community-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::LargeCommunitySet(LargeCommunitySetBlock {
                    name,
                    items: parse_word_list_block(key, tokens, pos)?,
                })
            }
            "tunnel-set" => {
                let name = expect_arg(key, "a name", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::TunnelSet(TunnelSetBlock {
                    name,
                    items: parse_tunnel_set_block(tokens, pos)?,
                })
            }
            "bmp-server" => {
                let addr = expect_arg(key, "an address", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::BmpServer(parse_bmp_server_block(addr, tokens, pos)?)
            }
            "rpki-cache" => {
                let addr = expect_arg(key, "an address", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::RpkiCache(parse_rpki_cache_block(addr, tokens, pos)?)
            }
            "bgp-ls" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BodyStmt::BgpLs(parse_bgp_ls_block(tokens, pos)?)
            }
            "llgr" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BodyStmt::Llgr(parse_llgr_block(tokens, pos)?)
            }
            "telemetry" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                BodyStmt::Telemetry(parse_telemetry_block(line, tokens, pos)?)
            }
            "originate" => {
                let route = parse_originate_setting(tokens, pos, line)?;
                finish_statement(tokens, pos)?;
                BodyStmt::Setting(Setting::Originate(Box::new(route)))
            }
            "originate-ls" => {
                let kind = expect_arg(key, "a type", line, tokens, pos)?;
                open_block(tokens, pos)?;
                BodyStmt::OriginateLs(parse_originate_ls_block(&kind, line, tokens, pos)?)
            }
            _ => BodyStmt::Setting(parse_setting(key, line, tokens, pos)?),
        };
        Ok(stmt)
    })?;
    Ok(BgpServiceBody { items })
}

/// The rest of a `<key> [<value>]` setting line.
fn parse_setting(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Setting, ParseError> {
    let value = take_word(tokens, pos);
    finish_statement(tokens, pos)?;
    Setting::parse(key, value.as_deref()).map_err(|msg| parse_err(line, msg))
}

/// The word after `key`, which names a block.
fn expect_arg(
    key: &str,
    what: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<String, ParseError> {
    expect_word(tokens, pos)
        .map(|(word, _)| word)
        .map_err(|_| parse_err(line, format!("{} requires {}", key, what)))
}

/// Consume the `{` of a block, which may be on the next line.
fn open_block(tokens: &[Token], pos: &mut usize) -> Result<(), ParseError> {
    skip_newlines(tokens, pos);
    expect_open_brace(tokens, pos)
}

fn parse_peer_block(
    name: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<PeerBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "peer", |key, line, tokens, pos| {
        match key {
            "max-prefix" => {
                check_once(&mut seen, key, line)?;
                let (limit, action) = parse_max_prefix(line, tokens, pos)?;
                finish_statement(tokens, pos)?;
                return Ok(PeerStmt::MaxPrefix { limit, action });
            }
            "add-path-send" => {
                check_once(&mut seen, key, line)?;
                let mode = parse_add_path_send(line, tokens, pos)?;
                finish_statement(tokens, pos)?;
                return Ok(PeerStmt::AddPathSend(mode));
            }
            "graceful-restart" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                return Ok(PeerStmt::GracefulRestart(parse_graceful_restart_block(
                    tokens, pos,
                )?));
            }
            "llgr" => {
                check_once_block(&mut seen, key, line)?;
                open_block(tokens, pos)?;
                return Ok(PeerStmt::Llgr(parse_llgr_block(tokens, pos)?));
            }
            "family" => {}
            _ => return Ok(PeerStmt::Setting(parse_setting(key, line, tokens, pos)?)),
        }
        let afi_str = expect_arg(key, "afi", line, tokens, pos)?;
        let afi: Afi = afi_str
            .parse()
            .map_err(|err| parse_err(line, format!("invalid afi '{}': {}", afi_str, err)))?;
        let safi_str = expect_arg(key, "safi", line, tokens, pos)?;
        let safi: Safi = safi_str
            .parse()
            .map_err(|err| parse_err(line, format!("invalid safi '{}': {}", safi_str, err)))?;
        open_block(tokens, pos)?;
        Ok(PeerStmt::Family(FamilyBlock {
            afi,
            safi,
            items: parse_items(tokens, pos, "family", parse_family_directive)?,
        }))
    })?;
    Ok(PeerBlock { name, items })
}

fn parse_family_directive(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<FamilyDirective, ParseError> {
    let directive = match key {
        "export" | "import" => {
            let sub = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, format!("{} requires 'policy'", key)))?
                .0;
            if sub != "policy" {
                return Err(parse_err(
                    line,
                    format!("{} requires 'policy', got '{}'", key, sub),
                ));
            }
            let policy_name = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, format!("{} policy requires a name", key)))?
                .0;
            if key == "export" {
                FamilyDirective::ExportPolicy(policy_name)
            } else {
                FamilyDirective::ImportPolicy(policy_name)
            }
        }
        "max-prefix" => {
            let (limit, action) = parse_max_prefix(line, tokens, pos)?;
            FamilyDirective::MaxPrefix { limit, action }
        }
        "add-path-send" => FamilyDirective::AddPathSend(parse_add_path_send(line, tokens, pos)?),
        other => {
            return Err(parse_err(
                line,
                format!("unknown family directive '{}'", other),
            ));
        }
    };
    finish_statement(tokens, pos)?;
    Ok(directive)
}

/// The value of `max-prefix N [action terminate|discard]`.
fn parse_max_prefix(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<(u32, MaxPrefixActionKind), ParseError> {
    let (limit_str, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "max-prefix requires a value"))?;
    let limit: u32 = limit_str
        .parse()
        .map_err(|_| parse_err(line, format!("invalid max-prefix value '{}'", limit_str)))?;
    let mut action = MaxPrefixActionKind::Terminate;
    if let Some(TokenKind::Word(word)) = peek_kind(tokens, *pos) {
        if word == "action" {
            take_word(tokens, pos);
            let action_word = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, "action requires terminate|discard"))?
                .0;
            action = match action_word.as_str() {
                "terminate" => MaxPrefixActionKind::Terminate,
                "discard" => MaxPrefixActionKind::Discard,
                other => {
                    return Err(parse_err(
                        line,
                        format!(
                            "max-prefix action must be 'terminate' or 'discard', got '{}'",
                            other
                        ),
                    ));
                }
            };
        }
    }
    Ok((limit, action))
}

/// The value of `add-path-send all|disabled`.
fn parse_add_path_send(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<AddPathSendMode, ParseError> {
    let val = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "add-path-send requires a value"))?
        .0;
    match val.as_str() {
        "all" => Ok(AddPathSendMode::All),
        "disabled" => Ok(AddPathSendMode::Disabled),
        other => Err(parse_err(
            line,
            format!("add-path-send must be 'all' or 'disabled', got '{}'", other),
        )),
    }
}

fn parse_graceful_restart_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<GracefulRestartBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "graceful-restart", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "enabled" => Ok(GracefulRestartStmt::Enabled(parse_scalar(
                key, line, tokens, pos,
            )?)),
            "restart-time" => Ok(GracefulRestartStmt::RestartTime(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown graceful-restart directive '{}'", other),
            )),
        }
    })?;
    Ok(GracefulRestartBlock { items })
}

fn parse_llgr_block(tokens: &[Token], pos: &mut usize) -> Result<LlgrBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "llgr", |key, line, tokens, pos| match key {
        "enabled" => {
            check_once(&mut seen, key, line)?;
            Ok(LlgrStmt::Enabled(parse_scalar(key, line, tokens, pos)?))
        }
        "stale-time" => {
            check_once(&mut seen, key, line)?;
            Ok(LlgrStmt::StaleTime(parse_scalar(key, line, tokens, pos)?))
        }
        "family" => {
            let afi_str = expect_arg(key, "afi", line, tokens, pos)?;
            let afi: Afi = afi_str
                .parse()
                .map_err(|err| parse_err(line, format!("invalid afi '{}': {}", afi_str, err)))?;
            let safi_str = expect_arg(key, "safi", line, tokens, pos)?;
            let safi: Safi = safi_str
                .parse()
                .map_err(|err| parse_err(line, format!("invalid safi '{}': {}", safi_str, err)))?;
            finish_statement(tokens, pos)?;
            Ok(LlgrStmt::Family(afi, safi))
        }
        other => Err(parse_err(
            line,
            format!("unknown llgr directive '{}'", other),
        )),
    })?;
    Ok(LlgrBlock { items })
}

fn parse_policy_block(
    name: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<PolicyBlock, ParseError> {
    let items = parse_items(tokens, pos, "policy", |key, line, tokens, pos| {
        let rule = match key {
            "match" => {
                let set_name = expect_arg(key, "a set name", line, tokens, pos)?;
                let action = expect_arg(key, "an action", line, tokens, pos)?;
                PolicyRule::Match { set_name, action }
            }
            "default" => PolicyRule::Default {
                action: expect_arg(key, "an action", line, tokens, pos)?,
            },
            "statement" => {
                // `statement [NAME] { ... }`: the optional name precedes the open brace.
                let stmt_name = match peek_kind(tokens, *pos) {
                    Some(TokenKind::Word(_)) => Some(expect_word(tokens, pos)?.0),
                    _ => None,
                };
                open_block(tokens, pos)?;
                return Ok(PolicyRule::Statement(parse_statement_block(
                    stmt_name, tokens, pos,
                )?));
            }
            other => {
                return Err(parse_err(line, format!("unknown policy rule '{}'", other)));
            }
        };
        finish_statement(tokens, pos)?;
        Ok(rule)
    })?;
    Ok(PolicyBlock { name, items })
}

fn parse_statement_block(
    name: Option<String>,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<StatementBlock, ParseError> {
    let mut has_disposition = false;
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "statement", |key, line, tokens, pos| {
        // Community set lines apply in order. Other clauses appear once.
        match (key, peek_kind(tokens, *pos)) {
            ("set", Some(TokenKind::Word(kind)))
                if matches!(
                    kind.as_str(),
                    "community" | "ext-community" | "large-community"
                ) => {}
            ("match" | "set", Some(TokenKind::Word(kind))) => {
                check_once(&mut seen, &format!("{} {}", key, kind), line)?;
            }
            _ => {}
        }
        let stmt = match key {
            "match" => StatementStmt::Match(parse_match_clause(line, tokens, pos)?),
            "set" => StatementStmt::Set(parse_set_clause(line, tokens, pos)?),
            "accept" | "reject" => {
                if has_disposition {
                    return Err(parse_err(line, "duplicate disposition"));
                }
                has_disposition = true;
                finish_statement(tokens, pos)?;
                StatementStmt::Disposition(if key == "accept" {
                    Disposition::Accept
                } else {
                    Disposition::Reject
                })
            }
            other => {
                return Err(parse_err(
                    line,
                    format!("unknown statement directive '{}'", other),
                ));
            }
        };
        Ok(stmt)
    })?;
    Ok(StatementBlock { name, items })
}

/// Consume the body of an `originate <prefix> nexthop <addr> [<attribute>
/// <value>]...` line. The leading `originate` keyword is already consumed by
/// the caller.
fn parse_originate_setting(
    tokens: &[Token],
    pos: &mut usize,
    line: usize,
) -> Result<OriginateRoute, ParseError> {
    let prefix = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "originate requires a prefix"))?
        .0;
    let kw = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "originate requires 'nexthop <addr>'"))?
        .0;
    if kw != "nexthop" {
        return Err(parse_err(line, format!("expected 'nexthop', got '{}'", kw)));
    }
    let nexthop = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "nexthop requires an address"))?
        .0;
    let mut route = OriginateRoute {
        prefix,
        nexthop,
        ..Default::default()
    };
    let mut seen: Vec<String> = Vec::new();
    while let Some(TokenKind::Word(_)) = peek_kind(tokens, *pos) {
        let (key, _) = expect_word(tokens, pos)?;
        if seen.contains(&key) {
            return Err(parse_err(line, format!("duplicate '{}' in originate", key)));
        }
        seen.push(key.clone());
        if key == "atomic-aggregate" {
            route.atomic_aggregate = true;
            continue;
        }
        let value = expect_word(tokens, pos)
            .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
            .0;
        let invalid = || parse_err(line, format!("invalid {} '{}'", key, value));
        match key.as_str() {
            "link-local" => route.link_local = Some(value.parse().map_err(|_| invalid())?),
            "origin" => {
                route.origin = match value.as_str() {
                    "igp" => RouteOrigin::Igp,
                    "egp" => RouteOrigin::Egp,
                    "incomplete" => RouteOrigin::Incomplete,
                    _ => {
                        return Err(parse_err(
                            line,
                            format!("origin must be igp, egp or incomplete, got '{}'", value),
                        ))
                    }
                }
            }
            "as-path" => {
                route.as_path = parse_as_path(&value).map_err(|err| parse_err(line, err))?
            }
            "med" => route.med = Some(value.parse().map_err(|_| invalid())?),
            "local-pref" => route.local_pref = Some(value.parse().map_err(|_| invalid())?),
            "aggregator" => route.aggregator = Some(parse_aggregator(&value).ok_or_else(invalid)?),
            "community" => {
                route.communities = parse_list(&value, parse_community).ok_or_else(invalid)?
            }
            "ext-community" => {
                route.ext_communities = value.split(',').map(str::to_string).collect()
            }
            "large-community" => {
                route.large_communities =
                    parse_list(&value, parse_large_community).ok_or_else(invalid)?
            }
            "originator-id" => route.originator_id = Some(value.parse().map_err(|_| invalid())?),
            "cluster-list" => {
                route.cluster_list =
                    parse_list(&value, |item| item.parse().ok()).ok_or_else(invalid)?
            }
            "tunnel-encap" => route.tunnel_encap = Some(value),
            _ => {
                return Err(parse_err(
                    line,
                    format!("unknown originate attribute '{}'", key),
                ))
            }
        }
    }
    Ok(route)
}

/// The rest of a `<key> <value>` line, parsed with `parse`.
fn parse_line_value<T>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, ParseError> {
    let value = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
        .0;
    let parsed =
        parse(&value).ok_or_else(|| parse_err(line, format!("invalid {} '{}'", key, value)))?;
    finish_statement(tokens, pos)?;
    Ok(parsed)
}

/// The rest of a `<key> <value>` line, parsed with `FromStr`.
fn parse_line_from_str<T: FromStr>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<T, ParseError> {
    parse_line_value(key, line, tokens, pos, |value| value.parse().ok())
}

/// The rest of a `tlv <type> <hex>` line.
fn parse_tlv_line(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<LsTlvEntry, ParseError> {
    let tlv_type = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "tlv requires a type and a value"))?
        .0;
    let tlv_type = tlv_type
        .parse()
        .map_err(|_| parse_err(line, format!("invalid tlv type '{}'", tlv_type)))?;
    let value = parse_line_value("tlv", line, tokens, pos, parse_hex)?;
    Ok(LsTlvEntry { tlv_type, value })
}

/// Fail when a keyword was already seen in this block.
fn check_once(seen: &mut Vec<String>, key: &str, line: usize) -> Result<(), ParseError> {
    if seen.iter().any(|other| other == key) {
        return Err(parse_err(line, format!("duplicate '{}'", key)));
    }
    seen.push(key.to_string());
    Ok(())
}

/// Fail when a block was already seen in this block.
fn check_once_block(seen: &mut Vec<String>, key: &str, line: usize) -> Result<(), ParseError> {
    check_once(seen, key, line).map_err(|_| parse_err(line, format!("duplicate '{}' block", key)))
}

/// A comma-separated list of numbers.
fn parse_number_list<T: FromStr>(value: &str) -> Option<Vec<T>> {
    parse_list(value, |item| item.parse().ok())
}

/// Consume the body of an `originate-ls <type> { ... }` block after its
/// opening brace.
fn parse_originate_ls_block(
    kind: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<OriginateLsBlock, ParseError> {
    let nlri_type = match kind {
        "node" => LsNlriKind::Node,
        "link" => LsNlriKind::Link,
        "prefix-v4" => LsNlriKind::PrefixV4,
        "prefix-v6" => LsNlriKind::PrefixV6,
        _ => {
            return Err(parse_err(
                line,
                format!(
                    "originate-ls type must be node, link, prefix-v4 or prefix-v6, got '{}'",
                    kind
                ),
            ))
        }
    };
    let is_link = nlri_type == LsNlriKind::Link;
    let is_prefix = matches!(nlri_type, LsNlriKind::PrefixV4 | LsNlriKind::PrefixV6);
    let v6 = nlri_type == LsNlriKind::PrefixV6;
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "originate-ls", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        let sub_block = |tokens: &[Token], pos: &mut usize, allowed: bool| {
            if !allowed {
                return Err(parse_err(
                    line,
                    format!("'{}' is not allowed in originate-ls {}", key, kind),
                ));
            }
            open_block(tokens, pos)
        };
        let stmt = match key {
            "protocol" => {
                OriginateLsStmt::Protocol(parse_line_value(key, line, tokens, pos, |value| {
                    LS_PROTOCOLS
                        .iter()
                        .find(|(_, name)| *name == value)
                        .map(|(id, _)| *id)
                        .or_else(|| value.parse().ok())
                })?)
            }
            "nexthop" => OriginateLsStmt::Nexthop(parse_line_from_str(key, line, tokens, pos)?),
            "link-local" => {
                OriginateLsStmt::LinkLocal(parse_line_from_str(key, line, tokens, pos)?)
            }
            "local-node" => {
                sub_block(tokens, pos, true)?;
                OriginateLsStmt::LocalNode(parse_ls_node_block(key, tokens, pos)?)
            }
            "remote-node" => {
                sub_block(tokens, pos, is_link)?;
                OriginateLsStmt::RemoteNode(parse_ls_node_block(key, tokens, pos)?)
            }
            "link" => {
                sub_block(tokens, pos, is_link)?;
                OriginateLsStmt::Link(parse_ls_link_block(tokens, pos)?)
            }
            "prefix" => {
                sub_block(tokens, pos, is_prefix)?;
                OriginateLsStmt::Prefix(parse_ls_prefix_block(v6, tokens, pos)?)
            }
            "attribute" => {
                sub_block(tokens, pos, true)?;
                OriginateLsStmt::Attribute(parse_items(
                    tokens,
                    pos,
                    "attribute",
                    parse_ls_attribute,
                )?)
            }
            _ => {
                return Err(parse_err(
                    line,
                    format!("unknown originate-ls directive '{}'", key),
                ))
            }
        };
        Ok(stmt)
    })?;
    if !seen.iter().any(|key| key == "protocol") {
        return Err(parse_err(line, "originate-ls requires a protocol"));
    }
    Ok(OriginateLsBlock { nlri_type, items })
}

fn parse_ls_node_block(
    block: &str,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<LsNodeStmt>>, ParseError> {
    let mut seen = Vec::new();
    parse_items(tokens, pos, block, |key, line, tokens, pos| {
        if key == "tlv" {
            return Ok(LsNodeStmt::Tlv(parse_tlv_line(line, tokens, pos)?));
        }
        check_once(&mut seen, key, line)?;
        Ok(match key {
            "as" => LsNodeStmt::As(parse_line_from_str(key, line, tokens, pos)?),
            "bgp-ls-id" => LsNodeStmt::BgpLsId(parse_line_from_str(key, line, tokens, pos)?),
            "ospf-area-id" => LsNodeStmt::OspfAreaId(parse_line_from_str(key, line, tokens, pos)?),
            "igp-router-id" => {
                LsNodeStmt::IgpRouterId(parse_line_value(key, line, tokens, pos, parse_hex)?)
            }
            _ => {
                return Err(parse_err(
                    line,
                    format!("unknown {} directive '{}'", block, key),
                ))
            }
        })
    })
}

fn parse_ls_link_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<LsLinkStmt>>, ParseError> {
    let mut seen = Vec::new();
    let mut ids_line = 0;
    let items = parse_items(tokens, pos, "link", |key, line, tokens, pos| {
        if key == "tlv" {
            return Ok(LsLinkStmt::Tlv(parse_tlv_line(line, tokens, pos)?));
        }
        check_once(&mut seen, key, line)?;
        Ok(match key {
            "local-id" => {
                ids_line = line;
                LsLinkStmt::LocalId(parse_line_from_str(key, line, tokens, pos)?)
            }
            "remote-id" => {
                ids_line = line;
                LsLinkStmt::RemoteId(parse_line_from_str(key, line, tokens, pos)?)
            }
            "ipv4-interface" => {
                LsLinkStmt::Ipv4Interface(parse_line_from_str(key, line, tokens, pos)?)
            }
            "ipv4-neighbor" => {
                LsLinkStmt::Ipv4Neighbor(parse_line_from_str(key, line, tokens, pos)?)
            }
            "ipv6-interface" => {
                LsLinkStmt::Ipv6Interface(parse_line_from_str(key, line, tokens, pos)?)
            }
            "ipv6-neighbor" => {
                LsLinkStmt::Ipv6Neighbor(parse_line_from_str(key, line, tokens, pos)?)
            }
            "multi-topology-id" => LsLinkStmt::MultiTopologyId(parse_line_value(
                key,
                line,
                tokens,
                pos,
                parse_number_list,
            )?),
            _ => return Err(parse_err(line, format!("unknown link directive '{}'", key))),
        })
    })?;
    let has = |key: &str| seen.iter().any(|other| other == key);
    if has("local-id") != has("remote-id") {
        return Err(parse_err(
            ids_line,
            "local-id and remote-id must be set together",
        ));
    }
    Ok(items)
}

fn parse_ls_prefix_block(
    v6: bool,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<LsPrefixStmt>>, ParseError> {
    let mut seen = Vec::new();
    parse_items(tokens, pos, "prefix", |key, line, tokens, pos| {
        if key == "tlv" {
            return Ok(LsPrefixStmt::Tlv(parse_tlv_line(line, tokens, pos)?));
        }
        check_once(&mut seen, key, line)?;
        Ok(match key {
            "multi-topology-id" => LsPrefixStmt::MultiTopologyId(parse_line_value(
                key,
                line,
                tokens,
                pos,
                parse_number_list,
            )?),
            "ospf-route-type" => {
                LsPrefixStmt::OspfRouteType(parse_line_from_str(key, line, tokens, pos)?)
            }
            "ip-reachability" => LsPrefixStmt::IpReachability(
                parse_line_value(key, line, tokens, pos, parse_reachability)?,
                v6,
            ),
            _ => {
                return Err(parse_err(
                    line,
                    format!("unknown prefix directive '{}'", key),
                ))
            }
        })
    })
}

/// A line of an `attribute { ... }` block. A TLV can repeat.
fn parse_ls_attribute(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<LsAttrItem, ParseError> {
    let value = |parse: fn(&str) -> Option<LsAttrItem>, tokens: &[Token], pos: &mut usize| {
        parse_line_value(key, line, tokens, pos, parse)
    };
    let item = match key {
        "node-flags" => value(
            |val| val.parse().ok().map(LsAttrItem::NodeFlags),
            tokens,
            pos,
        )?,
        "node-opaque" => value(
            |val| parse_hex(val).map(LsAttrItem::NodeOpaque),
            tokens,
            pos,
        )?,
        "node-name" => value(
            |val| Some(LsAttrItem::NodeName(val.to_string())),
            tokens,
            pos,
        )?,
        "isis-area-id" => value(
            |val| parse_hex(val).map(LsAttrItem::IsisAreaId),
            tokens,
            pos,
        )?,
        "local-ipv4-router-id" => value(
            |val| val.parse().ok().map(LsAttrItem::LocalIpv4RouterId),
            tokens,
            pos,
        )?,
        "local-ipv6-router-id" => value(
            |val| val.parse().ok().map(LsAttrItem::LocalIpv6RouterId),
            tokens,
            pos,
        )?,
        "remote-ipv4-router-id" => value(
            |val| val.parse().ok().map(LsAttrItem::RemoteIpv4RouterId),
            tokens,
            pos,
        )?,
        "remote-ipv6-router-id" => value(
            |val| val.parse().ok().map(LsAttrItem::RemoteIpv6RouterId),
            tokens,
            pos,
        )?,
        "admin-group" => value(
            |val| val.parse().ok().map(LsAttrItem::AdminGroup),
            tokens,
            pos,
        )?,
        "max-bandwidth" => value(
            |val| parse_float(val).map(LsAttrItem::MaxBandwidth),
            tokens,
            pos,
        )?,
        "max-reservable-bandwidth" => value(
            |val| parse_float(val).map(LsAttrItem::MaxReservableBandwidth),
            tokens,
            pos,
        )?,
        "unreserved-bandwidth" => value(
            |val| {
                let bandwidths = parse_list(val, parse_float)?;
                bandwidths
                    .try_into()
                    .ok()
                    .map(LsAttrItem::UnreservedBandwidth)
            },
            tokens,
            pos,
        )?,
        "te-default-metric" => value(
            |val| val.parse().ok().map(LsAttrItem::TeDefaultMetric),
            tokens,
            pos,
        )?,
        "link-protection" => value(
            |val| val.parse().ok().map(LsAttrItem::LinkProtection),
            tokens,
            pos,
        )?,
        "mpls-protocol-mask" => value(
            |val| val.parse().ok().map(LsAttrItem::MplsProtocolMask),
            tokens,
            pos,
        )?,
        "igp-metric" => value(
            |val| {
                let metric: u32 = val.parse().ok()?;
                (metric < 1 << 24).then_some(LsAttrItem::IgpMetric(metric))
            },
            tokens,
            pos,
        )?,
        "srlg" => value(
            |val| parse_number_list(val).map(LsAttrItem::Srlg),
            tokens,
            pos,
        )?,
        "link-opaque" => value(
            |val| parse_hex(val).map(LsAttrItem::LinkOpaque),
            tokens,
            pos,
        )?,
        "link-name" => value(
            |val| Some(LsAttrItem::LinkName(val.to_string())),
            tokens,
            pos,
        )?,
        "igp-flags" => value(
            |val| val.parse().ok().map(LsAttrItem::IgpFlags),
            tokens,
            pos,
        )?,
        "route-tag" => value(
            |val| parse_number_list(val).map(LsAttrItem::RouteTag),
            tokens,
            pos,
        )?,
        "extended-route-tag" => value(
            |val| parse_number_list(val).map(LsAttrItem::ExtendedRouteTag),
            tokens,
            pos,
        )?,
        "prefix-metric" => value(
            |val| val.parse().ok().map(LsAttrItem::PrefixMetric),
            tokens,
            pos,
        )?,
        "ospf-forwarding-address" => value(
            |val| val.parse().ok().map(LsAttrItem::OspfForwardingAddress),
            tokens,
            pos,
        )?,
        "prefix-opaque" => value(
            |val| parse_hex(val).map(LsAttrItem::PrefixOpaque),
            tokens,
            pos,
        )?,
        "tlv" => LsAttrItem::Tlv(parse_tlv_line(line, tokens, pos)?),
        _ => {
            return Err(parse_err(
                line,
                format!("unknown attribute directive '{}'", key),
            ))
        }
    };

    Ok(item)
}

fn parse_match_clause(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<MatchClause, ParseError> {
    let (kind, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "match requires a directive"))?;
    let clause = match kind.as_str() {
        "prefix-set" => MatchClause::PrefixSet(parse_match_set_ref(line, tokens, pos)?),
        "neighbor-set" => MatchClause::NeighborSet(parse_match_set_ref(line, tokens, pos)?),
        "as-path-set" => MatchClause::AsPathSet(parse_match_set_ref(line, tokens, pos)?),
        "community-set" => MatchClause::CommunitySet(parse_match_set_ref(line, tokens, pos)?),
        "ext-community-set" => {
            MatchClause::ExtCommunitySet(parse_match_set_ref(line, tokens, pos)?)
        }
        "large-community-set" => {
            MatchClause::LargeCommunitySet(parse_match_set_ref(line, tokens, pos)?)
        }
        "prefix" => MatchClause::Prefix(expect_word(tokens, pos)?.0),
        "neighbor" => MatchClause::Neighbor(expect_word(tokens, pos)?.0),
        "has-asn" => {
            let (s, _) = expect_word(tokens, pos)?;
            MatchClause::HasAsn(
                s.parse()
                    .map_err(|_| parse_err(line, format!("invalid has-asn '{}'", s)))?,
            )
        }
        "route-type" => MatchClause::RouteType(expect_word(tokens, pos)?.0),
        "community" => MatchClause::Community(expect_word(tokens, pos)?.0),
        "rpki" => MatchClause::Rpki(parse_rpki_validation(line, tokens, pos)?),
        "afi-safi" => MatchClause::AfiSafi(expect_word(tokens, pos)?.0),
        "ls-nlri-type" => MatchClause::LsNlriType(expect_word(tokens, pos)?.0),
        "ls-protocol-id" => MatchClause::LsProtocolId(expect_word(tokens, pos)?.0),
        "ls-instance-id" => {
            let (s, _) = expect_word(tokens, pos)?;
            MatchClause::LsInstanceId(
                s.parse()
                    .map_err(|_| parse_err(line, format!("invalid ls-instance-id '{}'", s)))?,
            )
        }
        "ls-node-as" => {
            let (s, _) = expect_word(tokens, pos)?;
            MatchClause::LsNodeAs(
                s.parse()
                    .map_err(|_| parse_err(line, format!("invalid ls-node-as '{}'", s)))?,
            )
        }
        "ls-node-router-id" => MatchClause::LsNodeRouterId(expect_word(tokens, pos)?.0),
        "tunnel-encap" => MatchClause::TunnelEncap,
        "tunnel-type" => MatchClause::TunnelType(parse_tunnel_type_word(line, tokens, pos)?),
        "tunnel-color" => {
            let (s, _) = expect_word(tokens, pos)
                .map_err(|_| parse_err(line, "tunnel-color requires a color"))?;
            MatchClause::TunnelColor(
                s.parse()
                    .map_err(|_| parse_err(line, format!("invalid tunnel-color '{}'", s)))?,
            )
        }
        other => {
            return Err(parse_err(
                line,
                format!("unknown match directive '{}'", other),
            ));
        }
    };
    finish_statement(tokens, pos)?;
    Ok(clause)
}

fn parse_match_set_ref(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<MatchSetRef, ParseError> {
    let (set_name, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "match-set requires a set name"))?;
    let mut option = MatchOptionKind::Any;
    if let Some(TokenKind::Word(w)) = peek_kind(tokens, *pos) {
        match w.as_str() {
            "all" => {
                take_word(tokens, pos);
                option = MatchOptionKind::All;
            }
            "invert" => {
                take_word(tokens, pos);
                option = MatchOptionKind::Invert;
            }
            "any" => {
                take_word(tokens, pos);
                option = MatchOptionKind::Any;
            }
            _ => {}
        }
    }
    Ok(MatchSetRef { set_name, option })
}

fn parse_rpki_validation(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<RpkiValidationKind, ParseError> {
    let (s, _) = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "rpki requires valid|invalid|not-found"))?;
    match s.as_str() {
        "valid" => Ok(RpkiValidationKind::Valid),
        "invalid" => Ok(RpkiValidationKind::Invalid),
        "not-found" => Ok(RpkiValidationKind::NotFound),
        other => Err(parse_err(
            line,
            format!("rpki must be valid|invalid|not-found, got '{}'", other),
        )),
    }
}

fn parse_set_clause(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<SetClause, ParseError> {
    let (kind, _) =
        expect_word(tokens, pos).map_err(|_| parse_err(line, "set requires a directive"))?;
    let clause = match kind.as_str() {
        "local-pref" => {
            let (val, _) = expect_word(tokens, pos)?;
            SetClause::LocalPref(
                val.parse()
                    .map_err(|_| parse_err(line, format!("invalid local-pref '{}'", val)))?,
            )
        }
        "med" => {
            let (val, _) = expect_word(tokens, pos)?;
            if val == "remove" {
                SetClause::Med(MedSet::Remove)
            } else {
                SetClause::Med(MedSet::Set(
                    val.parse()
                        .map_err(|_| parse_err(line, format!("invalid med '{}'", val)))?,
                ))
            }
        }
        "community" => SetClause::Community(parse_community_op(line, tokens, pos)?),
        "ext-community" => SetClause::ExtCommunity(parse_community_op(line, tokens, pos)?),
        "large-community" => SetClause::LargeCommunity(parse_community_op(line, tokens, pos)?),
        "rpki-state" => SetClause::SetRpkiState(parse_rpki_validation(line, tokens, pos)?),
        "tunnel-encap" => {
            let (value, _) = expect_word(tokens, pos).map_err(|_| {
                parse_err(
                    line,
                    "tunnel-encap requires a tunnel-set, remove or remove-type",
                )
            })?;
            SetClause::TunnelEncap(match value.as_str() {
                "remove" => TunnelEncapSet::Remove,
                "remove-type" => {
                    TunnelEncapSet::RemoveType(parse_tunnel_type_word(line, tokens, pos)?)
                }
                _ => TunnelEncapSet::Set(value),
            })
        }
        other => {
            return Err(parse_err(
                line,
                format!("unknown set directive '{}'", other),
            ));
        }
    };
    finish_statement(tokens, pos)?;
    Ok(clause)
}

fn parse_community_op(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<CommunityOp, ParseError> {
    let (op_str, _) = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "community requires add|remove|replace"))?;
    let op = match op_str.as_str() {
        "add" => CommunityOpKind::Add,
        "remove" => CommunityOpKind::Remove,
        "replace" => CommunityOpKind::Replace,
        other => {
            return Err(parse_err(
                line,
                format!("community op must be add|remove|replace, got '{}'", other),
            ));
        }
    };
    let mut values = Vec::new();
    while let Some(TokenKind::Word(_)) = peek_kind(tokens, *pos) {
        let (v, _) = expect_word(tokens, pos)?;
        values.push(v);
    }
    Ok(CommunityOp { op, values })
}

fn parse_prefix_list_block(
    name: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<PrefixListBlock, ParseError> {
    let items = parse_items(tokens, pos, "prefix-list", |prefix, line, tokens, pos| {
        let range = parse_optional_masklength_range(line, tokens, pos)?;
        finish_statement(tokens, pos)?;
        Ok(PrefixListEntry {
            prefix: prefix.to_string(),
            range,
        })
    })?;
    Ok(PrefixListBlock { name, items })
}

/// Parse the optional `exact | ge N [le M] | le M [ge N]` tail after a
/// prefix-list entry's prefix. Caller has consumed the prefix word.
/// Returns `None` if the next token is a newline or close brace.
fn parse_optional_masklength_range(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Option<MasklengthRange>, ParseError> {
    let mut ge = None;
    let mut le = None;
    let mut exact = false;
    while let Some(TokenKind::Word(w)) = peek_kind(tokens, *pos) {
        match w.as_str() {
            "exact" => {
                if exact {
                    return Err(parse_err(line, "duplicate 'exact'"));
                }
                if ge.is_some() || le.is_some() {
                    return Err(parse_err(line, "'exact' cannot combine with ge/le"));
                }
                take_word(tokens, pos);
                exact = true;
            }
            "ge" => {
                if exact {
                    return Err(parse_err(line, "'ge' cannot combine with 'exact'"));
                }
                take_word(tokens, pos);
                let (val, _) = expect_word(tokens, pos)
                    .map_err(|_| parse_err(line, "'ge' requires a masklen value"))?;
                let n: u8 = val
                    .parse()
                    .map_err(|_| parse_err(line, format!("invalid masklen for 'ge': '{}'", val)))?;
                if ge.is_some() {
                    return Err(parse_err(line, "duplicate 'ge'"));
                }
                ge = Some(n);
            }
            "le" => {
                if exact {
                    return Err(parse_err(line, "'le' cannot combine with 'exact'"));
                }
                take_word(tokens, pos);
                let (val, _) = expect_word(tokens, pos)
                    .map_err(|_| parse_err(line, "'le' requires a masklen value"))?;
                let n: u8 = val
                    .parse()
                    .map_err(|_| parse_err(line, format!("invalid masklen for 'le': '{}'", val)))?;
                if le.is_some() {
                    return Err(parse_err(line, "duplicate 'le'"));
                }
                le = Some(n);
            }
            _ => break,
        }
    }
    if exact {
        Ok(Some(MasklengthRange::Exact))
    } else if ge.is_some() || le.is_some() {
        Ok(Some(MasklengthRange::Range { ge, le }))
    } else {
        Ok(None)
    }
}

/// A tunnel type: `ip-in-ip`.
fn parse_tunnel_type_word(
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<String, ParseError> {
    let (value, _) = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, "expected a tunnel type: ip-in-ip"))?;
    if value != "ip-in-ip" {
        return Err(parse_err(
            line,
            format!("invalid tunnel type '{}': expected ip-in-ip", value),
        ));
    }
    Ok(value)
}

/// The `tunnel` blocks of a tunnel-set. Only IP-in-IP tunnels.
fn parse_tunnel_set_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<TunnelBlock>>, ParseError> {
    parse_items(tokens, pos, "tunnel-set", |key, line, tokens, pos| {
        if key != "tunnel" {
            return Err(parse_err(
                line,
                format!("unknown tunnel-set directive '{}'", key),
            ));
        }
        let tunnel_type = expect_arg(key, "a tunnel type", line, tokens, pos)?;
        if tunnel_type != "ip-in-ip" {
            return Err(parse_err(
                line,
                format!(
                    "tunnel type '{}' is not supported in a tunnel-set: only ip-in-ip",
                    tunnel_type
                ),
            ));
        }
        open_block(tokens, pos)?;
        let block = parse_tunnel_block(tokens, pos)?;
        if block.endpoint().is_none() {
            return Err(parse_err(line, "tunnel requires an endpoint"));
        }
        Ok(block)
    })
}

fn parse_tunnel_block(tokens: &[Token], pos: &mut usize) -> Result<TunnelBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "tunnel", |key, line, tokens, pos| match key {
        "endpoint" => {
            check_once(&mut seen, key, line)?;
            Ok(TunnelStmt::Endpoint(parse_scalar(key, line, tokens, pos)?))
        }
        "color" => Ok(TunnelStmt::Color(parse_scalar(key, line, tokens, pos)?)),
        "protocol" => Ok(TunnelStmt::Protocol(parse_scalar(key, line, tokens, pos)?)),
        "ds" => {
            check_once(&mut seen, key, line)?;
            Ok(TunnelStmt::Ds(parse_scalar(key, line, tokens, pos)?))
        }
        other => Err(parse_err(
            line,
            format!("unknown tunnel directive '{}'", other),
        )),
    })?;
    Ok(TunnelBlock { items })
}

/// The entries of a defined-set block, one word per line.
fn parse_word_list_block(
    block: &str,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<Vec<Item<String>>, ParseError> {
    parse_items(tokens, pos, block, |entry, _, tokens, pos| {
        finish_statement(tokens, pos)?;
        Ok(entry.to_string())
    })
}

/// Parse a scalar `key VALUE\n` line. `T` decides how the value is interpreted.
fn parse_scalar<T>(
    key: &str,
    line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<T, ParseError>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    let value = expect_word(tokens, pos)
        .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
        .0;
    let parsed = value
        .parse::<T>()
        .map_err(|err| parse_err(line, format!("invalid {} '{}': {}", key, value, err)))?;
    finish_statement(tokens, pos)?;
    Ok(parsed)
}

fn parse_bmp_server_block(
    addr: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<BmpServerBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "bmp-server", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "statistics-timeout" => Ok(BmpServerStmt::StatisticsTimeout(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown bmp-server directive '{}'", other),
            )),
        }
    })?;
    Ok(BmpServerBlock { addr, items })
}

fn parse_bgp_ls_block(tokens: &[Token], pos: &mut usize) -> Result<BgpLsBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "bgp-ls", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "instance-id" => Ok(BgpLsStmt::InstanceId(parse_scalar(key, line, tokens, pos)?)),
            "max-ls-entries" => Ok(BgpLsStmt::MaxLsEntries(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown bgp-ls directive '{}'", other),
            )),
        }
    })?;
    Ok(BgpLsBlock { items })
}

fn parse_telemetry_block(
    block_line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<TelemetryBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "telemetry", |key, line, tokens, pos| {
        check_once_block(&mut seen, key, line)?;
        let stmt = match key {
            "json" => {
                open_block(tokens, pos)?;
                TelemetryStmt::Json(JsonBlock {
                    items: parse_items(tokens, pos, "json", |key, line, _, _| {
                        Err(parse_err(line, format!("unknown json directive '{}'", key)))
                    })?,
                })
            }
            "cloudwatch-emf" => {
                open_block(tokens, pos)?;
                TelemetryStmt::CloudwatchEmf(parse_cloudwatch_emf_block(line, tokens, pos)?)
            }
            "prometheus" => {
                open_block(tokens, pos)?;
                TelemetryStmt::Prometheus(parse_prometheus_block(tokens, pos)?)
            }
            other => {
                return Err(parse_err(
                    line,
                    format!("unknown telemetry directive '{}'", other),
                ));
            }
        };
        Ok(stmt)
    })?;
    let block = TelemetryBlock { items };
    if block.json() && block.cloudwatch_emf().is_some() {
        return Err(parse_err(
            block_line,
            "'json' and 'cloudwatch-emf' are mutually exclusive",
        ));
    }
    Ok(block)
}

fn parse_cloudwatch_emf_block(
    block_line: usize,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<CloudwatchEmfBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "cloudwatch-emf", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "namespace" => Ok(CloudwatchEmfStmt::Namespace(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown cloudwatch-emf directive '{}'", other),
            )),
        }
    })?;
    let block = CloudwatchEmfBlock { items };
    if block.namespace().is_none() {
        return Err(parse_err(block_line, "cloudwatch-emf requires 'namespace'"));
    }
    Ok(block)
}

fn parse_prometheus_block(
    tokens: &[Token],
    pos: &mut usize,
) -> Result<PrometheusBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "prometheus", |key, line, tokens, pos| {
        check_once(&mut seen, key, line)?;
        match key {
            "listen" => Ok(PrometheusStmt::Listen(parse_scalar(
                key, line, tokens, pos,
            )?)),
            other => Err(parse_err(
                line,
                format!("unknown prometheus directive '{}'", other),
            )),
        }
    })?;
    Ok(PrometheusBlock { items })
}

fn parse_rpki_cache_block(
    addr: String,
    tokens: &[Token],
    pos: &mut usize,
) -> Result<RpkiCacheBlock, ParseError> {
    let mut seen = Vec::new();
    let items = parse_items(tokens, pos, "rpki-cache", |key, line, tokens, pos| {
        let Some(rpki_key) = RpkiCacheKey::all()
            .iter()
            .find(|rpki_key| rpki_key.as_str() == key)
        else {
            return Err(parse_err(
                line,
                format!("unknown rpki-cache directive '{}'", key),
            ));
        };
        check_once(&mut seen, key, line)?;
        let value = expect_word(tokens, pos)
            .map_err(|_| parse_err(line, format!("{} requires a value", key)))?
            .0;
        finish_statement(tokens, pos)?;
        RpkiCacheStmt::parse(*rpki_key, &value).map_err(|msg| parse_err(line, msg))
    })?;
    Ok(RpkiCacheBlock { addr, items })
}

/// Token shape vocabulary. Each variant is a predicate over a single token,
/// shared by config-setting values and grammar-tree args (peer addresses,
/// AFI/SAFI keywords, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Asn,
    Ipv4,
    IpAddr,
    PeerAddr,
    AddrPort,
    Prefix,
    Afi,
    Safi,
    LogLevel,
    String,
    Bool,
    U8,
    U16,
    U64,
    Transport,
    PolicyName,
    SetName,
    Action,
}

impl ValueKind {
    pub fn validate(self, token: &str) -> bool {
        match self {
            ValueKind::Asn => token.parse::<u32>().is_ok(),
            ValueKind::Ipv4 => token.parse::<std::net::Ipv4Addr>().is_ok(),
            ValueKind::IpAddr => token.parse::<std::net::IpAddr>().is_ok(),
            ValueKind::PeerAddr => parse_peer_addr(token).is_ok(),
            ValueKind::AddrPort => token.parse::<std::net::SocketAddr>().is_ok(),
            ValueKind::Prefix => token.contains('/'),
            ValueKind::Afi => matches!(token, "ipv4" | "ipv6" | "ls"),
            ValueKind::Safi => matches!(token, "unicast" | "multicast"),
            ValueKind::LogLevel
            | ValueKind::String
            | ValueKind::PolicyName
            | ValueKind::SetName
            | ValueKind::Action => !token.is_empty(),
            ValueKind::Bool => matches!(token, "true" | "false"),
            ValueKind::U8 => token.parse::<u8>().is_ok(),
            ValueKind::U16 => token.parse::<u16>().is_ok(),
            ValueKind::U64 => token.parse::<u64>().is_ok(),
            ValueKind::Transport => matches!(token, "tcp" | "ssh"),
        }
    }
}

/// Top-level settings inside `service bgp { ... }` (excluding `originate`,
/// which is multi-valued and handled separately).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopKey {
    Asn,
    RouterId,
    ListenAddr,
    LogLevel,
    HoldTime,
    ConnectRetry,
    ClusterId,
    SysName,
    SysDescr,
    EnhancedRrStaleTtl,
}

impl TopKey {
    /// Whether `setting` sets this key.
    pub fn matches(self, setting: &Setting) -> bool {
        matches!(
            (self, setting),
            (TopKey::Asn, Setting::Asn(_))
                | (TopKey::RouterId, Setting::RouterId(_))
                | (TopKey::ListenAddr, Setting::ListenAddr(_))
                | (TopKey::LogLevel, Setting::LogLevel(_))
                | (TopKey::HoldTime, Setting::HoldTime(_))
                | (TopKey::ConnectRetry, Setting::ConnectRetry(_))
                | (TopKey::ClusterId, Setting::ClusterId(_))
                | (TopKey::SysName, Setting::SysName(_))
                | (TopKey::SysDescr, Setting::SysDescr(_))
                | (TopKey::EnhancedRrStaleTtl, Setting::EnhancedRrStaleTtl(_))
        )
    }

    pub fn all() -> &'static [TopKey] {
        &[
            TopKey::Asn,
            TopKey::RouterId,
            TopKey::ListenAddr,
            TopKey::LogLevel,
            TopKey::HoldTime,
            TopKey::ConnectRetry,
            TopKey::ClusterId,
            TopKey::SysName,
            TopKey::SysDescr,
            TopKey::EnhancedRrStaleTtl,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            TopKey::Asn => "asn",
            TopKey::RouterId => "router-id",
            TopKey::ListenAddr => "listen-addr",
            TopKey::LogLevel => "log-level",
            TopKey::HoldTime => "hold-time",
            TopKey::ConnectRetry => "connect-retry",
            TopKey::ClusterId => "cluster-id",
            TopKey::SysName => "sys-name",
            TopKey::SysDescr => "sys-descr",
            TopKey::EnhancedRrStaleTtl => "enhanced-rr-stale-ttl",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            TopKey::Asn => ValueKind::Asn,
            TopKey::RouterId => ValueKind::Ipv4,
            TopKey::ListenAddr => ValueKind::AddrPort,
            TopKey::LogLevel => ValueKind::LogLevel,
            TopKey::HoldTime => ValueKind::U64,
            TopKey::ConnectRetry => ValueKind::U64,
            TopKey::ClusterId => ValueKind::Ipv4,
            TopKey::SysName => ValueKind::String,
            TopKey::SysDescr => ValueKind::String,
            TopKey::EnhancedRrStaleTtl => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            TopKey::Asn => "Local autonomous system number",
            TopKey::RouterId => "BGP router ID (IPv4)",
            TopKey::ListenAddr => "BGP listen address (host:port)",
            TopKey::LogLevel => "Daemon log level (e.g. debug, info)",
            TopKey::HoldTime => "Hold time in seconds",
            TopKey::ConnectRetry => "Connect retry interval in seconds",
            TopKey::ClusterId => "Route reflector cluster ID (IPv4)",
            TopKey::SysName => "System name advertised in BMP / ops tooling",
            TopKey::SysDescr => "System description string",
            TopKey::EnhancedRrStaleTtl => "Enhanced route refresh stale TTL (seconds)",
        }
    }
}

/// Per-peer settings inside `peer <name> { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerKey {
    Address,
    RemoteAs,
    Port,
    Md5KeyFile,
    TtlMin,
    LocalAddr,
    NextHopSelf,
    Passive,
    RrClient,
    RsClient,
    GracefulShutdown,
    DelayOpenTimeSecs,
    IdleHoldTimeSecs,
    DampPeerOscillations,
    AllowAutomaticStop,
    SendNotificationWithoutOpen,
    MinRouteAdvertisementIntervalSecs,
    EnforceFirstAs,
    SendRpkiCommunity,
    ExtendedNextHop,
    TunnelEncapAccept,
    TunnelEncapSend,
    AdminDown,
    AddPathReceive,
}

impl PeerKey {
    /// Whether `setting` sets this key.
    pub fn matches(self, setting: &Setting) -> bool {
        matches!(
            (self, setting),
            (PeerKey::Address, Setting::Address(_))
                | (PeerKey::RemoteAs, Setting::RemoteAs(_))
                | (PeerKey::Port, Setting::Port(_))
                | (PeerKey::Md5KeyFile, Setting::Md5KeyFile(_))
                | (PeerKey::TtlMin, Setting::TtlMin(_))
                | (PeerKey::LocalAddr, Setting::LocalAddr(_))
                | (PeerKey::NextHopSelf, Setting::NextHopSelf(_))
                | (PeerKey::Passive, Setting::Passive(_))
                | (PeerKey::RrClient, Setting::RrClient(_))
                | (PeerKey::RsClient, Setting::RsClient(_))
                | (PeerKey::GracefulShutdown, Setting::GracefulShutdown(_))
                | (PeerKey::DelayOpenTimeSecs, Setting::DelayOpenTimeSecs(_))
                | (PeerKey::IdleHoldTimeSecs, Setting::IdleHoldTimeSecs(_))
                | (
                    PeerKey::DampPeerOscillations,
                    Setting::DampPeerOscillations(_)
                )
                | (PeerKey::AllowAutomaticStop, Setting::AllowAutomaticStop(_))
                | (
                    PeerKey::SendNotificationWithoutOpen,
                    Setting::SendNotificationWithoutOpen(_)
                )
                | (
                    PeerKey::MinRouteAdvertisementIntervalSecs,
                    Setting::MinRouteAdvertisementIntervalSecs(_)
                )
                | (PeerKey::EnforceFirstAs, Setting::EnforceFirstAs(_))
                | (PeerKey::SendRpkiCommunity, Setting::SendRpkiCommunity(_))
                | (PeerKey::ExtendedNextHop, Setting::ExtendedNextHop(_))
                | (PeerKey::TunnelEncapAccept, Setting::TunnelEncapAccept(_))
                | (PeerKey::TunnelEncapSend, Setting::TunnelEncapSend(_))
                | (PeerKey::AdminDown, Setting::AdminDown(_))
                | (PeerKey::AddPathReceive, Setting::AddPathReceive(_))
        )
    }

    pub fn all() -> &'static [PeerKey] {
        &[
            PeerKey::Address,
            PeerKey::RemoteAs,
            PeerKey::Port,
            PeerKey::Md5KeyFile,
            PeerKey::TtlMin,
            PeerKey::LocalAddr,
            PeerKey::NextHopSelf,
            PeerKey::Passive,
            PeerKey::RrClient,
            PeerKey::RsClient,
            PeerKey::GracefulShutdown,
            PeerKey::DelayOpenTimeSecs,
            PeerKey::IdleHoldTimeSecs,
            PeerKey::DampPeerOscillations,
            PeerKey::AllowAutomaticStop,
            PeerKey::SendNotificationWithoutOpen,
            PeerKey::MinRouteAdvertisementIntervalSecs,
            PeerKey::EnforceFirstAs,
            PeerKey::SendRpkiCommunity,
            PeerKey::ExtendedNextHop,
            PeerKey::TunnelEncapAccept,
            PeerKey::TunnelEncapSend,
            PeerKey::AdminDown,
            PeerKey::AddPathReceive,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PeerKey::RemoteAs => "remote-as",
            PeerKey::Port => "port",
            PeerKey::Address => "addr",
            PeerKey::Md5KeyFile => "md5-key-file",
            PeerKey::TtlMin => "ttl-min",
            PeerKey::LocalAddr => "local-addr",
            PeerKey::NextHopSelf => "next-hop-self",
            PeerKey::Passive => "passive",
            PeerKey::RrClient => "rr-client",
            PeerKey::RsClient => "rs-client",
            PeerKey::GracefulShutdown => "graceful-shutdown",
            PeerKey::DelayOpenTimeSecs => "delay-open-time-secs",
            PeerKey::IdleHoldTimeSecs => "idle-hold-time-secs",
            PeerKey::DampPeerOscillations => "damp-peer-oscillations",
            PeerKey::AllowAutomaticStop => "allow-automatic-stop",
            PeerKey::SendNotificationWithoutOpen => "send-notification-without-open",
            PeerKey::MinRouteAdvertisementIntervalSecs => "min-route-advertisement-interval-secs",
            PeerKey::EnforceFirstAs => "enforce-first-as",
            PeerKey::SendRpkiCommunity => "send-rpki-community",
            PeerKey::ExtendedNextHop => "extended-next-hop",
            PeerKey::TunnelEncapAccept => "tunnel-encap-accept",
            PeerKey::TunnelEncapSend => "tunnel-encap-send",
            PeerKey::AdminDown => "admin-down",
            PeerKey::AddPathReceive => "add-path-receive",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            PeerKey::RemoteAs => ValueKind::Asn,
            PeerKey::Port => ValueKind::U16,
            PeerKey::Address => ValueKind::PeerAddr,
            PeerKey::Md5KeyFile => ValueKind::String,
            PeerKey::TtlMin => ValueKind::U8,
            PeerKey::LocalAddr => ValueKind::IpAddr,
            PeerKey::NextHopSelf => ValueKind::Bool,
            PeerKey::Passive => ValueKind::Bool,
            PeerKey::RrClient => ValueKind::Bool,
            PeerKey::RsClient => ValueKind::Bool,
            PeerKey::GracefulShutdown => ValueKind::Bool,
            PeerKey::DelayOpenTimeSecs => ValueKind::U64,
            PeerKey::IdleHoldTimeSecs => ValueKind::U64,
            PeerKey::DampPeerOscillations => ValueKind::Bool,
            PeerKey::AllowAutomaticStop => ValueKind::Bool,
            PeerKey::SendNotificationWithoutOpen => ValueKind::Bool,
            PeerKey::MinRouteAdvertisementIntervalSecs => ValueKind::U64,
            PeerKey::EnforceFirstAs => ValueKind::Bool,
            PeerKey::SendRpkiCommunity => ValueKind::Bool,
            PeerKey::ExtendedNextHop => ValueKind::Bool,
            PeerKey::TunnelEncapAccept => ValueKind::Bool,
            PeerKey::TunnelEncapSend => ValueKind::Bool,
            PeerKey::AdminDown => ValueKind::Bool,
            PeerKey::AddPathReceive => ValueKind::Bool,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            PeerKey::RemoteAs => "Peer ASN",
            PeerKey::Port => "Peer TCP port",
            PeerKey::Address => "Peer IP address, with %<interface> for link-local",
            PeerKey::Md5KeyFile => "Path to TCP MD5 key file",
            PeerKey::TtlMin => "Minimum incoming TTL (RFC 5082)",
            PeerKey::LocalAddr => "Source IP of connections to the peer",
            PeerKey::NextHopSelf => "Set self as next-hop on advertisements",
            PeerKey::Passive => "Passive mode (do not initiate connections)",
            PeerKey::RrClient => "Treat peer as a route-reflector client",
            PeerKey::RsClient => "Treat peer as a route-server client",
            PeerKey::GracefulShutdown => "Send graceful shutdown community on outbound",
            PeerKey::DelayOpenTimeSecs => "Delay before sending OPEN (seconds)",
            PeerKey::IdleHoldTimeSecs => "Idle hold time before retry (seconds)",
            PeerKey::DampPeerOscillations => "Damp peer oscillations",
            PeerKey::AllowAutomaticStop => "Allow automatic state transition to Idle",
            PeerKey::SendNotificationWithoutOpen => "Send NOTIFICATION before OPEN exchange",
            PeerKey::MinRouteAdvertisementIntervalSecs => "MinRouteAdvertisementInterval (seconds)",
            PeerKey::EnforceFirstAs => "Reject UPDATE if peer ASN is not first in AS_PATH",
            PeerKey::SendRpkiCommunity => "Append RPKI validation community to outbound",
            PeerKey::ExtendedNextHop => "IPv4 routes with IPv6 next hops (RFC 8950)",
            PeerKey::TunnelEncapAccept => "Keep tunnel encapsulation on received routes (RFC 9012)",
            PeerKey::TunnelEncapSend => "Keep tunnel encapsulation on sent routes (RFC 9012)",
            PeerKey::AdminDown => "Administratively disable the peer",
            PeerKey::AddPathReceive => "Accept multiple paths per prefix (RFC 7911)",
        }
    }
}

/// Per-family directive inside `peer <addr> { family <afi> <safi> { ... } }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FamilyDirectiveKey {
    ExportPolicy,
    ImportPolicy,
}

impl FamilyDirectiveKey {
    /// Whether `directive` sets this key.
    pub fn matches(self, directive: &FamilyDirective) -> bool {
        matches!(
            (self, directive),
            (
                FamilyDirectiveKey::ExportPolicy,
                FamilyDirective::ExportPolicy(_)
            ) | (
                FamilyDirectiveKey::ImportPolicy,
                FamilyDirective::ImportPolicy(_)
            )
        )
    }

    pub fn all() -> &'static [FamilyDirectiveKey] {
        &[
            FamilyDirectiveKey::ExportPolicy,
            FamilyDirectiveKey::ImportPolicy,
        ]
    }

    /// First word of the directive (`export` / `import`). The grammar requires
    /// the literal `policy` keyword next, then a name.
    pub fn as_str(&self) -> &'static str {
        match self {
            FamilyDirectiveKey::ExportPolicy => "export",
            FamilyDirectiveKey::ImportPolicy => "import",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        ValueKind::PolicyName
    }

    pub fn help(&self) -> &'static str {
        match self {
            FamilyDirectiveKey::ExportPolicy => "Apply policy to outbound updates",
            FamilyDirectiveKey::ImportPolicy => "Apply policy to inbound updates",
        }
    }
}

/// Rule keyword inside `policy <name> { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyRuleKey {
    Match,
    Default,
}

impl PolicyRuleKey {
    pub fn all() -> &'static [PolicyRuleKey] {
        &[PolicyRuleKey::Match, PolicyRuleKey::Default]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyRuleKey::Match => "match",
            PolicyRuleKey::Default => "default",
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            PolicyRuleKey::Match => "Match a prefix-list and apply an action",
            PolicyRuleKey::Default => "Default action when no rules match",
        }
    }
}

/// Directive keyword inside `bmp-server <addr> { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BmpServerKey {
    StatisticsTimeout,
}

impl BmpServerKey {
    pub fn all() -> &'static [BmpServerKey] {
        &[BmpServerKey::StatisticsTimeout]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BmpServerKey::StatisticsTimeout => "statistics-timeout",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            BmpServerKey::StatisticsTimeout => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            BmpServerKey::StatisticsTimeout => "BMP statistics report interval (seconds)",
        }
    }
}

/// Directive keyword inside `rpki-cache <addr> { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpkiCacheKey {
    Preference,
    Transport,
    SshUsername,
    SshPrivateKeyFile,
    SshKnownHostsFile,
    RetryInterval,
    RefreshInterval,
    ExpireInterval,
}

impl RpkiCacheKey {
    pub fn all() -> &'static [RpkiCacheKey] {
        &[
            RpkiCacheKey::Preference,
            RpkiCacheKey::Transport,
            RpkiCacheKey::SshUsername,
            RpkiCacheKey::SshPrivateKeyFile,
            RpkiCacheKey::SshKnownHostsFile,
            RpkiCacheKey::RetryInterval,
            RpkiCacheKey::RefreshInterval,
            RpkiCacheKey::ExpireInterval,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RpkiCacheKey::Preference => "preference",
            RpkiCacheKey::Transport => "transport",
            RpkiCacheKey::SshUsername => "ssh-username",
            RpkiCacheKey::SshPrivateKeyFile => "ssh-private-key-file",
            RpkiCacheKey::SshKnownHostsFile => "ssh-known-hosts-file",
            RpkiCacheKey::RetryInterval => "retry-interval",
            RpkiCacheKey::RefreshInterval => "refresh-interval",
            RpkiCacheKey::ExpireInterval => "expire-interval",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            RpkiCacheKey::Preference => ValueKind::U8,
            RpkiCacheKey::Transport => ValueKind::Transport,
            RpkiCacheKey::SshUsername => ValueKind::String,
            RpkiCacheKey::SshPrivateKeyFile => ValueKind::String,
            RpkiCacheKey::SshKnownHostsFile => ValueKind::String,
            RpkiCacheKey::RetryInterval => ValueKind::U64,
            RpkiCacheKey::RefreshInterval => ValueKind::U64,
            RpkiCacheKey::ExpireInterval => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            RpkiCacheKey::Preference => "Cache preference tier (lower wins)",
            RpkiCacheKey::Transport => "Transport: tcp or ssh",
            RpkiCacheKey::SshUsername => "SSH username (transport ssh)",
            RpkiCacheKey::SshPrivateKeyFile => "Path to SSH private key (transport ssh)",
            RpkiCacheKey::SshKnownHostsFile => "Path to SSH known_hosts (transport ssh)",
            RpkiCacheKey::RetryInterval => "Retry interval (seconds)",
            RpkiCacheKey::RefreshInterval => "Refresh interval (seconds)",
            RpkiCacheKey::ExpireInterval => "Expire interval (seconds)",
        }
    }
}

/// Directive keyword inside `bgp-ls { ... }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BgpLsKey {
    InstanceId,
    MaxLsEntries,
}

impl BgpLsKey {
    pub fn all() -> &'static [BgpLsKey] {
        &[BgpLsKey::InstanceId, BgpLsKey::MaxLsEntries]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            BgpLsKey::InstanceId => "instance-id",
            BgpLsKey::MaxLsEntries => "max-ls-entries",
        }
    }

    pub fn value_kind(&self) -> ValueKind {
        match self {
            BgpLsKey::InstanceId => ValueKind::U64,
            BgpLsKey::MaxLsEntries => ValueKind::U64,
        }
    }

    pub fn help(&self) -> &'static str {
        match self {
            BgpLsKey::InstanceId => "BGP-LS instance ID (RFC 9552)",
            BgpLsKey::MaxLsEntries => "Most BGP-LS routes in the RIB, 0 for no limit",
        }
    }
}

/// A config with an `originate-ls` block of each type and every keyword.
#[cfg(test)]
pub(crate) const ORIGINATE_LS_EXAMPLE: &str = "\
service bgp {
  asn 1
  router-id 1.1.1.1

  originate-ls node {
    protocol isis-l2
    nexthop 10.0.0.1
    local-node {
      as 65001
      bgp-ls-id 7
      ospf-area-id 0
      igp-router-id 0x0a000001
      tlv 600 0x01
    }
    attribute {
      node-flags 128
      node-opaque 0x0102
      node-name \"core 1\"
      isis-area-id 0x490001
      local-ipv4-router-id 1.1.1.1
      local-ipv6-router-id 2001:db8::1
      tlv 1099 0x
    }
  }

  originate-ls link {
    protocol ospfv2
    nexthop 2001:db8::1
    link-local fe80::1
    local-node {
      igp-router-id 0x0a000001
    }
    remote-node {
      igp-router-id 0x0a000002
    }
    link {
      local-id 1
      remote-id 2
      ipv4-interface 10.0.0.1
      ipv4-neighbor 10.0.0.2
      ipv6-interface 2001:db8::1
      ipv6-neighbor 2001:db8::2
      multi-topology-id 0,2
      tlv 300 0xff
    }
    attribute {
      remote-ipv4-router-id 2.2.2.2
      remote-ipv6-router-id 2001:db8::2
      admin-group 3
      max-bandwidth 125000000
      max-reservable-bandwidth 0x7fc00001
      unreserved-bandwidth 1,2,3,4,5,6,7,0.5
      te-default-metric 20
      link-protection 4
      mpls-protocol-mask 192
      igp-metric 10
      srlg 1,2
      link-opaque 0xab
      link-name eth0
    }
  }

  originate-ls prefix-v4 {
    protocol 200
    local-node {
      as 65001
    }
    prefix {
      multi-topology-id 2
      ospf-route-type 1
      ip-reachability 10.1.0.0/16
      tlv 400 0x00
    }
    attribute {
      igp-flags 1
      route-tag 10,20
      extended-route-tag 30
      prefix-metric 5
      ospf-forwarding-address 10.0.0.9
      prefix-opaque 0x
    }
  }

  originate-ls prefix-v6 {
    protocol direct
    prefix {
      ip-reachability 2001:db8:1::/48
    }
    attribute {
    }
  }

  originate-ls prefix-v4 {
    protocol static
    prefix {
      ip-reachability 0x2101
    }
  }
}";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::language::parse;

    #[test]
    fn test_parse_bgp_basic() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:179
  log-level debug
  hold-time 90
  connect-retry 10
}";
        let root = parse(input).unwrap();

        let body = root.bgp().unwrap();
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(65001)));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::RouterId("1.1.1.1".parse().unwrap())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::ListenAddr("127.0.0.1:179".to_string())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::LogLevel("debug".to_string())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::HoldTime(90)));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::ConnectRetry(10)));
    }

    #[test]
    fn test_parse_bgp_peers() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    md5-key-file /etc/bgp/peer1.key
    next-hop-self true
    port 1179
    ttl-min 254
  }

  peer upstream {
    addr 10.0.0.1
    remote-as 65000
    passive true
    rr-client true
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.peers().count(), 2);

        let peer1 = body.peers().next().unwrap();
        assert_eq!(peer1.name, "peer1");
        assert!(peer1
            .settings()
            .any(|setting| setting == &Setting::Address("fe80::ade0%peer1-us3".into())));
        assert!(peer1
            .settings()
            .any(|setting| setting == &Setting::RemoteAs(4242423914)));
        assert!(peer1
            .settings()
            .any(|setting| setting == &Setting::NextHopSelf(true)));
        assert!(peer1
            .settings()
            .any(|setting| setting == &Setting::Port(1179)));

        let upstream = body.peers().nth(1).unwrap();
        assert_eq!(upstream.name, "upstream");
        assert!(upstream
            .settings()
            .any(|setting| setting == &Setting::Address("10.0.0.1".into())));
        assert!(upstream
            .settings()
            .any(|setting| setting == &Setting::Passive(true)));
        assert!(upstream
            .settings()
            .any(|setting| setting == &Setting::RrClient(true)));
    }

    #[test]
    fn test_parse_family() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    family ipv4 unicast {
      export policy mine-only
    }
    family ipv6 unicast {
      import policy allow-all
    }
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        let peer = body.peers().next().unwrap();
        assert_eq!(peer.families().count(), 2);

        assert!(matches!(
            peer.families().next().unwrap().directives().next().unwrap(),
            FamilyDirective::ExportPolicy(name) if name == "mine-only"
        ));
        assert!(matches!(
            peer.families().nth(1).unwrap().directives().next().unwrap(),
            FamilyDirective::ImportPolicy(name) if name == "allow-all"
        ));
    }

    #[test]
    fn test_parse_policy_and_prefix_list() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  policy mine-only {
    match my-prefixes accept
    default reject
  }

  prefix-list my-prefixes {
    172.23.211.0/27
    fd0d:fbde:bca5::/48
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();

        let policy = body.policies().next().unwrap();
        assert_eq!(policy.name, "mine-only");
        assert!(matches!(
            policy.rules().next().unwrap(),
            PolicyRule::Match { set_name, action } if set_name == "my-prefixes" && action == "accept"
        ));
        assert!(matches!(
            policy.rules().nth(1).unwrap(),
            PolicyRule::Default { action } if action == "reject"
        ));

        let prefix_list = body.prefix_lists().next().unwrap();
        assert_eq!(prefix_list.name, "my-prefixes");
        let prefix_strings: Vec<&str> = prefix_list.prefixes().map(|e| e.prefix.as_str()).collect();
        assert_eq!(
            prefix_strings,
            vec!["172.23.211.0/27", "fd0d:fbde:bca5::/48"]
        );
        assert!(prefix_list.prefixes().all(|e| e.range.is_none()));
    }

    #[test]
    fn test_parse_originate() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  originate 172.23.211.0/27 nexthop 192.168.217.19
  originate fd0d:fbde:bca5::/48 nexthop fe80::ade1
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert!(body.settings().any(|setting| setting
            == &Setting::Originate(Box::new(OriginateRoute {
                prefix: "172.23.211.0/27".to_string(),
                nexthop: "192.168.217.19".to_string(),
                ..Default::default()
            }))));
        assert!(body.settings().any(|setting| setting
            == &Setting::Originate(Box::new(OriginateRoute {
                prefix: "fd0d:fbde:bca5::/48".to_string(),
                nexthop: "fe80::ade1".to_string(),
                ..Default::default()
            }))));
    }

    #[test]
    fn test_parse_originate_missing_nexthop() {
        let err =
            parse("service bgp { asn 1\n router-id 1.1.1.1\n originate 10.0.0.0/24 }").unwrap_err();
        assert!(
            err.message.contains("nexthop"),
            "expected nexthop in error: {}",
            err.message
        );
    }

    #[test]
    fn test_as_path_round_trip() {
        let seg = |segment_type, asns: &[u32]| AsSegment {
            segment_type,
            asns: asns.to_vec(),
        };
        let cases = vec![
            ("", vec![]),
            ("65010", vec![seg(AsSegmentType::Sequence, &[65010])]),
            (
                "65010 65020 {65030 65040}",
                vec![
                    seg(AsSegmentType::Sequence, &[65010, 65020]),
                    seg(AsSegmentType::Set, &[65030, 65040]),
                ],
            ),
            (
                "(65001 65002) [65003] 65010 {4200000000}",
                vec![
                    seg(AsSegmentType::ConfedSequence, &[65001, 65002]),
                    seg(AsSegmentType::ConfedSet, &[65003]),
                    seg(AsSegmentType::Sequence, &[65010]),
                    seg(AsSegmentType::Set, &[4200000000]),
                ],
            ),
        ];
        for (text, segments) in cases {
            assert_eq!(parse_as_path(text).unwrap(), segments, "{}", text);
            assert_eq!(format_as_path(&segments), text);
        }
    }

    #[test]
    fn test_parse_originate_bad_attribute() {
        let cases = [
            ("origin bgp", "origin must be"),
            ("med x", "invalid med"),
            ("local-pref", "requires a value"),
            ("med 1 med 2", "duplicate 'med'"),
            ("color 5", "unknown originate attribute 'color'"),
            ("link-local 1.1.1.1", "invalid link-local"),
            ("as-path \"{65001\"", "unclosed segment"),
            ("as-path \"{}\"", "empty segment"),
            ("as-path \"{65001 (65002)}\"", "nested segment"),
            ("as-path \"65001}\"", "unmatched closing bracket"),
            ("as-path \"65001 x\"", "unexpected character"),
            ("as-path 4294967296", "ASN out of range"),
            ("aggregator 65001", "invalid aggregator"),
            ("community 65536:1", "invalid community"),
            ("community 1:2,x", "invalid community"),
            ("large-community 1:2", "invalid large-community"),
            ("originator-id ::1", "invalid originator-id"),
            ("cluster-list 1.1.1", "invalid cluster-list"),
        ];
        for (attrs, want) in cases {
            let input = format!(
                "service bgp {{ asn 1\n router-id 1.1.1.1\n originate 10.0.0.0/24 nexthop 1.2.3.4 {}\n}}",
                attrs
            );
            let err = parse(&input).unwrap_err();
            assert!(err.message.contains(want), "{}: {}", attrs, err.message);
        }
    }

    #[test]
    fn test_originate_ls_round_trip() {
        let input = ORIGINATE_LS_EXAMPLE;
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.originate_ls().count(), 5);
        let link = body.originate_ls().nth(1).unwrap().route();
        assert_eq!(link.link.ids, Some((1, 2)));
        assert_eq!(link.link_local, Some("fe80::1".parse().unwrap()));
        assert_eq!(
            body.originate_ls()
                .nth(2)
                .unwrap()
                .route()
                .prefix
                .ip_reachability,
            Some(vec![16, 10, 1])
        );
        assert_eq!(
            body.originate_ls().nth(3).unwrap().route().attribute,
            Some(vec![])
        );
        assert_eq!(body.to_string(), input);
    }

    #[test]
    fn test_parse_originate_ls_bad() {
        let cases = [
            ("originate-ls router {\n protocol static\n}", "originate-ls type must be"),
            ("originate-ls node {\n}", "requires a protocol"),
            ("originate-ls node {\n protocol rip\n}", "invalid protocol 'rip'"),
            ("originate-ls node {\n protocol static\n protocol static\n}", "duplicate 'protocol'"),
            ("originate-ls node {\n protocol static\n color 1\n}", "unknown originate-ls directive"),
            ("originate-ls node {\n protocol static\n link {\n }\n}", "'link' is not allowed in originate-ls node"),
            ("originate-ls link {\n protocol static\n prefix {\n }\n}", "'prefix' is not allowed"),
            ("originate-ls node {\n protocol static\n local-node {\n as x\n }\n}", "invalid as 'x'"),
            ("originate-ls node {\n protocol static\n local-node {\n igp-router-id 0a00\n }\n}", "invalid igp-router-id"),
            ("originate-ls node {\n protocol static\n local-node {\n igp-router-id 0x0a0\n }\n}", "invalid igp-router-id"),
            ("originate-ls node {\n protocol static\n local-node {\n tlv x 0x00\n }\n}", "invalid tlv type"),
            ("originate-ls link {\n protocol static\n link {\n local-id 1\n }\n}", "must be set together"),
            ("originate-ls prefix-v4 {\n protocol static\n prefix {\n ip-reachability 10.0.0.0/33\n }\n}", "invalid ip-reachability"),
            ("originate-ls node {\n protocol static\n attribute {\n igp-metric 16777216\n }\n}", "invalid igp-metric"),
            ("originate-ls node {\n protocol static\n attribute {\n unreserved-bandwidth 1,2\n }\n}", "invalid unreserved-bandwidth"),
            ("originate-ls node {\n protocol static\n attribute {\n srlg 1,x\n }\n}", "invalid srlg"),
            ("originate-ls node {\n protocol static\n attribute {\n color 1\n }\n}", "unknown attribute directive"),
        ];
        for (block, want) in cases {
            let input = format!("service bgp {{\n asn 1\n router-id 1.1.1.1\n {}\n}}", block);
            let err = parse(&input).unwrap_err();
            assert!(err.message.contains(want), "{}: {}", block, err.message);
        }
    }

    #[test]
    fn test_parse_originate_wrong_keyword() {
        let err =
            parse("service bgp { asn 1\n router-id 1.1.1.1\n originate 10.0.0.0/24 via 1.2.3.4 }")
                .unwrap_err();
        assert!(
            err.message.contains("expected 'nexthop'"),
            "expected wrong-keyword error: {}",
            err.message
        );
    }

    #[test]
    fn test_parse_full_config() {
        let input = "\
service bgp {
  asn 4242423930
  router-id 172.23.211.1
  listen-addr [::]:179
  log-level debug
  hold-time 90

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    next-hop-self true
    md5-key-file /etc/bgp/peer1.key

    family ipv4 unicast {
      export policy mine-only
    }

    family ipv6 unicast {
      export policy mine-only
    }
  }

  originate 172.23.211.0/27 nexthop 192.168.217.19
  originate fd0d:fbde:bca5::/48 nexthop fe80::ade1

  policy mine-only {
    match my-prefixes accept
    default reject
  }

  prefix-list my-prefixes {
    172.23.211.0/27
    fd0d:fbde:bca5::/48
  }
}";
        let root = parse(input).unwrap();

        let body = root.bgp().unwrap();

        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(4242423930)));
        assert_eq!(body.peers().count(), 1);
        assert!(body.settings().any(|setting| setting
            == &Setting::Originate(Box::new(OriginateRoute {
                prefix: "172.23.211.0/27".to_string(),
                nexthop: "192.168.217.19".to_string(),
                ..Default::default()
            }))));
        assert_eq!(body.policies().count(), 1);
        assert_eq!(body.prefix_lists().count(), 1);
        assert!(body
            .peers()
            .next()
            .unwrap()
            .settings()
            .any(|setting| setting == &Setting::NextHopSelf(true)));
    }

    #[test]
    fn test_setting_parse_ok() {
        let cases = vec![
            ("asn", Some("65001"), Setting::Asn(65001)),
            (
                "router-id",
                Some("1.2.3.4"),
                Setting::RouterId("1.2.3.4".parse().unwrap()),
            ),
            (
                "cluster-id",
                Some("10.0.0.1"),
                Setting::ClusterId("10.0.0.1".parse().unwrap()),
            ),
            ("port", Some("179"), Setting::Port(179)),
            ("ttl-min", Some("254"), Setting::TtlMin(254)),
            (
                "local-addr",
                Some("2001:db8::1"),
                Setting::LocalAddr("2001:db8::1".parse().unwrap()),
            ),
            ("hold-time", Some("90"), Setting::HoldTime(90)),
            ("next-hop-self", Some("true"), Setting::NextHopSelf(true)),
            ("passive", Some("false"), Setting::Passive(false)),
            ("rr-client", Some("true"), Setting::RrClient(true)),
            ("rs-client", Some("true"), Setting::RsClient(true)),
            (
                "extended-next-hop",
                Some("true"),
                Setting::ExtendedNextHop(true),
            ),
            (
                "graceful-shutdown",
                Some("true"),
                Setting::GracefulShutdown(true),
            ),
            (
                "addr",
                Some("fe80::1%eth0"),
                Setting::Address("fe80::1%eth0".to_string()),
            ),
            (
                "md5-key-file",
                Some("/etc/bgp/x.key"),
                Setting::Md5KeyFile("/etc/bgp/x.key".to_string()),
            ),
            (
                "listen-addr",
                Some("[::]:179"),
                Setting::ListenAddr("[::]:179".to_string()),
            ),
        ];
        for (key, value, expected) in cases {
            let got = Setting::parse(key, value).unwrap();
            assert_eq!(got, expected, "for ({:?}, {:?})", key, value);
        }
    }

    #[test]
    fn test_setting_parse_originate_rejected() {
        // originate is multi-token (`originate <prefix> nexthop <addr>`) and
        // is parsed by parse_bgp_body, not Setting::parse. Single-value form
        // surfaces a clear hint.
        let err = Setting::parse("originate", Some("10.0.0.0/24")).unwrap_err();
        assert!(
            err.contains("originate <prefix> nexthop <addr>"),
            "expected hint message, got: {}",
            err
        );
    }

    #[test]
    fn test_setting_parse_errors() {
        let cases = vec![
            ("asn", None, "asn requires a value"),
            ("asn", Some("true"), "invalid asn 'true'"),
            ("asn", Some("foo"), "invalid asn 'foo'"),
            ("router-id", Some("300.0.0.0"), "invalid router-id"),
            ("port", Some("99999"), "invalid port"),
            ("next-hop-self", Some("yes"), "invalid next-hop-self 'yes'"),
            ("next-hop-self", None, "next-hop-self requires a value"),
            ("weird-key", Some("x"), "unknown setting 'weird-key'"),
            ("weird-key", None, "unknown setting 'weird-key'"),
        ];
        for (key, value, expected) in cases {
            let err = Setting::parse(key, value).unwrap_err();
            assert!(
                err.contains(expected),
                "for ({:?}, {:?}): expected {:?} in {:?}",
                key,
                value,
                expected,
                err
            );
        }
    }

    #[test]
    fn test_display_round_trip() {
        let cases = vec![
            // minimal config
            "service bgp {\n  asn 65001\n  router-id 1.1.1.1\n}",
            // top-level service settings
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:179
  log-level debug
  hold-time 90
  connect-retry 10
}",
            // peer settings
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    md5-key-file /etc/bgp/peer1.key
    next-hop-self true
    port 1179
    ttl-min 254
  }

  peer upstream {
    addr 10.0.0.1
    remote-as 65000
    passive true
    rr-client true
  }
}",
            // peer family directives (export/import policy, max-prefix, add-path-send)
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    family ipv4 unicast {
      export policy mine-only
      max-prefix 1000 action discard
      add-path-send all
    }

    family ipv6 unicast {
      import policy allow-all
    }
  }
}",
            // originate + shorthand-form policy + bare prefix-list
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  originate 172.23.211.0/27 nexthop 192.168.217.19
  originate fd0d:fbde:bca5::/48 nexthop fe80::ade1

  policy mine-only {
    match my-prefixes accept
    default reject
  }

  prefix-list my-prefixes {
    172.23.211.0/27
    fd0d:fbde:bca5::/48
  }
}",
            // bmp-server and rpki-cache blocks
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  bmp-server 127.0.0.1:1790 {
    statistics-timeout 60
  }

  rpki-cache 10.0.0.1:323 {
    preference 1
    transport ssh
    ssh-username rtr-user
    ssh-private-key-file /etc/bgp/rtr.key
    retry-interval 60
  }
}",
            // statement-form policy with typed match/set clauses
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  policy mine-only {
    statement allow-customers {
      match prefix-set my-prefixes
      match neighbor-set my-neighbors all
      match as-path-set transit-as invert
      match community-set well-known
      match has-asn 65000
      match rpki valid
      match afi-safi ipv4-unicast
      set local-pref 200
      set med remove
      set community add 65001:100 65001:200
      set ext-community remove rt:65001:1
      set large-community replace 65001:1:1
      set rpki-state valid
      accept
    }
    default reject
  }
}",
            // prefix-list masklength range variants
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  prefix-list ranged {
    10.0.0.0/8 exact
    172.16.0.0/12 ge 16
    192.168.0.0/16 ge 24 le 28
    fd00::/8
  }
}",
            // named set blocks + bgp-ls
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  neighbor-set my-neighbors {
    10.0.0.1
    10.0.0.2
  }

  as-path-set transit-as {
    \"_65000_\"
    \"^65001$\"
  }

  community-set well-known {
    65001:100
  }

  ext-community-set rt-set {
    rt:65001:1
  }

  large-community-set lc-set {
    65001:1:1
  }

  bgp-ls {
    instance-id 0
  }
}",
            // tunnel-set and tunnel policy clauses
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  tunnel-set edge-tunnels {
    tunnel ip-in-ip {
      endpoint 2001:db8::1
      color 10
      protocol ipv6
      ds 46
    }
    tunnel ip-in-ip {
      endpoint next-hop
    }
  }

  policy p {
    statement {
      match tunnel-encap
      match tunnel-type ip-in-ip
      match tunnel-color 10
      set tunnel-encap edge-tunnels
      accept
    }
    statement {
      set tunnel-encap remove-type ip-in-ip
      reject
    }
  }
}",
            // telemetry variants
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    json {}
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    cloudwatch-emf {
      namespace Rogg/Bgpgg
    }
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    json {}
    prometheus {}
  }
}",
            "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  telemetry {
    prometheus {
      listen 0.0.0.0:9273
    }
  }
}",
        ];
        for input in cases {
            let root =
                parse(input).unwrap_or_else(|err| panic!("parse failed for {:?}: {}", input, err));
            let serialized = root.to_string();
            let reparsed = parse(&serialized).unwrap_or_else(|err| {
                panic!(
                    "reparse failed for {:?}:\nserialized:\n{}\nerror: {}",
                    input, serialized, err
                )
            });
            assert_eq!(
                root, reparsed,
                "round-trip mismatch for input {:?}\nserialized:\n{}",
                input, serialized
            );
        }
    }

    #[test]
    fn test_display_format() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    remote-as 65002
  }
}";
        let root = parse(input).unwrap();
        assert_eq!(root.to_string(), input);
    }

    #[test]
    fn test_parse_invalid_afi_safi_rejected_at_parse_time() {
        let cases = vec![
            (
                "service bgp { peer x { family ipvv4 unicast { } } }",
                "invalid afi 'ipvv4'",
            ),
            (
                "service bgp { peer x { family ipv4 unicorn { } } }",
                "invalid safi 'unicorn'",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_invalid_settings_carry_line() {
        // Errors from Setting::parse are wrapped with the keyword's line by the
        // recursive-descent parser.
        let cases = vec![
            ("service bgp { asn }", "asn requires a value"),
            ("service bgp { asn true }", "invalid asn 'true'"),
            ("service bgp { weird-key x }", "unknown setting 'weird-key'"),
            (
                "service bgp { peer x { weird-key x } }",
                "unknown setting 'weird-key'",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_statement_repeated_clauses() {
        // (statement body, expected error or None if accepted)
        let cases = [
            ("match community 100:1\n set community add 500:1", None),
            ("match prefix 10.0.0.0/8\n match community 100:1", None),
            (
                "match community 100:1\n match community 100:2",
                Some("duplicate 'match community'"),
            ),
            ("set community remove 100:1\n set community add 500:1", None),
            (
                "set ext-community remove color:100\n set ext-community add color:500",
                None,
            ),
            (
                "set rpki-state valid\n set rpki-state invalid",
                Some("duplicate 'set rpki-state'"),
            ),
            (
                "set local-pref 10\n set local-pref 20",
                Some("duplicate 'set local-pref'"),
            ),
            ("set med 10\n set med remove", Some("duplicate 'set med'")),
        ];
        for (body, expected) in cases {
            let input = format!(
                "service bgp {{\n policy p {{\n statement s {{\n {}\n accept\n }}\n }}\n}}",
                body
            );
            let result = parse(&input);
            match expected {
                None => assert!(result.is_ok(), "{}: {:?}", body, result),
                Some(want) => {
                    let err = result.unwrap_err();
                    assert!(err.message.contains(want), "{}: {}", body, err.message);
                    assert_eq!(err.line, 5, "{}", body);
                }
            }
        }
    }

    #[test]
    fn test_parse_restart_block_errors() {
        let cases = [
            (
                "service bgp { peer x { graceful-restart { }\n graceful-restart { } } }",
                "duplicate 'graceful-restart' block",
            ),
            (
                "service bgp { peer x { graceful-restart { weird 1 } } }",
                "unknown graceful-restart directive 'weird'",
            ),
            (
                "service bgp { peer x { graceful-restart { restart-time 70000 } } }",
                "invalid restart-time '70000'",
            ),
            (
                "service bgp { peer x { max-prefix 1\n max-prefix 2 } }",
                "duplicate 'max-prefix'",
            ),
            (
                "service bgp { peer x { add-path-send some } }",
                "add-path-send must be 'all' or 'disabled'",
            ),
            (
                "service bgp { llgr { }\n llgr { } }",
                "duplicate 'llgr' block",
            ),
            (
                "service bgp { llgr { stale-time x } }",
                "invalid stale-time 'x'",
            ),
            (
                "service bgp { llgr { family ipv4 } }",
                "family requires safi",
            ),
            (
                "service bgp { bgp-ls { max-ls-entries -1 } }",
                "invalid max-ls-entries '-1'",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_tunnel_set_errors() {
        let cases = [
            (
                "service bgp { tunnel-set t { tunnel vxlan { endpoint 10.0.0.1 } } }",
                "tunnel type 'vxlan' is not supported in a tunnel-set: only ip-in-ip",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { color 10 } } }",
                "tunnel requires an endpoint",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { endpoint 10.0.0.1\n endpoint 10.0.0.2 } } }",
                "duplicate 'endpoint'",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { endpoint here } } }",
                "invalid endpoint 'here'",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { endpoint next-hop\n protocol mpls } } }",
                "invalid protocol 'mpls'",
            ),
            (
                "service bgp { tunnel-set t { tunnel ip-in-ip { endpoint next-hop\n ds 256 } } }",
                "invalid ds '256'",
            ),
            (
                "service bgp { tunnel-set t { endpoint next-hop } }",
                "unknown tunnel-set directive 'endpoint'",
            ),
            (
                "service bgp { policy p { statement { match tunnel-type vxlan } } }",
                "invalid tunnel type 'vxlan'",
            ),
            (
                "service bgp { policy p { statement { set tunnel-encap remove-type 7 } } }",
                "invalid tunnel type '7'",
            ),
            (
                "service bgp { policy p { statement { match tunnel-color red } } }",
                "invalid tunnel-color 'red'",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_bmp_server() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  bmp-server 127.0.0.1:1790 {
    statistics-timeout 60
  }

  bmp-server [::1]:1790 {
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.bmp_servers().count(), 2);
        assert_eq!(body.bmp_servers().next().unwrap().addr, "127.0.0.1:1790");
        assert_eq!(
            body.bmp_servers().next().unwrap().statistics_timeout(),
            Some(60)
        );
        assert_eq!(body.bmp_servers().nth(1).unwrap().addr, "[::1]:1790");
        assert_eq!(
            body.bmp_servers().nth(1).unwrap().statistics_timeout(),
            None
        );
    }

    #[test]
    fn test_parse_rpki_cache() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  rpki-cache 127.0.0.1:323 {
    preference 1
    transport tcp
    refresh-interval 3600
  }

  rpki-cache 10.0.0.1:323 {
    preference 2
    transport ssh
    ssh-username rtr-user
    ssh-private-key-file /etc/bgp/rtr.key
    ssh-known-hosts-file /etc/bgp/known_hosts
    retry-interval 60
    expire-interval 7200
  }
}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.rpki_caches().count(), 2);

        let first = body.rpki_caches().next().unwrap();
        assert_eq!(first.addr, "127.0.0.1:323");
        assert_eq!(first.preference(), Some(1));
        assert_eq!(first.transport(), Some(TransportType::Tcp));
        assert_eq!(first.refresh_interval(), Some(3600));

        let second = body.rpki_caches().nth(1).unwrap();
        assert_eq!(second.preference(), Some(2));
        assert_eq!(second.transport(), Some(TransportType::Ssh));
        assert_eq!(second.ssh_username(), Some("rtr-user"));
        assert_eq!(second.ssh_private_key_file(), Some("/etc/bgp/rtr.key"));
        assert_eq!(second.retry_interval(), Some(60));
        assert_eq!(second.expire_interval(), Some(7200));
    }

    #[test]
    fn test_parse_telemetry() {
        // (block, json, cloudwatch-emf namespace, prometheus listen)
        let cases = [
            ("telemetry {\n  json {}\n}", true, None, None),
            (
                "telemetry {\n  cloudwatch-emf {\n    namespace Rogg/Bgpgg\n  }\n}",
                false,
                Some("Rogg/Bgpgg"),
                None,
            ),
            ("telemetry {\n}", false, None, None),
            ("telemetry {\n  prometheus {}\n}", false, None, Some(None)),
            (
                "telemetry {\n  json {}\n  prometheus {\n    listen 0.0.0.0:9273\n  }\n}",
                true,
                None,
                Some(Some("0.0.0.0:9273")),
            ),
            (
                "telemetry {\n  cloudwatch-emf {\n    namespace X\n  }\n  prometheus {}\n}",
                false,
                Some("X"),
                Some(None),
            ),
        ];
        for (block_text, json, namespace, prometheus) in cases {
            let input = format!(
                "service bgp {{\n  asn 65001\n  router-id 1.1.1.1\n\n  {}\n}}",
                block_text
            );
            let root = parse(&input).unwrap();
            let telemetry = root.bgp().unwrap().telemetry().unwrap();
            assert_eq!(telemetry.json(), json, "input: {}", input);
            assert_eq!(
                telemetry
                    .cloudwatch_emf()
                    .and_then(CloudwatchEmfBlock::namespace),
                namespace,
                "input: {}",
                input
            );
            assert_eq!(
                telemetry.prometheus().map(PrometheusBlock::listen),
                prometheus,
                "input: {}",
                input
            );
        }
    }

    #[test]
    fn test_parse_telemetry_errors() {
        let cases = [
            (
                "telemetry {\n  json {}\n  cloudwatch-emf {\n    namespace X\n  }\n}",
                "'json' and 'cloudwatch-emf' are mutually exclusive",
            ),
            (
                "telemetry {\n  json {}\n  prometheus {}\n  cloudwatch-emf {\n    namespace X\n  }\n}",
                "'json' and 'cloudwatch-emf' are mutually exclusive",
            ),
            (
                "telemetry {\n  prometheus {}\n  prometheus {}\n}",
                "duplicate 'prometheus' block",
            ),
            (
                "telemetry {\n  prometheus {\n    weird 1\n  }\n}",
                "unknown prometheus directive 'weird'",
            ),
            (
                "telemetry {\n  cloudwatch-emf {\n  }\n}",
                "cloudwatch-emf requires 'namespace'",
            ),
            (
                "telemetry {\n}\n  telemetry {\n}",
                "duplicate 'telemetry' block",
            ),
            (
                "telemetry {\n  weird 1\n}",
                "unknown telemetry directive 'weird'",
            ),
            (
                "telemetry {\n  json {\n    weird 1\n  }\n}",
                "unknown json directive 'weird'",
            ),
            (
                "telemetry {\n  cloudwatch-emf {\n    weird 1\n  }\n}",
                "unknown cloudwatch-emf directive 'weird'",
            ),
            (
                "telemetry {\n  json {}\n  json {}\n}",
                "duplicate 'json' block",
            ),
        ];
        for (block_text, expected_message) in cases {
            let input = format!(
                "service bgp {{\n  asn 65001\n  router-id 1.1.1.1\n  {}\n}}",
                block_text
            );
            let err = parse(&input).unwrap_err();
            assert!(
                err.message.contains(expected_message),
                "input: {} got: {}",
                input,
                err.message
            );
        }
    }

    #[test]
    fn test_parse_bmp_server_unknown_directive() {
        let err =
            parse("service bgp { asn 1\n router-id 1.1.1.1\n bmp-server 127.0.0.1:1 { weird 1 } }")
                .unwrap_err();
        assert!(
            err.message.contains("unknown bmp-server directive 'weird'"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn test_parse_rpki_cache_unknown_directive() {
        let err =
            parse("service bgp { asn 1\n router-id 1.1.1.1\n rpki-cache 127.0.0.1:1 { weird 1 } }")
                .unwrap_err();
        assert!(
            err.message.contains("unknown rpki-cache directive 'weird'"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn test_parse_rpki_cache_invalid_transport() {
        let err = parse(
            "service bgp { asn 1\n router-id 1.1.1.1\n rpki-cache 127.0.0.1:1 { transport foo } }",
        )
        .unwrap_err();
        assert!(
            err.message.contains("invalid transport 'foo'"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn test_parse_trailing_tokens_rejected() {
        let cases = vec![
            (
                "service bgp { asn 65001 junk }",
                "unexpected trailing token",
            ),
            (
                "service bgp { peer 10.0.0.1 { remote-as 65001 junk } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { peer x { family ipv4 unicast { export policy p extra } } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { policy p { default reject extra } }",
                "unexpected trailing token",
            ),
            (
                "service bgp { prefix-list p { 10.0.0.0/24 extra } }",
                "unexpected trailing token",
            ),
        ];
        for (input, expected) in cases {
            let err = parse(input).unwrap_err();
            assert!(
                err.message.contains(expected),
                "for {:?}: expected {:?} in {:?}",
                input,
                expected,
                err.message
            );
        }
    }

    fn sample_for(kind: ValueKind) -> &'static str {
        match kind {
            ValueKind::Asn => "65001",
            ValueKind::Ipv4 => "1.2.3.4",
            ValueKind::IpAddr => "1.2.3.4",
            ValueKind::PeerAddr => "fe80::1%eth0",
            ValueKind::AddrPort => "127.0.0.1:179",
            ValueKind::LogLevel => "debug",
            ValueKind::String => "value",
            ValueKind::Prefix => "10.0.0.0/24",
            ValueKind::Afi => "ipv4",
            ValueKind::Safi => "unicast",
            ValueKind::U8 => "100",
            ValueKind::U16 => "1179",
            ValueKind::U64 => "90",
            ValueKind::Bool => "true",
            ValueKind::Transport => "tcp",
            ValueKind::PolicyName => "mine-only",
            ValueKind::SetName => "my-prefixes",
            ValueKind::Action => "accept",
        }
    }

    #[test]
    fn test_top_key_parity() {
        for &key in TopKey::all() {
            let value = sample_for(key.value_kind());
            let parsed = Setting::parse(key.as_str(), Some(value));
            assert!(
                parsed.is_ok(),
                "TopKey::{:?} ({}) failed to parse value {:?}: {:?}",
                key,
                key.as_str(),
                value,
                parsed.err()
            );
        }
    }

    #[test]
    fn test_peer_key_parity() {
        for &key in PeerKey::all() {
            let value = sample_for(key.value_kind());
            let parsed = Setting::parse(key.as_str(), Some(value));
            assert!(
                parsed.is_ok(),
                "PeerKey::{:?} ({}) failed to parse value {:?}: {:?}",
                key,
                key.as_str(),
                value,
                parsed.err()
            );
        }
    }

    #[test]
    fn test_top_key_round_trip_through_grammar() {
        for &key in TopKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  {} {}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("TopKey::{:?} grammar parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert!(
                body.settings()
                    .any(|s| s.to_string().starts_with(key.as_str())),
                "TopKey::{:?} ({}) not present after round-trip",
                key,
                key.as_str()
            );
        }
    }

    #[test]
    fn test_peer_key_round_trip_through_grammar() {
        for &key in PeerKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  peer 10.0.0.1 {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("PeerKey::{:?} grammar parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            let peer = body.peers().next().unwrap();
            assert!(
                peer.settings()
                    .any(|s| s.to_string().starts_with(key.as_str())),
                "PeerKey::{:?} ({}) not present after round-trip",
                key,
                key.as_str()
            );
        }
    }

    #[test]
    fn test_family_directive_key_round_trip() {
        for &key in FamilyDirectiveKey::all() {
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  peer 10.0.0.1 {{\n    family ipv4 unicast {{\n      {} policy mine-only\n    }}\n  }}\n}}",
                key.as_str()
            );
            let root = parse(&input).unwrap_or_else(|err| {
                panic!("FamilyDirectiveKey::{:?} parse failed: {:?}", key, err)
            });
            let body = root.bgp().unwrap();
            assert_eq!(
                body.peers()
                    .next()
                    .unwrap()
                    .families()
                    .next()
                    .unwrap()
                    .directives()
                    .count(),
                1
            );
        }
    }

    #[test]
    fn test_policy_rule_key_round_trip() {
        let input = "service bgp {\n  asn 1\n  router-id 0.0.0.0\n  policy mine-only {\n    match my-prefixes accept\n    default reject\n  }\n}";
        let root = parse(input).unwrap();
        let body = root.bgp().unwrap();
        assert_eq!(body.policies().next().unwrap().rules().count(), 2);
        assert!(matches!(
            body.policies().next().unwrap().rules().next().unwrap(),
            PolicyRule::Match { .. }
        ));
        assert!(matches!(
            body.policies().next().unwrap().rules().nth(1).unwrap(),
            PolicyRule::Default { .. }
        ));
    }

    #[test]
    fn test_bmp_server_key_round_trip() {
        for &key in BmpServerKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  bmp-server 127.0.0.1:1790 {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("BmpServerKey::{:?} parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert_eq!(body.bmp_servers().next().unwrap().addr, "127.0.0.1:1790");
        }
    }

    #[test]
    fn test_rpki_cache_key_round_trip() {
        for &key in RpkiCacheKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  rpki-cache 127.0.0.1:323 {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("RpkiCacheKey::{:?} parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert_eq!(body.rpki_caches().next().unwrap().addr, "127.0.0.1:323");
        }
    }

    #[test]
    fn test_bgp_ls_key_round_trip() {
        for &key in BgpLsKey::all() {
            let value = sample_for(key.value_kind());
            let input = format!(
                "service bgp {{\n  asn 1\n  router-id 0.0.0.0\n  bgp-ls {{\n    {} {}\n  }}\n}}",
                key.as_str(),
                value
            );
            let root = parse(&input)
                .unwrap_or_else(|err| panic!("BgpLsKey::{:?} parse failed: {:?}", key, err));
            let body = root.bgp().unwrap();
            assert!(body.bgp_ls().is_some());
        }
    }

    #[test]
    fn test_print_round_trips_or_parse_rejects() {
        // (input, parses). Accepted configs must print to text that parses
        // back to the same config.
        let cases = [
            ("service bgp { community-set \"\" {} }", true),
            ("service bgp { peer \"\" {} }", true),
            ("service bgp { sys-descr \"\" }", true),
            ("service bgp { peer p { addr \"\" } }", true),
            ("service bgp { policy \"\" { match \"\" \"\" } }", true),
            ("service bgp { policy p { default \"a{b}\" } }", true),
            ("service bgp { prefix-list m {\n\"\"\n} }", true),
            ("service bgp { neighbor-set \"a b\" {\n\"\"\n} }", true),
            ("service bgp { community-set \"x y\" {\n\"1 2\"\n} }", true),
            ("service bgp { ext-community-set e {\n\"#\"\n} }", true),
            ("service bgp { large-community-set l {\n\"}\"\n} }", true),
            ("service bgp { as-path-set m {\n\"\"\n} }", true),
            (
                "service bgp { peer \"a b\" { addr \"c d\"\nmd5-key-file \"e f\" } }",
                true,
            ),
            (
                "service bgp { policy p { statement { match prefix \"\"\nmatch community \"a b\" } } }",
                true,
            ),
            ("service bgp {\nlisten-addr \"ttt}\n}", false),
            ("service bgp {\npolicy p {\nmatch p \"\n}\n}", false),
            ("service bgp {\ncommunity-set e {\"\n}\n}", false),
            ("service bgp { as-path-set m {C\"} }", false),
            ("service bgp { community-set e\"{#} }", false),
            ("service bgp { policy \x00 {} }", false),
            ("service bgp { neighbor-set \u{2000}\x01 {} }", false),
        ];
        for (input, parses) in cases {
            let root = match parse(input) {
                Ok(root) => root,
                Err(err) => {
                    assert!(!parses, "for {:?}: {}", input, err);
                    continue;
                }
            };
            assert!(parses, "for {:?}: parsed", input);
            let printed = root.to_string();
            assert_eq!(
                parse(&printed),
                Ok(root),
                "for {:?}, printed:\n{}",
                input,
                printed
            );
        }
    }
}
