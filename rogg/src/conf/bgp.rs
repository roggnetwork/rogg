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

use crate::conf::fs::read_service_block;
use crate::conf::language::{self, lines, stmts, Item, Root, Service};
use crate::conf::language_bgp::{
    is_printable_word, AddPathSendMode as LangAddPathSendMode, AsPathSetBlock, BgpLsBlock,
    BgpLsStmt, BgpServiceBody, BmpServerBlock, BmpServerStmt, BodyStmt, CloudwatchEmfBlock,
    CloudwatchEmfStmt, CommunityOp, CommunityOpKind, CommunitySetBlock, Disposition,
    ExtCommunitySetBlock, FamilyBlock, FamilyDirective, GracefulRestartBlock, GracefulRestartStmt,
    JsonBlock, LargeCommunitySetBlock, LlgrBlock, LlgrStmt, MasklengthRange, MatchClause,
    MatchOptionKind, MatchSetRef, MaxPrefixActionKind, MedSet, NeighborSetBlock, OriginateLsBlock,
    OriginateLsRoute, OriginateRoute, PeerBlock, PeerStmt, PolicyBlock, PolicyRule,
    PrefixListBlock, PrefixListEntry, PrometheusBlock, PrometheusStmt, RpkiCacheBlock,
    RpkiCacheStmt, RpkiValidationKind, SetClause, Setting, StatementBlock, StatementStmt,
    TelemetryBlock, TelemetryStmt, TunnelBlock, TunnelEncapSet, TunnelEndpointConfig,
    TunnelProtocol, TunnelSetBlock, TunnelStmt,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::iter;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tracing::error;

/// Error returned when an AFI or SAFI numeric value is unrecognized.
#[derive(Debug, Clone)]
pub struct AfiSafiError {
    pub kind: &'static str,
    pub value: u32,
}

impl fmt::Display for AfiSafiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown {}: {}", self.kind, self.value)
    }
}

impl std::error::Error for AfiSafiError {}

/// Address Family Identifier per IANA registry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Afi {
    Ipv4 = 1,
    Ipv6 = 2,
    LinkState = 16388,
}

impl Serialize for Afi {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(*self as u16)
    }
}

impl<'de> Deserialize<'de> for Afi {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u16::deserialize(deserializer)?;
        Afi::try_from(value).map_err(|_| serde::de::Error::custom(format!("unknown AFI: {value}")))
    }
}

impl fmt::Display for Afi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Afi::Ipv4 => write!(f, "IPv4"),
            Afi::Ipv6 => write!(f, "IPv6"),
            Afi::LinkState => write!(f, "LinkState"),
        }
    }
}

impl TryFrom<u16> for Afi {
    type Error = AfiSafiError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Afi::Ipv4),
            2 => Ok(Afi::Ipv6),
            16388 => Ok(Afi::LinkState),
            _ => Err(AfiSafiError {
                kind: "AFI",
                value: value as u32,
            }),
        }
    }
}

impl std::str::FromStr for Afi {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ipv4" => Ok(Afi::Ipv4),
            "ipv6" => Ok(Afi::Ipv6),
            "ls" => Ok(Afi::LinkState),
            _ => Err(format!("expected ipv4|ipv6|ls, got '{}'", s)),
        }
    }
}

impl Afi {
    /// Lowercase token as accepted by the config parser (inverse of FromStr).
    pub fn as_config_str(&self) -> &'static str {
        match self {
            Afi::Ipv4 => "ipv4",
            Afi::Ipv6 => "ipv6",
            Afi::LinkState => "ls",
        }
    }
}

/// Subsequent Address Family Identifier per IANA registry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Safi {
    Unicast = 1,
    Multicast = 2,
    MplsLabel = 4,
    LinkState = 71,
    LinkStateVpn = 72,
}

impl From<Safi> for u8 {
    fn from(safi: Safi) -> u8 {
        safi as u8
    }
}

impl Serialize for Safi {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for Safi {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Safi::try_from(value)
            .map_err(|_| serde::de::Error::custom(format!("unknown SAFI: {value}")))
    }
}

impl fmt::Display for Safi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Safi::Unicast => write!(f, "Unicast"),
            Safi::Multicast => write!(f, "Multicast"),
            Safi::MplsLabel => write!(f, "MPLS-labeled"),
            Safi::LinkState => write!(f, "LinkState"),
            Safi::LinkStateVpn => write!(f, "LinkState-VPN"),
        }
    }
}

impl std::str::FromStr for Safi {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "unicast" => Ok(Safi::Unicast),
            "multicast" => Ok(Safi::Multicast),
            "mpls-label" => Ok(Safi::MplsLabel),
            "link-state" => Ok(Safi::LinkState),
            "link-state-vpn" => Ok(Safi::LinkStateVpn),
            _ => Err(format!(
                "expected unicast|multicast|mpls-label|link-state|link-state-vpn, got '{}'",
                s
            )),
        }
    }
}

impl Safi {
    /// Lowercase token as accepted by the config parser (inverse of FromStr).
    pub fn as_config_str(&self) -> &'static str {
        match self {
            Safi::Unicast => "unicast",
            Safi::Multicast => "multicast",
            Safi::MplsLabel => "mpls-label",
            Safi::LinkState => "link-state",
            Safi::LinkStateVpn => "link-state-vpn",
        }
    }
}

impl TryFrom<u8> for Safi {
    type Error = AfiSafiError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Safi::Unicast),
            2 => Ok(Safi::Multicast),
            4 => Ok(Safi::MplsLabel),
            71 => Ok(Safi::LinkState),
            72 => Ok(Safi::LinkStateVpn),
            _ => Err(AfiSafiError {
                kind: "SAFI",
                value: value as u32,
            }),
        }
    }
}

/// Combined AFI/SAFI for capability tracking
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AfiSafi {
    pub afi: Afi,
    pub safi: Safi,
}

impl AfiSafi {
    pub fn new(afi: Afi, safi: Safi) -> Self {
        AfiSafi { afi, safi }
    }

    /// Try to construct from optional raw numeric AFI/SAFI values.
    /// Returns None if either is absent or unrecognized.
    pub fn from_raw(afi: Option<u32>, safi: Option<u32>) -> Option<Self> {
        let afi = Afi::try_from(afi? as u16).ok()?;
        let safi_val = safi.unwrap_or(1);
        let safi = Safi::try_from(safi_val as u8).ok()?;
        Some(AfiSafi { afi, safi })
    }
}

impl fmt::Display for AfiSafi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.afi, self.safi)
    }
}

/// Default AFI/SAFIs: IPv4 Unicast + IPv6 Unicast
pub fn default_afi_safis() -> Vec<AfiSafi> {
    vec![
        AfiSafi::new(Afi::Ipv4, Safi::Unicast),
        AfiSafi::new(Afi::Ipv6, Safi::Unicast),
    ]
}

/// Action to take when max prefix limit is reached
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MaxPrefixAction {
    /// Send CEASE notification and close the session
    Terminate,
    /// Discard new prefixes but keep the session
    Discard,
}

/// Max prefix limit configuration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct MaxPrefixSetting {
    pub limit: u32,
    #[serde(default = "default_max_prefix_action")]
    pub action: MaxPrefixAction,
}

fn default_max_prefix_action() -> MaxPrefixAction {
    MaxPrefixAction::Terminate
}

/// Graceful Restart configuration (RFC 4724)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct GracefulRestartConfig {
    /// Enable Graceful Restart (default: true)
    #[serde(default = "default_gr_enabled")]
    pub enabled: bool,
    /// Restart time in seconds (default: 120, max: 4095)
    #[serde(default = "default_gr_restart_time")]
    pub restart_time: u16,
}

fn default_gr_enabled() -> bool {
    true
}

fn default_gr_restart_time() -> u16 {
    120
}

impl Default for GracefulRestartConfig {
    fn default() -> Self {
        Self {
            enabled: default_gr_enabled(),
            restart_time: default_gr_restart_time(),
        }
    }
}

/// Largest Restart Time, 12 bits (RFC 4724).
const MAX_GR_RESTART_TIME: u16 = 4095;

/// Largest Long-lived Stale Time, 24 bits (RFC 9494).
const MAX_LLGR_STALE_TIME: u32 = 0xFFFFFF;

/// Fail when an LLGR stale time doesn't fit in 24 bits.
fn validate_llgr_stale_time(llgr: &LlgrConfig) -> Result<(), String> {
    match llgr.stale_time {
        Some(stale_time) if stale_time > MAX_LLGR_STALE_TIME => Err(format!(
            "LLGR stale_time {} exceeds 24-bit maximum ({})",
            stale_time, MAX_LLGR_STALE_TIME
        )),
        _ => Ok(()),
    }
}

fn default_llgr_enabled() -> bool {
    true
}

/// RFC 9494: Long-Lived Graceful Restart configuration.
/// Used at both server level and per-peer level.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct LlgrConfig {
    /// Enable LLGR (default: true). Set to false to explicitly disable.
    #[serde(default = "default_llgr_enabled")]
    pub enabled: bool,
    /// Long-Lived Stale Time in seconds (24-bit max: 16777215)
    pub stale_time: Option<u32>,
    /// AFI/SAFIs to enable LLGR for. None = use default_afi_safis().
    #[serde(default)]
    pub afi_safis: Option<Vec<AfiSafi>>,
}

/// Resolve LLGR config from server-level and peer-level settings.
/// - No server + no peer = disabled (None)
/// - Server + no peer = inherit server
/// - Peer enabled: false = disabled regardless of server
/// - Peer overrides server fields (stale_time, afi_safis)
pub fn get_peer_llgr(
    server_llgr: &Option<LlgrConfig>,
    peer_llgr: &Option<LlgrConfig>,
) -> Option<LlgrConfig> {
    let effective = match (server_llgr, peer_llgr) {
        (None, None) => return None,
        (Some(server), None) => server,
        (_, Some(peer)) => {
            if !peer.enabled {
                return None;
            }
            peer
        }
    };

    if !effective.enabled {
        return None;
    }

    Some(LlgrConfig {
        enabled: true,
        stale_time: effective.stale_time,
        afi_safis: Some(
            effective
                .afi_safis
                .clone()
                .unwrap_or_else(default_afi_safis),
        ),
    })
}

/// RFC 7911: ADD-PATH send mode
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AddPathSend {
    /// Do not send multiple paths (default)
    #[default]
    Disabled,
    /// Send all paths for each prefix
    All,
}

/// Families rogg has a RIB for. Others are rejected in config, so they are
/// never offered in OPEN.
pub fn is_supported_family(afi: Afi, safi: Safi) -> bool {
    matches!(
        (afi, safi),
        (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast)
            | (Afi::LinkState, Safi::LinkState | Safi::LinkStateVpn)
    )
}

/// Per address-family configuration. Enables the family on the peer and
/// optionally attaches per-family overrides (max-prefix, add-path) and
/// per-family policy attachments (import/export). Policies are scoped to
/// the family — runtime evaluates them only against routes of this AFI/SAFI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AfiSafiConfig {
    pub afi: Afi,
    pub safi: Safi,
    /// Override peer-level max_prefix for this family.
    #[serde(default)]
    pub max_prefix: Option<MaxPrefixSetting>,
    /// Override peer-level add_path_send for this family.
    #[serde(default)]
    pub add_path_send: Option<AddPathSend>,
    /// Import policy names applied to inbound routes for this family.
    #[serde(default)]
    pub import_policy: Vec<String>,
    /// Export policy names applied to outbound routes for this family.
    #[serde(default)]
    pub export_policy: Vec<String>,
}

impl AfiSafiConfig {
    /// Create a config entry with no overrides (just AFI/SAFI enablement).
    pub fn new(afi: Afi, safi: Safi) -> Self {
        Self {
            afi,
            safi,
            max_prefix: None,
            add_path_send: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
        }
    }

    /// Return the plain AfiSafi for protocol-level use.
    pub fn afi_safi(&self) -> AfiSafi {
        AfiSafi::new(self.afi, self.safi)
    }
}

/// Peer configuration in YAML config file.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub struct PeerConfig {
    /// Peer name, unique among peers.
    #[serde(default)]
    pub name: String,
    /// Peer IP address (IPv4 or IPv6), without a zone.
    #[serde(default)]
    pub addr: String,
    /// Remote BGP port (default: 179).
    #[serde(default = "default_port")]
    pub port: u16,
    /// IdleHoldTime - delay before automatic restart (RFC 4271 8.1.1).
    /// None disables automatic restart. Some(0) = immediate restart. Some(n) = restart after n seconds.
    #[serde(default = "default_idle_hold_time")]
    pub idle_hold_time_secs: Option<u64>,
    #[serde(default = "default_damp_peer_oscillations")]
    pub damp_peer_oscillations: bool,
    #[serde(default = "default_allow_automatic_stop")]
    pub allow_automatic_stop: bool,
    #[serde(default = "default_passive_mode")]
    pub passive_mode: bool,
    /// DelayOpenTime - seconds to wait before sending OPEN (RFC 4271 8.1.1).
    /// None disables DelayOpen, Some(secs) enables it with given delay.
    #[serde(default)]
    pub delay_open_time_secs: Option<u64>,
    #[serde(default)]
    pub max_prefix: Option<MaxPrefixSetting>,
    /// SendNOTIFICATIONwithoutOPEN - allow sending NOTIFICATION before OPEN (RFC 4271 8.2.1.5).
    /// Default false: OPEN must be sent before NOTIFICATION.
    #[serde(default)]
    pub send_notification_without_open: bool,
    /// MinRouteAdvertisementIntervalTimer - minimum seconds between route advertisements (RFC 4271 9.2.1.1).
    /// Default: 30 seconds for eBGP, 5 seconds for iBGP (or disabled for iBGP).
    #[serde(default)]
    pub min_route_advertisement_interval_secs: Option<u64>,
    /// Graceful Restart configuration (RFC 4724)
    #[serde(default)]
    pub graceful_restart: GracefulRestartConfig,
    /// RFC 4456: Mark this peer as a route reflector client
    #[serde(default)]
    pub rr_client: bool,
    /// RFC 7947: Mark this peer as a route server client (transparency mode)
    #[serde(default)]
    pub rs_client: bool,
    /// RFC 4271 Section 6.3: Enforce first AS in AS_PATH matches peer AS (default: true)
    #[serde(default = "default_enforce_first_as")]
    pub enforce_first_as: bool,
    /// RFC 7911: ADD-PATH send mode for this peer
    #[serde(default)]
    pub add_path_send: AddPathSend,
    /// RFC 7911: Whether to accept multiple paths from this peer
    #[serde(default)]
    pub add_path_receive: bool,
    /// Expected peer ASN. When set, OPEN messages with mismatched ASN are rejected.
    #[serde(default)]
    pub asn: Option<u32>,
    /// Path to file containing TCP MD5 key (RFC 2385). File should be chmod 600.
    #[serde(default)]
    pub md5_key_file: Option<String>,
    /// Rewrite NEXT_HOP to local interface address when advertising to this peer.
    /// Useful for iBGP peers that lack a route to the original NEXT_HOP.
    #[serde(default)]
    pub next_hop_self: bool,
    /// RFC 8326: tag outbound routes with GRACEFUL_SHUTDOWN community (65535:0).
    /// Enable before taking the session down to let peers prefer alternate paths.
    #[serde(default)]
    pub graceful_shutdown: bool,
    /// RFC 5082: minimum inbound TTL for GTSM. None = disabled.
    /// 255 = directly connected peer, 254 = 1 hop away, etc.
    #[serde(default)]
    pub ttl_min: Option<u8>,
    /// Source IP of connections to this peer. None lets the OS pick it.
    #[serde(default)]
    pub local_addr: Option<IpAddr>,
    /// Interface of a link-local IPv6 peer, the zone of its address.
    #[serde(default)]
    pub interface: Option<String>,
    /// RFC 9494: Long-Lived Graceful Restart configuration
    #[serde(default)]
    pub llgr: Option<LlgrConfig>,
    /// RFC 8097: Attach RPKI Origin Validation State extended community on export
    #[serde(default)]
    pub send_rpki_community: bool,
    /// RFC 8950: advertise the Extended Next Hop Encoding capability for IPv4
    /// Unicast, to send and receive IPv4 routes with IPv6 next hops.
    #[serde(default)]
    pub extended_next_hop: bool,
    /// RFC 9012 Section 11: keep the Tunnel Encapsulation attribute and
    /// Encapsulation extended community on received routes.
    #[serde(default)]
    pub tunnel_encap_accept: bool,
    /// RFC 9012 Section 11: keep them on sent routes.
    #[serde(default)]
    pub tunnel_encap_send: bool,
    /// Additional AFI/SAFIs beyond default IPv4/IPv6 unicast (e.g. BGP-LS).
    /// Each entry can optionally override peer-level settings for that family.
    #[serde(default)]
    pub afi_safis: Vec<AfiSafiConfig>,
    /// Administratively shut down. When true the peer task does not auto-start
    /// and active sessions are stopped. DisablePeer saves it, so it survives
    /// a restart.
    #[serde(default)]
    pub admin_down: bool,
}

fn default_idle_hold_time() -> Option<u64> {
    Some(30)
}

fn default_damp_peer_oscillations() -> bool {
    true
}

fn default_allow_automatic_stop() -> bool {
    true
}

fn default_passive_mode() -> bool {
    false
}

fn default_enforce_first_as() -> bool {
    true
}

fn default_enhanced_rr_stale_ttl() -> Option<u64> {
    Some(360)
}

fn default_port() -> u16 {
    179
}

impl PeerConfig {
    /// Whether changing to `new` needs a session reset. The name, admin-down,
    /// graceful shutdown and per-family policies apply to a running session.
    pub fn needs_session_reset(&self, new: &PeerConfig) -> bool {
        let strip = |peer: &PeerConfig| {
            let mut peer = peer.clone();
            peer.name.clear();
            peer.admin_down = false;
            peer.graceful_shutdown = false;
            // No families means IPv4 unicast (RFC 4760).
            if peer.afi_safis.is_empty() {
                peer.afi_safis
                    .push(AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast));
            }
            for family in &mut peer.afi_safis {
                family.import_policy.clear();
                family.export_policy.clear();
            }
            peer
        };
        strip(self) != strip(new)
    }

    /// A peer at `address` in `asn`, named after its address, with defaults
    /// for everything else.
    pub fn new(addr: IpAddr, asn: u32) -> Self {
        PeerConfig {
            name: addr.to_string(),
            addr: addr.to_string(),
            asn: Some(asn),
            ..Default::default()
        }
    }

    /// Name an unnamed peer after its address.
    pub fn fill_name(&mut self) {
        if self.name.is_empty() {
            self.name = self.addr.clone();
        }
    }

    /// True if `other` differs at most in its name.
    pub fn same_session(&self, other: &PeerConfig) -> bool {
        let renamed = PeerConfig {
            name: other.name.clone(),
            ..self.clone()
        };
        renamed == *other
    }

    /// Returns the parsed peer IP, or None if `address` is not a valid IP.
    pub fn ip(&self) -> Option<IpAddr> {
        self.addr.parse().ok()
    }

    /// Returns the socket address (IP + port) for this peer.
    pub fn socket_addr(&self) -> Result<SocketAddr, std::net::AddrParseError> {
        let ip: IpAddr = self.addr.parse()?;
        Ok(SocketAddr::new(ip, self.port))
    }

    /// Returns the DelayOpenTime as a Duration, or None if disabled.
    pub fn delay_open_time(&self) -> Option<Duration> {
        self.delay_open_time_secs.map(Duration::from_secs)
    }

    /// RFC 4271 8.1.2: AllowAutomaticStart is true if IdleHoldTimer is configured.
    pub fn allow_automatic_start(&self) -> bool {
        self.idle_hold_time_secs.is_some()
    }

    /// Read MD5 key bytes from file, trimming whitespace/newlines.
    pub fn read_md5_key(&self) -> Option<Vec<u8>> {
        let path = self.md5_key_file.as_ref()?;
        match fs::read_to_string(path) {
            Ok(s) => Some(s.trim().as_bytes().to_vec()),
            Err(e) => {
                error!(peer_ip = %self.addr, path = %path, error = %e, "failed to read MD5 key file");
                None
            }
        }
    }

    /// Deduplicated import-policy names across all families, in declaration order.
    pub fn import_policy_names(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for entry in &self.afi_safis {
            for name in &entry.import_policy {
                if seen.insert(name.clone()) {
                    out.push(name.clone());
                }
            }
        }
        out
    }

    /// Deduplicated export-policy names across all families, in declaration order.
    pub fn export_policy_names(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for entry in &self.afi_safis {
            for name in &entry.export_policy {
                if seen.insert(name.clone()) {
                    out.push(name.clone());
                }
            }
        }
        out
    }

    /// Extract plain AfiSafi list for protocol-level use (capability negotiation, etc.).
    pub fn afi_safi_list(&self) -> Vec<AfiSafi> {
        self.afi_safis.iter().map(|c| c.afi_safi()).collect()
    }

    /// AFI/SAFIs to advertise in our OPEN. Configured families if any are
    /// listed, otherwise IPv4 Unicast as the implicit default.
    pub fn advertised_afi_safis(&self) -> Vec<AfiSafi> {
        let configured = self.afi_safi_list();
        if configured.is_empty() {
            vec![AfiSafi::new(Afi::Ipv4, Safi::Unicast)]
        } else {
            configured
        }
    }

    /// Get the effective max_prefix setting for a given address family.
    /// Returns the per-family override if present, else the peer-level default.
    pub fn effective_max_prefix(&self, family: &AfiSafi) -> Option<MaxPrefixSetting> {
        self.afi_safis
            .iter()
            .find(|c| c.afi == family.afi && c.safi == family.safi)
            .and_then(|c| c.max_prefix)
            .or(self.max_prefix)
    }

    /// Import policy names attached to the given family. Empty if the family
    /// is not listed in `afi_safis` or has no import policies.
    pub fn import_policy_for(&self, afi: Afi, safi: Safi) -> &[String] {
        self.afi_safis
            .iter()
            .find(|c| c.afi == afi && c.safi == safi)
            .map(|c| c.import_policy.as_slice())
            .unwrap_or(&[])
    }

    /// Export policy names attached to the given family. Empty if the family
    /// is not listed in `afi_safis` or has no export policies.
    pub fn export_policy_for(&self, afi: Afi, safi: Safi) -> &[String] {
        self.afi_safis
            .iter()
            .find(|c| c.afi == afi && c.safi == safi)
            .map(|c| c.export_policy.as_slice())
            .unwrap_or(&[])
    }

    /// Validate peer configuration
    pub fn validate(&self) -> Result<(), String> {
        if let (Some(local), Some(peer)) = (self.local_addr, self.ip()) {
            if local.is_ipv4() != peer.is_ipv4() {
                return Err(format!(
                    "local-addr {} and addr {} are of different IP versions",
                    local, peer
                ));
            }
        }
        if self.rr_client && self.rs_client {
            return Err("Peer cannot be both rr-client and rs-client".to_string());
        }
        // RFC 7947 2.3.2.2.2: Route server enforces send-only ADD-PATH mode with clients.
        if self.rs_client && self.add_path_receive {
            return Err(
                "rs-client peers must not use add-path-receive (route server uses send-only ADD-PATH mode per RFC 7947)".to_string(),
            );
        }
        if self.graceful_restart.restart_time > MAX_GR_RESTART_TIME {
            return Err(format!(
                "graceful-restart restart_time {} exceeds 12-bit maximum ({})",
                self.graceful_restart.restart_time, MAX_GR_RESTART_TIME
            ));
        }
        if let Some(llgr) = &self.llgr {
            validate_llgr_stale_time(llgr)?;
            if llgr.enabled && !self.graceful_restart.enabled {
                return Err(
                    "LLGR requires graceful-restart to be enabled (RFC 9494 Section 4.5)"
                        .to_string(),
                );
            }
        }
        // Reject duplicate and unsupported AFI/SAFI entries
        let mut seen = HashSet::new();
        for entry in &self.afi_safis {
            if !is_supported_family(entry.afi, entry.safi) {
                return Err(format!(
                    "unsupported family: {} {}",
                    entry.afi.as_config_str(),
                    entry.safi.as_config_str()
                ));
            }
            if !seen.insert((entry.afi, entry.safi)) {
                return Err(format!(
                    "duplicate afi-safis entry: {}/{}",
                    entry.afi, entry.safi
                ));
            }
        }
        Ok(())
    }
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            addr: String::new(),
            port: default_port(),
            idle_hold_time_secs: default_idle_hold_time(),
            damp_peer_oscillations: default_damp_peer_oscillations(),
            allow_automatic_stop: default_allow_automatic_stop(),
            passive_mode: default_passive_mode(),
            delay_open_time_secs: None,
            max_prefix: None,
            send_notification_without_open: false,
            min_route_advertisement_interval_secs: None,
            graceful_restart: GracefulRestartConfig::default(),
            rr_client: false,
            rs_client: false,
            enforce_first_as: default_enforce_first_as(),
            add_path_send: AddPathSend::default(),
            add_path_receive: false,
            asn: None,
            md5_key_file: None,
            next_hop_self: false,
            graceful_shutdown: false,
            ttl_min: None,
            local_addr: None,
            interface: None,
            llgr: None,
            send_rpki_community: false,
            extended_next_hop: false,
            tunnel_encap_accept: false,
            tunnel_encap_send: false,
            afi_safis: Vec::new(),
            admin_down: false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct BmpConfig {
    pub addr: String,
    /// Statistics reporting interval in seconds. 0 or None disables statistics.
    #[serde(default)]
    pub statistics_timeout: Option<u64>,
}

/// Transport type for RTR cache connections.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum TransportType {
    #[default]
    Tcp,
    Ssh,
}

impl TransportType {
    /// Lowercase token as accepted by the config parser (inverse of FromStr).
    pub fn as_config_str(&self) -> &'static str {
        match self {
            TransportType::Tcp => "tcp",
            TransportType::Ssh => "ssh",
        }
    }
}

impl std::str::FromStr for TransportType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tcp" => Ok(TransportType::Tcp),
            "ssh" => Ok(TransportType::Ssh),
            _ => Err(format!("expected tcp|ssh, got '{}'", s)),
        }
    }
}

/// Configuration for an RPKI cache server (RTR, RFC 8210).
#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RpkiCacheConfig {
    /// Address in "host:port" format (e.g. "127.0.0.1:8282").
    pub addr: String,
    /// Preference tier. Lower values are preferred; only the lowest tier is active at startup.
    #[serde(default)]
    pub preference: u8,
    /// Transport type: "tcp" (default) or "ssh".
    #[serde(default)]
    pub transport: TransportType,
    /// SSH username (required when transport is "ssh").
    #[serde(default)]
    pub ssh_username: Option<String>,
    /// Path to SSH private key file (required when transport is "ssh").
    #[serde(default)]
    pub ssh_private_key_file: Option<String>,
    /// Path to OpenSSH known_hosts file. If omitted, host key is accepted without verification.
    #[serde(default)]
    pub ssh_known_hosts_file: Option<String>,
    /// Override cache-provided retry interval (seconds).
    #[serde(default)]
    pub retry_interval: Option<u64>,
    /// Override cache-provided refresh interval (seconds).
    #[serde(default)]
    pub refresh_interval: Option<u64>,
    /// Override cache-provided expire interval (seconds).
    #[serde(default)]
    pub expire_interval: Option<u64>,
}

/// Container for all defined sets used in policy matching (YAML representation)
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct DefinedSetsConfig {
    #[serde(default)]
    pub prefix_sets: Vec<PrefixSetConfig>,
    #[serde(default)]
    pub neighbor_sets: Vec<NeighborSetConfig>,
    #[serde(default)]
    pub as_path_sets: Vec<AsPathSetConfig>,
    #[serde(default)]
    pub community_sets: Vec<CommunitySetConfig>,
    #[serde(default)]
    pub ext_community_sets: Vec<ExtCommunitySetConfig>,
    #[serde(default)]
    pub large_community_sets: Vec<LargeCommunitySetConfig>,
    #[serde(default)]
    pub tunnel_sets: Vec<TunnelSetConfig>,
}

/// Named prefix set with masklength range support (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct PrefixSetConfig {
    pub name: String,
    pub prefixes: Vec<PrefixMatchConfig>,
}

/// Prefix with optional masklength range (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct PrefixMatchConfig {
    /// CIDR prefix like "10.0.0.0/8"
    pub prefix: String,
    /// Optional masklength range: "exact", "21..24", or "10.." for "le 10"
    #[serde(default)]
    pub masklength_range: Option<String>,
}

/// Named neighbor (IP address) set (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct NeighborSetConfig {
    pub name: String,
    pub neighbors: Vec<String>,
}

/// Named AS path set with regex patterns (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct AsPathSetConfig {
    pub name: String,
    pub patterns: Vec<String>,
}

/// Named community set (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CommunitySetConfig {
    pub name: String,
    pub communities: Vec<String>,
}

/// Named extended community set (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ExtCommunitySetConfig {
    pub name: String,
    pub ext_communities: Vec<String>,
}

/// Named large community set (YAML representation)
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct LargeCommunitySetConfig {
    pub name: String,
    pub large_communities: Vec<String>,
}

/// Named set of IP-in-IP tunnels (RFC 9012) for policy and origination.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct TunnelSetConfig {
    pub name: String,
    pub tunnels: Vec<TunnelConfig>,
}

/// One IP-in-IP tunnel of a tunnel-set.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct TunnelConfig {
    pub endpoint: TunnelEndpointConfig,
    #[serde(default)]
    pub colors: Vec<u32>,
    #[serde(default)]
    pub protocols: Vec<TunnelProtocol>,
    #[serde(default)]
    pub ds: Option<u8>,
}

/// Enum wrapper for any defined set config type (used in management API)
#[derive(Debug, Clone, PartialEq)]
pub enum DefinedSetConfig {
    PrefixSet(PrefixSetConfig),
    NeighborSet(NeighborSetConfig),
    AsPathSet(AsPathSetConfig),
    CommunitySet(CommunitySetConfig),
    ExtCommunitySet(ExtCommunitySetConfig),
    LargeCommunitySet(LargeCommunitySetConfig),
}

impl DefinedSetConfig {
    pub fn name(&self) -> &str {
        match self {
            DefinedSetConfig::PrefixSet(c) => &c.name,
            DefinedSetConfig::NeighborSet(c) => &c.name,
            DefinedSetConfig::AsPathSet(c) => &c.name,
            DefinedSetConfig::CommunitySet(c) => &c.name,
            DefinedSetConfig::ExtCommunitySet(c) => &c.name,
            DefinedSetConfig::LargeCommunitySet(c) => &c.name,
        }
    }

    /// The set's block in `service bgp`.
    pub fn block(&self) -> Result<BodyStmt, String> {
        Ok(match self {
            DefinedSetConfig::PrefixSet(set) => BodyStmt::PrefixList(prefix_set_to_block(set)?),
            DefinedSetConfig::NeighborSet(set) => BodyStmt::NeighborSet(NeighborSetBlock {
                name: set.name.clone(),
                items: lines(set.neighbors.iter().cloned()),
            }),
            DefinedSetConfig::AsPathSet(set) => BodyStmt::AsPathSet(AsPathSetBlock {
                name: set.name.clone(),
                items: lines(set.patterns.iter().cloned()),
            }),
            DefinedSetConfig::CommunitySet(set) => BodyStmt::CommunitySet(CommunitySetBlock {
                name: set.name.clone(),
                items: lines(set.communities.iter().cloned()),
            }),
            DefinedSetConfig::ExtCommunitySet(set) => {
                BodyStmt::ExtCommunitySet(ExtCommunitySetBlock {
                    name: set.name.clone(),
                    items: lines(set.ext_communities.iter().cloned()),
                })
            }
            DefinedSetConfig::LargeCommunitySet(set) => {
                BodyStmt::LargeCommunitySet(LargeCommunitySetBlock {
                    name: set.name.clone(),
                    items: lines(set.large_communities.iter().cloned()),
                })
            }
        })
    }
}

/// Named policy definition from YAML config
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct PolicyDefinitionConfig {
    pub name: String,
    pub statements: Vec<StatementConfig>,
}

/// Statement definition from YAML
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct StatementConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub conditions: ConditionsConfig,
    pub actions: ActionsConfig,
}

/// Conditions that must match for a statement to apply
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ConditionsConfig {
    #[serde(default)]
    pub match_prefix_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_neighbor_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_as_path_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_community_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_ext_community_set: Option<MatchSetRefConfig>,
    #[serde(default)]
    pub match_large_community_set: Option<MatchSetRefConfig>,

    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub neighbor: Option<String>,
    #[serde(default)]
    pub has_asn: Option<u32>,
    #[serde(default)]
    pub route_type: Option<String>,
    #[serde(default)]
    pub community: Option<String>,
    #[serde(default)]
    pub rpki_validation: Option<RpkiValidationConfig>,

    #[serde(default)]
    pub afi_safi: Option<String>,

    #[serde(default)]
    pub ls_nlri_type: Option<String>,
    #[serde(default)]
    pub ls_protocol_id: Option<String>,
    #[serde(default)]
    pub ls_instance_id: Option<u64>,
    #[serde(default)]
    pub ls_node_as: Option<u32>,
    #[serde(default)]
    pub ls_node_router_id: Option<String>,

    /// Has a tunnel: the attribute or an Encapsulation extended community.
    #[serde(default)]
    pub match_tunnel_encap: Option<bool>,
    /// `ip-in-ip`.
    #[serde(default)]
    pub match_tunnel_type: Option<String>,
    #[serde(default)]
    pub match_tunnel_color: Option<u32>,
}

/// Reference to a defined set with match option
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct MatchSetRefConfig {
    pub set_name: String,
    #[serde(default = "default_match_option")]
    pub match_option: MatchOptionConfig,
}

fn default_match_option() -> MatchOptionConfig {
    MatchOptionConfig::Any
}

/// Match option for set-based conditions
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchOptionConfig {
    /// At least one element in the set must match
    Any,
    /// All elements in the set must match
    All,
    /// No elements in the set must match (invert)
    Invert,
}

/// RFC 6811: RPKI validation state for policy config
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RpkiValidationConfig {
    Valid,
    Invalid,
    NotFound,
}

/// Actions to apply when conditions match
#[derive(Debug, Clone, PartialEq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ActionsConfig {
    #[serde(default)]
    pub accept: Option<bool>,
    #[serde(default)]
    pub reject: Option<bool>,
    #[serde(default)]
    pub local_pref: Option<u32>,
    #[serde(default)]
    pub med: Option<MedActionConfig>,
    #[serde(default)]
    pub community: Vec<CommunityActionConfig>,
    #[serde(default)]
    pub ext_community: Vec<ExtCommunityActionConfig>,
    #[serde(default)]
    pub large_community: Vec<LargeCommunityActionConfig>,
    #[serde(default)]
    pub set_rpki_state: Option<RpkiValidationConfig>,
    #[serde(default)]
    pub tunnel_encap: Option<TunnelEncapActionConfig>,
}

/// Tunnel Encapsulation action (RFC 9012).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelEncapActionConfig {
    /// Replace the tunnels with those of the named tunnel-set.
    Set(String),
    /// Remove every tunnel.
    Remove,
    /// Remove tunnels of a type: `ip-in-ip`.
    RemoveType(String),
}

/// MED action
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum MedActionConfig {
    /// Simple set: med: 100
    Set(u32),
    /// Remove: med: { remove: true }
    Remove { remove: bool },
}

/// Community action
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CommunityActionConfig {
    /// Operation: "add", "remove", "replace"
    pub operation: String,
    /// Community values to add/remove/replace
    pub communities: Vec<String>,
}

/// Extended Community action
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ExtCommunityActionConfig {
    /// Operation: "add", "remove", "replace"
    pub operation: String,
    /// Extended community values to add/remove/replace
    pub ext_communities: Vec<String>,
}

/// Large Community action
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct LargeCommunityActionConfig {
    /// Operation: "add", "remove", "replace"
    pub operation: String,
    /// Large community values to add/remove/replace (format: "GA:LD1:LD2")
    pub large_communities: Vec<String>,
}

/// BGP-LS operational configuration (RFC 9552).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BgpLsConfig {
    /// Maximum number of LS NLRIs in Loc-RIB. 0 = unlimited.
    #[serde(default)]
    pub max_ls_entries: u32,
    /// RFC 9552 Section 8.2.3: BGP-LS Instance-ID applied to locally originated NLRIs.
    #[serde(default)]
    pub instance_id: u64,
}

/// Telemetry (metric emission) configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TelemetryConfig {
    /// Log-emission format for metrics. None = metrics disabled.
    #[serde(default)]
    pub sink: Option<TelemetrySink>,
    /// Prometheus pull endpoint. None = disabled. Coexists with any sink.
    #[serde(default)]
    pub prometheus: Option<PrometheusConfig>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TelemetrySink {
    Json,
    CloudwatchEmf { namespace: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct PrometheusConfig {
    #[serde(default = "default_prometheus_listen")]
    pub listen: String,
}

pub fn default_prometheus_listen() -> String {
    "127.0.0.1:9273".to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct BgpConfig {
    pub asn: u32,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    pub router_id: Ipv4Addr,
    #[serde(default = "default_hold_time")]
    pub hold_time_secs: u16,
    #[serde(default = "default_connect_retry_time")]
    pub connect_retry_secs: u64,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub bmp_servers: Vec<BmpConfig>,
    /// RPKI cache servers for RTR (RFC 8210).
    #[serde(default)]
    pub rpki_caches: Vec<RpkiCacheConfig>,
    /// BMP sysName (RFC 7854). Defaults to "bgpgg {router_id}".
    #[serde(default)]
    pub sys_name: Option<String>,
    /// BMP sysDescr (RFC 7854). Defaults to "bgpgg version {VERSION}".
    #[serde(default)]
    pub sys_descr: Option<String>,
    /// Log level: "error", "warn", "info" (default), "debug"
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Defined sets for policy matching
    #[serde(default)]
    pub defined_sets: DefinedSetsConfig,
    /// Policy definitions
    #[serde(default)]
    pub policy_definitions: Vec<PolicyDefinitionConfig>,
    /// RFC 4456: Cluster ID for route reflector. Defaults to router_id if not set.
    #[serde(default)]
    pub cluster_id: Option<Ipv4Addr>,
    /// RFC 9494: Server-level LLGR configuration. Peers inherit this unless overridden.
    #[serde(default)]
    pub llgr: Option<LlgrConfig>,
    /// RFC 7313: Max seconds to retain stale routes after BoRR. None = no limit.
    #[serde(default = "default_enhanced_rr_stale_ttl")]
    pub enhanced_rr_stale_ttl: Option<u64>,
    /// BGP-LS operational configuration (RFC 9552).
    #[serde(default)]
    pub bgp_ls: BgpLsConfig,
    /// Routes we originate, with their path attributes.
    #[serde(default)]
    pub originate: Vec<OriginateRoute>,
    /// BGP-LS routes we originate, with their BGP-LS attribute.
    #[serde(default)]
    pub originate_ls: Vec<OriginateLsRoute>,
    /// Metric emission. None = no telemetry.
    #[serde(default)]
    pub telemetry: Option<TelemetryConfig>,
}

fn default_listen_addr() -> String {
    "0.0.0.0:179".to_string()
}

/// RFC 4271 Section 4.2: Hold Time is 0 or at least 3 seconds.
pub const MIN_HOLD_TIME_SECS: u16 = 3;

fn default_hold_time() -> u16 {
    180
}

fn default_connect_retry_time() -> u64 {
    30
}

fn default_log_level() -> String {
    "info".to_string()
}

impl BgpConfig {
    /// A config with defaults for everything but the local ASN and router ID:
    /// listen on 0.0.0.0:179, hold time 180s, no peers.
    pub fn new(asn: u32, router_id: Ipv4Addr) -> Self {
        BgpConfig {
            asn,
            router_id,
            ..Default::default()
        }
    }

    pub fn with_listen_addr(mut self, addr: SocketAddr) -> Self {
        self.listen_addr = addr.to_string();
        self
    }

    pub fn with_hold_time(mut self, secs: u16) -> Self {
        self.hold_time_secs = secs;
        self
    }

    /// Builder-style telemetry setter for single-expression construction.
    pub fn with_telemetry(mut self, telemetry: TelemetryConfig) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    /// RFC 4456: Get effective cluster_id (defaults to router_id)
    pub fn cluster_id(&self) -> Ipv4Addr {
        self.cluster_id.unwrap_or(self.router_id)
    }

    /// Get BMP sysName (RFC 7854). Returns configured value or default.
    pub fn sys_name(&self) -> String {
        self.sys_name
            .clone()
            .unwrap_or_else(|| format!("bgpgg {}", self.router_id))
    }

    /// Get BMP sysDescr (RFC 7854). Returns configured value or default.
    pub fn sys_descr(&self) -> String {
        self.sys_descr
            .clone()
            .unwrap_or_else(|| format!("bgpgg version {}", env!("CARGO_PKG_VERSION")))
    }

    /// Load the `service bgp` block of a rogg.conf file. Other blocks are
    /// not parsed.
    pub fn from_conf_file(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let text = read_service_block(path, "bgp")?.ok_or("missing 'service bgp' block")?;
        Self::from_conf_str(&text)
    }

    /// Append a peer, named after its address if unnamed. Errors if the
    /// address is not a valid IP or if a peer with that name or IP is
    /// already present.
    pub fn insert_peer(&mut self, mut cfg: PeerConfig) -> Result<(), String> {
        cfg.fill_name();
        let peer_ip: IpAddr = cfg
            .addr
            .parse()
            .map_err(|e| format!("peer address '{}' is not a valid IP: {}", cfg.addr, e))?;
        if self.find_peer(peer_ip).is_some() {
            return Err(format!("duplicate peer address '{}'", peer_ip));
        }
        if self.peers.iter().any(|peer| peer.name == cfg.name) {
            return Err(format!("duplicate peer name '{}'", cfg.name));
        }
        self.peers.push(cfg);
        Ok(())
    }

    /// Look up a peer's config by IP. O(N) scan -- peer counts are
    /// small (typically <100, ~1000 for big route reflectors) so this
    /// is cheaper than a HashMap for our use.
    pub fn find_peer(&self, ip: IpAddr) -> Option<&PeerConfig> {
        self.peers.iter().find(|p| p.ip() == Some(ip))
    }

    pub fn find_peer_mut(&mut self, ip: IpAddr) -> Option<&mut PeerConfig> {
        self.peers.iter_mut().find(|p| p.ip() == Some(ip))
    }

    /// Remove a peer by IP. Returns the removed config, or None if absent.
    pub fn remove_peer(&mut self, ip: IpAddr) -> Option<PeerConfig> {
        let pos = self.peers.iter().position(|p| p.ip() == Some(ip))?;
        Some(self.peers.remove(pos))
    }

    /// Validate peers and the BMP, RPKI and Prometheus addresses.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(llgr) = &self.llgr {
            validate_llgr_stale_time(llgr)?;
        }
        if let Some(word) = self.words().find(|word| !is_printable_word(word)) {
            return Err(format!(
                "{:?} can't contain '\"' or control characters",
                word
            ));
        }
        for peer in &self.peers {
            peer.validate()
                .map_err(|e| format!("peer {}: {}", peer.addr, e))?;
        }
        for bmp in &self.bmp_servers {
            bmp.addr
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid BMP server address '{}': {}", bmp.addr, e))?;
        }
        for cache in &self.rpki_caches {
            cache
                .addr
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid RPKI cache address '{}': {}", cache.addr, e))?;
        }
        if let Some(prometheus) = self
            .telemetry
            .as_ref()
            .and_then(|telemetry| telemetry.prometheus.as_ref())
        {
            prometheus.listen.parse::<SocketAddr>().map_err(|e| {
                format!(
                    "invalid prometheus listen address '{}': {}",
                    prometheus.listen, e
                )
            })?;
        }
        Ok(())
    }

    /// Names of peers, policies, statements and defined sets, and AS path
    /// patterns.
    fn words(&self) -> impl Iterator<Item = &String> {
        let sets = &self.defined_sets;
        let policies = &self.policy_definitions;
        self.peers
            .iter()
            .map(|peer| &peer.name)
            .chain(policies.iter().map(|policy| &policy.name))
            .chain(
                policies
                    .iter()
                    .flat_map(|policy| &policy.statements)
                    .filter_map(|statement| statement.name.as_ref()),
            )
            .chain(sets.prefix_sets.iter().map(|set| &set.name))
            .chain(sets.neighbor_sets.iter().map(|set| &set.name))
            .chain(sets.as_path_sets.iter().map(|set| &set.name))
            .chain(sets.community_sets.iter().map(|set| &set.name))
            .chain(sets.ext_community_sets.iter().map(|set| &set.name))
            .chain(sets.large_community_sets.iter().map(|set| &set.name))
            .chain(sets.as_path_sets.iter().flat_map(|set| &set.patterns))
            .chain(sets.tunnel_sets.iter().map(|set| &set.name))
    }

    /// Parse a rogg.conf string into a BgpConfig.
    pub fn from_conf_str(input: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let root = language::parse(input)?;
        let bgp = root.bgp().ok_or("missing 'service bgp' block")?;
        Ok(BgpConfig::from_body(bgp)?)
    }

    /// The config a `service bgp` block describes.
    pub fn from_body(bgp: &BgpServiceBody) -> Result<Self, String> {
        let mut config = BgpConfig::default();
        let mut has_asn = false;
        let mut has_router_id = false;

        for setting in bgp.settings() {
            match setting {
                Setting::Asn(val) => {
                    config.asn = *val;
                    has_asn = true;
                }
                Setting::RouterId(val) => {
                    config.router_id = *val;
                    has_router_id = true;
                }
                Setting::ListenAddr(val) => config.listen_addr = val.clone(),
                Setting::LogLevel(val) => config.log_level = val.clone(),
                Setting::HoldTime(val) => config.hold_time_secs = *val,
                Setting::ConnectRetry(val) => config.connect_retry_secs = *val,
                Setting::ClusterId(val) => config.cluster_id = Some(*val),
                Setting::SysName(val) => config.sys_name = Some(val.clone()),
                Setting::SysDescr(val) => config.sys_descr = Some(val.clone()),
                Setting::EnhancedRrStaleTtl(val) => config.enhanced_rr_stale_ttl = Some(*val),
                Setting::Originate(route) => config.originate.push(route.as_ref().clone()),
                _ => {}
            }
        }

        if let Some(bgp_ls) = bgp.bgp_ls() {
            config.bgp_ls.instance_id = bgp_ls.instance_id().unwrap_or_default();
            config.bgp_ls.max_ls_entries = bgp_ls.max_ls_entries().unwrap_or_default();
        }
        config.originate_ls = bgp.originate_ls().map(OriginateLsBlock::route).collect();

        if let Some(telemetry_block) = bgp.telemetry() {
            config.telemetry = Some(telemetry_config_from_block(telemetry_block));
        }
        config.llgr = bgp.llgr().map(llgr_config);

        if !has_asn {
            return Err("missing required field 'asn'".to_string());
        }
        if !has_router_id {
            return Err("missing required field 'router-id'".to_string());
        }
        if (1..MIN_HOLD_TIME_SECS).contains(&config.hold_time_secs) {
            return Err(format!(
                "hold-time must be 0 or at least {}, got {}",
                MIN_HOLD_TIME_SECS, config.hold_time_secs
            ));
        }
        // RFC 6286 2.2: a zero BGP Identifier is rejected by every peer
        if config.router_id.is_unspecified() {
            return Err("router-id must not be 0.0.0.0".to_string());
        }

        for peer_block in bgp.peers() {
            config.insert_peer(peer_config_from_block(peer_block)?)?;
        }

        for prefix_list_block in bgp.prefix_lists() {
            config
                .defined_sets
                .prefix_sets
                .push(prefix_list_block_to_set(prefix_list_block));
        }
        for block in bgp.neighbor_sets() {
            config
                .defined_sets
                .neighbor_sets
                .push(neighbor_set_block_to_config(block));
        }
        for block in bgp.as_path_sets() {
            config
                .defined_sets
                .as_path_sets
                .push(as_path_set_block_to_config(block));
        }
        for block in bgp.community_sets() {
            config
                .defined_sets
                .community_sets
                .push(community_set_block_to_config(block));
        }
        for block in bgp.ext_community_sets() {
            config
                .defined_sets
                .ext_community_sets
                .push(ext_community_set_block_to_config(block));
        }
        for block in bgp.large_community_sets() {
            config
                .defined_sets
                .large_community_sets
                .push(large_community_set_block_to_config(block));
        }
        for block in bgp.tunnel_sets() {
            config
                .defined_sets
                .tunnel_sets
                .push(tunnel_set_block_to_config(block));
        }

        for policy_block in bgp.policies() {
            config
                .policy_definitions
                .push(policy_block_to_definition(policy_block)?);
        }

        for bmp_block in bgp.bmp_servers() {
            config.bmp_servers.push(bmp_config_from_block(bmp_block));
        }

        for rpki_block in bgp.rpki_caches() {
            config.rpki_caches.push(rpki_config_from_block(rpki_block));
        }

        Ok(config)
    }
}

impl Default for BgpConfig {
    fn default() -> Self {
        BgpConfig {
            asn: 65000,
            listen_addr: "0.0.0.0:179".to_string(),
            router_id: Ipv4Addr::new(1, 1, 1, 1),
            hold_time_secs: default_hold_time(),
            connect_retry_secs: default_connect_retry_time(),
            peers: Vec::new(),
            bmp_servers: Vec::new(),
            rpki_caches: Vec::new(),
            sys_name: None,
            sys_descr: None,
            log_level: default_log_level(),
            defined_sets: DefinedSetsConfig::default(),
            policy_definitions: Vec::new(),
            cluster_id: None,
            llgr: None,
            enhanced_rr_stale_ttl: default_enhanced_rr_stale_ttl(),
            bgp_ls: BgpLsConfig::default(),
            originate: Vec::new(),
            originate_ls: Vec::new(),
            telemetry: None,
        }
    }
}

impl BgpConfig {
    /// This config as `rogg.conf` text.
    pub fn to_conf_str(&self) -> Result<String, String> {
        let root = Root {
            items: vec![
                Item::Stmt(Service::Bgp(self.to_bgp_service_body()?)),
                Item::Newline,
            ],
        };
        Ok(root.to_string())
    }

    /// Convert this BgpConfig back into a language-level `BgpServiceBody` AST.
    /// Settings at their default values are omitted so a parse-then-render
    /// round-trip preserves the source file's explicit-setting set.
    pub fn to_bgp_service_body(&self) -> Result<BgpServiceBody, String> {
        let mut settings = vec![Setting::Asn(self.asn), Setting::RouterId(self.router_id)];
        if self.listen_addr != default_listen_addr() {
            settings.push(Setting::ListenAddr(self.listen_addr.clone()));
        }
        if self.log_level != default_log_level() {
            settings.push(Setting::LogLevel(self.log_level.clone()));
        }
        if self.hold_time_secs != default_hold_time() {
            settings.push(Setting::HoldTime(self.hold_time_secs));
        }
        if self.connect_retry_secs != default_connect_retry_time() {
            settings.push(Setting::ConnectRetry(self.connect_retry_secs));
        }
        if let Some(cid) = self.cluster_id {
            settings.push(Setting::ClusterId(cid));
        }
        if let Some(name) = &self.sys_name {
            settings.push(Setting::SysName(name.clone()));
        }
        if let Some(descr) = &self.sys_descr {
            settings.push(Setting::SysDescr(descr.clone()));
        }
        if let Some(ttl) = self.enhanced_rr_stale_ttl {
            if Some(ttl) != default_enhanced_rr_stale_ttl() {
                settings.push(Setting::EnhancedRrStaleTtl(ttl));
            }
        }
        for route in &self.originate {
            settings.push(Setting::Originate(Box::new(route.clone())));
        }

        let mut blocks: Vec<BodyStmt> = Vec::new();
        blocks.extend(
            self.peers
                .iter()
                .map(|peer| BodyStmt::Peer(peer_block_from_config(peer))),
        );
        blocks.extend(
            self.bmp_servers
                .iter()
                .map(|bmp| BodyStmt::BmpServer(bmp_block_from_config(bmp))),
        );
        blocks.extend(
            self.rpki_caches
                .iter()
                .map(|rpki| BodyStmt::RpkiCache(rpki_block_from_config(rpki))),
        );
        for policy in &self.policy_definitions {
            blocks.push(BodyStmt::Policy(policy_definition_to_block(policy)?));
        }
        let sets = &self.defined_sets;
        let defined_sets = sets
            .prefix_sets
            .iter()
            .cloned()
            .map(DefinedSetConfig::PrefixSet)
            .chain(
                sets.neighbor_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::NeighborSet),
            )
            .chain(
                sets.as_path_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::AsPathSet),
            )
            .chain(
                sets.community_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::CommunitySet),
            )
            .chain(
                sets.ext_community_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::ExtCommunitySet),
            )
            .chain(
                sets.large_community_sets
                    .iter()
                    .cloned()
                    .map(DefinedSetConfig::LargeCommunitySet),
            );
        for set in defined_sets {
            blocks.push(set.block()?);
        }
        blocks.extend(
            sets.tunnel_sets
                .iter()
                .map(|set| BodyStmt::TunnelSet(tunnel_set_to_block(set))),
        );
        let bgp_ls = [
            (self.bgp_ls.instance_id != 0)
                .then_some(BgpLsStmt::InstanceId(self.bgp_ls.instance_id)),
            (self.bgp_ls.max_ls_entries != 0)
                .then_some(BgpLsStmt::MaxLsEntries(self.bgp_ls.max_ls_entries)),
        ];
        if bgp_ls.iter().any(Option::is_some) {
            blocks.push(BodyStmt::BgpLs(BgpLsBlock {
                items: lines(bgp_ls.into_iter().flatten()),
            }));
        }
        blocks.extend(
            self.originate_ls
                .iter()
                .map(|route| BodyStmt::OriginateLs(OriginateLsBlock::from(route))),
        );
        if let Some(telemetry) = &self.telemetry {
            blocks.push(BodyStmt::Telemetry(telemetry_block_from_config(telemetry)));
        }
        if let Some(llgr) = &self.llgr {
            blocks.push(BodyStmt::Llgr(llgr_block(llgr)));
        }

        // Settings first, then each block after a blank line.
        let mut items = lines(settings.into_iter().map(BodyStmt::Setting));
        for block in blocks {
            language::push_block(&mut items, block);
        }
        Ok(BgpServiceBody { items })
    }
}

/// The `peer` block for `peer`.
pub fn peer_block_from_config(peer: &PeerConfig) -> PeerBlock {
    let mut stmts: Vec<PeerStmt> = peer_settings_from_config(peer)
        .into_iter()
        .map(PeerStmt::Setting)
        .collect();
    if let Some(setting) = &peer.max_prefix {
        let (limit, action) = max_prefix_to_lang(setting);
        stmts.push(PeerStmt::MaxPrefix { limit, action });
    }
    if peer.add_path_send != AddPathSend::default() {
        stmts.push(PeerStmt::AddPathSend(add_path_send_to_lang(
            peer.add_path_send,
        )));
    }
    let mut items = lines(stmts);
    if let Some(block) = graceful_restart_block(&peer.graceful_restart) {
        language::push_block(&mut items, PeerStmt::GracefulRestart(block));
    }
    if let Some(llgr) = &peer.llgr {
        language::push_block(&mut items, PeerStmt::Llgr(llgr_block(llgr)));
    }
    for family in families_from_peer_config(peer) {
        language::push_block(&mut items, PeerStmt::Family(family));
    }
    PeerBlock {
        name: peer.name.clone(),
        items,
    }
}

/// The settings of a `peer` block. The name is the block header.
fn peer_settings_from_config(peer: &PeerConfig) -> Vec<Setting> {
    let mut out = vec![Setting::Address(match &peer.interface {
        Some(interface) => format!("{}%{}", peer.addr, interface),
        None => peer.addr.clone(),
    })];
    if let Some(asn) = peer.asn {
        out.push(Setting::RemoteAs(asn));
    }
    if peer.port != default_port() {
        out.push(Setting::Port(peer.port));
    }
    if let Some(md5) = &peer.md5_key_file {
        out.push(Setting::Md5KeyFile(md5.clone()));
    }
    if let Some(ttl) = peer.ttl_min {
        out.push(Setting::TtlMin(ttl));
    }
    if let Some(ip) = peer.local_addr {
        out.push(Setting::LocalAddr(ip));
    }
    if peer.next_hop_self {
        out.push(Setting::NextHopSelf(true));
    }
    if peer.passive_mode {
        out.push(Setting::Passive(true));
    }
    if peer.rr_client {
        out.push(Setting::RrClient(true));
    }
    if peer.rs_client {
        out.push(Setting::RsClient(true));
    }
    if peer.graceful_shutdown {
        out.push(Setting::GracefulShutdown(true));
    }
    if let Some(v) = peer.delay_open_time_secs {
        out.push(Setting::DelayOpenTimeSecs(v));
    }
    if let Some(v) = peer.idle_hold_time_secs {
        if Some(v) != default_idle_hold_time() {
            out.push(Setting::IdleHoldTimeSecs(v));
        }
    }
    if peer.damp_peer_oscillations != default_damp_peer_oscillations() {
        out.push(Setting::DampPeerOscillations(peer.damp_peer_oscillations));
    }
    if peer.allow_automatic_stop != default_allow_automatic_stop() {
        out.push(Setting::AllowAutomaticStop(peer.allow_automatic_stop));
    }
    if peer.send_notification_without_open {
        out.push(Setting::SendNotificationWithoutOpen(true));
    }
    if let Some(v) = peer.min_route_advertisement_interval_secs {
        out.push(Setting::MinRouteAdvertisementIntervalSecs(v));
    }
    if peer.enforce_first_as != default_enforce_first_as() {
        out.push(Setting::EnforceFirstAs(peer.enforce_first_as));
    }
    if peer.send_rpki_community {
        out.push(Setting::SendRpkiCommunity(true));
    }
    if peer.extended_next_hop {
        out.push(Setting::ExtendedNextHop(true));
    }
    if peer.tunnel_encap_accept {
        out.push(Setting::TunnelEncapAccept(true));
    }
    if peer.tunnel_encap_send {
        out.push(Setting::TunnelEncapSend(true));
    }
    if peer.admin_down {
        out.push(Setting::AdminDown(true));
    }
    if peer.add_path_receive {
        out.push(Setting::AddPathReceive(true));
    }
    out
}

/// The `bmp-server` block for `cfg`.
pub fn bmp_block_from_config(cfg: &BmpConfig) -> BmpServerBlock {
    BmpServerBlock {
        addr: cfg.addr.clone(),
        items: lines(cfg.statistics_timeout.map(BmpServerStmt::StatisticsTimeout)),
    }
}

fn telemetry_config_from_block(block: &TelemetryBlock) -> TelemetryConfig {
    let sink = if block.json() {
        Some(TelemetrySink::Json)
    } else {
        block
            .cloudwatch_emf()
            .and_then(CloudwatchEmfBlock::namespace)
            .map(|namespace| TelemetrySink::CloudwatchEmf {
                namespace: namespace.to_string(),
            })
    };
    let prometheus = block.prometheus().map(|prom| PrometheusConfig {
        listen: prom
            .listen()
            .map_or_else(default_prometheus_listen, str::to_string),
    });
    TelemetryConfig { sink, prometheus }
}

fn telemetry_block_from_config(cfg: &TelemetryConfig) -> TelemetryBlock {
    let mut stmts = Vec::new();
    match &cfg.sink {
        Some(TelemetrySink::Json) => stmts.push(TelemetryStmt::Json(JsonBlock::default())),
        Some(TelemetrySink::CloudwatchEmf { namespace }) => {
            stmts.push(TelemetryStmt::CloudwatchEmf(CloudwatchEmfBlock {
                items: lines([CloudwatchEmfStmt::Namespace(namespace.clone())]),
            }))
        }
        None => {}
    }
    if let Some(prom) = &cfg.prometheus {
        // Emit the default listen compactly as `prometheus {}`.
        let listen = (prom.listen != default_prometheus_listen())
            .then(|| PrometheusStmt::Listen(prom.listen.clone()));
        stmts.push(TelemetryStmt::Prometheus(PrometheusBlock {
            items: lines(listen),
        }));
    }
    TelemetryBlock {
        items: lines(stmts),
    }
}

fn bmp_config_from_block(block: &BmpServerBlock) -> BmpConfig {
    BmpConfig {
        addr: block.addr.clone(),
        statistics_timeout: block.statistics_timeout(),
    }
}

/// The `rpki-cache` block for `cfg`, without the scalars at their defaults.
pub fn rpki_block_from_config(cfg: &RpkiCacheConfig) -> RpkiCacheBlock {
    let mut stmts = Vec::new();
    if cfg.preference != 0 {
        stmts.push(RpkiCacheStmt::Preference(cfg.preference));
    }
    if !matches!(cfg.transport, TransportType::Tcp) {
        stmts.push(RpkiCacheStmt::Transport(cfg.transport.clone()));
    }
    if let Some(value) = &cfg.ssh_username {
        stmts.push(RpkiCacheStmt::SshUsername(value.clone()));
    }
    if let Some(value) = &cfg.ssh_private_key_file {
        stmts.push(RpkiCacheStmt::SshPrivateKeyFile(value.clone()));
    }
    if let Some(value) = &cfg.ssh_known_hosts_file {
        stmts.push(RpkiCacheStmt::SshKnownHostsFile(value.clone()));
    }
    if let Some(value) = cfg.retry_interval {
        stmts.push(RpkiCacheStmt::RetryInterval(value));
    }
    if let Some(value) = cfg.refresh_interval {
        stmts.push(RpkiCacheStmt::RefreshInterval(value));
    }
    if let Some(value) = cfg.expire_interval {
        stmts.push(RpkiCacheStmt::ExpireInterval(value));
    }
    RpkiCacheBlock {
        addr: cfg.addr.clone(),
        items: lines(stmts),
    }
}

fn rpki_config_from_block(block: &RpkiCacheBlock) -> RpkiCacheConfig {
    RpkiCacheConfig {
        addr: block.addr.clone(),
        preference: block.preference().unwrap_or(0),
        transport: block.transport().unwrap_or_default(),
        ssh_username: block.ssh_username().map(str::to_string),
        ssh_private_key_file: block.ssh_private_key_file().map(str::to_string),
        ssh_known_hosts_file: block.ssh_known_hosts_file().map(str::to_string),
        retry_interval: block.retry_interval(),
        refresh_interval: block.refresh_interval(),
        expire_interval: block.expire_interval(),
    }
}

/// Parse a peer address, `<ip>` or `<ipv6>%<interface>` (RFC 4007 Section
/// 11). Link-local IPv6 addresses need the interface, other addresses can't
/// have one.
pub fn parse_peer_addr(value: &str) -> Result<(IpAddr, Option<String>), String> {
    let (addr, zone) = match value.split_once('%') {
        Some((addr, zone)) => (addr, Some(zone)),
        None => (value, None),
    };
    let ip = addr
        .parse::<IpAddr>()
        .map_err(|_| format!("invalid peer address '{}'", value))?
        .to_canonical();
    let link_local = matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
    match zone {
        Some("") => Err(format!("empty interface in peer address '{}'", value)),
        Some(_) if !link_local => Err(format!(
            "peer address '{}': only link-local IPv6 addresses take an interface",
            value
        )),
        None if link_local => Err(format!(
            "link-local peer address '{}' needs an interface, e.g. {}%eth0",
            value, value
        )),
        _ => Ok((ip, zone.map(String::from))),
    }
}

/// Build a PeerConfig from a typed PeerBlock. Family blocks become per-(afi,
/// safi) entries in `afi_safis`, with `import policy NAME` / `export policy
/// NAME` directives flattened into the matching entry's `import_policy` /
/// `export_policy` lists.
fn peer_config_from_block(peer: &PeerBlock) -> Result<PeerConfig, String> {
    let mut config = PeerConfig {
        name: peer.name.clone(),
        ..PeerConfig::default()
    };
    for setting in peer.settings() {
        match setting {
            Setting::Address(val) => {
                let (ip, interface) =
                    parse_peer_addr(val).map_err(|e| format!("peer '{}': {}", peer.name, e))?;
                config.addr = ip.to_string();
                config.interface = interface;
            }
            Setting::RemoteAs(val) => config.asn = Some(*val),
            Setting::Port(val) => config.port = *val,
            Setting::Md5KeyFile(val) => config.md5_key_file = Some(val.clone()),
            Setting::TtlMin(val) => config.ttl_min = Some(*val),
            Setting::LocalAddr(val) => config.local_addr = Some(*val),
            Setting::NextHopSelf(val) => config.next_hop_self = *val,
            Setting::Passive(val) => config.passive_mode = *val,
            Setting::RrClient(val) => config.rr_client = *val,
            Setting::RsClient(val) => config.rs_client = *val,
            Setting::GracefulShutdown(val) => config.graceful_shutdown = *val,
            Setting::DelayOpenTimeSecs(val) => config.delay_open_time_secs = Some(*val),
            Setting::IdleHoldTimeSecs(val) => config.idle_hold_time_secs = Some(*val),
            Setting::DampPeerOscillations(val) => config.damp_peer_oscillations = *val,
            Setting::AllowAutomaticStop(val) => config.allow_automatic_stop = *val,
            Setting::SendNotificationWithoutOpen(val) => {
                config.send_notification_without_open = *val
            }
            Setting::MinRouteAdvertisementIntervalSecs(val) => {
                config.min_route_advertisement_interval_secs = Some(*val)
            }
            Setting::EnforceFirstAs(val) => config.enforce_first_as = *val,
            Setting::SendRpkiCommunity(val) => config.send_rpki_community = *val,
            Setting::ExtendedNextHop(val) => config.extended_next_hop = *val,
            Setting::TunnelEncapAccept(val) => config.tunnel_encap_accept = *val,
            Setting::TunnelEncapSend(val) => config.tunnel_encap_send = *val,
            Setting::AdminDown(val) => config.admin_down = *val,
            Setting::AddPathReceive(val) => config.add_path_receive = *val,
            _ => {}
        }
    }
    if let Some((limit, action)) = peer.max_prefix() {
        config.max_prefix = Some(max_prefix_from_lang(limit, action));
    }
    if let Some(mode) = peer.add_path_send() {
        config.add_path_send = add_path_send_from_lang(mode);
    }
    if let Some(block) = peer.graceful_restart() {
        config.graceful_restart = graceful_restart_config(block);
    }
    config.llgr = peer.llgr().map(llgr_config);

    for family in peer.families() {
        let entry = afi_safi_entry_mut(&mut config.afi_safis, family.afi, family.safi);
        for directive in family.directives() {
            match directive {
                FamilyDirective::ImportPolicy(name) => entry.import_policy.push(name.clone()),
                FamilyDirective::ExportPolicy(name) => entry.export_policy.push(name.clone()),
                FamilyDirective::MaxPrefix { limit, action } => {
                    entry.max_prefix = Some(max_prefix_from_lang(*limit, *action));
                }
                FamilyDirective::AddPathSend(mode) => {
                    entry.add_path_send = Some(add_path_send_from_lang(*mode));
                }
            }
        }
    }

    if config.addr.is_empty() {
        return Err(format!("peer '{}' requires an address", peer.name));
    }
    Ok(config)
}

/// Mutable reference to the `AfiSafiConfig` matching `(afi, safi)`. Inserts
/// a new entry if none exists.
pub fn afi_safi_entry_mut(
    afi_safis: &mut Vec<AfiSafiConfig>,
    afi: Afi,
    safi: Safi,
) -> &mut AfiSafiConfig {
    if let Some(idx) = afi_safis
        .iter()
        .position(|c| c.afi == afi && c.safi == safi)
    {
        return &mut afi_safis[idx];
    }
    afi_safis.push(AfiSafiConfig::new(afi, safi));
    afi_safis.last_mut().unwrap()
}

/// Convert a `PolicyBlock` into a runtime `PolicyDefinitionConfig`.
/// `match <set> -> ACTION` becomes a statement with a `match_prefix_set`
/// condition; `default -> ACTION` becomes a statement with no conditions.
/// Action strings outside `{accept, reject}` are a parse error.
fn policy_block_to_definition(block: &PolicyBlock) -> Result<PolicyDefinitionConfig, String> {
    let mut statements = Vec::new();
    for rule in block.rules() {
        match rule {
            PolicyRule::Match { set_name, action } => {
                statements.push(StatementConfig {
                    name: None,
                    conditions: ConditionsConfig {
                        match_prefix_set: Some(MatchSetRefConfig {
                            set_name: set_name.clone(),
                            match_option: MatchOptionConfig::Any,
                        }),
                        ..Default::default()
                    },
                    actions: action_to_config(action)?,
                });
            }
            PolicyRule::Default { action } => {
                statements.push(StatementConfig {
                    name: None,
                    conditions: ConditionsConfig::default(),
                    actions: action_to_config(action)?,
                });
            }
            PolicyRule::Statement(stmt) => {
                statements.push(statement_block_to_config(stmt)?);
            }
        }
    }
    Ok(PolicyDefinitionConfig {
        name: block.name.clone(),
        statements,
    })
}

fn statement_block_to_config(block: &StatementBlock) -> Result<StatementConfig, String> {
    let mut conditions = ConditionsConfig::default();
    for clause in block.matches() {
        apply_match_clause(&mut conditions, clause)?;
    }
    let mut actions = ActionsConfig::default();
    for clause in block.sets() {
        apply_set_clause(&mut actions, clause);
    }
    match block.disposition() {
        Some(Disposition::Accept) => actions.accept = Some(true),
        Some(Disposition::Reject) => actions.reject = Some(true),
        None => {}
    }
    Ok(StatementConfig {
        name: block.name.clone(),
        conditions,
        actions,
    })
}

fn apply_match_clause(
    conditions: &mut ConditionsConfig,
    clause: &MatchClause,
) -> Result<(), String> {
    match clause {
        MatchClause::PrefixSet(r) => conditions.match_prefix_set = Some(match_set_ref_to_config(r)),
        MatchClause::NeighborSet(r) => {
            conditions.match_neighbor_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::AsPathSet(r) => {
            conditions.match_as_path_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::CommunitySet(r) => {
            conditions.match_community_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::ExtCommunitySet(r) => {
            conditions.match_ext_community_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::LargeCommunitySet(r) => {
            conditions.match_large_community_set = Some(match_set_ref_to_config(r))
        }
        MatchClause::Prefix(s) => conditions.prefix = Some(s.clone()),
        MatchClause::Neighbor(s) => conditions.neighbor = Some(s.clone()),
        MatchClause::HasAsn(v) => conditions.has_asn = Some(*v),
        MatchClause::RouteType(s) => conditions.route_type = Some(s.clone()),
        MatchClause::Community(s) => conditions.community = Some(s.clone()),
        MatchClause::Rpki(v) => conditions.rpki_validation = Some(rpki_kind_to_config(*v)),
        MatchClause::AfiSafi(s) => conditions.afi_safi = Some(s.clone()),
        MatchClause::LsNlriType(s) => conditions.ls_nlri_type = Some(s.clone()),
        MatchClause::LsProtocolId(s) => conditions.ls_protocol_id = Some(s.clone()),
        MatchClause::LsInstanceId(v) => conditions.ls_instance_id = Some(*v),
        MatchClause::LsNodeAs(v) => conditions.ls_node_as = Some(*v),
        MatchClause::LsNodeRouterId(s) => conditions.ls_node_router_id = Some(s.clone()),
        MatchClause::TunnelEncap => conditions.match_tunnel_encap = Some(true),
        MatchClause::TunnelType(s) => conditions.match_tunnel_type = Some(s.clone()),
        MatchClause::TunnelColor(v) => conditions.match_tunnel_color = Some(*v),
    }
    Ok(())
}

fn apply_set_clause(actions: &mut ActionsConfig, clause: &SetClause) {
    match clause {
        SetClause::LocalPref(value) => actions.local_pref = Some(*value),
        SetClause::Med(MedSet::Set(v)) => actions.med = Some(MedActionConfig::Set(*v)),
        SetClause::Med(MedSet::Remove) => {
            actions.med = Some(MedActionConfig::Remove { remove: true })
        }
        SetClause::Community(op) => {
            actions.community.push(CommunityActionConfig {
                operation: community_op_to_str(op.op).to_string(),
                communities: op.values.clone(),
            });
        }
        SetClause::ExtCommunity(op) => {
            actions.ext_community.push(ExtCommunityActionConfig {
                operation: community_op_to_str(op.op).to_string(),
                ext_communities: op.values.clone(),
            });
        }
        SetClause::LargeCommunity(op) => {
            actions.large_community.push(LargeCommunityActionConfig {
                operation: community_op_to_str(op.op).to_string(),
                large_communities: op.values.clone(),
            });
        }
        SetClause::SetRpkiState(v) => actions.set_rpki_state = Some(rpki_kind_to_config(*v)),
        SetClause::TunnelEncap(op) => {
            actions.tunnel_encap = Some(match op {
                TunnelEncapSet::Set(name) => TunnelEncapActionConfig::Set(name.clone()),
                TunnelEncapSet::Remove => TunnelEncapActionConfig::Remove,
                TunnelEncapSet::RemoveType(tunnel_type) => {
                    TunnelEncapActionConfig::RemoveType(tunnel_type.clone())
                }
            })
        }
    }
}

fn match_set_ref_to_config(r: &MatchSetRef) -> MatchSetRefConfig {
    MatchSetRefConfig {
        set_name: r.set_name.clone(),
        match_option: match r.option {
            MatchOptionKind::Any => MatchOptionConfig::Any,
            MatchOptionKind::All => MatchOptionConfig::All,
            MatchOptionKind::Invert => MatchOptionConfig::Invert,
        },
    }
}

fn match_set_ref_from_config(c: &MatchSetRefConfig) -> MatchSetRef {
    MatchSetRef {
        set_name: c.set_name.clone(),
        option: match c.match_option {
            MatchOptionConfig::Any => MatchOptionKind::Any,
            MatchOptionConfig::All => MatchOptionKind::All,
            MatchOptionConfig::Invert => MatchOptionKind::Invert,
        },
    }
}

fn rpki_kind_to_config(v: RpkiValidationKind) -> RpkiValidationConfig {
    match v {
        RpkiValidationKind::Valid => RpkiValidationConfig::Valid,
        RpkiValidationKind::Invalid => RpkiValidationConfig::Invalid,
        RpkiValidationKind::NotFound => RpkiValidationConfig::NotFound,
    }
}

fn rpki_config_to_kind(v: RpkiValidationConfig) -> RpkiValidationKind {
    match v {
        RpkiValidationConfig::Valid => RpkiValidationKind::Valid,
        RpkiValidationConfig::Invalid => RpkiValidationKind::Invalid,
        RpkiValidationConfig::NotFound => RpkiValidationKind::NotFound,
    }
}

fn community_op_to_str(op: CommunityOpKind) -> &'static str {
    match op {
        CommunityOpKind::Add => "add",
        CommunityOpKind::Remove => "remove",
        CommunityOpKind::Replace => "replace",
    }
}

fn community_op_from_str(s: &str) -> Result<CommunityOpKind, String> {
    match s {
        "add" => Ok(CommunityOpKind::Add),
        "remove" => Ok(CommunityOpKind::Remove),
        "replace" => Ok(CommunityOpKind::Replace),
        other => Err(format!("unknown community operation '{}'", other)),
    }
}

/// Convert a runtime `PolicyDefinitionConfig` back into a `PolicyBlock`.
/// Statements that fit the simple shorthand (single `match_prefix_set`
/// with `Any` or no conditions, action exactly `accept` xor `reject`,
/// no transformations, no statement name) emit as `match` / `default`.
/// Anything else emits as a full `statement { ... }` block.
pub fn policy_definition_to_block(def: &PolicyDefinitionConfig) -> Result<PolicyBlock, String> {
    let mut rules = Vec::with_capacity(def.statements.len());
    for stmt in &def.statements {
        if let Some(rule) = shorthand_for(stmt) {
            rules.push(rule);
        } else {
            let block = statement_config_to_block(stmt)
                .map_err(|err| format!("policy '{}': {}", def.name, err))?;
            rules.push(PolicyRule::Statement(block));
        }
    }
    Ok(PolicyBlock {
        name: def.name.clone(),
        items: lines(rules),
    })
}

/// Try to express `stmt` as a `match SET ACTION` or `default ACTION`
/// shorthand. Returns `None` if any statement field falls outside the
/// shorthand subset.
fn shorthand_for(stmt: &StatementConfig) -> Option<PolicyRule> {
    if stmt.name.is_some() {
        return None;
    }
    let conds = &stmt.conditions;
    let has_other_conditions = conds.match_neighbor_set.is_some()
        || conds.match_as_path_set.is_some()
        || conds.match_community_set.is_some()
        || conds.match_ext_community_set.is_some()
        || conds.match_large_community_set.is_some()
        || conds.prefix.is_some()
        || conds.neighbor.is_some()
        || conds.has_asn.is_some()
        || conds.route_type.is_some()
        || conds.community.is_some()
        || conds.rpki_validation.is_some()
        || conds.afi_safi.is_some()
        || conds.ls_nlri_type.is_some()
        || conds.ls_protocol_id.is_some()
        || conds.ls_instance_id.is_some()
        || conds.ls_node_as.is_some()
        || conds.ls_node_router_id.is_some()
        || conds.match_tunnel_encap.is_some()
        || conds.match_tunnel_type.is_some()
        || conds.match_tunnel_color.is_some();
    if has_other_conditions {
        return None;
    }
    let action = config_to_action(&stmt.actions)?;
    match &conds.match_prefix_set {
        Some(set_ref) if set_ref.match_option == MatchOptionConfig::Any => {
            Some(PolicyRule::Match {
                set_name: set_ref.set_name.clone(),
                action,
            })
        }
        Some(_) => None,
        None => Some(PolicyRule::Default { action }),
    }
}

/// Convert a `StatementConfig` to a `StatementBlock`. Action fields that
/// have no grammar (e.g. empty community op string) are dropped via `?`.
fn statement_config_to_block(stmt: &StatementConfig) -> Result<StatementBlock, String> {
    let mut matches = Vec::new();
    let conds = &stmt.conditions;
    if let Some(r) = &conds.match_prefix_set {
        matches.push(MatchClause::PrefixSet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_neighbor_set {
        matches.push(MatchClause::NeighborSet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_as_path_set {
        matches.push(MatchClause::AsPathSet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_community_set {
        matches.push(MatchClause::CommunitySet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_ext_community_set {
        matches.push(MatchClause::ExtCommunitySet(match_set_ref_from_config(r)));
    }
    if let Some(r) = &conds.match_large_community_set {
        matches.push(MatchClause::LargeCommunitySet(match_set_ref_from_config(r)));
    }
    if let Some(s) = &conds.prefix {
        matches.push(MatchClause::Prefix(s.clone()));
    }
    if let Some(s) = &conds.neighbor {
        matches.push(MatchClause::Neighbor(s.clone()));
    }
    if let Some(v) = conds.has_asn {
        matches.push(MatchClause::HasAsn(v));
    }
    if let Some(s) = &conds.route_type {
        matches.push(MatchClause::RouteType(s.clone()));
    }
    if let Some(s) = &conds.community {
        matches.push(MatchClause::Community(s.clone()));
    }
    if let Some(v) = conds.rpki_validation {
        matches.push(MatchClause::Rpki(rpki_config_to_kind(v)));
    }
    if let Some(s) = &conds.afi_safi {
        matches.push(MatchClause::AfiSafi(s.clone()));
    }
    if let Some(s) = &conds.ls_nlri_type {
        matches.push(MatchClause::LsNlriType(s.clone()));
    }
    if let Some(s) = &conds.ls_protocol_id {
        matches.push(MatchClause::LsProtocolId(s.clone()));
    }
    if let Some(v) = conds.ls_instance_id {
        matches.push(MatchClause::LsInstanceId(v));
    }
    if let Some(v) = conds.ls_node_as {
        matches.push(MatchClause::LsNodeAs(v));
    }
    if let Some(s) = &conds.ls_node_router_id {
        matches.push(MatchClause::LsNodeRouterId(s.clone()));
    }
    if conds.match_tunnel_encap == Some(true) {
        matches.push(MatchClause::TunnelEncap);
    }
    if let Some(tunnel_type) = &conds.match_tunnel_type {
        matches.push(MatchClause::TunnelType(tunnel_type.clone()));
    }
    if let Some(color) = conds.match_tunnel_color {
        matches.push(MatchClause::TunnelColor(color));
    }

    let mut sets = Vec::new();
    let acts = &stmt.actions;
    if let Some(value) = acts.local_pref {
        sets.push(SetClause::LocalPref(value));
    }
    if let Some(med) = &acts.med {
        sets.push(SetClause::Med(match med {
            MedActionConfig::Set(v) => MedSet::Set(*v),
            MedActionConfig::Remove { .. } => MedSet::Remove,
        }));
    }
    for c in &acts.community {
        sets.push(SetClause::Community(CommunityOp {
            op: community_op_from_str(&c.operation)?,
            values: c.communities.clone(),
        }));
    }
    for c in &acts.ext_community {
        sets.push(SetClause::ExtCommunity(CommunityOp {
            op: community_op_from_str(&c.operation)?,
            values: c.ext_communities.clone(),
        }));
    }
    for c in &acts.large_community {
        sets.push(SetClause::LargeCommunity(CommunityOp {
            op: community_op_from_str(&c.operation)?,
            values: c.large_communities.clone(),
        }));
    }
    if let Some(v) = acts.set_rpki_state {
        sets.push(SetClause::SetRpkiState(rpki_config_to_kind(v)));
    }
    if let Some(op) = &acts.tunnel_encap {
        sets.push(SetClause::TunnelEncap(match op {
            TunnelEncapActionConfig::Set(name) => TunnelEncapSet::Set(name.clone()),
            TunnelEncapActionConfig::Remove => TunnelEncapSet::Remove,
            TunnelEncapActionConfig::RemoveType(tunnel_type) => {
                TunnelEncapSet::RemoveType(tunnel_type.clone())
            }
        }));
    }

    let disposition = match (acts.accept.unwrap_or(false), acts.reject.unwrap_or(false)) {
        (true, false) => Some(Disposition::Accept),
        (false, true) => Some(Disposition::Reject),
        (false, false) => None,
        (true, true) => return Err("a statement cannot both accept and reject".to_string()),
    };

    let stmts = matches
        .into_iter()
        .map(StatementStmt::Match)
        .chain(sets.into_iter().map(StatementStmt::Set))
        .chain(disposition.map(StatementStmt::Disposition));
    Ok(StatementBlock {
        name: stmt.name.clone(),
        items: lines(stmts),
    })
}

fn action_to_config(action: &str) -> Result<ActionsConfig, String> {
    match action {
        "accept" => Ok(ActionsConfig {
            accept: Some(true),
            ..Default::default()
        }),
        "reject" => Ok(ActionsConfig {
            reject: Some(true),
            ..Default::default()
        }),
        other => Err(format!(
            "policy rule action must be 'accept' or 'reject', got '{}'",
            other
        )),
    }
}

fn config_to_action(actions: &ActionsConfig) -> Option<String> {
    let accept = actions.accept.unwrap_or(false);
    let reject = actions.reject.unwrap_or(false);
    let has_transform = actions.local_pref.is_some()
        || actions.med.is_some()
        || !actions.community.is_empty()
        || !actions.ext_community.is_empty()
        || !actions.large_community.is_empty()
        || actions.set_rpki_state.is_some()
        || actions.tunnel_encap.is_some();
    if has_transform {
        return None;
    }
    match (accept, reject) {
        (true, false) => Some("accept".to_string()),
        (false, true) => Some("reject".to_string()),
        _ => None,
    }
}

/// Convert a `PrefixListBlock` into a runtime `PrefixSetConfig`. The
/// optional `range` on each entry maps to the runtime
/// `masklength_range` string format (`"exact"`, `"X..Y"`, `"..Y"`, `"X.."`).
fn prefix_list_block_to_set(block: &PrefixListBlock) -> PrefixSetConfig {
    PrefixSetConfig {
        name: block.name.clone(),
        prefixes: block
            .prefixes()
            .map(|e| PrefixMatchConfig {
                prefix: e.prefix.clone(),
                masklength_range: e.range.as_ref().map(masklength_range_to_runtime),
            })
            .collect(),
    }
}

fn masklength_range_to_runtime(range: &MasklengthRange) -> String {
    match range {
        MasklengthRange::Exact => "exact".to_string(),
        MasklengthRange::Range { ge, le } => {
            let lhs = ge.map(|v| v.to_string()).unwrap_or_default();
            let rhs = le.map(|v| v.to_string()).unwrap_or_default();
            format!("{}..{}", lhs, rhs)
        }
    }
}

fn runtime_to_masklength_range(s: &str) -> Option<MasklengthRange> {
    if s == "exact" {
        return Some(MasklengthRange::Exact);
    }
    let (min_str, max_str) = s.split_once("..")?;
    let ge = if min_str.is_empty() {
        None
    } else {
        Some(min_str.parse::<u8>().ok()?)
    };
    let le = if max_str.is_empty() {
        None
    } else {
        Some(max_str.parse::<u8>().ok()?)
    };
    if ge.is_none() && le.is_none() {
        None
    } else {
        Some(MasklengthRange::Range { ge, le })
    }
}

fn neighbor_set_block_to_config(block: &NeighborSetBlock) -> NeighborSetConfig {
    NeighborSetConfig {
        name: block.name.clone(),
        neighbors: stmts(&block.items).cloned().collect(),
    }
}

fn as_path_set_block_to_config(block: &AsPathSetBlock) -> AsPathSetConfig {
    AsPathSetConfig {
        name: block.name.clone(),
        patterns: stmts(&block.items).cloned().collect(),
    }
}

fn community_set_block_to_config(block: &CommunitySetBlock) -> CommunitySetConfig {
    CommunitySetConfig {
        name: block.name.clone(),
        communities: stmts(&block.items).cloned().collect(),
    }
}

fn ext_community_set_block_to_config(block: &ExtCommunitySetBlock) -> ExtCommunitySetConfig {
    ExtCommunitySetConfig {
        name: block.name.clone(),
        ext_communities: stmts(&block.items).cloned().collect(),
    }
}

fn large_community_set_block_to_config(block: &LargeCommunitySetBlock) -> LargeCommunitySetConfig {
    LargeCommunitySetConfig {
        name: block.name.clone(),
        large_communities: stmts(&block.items).cloned().collect(),
    }
}

fn tunnel_set_block_to_config(block: &TunnelSetBlock) -> TunnelSetConfig {
    TunnelSetConfig {
        name: block.name.clone(),
        tunnels: block
            .tunnels()
            .filter_map(|tunnel| {
                Some(TunnelConfig {
                    endpoint: tunnel.endpoint()?,
                    colors: tunnel.colors().collect(),
                    protocols: tunnel.protocols().collect(),
                    ds: tunnel.ds(),
                })
            })
            .collect(),
    }
}

fn tunnel_set_to_block(set: &TunnelSetConfig) -> TunnelSetBlock {
    let tunnels = set.tunnels.iter().map(|tunnel| {
        let tunnel_stmts = iter::once(TunnelStmt::Endpoint(tunnel.endpoint))
            .chain(tunnel.colors.iter().copied().map(TunnelStmt::Color))
            .chain(tunnel.protocols.iter().copied().map(TunnelStmt::Protocol))
            .chain(tunnel.ds.map(TunnelStmt::Ds));
        TunnelBlock {
            items: lines(tunnel_stmts),
        }
    });
    TunnelSetBlock {
        name: set.name.clone(),
        items: lines(tunnels),
    }
}

/// The `prefix-list` block for `set`. An entry whose `masklength_range`
/// doesn't parse gets no range.
fn prefix_set_to_block(set: &PrefixSetConfig) -> Result<PrefixListBlock, String> {
    let mut prefixes = Vec::new();
    for entry in &set.prefixes {
        let range = match entry.masklength_range.as_deref() {
            Some(range) => Some(runtime_to_masklength_range(range).ok_or_else(|| {
                format!(
                    "prefix set '{}': invalid masklength range '{}'",
                    set.name, range
                )
            })?),
            None => None,
        };
        prefixes.push(PrefixListEntry {
            prefix: entry.prefix.clone(),
            range,
        });
    }
    Ok(PrefixListBlock {
        name: set.name.clone(),
        items: lines(prefixes),
    })
}

fn max_prefix_to_lang(setting: &MaxPrefixSetting) -> (u32, MaxPrefixActionKind) {
    let action = match setting.action {
        MaxPrefixAction::Terminate => MaxPrefixActionKind::Terminate,
        MaxPrefixAction::Discard => MaxPrefixActionKind::Discard,
    };
    (setting.limit, action)
}

fn max_prefix_from_lang(limit: u32, action: MaxPrefixActionKind) -> MaxPrefixSetting {
    let action = match action {
        MaxPrefixActionKind::Terminate => MaxPrefixAction::Terminate,
        MaxPrefixActionKind::Discard => MaxPrefixAction::Discard,
    };
    MaxPrefixSetting { limit, action }
}

fn add_path_send_to_lang(mode: AddPathSend) -> LangAddPathSendMode {
    match mode {
        AddPathSend::All => LangAddPathSendMode::All,
        AddPathSend::Disabled => LangAddPathSendMode::Disabled,
    }
}

fn add_path_send_from_lang(mode: LangAddPathSendMode) -> AddPathSend {
    match mode {
        LangAddPathSendMode::All => AddPathSend::All,
        LangAddPathSendMode::Disabled => AddPathSend::Disabled,
    }
}

/// The `graceful-restart` block for `cfg`, if it isn't the default.
fn graceful_restart_block(cfg: &GracefulRestartConfig) -> Option<GracefulRestartBlock> {
    let defaults = GracefulRestartConfig::default();
    let mut stmts = Vec::new();
    if cfg.enabled != defaults.enabled {
        stmts.push(GracefulRestartStmt::Enabled(cfg.enabled));
    }
    if cfg.restart_time != defaults.restart_time {
        stmts.push(GracefulRestartStmt::RestartTime(cfg.restart_time));
    }
    (!stmts.is_empty()).then(|| GracefulRestartBlock {
        items: lines(stmts),
    })
}

fn graceful_restart_config(block: &GracefulRestartBlock) -> GracefulRestartConfig {
    let defaults = GracefulRestartConfig::default();
    GracefulRestartConfig {
        enabled: block.enabled().unwrap_or(defaults.enabled),
        restart_time: block.restart_time().unwrap_or(defaults.restart_time),
    }
}

fn llgr_block(cfg: &LlgrConfig) -> LlgrBlock {
    let mut stmts = Vec::new();
    if !cfg.enabled {
        stmts.push(LlgrStmt::Enabled(false));
    }
    if let Some(stale_time) = cfg.stale_time {
        stmts.push(LlgrStmt::StaleTime(stale_time));
    }
    for family in cfg.afi_safis.iter().flatten() {
        stmts.push(LlgrStmt::Family(family.afi, family.safi));
    }
    LlgrBlock {
        items: lines(stmts),
    }
}

fn llgr_config(block: &LlgrBlock) -> LlgrConfig {
    let families: Vec<AfiSafi> = block
        .families()
        .map(|(afi, safi)| AfiSafi::new(afi, safi))
        .collect();
    LlgrConfig {
        enabled: block.enabled().unwrap_or(true),
        stale_time: block.stale_time(),
        afi_safis: (!families.is_empty()).then_some(families),
    }
}

/// The `family` blocks for a peer's `afi_safis` entries.
fn families_from_peer_config(peer: &PeerConfig) -> Vec<FamilyBlock> {
    let mut blocks = Vec::new();
    for entry in &peer.afi_safis {
        let mut directives = Vec::new();
        if let Some(setting) = &entry.max_prefix {
            let (limit, action) = max_prefix_to_lang(setting);
            directives.push(FamilyDirective::MaxPrefix { limit, action });
        }
        if let Some(mode) = entry.add_path_send {
            directives.push(FamilyDirective::AddPathSend(add_path_send_to_lang(mode)));
        }
        for name in &entry.import_policy {
            directives.push(FamilyDirective::ImportPolicy(name.clone()));
        }
        for name in &entry.export_policy {
            directives.push(FamilyDirective::ExportPolicy(name.clone()));
        }
        blocks.push(FamilyBlock {
            afi: entry.afi,
            safi: entry.safi,
            items: lines(directives),
        });
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::language_bgp::{AsSegment, AsSegmentType, RouteOrigin};
    use std::env;
    use std::fs::{self, File};
    use std::io::Write;

    #[test]
    fn test_needs_session_reset() {
        fn ipv4_export(policy: &str) -> AfiSafiConfig {
            let mut family = AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast);
            family.export_policy = vec![policy.to_string()];
            family
        }
        struct TestCase {
            desc: &'static str,
            change: fn(&mut PeerConfig),
            reset: bool,
        }
        let cases = [
            TestCase {
                desc: "name",
                change: |peer| peer.name = "edge1".to_string(),
                reset: false,
            },
            TestCase {
                desc: "admin-down",
                change: |peer| peer.admin_down = true,
                reset: false,
            },
            TestCase {
                desc: "graceful shutdown",
                change: |peer| peer.graceful_shutdown = true,
                reset: false,
            },
            TestCase {
                desc: "policy on implicit ipv4 unicast",
                change: |peer| peer.afi_safis = vec![ipv4_export("deny")],
                reset: false,
            },
            TestCase {
                desc: "remote asn",
                change: |peer| peer.asn = Some(65002),
                reset: true,
            },
            TestCase {
                desc: "new family",
                change: |peer| peer.afi_safis = vec![AfiSafiConfig::new(Afi::Ipv6, Safi::Unicast)],
                reset: true,
            },
        ];
        let old = PeerConfig::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 65001);
        for tc in cases {
            let mut new = old.clone();
            (tc.change)(&mut new);
            assert_eq!(old.needs_session_reset(&new), tc.reset, "{}", tc.desc);
        }
    }

    #[test]
    fn test_to_conf_str_round_trip() {
        let input = "\
service bgp {
  asn 4242423930
  router-id 172.23.211.1
  listen-addr [::]:179
  log-level debug
  hold-time 90

  peer upstream {
    addr 10.0.0.1
    remote-as 65000
    passive true
    rr-client true
    add-path-receive true
    max-prefix 1000 action discard
    add-path-send all

    graceful-restart {
      restart-time 90
    }

    llgr {
      stale-time 3600
      family ipv4 unicast
    }

    family ipv4 unicast {}

    family ls link-state {}
  }

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 65001

    graceful-restart {
      enabled false
    }

    llgr {
      enabled false
    }
  }

  bgp-ls {
    instance-id 7
    max-ls-entries 100
  }

  llgr {
    stale-time 600
  }
}
";
        let config = BgpConfig::from_conf_str(input).unwrap();
        let rendered = config.to_conf_str().unwrap();
        assert_eq!(rendered, input);
        assert_eq!(BgpConfig::from_conf_str(&rendered).unwrap(), config);
    }

    #[test]
    fn test_to_conf_str_omits_default_settings() {
        // A file that doesn't mention connect-retry/hold-time/log-level/
        // listen-addr should round-trip identically -- the
        // renderer must not re-add the defaults that fill them in.
        let input = "\
service bgp {
  asn 65000
  router-id 1.1.1.1
}";
        let rendered = BgpConfig::from_conf_str(input)
            .unwrap()
            .to_conf_str()
            .unwrap();
        for hidden in [
            "connect-retry",
            "hold-time",
            "log-level",
            "listen-addr",
            "telemetry",
        ] {
            assert!(
                !rendered.contains(hidden),
                "rendered config should omit `{hidden}` at default value:\n{rendered}"
            );
        }
    }

    #[test]
    fn test_telemetry_from_conf_and_round_trip() {
        let cases = [
            (
                "  telemetry {\n    json {}\n  }\n",
                Some(TelemetrySink::Json),
                None,
            ),
            (
                "  telemetry {\n    cloudwatch-emf {\n      namespace Rogg/Bgpgg\n    }\n  }\n",
                Some(TelemetrySink::CloudwatchEmf {
                    namespace: "Rogg/Bgpgg".to_string(),
                }),
                None,
            ),
            ("  telemetry {\n  }\n", None, None),
            (
                "  telemetry {\n    prometheus {}\n  }\n",
                None,
                Some("127.0.0.1:9273"),
            ),
            (
                "  telemetry {\n    json {}\n    prometheus {\n      listen 0.0.0.0:9111\n    }\n  }\n",
                Some(TelemetrySink::Json),
                Some("0.0.0.0:9111"),
            ),
        ];
        for (block_text, expected_sink, expected_listen) in cases {
            let input = format!(
                "service bgp {{\n  asn 65000\n  router-id 1.1.1.1\n{}}}",
                block_text
            );
            let config = BgpConfig::from_conf_str(&input).unwrap();
            let telemetry = config.telemetry.as_ref().unwrap();
            assert_eq!(telemetry.sink, expected_sink, "input: {}", input);
            assert_eq!(
                telemetry
                    .prometheus
                    .as_ref()
                    .map(|prom| prom.listen.as_str()),
                expected_listen,
                "input: {}",
                input
            );

            let rendered = config.to_conf_str().unwrap();
            let reparsed = BgpConfig::from_conf_str(&rendered)
                .unwrap_or_else(|err| panic!("reparse failed:\n{}\nerror: {}", rendered, err));
            assert_eq!(
                reparsed.telemetry, config.telemetry,
                "rendered: {}",
                rendered
            );
        }
    }

    #[test]
    fn test_optional_settings_round_trip() {
        // Populate every optional scalar setting on BgpConfig and PeerConfig
        // (the ones the basic round-trip test doesn't exercise) and verify
        // they survive to_conf_str -> from_conf_str unchanged.
        let mut config = BgpConfig::new(65001, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(90);
        config.sys_name = Some("test-router".to_string());
        config.sys_descr = Some("test-build".to_string());
        config.enhanced_rr_stale_ttl = Some(120);
        config.bgp_ls.instance_id = 99;
        config
            .insert_peer(PeerConfig {
                addr: "10.0.0.1".to_string(),
                asn: Some(65002),
                delay_open_time_secs: Some(2),
                idle_hold_time_secs: Some(60),
                damp_peer_oscillations: false,
                allow_automatic_stop: false,
                send_notification_without_open: true,
                min_route_advertisement_interval_secs: Some(15),
                enforce_first_as: false,
                send_rpki_community: true,
                extended_next_hop: true,
                tunnel_encap_accept: true,
                tunnel_encap_send: true,
                ..Default::default()
            })
            .unwrap();

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered)
            .unwrap_or_else(|err| panic!("reparse failed:\n{}\nerror: {}", rendered, err));

        assert_eq!(reparsed.sys_name, config.sys_name);
        assert_eq!(reparsed.sys_descr, config.sys_descr);
        assert_eq!(reparsed.enhanced_rr_stale_ttl, config.enhanced_rr_stale_ttl);
        assert_eq!(reparsed.bgp_ls.instance_id, config.bgp_ls.instance_id);

        assert_eq!(reparsed.peers.len(), 1);
        let original = config.peers.first().unwrap();
        let parsed = reparsed.peers.first().unwrap();
        assert_eq!(parsed.delay_open_time_secs, original.delay_open_time_secs);
        assert_eq!(parsed.idle_hold_time_secs, original.idle_hold_time_secs);
        assert_eq!(
            parsed.damp_peer_oscillations,
            original.damp_peer_oscillations
        );
        assert_eq!(parsed.allow_automatic_stop, original.allow_automatic_stop);
        assert_eq!(
            parsed.send_notification_without_open,
            original.send_notification_without_open
        );
        assert_eq!(
            parsed.min_route_advertisement_interval_secs,
            original.min_route_advertisement_interval_secs
        );
        assert_eq!(parsed.enforce_first_as, original.enforce_first_as);
        assert_eq!(parsed.send_rpki_community, original.send_rpki_community);
        assert_eq!(parsed.extended_next_hop, original.extended_next_hop);
        assert_eq!(parsed.tunnel_encap_accept, original.tunnel_encap_accept);
        assert_eq!(parsed.tunnel_encap_send, original.tunnel_encap_send);
    }

    #[test]
    fn test_originate_round_trip() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  originate 10.0.0.0/24 nexthop 192.168.1.1
  originate 2001:db8::/32 nexthop fe80::1
  originate 10.1.0.0/24 nexthop 192.168.1.1 origin egp as-path \"65010 65020 {65030 65040}\" med 50 local-pref 200 atomic-aggregate aggregator 65010:1.1.1.1 community 65000:100,65535:65281 ext-community rt:65000:1 large-community 65000:1:2 originator-id 1.1.1.1 cluster-list 2.2.2.2,3.3.3.3 tunnel-encap edge-tunnels
  originate 2001:db8:1::/48 nexthop 2001:db8::1 link-local fe80::1
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        let full = OriginateRoute {
            prefix: "10.1.0.0/24".to_string(),
            nexthop: "192.168.1.1".to_string(),
            link_local: None,
            origin: RouteOrigin::Egp,
            as_path: vec![
                AsSegment {
                    segment_type: AsSegmentType::Sequence,
                    asns: vec![65010, 65020],
                },
                AsSegment {
                    segment_type: AsSegmentType::Set,
                    asns: vec![65030, 65040],
                },
            ],
            med: Some(50),
            local_pref: Some(200),
            atomic_aggregate: true,
            aggregator: Some((65010, Ipv4Addr::new(1, 1, 1, 1))),
            communities: vec![65000 << 16 | 100, 0xFFFFFF01],
            ext_communities: vec!["rt:65000:1".to_string()],
            large_communities: vec![(65000, 1, 2)],
            originator_id: Some(Ipv4Addr::new(1, 1, 1, 1)),
            cluster_list: vec![Ipv4Addr::new(2, 2, 2, 2), Ipv4Addr::new(3, 3, 3, 3)],
            tunnel_encap: Some("edge-tunnels".to_string()),
        };
        assert_eq!(config.originate[2], full);
        assert_eq!(
            config.originate[3].link_local,
            Some("fe80::1".parse().unwrap())
        );
        let rendered = config.to_conf_str().unwrap();
        for line in input.lines().filter(|line| line.contains("originate")) {
            assert!(rendered.contains(line), "missing {line:?} in {rendered}");
        }
        assert_eq!(
            config.originate[..2],
            vec![
                OriginateRoute {
                    prefix: "10.0.0.0/24".to_string(),
                    nexthop: "192.168.1.1".to_string(),
                    ..Default::default()
                },
                OriginateRoute {
                    prefix: "2001:db8::/32".to_string(),
                    nexthop: "fe80::1".to_string(),
                    ..Default::default()
                },
            ]
        );
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.originate, config.originate);
    }

    #[test]
    fn test_policy_round_trip() {
        // Policies with `match <set> -> ACTION` and `default -> ACTION` rules
        // round-trip through the full conf-text path.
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
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.policy_definitions.len(), 1);
        let policy = &config.policy_definitions[0];
        assert_eq!(policy.name, "mine-only");
        assert_eq!(policy.statements.len(), 2);
        assert_eq!(
            policy.statements[0]
                .conditions
                .match_prefix_set
                .as_ref()
                .map(|m| m.set_name.as_str()),
            Some("my-prefixes")
        );
        assert_eq!(policy.statements[0].actions.accept, Some(true));
        assert!(policy.statements[1].conditions.match_prefix_set.is_none());
        assert_eq!(policy.statements[1].actions.reject, Some(true));

        assert_eq!(config.defined_sets.prefix_sets.len(), 1);
        let set = &config.defined_sets.prefix_sets[0];
        assert_eq!(set.name, "my-prefixes");
        assert_eq!(set.prefixes.len(), 2);
        assert_eq!(set.prefixes[0].prefix, "172.23.211.0/27");
        assert!(set.prefixes[0].masklength_range.is_none());

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.policy_definitions.len(), 1);
        assert_eq!(reparsed.policy_definitions[0].name, policy.name);
        assert_eq!(
            reparsed.policy_definitions[0].statements.len(),
            policy.statements.len()
        );
        assert_eq!(reparsed.defined_sets.prefix_sets.len(), 1);
        assert_eq!(reparsed.defined_sets.prefix_sets[0].name, set.name);
        assert_eq!(
            reparsed.defined_sets.prefix_sets[0].prefixes.len(),
            set.prefixes.len()
        );
    }

    #[test]
    fn test_peer_family_policy_round_trip() {
        // `peer X { family afi safi { import policy A; export policy B } }`
        // populates `peer.afi_safis[(afi,safi)].{import,export}_policy` and
        // round-trips through to_conf_str.
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer 10.0.0.1 {
    addr 10.0.0.1
    remote-as 65002

    family ipv4 unicast {
      import policy in-v4
      export policy out-v4
    }

    family ipv6 unicast {
      export policy out-v6
    }
  }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.peers.len(), 1);
        let peer = config.peers.first().unwrap();
        assert_eq!(
            peer.import_policy_for(Afi::Ipv4, Safi::Unicast),
            ["in-v4".to_string()]
        );
        assert_eq!(
            peer.export_policy_for(Afi::Ipv4, Safi::Unicast),
            ["out-v4".to_string()]
        );
        assert!(peer.import_policy_for(Afi::Ipv6, Safi::Unicast).is_empty());
        assert_eq!(
            peer.export_policy_for(Afi::Ipv6, Safi::Unicast),
            ["out-v6".to_string()]
        );

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        let parsed_peer = reparsed.peers.first().unwrap();
        assert_eq!(
            parsed_peer.import_policy_for(Afi::Ipv4, Safi::Unicast),
            peer.import_policy_for(Afi::Ipv4, Safi::Unicast)
        );
        assert_eq!(
            parsed_peer.export_policy_for(Afi::Ipv4, Safi::Unicast),
            peer.export_policy_for(Afi::Ipv4, Safi::Unicast)
        );
        assert_eq!(
            parsed_peer.export_policy_for(Afi::Ipv6, Safi::Unicast),
            peer.export_policy_for(Afi::Ipv6, Safi::Unicast)
        );
    }

    #[test]
    fn test_defined_set_round_trip() {
        // All five non-prefix defined-set types round-trip end-to-end, names
        // with spaces included.
        let mut config = BgpConfig::new(65001, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(90);
        config.defined_sets.neighbor_sets.push(NeighborSetConfig {
            name: "my peers".to_string(),
            neighbors: vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()],
        });
        config.defined_sets.as_path_sets.push(AsPathSetConfig {
            name: "my ribbons".to_string(),
            patterns: vec!["^65001 65002$".to_string(), "^65003".to_string()],
        });
        config.defined_sets.community_sets.push(CommunitySetConfig {
            name: "my comm".to_string(),
            communities: vec!["65000:100".to_string(), "65000:200".to_string()],
        });
        config
            .defined_sets
            .ext_community_sets
            .push(ExtCommunitySetConfig {
                name: "my ext".to_string(),
                ext_communities: vec!["rt:65000:100".to_string()],
            });
        config
            .defined_sets
            .large_community_sets
            .push(LargeCommunitySetConfig {
                name: "my lc".to_string(),
                large_communities: vec!["65000:1:1".to_string()],
            });
        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.defined_sets, config.defined_sets);
        assert_eq!(
            reparsed.defined_sets.neighbor_sets[0].neighbors,
            vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()]
        );
        assert_eq!(
            reparsed.defined_sets.as_path_sets[0].patterns,
            vec!["^65001 65002$".to_string(), "^65003".to_string()]
        );
        assert_eq!(
            reparsed.defined_sets.community_sets[0].communities,
            vec!["65000:100".to_string(), "65000:200".to_string()]
        );
        assert_eq!(
            reparsed.defined_sets.ext_community_sets[0].ext_communities,
            vec!["rt:65000:100".to_string()]
        );
        assert_eq!(
            reparsed.defined_sets.large_community_sets[0].large_communities,
            vec!["65000:1:1".to_string()]
        );
    }

    #[test]
    fn test_tunnel_encap_round_trip() {
        let text = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  tunnel-set \"edge tunnels\" {
    tunnel ip-in-ip {
      endpoint 10.0.0.10
      color 10
      color 20
      protocol ipv4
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
      set tunnel-encap remove
      accept
    }
    statement {
      match tunnel-type ip-in-ip
      set tunnel-encap remove-type ip-in-ip
      accept
    }
    statement {
      match tunnel-color 10
      set tunnel-encap \"edge tunnels\"
      accept
    }
  }
}
";
        let config = BgpConfig::from_conf_str(text).unwrap();
        assert_eq!(
            config.defined_sets.tunnel_sets,
            vec![TunnelSetConfig {
                name: "edge tunnels".to_string(),
                tunnels: vec![
                    TunnelConfig {
                        endpoint: TunnelEndpointConfig::Addr("10.0.0.10".parse().unwrap()),
                        colors: vec![10, 20],
                        protocols: vec![TunnelProtocol::Ipv4, TunnelProtocol::Ipv6],
                        ds: Some(46),
                    },
                    TunnelConfig {
                        endpoint: TunnelEndpointConfig::NextHop,
                        colors: vec![],
                        protocols: vec![],
                        ds: None,
                    },
                ],
            }]
        );
        let statements = &config.policy_definitions[0].statements;
        assert_eq!(statements[0].conditions.match_tunnel_encap, Some(true));
        assert_eq!(
            statements[0].actions.tunnel_encap,
            Some(TunnelEncapActionConfig::Remove)
        );
        assert_eq!(
            statements[1].conditions.match_tunnel_type,
            Some("ip-in-ip".to_string())
        );
        assert_eq!(
            statements[1].actions.tunnel_encap,
            Some(TunnelEncapActionConfig::RemoveType("ip-in-ip".to_string()))
        );
        assert_eq!(statements[2].conditions.match_tunnel_color, Some(10));
        assert_eq!(
            statements[2].actions.tunnel_encap,
            Some(TunnelEncapActionConfig::Set("edge tunnels".to_string()))
        );

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.defined_sets, config.defined_sets);
        assert_eq!(reparsed.policy_definitions, config.policy_definitions);
    }

    #[test]
    fn test_per_family_max_prefix_round_trip() {
        let mut config = BgpConfig::new(65001, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(90);
        let mut peer = PeerConfig {
            addr: "10.0.0.1".to_string(),
            asn: Some(65002),
            ..Default::default()
        };
        peer.afi_safis.push(AfiSafiConfig {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            max_prefix: Some(MaxPrefixSetting {
                limit: 1000,
                action: MaxPrefixAction::Terminate,
            }),
            add_path_send: Some(AddPathSend::All),
            import_policy: Vec::new(),
            export_policy: Vec::new(),
        });
        peer.afi_safis.push(AfiSafiConfig {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            max_prefix: Some(MaxPrefixSetting {
                limit: 5000,
                action: MaxPrefixAction::Discard,
            }),
            add_path_send: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
        });
        config.insert_peer(peer).unwrap();
        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        let p = reparsed.peers.first().unwrap();
        let v4 = p
            .afi_safis
            .iter()
            .find(|c| c.afi == Afi::Ipv4)
            .expect("v4 family");
        assert_eq!(v4.max_prefix.as_ref().map(|m| m.limit), Some(1000));
        assert!(matches!(
            v4.max_prefix.as_ref().map(|m| m.action),
            Some(MaxPrefixAction::Terminate)
        ));
        assert_eq!(v4.add_path_send, Some(AddPathSend::All));
        let v6 = p
            .afi_safis
            .iter()
            .find(|c| c.afi == Afi::Ipv6)
            .expect("v6 family");
        assert_eq!(v6.max_prefix.as_ref().map(|m| m.limit), Some(5000));
        assert!(matches!(
            v6.max_prefix.as_ref().map(|m| m.action),
            Some(MaxPrefixAction::Discard)
        ));
        assert!(v6.add_path_send.is_none());
    }

    #[test]
    fn test_full_statement_round_trip() {
        // Every ConditionsConfig + ActionsConfig field in one statement.
        let mut config = BgpConfig::new(65001, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(90);
        config.policy_definitions.push(PolicyDefinitionConfig {
            name: "kitchen-sink".to_string(),
            statements: vec![StatementConfig {
                name: Some("st1".to_string()),
                conditions: ConditionsConfig {
                    match_prefix_set: Some(MatchSetRefConfig {
                        set_name: "ps".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    match_neighbor_set: Some(MatchSetRefConfig {
                        set_name: "ns".to_string(),
                        match_option: MatchOptionConfig::All,
                    }),
                    match_as_path_set: Some(MatchSetRefConfig {
                        set_name: "as".to_string(),
                        match_option: MatchOptionConfig::Invert,
                    }),
                    match_community_set: Some(MatchSetRefConfig {
                        set_name: "cs".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    match_ext_community_set: Some(MatchSetRefConfig {
                        set_name: "es".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    match_large_community_set: Some(MatchSetRefConfig {
                        set_name: "ls".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    prefix: Some("10.0.0.0/8".to_string()),
                    neighbor: Some("10.0.0.1".to_string()),
                    has_asn: Some(65000),
                    route_type: Some("internal".to_string()),
                    community: Some("65000:100".to_string()),
                    rpki_validation: Some(RpkiValidationConfig::Valid),
                    afi_safi: Some("ipv4-unicast".to_string()),
                    ls_nlri_type: Some("node".to_string()),
                    ls_protocol_id: Some("ospf-v2".to_string()),
                    ls_instance_id: Some(7),
                    ls_node_as: Some(65001),
                    ls_node_router_id: Some("1.1.1.1".to_string()),
                    match_tunnel_encap: Some(true),
                    match_tunnel_type: Some("ip-in-ip".to_string()),
                    match_tunnel_color: Some(10),
                },
                actions: ActionsConfig {
                    accept: Some(true),
                    reject: None,
                    local_pref: Some(200),
                    med: Some(MedActionConfig::Set(100)),
                    community: vec![
                        CommunityActionConfig {
                            operation: "remove".to_string(),
                            communities: vec!["65000:300".to_string()],
                        },
                        CommunityActionConfig {
                            operation: "add".to_string(),
                            communities: vec!["65000:100".to_string(), "65000:200".to_string()],
                        },
                    ],
                    ext_community: vec![ExtCommunityActionConfig {
                        operation: "remove".to_string(),
                        ext_communities: vec!["rt:65000:100".to_string()],
                    }],
                    large_community: vec![LargeCommunityActionConfig {
                        operation: "replace".to_string(),
                        large_communities: vec!["65000:1:1".to_string()],
                    }],
                    set_rpki_state: Some(RpkiValidationConfig::Invalid),
                    tunnel_encap: Some(TunnelEncapActionConfig::RemoveType("ip-in-ip".to_string())),
                },
            }],
        });

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.policy_definitions.len(), 1);
        let stmt = &reparsed.policy_definitions[0].statements[0];
        // Conditions
        let conds = &stmt.conditions;
        assert_eq!(stmt.name.as_deref(), Some("st1"));
        assert_eq!(
            conds.match_prefix_set.as_ref().map(|c| c.match_option),
            Some(MatchOptionConfig::Any)
        );
        assert_eq!(
            conds.match_neighbor_set.as_ref().map(|c| c.match_option),
            Some(MatchOptionConfig::All)
        );
        assert_eq!(
            conds.match_as_path_set.as_ref().map(|c| c.match_option),
            Some(MatchOptionConfig::Invert)
        );
        assert_eq!(conds.prefix.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(conds.neighbor.as_deref(), Some("10.0.0.1"));
        assert_eq!(conds.has_asn, Some(65000));
        assert_eq!(conds.route_type.as_deref(), Some("internal"));
        assert_eq!(conds.community.as_deref(), Some("65000:100"));
        assert_eq!(conds.rpki_validation, Some(RpkiValidationConfig::Valid));
        assert_eq!(conds.afi_safi.as_deref(), Some("ipv4-unicast"));
        assert_eq!(conds.ls_nlri_type.as_deref(), Some("node"));
        assert_eq!(conds.ls_protocol_id.as_deref(), Some("ospf-v2"));
        assert_eq!(conds.ls_instance_id, Some(7));
        assert_eq!(conds.ls_node_as, Some(65001));
        assert_eq!(conds.ls_node_router_id.as_deref(), Some("1.1.1.1"));
        assert_eq!(conds.match_tunnel_encap, Some(true));
        assert_eq!(conds.match_tunnel_type.as_deref(), Some("ip-in-ip"));
        assert_eq!(conds.match_tunnel_color, Some(10));
        // Actions
        let acts = &stmt.actions;
        assert_eq!(acts.accept, Some(true));
        assert_eq!(acts.local_pref, Some(200));
        assert!(matches!(acts.med, Some(MedActionConfig::Set(100))));
        let ops: Vec<_> = acts
            .community
            .iter()
            .map(|c| c.operation.as_str())
            .collect();
        assert_eq!(ops, ["remove", "add"]);
        assert_eq!(acts.community[1].communities.len(), 2);
        assert_eq!(acts.ext_community[0].operation, "remove");
        assert_eq!(acts.large_community[0].operation, "replace");
        assert_eq!(acts.set_rpki_state, Some(RpkiValidationConfig::Invalid));
        assert_eq!(
            acts.tunnel_encap,
            Some(TunnelEncapActionConfig::RemoveType("ip-in-ip".to_string()))
        );
    }

    #[test]
    fn test_med_remove_round_trip() {
        let mut config = BgpConfig::new(65001, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(90);
        config.policy_definitions.push(PolicyDefinitionConfig {
            name: "p".to_string(),
            statements: vec![StatementConfig {
                name: None,
                conditions: ConditionsConfig::default(),
                actions: ActionsConfig {
                    med: Some(MedActionConfig::Remove { remove: true }),
                    accept: Some(true),
                    ..Default::default()
                },
            }],
        });
        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        let stmt = &reparsed.policy_definitions[0].statements[0];
        assert!(matches!(
            stmt.actions.med,
            Some(MedActionConfig::Remove { remove: true })
        ));
    }

    #[test]
    fn test_rich_policy_emits_statement_block() {
        // A policy whose statement uses a community-set match -- now
        // expressible -- emits as a `statement { ... }` block and
        // round-trips with the full match preserved.
        let mut config = BgpConfig::new(65001, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(90);
        config.policy_definitions.push(PolicyDefinitionConfig {
            name: "rich".to_string(),
            statements: vec![StatementConfig {
                name: None,
                conditions: ConditionsConfig {
                    match_community_set: Some(MatchSetRefConfig {
                        set_name: "my-comms".to_string(),
                        match_option: MatchOptionConfig::Any,
                    }),
                    ..Default::default()
                },
                actions: ActionsConfig {
                    accept: Some(true),
                    ..Default::default()
                },
            }],
        });
        let rendered = config.to_conf_str().unwrap();
        assert!(
            rendered.contains("policy rich"),
            "rich policy not emitted: {}",
            rendered
        );
        assert!(
            rendered.contains("match community-set my-comms"),
            "community-set match not emitted: {}",
            rendered
        );
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.policy_definitions.len(), 1);
        let stmt = &reparsed.policy_definitions[0].statements[0];
        assert_eq!(
            stmt.conditions
                .match_community_set
                .as_ref()
                .map(|c| c.set_name.as_str()),
            Some("my-comms")
        );
        assert_eq!(stmt.actions.accept, Some(true));
    }

    #[test]
    fn test_prefix_masklength_range_round_trip() {
        // Each masklength_range shape (exact / "X..Y" / "X.." / "..Y")
        // round-trips through to_conf_str -> from_conf_str.
        let mut config = BgpConfig::new(65001, Ipv4Addr::new(1, 1, 1, 1))
            .with_listen_addr("127.0.0.1:179".parse().unwrap())
            .with_hold_time(90);
        config.defined_sets.prefix_sets.push(PrefixSetConfig {
            name: "v4".to_string(),
            prefixes: vec![
                PrefixMatchConfig {
                    prefix: "10.0.0.0/8".to_string(),
                    masklength_range: Some("16..24".to_string()),
                },
                PrefixMatchConfig {
                    prefix: "172.16.0.0/12".to_string(),
                    masklength_range: Some("exact".to_string()),
                },
                PrefixMatchConfig {
                    prefix: "192.168.0.0/16".to_string(),
                    masklength_range: Some("..32".to_string()),
                },
                PrefixMatchConfig {
                    prefix: "203.0.113.0/24".to_string(),
                    masklength_range: Some("28..".to_string()),
                },
                PrefixMatchConfig {
                    prefix: "198.51.100.0/24".to_string(),
                    masklength_range: None,
                },
            ],
        });
        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        let set = &reparsed.defined_sets.prefix_sets[0];
        let original = &config.defined_sets.prefix_sets[0];
        assert_eq!(set.prefixes.len(), original.prefixes.len());
        for (got, want) in set.prefixes.iter().zip(original.prefixes.iter()) {
            assert_eq!(got.prefix, want.prefix);
            assert_eq!(got.masklength_range, want.masklength_range);
        }
    }

    #[test]
    fn test_bmp_and_rpki_round_trip() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  bmp-server 127.0.0.1:1790 {
    statistics-timeout 60
  }

  rpki-cache 10.0.0.1:323 {
    preference 2
    transport ssh
    ssh-username rtr-user
    ssh-private-key-file /etc/bgp/rtr.key
    ssh-known-hosts-file /etc/bgp/known_hosts
    retry-interval 60
    refresh-interval 3600
    expire-interval 7200
  }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.bmp_servers.len(), 1);
        assert_eq!(config.bmp_servers[0].addr, "127.0.0.1:1790");
        assert_eq!(config.bmp_servers[0].statistics_timeout, Some(60));

        assert_eq!(config.rpki_caches.len(), 1);
        let cache = &config.rpki_caches[0];
        assert_eq!(cache.addr, "10.0.0.1:323");
        assert_eq!(cache.preference, 2);
        assert!(matches!(cache.transport, TransportType::Ssh));
        assert_eq!(cache.ssh_username.as_deref(), Some("rtr-user"));
        assert_eq!(cache.retry_interval, Some(60));
        assert_eq!(cache.refresh_interval, Some(3600));
        assert_eq!(cache.expire_interval, Some(7200));

        let rendered = config.to_conf_str().unwrap();
        let reparsed = BgpConfig::from_conf_str(&rendered).unwrap();
        assert_eq!(reparsed.bmp_servers.len(), 1);
        assert_eq!(
            reparsed.bmp_servers[0].statistics_timeout,
            config.bmp_servers[0].statistics_timeout
        );
        assert_eq!(reparsed.rpki_caches.len(), 1);
        assert_eq!(reparsed.rpki_caches[0].addr, cache.addr);
        assert_eq!(reparsed.rpki_caches[0].preference, cache.preference);
        assert_eq!(reparsed.rpki_caches[0].ssh_username, cache.ssh_username);
    }

    #[test]
    fn test_config_new() {
        let config = BgpConfig::new(65100, Ipv4Addr::new(192, 168, 1, 1))
            .with_listen_addr("192.168.1.1:179".parse().unwrap());
        assert_eq!(config.asn, 65100);
        assert_eq!(config.listen_addr, "192.168.1.1:179");
        assert_eq!(config.router_id, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(config.hold_time_secs, 180);
    }

    #[test]
    fn test_config_default() {
        let config = BgpConfig::default();
        assert_eq!(config.asn, 65000);
        assert_eq!(config.listen_addr, "0.0.0.0:179");
        assert_eq!(config.router_id, Ipv4Addr::new(1, 1, 1, 1));
    }

    #[test]
    fn test_cluster_id() {
        let mut config = BgpConfig::new(65000, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(config.cluster_id(), Ipv4Addr::new(10, 0, 0, 1));
        config.cluster_id = Some(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(config.cluster_id(), Ipv4Addr::new(1, 2, 3, 4));
    }

    #[test]
    fn test_read_md5_key() {
        let temp_path = env::temp_dir().join("test_bgp_md5.key");
        let mut file = File::create(&temp_path).unwrap();
        writeln!(file, "my-secret-key").unwrap();

        let peer = PeerConfig {
            md5_key_file: Some(temp_path.to_str().unwrap().to_string()),
            ..Default::default()
        };

        let key = peer.read_md5_key().unwrap();
        assert_eq!(key, b"my-secret-key");

        let peer = PeerConfig::default();
        assert!(peer.read_md5_key().is_none());

        fs::remove_file(temp_path).unwrap();
    }

    #[test]
    fn test_read_md5_key_missing_file() {
        let peer = PeerConfig {
            md5_key_file: Some("/nonexistent/path/bgp_md5.key".to_string()),
            ..Default::default()
        };
        assert!(peer.read_md5_key().is_none());
    }

    #[test]
    fn test_rr_and_rs_conflict() {
        let peer = PeerConfig {
            rr_client: true,
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            rs_client: true,
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            rr_client: true,
            rs_client: true,
            ..Default::default()
        };
        let result = peer.validate();
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            "Peer cannot be both rr-client and rs-client"
        );

        let peer = PeerConfig::default();
        assert!(peer.validate().is_ok());
    }

    #[test]
    fn test_validate_local_addr() {
        // (peer address, local address, valid)
        let cases = [
            ("10.0.0.1", "10.0.0.2", true),
            ("2001:db8::1", "2001:db8::2", true),
            ("10.0.0.1", "2001:db8::2", false),
            ("2001:db8::1", "10.0.0.2", false),
        ];
        for (addr, local, valid) in cases {
            let peer = PeerConfig {
                local_addr: Some(local.parse().unwrap()),
                ..PeerConfig::new(addr.parse().unwrap(), 65001)
            };
            assert_eq!(peer.validate().is_ok(), valid, "{addr} {local}");
        }
    }

    #[test]
    fn test_validate_family() {
        // (afi, safi, supported)
        let cases = [
            (Afi::Ipv4, Safi::Unicast, true),
            (Afi::Ipv6, Safi::Unicast, true),
            (Afi::LinkState, Safi::LinkState, true),
            (Afi::LinkState, Safi::LinkStateVpn, true),
            (Afi::Ipv4, Safi::Multicast, false),
            (Afi::Ipv6, Safi::Multicast, false),
            (Afi::Ipv4, Safi::MplsLabel, false),
            (Afi::Ipv6, Safi::LinkState, false),
            (Afi::LinkState, Safi::Unicast, false),
        ];
        for (afi, safi, supported) in cases {
            let peer = PeerConfig {
                afi_safis: vec![AfiSafiConfig::new(afi, safi)],
                ..Default::default()
            };
            assert_eq!(peer.validate().is_ok(), supported, "{afi} {safi}");
        }
    }

    #[test]
    fn test_bgp_config_validate() {
        let base = || BgpConfig::new(65001, Ipv4Addr::new(1, 1, 1, 1));
        let cases: Vec<(&str, BgpConfig, Option<&str>)> = vec![
            ("default", base(), None),
            (
                "bad peer",
                BgpConfig {
                    peers: vec![PeerConfig {
                        addr: "192.0.2.1".to_string(),
                        afi_safis: vec![AfiSafiConfig::new(Afi::Ipv4, Safi::Multicast)],
                        ..Default::default()
                    }],
                    ..base()
                },
                Some("peer 192.0.2.1: unsupported family"),
            ),
            (
                "bad BMP address",
                BgpConfig {
                    bmp_servers: vec![BmpConfig {
                        addr: "nope".to_string(),
                        statistics_timeout: None,
                    }],
                    ..base()
                },
                Some("invalid BMP server address 'nope'"),
            ),
            (
                "bad RPKI address",
                BgpConfig {
                    rpki_caches: vec![RpkiCacheConfig {
                        addr: "nope".to_string(),
                        ..Default::default()
                    }],
                    ..base()
                },
                Some("invalid RPKI cache address 'nope'"),
            ),
            (
                "bad prometheus address",
                BgpConfig {
                    telemetry: Some(TelemetryConfig {
                        sink: None,
                        prometheus: Some(PrometheusConfig {
                            listen: "nope".to_string(),
                        }),
                    }),
                    ..base()
                },
                Some("invalid prometheus listen address 'nope'"),
            ),
            (
                "restart time over 12 bits",
                BgpConfig {
                    peers: vec![PeerConfig {
                        addr: "192.0.2.1".to_string(),
                        graceful_restart: GracefulRestartConfig {
                            enabled: true,
                            restart_time: 4096,
                        },
                        ..Default::default()
                    }],
                    ..base()
                },
                Some("restart_time 4096 exceeds 12-bit maximum"),
            ),
            (
                "stale time over 24 bits",
                BgpConfig {
                    llgr: Some(LlgrConfig {
                        enabled: true,
                        stale_time: Some(0x100_0000),
                        afi_safis: None,
                    }),
                    ..base()
                },
                Some("stale_time 16777216 exceeds 24-bit maximum"),
            ),
        ];
        for (name, config, want_err) in cases {
            match (config.validate(), want_err) {
                (Ok(()), None) => {}
                (Err(err), Some(want)) => assert!(err.contains(want), "{name}: {err}"),
                (got, want) => panic!("{name}: got {got:?}, want {want:?}"),
            }
        }
    }

    #[test]
    fn test_rs_client_rejects_add_path_receive() {
        let peer = PeerConfig {
            rs_client: true,
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            add_path_receive: true,
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            rs_client: true,
            add_path_receive: true,
            ..Default::default()
        };
        let result = peer.validate();
        assert!(result.is_err());
    }

    #[test]
    fn test_llgr_stale_time_validation() {
        let cases = [
            (0, true),
            (3600, true),
            (0xFFFFFF, true),
            (0xFFFFFF + 1, false),
            (u32::MAX, false),
        ];
        for (stale_time, should_ok) in cases {
            let peer = PeerConfig {
                llgr: Some(LlgrConfig {
                    enabled: true,
                    stale_time: Some(stale_time),
                    afi_safis: None,
                }),
                ..Default::default()
            };
            assert_eq!(
                peer.validate().is_ok(),
                should_ok,
                "stale_time={stale_time} expected ok={should_ok}"
            );
        }
    }

    #[test]
    fn test_llgr_requires_graceful_restart() {
        let peer = PeerConfig {
            llgr: Some(LlgrConfig {
                enabled: true,
                stale_time: Some(3600),
                afi_safis: None,
            }),
            ..Default::default()
        };
        assert!(peer.validate().is_ok());

        let peer = PeerConfig {
            graceful_restart: GracefulRestartConfig {
                enabled: false,
                ..Default::default()
            },
            llgr: Some(LlgrConfig {
                enabled: true,
                stale_time: Some(3600),
                afi_safis: None,
            }),
            ..Default::default()
        };
        let result = peer.validate();
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("LLGR requires graceful-restart"));
    }

    #[test]
    fn test_llgr_disabled_skips_gr_check() {
        let peer = PeerConfig {
            graceful_restart: GracefulRestartConfig {
                enabled: false,
                ..Default::default()
            },
            llgr: Some(LlgrConfig {
                enabled: false,
                stale_time: Some(3600),
                afi_safis: None,
            }),
            ..Default::default()
        };
        assert!(peer.validate().is_ok());
    }

    #[test]
    fn test_get_peer_llgr() {
        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);

        assert!(get_peer_llgr(&None, &None).is_none());

        let server = Some(LlgrConfig {
            enabled: true,
            stale_time: Some(3600),
            afi_safis: Some(vec![ipv4_unicast]),
        });
        let merged = get_peer_llgr(&server, &None).expect("should be enabled");
        assert_eq!(merged.stale_time, Some(3600));
        assert_eq!(merged.afi_safis, Some(vec![ipv4_unicast]));

        let peer = Some(LlgrConfig {
            enabled: true,
            stale_time: Some(7200),
            afi_safis: Some(vec![ipv4_unicast]),
        });
        let merged = get_peer_llgr(&server, &peer).expect("should be enabled");
        assert_eq!(merged.stale_time, Some(7200));
        assert_eq!(merged.afi_safis, Some(vec![ipv4_unicast]));

        let peer_disabled = Some(LlgrConfig {
            enabled: false,
            stale_time: None,
            afi_safis: None,
        });
        assert!(get_peer_llgr(&server, &peer_disabled).is_none());
    }

    #[test]
    fn test_effective_max_prefix() {
        let cases = vec![
            (Some(500), Some(1000), Some(500)),
            (None, Some(1000), Some(1000)),
            (Some(500), None, Some(500)),
            (None, None, None),
        ];
        for (family_limit, peer_limit, expected_limit) in cases {
            let config = PeerConfig {
                max_prefix: peer_limit.map(|limit| MaxPrefixSetting {
                    limit,
                    action: MaxPrefixAction::Terminate,
                }),
                afi_safis: vec![AfiSafiConfig {
                    afi: Afi::LinkState,
                    safi: Safi::LinkState,
                    max_prefix: family_limit.map(|limit| MaxPrefixSetting {
                        limit,
                        action: MaxPrefixAction::Terminate,
                    }),
                    add_path_send: None,
                    import_policy: Vec::new(),
                    export_policy: Vec::new(),
                }],
                ..Default::default()
            };
            let ls_family = AfiSafi::new(Afi::LinkState, Safi::LinkState);
            let effective = config.effective_max_prefix(&ls_family);
            assert_eq!(
                effective.map(|s| s.limit),
                expected_limit,
                "family_limit={family_limit:?}, peer_limit={peer_limit:?}"
            );
        }
    }

    #[test]
    fn test_effective_max_prefix_different_families() {
        let config = PeerConfig {
            max_prefix: Some(MaxPrefixSetting {
                limit: 1000,
                action: MaxPrefixAction::Terminate,
            }),
            afi_safis: vec![AfiSafiConfig {
                afi: Afi::LinkState,
                safi: Safi::LinkState,
                max_prefix: Some(MaxPrefixSetting {
                    limit: 5000,
                    action: MaxPrefixAction::Discard,
                }),
                add_path_send: None,
                import_policy: Vec::new(),
                export_policy: Vec::new(),
            }],
            ..Default::default()
        };
        let ls = AfiSafi::new(Afi::LinkState, Safi::LinkState);
        let ls_setting = config.effective_max_prefix(&ls).unwrap();
        assert_eq!(ls_setting.limit, 5000);
        assert!(matches!(ls_setting.action, MaxPrefixAction::Discard));

        let ipv4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let ipv4_setting = config.effective_max_prefix(&ipv4).unwrap();
        assert_eq!(ipv4_setting.limit, 1000);
        assert!(matches!(ipv4_setting.action, MaxPrefixAction::Terminate));
    }

    #[test]
    fn test_afi_safi_list() {
        let config = PeerConfig {
            afi_safis: vec![
                AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
                AfiSafiConfig::new(Afi::Ipv4, Safi::Unicast),
            ],
            ..Default::default()
        };
        let list = config.afi_safi_list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], AfiSafi::new(Afi::LinkState, Safi::LinkState));
        assert_eq!(list[1], AfiSafi::new(Afi::Ipv4, Safi::Unicast));
    }

    #[test]
    fn test_validate_duplicate_afi_safis() {
        let config = PeerConfig {
            afi_safis: vec![
                AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
                AfiSafiConfig::new(Afi::LinkState, Safi::LinkState),
            ],
            ..Default::default()
        };
        let result = config.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("duplicate"));
    }

    #[test]
    fn test_bgp_ls_config_default() {
        let config = BgpConfig::default();
        assert_eq!(config.bgp_ls.max_ls_entries, 0);
    }

    #[test]
    fn test_from_conf_basic() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:179
  log-level debug
  hold-time 90
  connect-retry 10
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.asn, 65001);
        assert_eq!(config.router_id, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(config.listen_addr, "127.0.0.1:179");
        assert_eq!(config.log_level, "debug");
        assert_eq!(config.hold_time_secs, 90);
        assert_eq!(config.connect_retry_secs, 10);
    }

    #[test]
    fn test_from_conf_hold_time_range() {
        // (configured, parsed value or None if rejected)
        let cases = [
            ("0", Some(0)),
            ("1", None),
            ("2", None),
            ("3", Some(3)),
            ("65535", Some(65535)),
            ("65536", None),
        ];
        for (hold_time, expected) in cases {
            let input = format!(
                "service bgp {{\n  asn 65001\n  router-id 1.1.1.1\n  hold-time {hold_time}\n}}"
            );
            let parsed = BgpConfig::from_conf_str(&input)
                .ok()
                .map(|config| config.hold_time_secs);
            assert_eq!(parsed, expected, "hold-time {hold_time}");
        }
    }

    #[test]
    fn test_from_conf_defaults() {
        let input = "\
service bgp {
  asn 65001
  router-id 2.2.2.2
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.asn, 65001);
        assert_eq!(config.router_id, Ipv4Addr::new(2, 2, 2, 2));
        assert_eq!(config.listen_addr, "0.0.0.0:179");
        assert_eq!(config.hold_time_secs, 180);
    }

    #[test]
    fn test_from_conf_with_peers() {
        let input = "\
service bgp {
  asn 4242423930
  router-id 172.23.211.1

  peer peer1 {
    addr fe80::ade0%peer1-us3
    remote-as 4242423914
    md5-key-file /etc/bgp/peer1.key
    next-hop-self true
    port 1179
    ttl-min 254
  }

  peer upstream {
    addr ::ffff:10.0.0.1
    local-addr 10.0.0.2
    remote-as 65000
    passive true
    rr-client true
  }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        assert_eq!(config.asn, 4242423930);
        assert_eq!(config.peers.len(), 2);

        let peer1 = config.find_peer("fe80::ade0".parse().unwrap()).unwrap();
        assert_eq!(peer1.name, "peer1");
        assert_eq!(peer1.addr, "fe80::ade0");
        assert_eq!(peer1.asn, Some(4242423914));
        assert_eq!(peer1.interface.as_deref(), Some("peer1-us3"));
        assert_eq!(peer1.md5_key_file.as_deref(), Some("/etc/bgp/peer1.key"));
        assert!(peer1.next_hop_self);
        assert_eq!(peer1.port, 1179);
        assert_eq!(peer1.ttl_min, Some(254));

        let upstream = config.find_peer("10.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(upstream.name, "upstream");
        assert_eq!(upstream.addr, "10.0.0.1");
        assert_eq!(upstream.local_addr, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(upstream.interface, None);
        assert_eq!(upstream.asn, Some(65000));
        assert!(upstream.passive_mode);
        assert!(upstream.rr_client);
    }

    #[test]
    fn test_from_conf_peer_errors() {
        let cases = [
            (
                "peer p1 { remote-as 65001 }",
                "peer 'p1' requires an address",
            ),
            ("peer p1 { addr bogus }", "invalid peer address 'bogus'"),
            ("peer p1 { addr fe80::1 }", "needs an interface"),
            ("peer p1 { addr fe80::1% }", "empty interface"),
            (
                "peer p1 { addr 10.0.0.1%eth0 }",
                "only link-local IPv6 addresses take an interface",
            ),
            (
                "peer p1 { addr 2001:db8::1%eth0 }",
                "only link-local IPv6 addresses take an interface",
            ),
            (
                "peer p1 { addr 10.0.0.1 }\n  peer p1 { addr 10.0.0.2 }",
                "duplicate peer name 'p1'",
            ),
            (
                "peer p1 { addr 10.0.0.1 }\n  peer p2 { addr 10.0.0.1 }",
                "duplicate peer address '10.0.0.1'",
            ),
        ];
        for (peers, expected) in cases {
            let input = format!(
                "service bgp {{\n  asn 65001\n  router-id 1.1.1.1\n  {}\n}}",
                peers
            );
            let err = BgpConfig::from_conf_str(&input).unwrap_err().to_string();
            assert!(err.contains(expected), "{peers}: got {err:?}");
        }
    }

    #[test]
    fn test_peer_same_session() {
        let peer = PeerConfig::new("10.0.0.1".parse().unwrap(), 65001);
        let renamed = PeerConfig {
            name: "spine1".into(),
            ..peer.clone()
        };
        let other_asn = PeerConfig {
            asn: Some(65002),
            ..peer.clone()
        };
        assert!(peer.same_session(&renamed));
        assert!(!peer.same_session(&other_asn));
    }

    #[test]
    fn test_peer_order_preserved_round_trip() {
        // Operator-written order in rogg.conf must survive parse -> serialize.
        // Listed deliberately out of IP-sort order so we'd notice if the
        // container resorted them.
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1

  peer p5 { addr 10.0.0.5 }
  peer p1 { addr 10.0.0.1 }
  peer p3 { addr 10.0.0.3 }
}";
        let config = BgpConfig::from_conf_str(input).unwrap();
        let order: Vec<&str> = config.peers.iter().map(|p| p.addr.as_str()).collect();
        assert_eq!(order, ["10.0.0.5", "10.0.0.1", "10.0.0.3"]);

        let reparsed = BgpConfig::from_conf_str(&config.to_conf_str().unwrap()).unwrap();
        let reparsed_order: Vec<&str> = reparsed.peers.iter().map(|p| p.addr.as_str()).collect();
        assert_eq!(reparsed_order, order);
    }

    #[test]
    fn test_from_conf_missing_service_bgp() {
        let result = BgpConfig::from_conf_str("");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("service bgp"));
    }

    #[test]
    fn test_from_conf_unknown_service() {
        let input = "service ospf { router-id 1.1.1.1 }";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unknown service"));
    }

    #[test]
    fn test_from_conf_missing_required() {
        let input = "service bgp { router-id 1.1.1.1 }";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("asn"));

        let input = "service bgp { asn 65001 }";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("router-id"));

        let input = "service bgp {\n  asn 65001\n  router-id 0.0.0.0\n}";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("0.0.0.0"));
    }

    #[test]
    fn test_from_conf_rejects_other_services() {
        let input = "\
service bgp {
  asn 65001
  router-id 1.1.1.1
}

service ospf {
  router-id 1.1.1.1
}";
        let result = BgpConfig::from_conf_str(input);
        assert!(result.is_err());
    }

    #[test]
    fn test_afi_try_from() {
        assert_eq!(Afi::try_from(1).unwrap(), Afi::Ipv4);
        assert_eq!(Afi::try_from(2).unwrap(), Afi::Ipv6);
        assert_eq!(Afi::try_from(16388).unwrap(), Afi::LinkState);
        assert!(Afi::try_from(99).is_err());
    }

    #[test]
    fn test_safi_try_from() {
        assert_eq!(Safi::try_from(1).unwrap(), Safi::Unicast);
        assert_eq!(Safi::try_from(2).unwrap(), Safi::Multicast);
        assert_eq!(Safi::try_from(4).unwrap(), Safi::MplsLabel);
        assert_eq!(Safi::try_from(71).unwrap(), Safi::LinkState);
        assert_eq!(Safi::try_from(72).unwrap(), Safi::LinkStateVpn);
        assert!(Safi::try_from(99).is_err());
    }

    #[test]
    fn test_afi_safi_from_raw() {
        let result = AfiSafi::from_raw(Some(1), Some(1));
        assert_eq!(result, Some(AfiSafi::new(Afi::Ipv4, Safi::Unicast)));

        let result = AfiSafi::from_raw(Some(2), None);
        assert_eq!(result, Some(AfiSafi::new(Afi::Ipv6, Safi::Unicast)));

        assert!(AfiSafi::from_raw(None, Some(1)).is_none());
        assert!(AfiSafi::from_raw(Some(99), Some(1)).is_none());
    }

    #[test]
    fn test_afi_safi_display() {
        let afi_safi = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        assert_eq!(format!("{}", afi_safi), "IPv4/Unicast");
    }

    #[test]
    fn test_default_afi_safis() {
        let defaults = default_afi_safis();
        assert_eq!(defaults.len(), 2);
        assert_eq!(defaults[0], AfiSafi::new(Afi::Ipv4, Safi::Unicast));
        assert_eq!(defaults[1], AfiSafi::new(Afi::Ipv6, Safi::Unicast));
    }

    #[test]
    fn test_afi_safi_serde_roundtrip() {
        let cases = vec![
            AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            AfiSafi::new(Afi::Ipv6, Safi::Unicast),
            AfiSafi::new(Afi::LinkState, Safi::LinkState),
        ];
        for afi_safi in cases {
            let json = serde_json::to_string(&afi_safi).unwrap();
            let parsed: AfiSafi = serde_json::from_str(&json).unwrap();
            assert_eq!(afi_safi, parsed);
        }
    }
}
