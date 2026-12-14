// Copyright 2025 bgpgg Authors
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

//! Route propagation logic for BGP UPDATE messages

use crate::bgp::log::{error, info, warn};
use crate::bgp::peer::PeerCapabilities;
use crate::bgp::peer::PeerOp;
use crate::bgp::policy::{AfiSafiPolicies, PolicyResult};
use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::table::rib_loc::{LocRib, RouteDelta};
use crate::bgp::table::{
    split_withdrawals, AdjRibOut, Path, PathAttrs, RouteKey, RoutePath, RouteSource, Withdrawal,
};
use crate::bgp::wire::bgpls_nlri::LsNlri;
use crate::bgp::wire::community;
use crate::bgp::wire::ext_community::{
    from_rpki_state_community, is_encapsulation, is_rpki_state_community, is_transitive,
};
use crate::bgp::wire::msg::{AfiSafiMask, Message, MessageFormat, MAX_MESSAGE_SIZE};
use crate::bgp::wire::msg_update::{AsPathSegment, AsPathSegmentType, UpdateMessage};
use crate::bgp::wire::msg_update_types::{
    NextHopAddr, PathAttribute, NO_ADVERTISE, NO_EXPORT, NO_EXPORT_SUBCONFED,
};
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::net::IpNetwork;

#[cfg(test)]
use crate::bgp::policy::Policy;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::sync::mpsc;

/// A batch of route announcements sharing the same AFI and path attributes.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(PartialEq))]
pub struct AnnouncementBatch {
    pub afi_safi: AfiSafi,
    pub path: Arc<Path>,
    pub keys: Vec<RouteKey>,
}

impl AnnouncementBatch {
    /// Build UPDATEs from this batch, split to fit MAX_MESSAGE_SIZE.
    pub fn to_updates(&self, format: MessageFormat) -> Vec<UpdateMessage> {
        match self.afi_safi.afi {
            Afi::Ipv4 | Afi::Ipv6 => {
                let prefixes: Vec<IpNetwork> = self
                    .keys
                    .iter()
                    .filter_map(|k| match k {
                        RouteKey::Prefix(p) => Some(*p),
                        _ => None,
                    })
                    .collect();
                UpdateMessage::new_announces(&self.path, prefixes, format)
            }
            Afi::LinkState => {
                let ls_nlri: Vec<LsNlri> = self
                    .keys
                    .iter()
                    .filter_map(|k| match k {
                        RouteKey::LinkState(nlri) => Some((**nlri).clone()),
                        _ => None,
                    })
                    .collect();
                UpdateMessage::new_ls_announces(&self.path, ls_nlri, self.afi_safi, format)
            }
        }
    }
}

/// Bundles per-peer parameters needed for route export
pub struct PeerExportContext<'a> {
    pub peer_addr: IpAddr,
    pub peer_tx: &'a mpsc::UnboundedSender<PeerOp>,
    /// Peer session the UPDATEs are for.
    pub session: u64,
    pub local_asn: u32,
    pub peer_asn: u32,
    /// Our addresses for NEXT_HOP, one per family
    pub local_ipv4: Option<Ipv4Addr>,
    pub local_ipv6: Option<Ipv6Addr>,
    /// RFC 2545: local link-local IPv6 for 32-byte next-hop in MP_REACH_NLRI
    pub local_link_local: Option<Ipv6Addr>,
    /// Vec already includes RFC 8212 fallback (eBGP deny-all, iBGP accept-all).
    pub export_policies: &'a AfiSafiPolicies,
    pub rr_client: bool,
    pub rs_client: bool,
    pub cluster_id: Ipv4Addr,
    pub send_format: MessageFormat,
    pub negotiated_afi_safis: &'a HashSet<AfiSafi>,
    pub next_hop_self: bool,
    /// RFC 8326: tag exported routes with GRACEFUL_SHUTDOWN community (65535:0).
    pub graceful_shutdown: bool,
    /// Negotiated capabilities for this peer
    pub capabilities: &'a PeerCapabilities,
    /// RFC 8097: attach RPKI state extended community on export
    pub send_rpki_community: bool,
    /// RFC 9012 Section 11: send the Tunnel Encapsulation attribute and
    /// Encapsulation extended communities.
    pub tunnel_encap_send: bool,
}

impl<'a> PeerExportContext<'a> {
    /// Returns AFI/SAFIs to propagate. Falls back to IPv4/Unicast if no multiprotocol
    /// capabilities were negotiated (RFC 4760).
    fn is_ebgp(&self) -> bool {
        self.local_asn != self.peer_asn
    }

    /// Our address as next hop: the route's family if we have one, else the
    /// other. With extended next hop over an IPv6 session, IPv4 routes use
    /// IPv6 (RFC 8950).
    fn local_next_hop(&self, ipv6_route: bool, ipv6_for_ipv4: bool) -> IpAddr {
        let ipv4 = self.local_ipv4.map(IpAddr::V4);
        let ipv6 = self.local_ipv6.map(IpAddr::V6);
        let (preferred, other) = if ipv6_route || (ipv6_for_ipv4 && self.is_ipv6_session()) {
            (ipv6, ipv4)
        } else {
            (ipv4, ipv6)
        };
        preferred
            .or(other)
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    /// Whether next-hop-self sets NEXT_HOP to the session's local address for
    /// this path.
    /// RFC 4456 Section 10: an RR SHOULD NOT modify NEXT_HOP when it reflects a
    /// route. iBGP-learned routes go to iBGP peers only when reflected (RFC 4271
    /// Section 9.2).
    fn is_ipv6_session(&self) -> bool {
        self.peer_addr.to_canonical().is_ipv6()
    }

    fn is_next_hop_self(&self, path: &Path) -> bool {
        self.next_hop_self && !path.source().is_ibgp()
    }

    fn is_ibgp(&self) -> bool {
        self.local_asn == self.peer_asn
    }

    fn afi_safis(&self) -> Vec<AfiSafi> {
        if self.negotiated_afi_safis.is_empty() {
            vec![AfiSafi::new(Afi::Ipv4, Safi::Unicast)]
        } else {
            self.negotiated_afi_safis.iter().copied().collect()
        }
    }
}

/// Check if a path should be exported to a peer (pre-policy filtering).
fn should_export_to_peer(path: &Path, ctx: &PeerExportContext) -> bool {
    // RFC 4456: iBGP reflection requires at least one RR client
    if ctx.is_ibgp() && path.source().is_ibgp() && !path.source().is_rr_client() && !ctx.rr_client {
        return false;
    }

    // Don't send a path back to the peer it was learned from
    if path.source().peer_ip() == Some(ctx.peer_addr) {
        return false;
    }

    // RFC 1997: NO_ADVERTISE, NO_EXPORT, NO_EXPORT_SUBCONFED
    if should_filter_by_community(path.communities(), ctx.local_asn, ctx.peer_asn) {
        return false;
    }

    // RFC 9494 Section 4.3: LLGR_STALE routes SHOULD NOT be advertised to a peer
    // from which LLGR capability was not received.
    if path.communities().contains(&community::LLGR_STALE) && ctx.capabilities.llgr.is_none() {
        return false;
    }

    true
}

/// Check if a route should be filtered based on well-known communities
/// RFC 1997 Section 3: Well-known communities
fn should_filter_by_community(communities: &[u32], local_asn: u32, peer_asn: u32) -> bool {
    if communities.contains(&NO_ADVERTISE) {
        return true;
    }

    let is_ebgp = local_asn != peer_asn;

    is_ebgp && (communities.contains(&NO_EXPORT) || communities.contains(&NO_EXPORT_SUBCONFED))
}

/// Build AS path for export to a peer
/// RFC 4271 Section 5.1.2:
/// - Local routes to eBGP: [local_asn]
/// - Local routes to iBGP: [] (empty)
/// - Learned routes to eBGP: prepend local_asn to first AS_SEQUENCE (or create new segment)
/// - Learned routes to iBGP: unchanged
///
/// RFC 7947: Route servers preserve AS_PATH unchanged (no local ASN prepending)
///
/// Preserves AS_SET segments during propagation
pub fn build_export_as_path(path: &Path, ctx: &PeerExportContext) -> Vec<AsPathSegment> {
    // RFC 7947: Route servers preserve AS_PATH (no prepending)
    if ctx.rs_client {
        return path.as_path().clone();
    }

    // Truly locally originated routes (empty AS_PATH)
    if matches!(path.source(), RouteSource::Local) && path.as_path().is_empty() {
        if ctx.is_ebgp() {
            // eBGP: AS_PATH = [local_asn]
            vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![ctx.local_asn],
            }]
        } else {
            // iBGP: AS_PATH = [] (empty)
            vec![]
        }
    } else if ctx.is_ebgp() {
        prepend_local_asn(path.as_path(), ctx.local_asn)
    } else {
        // iBGP: preserve AS_PATH unchanged
        path.as_path().clone()
    }
}

/// Prepend local ASN to AS_PATH for eBGP export
/// RFC 4271: Prepend to existing AS_SEQUENCE or create new segment
fn prepend_local_asn(as_path: &[AsPathSegment], local_asn: u32) -> Vec<AsPathSegment> {
    let mut new_segments = Vec::new();

    if let Some(first) = as_path.first() {
        if first.segment_type == AsPathSegmentType::AsSequence {
            // Prepend to existing AS_SEQUENCE
            let mut new_asn_list = vec![local_asn];
            new_asn_list.extend_from_slice(&first.asn_list);
            new_segments.push(AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: new_asn_list,
            });
            new_segments.extend_from_slice(&as_path[1..]);
        } else {
            // First segment is AS_SET, create new AS_SEQUENCE segment
            new_segments.push(AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![local_asn],
            });
            new_segments.extend_from_slice(as_path);
        }
    } else {
        // Empty AS_PATH, create new AS_SEQUENCE
        new_segments.push(AsPathSegment {
            segment_type: AsPathSegmentType::AsSequence,
            asn_list: vec![local_asn],
        });
    }

    new_segments
}

/// Determine LOCAL_PREF to include in UPDATE message
///
/// RFC 4271 Section 5.1.5:
/// - iBGP: LOCAL_PREF SHALL be included
/// - eBGP: LOCAL_PREF MUST NOT be included
///
/// RFC 7947: Route servers follow the same session type rules
pub fn build_export_local_pref(path: &Path, ctx: &PeerExportContext) -> Option<u32> {
    if ctx.local_asn == ctx.peer_asn {
        path.local_pref()
    } else {
        None
    }
}

/// Determine MULTI_EXIT_DISC (MED) to include in UPDATE message
///
/// RFC 4271 Section 5.1.4:
/// - iBGP: MED MAY be propagated to other BGP speakers within the same AS
/// - eBGP: MED MUST NOT be propagated to other neighboring ASes
///
/// RFC 7947: Route servers preserve MED unchanged
pub fn build_export_med(path: &Path, ctx: &PeerExportContext) -> Option<u32> {
    if ctx.rs_client {
        return path.med();
    }

    // iBGP: preserve MED unchanged
    if ctx.is_ibgp() {
        return path.med();
    }

    // eBGP: only send MED if route originated from our AS
    // Check source for local routes (before iBGP propagation changes it to Ibgp)
    if matches!(path.source(), RouteSource::Local) {
        return path.med();
    }

    // eBGP: source may be Ibgp if route transited iBGP, so inspect AS_PATH instead
    match path.as_path().first() {
        None => path.med(), // Empty AS_PATH means local route
        Some(segment) if segment.asn_list.first() != Some(&ctx.local_asn) => None, // External AS
        Some(segment) if segment.segment_type == AsPathSegmentType::AsSet => None, // RFC 4271 9.2.2.2
        Some(_) => path.med(), // Route from our AS
    }
}

/// Build extended communities for export to peer.
/// RFC 4360 Section 6: non-transitive extended communities are not sent to
/// eBGP peers.
/// RFC 7947: route servers preserve all extended communities.
/// RFC 8097: attach the RPKI state extended community toward iBGP peers.
/// RFC 9012 Section 11: Encapsulation communities only to peers we send
/// tunnels to, route server clients included.
pub fn build_export_extended_communities(path: &Path, ctx: &PeerExportContext) -> Vec<u64> {
    let mut communities: Vec<u64> = path
        .extended_communities()
        .iter()
        .filter(|&&extcomm| ctx.rs_client || !ctx.is_ebgp() || is_transitive(extcomm))
        .filter(|&&extcomm| ctx.tunnel_encap_send || !is_encapsulation(extcomm))
        .copied()
        .collect();
    if ctx.send_rpki_community && !ctx.rs_client && !ctx.is_ebgp() {
        communities.retain(|extcomm| !is_rpki_state_community(*extcomm));
        communities.push(from_rpki_state_community(path.rpki_state.to_u8()));
    }
    communities
}

/// Build communities for export to peer.
/// RFC 8326: inject GRACEFUL_SHUTDOWN community when the flag is set on this peer session.
pub fn build_export_communities(path: &Path, ctx: &PeerExportContext) -> Vec<u32> {
    let mut comms = path.attrs.communities.clone();
    if ctx.graceful_shutdown && !comms.contains(&community::GRACEFUL_SHUTDOWN) {
        comms.push(community::GRACEFUL_SHUTDOWN);
    }
    comms
}

/// Build unknown attributes for export to peer.
/// RFC 7947 Section 2.2: Route servers preserve all unknown attributes (transitive and non-transitive).
/// RFC 4271 Section 5: unrecognized non-transitive optional attributes are not passed
/// along, iBGP included.
fn build_export_unknown_attrs(path: &Path, ctx: &PeerExportContext) -> Vec<PathAttribute> {
    if ctx.rs_client {
        return path.attrs.unknown_attrs.clone();
    }

    path.attrs
        .unknown_attrs
        .iter()
        .filter(|attr| attr.is_unknown_transitive())
        .cloned()
        .collect()
}

/// Send withdrawal messages to a peer: IP, LS, and LS-VPN in separate UPDATEs,
/// each split to fit MAX_MESSAGE_SIZE.
fn send_withdrawals(ctx: &PeerExportContext, withdrawn: Vec<Withdrawal>, format: MessageFormat) {
    let count = withdrawn.len();
    let (ip_withdrawn, ls_withdrawn, ls_vpn_withdrawn) = split_withdrawals(&withdrawn);
    let ls = AfiSafi::new(Afi::LinkState, Safi::LinkState);
    let ls_vpn = AfiSafi::new(Afi::LinkState, Safi::LinkStateVpn);

    let updates = UpdateMessage::new_withdraws(ip_withdrawn, format)
        .into_iter()
        .chain(UpdateMessage::new_ls_withdraws(ls_withdrawn, ls, format))
        .chain(UpdateMessage::new_ls_withdraws(
            ls_vpn_withdrawn,
            ls_vpn,
            format,
        ));
    let mut sent = 0;
    for update in updates {
        if let Err(e) = ctx.peer_tx.send(PeerOp::SendUpdate {
            session: ctx.session,
            update: update.serialize(),
        }) {
            error!(peer_addr = %ctx.peer_addr, error = %e, "failed to send withdrawals to peer");
            return;
        }
        sent += 1;
    }
    if sent > 0 {
        info!(count, updates = sent, peer_addr = %ctx.peer_addr, "propagated withdrawals to peer");
    }
}

/// Batching key: AFI/SAFI + path attributes + the path ID sent on the wire.
/// AFI/SAFI ensures different families never share a batch (RFC 4271 Section 6.3).
/// The path ID is None unless ADD-PATH send is on for the family, so paths
/// with the same attributes share UPDATEs (RFC 7911 Section 3).
type BatchingKey = (AfiSafi, Arc<PathAttrs>, Option<u32>);

/// Group announcements by path attributes to enable batching
/// Returns a vector of batches, where each batch contains a path and all prefixes sharing those attributes
pub(crate) fn batch_announcements(
    to_announce: &[RoutePath],
    add_path: &AfiSafiMask,
) -> Vec<AnnouncementBatch> {
    let mut batches: HashMap<BatchingKey, AnnouncementBatch> = HashMap::new();

    for RoutePath { key, path } in to_announce {
        let afi_safi = key.afi_safi();
        let path_id = path.path_id_for(add_path, &afi_safi);
        let batch_key = (afi_safi, Arc::clone(&path.attrs), path_id);
        let batch = batches
            .entry(batch_key)
            .or_insert_with(|| AnnouncementBatch {
                afi_safi,
                path: Arc::clone(path),
                keys: Vec::new(),
            });
        batch.keys.push(key.clone());
    }

    batches.into_values().collect()
}

/// Whether `next_hop` can be advertised with `prefix`. IPv4 routes take an
/// IPv6 next hop only if the peer negotiated it (RFC 8950 Section 4).
fn next_hop_fits_prefix(prefix: &IpNetwork, next_hop: &NextHopAddr, ipv6_for_ipv4: bool) -> bool {
    match (prefix, next_hop) {
        (IpNetwork::V4(_), NextHopAddr::Ipv4(_)) => true,
        (IpNetwork::V4(_), _) => ipv6_for_ipv4,
        (IpNetwork::V6(_), NextHopAddr::Ipv4(_)) => false,
        (IpNetwork::V6(_), _) => true,
    }
}

/// Keep `next_hop` if it fits the prefix. Otherwise filter the route.
fn checked_next_hop(
    prefix: &IpNetwork,
    next_hop: NextHopAddr,
    ipv6_for_ipv4: bool,
) -> Option<NextHopAddr> {
    if next_hop_fits_prefix(prefix, &next_hop, ipv6_for_ipv4) {
        return Some(next_hop);
    }
    warn!(%prefix, %next_hop, "filtering route: next hop not usable for the route's family");
    None
}

/// eBGP: rewrite to the local address. If it doesn't fit the route's family,
/// keep an explicit next hop (e.g. IPv6 route over an IPv4 session).
fn build_ebgp_next_hop(
    path: &Path,
    local_next_hop: IpAddr,
    prefix: &IpNetwork,
    ipv6_for_ipv4: bool,
) -> Option<NextHopAddr> {
    let local = NextHopAddr::from(local_next_hop);
    if next_hop_fits_prefix(prefix, &local, ipv6_for_ipv4) {
        return Some(local);
    }
    if path.next_hop().is_unspecified() {
        warn!(
            %prefix,
            "filtering cross-family route without explicit next hop"
        );
        return None;
    }
    checked_next_hop(prefix, *path.next_hop(), ipv6_for_ipv4)
}

/// Drop the link-local address from a next hop. If no global address is left,
/// use the local address, or filter the route if it is not IPv6.
// TODO: RFC 2545 Section 3 allows keeping the link-local when the peer and
// the global next hop share our subnet.
fn drop_link_local_next_hop(
    next_hop: &NextHopAddr,
    local_next_hop: IpAddr,
    prefix: &IpNetwork,
) -> Option<NextHopAddr> {
    match next_hop {
        NextHopAddr::Ipv6WithLinkLocal(global, _) if !global.is_unspecified() => {
            Some(NextHopAddr::Ipv6(*global))
        }
        NextHopAddr::Ipv6WithLinkLocal(_, _) => link_local_replacement(local_next_hop, prefix),
        NextHopAddr::Ipv6(addr) if addr.is_unicast_link_local() => {
            link_local_replacement(local_next_hop, prefix)
        }
        other => Some(*other),
    }
}

fn link_local_replacement(local_next_hop: IpAddr, prefix: &IpNetwork) -> Option<NextHopAddr> {
    match local_next_hop {
        IpAddr::V6(addr) => Some(NextHopAddr::Ipv6(addr)),
        IpAddr::V4(_) => {
            warn!(%prefix, "filtering route with link-local next hop: no IPv6 local address");
            None
        }
    }
}

/// iBGP: keep the path's next hop. Locally originated routes without one use
/// the local address. Learned routes lose their link-local next hop, which is
/// only valid on the link it was learned on (RFC 2545 Section 3).
fn build_ibgp_next_hop(
    path: &Path,
    local_next_hop: IpAddr,
    prefix: &IpNetwork,
    ipv6_for_ipv4: bool,
) -> Option<NextHopAddr> {
    let next_hop = if path.source().is_local() {
        if path.next_hop().is_unspecified() {
            local_next_hop.into()
        } else {
            *path.next_hop()
        }
    } else {
        drop_link_local_next_hop(path.next_hop(), local_next_hop, prefix)?
    };
    checked_next_hop(prefix, next_hop, ipv6_for_ipv4)
}

/// Build the NEXT_HOP for export to a peer
/// RFC 4271 Section 5.1.3: Rewrite NEXT_HOP to local interface address
/// RFC 2545/4760: Cross-family (e.g., IPv6 route over IPv4 session) must preserve explicit next hop
/// RFC 7947: Route servers preserve NEXT_HOP unchanged
fn build_export_next_hop(
    path: &Path,
    ctx: &PeerExportContext,
    route_key: &RouteKey,
) -> Option<NextHopAddr> {
    // RFC 9552 Section 5.5: next hop usually set to local endpoint by producers.
    // As propagator, follow standard BGP rules: eBGP/next-hop-self rewrite,
    // iBGP/RS preserve (next-hop used for tiebreak per Section 5.5).
    if matches!(route_key, RouteKey::LinkState(_)) {
        if ctx.rs_client {
            return Some(*path.next_hop());
        }
        if ctx.is_ebgp() || ctx.is_next_hop_self(path) {
            return Some(ctx.local_next_hop(ctx.is_ipv6_session(), false).into());
        }
        return Some(*path.next_hop());
    }

    let prefix = match route_key {
        RouteKey::Prefix(p) => p,
        RouteKey::LinkState(_) => return Some(*path.next_hop()),
    };

    let ipv6_for_ipv4 = ctx
        .send_format
        .extended_next_hop
        .contains(&route_key.afi_safi());

    // RFC 7947: Route servers preserve NEXT_HOP unchanged
    if ctx.rs_client {
        return checked_next_hop(prefix, *path.next_hop(), ipv6_for_ipv4);
    }

    let local_next_hop = ctx.local_next_hop(matches!(prefix, IpNetwork::V6(_)), ipv6_for_ipv4);
    let next_hop = if ctx.is_ebgp() {
        build_ebgp_next_hop(path, local_next_hop, prefix, ipv6_for_ipv4)
    } else if ctx.is_next_hop_self(path) {
        checked_next_hop(prefix, local_next_hop.into(), ipv6_for_ipv4)
    } else {
        build_ibgp_next_hop(path, local_next_hop, prefix, ipv6_for_ipv4)
    };

    // RFC 2545: for eBGP IPv6, include link-local in 32-byte next-hop
    match (next_hop, ctx.local_link_local) {
        (Some(NextHopAddr::Ipv6(global)), Some(link_local)) if ctx.is_ebgp() => {
            Some(NextHopAddr::Ipv6WithLinkLocal(global, link_local))
        }
        _ => next_hop,
    }
}

/// Build export attributes from a post-policy path. Returns None if next hop
/// cannot be built (cross-family routes without explicit next hop).
fn build_export_attrs(
    path: &Path,
    ctx: &PeerExportContext,
    route_key: &RouteKey,
) -> Option<Arc<PathAttrs>> {
    // RFC 4456: RR attributes (skip for RS clients)
    let (originator_id, cluster_list) = if ctx.rs_client {
        (None, Vec::new()) // RS doesn't add RR attributes
    } else {
        build_export_rr_attrs(path, ctx, ctx.is_ibgp())
    };

    Some(Arc::new(PathAttrs {
        origin: path.attrs.origin,
        as_path: build_export_as_path(path, ctx),
        next_hop: build_export_next_hop(path, ctx, route_key)?,
        source: path.attrs.source,
        local_pref: build_export_local_pref(path, ctx),
        med: build_export_med(path, ctx),
        atomic_aggregate: path.attrs.atomic_aggregate,
        aggregator: path.attrs.aggregator.clone(),
        communities: build_export_communities(path, ctx),
        extended_communities: build_export_extended_communities(path, ctx),
        large_communities: path.attrs.large_communities.clone(),
        unknown_attrs: build_export_unknown_attrs(path, ctx),
        originator_id,
        cluster_list,
        ls_attr: path.attrs.ls_attr.clone(),
        // RFC 9012 Section 11
        tunnel_encap: path
            .attrs
            .tunnel_encap
            .clone()
            .filter(|_| ctx.tunnel_encap_send),
        partial_attrs: path.attrs.partial_attrs.clone(),
    }))
}

/// Build RR attributes for export (originator_id, cluster_list).
fn build_export_rr_attrs(
    path: &Path,
    ctx: &PeerExportContext,
    is_ibgp: bool,
) -> (Option<Ipv4Addr>, Vec<Ipv4Addr>) {
    // RFC 4456: RR attributes are non-transitive, strip for eBGP.
    // For iBGP: preserve when reflecting or when explicitly set.
    let preserve = is_ibgp && (path.source().is_ibgp() || path.originator_id().is_some());
    if !preserve {
        return (None, Vec::new());
    }

    // RFC 4456: When reflecting, set ORIGINATOR_ID and prepend cluster_id
    if path.source().is_ibgp() {
        let originator_id = path
            .attrs
            .originator_id
            .or_else(|| path.attrs.source.bgp_id());
        let mut cluster_list = path.attrs.cluster_list.clone();
        cluster_list.insert(0, ctx.cluster_id);
        (originator_id, cluster_list)
    } else {
        (path.attrs.originator_id, path.attrs.cluster_list.clone())
    }
}

/// Apply per-prefix export filtering and attribute transformation for a peer.
/// Returns None if the path should be filtered (RR rules, source-peer, community, policy).
fn compute_export_path(
    route_key: &RouteKey,
    path: &Arc<Path>,
    ctx: &PeerExportContext,
) -> Option<Path> {
    if !should_export_to_peer(path, ctx) {
        return None;
    }

    let mut exported = Path::clone(path);
    let policies = ctx
        .export_policies
        .get(&route_key.afi_safi())
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    if !evaluate_export_policy(policies, route_key, &mut exported) {
        return None;
    }

    Some(Path {
        local_path_id: exported.local_path_id,
        remote_path_id: exported.remote_path_id,
        attrs: build_export_attrs(&exported, ctx, route_key)?,
        stale: false,
        rpki_state: RpkiValidation::NotFound,
    })
}

/// Compute filtered and transformed routes for a peer
/// Returns Vec of (prefix, transformed_path) ready to advertise
///
/// RFC 4456 Route Reflector rules for iBGP routes to iBGP peers:
/// - Route from client -> reflect to all (clients + non-clients)
/// - Route from non-client -> reflect to clients only
/// - Sets ORIGINATOR_ID and prepends cluster_id to CLUSTER_LIST when reflecting
pub fn compute_routes_for_peer(
    to_announce: &[RoutePath],
    ctx: &PeerExportContext,
) -> Vec<RoutePath> {
    to_announce
        .iter()
        .filter_map(|RoutePath { key, path }| {
            compute_export_path(key, path, ctx)
                .map(|exported_path| RoutePath::new(key.clone(), exported_path))
        })
        .collect()
}

/// Evaluate export policies. Returns true if accepted.
fn evaluate_export_policy(
    policies: &[Arc<crate::bgp::policy::Policy>],
    route_key: &RouteKey,
    path: &mut Path,
) -> bool {
    for policy in policies {
        match policy.evaluate(route_key, path) {
            PolicyResult::Accept => return true,
            PolicyResult::Reject => return false,
            PolicyResult::Continue => continue,
        }
    }
    false
}

/// UPDATEs encoded from a peer's announcements.
struct EncodedUpdates {
    /// Serialized UPDATEs, ready to send.
    updates: Vec<Vec<u8>>,
    /// Routes not encoded, as (route key, path ID or None without ADD-PATH).
    skipped: HashSet<(RouteKey, Option<u32>)>,
}

impl EncodedUpdates {
    fn skip(&mut self, batch: AnnouncementBatch, add_path: &AfiSafiMask) {
        let path_id = batch.path.path_id_for(add_path, &batch.afi_safi);
        self.skipped
            .extend(batch.keys.into_iter().map(|key| (key, path_id)));
    }
}

/// Whether the batch's next hop can be sent to the peer.
fn next_hop_encodable(batch: &AnnouncementBatch, format: MessageFormat) -> bool {
    match (batch.afi_safi.afi, batch.path.next_hop()) {
        (Afi::Ipv4, NextHopAddr::Ipv4(_)) => true,
        // RFC 8950 Section 4: IPv6 next hop for IPv4 routes, if negotiated
        (Afi::Ipv4, _) => format.extended_next_hop.contains(&batch.afi_safi),
        _ => true,
    }
}

/// Batch announcements by shared path attributes and encode them into UPDATEs
/// of at most MAX_MESSAGE_SIZE. Routes go in `skipped` instead if their
/// attributes are too large for that (RFC 4271 Section 9.2) or their next hop
/// can't be encoded for the peer.
fn encode_announcements(
    ctx: &PeerExportContext,
    routes: &[RoutePath],
    format: MessageFormat,
) -> EncodedUpdates {
    let mut encoded = EncodedUpdates {
        updates: Vec::new(),
        skipped: HashSet::new(),
    };
    for batch in batch_announcements(routes, &format.add_path) {
        if !next_hop_encodable(&batch, format) {
            error!(peer_addr = %ctx.peer_addr, count = batch.keys.len(),
                   next_hop = %batch.path.next_hop(),
                   "IPv6 next hop for IPv4 routes not negotiated, not advertising");
            encoded.skip(batch, &format.add_path);
            continue;
        }
        let updates: Vec<Vec<u8>> = batch
            .to_updates(format)
            .iter()
            .map(UpdateMessage::serialize)
            .collect();
        if updates
            .iter()
            .any(|update| update.len() > MAX_MESSAGE_SIZE as usize)
        {
            error!(peer_addr = %ctx.peer_addr, count = batch.keys.len(),
                   max_size = MAX_MESSAGE_SIZE,
                   "path attributes exceed maximum UPDATE size, not advertising");
            encoded.skip(batch, &format.add_path);
            continue;
        }
        encoded.updates.extend(updates);
    }
    encoded
}

fn send_announcements(ctx: &PeerExportContext, updates: Vec<Vec<u8>>, count: usize) {
    let sent = updates.len();
    for update in updates {
        if let Err(e) = ctx.peer_tx.send(PeerOp::SendUpdate {
            session: ctx.session,
            update,
        }) {
            error!(peer_addr = %ctx.peer_addr, error = %e, "failed to send UPDATE to peer");
            return;
        }
    }
    if sent > 0 {
        info!(count, updates = sent, peer_addr = %ctx.peer_addr, "propagated routes to peer");
    }
}

/// Select paths for export to a peer, applying export policy.
///
/// - ADD-PATH peers: all paths that pass policy
/// - Non-ADD-PATH RS clients: iterate in preference order, return first accepted (RFC 7947 route iteration)
/// - Normal peers: best path only
fn select_paths_for_export(
    route_key: &RouteKey,
    send_add_path: bool,
    loc_rib: &LocRib,
    ctx: &PeerExportContext,
) -> Vec<RoutePath> {
    if send_add_path {
        loc_rib
            .get_all_paths(route_key)
            .iter()
            .filter_map(|path| {
                compute_export_path(route_key, path, ctx)
                    .map(|exported_path| RoutePath::new(route_key.clone(), exported_path))
            })
            .collect()
    } else if ctx.rs_client {
        // RFC 7947 route iteration: try paths in preference order, return first that passes policy.
        for path in loc_rib.get_all_paths(route_key) {
            if let Some(p) = compute_export_path(route_key, &path, ctx) {
                return vec![RoutePath::new(route_key.clone(), p)];
            }
        }
        vec![]
    } else {
        loc_rib
            .get_best_path(route_key)
            .into_iter()
            .filter_map(|path| {
                compute_export_path(route_key, path, ctx)
                    .map(|exported_path| RoutePath::new(route_key.clone(), exported_path))
            })
            .collect()
    }
}

/// Build withdrawal NLRIs for withdrawn paths.
/// ADD-PATH mode: one withdrawal per path_id. Normal mode: one withdrawal if all paths removed.
fn build_withdrawals_for_route(
    route_key: &RouteKey,
    withdrawn_paths: &[Arc<Path>],
    export_paths: &[RoutePath],
    send_add_path: bool,
) -> Vec<Withdrawal> {
    if send_add_path {
        withdrawn_paths
            .iter()
            .filter_map(|path| path.local_path_id.map(|pid| (route_key.clone(), Some(pid))))
            .collect()
    } else if export_paths.is_empty() && !withdrawn_paths.is_empty() {
        vec![(route_key.clone(), None)]
    } else {
        vec![]
    }
}

/// Export paths to a peer and update adj-rib-out.
///
/// For each changed prefix, computes the desired export state and diffs against
/// adj-rib-out. Withdrawals fall out naturally when a prefix has no exportable path
/// (filtered, withdrawn, absent, or too large to send) but exists in adj-rib-out.
/// Announcements are encoded before the diff, so a route that doesn't fit in an
/// UPDATE is handled like a policy reject (RFC 4271 Sections 9.1.3 and 9.2).
///
/// Unified for both ADD-PATH and non-ADD-PATH peers. The only difference is:
/// - Candidate selection: all paths (ADD-PATH) vs best path only
/// - Withdrawal NLRIs: path_id included (ADD-PATH) vs omitted
pub fn propagate_routes_to_peer(
    ctx: &PeerExportContext,
    delta: &RouteDelta,
    loc_rib: &LocRib,
    adj_rib_out: &mut AdjRibOut,
) {
    let add_path = &ctx.send_format.add_path;
    for afi_safi in ctx.afi_safis() {
        let send_add_path = add_path.contains(&afi_safi);
        // ADD-PATH peers need all changed paths to track per-path state.
        // RFC 7947: RS clients without ADD-PATH also need all changes to avoid path hiding.
        let route_keys = if send_add_path || ctx.rs_client {
            &delta.changed
        } else {
            &delta.best_changed
        };

        let selected: Vec<(&RouteKey, Vec<RoutePath>)> = route_keys
            .iter()
            .filter(|route_key| route_key.afi_safi() == afi_safi)
            .map(|route_key| {
                let export_paths = select_paths_for_export(route_key, send_add_path, loc_rib, ctx);
                (route_key, export_paths)
            })
            .collect();
        let announcements: Vec<RoutePath> = selected
            .iter()
            .flat_map(|(_, export_paths)| export_paths.iter().cloned())
            .collect();
        let encoded = encode_announcements(ctx, &announcements, ctx.send_format);

        let mut withdrawals: Vec<Withdrawal> = Vec::new();
        for (route_key, mut export_paths) in selected {
            if !encoded.skipped.is_empty() {
                export_paths.retain(|route| {
                    let path_id = route.path.path_id_for(add_path, &afi_safi);
                    !encoded.skipped.contains(&(route.key.clone(), path_id))
                });
            }
            let withdrawn_paths = adj_rib_out.withdrawn_paths(route_key, &export_paths);

            withdrawals.extend(build_withdrawals_for_route(
                route_key,
                &withdrawn_paths,
                &export_paths,
                send_add_path,
            ));

            for path in &withdrawn_paths {
                if let Some(pid) = path.local_path_id {
                    adj_rib_out.remove_path(route_key, Some(pid));
                }
            }
            for RoutePath { key, path } in export_paths {
                adj_rib_out.insert_path(key, path);
            }
        }

        send_withdrawals(ctx, withdrawals, ctx.send_format);
        let count = announcements.len() - encoded.skipped.len();
        send_announcements(ctx, encoded.updates, count);
    }
}

#[cfg(test)]
mod tests {
    use super::super::PendingRoute;
    use super::*;
    use crate::bgp::policy::statement::{Action, Condition};
    use crate::bgp::policy::Statement;
    use crate::bgp::table::{PathAttrs, Rib, RouteKey, RoutePath, RouteSource};
    use crate::bgp::wire::ext_community::{
        from_encapsulation, from_two_octet_as, SUBTYPE_ROUTE_TARGET,
    };
    use crate::bgp::wire::msg_update::{attr_flags, Origin, PathAttrFlag, PathAttrValue};
    use crate::bgp::wire::multiprotocol::Safi;
    use crate::bgp::wire::tunnel_encap::TunnelEncap;
    use crate::net::{IpNetwork, Ipv4Net};

    fn test_ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    fn test_bgp_id(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(1, 1, 1, last)
    }

    fn make_path(source: RouteSource, as_path: Vec<AsPathSegment>, next_hop: NextHopAddr) -> Path {
        Path {
            local_path_id: None,
            remote_path_id: None,
            stale: false,
            rpki_state: RpkiValidation::NotFound,
            attrs: Arc::new(PathAttrs {
                origin: Origin::IGP,
                as_path,
                next_hop,
                source,
                local_pref: Some(100),
                med: None,
                atomic_aggregate: false,
                aggregator: None,
                communities: vec![],
                extended_communities: vec![],
                large_communities: vec![],
                unknown_attrs: vec![],
                originator_id: None,
                cluster_list: vec![],
                ls_attr: None,
                tunnel_encap: None,
                partial_attrs: vec![],
            }),
        }
    }

    fn as_seq(asns: Vec<u32>) -> AsPathSegment {
        AsPathSegment {
            segment_type: AsPathSegmentType::AsSequence,
            asn_list: asns,
        }
    }

    /// Build a per-family export-policy lookup that applies the same
    /// `policies` list to every common test family (IPv4/IPv6 unicast,
    /// LinkState). Tests that need per-family discrimination should
    /// build their own HashMap.
    fn test_export_policies(policies: Vec<Arc<Policy>>) -> AfiSafiPolicies {
        let mut map = HashMap::new();
        for fam in [
            AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            AfiSafi::new(Afi::Ipv6, Safi::Unicast),
            AfiSafi::new(Afi::LinkState, Safi::LinkState),
        ] {
            map.insert(fam, policies.clone());
        }
        map
    }

    fn make_peer_export_ctx(
        local_asn: u32,
        peer_asn: u32,
        rs_client: bool,
        next_hop_self: bool,
        send_rpki_community: bool,
    ) -> PeerExportContext<'static> {
        let (tx, _rx) = mpsc::unbounded_channel();
        // Leak the channel to get 'static lifetime for test
        let tx_static: &'static mpsc::UnboundedSender<PeerOp> = Box::leak(Box::new(tx));

        // Default test setup: negotiate both IPv4 and IPv6 Unicast
        let negotiated: &'static HashSet<AfiSafi> = Box::leak(Box::new(
            vec![
                AfiSafi::new(Afi::Ipv4, Safi::Unicast),
                AfiSafi::new(Afi::Ipv6, Safi::Unicast),
            ]
            .into_iter()
            .collect(),
        ));
        let empty_policies: &'static AfiSafiPolicies = Box::leak(Box::new(AfiSafiPolicies::new()));

        let capabilities: &'static PeerCapabilities =
            Box::leak(Box::new(PeerCapabilities::default()));

        PeerExportContext {
            peer_addr: test_ip(1),
            peer_tx: tx_static,
            session: 0,
            local_asn,
            peer_asn,
            local_ipv4: Some(Ipv4Addr::new(1, 1, 1, 1)),
            local_ipv6: None,
            local_link_local: None,
            export_policies: empty_policies,
            rr_client: false,
            rs_client,
            cluster_id: Ipv4Addr::new(1, 1, 1, 1),
            send_format: MessageFormat {
                use_4byte_asn: false,
                add_path: AfiSafiMask::NONE,
                afi_safis: AfiSafiMask::ALL,
                is_ebgp: local_asn != peer_asn,
                enhanced_rr: false,
                extended_next_hop: AfiSafiMask::NONE,
            },
            negotiated_afi_safis: negotiated,
            next_hop_self,
            graceful_shutdown: false,
            capabilities,
            send_rpki_community,
            tunnel_encap_send: false,
        }
    }

    #[test]
    fn test_build_export_as_path() {
        struct TestCase {
            name: &'static str,
            path_as_path: Vec<AsPathSegment>,
            path_source: RouteSource,
            local_asn: u32,
            peer_asn: u32,
            rs_client: bool,
            expected_as_path: Vec<Vec<u32>>, // List of ASN sequences
        }

        let test_cases = vec![
            TestCase {
                name: "local route to eBGP: prepend local ASN",
                path_as_path: vec![],
                path_source: RouteSource::Local,
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: false,
                expected_as_path: vec![vec![65000]],
            },
            TestCase {
                name: "local route to iBGP: empty AS_PATH",
                path_as_path: vec![],
                path_source: RouteSource::Local,
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                expected_as_path: vec![],
            },
            TestCase {
                name: "learned route to eBGP: prepend local ASN",
                path_as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65001, 65002],
                }],
                path_source: RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: false,
                expected_as_path: vec![vec![65000, 65001, 65002]],
            },
            TestCase {
                name: "learned route to iBGP: preserve AS_PATH",
                path_as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65003],
                }],
                path_source: RouteSource::Ibgp {
                    peer_ip: test_ip(2),
                    bgp_id: test_bgp_id(2),
                    rr_client: false,
                },
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                expected_as_path: vec![vec![65003]],
            },
            TestCase {
                name: "RS client: preserve AS_PATH (no prepending)",
                path_as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65001, 65002],
                }],
                path_source: RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                local_asn: 65000,
                peer_asn: 65003,
                rs_client: true,
                expected_as_path: vec![vec![65001, 65002]],
            },
            TestCase {
                name: "RS client with local route: preserve AS_PATH",
                path_as_path: vec![],
                path_source: RouteSource::Local,
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: true,
                expected_as_path: vec![],
            },
        ];

        for test_case in test_cases {
            let path = make_path(
                test_case.path_source,
                test_case.path_as_path,
                NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
            );

            let ctx = make_peer_export_ctx(
                test_case.local_asn,
                test_case.peer_asn,
                test_case.rs_client,
                false,
                false,
            );
            let result = build_export_as_path(&path, &ctx);

            // Convert result to Vec<Vec<u32>> for easier comparison
            let result_asns: Vec<Vec<u32>> =
                result.iter().map(|seg| seg.asn_list.clone()).collect();

            assert_eq!(
                result_asns, test_case.expected_as_path,
                "Test case '{}' failed: expected {:?}, got {:?}",
                test_case.name, test_case.expected_as_path, result_asns
            );
        }
    }

    #[test]
    fn test_batch_announcements() {
        let path = |next_hop: [u8; 4], local_path_id: u32| {
            let mut path = make_path(
                RouteSource::Local,
                vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65000],
                }],
                NextHopAddr::Ipv4(Ipv4Addr::from(next_hop)),
            );
            path.local_path_id = Some(local_path_id);
            path
        };
        let prefix = |octet: u8| {
            RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(10, 0, octet, 0),
                prefix_length: 24,
            }))
        };
        // p1 and p3 have the same attributes but different local path IDs
        let announcements = vec![
            RoutePath::new(prefix(1), path([192, 168, 1, 1], 1)),
            RoutePath::new(prefix(2), path([192, 168, 1, 2], 2)),
            RoutePath::new(prefix(3), path([192, 168, 1, 1], 3)),
        ];

        // (ADD-PATH mask, expected prefix groups)
        let cases = [
            (
                AfiSafiMask::NONE,
                vec![vec![prefix(1), prefix(3)], vec![prefix(2)]],
            ),
            (
                AfiSafiMask::ALL,
                vec![vec![prefix(1)], vec![prefix(2)], vec![prefix(3)]],
            ),
        ];
        for (add_path, expected) in cases {
            let batches = batch_announcements(&announcements, &add_path);
            let mut actual: Vec<Vec<RouteKey>> =
                batches.into_iter().map(|batch| batch.keys).collect();
            actual.sort_by_key(|keys| format!("{keys:?}"));
            assert_eq!(actual, expected, "{add_path:?}");
        }
    }

    #[test]
    fn test_as_set_preservation_ebgp() {
        // Route with AS_SET should be preserved when exporting to eBGP
        let path_with_as_set = make_path(
            RouteSource::Ebgp {
                peer_ip: test_ip(1),
                bgp_id: test_bgp_id(1),
            },
            vec![
                AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65001, 65002],
                },
                AsPathSegment {
                    segment_type: AsPathSegmentType::AsSet,
                    asn_list: vec![65003, 65004, 65005],
                },
            ],
            NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
        );

        // Export to eBGP peer should prepend local ASN and preserve AS_SET
        let ctx = make_peer_export_ctx(65000, 65100, false, false, false);
        let result = build_export_as_path(&path_with_as_set, &ctx);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].segment_type, AsPathSegmentType::AsSequence);
        assert_eq!(result[0].asn_list, vec![65000, 65001, 65002]);
        assert_eq!(result[1].segment_type, AsPathSegmentType::AsSet);
        assert_eq!(result[1].asn_list, vec![65003, 65004, 65005]);
    }

    #[test]
    fn test_as_set_first_segment_ebgp() {
        // Route starting with AS_SET should create new AS_SEQUENCE for local ASN
        let path_starting_with_as_set = make_path(
            RouteSource::Ebgp {
                peer_ip: test_ip(1),
                bgp_id: test_bgp_id(1),
            },
            vec![
                AsPathSegment {
                    segment_type: AsPathSegmentType::AsSet,
                    asn_list: vec![65001, 65002],
                },
                AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65003],
                },
            ],
            NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
        );

        // Export to eBGP should create new AS_SEQUENCE segment for local ASN
        let ctx = make_peer_export_ctx(65000, 65100, false, false, false);
        let result = build_export_as_path(&path_starting_with_as_set, &ctx);
        assert_eq!(result.len(), 3);
        assert_eq!(result[0].segment_type, AsPathSegmentType::AsSequence);
        assert_eq!(result[0].asn_list, vec![65000]);
        assert_eq!(result[1].segment_type, AsPathSegmentType::AsSet);
        assert_eq!(result[1].asn_list, vec![65001, 65002]);
        assert_eq!(result[2].segment_type, AsPathSegmentType::AsSequence);
        assert_eq!(result[2].asn_list, vec![65003]);
    }

    #[test]
    fn test_as_set_preservation_ibgp() {
        // Route with AS_SET should be preserved unchanged when exporting to iBGP
        let path_with_as_set = make_path(
            RouteSource::Ebgp {
                peer_ip: test_ip(1),
                bgp_id: test_bgp_id(1),
            },
            vec![
                AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65001, 65002],
                },
                AsPathSegment {
                    segment_type: AsPathSegmentType::AsSet,
                    asn_list: vec![65003, 65004, 65005],
                },
            ],
            NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
        );

        // Export to iBGP peer should preserve AS_PATH unchanged
        let ctx = make_peer_export_ctx(65000, 65000, false, false, false);
        let result = build_export_as_path(&path_with_as_set, &ctx);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].segment_type, AsPathSegmentType::AsSequence);
        assert_eq!(result[0].asn_list, vec![65001, 65002]);
        assert_eq!(result[1].segment_type, AsPathSegmentType::AsSet);
        assert_eq!(result[1].asn_list, vec![65003, 65004, 65005]);
    }

    #[test]
    fn test_drop_link_local_next_hop() {
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        let local_v6: IpAddr = "2001:db8::ff".parse().unwrap();
        let local_v4: IpAddr = "10.0.0.1".parse().unwrap();
        let prefix: IpNetwork = "2001:db8:1::/48".parse().unwrap();

        let cases = [
            (
                "global + link-local -> global only",
                NextHopAddr::Ipv6WithLinkLocal(global, link_local),
                local_v6,
                Some(NextHopAddr::Ipv6(global)),
            ),
            (
                ":: + link-local -> local",
                NextHopAddr::Ipv6WithLinkLocal(Ipv6Addr::UNSPECIFIED, link_local),
                local_v6,
                Some(local_v6.into()),
            ),
            (
                "link-local only -> local",
                NextHopAddr::Ipv6(link_local),
                local_v6,
                Some(local_v6.into()),
            ),
            (
                "link-local only, no IPv6 local address -> filtered",
                NextHopAddr::Ipv6(link_local),
                local_v4,
                None,
            ),
            (
                "global -> preserved",
                NextHopAddr::Ipv6(global),
                local_v6,
                Some(NextHopAddr::Ipv6(global)),
            ),
        ];

        for (name, next_hop, local, expected) in cases {
            assert_eq!(
                drop_link_local_next_hop(&next_hop, local, &prefix),
                expected,
                "{}",
                name
            );
        }
    }

    #[test]
    fn test_build_export_next_hop() {
        let router_id = Ipv4Addr::new(1, 1, 1, 1);
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let prefix = RouteKey::Prefix(prefix);

        struct TestCase {
            name: &'static str,
            path_next_hop: NextHopAddr,
            path_source: RouteSource,
            local_asn: u32,
            peer_asn: u32,
            rs_client: bool,
            next_hop_self: bool,
            expected: NextHopAddr,
        }

        let test_cases = vec![
            TestCase {
                name: "iBGP: local route with unspecified NH -> set to local",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::UNSPECIFIED),
                path_source: RouteSource::Local,
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: false,
                expected: NextHopAddr::Ipv4(router_id),
            },
            TestCase {
                name: "iBGP: local route with explicit NH -> preserve",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
                path_source: RouteSource::Local,
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: false,
                expected: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
            },
            TestCase {
                name: "iBGP: learned route -> preserve NH",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 2, 1)),
                path_source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: false,
                },
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: false,
                expected: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 2, 1)),
            },
            TestCase {
                name: "eBGP: local route with unspecified NH -> set to local",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::UNSPECIFIED),
                path_source: RouteSource::Local,
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: false,
                next_hop_self: false,
                expected: NextHopAddr::Ipv4(router_id),
            },
            TestCase {
                name: "eBGP: local route with explicit NH -> rewrite to local",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
                path_source: RouteSource::Local,
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: false,
                next_hop_self: false,
                expected: NextHopAddr::Ipv4(router_id),
            },
            TestCase {
                name: "eBGP: learned route -> rewrite to local",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 3, 1)),
                path_source: RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: false,
                next_hop_self: false,
                expected: NextHopAddr::Ipv4(router_id),
            },
            TestCase {
                name: "RS client: preserve original NH",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 3, 1)),
                path_source: RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: true,
                next_hop_self: false,
                expected: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 3, 1)),
            },
            TestCase {
                name: "iBGP + next_hop_self: learned route -> rewrite to local",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 9, 1)),
                path_source: RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: true,
                expected: NextHopAddr::Ipv4(router_id),
            },
            TestCase {
                name: "iBGP + next_hop_self: reflected iBGP route -> preserve NH",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 4, 1)),
                path_source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: true,
                },
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: true,
                expected: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 4, 1)),
            },
            TestCase {
                name: "iBGP + next_hop_self: local route with unspecified NH -> set to local",
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::UNSPECIFIED),
                path_source: RouteSource::Local,
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: true,
                expected: NextHopAddr::Ipv4(router_id),
            },
        ];

        for test_case in test_cases {
            let path = make_path(test_case.path_source, vec![], test_case.path_next_hop);

            let ctx = make_peer_export_ctx(
                test_case.local_asn,
                test_case.peer_asn,
                test_case.rs_client,
                test_case.next_hop_self,
                false,
            );
            let result = build_export_next_hop(&path, &ctx, &prefix);

            assert_eq!(
                result,
                Some(test_case.expected),
                "Test case '{}' failed: expected {:?}, got {:?}",
                test_case.name,
                Some(test_case.expected),
                result
            );
        }
    }

    #[test]
    fn test_build_export_next_hop_link_state() {
        let route_key = RouteKey::LinkState(Box::new(LsNlri {
            nlri_type: 1,
            raw: vec![],
            body: None,
            route_distinguisher: None,
        }));
        let path_next_hop = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 4, 1));
        let local = NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1));

        struct TestCase {
            name: &'static str,
            path_source: RouteSource,
            peer_asn: u32,
            next_hop_self: bool,
            expected: NextHopAddr,
        }

        let test_cases = vec![
            TestCase {
                name: "eBGP -> local",
                path_source: RouteSource::Local,
                peer_asn: 65001,
                next_hop_self: false,
                expected: local,
            },
            TestCase {
                name: "next_hop_self: eBGP-learned -> local",
                path_source: RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                peer_asn: 65000,
                next_hop_self: true,
                expected: local,
            },
            TestCase {
                name: "next_hop_self: reflected iBGP route -> preserve",
                path_source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: true,
                },
                peer_asn: 65000,
                next_hop_self: true,
                expected: path_next_hop,
            },
        ];

        for test_case in test_cases {
            let path = make_path(test_case.path_source, vec![], path_next_hop);
            let ctx = make_peer_export_ctx(
                65000,
                test_case.peer_asn,
                false,
                test_case.next_hop_self,
                false,
            );
            let result = build_export_next_hop(&path, &ctx, &route_key);
            assert_eq!(result, Some(test_case.expected), "{}", test_case.name);
        }
    }

    #[test]
    fn test_build_export_next_hop_cross_family() {
        let ebgp_learned = RouteSource::Ebgp {
            peer_ip: test_ip(1),
            bgp_id: test_bgp_id(1),
        };
        let ibgp_learned = RouteSource::Ibgp {
            peer_ip: test_ip(1),
            bgp_id: test_bgp_id(1),
            rr_client: false,
        };
        let v4_nh = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1));
        let v6_nh = NextHopAddr::Ipv6("2001:db8::9".parse().unwrap());
        let local_v6 = NextHopAddr::Ipv6("2001:db8::1".parse().unwrap());

        struct TestCase {
            name: &'static str,
            prefix: &'static str,
            path_source: RouteSource,
            path_next_hop: NextHopAddr,
            peer_asn: u32,
            rs_client: bool,
            next_hop_self: bool,
            local_next_hop: &'static str,
            // RFC 8950 IPv4 Unicast with IPv6 next hop negotiated
            extended_next_hop: bool,
            expected: Option<NextHopAddr>,
        }

        let test_cases = vec![
            TestCase {
                name: "NHS: IPv6 route, IPv6 local next hop -> local",
                prefix: "2001:db8:1::/48",
                path_source: ebgp_learned,
                path_next_hop: v6_nh,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: true,
                local_next_hop: "2001:db8::1",
                extended_next_hop: false,
                expected: Some(local_v6),
            },
            TestCase {
                name: "NHS: IPv6 route, IPv4 local next hop -> filtered",
                prefix: "2001:db8:1::/48",
                path_source: ebgp_learned,
                path_next_hop: v6_nh,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: true,
                local_next_hop: "1.1.1.1",
                extended_next_hop: true,
                expected: None,
            },
            TestCase {
                name: "NHS: IPv4 route, IPv6 local next hop -> filtered",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v4_nh,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: true,
                local_next_hop: "2001:db8::1",
                extended_next_hop: false,
                expected: None,
            },
            TestCase {
                name: "NHS + ENHE: IPv4 route, IPv6 local next hop -> local",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v4_nh,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: true,
                local_next_hop: "2001:db8::1",
                extended_next_hop: true,
                expected: Some(local_v6),
            },
            TestCase {
                name: "eBGP: IPv4 route over IPv6 session -> preserve IPv4 NH",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v4_nh,
                peer_asn: 65001,
                rs_client: false,
                next_hop_self: false,
                local_next_hop: "2001:db8::1",
                extended_next_hop: false,
                expected: Some(v4_nh),
            },
            TestCase {
                name: "eBGP + ENHE: IPv4 route over IPv6 session -> local",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v4_nh,
                peer_asn: 65001,
                rs_client: false,
                next_hop_self: false,
                local_next_hop: "2001:db8::1",
                extended_next_hop: true,
                expected: Some(local_v6),
            },
            TestCase {
                name: "eBGP: IPv4 route with IPv6 NH over IPv6 session -> filtered",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v6_nh,
                peer_asn: 65001,
                rs_client: false,
                next_hop_self: false,
                local_next_hop: "2001:db8::1",
                extended_next_hop: false,
                expected: None,
            },
            TestCase {
                name: "eBGP: IPv4 route with IPv6 NH over IPv4 session -> local",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v6_nh,
                peer_asn: 65001,
                rs_client: false,
                next_hop_self: false,
                local_next_hop: "1.1.1.1",
                extended_next_hop: false,
                expected: Some(NextHopAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1))),
            },
            TestCase {
                name: "iBGP: IPv4 route with IPv6 NH -> filtered",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v6_nh,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: false,
                local_next_hop: "1.1.1.1",
                extended_next_hop: false,
                expected: None,
            },
            TestCase {
                name: "iBGP + ENHE: IPv4 route with IPv6 NH -> preserve",
                prefix: "10.0.0.0/24",
                path_source: ibgp_learned,
                path_next_hop: v6_nh,
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: false,
                local_next_hop: "1.1.1.1",
                extended_next_hop: true,
                expected: Some(v6_nh),
            },
            TestCase {
                name: "iBGP + ENHE: local IPv4 route without NH, IPv6 session -> local",
                prefix: "10.0.0.0/24",
                path_source: RouteSource::Local,
                path_next_hop: NextHopAddr::Ipv4(Ipv4Addr::UNSPECIFIED),
                peer_asn: 65000,
                rs_client: false,
                next_hop_self: false,
                local_next_hop: "2001:db8::1",
                extended_next_hop: true,
                expected: Some(local_v6),
            },
            TestCase {
                name: "RS client: IPv4 route with IPv6 NH -> filtered",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v6_nh,
                peer_asn: 65001,
                rs_client: true,
                next_hop_self: false,
                local_next_hop: "1.1.1.1",
                extended_next_hop: false,
                expected: None,
            },
            TestCase {
                name: "RS client + ENHE: IPv4 route with IPv6 NH -> preserve",
                prefix: "10.0.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: v6_nh,
                peer_asn: 65001,
                rs_client: true,
                next_hop_self: false,
                local_next_hop: "1.1.1.1",
                extended_next_hop: true,
                expected: Some(v6_nh),
            },
        ];

        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        for test_case in test_cases {
            let prefix = RouteKey::Prefix(test_case.prefix.parse().unwrap());
            let path = make_path(test_case.path_source, vec![], test_case.path_next_hop);
            let mut ctx = make_peer_export_ctx(
                65000,
                test_case.peer_asn,
                test_case.rs_client,
                test_case.next_hop_self,
                false,
            );
            match test_case.local_next_hop.parse().unwrap() {
                IpAddr::V4(local) => ctx.local_ipv4 = Some(local),
                IpAddr::V6(local) => {
                    ctx.local_ipv4 = None;
                    ctx.local_ipv6 = Some(local);
                }
            }
            if test_case.extended_next_hop {
                ctx.send_format.extended_next_hop = AfiSafiMask::NONE.with(&ipv4_unicast);
            }

            let result = build_export_next_hop(&path, &ctx, &prefix);
            assert_eq!(result, test_case.expected, "{}", test_case.name);
        }
    }

    #[test]
    fn test_build_export_next_hop_interface_addr() {
        let ebgp_learned = RouteSource::Ebgp {
            peer_ip: test_ip(1),
            bgp_id: test_bgp_id(1),
        };
        let path_v4_nh = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1));
        let path_v6_nh = NextHopAddr::Ipv6("2001:db8::9".parse().unwrap());
        let session_v4 = Ipv4Addr::new(1, 1, 1, 1);
        let session_v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let interface_v4 = Ipv4Addr::new(10, 0, 0, 1);
        let interface_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

        struct TestCase {
            name: &'static str,
            ipv6_session: bool,
            prefix: &'static str,
            path_source: RouteSource,
            path_next_hop: NextHopAddr,
            peer_asn: u32,
            next_hop_self: bool,
            // Address of the other family found on the session's interface
            interface_addr: bool,
            extended_next_hop: bool,
            expected: Option<NextHopAddr>,
        }

        let test_cases = vec![
            TestCase {
                name: "IPv4 session, eBGP: IPv6 route -> interface IPv6",
                ipv6_session: false,
                prefix: "2001:db8:1::/48",
                path_source: ebgp_learned,
                path_next_hop: path_v6_nh,
                peer_asn: 65001,
                next_hop_self: false,
                interface_addr: true,
                extended_next_hop: false,
                expected: Some(NextHopAddr::Ipv6(interface_v6)),
            },
            TestCase {
                name: "IPv4 session, eBGP: IPv6 route, no interface IPv6 -> preserve",
                ipv6_session: false,
                prefix: "2001:db8:1::/48",
                path_source: ebgp_learned,
                path_next_hop: path_v6_nh,
                peer_asn: 65001,
                next_hop_self: false,
                interface_addr: false,
                extended_next_hop: false,
                expected: Some(path_v6_nh),
            },
            TestCase {
                name: "IPv4 session, NHS: IPv6 route -> interface IPv6",
                ipv6_session: false,
                prefix: "2001:db8:1::/48",
                path_source: ebgp_learned,
                path_next_hop: path_v6_nh,
                peer_asn: 65000,
                next_hop_self: true,
                interface_addr: true,
                extended_next_hop: false,
                expected: Some(NextHopAddr::Ipv6(interface_v6)),
            },
            TestCase {
                name: "IPv4 session, iBGP: IPv6 route -> preserve",
                ipv6_session: false,
                prefix: "2001:db8:1::/48",
                path_source: ebgp_learned,
                path_next_hop: path_v6_nh,
                peer_asn: 65000,
                next_hop_self: false,
                interface_addr: true,
                extended_next_hop: false,
                expected: Some(path_v6_nh),
            },
            TestCase {
                name: "IPv4 session, iBGP: local IPv6 route without NH -> interface IPv6",
                ipv6_session: false,
                prefix: "2001:db8:1::/48",
                path_source: RouteSource::Local,
                path_next_hop: NextHopAddr::Ipv6(Ipv6Addr::UNSPECIFIED),
                peer_asn: 65000,
                next_hop_self: false,
                interface_addr: true,
                extended_next_hop: false,
                expected: Some(NextHopAddr::Ipv6(interface_v6)),
            },
            TestCase {
                name: "IPv4 session, eBGP + ENHE: IPv4 route -> session IPv4",
                ipv6_session: false,
                prefix: "10.1.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: path_v4_nh,
                peer_asn: 65001,
                next_hop_self: false,
                interface_addr: true,
                extended_next_hop: true,
                expected: Some(NextHopAddr::Ipv4(session_v4)),
            },
            TestCase {
                name: "IPv6 session, eBGP: IPv4 route -> interface IPv4",
                ipv6_session: true,
                prefix: "10.1.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: path_v4_nh,
                peer_asn: 65001,
                next_hop_self: false,
                interface_addr: true,
                extended_next_hop: false,
                expected: Some(NextHopAddr::Ipv4(interface_v4)),
            },
            TestCase {
                name: "IPv6 session, eBGP: IPv4 route, no interface IPv4 -> preserve",
                ipv6_session: true,
                prefix: "10.1.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: path_v4_nh,
                peer_asn: 65001,
                next_hop_self: false,
                interface_addr: false,
                extended_next_hop: false,
                expected: Some(path_v4_nh),
            },
            TestCase {
                name: "IPv6 session, eBGP + ENHE: IPv4 route -> session IPv6",
                ipv6_session: true,
                prefix: "10.1.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: path_v4_nh,
                peer_asn: 65001,
                next_hop_self: false,
                interface_addr: true,
                extended_next_hop: true,
                expected: Some(NextHopAddr::Ipv6(session_v6)),
            },
            TestCase {
                name: "IPv6 session, NHS: IPv4 route -> interface IPv4",
                ipv6_session: true,
                prefix: "10.1.0.0/24",
                path_source: ebgp_learned,
                path_next_hop: path_v4_nh,
                peer_asn: 65000,
                next_hop_self: true,
                interface_addr: true,
                extended_next_hop: false,
                expected: Some(NextHopAddr::Ipv4(interface_v4)),
            },
            TestCase {
                name: "IPv6 session, eBGP: IPv6 route -> session IPv6",
                ipv6_session: true,
                prefix: "2001:db8:1::/48",
                path_source: ebgp_learned,
                path_next_hop: path_v6_nh,
                peer_asn: 65001,
                next_hop_self: false,
                interface_addr: true,
                extended_next_hop: false,
                expected: Some(NextHopAddr::Ipv6(session_v6)),
            },
        ];

        let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        for test_case in test_cases {
            let prefix = RouteKey::Prefix(test_case.prefix.parse().unwrap());
            let path = make_path(test_case.path_source, vec![], test_case.path_next_hop);
            let mut ctx = make_peer_export_ctx(
                65000,
                test_case.peer_asn,
                false,
                test_case.next_hop_self,
                false,
            );
            let interface = test_case.interface_addr;
            if test_case.ipv6_session {
                ctx.peer_addr = "2001:db8::3".parse().unwrap();
                ctx.local_ipv4 = interface.then_some(interface_v4);
                ctx.local_ipv6 = Some(session_v6);
            } else {
                ctx.local_ipv4 = Some(session_v4);
                ctx.local_ipv6 = interface.then_some(interface_v6);
            }
            if test_case.extended_next_hop {
                ctx.send_format.extended_next_hop = AfiSafiMask::NONE.with(&ipv4_unicast);
            }
            let result = build_export_next_hop(&path, &ctx, &prefix);
            assert_eq!(result, test_case.expected, "{}", test_case.name);
        }
    }

    #[test]
    fn test_build_export_local_pref() {
        let path = Path {
            local_path_id: None,
            remote_path_id: None,
            stale: false,
            rpki_state: RpkiValidation::NotFound,
            attrs: Arc::new(PathAttrs {
                origin: Origin::IGP,
                as_path: vec![],
                next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
                source: RouteSource::Local,
                local_pref: Some(200),
                med: None,
                atomic_aggregate: false,
                aggregator: None,
                communities: vec![],
                extended_communities: vec![],
                large_communities: vec![],
                unknown_attrs: vec![],
                originator_id: None,
                cluster_list: vec![],
                ls_attr: None,
                tunnel_encap: None,
                partial_attrs: vec![],
            }),
        };

        // iBGP: include LOCAL_PREF
        let ctx_ibgp = make_peer_export_ctx(65001, 65001, false, false, false);
        assert_eq!(build_export_local_pref(&path, &ctx_ibgp), Some(200));

        // eBGP: MUST NOT include LOCAL_PREF
        let ctx_ebgp = make_peer_export_ctx(65001, 65002, false, false, false);
        assert_eq!(build_export_local_pref(&path, &ctx_ebgp), None);
    }

    #[test]
    fn test_build_export_med() {
        struct TestCase {
            name: &'static str,
            as_path: Vec<AsPathSegment>,
            source: RouteSource,
            local_asn: u32,
            peer_asn: u32,
            rs_client: bool,
            expected_med: Option<u32>,
        }

        let test_cases = vec![
            // Local routes (empty AS_PATH)
            TestCase {
                name: "local route to iBGP",
                as_path: vec![],
                source: RouteSource::Local,
                local_asn: 65001,
                peer_asn: 65001,
                rs_client: false,
                expected_med: Some(50),
            },
            TestCase {
                name: "local route to eBGP",
                as_path: vec![],
                source: RouteSource::Local,
                local_asn: 65001,
                peer_asn: 65002,
                rs_client: false,
                expected_med: Some(50),
            },
            TestCase {
                name: "local route to RS client",
                as_path: vec![],
                source: RouteSource::Local,
                local_asn: 65001,
                peer_asn: 65002,
                rs_client: true,
                expected_med: Some(50),
            },
            // Local route with non-empty AS_PATH (defensive check for API misuse)
            TestCase {
                name: "local route with non-empty AS_PATH to eBGP",
                as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65099], // Different from local_asn
                }],
                source: RouteSource::Local,
                local_asn: 65001,
                peer_asn: 65002,
                rs_client: false,
                expected_med: Some(50), // Should send MED because source=Local
            },
            // Route from our AS
            TestCase {
                name: "route from our AS to iBGP",
                as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65001],
                }],
                source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: false,
                },
                local_asn: 65001,
                peer_asn: 65001,
                rs_client: false,
                expected_med: Some(50),
            },
            TestCase {
                name: "route from our AS to eBGP",
                as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65001],
                }],
                source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: false,
                },
                local_asn: 65001,
                peer_asn: 65002,
                rs_client: false,
                expected_med: Some(50),
            },
            // Route from external AS (the critical bug case)
            TestCase {
                name: "route from external AS to iBGP",
                as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65000],
                }],
                source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: false,
                },
                local_asn: 65001,
                peer_asn: 65001,
                rs_client: false,
                expected_med: Some(50),
            },
            TestCase {
                name: "route from external AS to eBGP (must strip MED)",
                as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65000],
                }],
                source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: false,
                },
                local_asn: 65001,
                peer_asn: 65002,
                rs_client: false,
                expected_med: None,
            },
            // AS_SET handling (RFC 4271 9.2.2.2)
            TestCase {
                name: "AS_SET as first segment to eBGP (must strip MED)",
                as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSet,
                    asn_list: vec![65001, 65003],
                }],
                source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: false,
                },
                local_asn: 65001,
                peer_asn: 65002,
                rs_client: false,
                expected_med: None,
            },
            TestCase {
                name: "AS_SET as first segment to iBGP",
                as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSet,
                    asn_list: vec![65001, 65003],
                }],
                source: RouteSource::Ibgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                    rr_client: false,
                },
                local_asn: 65001,
                peer_asn: 65001,
                rs_client: false,
                expected_med: Some(50),
            },
            // Route server transparency
            TestCase {
                name: "RS client always preserves MED",
                as_path: vec![AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence,
                    asn_list: vec![65000],
                }],
                source: RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                local_asn: 65001,
                peer_asn: 65002,
                rs_client: true,
                expected_med: Some(50),
            },
        ];

        for test_case in test_cases {
            let path = Path {
                local_path_id: None,
                remote_path_id: None,
                stale: false,
                rpki_state: RpkiValidation::NotFound,
                attrs: Arc::new(PathAttrs {
                    origin: Origin::IGP,
                    as_path: test_case.as_path,
                    next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
                    source: test_case.source,
                    local_pref: Some(100),
                    med: Some(50),
                    atomic_aggregate: false,
                    aggregator: None,
                    communities: vec![],
                    extended_communities: vec![],
                    large_communities: vec![],
                    unknown_attrs: vec![],
                    originator_id: None,
                    cluster_list: vec![],
                    ls_attr: None,
                    tunnel_encap: None,
                    partial_attrs: vec![],
                }),
            };

            let ctx = make_peer_export_ctx(
                test_case.local_asn,
                test_case.peer_asn,
                test_case.rs_client,
                false,
                false,
            );
            let result = build_export_med(&path, &ctx);
            assert_eq!(
                result, test_case.expected_med,
                "Test case '{}' failed: expected {:?}, got {:?}",
                test_case.name, test_case.expected_med, result
            );
        }
    }

    #[test]
    fn test_encode_announcements_too_large() {
        // RFC 4271 Section 9.2: a route that doesn't fit is not advertised
        let (tx, _rx) = mpsc::unbounded_channel();
        let peer_addr = test_ip(1);
        let policy =
            Arc::new(Policy::new("test".to_string()).with(Statement::new().then(Action::Accept)));

        // Create huge AS_PATH to make UPDATE message exceed 4096 bytes
        // Multiple AS_SEQUENCE segments with 255 ASNs each = ~4000 bytes total
        let mut as_path = vec![];
        for seg in 0..10 {
            let mut asn_list = vec![];
            for i in 0..255 {
                asn_list.push(65000 + ((seg * 255 + i) % 536));
            }
            as_path.push(AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list,
            });
        }

        let path = make_path(
            RouteSource::Ebgp {
                peer_ip: test_ip(2),
                bgp_id: test_bgp_id(2),
            },
            as_path,
            NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
        );

        // Just one prefix, but huge AS_PATH should make UPDATE > 4096 bytes
        let prefix = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        });
        let routes = vec![RoutePath {
            key: RouteKey::Prefix(prefix),
            path: Arc::new(path),
        }];

        // Send announcements - should skip due to size
        let policies = vec![policy];
        let export_policies = test_export_policies(policies);
        let negotiated: HashSet<AfiSafi> = vec![
            AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            AfiSafi::new(Afi::Ipv6, Safi::Unicast),
        ]
        .into_iter()
        .collect();
        let ctx = PeerExportContext {
            peer_addr,
            peer_tx: &tx,
            session: 0,
            local_asn: 65000,
            peer_asn: 65001,
            local_ipv4: Some(Ipv4Addr::new(1, 1, 1, 1)),
            local_ipv6: None,
            local_link_local: None,
            export_policies: &export_policies,
            rr_client: false,
            rs_client: false,
            cluster_id: Ipv4Addr::new(1, 1, 1, 1),
            send_format: MessageFormat {
                use_4byte_asn: false,
                add_path: AfiSafiMask::NONE,
                afi_safis: AfiSafiMask::ALL,
                is_ebgp: false,
                enhanced_rr: false,
                extended_next_hop: AfiSafiMask::NONE,
            },
            negotiated_afi_safis: &negotiated,
            next_hop_self: false,
            graceful_shutdown: false,
            capabilities: &PeerCapabilities::default(),
            send_rpki_community: false,
            tunnel_encap_send: false,
        };
        let filtered = compute_routes_for_peer(&routes, &ctx);
        let encoded = encode_announcements(&ctx, &filtered, ctx.send_format);

        assert!(encoded.updates.is_empty());
        assert_eq!(
            encoded.skipped,
            HashSet::from([(RouteKey::Prefix(prefix), None)])
        );
    }

    #[test]
    fn test_encode_announcements_ipv6_next_hop() {
        let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
        let ipv6_next_hop = NextHopAddr::Ipv6("2001:db8::1".parse().unwrap());
        let ipv4_next_hop = NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
        let ctx = make_peer_export_ctx(65000, 65001, false, false, false);

        // (name, next hop, IPv6 next hop negotiated, encoded)
        let cases = vec![
            ("IPv4 next hop", ipv4_next_hop, false, true),
            ("IPv6 next hop negotiated", ipv6_next_hop, true, true),
            ("IPv6 next hop not negotiated", ipv6_next_hop, false, false),
        ];
        for (name, next_hop, negotiated, expected) in cases {
            let path = make_path(RouteSource::Local, vec![], next_hop);
            let routes = vec![RoutePath {
                key: RouteKey::Prefix(prefix),
                path: Arc::new(path),
            }];
            let format = MessageFormat {
                extended_next_hop: if negotiated {
                    AfiSafiMask::NONE.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast))
                } else {
                    AfiSafiMask::NONE
                },
                ..ctx.send_format
            };
            let encoded = encode_announcements(&ctx, &routes, format);
            assert_eq!(!encoded.updates.is_empty(), expected, "{name}");
            assert_eq!(encoded.skipped.is_empty(), expected, "{name}");
        }
    }

    #[test]
    fn test_should_filter_by_community_no_advertise() {
        use crate::bgp::wire::msg_update_types::NO_ADVERTISE;

        let communities = vec![NO_ADVERTISE, 65001];
        assert!(should_filter_by_community(&communities, 65000, 65001));
        assert!(should_filter_by_community(&communities, 65000, 65000));
    }

    #[test]
    fn test_should_filter_by_community_no_export_ebgp() {
        use crate::bgp::wire::msg_update_types::NO_EXPORT;

        let communities = vec![NO_EXPORT, 65001];
        assert!(
            should_filter_by_community(&communities, 65000, 65001),
            "NO_EXPORT should filter for eBGP"
        );
        assert!(
            !should_filter_by_community(&communities, 65000, 65000),
            "NO_EXPORT should not filter for iBGP"
        );
    }

    #[test]
    fn test_should_filter_by_community_no_export_subconfed_ebgp() {
        use crate::bgp::wire::msg_update_types::NO_EXPORT_SUBCONFED;

        let communities = vec![NO_EXPORT_SUBCONFED];
        assert!(
            should_filter_by_community(&communities, 65000, 65001),
            "NO_EXPORT_SUBCONFED should filter for eBGP"
        );
        assert!(
            !should_filter_by_community(&communities, 65000, 65000),
            "NO_EXPORT_SUBCONFED should not filter for iBGP"
        );
    }

    #[test]
    fn test_should_filter_by_community_regular() {
        let communities = vec![65001, 65002];
        assert!(
            !should_filter_by_community(&communities, 65000, 65001),
            "Regular communities should not filter"
        );
        assert!(
            !should_filter_by_community(&communities, 65000, 65000),
            "Regular communities should not filter"
        );
    }

    #[test]
    fn test_build_export_extended_communities() {
        let transitive = 0x0002FDE800000064u64; // Transitive extended community
        let non_transitive = 0x4002FDE800000064u64; // Non-transitive extended community
        let rpki_valid = from_rpki_state_community(RpkiValidation::VALID);
        let rpki_not_found = from_rpki_state_community(RpkiValidation::NOT_FOUND);

        struct TestCase {
            name: &'static str,
            local_asn: u32,
            peer_asn: u32,
            rs_client: bool,
            send_rpki_community: bool,
            rpki_state: RpkiValidation,
            input_communities: Vec<u64>,
            expected: Vec<u64>,
        }

        let test_cases = vec![
            TestCase {
                name: "eBGP filters non-transitive",
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: false,
                send_rpki_community: false,
                rpki_state: RpkiValidation::NotFound,
                input_communities: vec![transitive, non_transitive],
                expected: vec![transitive],
            },
            TestCase {
                name: "iBGP keeps all",
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                send_rpki_community: false,
                rpki_state: RpkiValidation::NotFound,
                input_communities: vec![transitive, non_transitive],
                expected: vec![transitive, non_transitive],
            },
            TestCase {
                name: "RS client preserves all (including non-transitive)",
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: true,
                send_rpki_community: false,
                rpki_state: RpkiValidation::NotFound,
                input_communities: vec![transitive, non_transitive],
                expected: vec![transitive, non_transitive],
            },
            TestCase {
                name: "iBGP send_rpki_community attaches RPKI state",
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                send_rpki_community: true,
                rpki_state: RpkiValidation::Valid,
                input_communities: vec![transitive],
                expected: vec![transitive, rpki_valid],
            },
            TestCase {
                name: "iBGP send_rpki_community replaces existing RPKI state",
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                send_rpki_community: true,
                rpki_state: RpkiValidation::NotFound,
                input_communities: vec![transitive, rpki_valid],
                expected: vec![transitive, rpki_not_found],
            },
            TestCase {
                name: "eBGP send_rpki_community does not attach (non-transitive)",
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: false,
                send_rpki_community: true,
                rpki_state: RpkiValidation::Valid,
                input_communities: vec![transitive],
                expected: vec![transitive],
            },
        ];

        for test_case in test_cases {
            let path = Path {
                local_path_id: None,
                remote_path_id: None,
                stale: false,
                rpki_state: test_case.rpki_state,
                attrs: Arc::new(PathAttrs {
                    origin: Origin::IGP,
                    as_path: vec![],
                    next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
                    source: RouteSource::Local,
                    local_pref: None,
                    med: None,
                    atomic_aggregate: false,
                    aggregator: None,
                    communities: vec![],
                    extended_communities: test_case.input_communities,
                    large_communities: vec![],
                    unknown_attrs: vec![],
                    originator_id: None,
                    cluster_list: vec![],
                    ls_attr: None,
                    tunnel_encap: None,
                    partial_attrs: vec![],
                }),
            };

            let ctx = make_peer_export_ctx(
                test_case.local_asn,
                test_case.peer_asn,
                test_case.rs_client,
                false,
                test_case.send_rpki_community,
            );
            let result = build_export_extended_communities(&path, &ctx);
            assert_eq!(
                result, test_case.expected,
                "Test case '{}' failed: expected {:?}, got {:?}",
                test_case.name, test_case.expected, result
            );
        }
    }

    #[test]
    fn test_build_export_unknown_attrs() {
        let transitive_attr = PathAttribute::new(
            PathAttrFlag(attr_flags::OPTIONAL | attr_flags::TRANSITIVE),
            PathAttrValue::Unknown {
                type_code: 200,
                flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                data: vec![0xde, 0xad, 0xbe, 0xef],
            },
        );
        let non_transitive_attr = PathAttribute::new(
            PathAttrFlag(attr_flags::OPTIONAL),
            PathAttrValue::Unknown {
                type_code: 201,
                flags: attr_flags::OPTIONAL,
                data: vec![0xca, 0xfe],
            },
        );

        struct TestCase {
            name: &'static str,
            local_asn: u32,
            peer_asn: u32,
            rs_client: bool,
            expected_count: usize,
        }

        let test_cases = vec![
            TestCase {
                name: "eBGP filters non-transitive unknown attrs",
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: false,
                expected_count: 1, // transitive only
            },
            TestCase {
                name: "iBGP filters non-transitive unknown attrs",
                local_asn: 65000,
                peer_asn: 65000,
                rs_client: false,
                expected_count: 1, // transitive only
            },
            TestCase {
                name: "RS client preserves all unknown attrs (RFC 7947 Section 2.2)",
                local_asn: 65000,
                peer_asn: 65001,
                rs_client: true,
                expected_count: 2,
            },
        ];

        for test_case in test_cases {
            let mut path = make_path(
                RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                vec![],
                NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            );
            path.attrs_mut().unknown_attrs =
                vec![transitive_attr.clone(), non_transitive_attr.clone()];

            let ctx = make_peer_export_ctx(
                test_case.local_asn,
                test_case.peer_asn,
                test_case.rs_client,
                false,
                false,
            );
            let result = build_export_unknown_attrs(&path, &ctx);
            assert_eq!(
                result.len(),
                test_case.expected_count,
                "Test case '{}' failed: expected {} attrs, got {}",
                test_case.name,
                test_case.expected_count,
                result.len()
            );
        }
    }

    #[test]
    fn test_tunnel_encap_sent_only_with_tunnel_encap_send() {
        // IP-in-IP with Tunnel Egress Endpoint 10.0.0.10 (RFC 9012 Section 3.1)
        let tunnel =
            TunnelEncap::from_bytes(&[0, 7, 0, 12, 6, 10, 0, 0, 0, 0, 0, 1, 10, 0, 0, 10]).unwrap();
        let route_target = from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65001, 100);

        // (name, local ASN, peer ASN, rs-client, tunnel-encap-send)
        let cases = [
            ("eBGP", 65000, 65001, false, false),
            ("iBGP", 65000, 65000, false, false),
            ("RS client", 65000, 65001, true, false),
            ("eBGP send", 65000, 65001, false, true),
            ("iBGP send", 65000, 65000, false, true),
            ("RS client send", 65000, 65001, true, true),
        ];
        for (name, local_asn, peer_asn, rs_client, tunnel_encap_send) in cases {
            let mut path = make_path(
                RouteSource::Ebgp {
                    peer_ip: test_ip(1),
                    bgp_id: test_bgp_id(1),
                },
                vec![],
                NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            );
            path.attrs_mut().tunnel_encap = Some(Arc::new(tunnel.clone()));
            path.attrs_mut().extended_communities = vec![route_target, from_encapsulation(7)];

            let mut ctx = make_peer_export_ctx(local_asn, peer_asn, rs_client, false, false);
            ctx.tunnel_encap_send = tunnel_encap_send;
            let route_key = RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(10, 1, 0, 0),
                prefix_length: 24,
            }));
            let attrs = build_export_attrs(&path, &ctx, &route_key).unwrap();
            assert_eq!(attrs.tunnel_encap.is_some(), tunnel_encap_send, "{name}");
            let expected = if tunnel_encap_send {
                vec![route_target, from_encapsulation(7)]
            } else {
                vec![route_target]
            };
            assert_eq!(attrs.extended_communities, expected, "{name}");
        }
    }

    #[test]
    fn test_apply_rr_attributes() {
        let cluster_id = Ipv4Addr::new(1, 1, 1, 1);
        let peer_bgp_id = Ipv4Addr::new(2, 2, 2, 2);

        // Sets ORIGINATOR_ID from source when not present
        let mut path = make_path(
            RouteSource::Ibgp {
                peer_ip: test_ip(1),
                bgp_id: peer_bgp_id,
                rr_client: false,
            },
            vec![],
            NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
        );
        let negotiated: HashSet<AfiSafi> = vec![
            AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            AfiSafi::new(Afi::Ipv6, Safi::Unicast),
        ]
        .into_iter()
        .collect();
        let empty_policies = AfiSafiPolicies::new();
        let ctx = PeerExportContext {
            peer_addr: test_ip(2),
            peer_tx: &tokio::sync::mpsc::unbounded_channel().0,
            session: 0,
            local_asn: 65000,
            peer_asn: 65000,
            local_ipv4: Some(Ipv4Addr::new(1, 1, 1, 1)),
            local_ipv6: None,
            local_link_local: None,
            export_policies: &empty_policies,
            rr_client: false,
            rs_client: false,
            cluster_id,
            send_format: MessageFormat {
                use_4byte_asn: false,
                add_path: AfiSafiMask::NONE,
                afi_safis: AfiSafiMask::ALL,
                is_ebgp: false,
                enhanced_rr: false,
                extended_next_hop: AfiSafiMask::NONE,
            },
            negotiated_afi_safis: &negotiated,
            next_hop_self: false,
            graceful_shutdown: false,
            capabilities: &PeerCapabilities::default(),
            send_rpki_community: false,
            tunnel_encap_send: false,
        };
        let (originator_id, cluster_list) = build_export_rr_attrs(&path, &ctx, true);
        assert_eq!(originator_id, Some(peer_bgp_id));
        assert_eq!(cluster_list, vec![cluster_id]);

        // Preserves existing ORIGINATOR_ID, prepends to CLUSTER_LIST
        let existing_originator = Ipv4Addr::new(3, 3, 3, 3);
        let existing_cluster = Ipv4Addr::new(4, 4, 4, 4);
        let attrs = path.attrs_mut();
        attrs.originator_id = Some(existing_originator);
        attrs.cluster_list = vec![existing_cluster];
        let (originator_id, cluster_list) = build_export_rr_attrs(&path, &ctx, true);
        assert_eq!(originator_id, Some(existing_originator));
        assert_eq!(cluster_list, vec![cluster_id, existing_cluster]);
    }

    #[test]
    fn test_select_paths_rs_route_iteration() {
        let prefix = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        });
        let nh1 = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1));
        let nh2 = NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 2));

        // path1 (best, bgp_id 1.1.1.1): rejected by policy (sourced from test_ip(2))
        // path2 (second-best, bgp_id 1.1.1.2): accepted
        let path1 = make_path(
            RouteSource::Ebgp {
                peer_ip: test_ip(2),
                bgp_id: test_bgp_id(1),
            },
            vec![as_seq(vec![65001])],
            nh1,
        );

        let path2 = make_path(
            RouteSource::Ebgp {
                peer_ip: test_ip(3),
                bgp_id: test_bgp_id(2),
            },
            vec![as_seq(vec![65002])],
            nh2,
        );

        let mut rib = Rib::default();
        for (peer_ip, path) in [(test_ip(2), path1), (test_ip(3), path2)] {
            let mut routes = vec![PendingRoute::Announce(RoutePath::new(
                RouteKey::Prefix(prefix),
                path,
            ))];
            rib.apply_update(peer_ip, &mut routes, &HashMap::new(), |_| {}, |_, _| true);
        }
        let loc_rib = rib.loc_rib();
        assert_eq!(loc_rib.get_all_paths(&RouteKey::Prefix(prefix)).len(), 2);

        let policies = vec![Arc::new(
            Policy::new("test".to_string())
                .with(
                    Statement::new()
                        .when(Condition::Neighbor(test_ip(2)))
                        .then(Action::Reject),
                )
                .with(Statement::new().then(Action::Accept)),
        )];
        let export_policies = test_export_policies(policies);
        let rs_ctx = PeerExportContext {
            export_policies: &export_policies,
            ..make_peer_export_ctx(65000, 65003, true, false, false)
        };
        let non_rs_ctx = PeerExportContext {
            export_policies: &export_policies,
            ..make_peer_export_ctx(65000, 65003, false, false, false)
        };

        // RS client iterates to path2 (passes policy)
        let route_key = RouteKey::Prefix(prefix);
        let result = select_paths_for_export(&route_key, false, loc_rib, &rs_ctx);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].path.attrs.next_hop, nh2);

        // Non-RS client only checks best path (path1) -> rejected
        let result = select_paths_for_export(&route_key, false, loc_rib, &non_rs_ctx);
        assert!(result.is_empty());
    }

    #[test]
    fn test_build_export_communities() {
        let make_path = |communities: Vec<u32>| Path {
            local_path_id: None,
            remote_path_id: None,
            stale: false,
            rpki_state: RpkiValidation::NotFound,
            attrs: Arc::new(PathAttrs {
                origin: Origin::IGP,
                as_path: vec![],
                next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
                source: RouteSource::Local,
                local_pref: None,
                med: None,
                atomic_aggregate: false,
                aggregator: None,
                communities,
                extended_communities: vec![],
                large_communities: vec![],
                unknown_attrs: vec![],
                originator_id: None,
                cluster_list: vec![],
                ls_attr: None,
                tunnel_encap: None,
                partial_attrs: vec![],
            }),
        };

        struct TestCase {
            name: &'static str,
            graceful_shutdown: bool,
            input_communities: Vec<u32>,
            expected: Vec<u32>,
        }

        let other_community = 0x00010064u32; // 1:100
        let gshut = community::GRACEFUL_SHUTDOWN;

        let test_cases = vec![
            TestCase {
                name: "flag off, empty",
                graceful_shutdown: false,
                input_communities: vec![],
                expected: vec![],
            },
            TestCase {
                name: "flag on, empty: GRACEFUL_SHUTDOWN added",
                graceful_shutdown: true,
                input_communities: vec![],
                expected: vec![gshut],
            },
            TestCase {
                name: "flag on, already present: no duplicate",
                graceful_shutdown: true,
                input_communities: vec![gshut],
                expected: vec![gshut],
            },
            TestCase {
                name: "flag off, other community preserved unchanged",
                graceful_shutdown: false,
                input_communities: vec![other_community],
                expected: vec![other_community],
            },
            TestCase {
                name: "flag on, other community: GRACEFUL_SHUTDOWN appended",
                graceful_shutdown: true,
                input_communities: vec![other_community],
                expected: vec![other_community, gshut],
            },
        ];

        for test_case in test_cases {
            let path = make_path(test_case.input_communities);
            let mut ctx = make_peer_export_ctx(65001, 65002, false, false, false);
            ctx.graceful_shutdown = test_case.graceful_shutdown;
            let result = build_export_communities(&path, &ctx);
            assert_eq!(
                result, test_case.expected,
                "Test case '{}' failed",
                test_case.name
            );
        }
    }

    #[test]
    fn test_is_ebgp_is_ibgp() {
        let ebgp_ctx = make_peer_export_ctx(65001, 65002, false, false, false);
        assert!(ebgp_ctx.is_ebgp());
        assert!(!ebgp_ctx.is_ibgp());

        let ibgp_ctx = make_peer_export_ctx(65001, 65001, false, false, false);
        assert!(!ibgp_ctx.is_ebgp());
        assert!(ibgp_ctx.is_ibgp());
    }
}
