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

use super::metrics::MetricsSnapshot;
use super::{AdminState, BgpServer, BmpOp, BmpPeerIdentity, BmpPeerStats, LastSession, PeerInfo};
use crate::bgp::log::{debug, info, warn};
use crate::bgp::metrics;
use crate::bgp::peer::{BgpState, PeerCapabilities, PeerOp, PendingRoute};
use crate::bgp::policy::{AfiSafiPolicies, PolicyResult};
use crate::bgp::rpki::vrp::{Vrp, VrpTable};
use crate::bgp::table::rib_loc::RouteDelta;
use crate::bgp::table::{
    filter_and_mark_llgr_stale, Path, PathAttrs, RouteKey, DEFAULT_LOCAL_PREF,
};
use crate::bgp::types::PeerDownReason;
use crate::bgp::wire::community;
use crate::bgp::wire::ext_community::is_rpki_state_community;
use crate::bgp::wire::msg_notification::{BgpError, CeaseSubcode, NotificationMessage};
use crate::bgp::wire::msg_open::OpenMessage;
use crate::bgp::wire::msg_open_types::StaleFilter;
use crate::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use crate::bgp::wire::msg_update::NextHopAddr;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{AddPathSend, MaxPrefixAction, MaxPrefixSetting, PeerConfig};
use crate::net::{
    get_interface_link_local, interface_ipv4_for_ipv6, interface_ipv6_for_ipv4, IpNetwork,
};
use crate::telemetry::{MetricRecord, Unit};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tokio::sync::{oneshot, OwnedSemaphorePermit};

// Server operations sent from peer tasks to the main server loop
pub enum ServerOp {
    PeerStateChanged {
        peer_ip: IpAddr,
        state: BgpState,
        /// The peer task's session number.
        session: u64,
    },
    PeerHandshakeComplete {
        peer_ip: IpAddr,
        asn: u32,
    },
    /// Connection info sent when peer establishes
    PeerConnectionInfo {
        peer_ip: IpAddr,
        local_addr: IpAddr,
        local_port: u16,
        remote_port: u16,
        sent_open: OpenMessage,
        received_open: OpenMessage,
        negotiated_capabilities: PeerCapabilities,
    },
    PeerUpdate {
        peer_ip: IpAddr,
        routes: Vec<PendingRoute>,
        /// One of the peer's route update permits. Dropping the op returns
        /// it.
        permit: Option<OwnedSemaphorePermit>,
    },
    PeerDisconnected {
        peer_ip: IpAddr,
        reason: PeerDownReason,
        gr_afi_safis: Vec<AfiSafi>,
    },
    /// Set peer's admin state (e.g., when max prefix limit exceeded)
    SetAdminState {
        peer_ip: IpAddr,
        state: AdminState,
    },
    /// Route Refresh request from peer
    RouteRefresh {
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
        received_at: Instant,
    },
    /// RFC 7313: Beginning of Route Refresh from peer
    RouteRefreshBoRR {
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
    },
    /// RFC 7313: End of Route Refresh from peer
    RouteRefreshEoRR {
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
    },
    /// Graceful Restart timer expired for a peer (RFC 4724)
    GracefulRestartTimerExpired {
        peer_ip: IpAddr,
        /// RFC 9494: LLGR-capable AFI/SAFIs and their stale times from peer capability
        llgr_afi_safis: Vec<(AfiSafi, u32)>,
    },
    /// RFC 9494: Long-Lived Graceful Restart stale timer expired for a peer's AFI/SAFI
    LlgrTimerExpired {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// RFC 7313: Enhanced route refresh stale TTL expired for a peer's AFI/SAFI
    EnhancedRrStaleTimerExpired {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// Graceful Restart completed for a peer (all EORs received)
    GracefulRestartComplete {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// Server signals peer that loc-rib has been sent
    LocalRibSent {
        peer_ip: IpAddr,
        afi_safi: AfiSafi,
    },
    /// Query BMP statistics for all established peers
    GetBmpStatistics {
        response: oneshot::Sender<Vec<BmpPeerStats>>,
    },
    /// Query server-owned gauges for a Prometheus scrape
    GetMetricsSnapshot {
        response: oneshot::Sender<MetricsSnapshot>,
    },
    /// VRP table update from RtrManager (RPKI).
    VrpUpdate {
        added: Vec<Vrp>,
        removed: Vec<Vrp>,
    },
    /// A metric for the server to emit.
    Metric(MetricRecord),
}

impl BgpServer {
    pub(crate) async fn handle_server_op(&mut self, op: ServerOp) {
        match op {
            ServerOp::PeerStateChanged {
                peer_ip,
                state,
                session,
            } => {
                self.handle_peer_state_changed(peer_ip, state, session)
                    .await;
            }
            ServerOp::PeerHandshakeComplete { peer_ip, asn } => {
                self.handle_peer_handshake_complete(peer_ip, asn);
            }
            ServerOp::PeerUpdate {
                peer_ip,
                routes,
                permit: _permit,
            } => {
                self.handle_peer_update(peer_ip, routes).await;
            }
            ServerOp::PeerConnectionInfo {
                peer_ip,
                local_addr,
                local_port,
                remote_port,
                sent_open,
                received_open,
                negotiated_capabilities,
            } => {
                self.handle_peer_connection_info(
                    peer_ip,
                    local_addr,
                    local_port,
                    remote_port,
                    sent_open,
                    received_open,
                    negotiated_capabilities,
                );
            }
            ServerOp::PeerDisconnected {
                peer_ip,
                reason,
                gr_afi_safis,
            } => {
                self.handle_peer_disconnected(peer_ip, reason, gr_afi_safis)
                    .await;
            }
            ServerOp::SetAdminState { peer_ip, state } => {
                if let Some(peer) = self.peers.get_mut(&peer_ip) {
                    peer.admin_state = state;
                }
            }
            ServerOp::RouteRefresh {
                peer_ip,
                afi,
                safi,
                received_at,
            } => {
                self.handle_route_refresh(peer_ip, afi, safi, received_at)
                    .await;
            }
            ServerOp::RouteRefreshBoRR { peer_ip, afi, safi } => {
                self.handle_route_refresh_borr(peer_ip, afi, safi).await;
            }
            ServerOp::RouteRefreshEoRR { peer_ip, afi, safi } => {
                self.handle_route_refresh_eorr(peer_ip, afi, safi).await;
            }
            ServerOp::GracefulRestartTimerExpired {
                peer_ip,
                llgr_afi_safis,
            } => {
                self.handle_gr_timer_expired(peer_ip, llgr_afi_safis).await;
            }
            ServerOp::GracefulRestartComplete { peer_ip, afi_safi } => {
                info!(%peer_ip, %afi_safi, "Graceful Restart completed for AFI/SAFI");
                self.clear_stale_afi_safi(peer_ip, afi_safi).await;
            }
            ServerOp::LlgrTimerExpired { peer_ip, afi_safi } => {
                info!(%peer_ip, %afi_safi, "LLGR stale timer expired");
                self.clear_stale_afi_safi(peer_ip, afi_safi).await;
            }
            ServerOp::EnhancedRrStaleTimerExpired { peer_ip, afi_safi } => {
                self.handle_enhanced_rr_stale_expired(peer_ip, afi_safi)
                    .await;
            }
            ServerOp::LocalRibSent { peer_ip, afi_safi } => {
                if let Some(peer) = self.peers.get(&peer_ip) {
                    if let Some(peer_tx) = peer.established_peer_tx() {
                        let _ = peer_tx.send(PeerOp::LocalRibSent {
                            session: peer.conn.session,
                            afi_safi,
                        });
                    }
                }
            }
            ServerOp::GetBmpStatistics { response } => {
                self.handle_get_bmp_statistics(response);
            }
            ServerOp::GetMetricsSnapshot { response } => {
                let _ = response.send(self.collect_metrics_snapshot());
            }
            ServerOp::VrpUpdate { added, removed } => {
                self.handle_vrp_update(added, removed).await;
            }
            ServerOp::Metric(record) => self.telemetry.emit(record),
        }
    }

    async fn handle_peer_state_changed(&mut self, peer_ip: IpAddr, state: BgpState, session: u64) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };

        peer.conn.state = state;
        peer.conn.session = session;
        peer.conn.state_changed_at = Some(Instant::now());
        peer.conn.established_at = (state == BgpState::Established).then(SystemTime::now);
        if state == BgpState::Established {
            peer.last_session = peer.conn.asn.map(|asn| LastSession {
                asn,
                local_addr: peer.conn.conn_info.as_ref().map(|ci| ci.local_addr),
            });
        }
        info!(%peer_ip, ?state, "peer state changed");

        // When peer becomes Established, send BMP PeerUp and propagate all routes
        if state == BgpState::Established {
            self.handle_peer_established(peer_ip).await;
        }
    }

    fn handle_peer_handshake_complete(&mut self, peer_ip: IpAddr, asn: u32) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };
        peer.conn.asn = Some(asn);
        self.refresh_peer_policies(peer_ip);
        info!(%peer_ip, asn, "peer handshake complete");
    }

    /// Rebuild a peer's import and export policies from its config.
    pub(super) fn refresh_peer_policies(&mut self, peer_ip: IpAddr) {
        let Some(asn) = self.peers.get(&peer_ip).and_then(PeerInfo::last_known_asn) else {
            return;
        };
        let Some(peer_config) = self.config.find_peer(peer_ip) else {
            return;
        };
        let (import_policies, export_policies) =
            self.build_peer_policies(peer_config, asn != self.config.asn);
        if let Some(peer) = self.peers.get_mut(&peer_ip) {
            peer.import_policies = import_policies;
            peer.export_policies = export_policies;
        }
    }

    /// Resolve (import, export) policy maps for every configured family.
    /// Falls back to IPv4 Unicast if no families are configured (RFC 4760).
    fn build_peer_policies(
        &self,
        peer_config: &PeerConfig,
        is_ebgp: bool,
    ) -> (AfiSafiPolicies, AfiSafiPolicies) {
        let mut by_family: HashMap<AfiSafi, (&[String], &[String])> = peer_config
            .afi_safis
            .iter()
            .map(|c| {
                (
                    AfiSafi::new(c.afi, c.safi),
                    (c.import_policy.as_slice(), c.export_policy.as_slice()),
                )
            })
            .collect();
        if by_family.is_empty() {
            by_family.insert(AfiSafi::new(Afi::Ipv4, Safi::Unicast), (&[], &[]));
        }

        let mut import_policies = AfiSafiPolicies::new();
        let mut export_policies = AfiSafiPolicies::new();
        for (family, (imports, exports)) in by_family {
            import_policies.insert(family, self.resolve_policies(imports, is_ebgp));
            export_policies.insert(family, self.resolve_policies(exports, is_ebgp));
        }
        (import_policies, export_policies)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_peer_connection_info(
        &mut self,
        peer_ip: IpAddr,
        local_addr: IpAddr,
        local_port: u16,
        remote_port: u16,
        sent_open: OpenMessage,
        received_open: OpenMessage,
        negotiated_capabilities: PeerCapabilities,
    ) {
        let local_link_local = self
            .config
            .find_peer(peer_ip)
            .and_then(|cfg| cfg.interface.as_ref())
            .and_then(|iface| get_interface_link_local(iface).ok());
        let (local_ipv4, local_ipv6) = match local_addr {
            IpAddr::V4(local) => (Some(local), interface_ipv6_for_ipv4(local)),
            IpAddr::V6(local) => (interface_ipv4_for_ipv6(local), Some(local)),
        };

        if let Some(peer) = self.peers.get_mut(&peer_ip) {
            peer.conn.bgp_id = Some(received_open.bgp_identifier);
            peer.conn.conn_info = Some(super::ConnectionInfo {
                sent_open,
                received_open,
                local_addr,
                local_port,
                remote_port,
                local_ipv4,
                local_ipv6,
                local_link_local,
            });
            peer.conn.capabilities = Some(negotiated_capabilities);
        }
    }

    async fn handle_peer_disconnected(
        &mut self,
        peer_ip: IpAddr,
        reason: PeerDownReason,
        gr_afi_safis: Vec<AfiSafi>,
    ) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };

        peer.conn.reset();
        self.rib.clear_adj_rib_out(peer_ip);
        peer.rr_stale_timers.cancel_all();
        info!(%peer_ip, ?gr_afi_safis, "peer session ended");

        // RFC 4724 Section 4.2: only families in the GR capability are retained
        let delta = self.rib.retain_families(peer_ip, &gr_afi_safis);
        self.propagate_routes(delta).await;

        // Delete routes still stale from the previous restart (RFC 4724
        // Section 4.2). Families in the LLGR phase keep theirs (RFC 9494).
        let llgr_families: HashSet<AfiSafi> = self
            .peers
            .get(&peer_ip)
            .map(|peer_info| peer_info.llgr_timers.keys().into_iter().collect())
            .unwrap_or_default();
        let previously_stale: Vec<AfiSafi> = self
            .peers
            .get(&peer_ip)
            .map(|peer_info| {
                gr_afi_safis
                    .iter()
                    .filter(|afi_safi| {
                        peer_info.gr_stale_afi_safis.contains(afi_safi)
                            && !llgr_families.contains(afi_safi)
                    })
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        let delta = self.sweep_stale_routes(peer_ip, &previously_stale);
        self.propagate_routes(delta).await;

        for afi_safi in &gr_afi_safis {
            let count = self.rib.mark_stale(peer_ip, *afi_safi);
            debug!(%peer_ip, %afi_safi, count, "marked routes as stale");
        }
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.gr_stale_afi_safis = gr_afi_safis.iter().copied().collect();
        }

        // BMP: Peer Down notification (only if a PeerUp was emitted and no
        // Established connection remains).
        self.bmp_peer_down_if_ended(peer_ip, reason);
    }

    /// Emit a BMP PeerDown if the peer's session just ended: a PeerUp was
    /// outstanding and no connection is Established anymore. Idempotent; clears
    /// the stored session identity so the next establishment emits a PeerUp.
    fn bmp_peer_down_if_ended(&mut self, peer_ip: IpAddr, reason: PeerDownReason) {
        let Some(peer) = self.peers.get(&peer_ip) else {
            return;
        };
        if peer.established_conn().is_some() {
            return;
        }
        let Some(identity) = peer.bmp_session else {
            return;
        };
        self.broadcast_bmp(BmpOp::PeerDown {
            peer_ip,
            peer_as: identity.peer_as,
            peer_bgp_id: identity.peer_bgp_id,
            reason,
            use_4byte_asn: identity.use_4byte_asn,
        });
        if let Some(peer) = self.peers.get_mut(&peer_ip) {
            peer.bmp_session = None;
        }
    }

    /// Handle peer reaching Established state - BMP PeerUp, route propagation, GR stale handling
    async fn handle_peer_established(&mut self, peer_ip: IpAddr) {
        let Some(peer) = self.peers.get(&peer_ip) else {
            return;
        };

        // Get the established connection
        let Some(conn) = peer.established_conn() else {
            return;
        };

        // Extract capabilities and peer_tx before propagate_routes.
        // Capabilities are always present for an established connection.
        let Some(capabilities) = conn.capabilities.clone() else {
            return;
        };
        let peer_tx = peer.peer_tx.clone();
        let session = conn.session;

        // BMP PeerUp: emit once per session.
        let peer_up = if peer.bmp_session.is_none() {
            match (conn.asn, conn.bgp_id, &conn.conn_info) {
                (Some(asn), Some(bgp_id), Some(conn_info)) => Some((
                    BmpPeerIdentity {
                        peer_as: asn,
                        peer_bgp_id: bgp_id,
                        use_4byte_asn: peer.supports_4byte_asn(),
                    },
                    conn_info.clone(),
                )),
                _ => None,
            }
        } else {
            None
        };

        if let Some((identity, conn_info)) = peer_up {
            self.broadcast_bmp(BmpOp::PeerUp {
                peer_ip,
                peer_as: identity.peer_as,
                peer_bgp_id: identity.peer_bgp_id,
                local_addr: conn_info.local_addr,
                local_port: conn_info.local_port,
                remote_port: conn_info.remote_port,
                sent_open: conn_info.sent_open,
                received_open: conn_info.received_open,
                use_4byte_asn: identity.use_4byte_asn,
            });
            if let Some(peer) = self.peers.get_mut(&peer_ip) {
                peer.bmp_session = Some(identity);
            }
        }

        // RFC 7947: Warn if route-server client doesn't have ADD-PATH enabled
        if let Some(cfg) = self.config.find_peer(peer_ip) {
            if cfg.rs_client && matches!(cfg.add_path_send, AddPathSend::Disabled) {
                warn!(
                    %peer_ip,
                    "Route server could hide paths without add-path. Enable add-path send."
                );
            }
        }

        self.sweep_stale(peer_ip, &capabilities).await;

        // Send full loc-rib to the newly established peer
        let negotiated_afi_safis = capabilities.afi_safis();
        for afi_safi in &negotiated_afi_safis {
            let start = Instant::now();
            self.resend_routes_to_peer(peer_ip, afi_safi.afi, afi_safi.safi);
            self.telemetry.metric(
                metrics::INITIAL_ADVERTISEMENT_MILLISECONDS,
                start.elapsed().as_millis() as u64,
                Unit::Milliseconds,
                &[("Peer", &peer_ip), ("AfiSafi", afi_safi)],
                &[&["Peer"], &["AfiSafi"], &["Peer", "AfiSafi"]],
                &[],
            );
        }

        // Signal that loc-rib has been sent for all negotiated AFI/SAFIs
        for afi_safi in &negotiated_afi_safis {
            let _ = peer_tx.send(PeerOp::LocalRibSent {
                session,
                afi_safi: *afi_safi,
            });
        }
    }

    /// Remove every route learned from the peer, stale ones included, and
    /// stop the LLGR timers that would expire them.
    pub(crate) async fn remove_peer_routes(&mut self, peer_ip: IpAddr) {
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.llgr_timers.cancel_all();
            peer_info.gr_stale_afi_safis.clear();
        }
        let delta = self.rib.remove_peer(peer_ip);
        self.propagate_routes(delta).await;
    }

    /// Remove the peer's stale paths of the AFI/SAFIs.
    fn sweep_stale_routes(&mut self, peer_ip: IpAddr, afi_safis: &[AfiSafi]) -> RouteDelta {
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info
                .gr_stale_afi_safis
                .retain(|afi_safi| !afi_safis.contains(afi_safi));
        }
        self.rib.sweep_stale(peer_ip, afi_safis)
    }

    /// GR timer expired: sweep non-LLGR stale routes, transition LLGR-capable ones.
    async fn handle_gr_timer_expired(
        &mut self,
        peer_ip: IpAddr,
        llgr_afi_safis: Vec<(AfiSafi, u32)>,
    ) {
        info!(%peer_ip, "Graceful Restart timer expired");

        let stale_afi_safis = self.rib.stale_afi_safis(peer_ip);
        // No stale routes left (e.g. removed by DisablePeer): don't start LLGR timers.
        if stale_afi_safis.is_empty() {
            return;
        }

        // RFC 9494 Section 4.2: LLST=0 means no LLGR phase for that AFI/SAFI.
        let llgr_map: HashMap<AfiSafi, u32> = llgr_afi_safis
            .into_iter()
            .filter(|(afi_safi, llst)| {
                if *llst == 0 {
                    info!(
                        "Peer {}: LLGR disabled for {:?} (LLST=0)",
                        peer_ip, afi_safi
                    );
                    return false;
                }
                true
            })
            .collect();

        let (llgr, gr): (Vec<_>, Vec<_>) = stale_afi_safis
            .iter()
            .partition(|afi_safi| llgr_map.contains_key(afi_safi));

        // GR-only: sweep stale routes immediately. LLGR: transition and schedule expiry.
        let mut delta = self.sweep_stale_routes(peer_ip, &gr);
        delta.extend(self.rib.apply_llgr(peer_ip, &llgr));

        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            for (afi_safi, llst) in llgr_map {
                // RFC 9494 Section 4.2: a running LLST timer is not restarted.
                if peer_info.llgr_timers.contains(&afi_safi) {
                    continue;
                }
                peer_info.llgr_timers.run(
                    afi_safi,
                    llst as u64,
                    ServerOp::LlgrTimerExpired { peer_ip, afi_safi },
                    self.op_tx.clone(),
                );
            }
        }
        self.propagate_routes(delta).await;
    }

    /// Cancel LLGR timer (if any) and sweep remaining stale routes for this AFI/SAFI.
    async fn clear_stale_afi_safi(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) {
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.llgr_timers.cancel(&afi_safi);
        }

        let delta = self.sweep_stale_routes(peer_ip, &[afi_safi]);
        self.propagate_routes(delta).await;
    }

    /// Sweep stale routes on reconnect (GR + LLGR) and propagate.
    async fn sweep_stale(&mut self, peer_ip: IpAddr, capabilities: &PeerCapabilities) {
        let mut delta = self.sweep_gr_stale(peer_ip, capabilities);
        delta.extend(self.sweep_llgr_stale(peer_ip, capabilities));
        self.propagate_routes(delta).await;
    }

    /// RFC 4724 Section 4.2: Sweep stale routes where F-bit=0,
    /// AFI/SAFI is absent from GR cap, or no GR cap at all.
    fn sweep_gr_stale(&mut self, peer_ip: IpAddr, capabilities: &PeerCapabilities) -> RouteDelta {
        let stale = self.rib.stale_afi_safis(peer_ip);
        let to_clear: Vec<AfiSafi> = match &capabilities.graceful_restart {
            Some(cap) => cap.filter_stale(stale),
            None => stale.into_iter().collect(),
        };
        self.sweep_stale_routes(peer_ip, &to_clear)
    }

    /// RFC 9494 Section 4.2: Abort LLGR timers and sweep stale routes where
    /// F-bit=0, AFI/SAFI is absent from LLGR cap, or no LLGR cap at all.
    fn sweep_llgr_stale(&mut self, peer_ip: IpAddr, capabilities: &PeerCapabilities) -> RouteDelta {
        let Some(peer_info) = self.peers.get_mut(&peer_ip) else {
            return RouteDelta::new();
        };
        let stale: HashSet<AfiSafi> = peer_info.llgr_timers.keys().into_iter().collect();
        let to_clear: Vec<AfiSafi> = match &capabilities.llgr {
            Some(cap) => cap.filter_stale(stale),
            None => stale.into_iter().collect(),
        };
        for afi_safi in &to_clear {
            peer_info.llgr_timers.cancel(afi_safi);
        }
        self.sweep_stale_routes(peer_ip, &to_clear)
    }

    /// Server-initiated session teardown for max-prefix exceeded.
    /// Server owns all state; peer just sends the NOTIFICATION and closes TCP.
    async fn handle_max_prefix_terminate(&mut self, peer_ip: IpAddr) {
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            return;
        };

        // Extract peer_tx and BMP info before mutating
        let peer_tx = peer.established_peer_tx().cloned();
        let bmp_info = peer
            .established_conn()
            .and_then(|c| match (c.asn, c.bgp_id) {
                (Some(asn), Some(bgp_id)) => Some((asn, bgp_id, peer.supports_4byte_asn())),
                _ => None,
            });

        // Server handles all state cleanup
        peer.admin_state = AdminState::PrefixLimitReached;
        self.rib.clear_adj_rib_out(peer_ip);
        // PeerDown is sent below, not again when the peer reports the disconnect
        peer.bmp_session = None;

        // Reset session state to Idle
        if peer.conn.state == BgpState::Established {
            peer.conn.reset();
        }

        // Tell peer to send NOTIFICATION and close TCP
        if let Some(tx) = peer_tx {
            let _ = tx.send(PeerOp::AutomaticStop(CeaseSubcode::MaxPrefixesReached));
        }

        // Remove the peer's routes and propagate withdrawals
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.gr_stale_afi_safis.clear();
        }
        let delta = self.rib.remove_peer(peer_ip);
        self.propagate_routes(delta).await;

        // BMP PeerDown
        if let Some((peer_as, peer_bgp_id, use_4byte_asn)) = bmp_info {
            self.broadcast_bmp(BmpOp::PeerDown {
                peer_ip,
                peer_as,
                peer_bgp_id,
                reason: PeerDownReason::LocalNotification(NotificationMessage::new(
                    BgpError::Cease(CeaseSubcode::MaxPrefixesReached),
                    vec![],
                )),
                use_4byte_asn,
            });
        }

        info!(%peer_ip, "max prefix terminate: session torn down");
    }

    async fn handle_route_refresh(
        &mut self,
        peer_ip: IpAddr,
        afi: Afi,
        safi: Safi,
        received_at: Instant,
    ) {
        let Some(peer_info) = self.peers.get_mut(&peer_ip) else {
            return;
        };
        // A resend that started after the request was received answers it
        let afi_safi = AfiSafi::new(afi, safi);
        if peer_info
            .last_resend
            .get(&afi_safi)
            .is_some_and(|started| received_at < *started)
        {
            debug!(%peer_ip, %afi_safi, "ROUTE_REFRESH already answered by a later resend");
            return;
        }
        let start = Instant::now();
        peer_info.last_resend.insert(afi_safi, start);

        info!(%peer_ip, ?afi, ?safi, "processing ROUTE_REFRESH");

        let enhanced = self
            .peers
            .get(&peer_ip)
            .and_then(|p| p.established_conn())
            .is_some_and(|c| c.has_enhanced_route_refresh());

        if enhanced {
            self.send_enhanced_route_refresh(peer_ip, afi, safi);
        } else {
            self.resend_routes_to_peer(peer_ip, afi, safi);
        }

        self.telemetry.metric(
            metrics::ROUTE_REFRESH_PROCESSING_MILLISECONDS,
            start.elapsed().as_millis() as u64,
            Unit::Milliseconds,
            &[("Peer", &peer_ip), ("AfiSafi", &AfiSafi::new(afi, safi))],
            &[&["Peer"], &["AfiSafi"], &["Peer", "AfiSafi"]],
            &[],
        );
    }

    /// RFC 7313: Wrap route resend with BoRR/EoRR demarcation.
    fn send_enhanced_route_refresh(&mut self, peer_ip: IpAddr, afi: Afi, safi: Safi) {
        let peer_tx = self
            .peers
            .get(&peer_ip)
            .and_then(|p| p.established_peer_tx())
            .cloned();

        let Some(peer_tx) = peer_tx else { return };

        let _ = peer_tx.send(PeerOp::SendRouteRefresh {
            afi,
            safi,
            subtype: RouteRefreshSubtype::BoRR,
        });
        self.resend_routes_to_peer(peer_ip, afi, safi);
        let _ = peer_tx.send(PeerOp::SendRouteRefresh {
            afi,
            safi,
            subtype: RouteRefreshSubtype::EoRR,
        });
    }

    /// RFC 7313: Mark all routes from peer as stale for the given AFI/SAFI.
    async fn handle_route_refresh_borr(&mut self, peer_ip: IpAddr, afi: Afi, safi: Safi) {
        let afi_safi = AfiSafi::new(afi, safi);
        let count = self.rib.mark_stale(peer_ip, afi_safi);
        info!(%peer_ip, ?afi, ?safi, count, "BoRR: marked routes stale (RFC 7313)");

        if let Some(ttl) = self.config.enhanced_rr_stale_ttl {
            if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
                peer_info.rr_stale_timers.run(
                    afi_safi,
                    ttl,
                    ServerOp::EnhancedRrStaleTimerExpired { peer_ip, afi_safi },
                    self.op_tx.clone(),
                );
            }
        }
    }

    /// RFC 7313: Sweep remaining stale routes from peer for the given AFI/SAFI.
    async fn handle_route_refresh_eorr(&mut self, peer_ip: IpAddr, afi: Afi, safi: Safi) {
        let afi_safi = AfiSafi::new(afi, safi);
        if let Some(peer_info) = self.peers.get_mut(&peer_ip) {
            peer_info.rr_stale_timers.cancel(&afi_safi);
        }
        let delta = self.sweep_stale_routes(peer_ip, &[afi_safi]);
        let removed = delta.changed.len();
        if removed > 0 {
            info!(%peer_ip, ?afi, ?safi, removed, "EoRR: purged stale routes (RFC 7313)");
        } else {
            info!(%peer_ip, ?afi, ?safi, "EoRR: no stale routes to purge (RFC 7313)");
        }
        self.propagate_routes(delta).await;
    }

    /// RFC 7313: Stale TTL expired without receiving EoRR. Sweep remaining stale routes.
    async fn handle_enhanced_rr_stale_expired(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) {
        info!(%peer_ip, %afi_safi, "enhanced RR stale TTL expired (RFC 7313)");
        let delta = self.sweep_stale_routes(peer_ip, &[afi_safi]);
        self.propagate_routes(delta).await;
    }

    /// Process a peer UPDATE on the server: validate AFI/SAFIs, treat-as-withdraw
    /// routes that fail a check, store in adj-rib-in, enforce max-prefix, then
    /// apply the routes.
    async fn handle_peer_update(&mut self, peer_ip: IpAddr, mut routes: Vec<PendingRoute>) {
        let Some(checks) = self.ingress_checks(peer_ip) else {
            return;
        };
        let Some(peer) = self.peers.get(&peer_ip) else {
            return;
        };
        let Some(conn) = peer.established_conn() else {
            return;
        };
        let negotiated_afi_safis = conn
            .capabilities
            .as_ref()
            .map(|c| c.multiprotocol.clone())
            .unwrap_or_default();
        let bmp_peer = (conn.asn, conn.bgp_id);

        // AFI/SAFI validation (RFC 4760 Section 7)
        drop_unnegotiated_routes(peer_ip, &mut routes, &negotiated_afi_safis);

        let local_asn = self.config.asn;
        let peer_cfg = self.config.find_peer(peer_ip).cloned().unwrap_or_default();
        let max_prefix_for_family: HashMap<AfiSafi, MaxPrefixSetting> = routes
            .iter()
            .map(|route| route.route_key().afi_safi())
            .collect::<HashSet<_>>()
            .into_iter()
            .filter_map(|af| peer_cfg.effective_max_prefix(&af).map(|s| (af, s)))
            .collect();
        let limits: HashMap<AfiSafi, usize> = max_prefix_for_family
            .iter()
            .map(|(family, setting)| (*family, setting.limit as usize))
            .collect();
        // Treat-as-withdraw routes that fail a check, so they neither stay in
        // adj-rib-in nor count toward max-prefix
        checks.withdraw_invalid(&mut routes);

        // Store routes in adj-rib-in in arrival order (RFC 4271 3.2:
        // "unprocessed"), scrub eBGP attributes, then apply import policy.
        let import_policies = peer.import_policies.clone();
        let vrp_table = &self.vrp_table;
        let (delta, over_limit) = self.rib.apply_update(
            peer_ip,
            &mut routes,
            &limits,
            |routes| checks.scrub(routes),
            |route_key, path| apply_import(vrp_table, local_asn, &import_policies, route_key, path),
        );

        // Max-prefix: each family uses its own override or falls back to the
        // peer-level setting.
        for family in &over_limit {
            let Some(setting) = max_prefix_for_family.get(family) else {
                continue;
            };
            warn!(%peer_ip, %family, limit = setting.limit, "max prefix limit exceeded");
            if matches!(setting.action, MaxPrefixAction::Terminate) && peer_cfg.allow_automatic_stop
            {
                self.handle_max_prefix_terminate(peer_ip).await;
                return;
            }
            warn!(%peer_ip, %family, "discarding new prefixes over the limit");
        }

        info!(%peer_ip, "UPDATE processing complete");
        self.propagate_routes(delta).await;

        // BMP route monitoring (uses validated routes, not pre-validation snapshot)
        if let (Some(asn), Some(bgp_id)) = bmp_peer {
            let (bmp_announced, bmp_withdrawn) = PendingRoute::split(&routes);
            self.send_bmp_route_monitoring(peer_ip, asn, bgp_id, &bmp_withdrawn, &bmp_announced);
        }
    }

    /// Handle VRP table update from RtrManager. Apply diff to VrpTable and
    /// re-run import policy on the adj-rib-in routes the changed VRPs cover.
    async fn handle_vrp_update(&mut self, added: Vec<Vrp>, removed: Vec<Vrp>) {
        info!(
            added = added.len(),
            removed = removed.len(),
            "applying VRP update"
        );

        self.vrp_table.add(&added);
        self.vrp_table.remove(&removed);

        // Adj-rib-in, not loc-rib: it also holds routes rejected as Invalid.
        let mut changed = VrpTable::new();
        changed.add(&added);
        changed.add(&removed);
        let affected = self.affected_prefixes(&changed);
        if affected.is_empty() {
            return;
        }

        info!(
            affected_prefixes = affected.len(),
            "re-evaluating routes after VRP change"
        );

        let keys: Vec<RouteKey> = affected.into_iter().map(RouteKey::Prefix).collect();
        let delta = self.reevaluate_routes(Some(&keys));
        if delta.has_changes() {
            self.propagate_routes(delta).await;
        }
    }

    /// Re-run import policy on one peer's adj-rib-in, on the routes at
    /// `keys` or on all of them. Stale paths of families in the LLGR phase
    /// get the LLGR treatment again (RFC 9494 Section 4.2).
    pub(super) fn reapply_import_policy(
        &mut self,
        peer_ip: IpAddr,
        keys: Option<&[RouteKey]>,
    ) -> RouteDelta {
        let local_asn = self.config.asn;
        let vrp_table = &self.vrp_table;
        let Some(peer) = self.peers.get(&peer_ip) else {
            return RouteDelta::new();
        };
        // No session yet, so no routes.
        let Some(checks) = self.ingress_checks(peer_ip) else {
            return RouteDelta::new();
        };
        let import_policies = &peer.import_policies;
        let llgr_families: HashSet<AfiSafi> = peer.llgr_timers.keys().into_iter().collect();
        // adj-rib-in holds paths as received: repeat the UPDATE-time checks.
        self.rib.reimport(
            peer_ip,
            keys,
            |routes| {
                checks.withdraw_invalid(routes);
                checks.scrub(routes);
            },
            |route_key, path| {
                if !apply_import(vrp_table, local_asn, import_policies, route_key, path) {
                    return false;
                }
                if path.stale && llgr_families.contains(&route_key.afi_safi()) {
                    return filter_and_mark_llgr_stale(path);
                }
                true
            },
        )
    }

    /// Re-run import policy on every peer's adj-rib-in, on the routes at
    /// `keys` or on all of them.
    pub(super) fn reevaluate_routes(&mut self, keys: Option<&[RouteKey]>) -> RouteDelta {
        let peer_ips: Vec<IpAddr> = self.peers.keys().copied().collect();
        let mut delta = RouteDelta::new();
        for peer_ip in peer_ips {
            delta.extend(self.reapply_import_policy(peer_ip, keys));
        }
        delta
    }

    /// Prefixes in any peer's adj-rib-in covered by a VRP in `changed`.
    fn affected_prefixes(&self, changed: &VrpTable) -> HashSet<IpNetwork> {
        let mut affected = HashSet::new();
        for &peer_ip in self.peers.keys() {
            let Some(adj_rib_in) = self.rib.adj_rib_in(peer_ip) else {
                continue;
            };
            for route in adj_rib_in.routes(None) {
                if let RouteKey::Prefix(prefix) = route.key {
                    if !changed.covering_vrps(prefix).is_empty() {
                        affected.insert(prefix);
                    }
                }
            }
        }
        affected
    }

    /// UPDATE-time checks for the peer's last established session, None if
    /// it never had one.
    fn ingress_checks(&self, peer_ip: IpAddr) -> Option<IngressChecks> {
        let session = self.peers.get(&peer_ip)?.last_session?;
        let peer_cfg = self.config.find_peer(peer_ip).cloned().unwrap_or_default();
        Some(IngressChecks {
            peer_ip,
            peer_asn: session.asn,
            local_asn: self.config.asn,
            local_addr: session.local_addr,
            local_bgp_id: self.config.router_id,
            cluster_id: self.config.cluster_id(),
            enforce_first_as: peer_cfg.enforce_first_as,
        })
    }
}

/// Drop announcements in AFI/SAFIs not negotiated with the peer.
fn drop_unnegotiated_routes(
    peer_ip: IpAddr,
    routes: &mut Vec<PendingRoute>,
    negotiated: &HashSet<AfiSafi>,
) {
    if negotiated.is_empty() {
        return;
    }
    let mut dropped = HashSet::new();
    routes.retain(|route| match route {
        PendingRoute::Announce(route_path) if !negotiated.contains(&route_path.key.afi_safi()) => {
            dropped.insert(route_path.key.afi_safi());
            false
        }
        _ => true,
    });
    for afi_safi in dropped {
        warn!(%peer_ip, %afi_safi, "ignoring routes for non-negotiated AFI/SAFI");
    }
}

/// RFC 4271 Section 6.3: Check first AS in path matches peer ASN. The path
/// already has AS4_PATH merged (RFC 6793 Section 4.2.3). An empty path fails.
fn check_first_as(path: &Path, peer_asn: u32, peer_ip: IpAddr) -> bool {
    let leftmost_as = path
        .as_path()
        .first()
        .and_then(|segment| segment.asn_list.first());
    let Some(&leftmost_as) = leftmost_as else {
        warn!(
            %peer_ip,
            peer_asn,
            "AS_PATH is empty, treat-as-withdraw per RFC 7606"
        );
        return false;
    };
    if leftmost_as != peer_asn {
        warn!(
            %peer_ip,
            leftmost_as,
            peer_asn,
            "AS_PATH first AS does not match peer AS, treat-as-withdraw per RFC 7606"
        );
        return false;
    }
    true
}

/// Checks and edits applied to a peer's announcements before import policy.
struct IngressChecks {
    peer_ip: IpAddr,
    peer_asn: u32,
    local_asn: u32,
    local_addr: Option<IpAddr>,
    local_bgp_id: Ipv4Addr,
    cluster_id: Ipv4Addr,
    enforce_first_as: bool,
}

impl IngressChecks {
    fn is_ebgp(&self) -> bool {
        self.peer_asn != self.local_asn
    }

    /// Treat-as-withdraw routes that fail a check.
    fn withdraw_invalid(&self, routes: &mut [PendingRoute]) {
        let is_ebgp = self.is_ebgp();
        withdraw_invalid_routes(routes, |path| {
            (is_ebgp && self.enforce_first_as && !check_first_as(path, self.peer_asn, self.peer_ip))
                || is_next_hop_local(path, self.local_addr)
                || has_as_path_loop(path, self.local_asn)
                || (!is_ebgp && has_route_reflector_loop(path, self.local_bgp_id, self.cluster_id))
        });
    }

    /// eBGP attribute scrubbing.
    fn scrub(&self, routes: &mut [PendingRoute]) {
        if self.is_ebgp() {
            scrub_ebgp_pending_routes(routes);
        }
    }
}

/// Turn announcements whose path fails `is_invalid` into withdrawals. A batch
/// can hold several UPDATEs, so each attribute set (shared by one UPDATE's
/// NLRI) is checked once.
fn withdraw_invalid_routes(routes: &mut [PendingRoute], is_invalid: impl Fn(&Path) -> bool) {
    let mut verdicts: HashMap<*const PathAttrs, bool> = HashMap::new();
    for route in routes.iter_mut() {
        let PendingRoute::Announce(route_path) = route else {
            continue;
        };
        let invalid = *verdicts
            .entry(Arc::as_ptr(&route_path.path.attrs))
            .or_insert_with(|| is_invalid(&route_path.path));
        if invalid {
            *route =
                PendingRoute::Withdraw((route_path.key.clone(), route_path.path.remote_path_id));
        }
    }
}

/// RFC 4456/8097/8326: Scrub non-transitive attrs and apply GRACEFUL_SHUTDOWN.
fn scrub_ebgp_pending_routes(routes: &mut [PendingRoute]) {
    for route in routes {
        if let PendingRoute::Announce(route_path) = route {
            let path = Arc::make_mut(&mut route_path.path);
            let attrs = path.attrs_mut();
            attrs.originator_id = None;
            attrs.cluster_list.clear();
            attrs
                .extended_communities
                .retain(|ec| !is_rpki_state_community(*ec));
            if attrs.communities.contains(&community::GRACEFUL_SHUTDOWN) {
                attrs.local_pref = Some(0);
            }
        }
    }
}

/// RFC 4271 5.1.3a: NEXT_HOP must not be local address.
fn is_next_hop_local(path: &Path, local_addr: Option<IpAddr>) -> bool {
    let Some(local_ip) = local_addr else {
        return false;
    };
    match (&path.attrs.next_hop, local_ip) {
        (NextHopAddr::Ipv4(nh), IpAddr::V4(local)) => nh == &local,
        (NextHopAddr::Ipv6(nh), IpAddr::V6(local)) => nh == &local,
        _ => false,
    }
}

/// RFC 4271 9.1.2: AS_PATH must not contain local ASN.
fn has_as_path_loop(path: &Path, local_asn: u32) -> bool {
    path.as_path()
        .iter()
        .any(|seg| seg.asn_list.contains(&local_asn))
}

/// RFC 4456 Section 8: Check for route reflector loop.
fn has_route_reflector_loop(path: &Path, local_bgp_id: Ipv4Addr, cluster_id: Ipv4Addr) -> bool {
    if path.originator_id() == Some(local_bgp_id) {
        return true;
    }
    path.cluster_list().contains(&cluster_id)
}

/// Shared import policy evaluation: stamp RPKI validation state, run the
/// import policies for the route's AFI/SAFI, then set default LOCAL_PREF.
fn apply_import(
    vrp_table: &VrpTable,
    local_asn: u32,
    import_policies: &AfiSafiPolicies,
    route_key: &RouteKey,
    path: &mut Path,
) -> bool {
    if let RouteKey::Prefix(prefix) = route_key {
        let origin = path.origin_as().unwrap_or(local_asn);
        path.rpki_state = vrp_table.validate(*prefix, origin);
    }
    let policies = import_policies
        .get(&route_key.afi_safi())
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    let mut accepted = false;
    for policy in policies {
        match policy.evaluate(route_key, path) {
            PolicyResult::Accept => {
                accepted = true;
                break;
            }
            PolicyResult::Reject => break,
            PolicyResult::Continue => continue,
        }
    }
    // Defaulted after policy, only for routes that still have none.
    if path.attrs.local_pref.is_none() {
        path.attrs_mut().local_pref = Some(DEFAULT_LOCAL_PREF);
    }
    accepted
}
