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

use super::config::{
    block_text, canonical_ls_nlri, change_config, commit_config, remove_originate, save_originates,
};
use super::metrics::STATS_TIMEOUT;
use super::Error;
use super::{
    bmp_route_format, AdminState, BgpServer, BmpOp, BmpPeerStats, ConfigSnapshot, GetPeerResponse,
    GetPeersResponse, PeerInfo, PolicyDirection, ResetType, Table,
};
use crate::bgp::log::info;
use crate::bgp::peer::{PeerOp, PeerStatistics};
use crate::bgp::policy::DefinedSetType;
use crate::bgp::table::{PathAttrs, Rib, Route, RouteKey};
use crate::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{
    bmp_block_from_config, peer_block_from_config, policy_definition_to_block,
    rpki_block_from_config, AsPathSetConfig, BmpConfig, CommunitySetConfig, DefinedSetConfig,
    NeighborSetConfig, PeerConfig, PolicyDefinitionConfig, PrefixMatchConfig, PrefixSetConfig,
    RpkiCacheConfig, StatementConfig,
};
use crate::conf::language::{parse, push_block, push_stmt, remove_stmts, set_stmt};
use crate::conf::language_bgp::{
    BgpServiceBody, BodyStmt, FamilyDirective, FamilyDirectiveKey, OriginateLsRoute,
    OriginateRoute, PeerBlock, PeerKey, Setting,
};
use crate::net::IpNetwork;

use crate::conf::fs::config_hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::bgp::rpki::manager::{RpkiCacheState, RpkiOp};
use crate::bgp::rpki::vrp::{RpkiValidation, Vrp};

/// Map a DefinedSetConfig to its DefinedSetType.
fn defined_set_type(set: &DefinedSetConfig) -> DefinedSetType {
    match set {
        DefinedSetConfig::PrefixSet(_) => DefinedSetType::PrefixSet,
        DefinedSetConfig::NeighborSet(_) => DefinedSetType::NeighborSet,
        DefinedSetConfig::AsPathSet(_) => DefinedSetType::AsPathSet,
        DefinedSetConfig::CommunitySet(_) => DefinedSetType::CommunitySet,
        DefinedSetConfig::ExtCommunitySet(_) => DefinedSetType::ExtCommunitySet,
        DefinedSetConfig::LargeCommunitySet(_) => DefinedSetType::LargeCommunitySet,
    }
}

// Management operations that can be sent to the BGP server
pub enum MgmtOp {
    AddPeer {
        addr: IpAddr,
        config: PeerConfig,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemovePeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    DisablePeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    EnablePeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    ResetPeer {
        addr: IpAddr,
        reset_type: ResetType,
        afi: Option<Afi>,
        safi: Option<Safi>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    /// Originate routes, saved as `originate` and `originate-ls` entries in
    /// one config change.
    AddRoutes {
        routes: Vec<(RouteKey, PathAttrs)>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveRoute {
        key: Box<RouteKey>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    GetPeers {
        response: oneshot::Sender<Result<Vec<GetPeersResponse>, Error>>,
    },
    GetPeer {
        addr: IpAddr,
        response: oneshot::Sender<Result<GetPeerResponse, Error>>,
    },
    GetRoutes {
        table: Table,
        afi_safi: Option<AfiSafi>,
        response: oneshot::Sender<Result<Vec<Route>, Error>>,
    },
    GetRoutesStream {
        table: Table,
        afi_safi: Option<AfiSafi>,
        tx: mpsc::UnboundedSender<Route>,
    },
    GetPeersStream {
        tx: mpsc::UnboundedSender<GetPeersResponse>,
    },
    GetServerInfo {
        response: oneshot::Sender<Result<(IpAddr, u16, u64, u64), Error>>,
    },
    AddBmpServer {
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveBmpServer {
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    GetBmpServers {
        response: oneshot::Sender<Result<Vec<String>, Error>>,
    },
    // Policy Management
    AddDefinedSet {
        set: DefinedSetConfig,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveDefinedSet {
        set_type: DefinedSetType,
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
    },
    ListDefinedSets {
        set_type: Option<DefinedSetType>,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<DefinedSetConfig>, Error>>,
    },
    AddPolicy {
        name: String,
        statements: Vec<StatementConfig>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemovePolicy {
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
    },
    ListPolicies {
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<PolicyInfoResponse>, Error>>,
    },
    SetPolicyAssignment {
        peer_addr: IpAddr,
        family: AfiSafi,
        direction: PolicyDirection,
        policy_names: Vec<String>,
        response: oneshot::Sender<Result<(), Error>>,
    },
    SetPeerGracefulShutdown {
        addr: IpAddr,
        enabled: bool,
        response: oneshot::Sender<Result<(), Error>>,
    },
    // RPKI Cache Management
    AddRpkiCache {
        config: RpkiCacheConfig,
        response: oneshot::Sender<Result<(), Error>>,
    },
    RemoveRpkiCache {
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
    },
    GetRpkiCaches {
        response: oneshot::Sender<Result<(Vec<RpkiCacheState>, usize), Error>>,
    },
    GetRpkiValidation {
        prefix: IpNetwork,
        origin_as: u32,
        response: oneshot::Sender<Result<(RpkiValidation, Vec<Vrp>), Error>>,
    },
    /// The running config text and its hash.
    GetConfig {
        response: oneshot::Sender<Result<ConfigSnapshot, Error>>,
    },
    /// Replace the whole config. Rejected with `Error::Conflict` if
    /// `expected_hash` is set and the running config doesn't have it. Replies with
    /// the new hash.
    ApplyConfig {
        text: String,
        expected_hash: Option<String>,
        response: oneshot::Sender<Result<String, Error>>,
    },
    /// Stop the server. Replies once peers got Cease and tasks stopped.
    Shutdown {
        response: oneshot::Sender<Result<(), Error>>,
    },
}

#[derive(Debug, Clone)]
pub struct PolicyInfoResponse {
    pub name: String,
    pub statements: Vec<StatementConfig>,
}

impl BgpServer {
    pub(crate) async fn handle_mgmt_op(&mut self, req: MgmtOp, bind_addr: SocketAddr) {
        match req {
            MgmtOp::AddPeer {
                addr,
                config,
                response,
            } => {
                self.handle_add_peer(addr, config, response, bind_addr)
                    .await;
            }
            MgmtOp::RemovePeer { addr, response } => {
                self.handle_remove_peer(addr, response, bind_addr).await;
            }
            MgmtOp::DisablePeer { addr, response } => {
                self.handle_disable_peer(addr, response, bind_addr).await;
            }
            MgmtOp::EnablePeer { addr, response } => {
                self.handle_enable_peer(addr, response, bind_addr).await;
            }
            MgmtOp::ResetPeer {
                addr,
                reset_type,
                afi,
                safi,
                response,
            } => {
                self.handle_reset_peer(addr, reset_type, afi, safi, response)
                    .await;
            }
            MgmtOp::AddRoutes { routes, response } => {
                let _ = response.send(self.handle_add_routes(routes, bind_addr).await);
            }
            MgmtOp::RemoveRoute { key, response } => {
                let _ = response.send(self.handle_remove_route(*key, bind_addr).await);
            }
            MgmtOp::GetPeers { response } => {
                self.handle_get_peers(response);
            }
            MgmtOp::GetPeer { addr, response } => {
                self.handle_get_peer(addr, response);
            }
            MgmtOp::GetRoutes {
                table,
                afi_safi,
                response,
            } => {
                let _ = response.send(self.get_routes(table, afi_safi));
            }
            MgmtOp::GetRoutesStream {
                table,
                afi_safi,
                tx,
            } => {
                if let Ok(routes) = self.get_routes(table, afi_safi) {
                    for route in routes {
                        if tx.send(route).is_err() {
                            break;
                        }
                    }
                }
            }
            MgmtOp::GetPeersStream { tx } => {
                self.handle_get_peers_stream(tx);
            }
            MgmtOp::GetServerInfo { response } => {
                let num_routes = self.rib.loc_rib().len() as u64;
                let num_paths = self.rib.loc_rib().paths_len() as u64;
                let _ = response.send(Ok((
                    self.local_addr,
                    self.local_port,
                    num_routes,
                    num_paths,
                )));
            }
            MgmtOp::AddBmpServer {
                addr,
                statistics_timeout,
                response,
            } => {
                self.handle_add_bmp_server(addr, statistics_timeout, response, bind_addr)
                    .await;
            }
            MgmtOp::RemoveBmpServer { addr, response } => {
                self.handle_remove_bmp_server(addr, response, bind_addr)
                    .await;
            }
            MgmtOp::GetBmpServers { response } => {
                self.handle_get_bmp_servers(response);
            }
            MgmtOp::AddDefinedSet { set, response } => {
                self.handle_add_defined_set(set, response, bind_addr).await;
            }
            MgmtOp::RemoveDefinedSet {
                set_type,
                name,
                response,
            } => {
                self.handle_remove_defined_set(set_type, name, response, bind_addr)
                    .await;
            }
            MgmtOp::ListDefinedSets {
                set_type,
                name,
                response,
            } => {
                self.handle_list_defined_sets(set_type, name, response);
            }
            MgmtOp::AddPolicy {
                name,
                statements,
                response,
            } => {
                self.handle_add_policy(name, statements, response, bind_addr)
                    .await;
            }
            MgmtOp::RemovePolicy { name, response } => {
                self.handle_remove_policy(name, response, bind_addr).await;
            }
            MgmtOp::ListPolicies { name, response } => {
                self.handle_list_policies(name, response);
            }
            MgmtOp::SetPolicyAssignment {
                peer_addr,
                family,
                direction,
                policy_names,
                response,
            } => {
                self.handle_set_policy_assignment(
                    peer_addr,
                    family,
                    direction,
                    policy_names,
                    response,
                    bind_addr,
                )
                .await;
            }
            MgmtOp::SetPeerGracefulShutdown {
                addr,
                enabled,
                response,
            } => {
                self.handle_set_peer_graceful_shutdown(addr, enabled, response, bind_addr)
                    .await;
            }
            MgmtOp::AddRpkiCache { config, response } => {
                self.handle_add_rpki_cache(config, response, bind_addr)
                    .await;
            }
            MgmtOp::RemoveRpkiCache { addr, response } => {
                self.handle_remove_rpki_cache(addr, response, bind_addr)
                    .await;
            }
            MgmtOp::GetRpkiCaches { response } => {
                self.handle_get_rpki_caches(response).await;
            }
            MgmtOp::GetRpkiValidation {
                prefix,
                origin_as,
                response,
            } => {
                self.handle_get_rpki_validation(prefix, origin_as, response);
            }
            MgmtOp::GetConfig { response } => {
                let text = block_text(&self.config_body);
                let _ = response.send(Ok(ConfigSnapshot {
                    hash: config_hash(&text),
                    text,
                }));
            }
            MgmtOp::ApplyConfig {
                text,
                expected_hash,
                response,
            } => {
                let result = self
                    .handle_apply_config(text, expected_hash, bind_addr)
                    .await;
                let _ = response.send(result);
            }
            // Handled by the server loop, which exits after it.
            MgmtOp::Shutdown { response } => {
                let _ = response.send(Ok(()));
            }
        }
    }

    /// Replace the whole config with `text` if the running config still
    /// has `expected_hash`. Returns the new hash.
    async fn handle_apply_config(
        &mut self,
        text: String,
        expected_hash: Option<String>,
        bind_addr: SocketAddr,
    ) -> Result<String, Error> {
        let current = config_hash(&block_text(&self.config_body));
        if let Some(expected) = expected_hash {
            if expected != current {
                return Err(Error::Conflict(format!(
                    "expected hash {}, running config has {}",
                    expected, current
                )));
            }
        }
        let invalid = |e: String| Error::InvalidArgument(format!("failed to parse config: {}", e));
        let root = parse(&text).map_err(|e| invalid(e.to_string()))?;
        let body = root
            .bgp()
            .cloned()
            .ok_or_else(|| invalid("missing 'service bgp' block".to_string()))?;
        commit_config(self, body, bind_addr).await?;
        Ok(config_hash(&block_text(&self.config_body)))
    }

    async fn handle_add_peer(
        &mut self,
        peer_ip: IpAddr,
        mut config: PeerConfig,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        info!(peer_addr = %peer_ip, "adding peer via request");
        if self.peers.contains_key(&peer_ip) {
            let _ = response.send(Err(Error::PeerExists(peer_ip)));
            return;
        }
        config.address = peer_ip.to_string();
        config.fill_name();
        let block = peer_block_from_config(&config);
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, BodyStmt::Peer(block));
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    async fn handle_remove_peer(
        &mut self,
        peer_ip: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        info!(peer_ip = %peer_ip, "removing peer via request");
        if !self.peers.contains_key(&peer_ip) {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        }
        let Some(name) = self.config.find_peer(peer_ip).map(|peer| peer.name.clone()) else {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        };
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(
                &mut body.items,
                |stmt| matches!(stmt, BodyStmt::Peer(peer) if peer.name == name),
            );
        };
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    async fn handle_disable_peer(
        &mut self,
        peer_ip: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        let result = self
            .change_peer_config(peer_ip, bind_addr, |block| {
                block.set(PeerKey::AdminDown, Setting::AdminDown(true))
            })
            .await;
        let _ = response.send(result);
    }

    async fn handle_set_peer_graceful_shutdown(
        &mut self,
        peer_ip: IpAddr,
        enabled: bool,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        let result = self
            .change_peer_config(peer_ip, bind_addr, |block| match enabled {
                true => block.set(PeerKey::GracefulShutdown, Setting::GracefulShutdown(true)),
                false => {
                    block.unset(PeerKey::GracefulShutdown);
                }
            })
            .await;
        let _ = response.send(result);
    }

    /// Clear admin-down, and start a session stopped at runtime (e.g. by
    /// the max-prefix limit) even when the config doesn't change.
    async fn handle_enable_peer(
        &mut self,
        peer_ip: IpAddr,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        let result = self
            .change_peer_config(peer_ip, bind_addr, |block| {
                block.unset(PeerKey::AdminDown);
            })
            .await;
        if result.is_err() {
            let _ = response.send(result);
            return;
        }
        let stopped = self
            .peers
            .get(&peer_ip)
            .is_some_and(|peer| peer.admin_state != AdminState::Up);
        if stopped {
            let passive = self
                .config
                .find_peer(peer_ip)
                .is_some_and(|cfg| cfg.passive_mode);
            self.admin_start_peer(peer_ip, passive);
        }
        let _ = response.send(Ok(()));
    }

    /// Change a configured peer's `peer` block with `edit`.
    async fn change_peer_config(
        &mut self,
        peer_ip: IpAddr,
        bind_addr: SocketAddr,
        edit: impl FnOnce(&mut PeerBlock),
    ) -> Result<(), Error> {
        let name = self
            .config
            .find_peer(peer_ip)
            .map(|peer| peer.name.clone())
            .ok_or(Error::PeerNotFound(peer_ip))?;
        let edit = |body: &mut BgpServiceBody| {
            if let Some(block) = body.peers_mut().find(|block| block.name == name) {
                edit(block);
            }
        };
        change_config(self, edit, bind_addr).await
    }

    async fn handle_reset_peer(
        &mut self,
        peer_ip: IpAddr,
        reset_type: ResetType,
        afi: Option<Afi>,
        safi: Option<Safi>,
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        let Some(entry) = self.peers.get(&peer_ip) else {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        };

        // Only allow soft reset on Established peers
        let Some(caps) = entry
            .established_conn()
            .and_then(|conn| conn.capabilities.as_ref())
        else {
            let _ = response.send(Err(Error::PeerNotEstablished(peer_ip)));
            return;
        };
        let negotiated = caps.afi_safis();

        // Determine which AFI/SAFIs to reset based on parameters
        let afi_safis: Vec<AfiSafi> = match (afi, safi) {
            // Both specified: validate it's negotiated
            (Some(afi), Some(safi)) => {
                let requested = AfiSafi::new(afi, safi);
                if !negotiated.contains(&requested) {
                    let _ = response.send(Err(Error::FailedPrecondition(format!(
                        "AFI/SAFI {:?}/{:?} not negotiated with peer {}",
                        afi, safi, peer_ip
                    ))));
                    return;
                }
                vec![requested]
            }

            // Any parameter unset: filter negotiated capabilities
            _ => negotiated
                .into_iter()
                .filter(|cap| {
                    afi.is_none_or(|a| cap.afi == a) && safi.is_none_or(|s| cap.safi == s)
                })
                .collect(),
        };

        match reset_type {
            ResetType::SoftIn => {
                self.handle_reset_soft_in(peer_ip, &afi_safis, Some(response));
            }
            ResetType::SoftOut => {
                self.handle_reset_soft_out(peer_ip, &afi_safis, response);
            }
            ResetType::Soft => {
                self.handle_reset_soft_in(peer_ip, &afi_safis, None);
                self.handle_reset_soft_out(peer_ip, &afi_safis, response);
            }
            ResetType::Hard => {
                self.handle_reset_hard(peer_ip, response);
            }
        }
    }

    fn handle_reset_hard(&mut self, peer_ip: IpAddr, response: oneshot::Sender<Result<(), Error>>) {
        let Some(peer) = self.peers.get(&peer_ip) else {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        };

        // Hard reset only applies to the established connection
        let Some(peer_tx) = peer.established_peer_tx() else {
            let _ = response.send(Err(Error::PeerNotEstablished(peer_ip)));
            return;
        };

        if peer_tx.send(PeerOp::HardReset).is_err() {
            let _ = response.send(Err(Error::Internal(format!(
                "failed to send hard reset to peer {}",
                peer_ip
            ))));
            return;
        }

        info!(%peer_ip, "hard reset initiated");
        let _ = response.send(Ok(()));
    }

    fn handle_reset_soft_in(
        &mut self,
        peer_ip: IpAddr,
        afi_safis: &[AfiSafi],
        response: Option<oneshot::Sender<Result<(), Error>>>,
    ) {
        if let Some(peer_tx) = self
            .peers
            .get(&peer_ip)
            .and_then(|p| p.established_peer_tx())
        {
            for afi_safi in afi_safis {
                let _ = peer_tx.send(PeerOp::SendRouteRefresh {
                    afi: afi_safi.afi,
                    safi: afi_safi.safi,
                    subtype: RouteRefreshSubtype::Normal,
                });
            }
        }
        if let Some(resp) = response {
            let _ = resp.send(Ok(()));
        }
    }

    fn handle_reset_soft_out(
        &mut self,
        peer_ip: IpAddr,
        afi_safis: &[AfiSafi],
        response: oneshot::Sender<Result<(), Error>>,
    ) {
        for afi_safi in afi_safis {
            self.resend_routes_to_peer(peer_ip, afi_safi.afi, afi_safi.safi);
        }
        let _ = response.send(Ok(()));
    }

    async fn handle_add_routes(
        &mut self,
        routes: Vec<(RouteKey, PathAttrs)>,
        bind_addr: SocketAddr,
    ) -> Result<(), Error> {
        let identifier = self.config.bgp_ls.instance_id;
        let mut ip_entries = Vec::new();
        let mut ls_entries = Vec::new();
        for (key, attrs) in routes {
            match key {
                RouteKey::Prefix(prefix) => {
                    let entry = OriginateRoute::from_route(&prefix, &attrs)
                        .map_err(Error::InvalidArgument)?;
                    ip_entries.push((prefix, entry));
                }
                RouteKey::LinkState(nlri) => {
                    let entry = OriginateLsRoute::from_route(&nlri, &attrs)
                        .map_err(Error::InvalidArgument)?;
                    let (nlri, _) = entry.to_route(identifier).map_err(Error::InvalidArgument)?;
                    ls_entries.push((nlri, entry));
                }
            }
        }
        save_originates(self, ip_entries, ls_entries, bind_addr).await
    }

    async fn handle_remove_route(
        &mut self,
        key: RouteKey,
        bind_addr: SocketAddr,
    ) -> Result<(), Error> {
        info!(?key, "removing route via request");
        let key = match key {
            RouteKey::LinkState(nlri) => {
                match canonical_ls_nlri(&nlri, self.config.bgp_ls.instance_id) {
                    Ok(canonical) => RouteKey::LinkState(Box::new(canonical)),
                    Err(_) => RouteKey::LinkState(nlri),
                }
            }
            key => key,
        };
        if remove_originate(self, &key, bind_addr).await? {
            return Ok(());
        }
        let delta = self.rib.remove_local_route(&key);
        self.propagate_routes(delta).await;
        Ok(())
    }

    fn peer_summary(&self, addr: IpAddr, entry: &PeerInfo) -> GetPeersResponse {
        let cfg = self.config.find_peer(addr);
        GetPeersResponse {
            name: cfg.map(|c| c.name.clone()).unwrap_or_default(),
            address: addr.to_string(),
            asn: entry.conn.asn.or_else(|| cfg.and_then(|c| c.asn)),
            state: entry.conn.state,
            admin_state: entry.admin_state,
            import_policies: cfg.map(|c| c.import_policy_names()).unwrap_or_default(),
            export_policies: cfg.map(|c| c.export_policy_names()).unwrap_or_default(),
            established_at: entry.conn.established_at,
        }
    }

    fn handle_get_peers(&self, response: oneshot::Sender<Result<Vec<GetPeersResponse>, Error>>) {
        let peers: Vec<GetPeersResponse> = self
            .peers
            .iter()
            .map(|(addr, entry)| self.peer_summary(*addr, entry))
            .collect();
        let _ = response.send(Ok(peers));
    }

    fn handle_get_peer(
        &self,
        peer_ip: IpAddr,
        response: oneshot::Sender<Result<GetPeerResponse, Error>>,
    ) {
        let (Some(entry), Some(cfg)) = (self.peers.get(&peer_ip), self.config.find_peer(peer_ip))
        else {
            let _ = response.send(Err(Error::PeerNotFound(peer_ip)));
            return;
        };

        let stats_rx = entry.request_statistics();
        let adj_rib_in_count = self.adj_rib_in_count(peer_ip);
        let (asn, state) = (entry.conn.asn, entry.conn.state);
        let mut reply = GetPeerResponse {
            name: cfg.name.clone(),
            address: peer_ip.to_string(),
            asn: asn.or(cfg.asn),
            state,
            admin_state: entry.admin_state,
            import_policies: cfg.import_policy_names(),
            export_policies: cfg.export_policy_names(),
            established_at: entry.conn.established_at,
            statistics: PeerStatistics::default(),
            config: cfg.clone(),
        };

        // Off the server loop: a peer task stuck on a full socket doesn't
        // answer. Its counters read zero on timeout.
        tokio::spawn(async move {
            if let Some(stats_rx) = stats_rx {
                if let Ok(Ok(stats)) = timeout(STATS_TIMEOUT, stats_rx).await {
                    reply.statistics = stats;
                }
            }
            reply.statistics.adj_rib_in_count = adj_rib_in_count;
            let _ = response.send(Ok(reply));
        });
    }

    fn get_routes(&self, table: Table, afi_safi: Option<AfiSafi>) -> Result<Vec<Route>, Error> {
        match table {
            Table::Loc => Ok(self
                .rib
                .loc_rib()
                .get_routes(afi_safi)
                .into_iter()
                .cloned()
                .collect()),
            Table::AdjIn(peer_ip) => self.get_adj_rib_in(peer_ip, afi_safi),
            Table::AdjOut(peer_ip) => self.get_adj_rib_out(peer_ip, afi_safi),
        }
    }

    fn handle_get_peers_stream(&self, tx: mpsc::UnboundedSender<GetPeersResponse>) {
        for (addr, entry) in self.peers.iter() {
            if tx.send(self.peer_summary(*addr, entry)).is_err() {
                break;
            }
        }
    }

    async fn handle_add_bmp_server(
        &mut self,
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        if self.bmp_tasks.contains_key(&addr) {
            let _ = response.send(Err(Error::AlreadyExists(format!(
                "BMP server {} already exists",
                addr
            ))));
            return;
        }
        let bmp = BmpConfig {
            address: addr.to_string(),
            statistics_timeout,
        };
        let block = BodyStmt::BmpServer(bmp_block_from_config(&bmp));
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    async fn handle_remove_bmp_server(
        &mut self,
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        if !self.bmp_tasks.contains_key(&addr) {
            let _ = response.send(Err(Error::NotFound(format!(
                "BMP server not found: {}",
                addr
            ))));
            return;
        }
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(&mut body.items, |stmt| {
                matches!(stmt, BodyStmt::BmpServer(bmp)
                    if bmp.address.parse::<SocketAddr>().ok() == Some(addr))
            });
        };
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    fn handle_get_bmp_servers(&self, response: oneshot::Sender<Result<Vec<String>, Error>>) {
        let addrs: Vec<String> = self.bmp_tasks.keys().map(|a| a.to_string()).collect();
        let _ = response.send(Ok(addrs));
    }

    pub(super) fn handle_get_bmp_statistics(&self, response: oneshot::Sender<Vec<BmpPeerStats>>) {
        let mut stats = Vec::new();

        for (peer_ip, peer_info) in self.get_established_peers() {
            let Some(conn) = peer_info.established_conn() else {
                continue;
            };
            let Some(asn) = conn.asn else {
                continue;
            };
            let Some(bgp_id) = conn.bgp_id else {
                continue;
            };

            stats.push(BmpPeerStats {
                peer_ip,
                peer_as: asn,
                peer_bgp_id: bgp_id,
                adj_rib_in_count: self.adj_rib_in_count(peer_ip),
            });
        }

        let _ = response.send(stats);
    }

    async fn handle_add_rpki_cache(
        &mut self,
        config: RpkiCacheConfig,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        let addr: SocketAddr = match config.address.parse() {
            Ok(a) => a,
            Err(e) => {
                let _ = response.send(Err(Error::InvalidArgument(format!(
                    "invalid RPKI cache address '{}': {}",
                    config.address, e
                ))));
                return;
            }
        };
        if self
            .config
            .rpki_caches
            .iter()
            .any(|c| c.address.parse::<SocketAddr>().ok() == Some(addr))
        {
            let _ = response.send(Err(Error::AlreadyExists(format!(
                "RPKI cache {} already exists",
                addr
            ))));
            return;
        }
        let block = BodyStmt::RpkiCache(rpki_block_from_config(&config));
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    async fn handle_remove_rpki_cache(
        &mut self,
        addr: SocketAddr,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        let exists = self
            .config
            .rpki_caches
            .iter()
            .any(|c| c.address.parse::<SocketAddr>().ok() == Some(addr));
        if !exists {
            let _ = response.send(Err(Error::NotFound(format!(
                "RPKI cache {} not found",
                addr
            ))));
            return;
        }
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(&mut body.items, |stmt| {
                matches!(stmt, BodyStmt::RpkiCache(rpki)
                    if rpki.address.parse::<SocketAddr>().ok() == Some(addr))
            });
        };
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    async fn handle_get_rpki_caches(
        &self,
        response: oneshot::Sender<Result<(Vec<RpkiCacheState>, usize), Error>>,
    ) {
        let vrp_table_len = self.vrp_table.len();

        let Some(rpki_tx) = &self.rpki_tx else {
            let _ = response.send(Ok((vec![], vrp_table_len)));
            return;
        };

        let (state_tx, state_rx) = oneshot::channel();
        if rpki_tx
            .send(RpkiOp::GetState { response: state_tx })
            .is_err()
        {
            let _ = response.send(Ok((vec![], vrp_table_len)));
            return;
        }

        match state_rx.await {
            Ok(state) => {
                let _ = response.send(Ok((state.caches, vrp_table_len)));
            }
            Err(_) => {
                let _ = response.send(Ok((vec![], vrp_table_len)));
            }
        }
    }

    fn handle_get_rpki_validation(
        &self,
        prefix: IpNetwork,
        origin_as: u32,
        response: oneshot::Sender<Result<(RpkiValidation, Vec<Vrp>), Error>>,
    ) {
        let validation = self.vrp_table.validate(prefix, origin_as);
        let covering = self.vrp_table.covering_vrps(prefix);
        let _ = response.send(Ok((validation, covering)));
    }

    async fn handle_add_defined_set(
        &mut self,
        set: DefinedSetConfig,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        if self
            .policy_ctx
            .defined_sets
            .contains(defined_set_type(&set), set.name())
        {
            let _ = response.send(Err(Error::AlreadyExists(format!(
                "defined set '{}' already exists",
                set.name()
            ))));
            return;
        }
        let block = match set.block() {
            Ok(block) => block,
            Err(err) => {
                let _ = response.send(Err(Error::InvalidArgument(err)));
                return;
            }
        };
        let edit = |body: &mut BgpServiceBody| push_block(&mut body.items, block);
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    async fn handle_remove_defined_set(
        &mut self,
        set_type: DefinedSetType,
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        for (policy_name, policy) in &self.policy_ctx.policies {
            if self.policy_references_set(policy, set_type, &name) {
                let _ = response.send(Err(Error::FailedPrecondition(format!(
                    "cannot remove {}: referenced by policy '{}'",
                    set_type.as_str(),
                    policy_name
                ))));
                return;
            }
        }
        // Idempotent: succeeds even if the set doesn't exist.
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(&mut body.items, |stmt| {
                let set_name = match (set_type, stmt) {
                    (DefinedSetType::PrefixSet, BodyStmt::PrefixList(set)) => &set.name,
                    (DefinedSetType::AsPathSet, BodyStmt::AsPathSet(set)) => &set.name,
                    (DefinedSetType::CommunitySet, BodyStmt::CommunitySet(set)) => &set.name,
                    (DefinedSetType::ExtCommunitySet, BodyStmt::ExtCommunitySet(set)) => &set.name,
                    (DefinedSetType::NeighborSet, BodyStmt::NeighborSet(set)) => &set.name,
                    (DefinedSetType::LargeCommunitySet, BodyStmt::LargeCommunitySet(set)) => {
                        &set.name
                    }
                    _ => return false,
                };
                *set_name == name
            });
        };
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    fn handle_list_defined_sets(
        &self,
        set_type: Option<DefinedSetType>,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<DefinedSetConfig>, Error>>,
    ) {
        let mut results = Vec::new();

        // Collect prefix sets
        if set_type.is_none() || set_type == Some(DefinedSetType::PrefixSet) {
            for (set_name, prefix_set) in &self.policy_ctx.defined_sets.prefix_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let prefixes = prefix_set
                    .prefixes
                    .iter()
                    .map(|pm| PrefixMatchConfig {
                        prefix: pm.network.to_string(),
                        masklength_range: if pm.min_len == pm.max_len {
                            None
                        } else {
                            Some(format!("{}..{}", pm.min_len, pm.max_len))
                        },
                    })
                    .collect();

                results.push(DefinedSetConfig::PrefixSet(PrefixSetConfig {
                    name: set_name.clone(),
                    prefixes,
                }));
            }
        }

        // Collect neighbor sets
        if set_type.is_none() || set_type == Some(DefinedSetType::NeighborSet) {
            for (set_name, neighbor_set) in &self.policy_ctx.defined_sets.neighbor_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let neighbors = neighbor_set
                    .neighbors
                    .iter()
                    .map(|addr| addr.to_string())
                    .collect();

                results.push(DefinedSetConfig::NeighborSet(NeighborSetConfig {
                    name: set_name.clone(),
                    neighbors,
                }));
            }
        }

        // Collect AS path sets
        if set_type.is_none() || set_type == Some(DefinedSetType::AsPathSet) {
            for (set_name, as_path_set) in &self.policy_ctx.defined_sets.as_path_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let patterns = as_path_set
                    .patterns
                    .iter()
                    .map(|r| r.as_str().to_string())
                    .collect();

                results.push(DefinedSetConfig::AsPathSet(AsPathSetConfig {
                    name: set_name.clone(),
                    patterns,
                }));
            }
        }

        // Collect community sets
        if set_type.is_none() || set_type == Some(DefinedSetType::CommunitySet) {
            for (set_name, community_set) in &self.policy_ctx.defined_sets.community_sets {
                if name.is_some() && name.as_ref() != Some(set_name) {
                    continue;
                }
                let communities = community_set
                    .communities
                    .iter()
                    .map(|c| {
                        let high = (*c >> 16) as u16;
                        let low = (*c & 0xFFFF) as u16;
                        format!("{}:{}", high, low)
                    })
                    .collect();

                results.push(DefinedSetConfig::CommunitySet(CommunitySetConfig {
                    name: set_name.clone(),
                    communities,
                }));
            }
        }

        let _ = response.send(Ok(results));
    }

    async fn handle_add_policy(
        &mut self,
        name: String,
        statements: Vec<StatementConfig>,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        if name.starts_with('_') {
            let _ = response.send(Err(Error::InvalidArgument(
                "policy names cannot start with underscore (reserved for built-in policies)"
                    .to_string(),
            )));
            return;
        }
        let policy_def = PolicyDefinitionConfig {
            name: name.clone(),
            statements,
        };
        let block = match policy_definition_to_block(&policy_def) {
            Ok(block) => block,
            Err(err) => {
                let _ = response.send(Err(Error::InvalidArgument(err)));
                return;
            }
        };
        let is_policy =
            |stmt: &BodyStmt| matches!(stmt, BodyStmt::Policy(policy) if policy.name == name);
        let edit = |body: &mut BgpServiceBody| {
            if body.policies().any(|policy| policy.name == name) {
                set_stmt(&mut body.items, BodyStmt::Policy(block), is_policy)
            } else {
                push_block(&mut body.items, BodyStmt::Policy(block))
            }
        };
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    async fn handle_remove_policy(
        &mut self,
        name: String,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        let assigned_to = self.config.peers.iter().find(|peer| {
            peer.afi_safis.iter().any(|family| {
                family.import_policy.contains(&name) || family.export_policy.contains(&name)
            })
        });
        if let Some(peer) = assigned_to {
            let _ = response.send(Err(Error::FailedPrecondition(format!(
                "cannot remove policy: assigned to peer {}",
                peer.address
            ))));
            return;
        }
        // Idempotent: succeeds even if the policy doesn't exist.
        let edit = |body: &mut BgpServiceBody| {
            remove_stmts(
                &mut body.items,
                |stmt| matches!(stmt, BodyStmt::Policy(policy) if policy.name == name),
            );
        };
        let _ = response.send(change_config(self, edit, bind_addr).await);
    }

    fn handle_list_policies(
        &self,
        name: Option<String>,
        response: oneshot::Sender<Result<Vec<PolicyInfoResponse>, Error>>,
    ) {
        let mut results = Vec::new();

        for (policy_name, policy) in &self.policy_ctx.policies {
            if name.is_some() && name.as_ref() != Some(policy_name) {
                continue;
            }

            // Convert compiled statements back to config format
            let statements = policy
                .statements()
                .iter()
                .map(|stmt| stmt.to_config())
                .collect();

            results.push(PolicyInfoResponse {
                name: policy_name.clone(),
                statements,
            });
        }

        let _ = response.send(Ok(results));
    }

    async fn handle_set_policy_assignment(
        &mut self,
        peer_addr: IpAddr,
        family: AfiSafi,
        direction: PolicyDirection,
        policy_names: Vec<String>,
        response: oneshot::Sender<Result<(), Error>>,
        bind_addr: SocketAddr,
    ) {
        for name in &policy_names {
            if !self.policy_ctx.policies.contains_key(name) {
                let _ = response.send(Err(Error::NotFound(format!("policy '{}' not found", name))));
                return;
            }
        }
        // A family is a capability in OPEN, so a policy call doesn't add one.
        if let Some(peer) = self.config.find_peer(peer_addr) {
            if !peer.advertised_afi_safis().contains(&family) {
                let _ = response.send(Err(Error::FailedPrecondition(format!(
                    "family {} {} not configured for peer {}",
                    family.afi, family.safi, peer_addr
                ))));
                return;
            }
        }
        let directives: Vec<FamilyDirective> = policy_names
            .iter()
            .cloned()
            .map(match direction {
                PolicyDirection::Import => FamilyDirective::ImportPolicy,
                PolicyDirection::Export => FamilyDirective::ExportPolicy,
            })
            .collect();
        let key = match direction {
            PolicyDirection::Import => FamilyDirectiveKey::ImportPolicy,
            PolicyDirection::Export => FamilyDirectiveKey::ExportPolicy,
        };
        let result = self
            .change_peer_config(peer_addr, bind_addr, |block| {
                if let Some(block) = block.family_mut(family.afi, family.safi) {
                    remove_stmts(&mut block.items, |directive| key.matches(directive));
                    for directive in directives {
                        push_stmt(&mut block.items, directive);
                    }
                }
            })
            .await;
        let _ = response.send(result);
    }

    fn adj_rib_in_count(&self, peer_ip: IpAddr) -> u64 {
        self.rib
            .adj_rib_in(peer_ip)
            .map_or(0, |adj_rib_in| adj_rib_in.len() as u64)
    }

    pub(super) fn get_established_peers(&self) -> Vec<(IpAddr, &PeerInfo)> {
        self.peers
            .iter()
            .filter(|(_, peer_info)| peer_info.established_conn().is_some())
            .map(|(peer_ip, peer_info)| (*peer_ip, peer_info))
            .collect()
    }

    fn get_adj_rib_in(
        &self,
        peer_addr: IpAddr,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Vec<Route>, Error> {
        let peer_info = self
            .peers
            .get(&peer_addr)
            .ok_or(Error::PeerNotFound(peer_addr))?;

        if peer_info.established_conn().is_none() {
            return Err(Error::PeerNotEstablished(peer_addr));
        }

        Ok(self
            .rib
            .adj_rib_in(peer_addr)
            .map(|adj_rib_in| adj_rib_in.get_routes(afi_safi))
            .unwrap_or_default())
    }

    fn get_adj_rib_out(
        &self,
        peer_addr: IpAddr,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Vec<Route>, Error> {
        if !self.peers.contains_key(&peer_addr) {
            return Err(Error::PeerNotFound(peer_addr));
        }
        Ok(self
            .rib
            .adj_rib_out(peer_addr)
            .map(|adj_rib_out| adj_rib_out.get_routes(afi_safi))
            .unwrap_or_default())
    }

    /// Check if a policy references a specific defined set
    fn policy_references_set(
        &self,
        policy: &crate::bgp::policy::Policy,
        set_type: DefinedSetType,
        set_name: &str,
    ) -> bool {
        for stmt in policy.statements() {
            let config = stmt.to_config();

            match set_type {
                DefinedSetType::PrefixSet => {
                    if let Some(ref match_set) = config.conditions.match_prefix_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::NeighborSet => {
                    if let Some(ref match_set) = config.conditions.match_neighbor_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::AsPathSet => {
                    if let Some(ref match_set) = config.conditions.match_as_path_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::CommunitySet => {
                    if let Some(ref match_set) = config.conditions.match_community_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::ExtCommunitySet => {
                    if let Some(ref match_set) = config.conditions.match_ext_community_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
                DefinedSetType::LargeCommunitySet => {
                    if let Some(ref match_set) = config.conditions.match_large_community_set {
                        if match_set.set_name == set_name {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }
}

/// Send initial BMP messages for existing peers after BMP server connects.
pub(super) fn send_initial_bmp_state(
    task_tx: &mpsc::UnboundedSender<Arc<BmpOp>>,
    established_peers: Vec<(IpAddr, &PeerInfo)>,
    rib: &Rib,
) {
    use crate::bgp::peer::outgoing::batch_announcements;
    use crate::bgp::table::RoutePath;

    // Send all PeerUp messages first
    for (peer_ip, peer_info) in &established_peers {
        let Some(conn) = peer_info.established_conn() else {
            continue;
        };
        if let (Some(asn), Some(bgp_id), Some(conn_info)) = (conn.asn, conn.bgp_id, &conn.conn_info)
        {
            let use_4byte_asn = peer_info.supports_4byte_asn();
            let _ = task_tx.send(Arc::new(BmpOp::PeerUp {
                peer_ip: *peer_ip,
                peer_as: asn,
                peer_bgp_id: bgp_id,
                local_address: conn_info.local_address,
                local_port: conn_info.local_port,
                remote_port: conn_info.remote_port,
                sent_open: conn_info.sent_open.clone(),
                received_open: conn_info.received_open.clone(),
                use_4byte_asn,
            }));
        }
    }

    // Then send all RouteMonitoring messages from each peer's adj-rib-in
    for (peer_ip, peer_info) in established_peers {
        let Some(conn) = peer_info.established_conn() else {
            continue;
        };
        if let (Some(asn), Some(bgp_id)) = (conn.asn, conn.bgp_id) {
            let routes = rib
                .adj_rib_in(peer_ip)
                .map(|adj_rib_in| adj_rib_in.get_routes(None))
                .unwrap_or_default();
            let format = bmp_route_format(Some(peer_info));

            // Build BMP Route Monitoring messages for this peer's routes.
            let announcements: Vec<RoutePath> = routes
                .iter()
                .flat_map(|route| {
                    route.paths.iter().map(|path| RoutePath {
                        key: route.key.clone(),
                        path: Arc::clone(path),
                    })
                })
                .collect();
            let batches = batch_announcements(&announcements, &format.add_path);
            for update in batches.iter().flat_map(|batch| batch.to_updates(format)) {
                let _ = task_tx.send(Arc::new(BmpOp::RouteMonitoring {
                    peer_ip,
                    peer_as: asn,
                    peer_bgp_id: bgp_id,
                    update,
                }));
            }
        }
    }
}
