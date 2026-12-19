// Copyright 2026 ggrt Authors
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

//! `Server`: the in-process handle to a running BGP server. The gRPC
//! service is a thin layer over it.

use super::ops_mgmt::{MgmtOp, PolicyInfoResponse};
use super::{BgpServer, GetPeerResponse, GetPeersResponse, PolicyDirection, ResetType, Table};
use crate::bgp::policy::DefinedSetType;
use crate::bgp::rpki::manager::RpkiCacheState;
use crate::bgp::rpki::vrp::{RpkiValidation, Vrp};
use crate::bgp::table::{PathAttrs, Route, RouteKey};
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::conf::bgp::{BgpConfig, DefinedSetConfig, PeerConfig, RpkiCacheConfig, StatementConfig};
use crate::net::IpNetwork;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::UnboundedReceiverStream;

/// A config text and its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSnapshot {
    pub hash: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    PeerNotFound(IpAddr),
    PeerExists(IpAddr),
    PeerNotEstablished(IpAddr),
    /// A named object (policy, defined set, BMP server, RPKI cache, ...)
    /// does not exist.
    NotFound(String),
    AlreadyExists(String),
    /// The request is malformed or fails validation.
    InvalidArgument(String),
    /// The request is valid but the server's state doesn't allow it.
    FailedPrecondition(String),
    /// The running config doesn't have the hash the caller expected.
    Conflict(String),
    /// The config passed to `start` (or read from ggrt.conf) is invalid.
    InvalidConfig(String),
    /// The BGP listener could not bind to the listen address.
    Bind(String, io::ErrorKind),
    Internal(String),
    /// The server is not running.
    Stopped,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::PeerNotFound(addr) => write!(f, "peer {} not found", addr),
            Error::PeerExists(addr) => write!(f, "peer {} already exists", addr),
            Error::PeerNotEstablished(addr) => write!(f, "peer {} not in Established state", addr),
            Error::NotFound(msg)
            | Error::AlreadyExists(msg)
            | Error::InvalidArgument(msg)
            | Error::FailedPrecondition(msg)
            | Error::Internal(msg) => write!(f, "{}", msg),
            Error::InvalidConfig(msg) => write!(f, "invalid config: {}", msg),
            Error::Bind(addr, kind) => write!(f, "failed to bind {}: {}", addr, kind),
            Error::Conflict(msg) => write!(f, "config changed: {}", msg),
            Error::Stopped => write!(f, "BGP server is not running"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub listen_addr: IpAddr,
    pub listen_port: u16,
    pub num_routes: u64,
    pub num_paths: u64,
}

/// Handle to a running BGP server. Cheap to clone. Calls fail with
/// `Error::Stopped` once the server is gone.
#[derive(Clone)]
pub struct Server {
    mgmt_tx: mpsc::Sender<MgmtOp>,
}

impl Server {
    /// Start a BGP server from `config` on the current tokio runtime. Nothing
    /// is read from or written to disk. Returns once the listener is bound.
    pub async fn start(config: BgpConfig) -> Result<Server, Error> {
        BgpServer::from_config(config)?.start().await
    }

    pub(crate) fn new(mgmt_tx: mpsc::Sender<MgmtOp>) -> Self {
        Self { mgmt_tx }
    }

    /// Send Cease to all peers and stop the server. Returns once peer tasks
    /// have exited (or a timeout passed). Calls on any handle fail with
    /// `Error::Stopped` afterwards.
    pub async fn shutdown(&self) -> Result<(), Error> {
        self.call(|response| MgmtOp::Shutdown { response }).await
    }

    /// Send an op and wait for the server's reply.
    async fn call<T>(
        &self,
        op: impl FnOnce(oneshot::Sender<Result<T, Error>>) -> MgmtOp,
    ) -> Result<T, Error> {
        let (tx, rx) = oneshot::channel();
        self.mgmt_tx
            .send(op(tx))
            .await
            .map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    async fn send(&self, op: MgmtOp) -> Result<(), Error> {
        self.mgmt_tx.send(op).await.map_err(|_| Error::Stopped)
    }

    /// Add a peer and start its session. `config.address` is the peer's IP.
    pub async fn add_peer(&self, config: PeerConfig) -> Result<(), Error> {
        let addr = config
            .addr
            .parse::<IpAddr>()
            .map_err(|_| Error::InvalidArgument(format!("invalid peer address {:?}", config.addr)))?
            .to_canonical();
        self.call(|response| MgmtOp::AddPeer {
            addr,
            config,
            response,
        })
        .await
    }

    pub async fn remove_peer(&self, addr: IpAddr) -> Result<(), Error> {
        self.call(|response| MgmtOp::RemovePeer { addr, response })
            .await
    }

    pub async fn disable_peer(&self, addr: IpAddr) -> Result<(), Error> {
        self.call(|response| MgmtOp::DisablePeer { addr, response })
            .await
    }

    pub async fn enable_peer(&self, addr: IpAddr) -> Result<(), Error> {
        self.call(|response| MgmtOp::EnablePeer { addr, response })
            .await
    }

    /// Reset a peer. `afi` / `safi` narrow a soft reset to some families.
    pub async fn reset_peer(
        &self,
        addr: IpAddr,
        reset_type: ResetType,
        afi: Option<Afi>,
        safi: Option<Safi>,
    ) -> Result<(), Error> {
        self.call(|response| MgmtOp::ResetPeer {
            addr,
            reset_type,
            afi,
            safi,
            response,
        })
        .await
    }

    pub async fn set_peer_graceful_shutdown(
        &self,
        addr: IpAddr,
        enabled: bool,
    ) -> Result<(), Error> {
        self.call(|response| MgmtOp::SetPeerGracefulShutdown {
            addr,
            enabled,
            response,
        })
        .await
    }

    pub async fn peers(&self) -> Result<Vec<GetPeersResponse>, Error> {
        self.call(|response| MgmtOp::GetPeers { response }).await
    }

    pub async fn peers_stream(&self) -> Result<UnboundedReceiverStream<GetPeersResponse>, Error> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.send(MgmtOp::GetPeersStream { tx }).await?;
        Ok(UnboundedReceiverStream::new(rx))
    }

    pub async fn peer(&self, addr: IpAddr) -> Result<GetPeerResponse, Error> {
        self.call(|response| MgmtOp::GetPeer { addr, response })
            .await
    }

    /// Originate a route, replacing any we originate for the same key. It is
    /// saved to the config as an `originate` or `originate-ls` entry. A
    /// BGP-LS NLRI gets the configured instance-id as its Identifier.
    pub async fn add_route(&self, key: RouteKey, attrs: PathAttrs) -> Result<(), Error> {
        self.add_routes(vec![(key, attrs)]).await
    }

    /// Originate several routes. They are saved to the config in one change:
    /// if it fails, none of them is added.
    pub async fn add_routes(&self, routes: Vec<(RouteKey, PathAttrs)>) -> Result<(), Error> {
        self.call(|response| MgmtOp::AddRoutes { routes, response })
            .await
    }

    /// Stop originating a route and remove its `originate` or
    /// `originate-ls` entry from the config.
    pub async fn remove_route(&self, key: RouteKey) -> Result<(), Error> {
        self.call(|response| MgmtOp::RemoveRoute {
            key: Box::new(key),
            response,
        })
        .await
    }

    /// Routes in `table`, optionally only one address family.
    pub async fn routes(
        &self,
        table: Table,
        afi_safi: Option<AfiSafi>,
    ) -> Result<Vec<Route>, Error> {
        self.call(|response| MgmtOp::GetRoutes {
            table,
            afi_safi,
            response,
        })
        .await
    }

    /// Like `routes`, one route at a time. The stream is empty if the
    /// query fails (e.g. unknown peer).
    pub async fn routes_stream(
        &self,
        table: Table,
        afi_safi: Option<AfiSafi>,
    ) -> Result<UnboundedReceiverStream<Route>, Error> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.send(MgmtOp::GetRoutesStream {
            table,
            afi_safi,
            tx,
        })
        .await?;
        Ok(UnboundedReceiverStream::new(rx))
    }

    pub async fn server_info(&self) -> Result<ServerInfo, Error> {
        let (listen_addr, listen_port, num_routes, num_paths) = self
            .call(|response| MgmtOp::GetServerInfo { response })
            .await?;
        Ok(ServerInfo {
            listen_addr,
            listen_port,
            num_routes,
            num_paths,
        })
    }

    pub async fn add_bmp_server(
        &self,
        addr: SocketAddr,
        statistics_timeout: Option<u64>,
    ) -> Result<(), Error> {
        self.call(|response| MgmtOp::AddBmpServer {
            addr,
            statistics_timeout,
            response,
        })
        .await
    }

    pub async fn remove_bmp_server(&self, addr: SocketAddr) -> Result<(), Error> {
        self.call(|response| MgmtOp::RemoveBmpServer { addr, response })
            .await
    }

    pub async fn bmp_servers(&self) -> Result<Vec<String>, Error> {
        self.call(|response| MgmtOp::GetBmpServers { response })
            .await
    }

    pub async fn add_defined_set(&self, set: DefinedSetConfig) -> Result<(), Error> {
        self.call(|response| MgmtOp::AddDefinedSet { set, response })
            .await
    }

    pub async fn remove_defined_set(
        &self,
        set_type: DefinedSetType,
        name: String,
    ) -> Result<(), Error> {
        self.call(|response| MgmtOp::RemoveDefinedSet {
            set_type,
            name,
            response,
        })
        .await
    }

    /// Defined sets, optionally filtered by type and name.
    pub async fn defined_sets(
        &self,
        set_type: Option<DefinedSetType>,
        name: Option<String>,
    ) -> Result<Vec<DefinedSetConfig>, Error> {
        self.call(|response| MgmtOp::ListDefinedSets {
            set_type,
            name,
            response,
        })
        .await
    }

    pub async fn add_policy(
        &self,
        name: String,
        statements: Vec<StatementConfig>,
    ) -> Result<(), Error> {
        self.call(|response| MgmtOp::AddPolicy {
            name,
            statements,
            response,
        })
        .await
    }

    pub async fn remove_policy(&self, name: String) -> Result<(), Error> {
        self.call(|response| MgmtOp::RemovePolicy { name, response })
            .await
    }

    /// Policies, optionally only the one named `name`.
    pub async fn policies(&self, name: Option<String>) -> Result<Vec<PolicyInfoResponse>, Error> {
        self.call(|response| MgmtOp::ListPolicies { name, response })
            .await
    }

    pub async fn set_policy_assignment(
        &self,
        peer_addr: IpAddr,
        family: AfiSafi,
        direction: PolicyDirection,
        policy_names: Vec<String>,
    ) -> Result<(), Error> {
        self.call(|response| MgmtOp::SetPolicyAssignment {
            peer_addr,
            family,
            direction,
            policy_names,
            response,
        })
        .await
    }

    pub async fn add_rpki_cache(&self, config: RpkiCacheConfig) -> Result<(), Error> {
        self.call(|response| MgmtOp::AddRpkiCache { config, response })
            .await
    }

    pub async fn remove_rpki_cache(&self, addr: SocketAddr) -> Result<(), Error> {
        self.call(|response| MgmtOp::RemoveRpkiCache { addr, response })
            .await
    }

    /// RPKI caches and the total VRP count across them.
    pub async fn rpki_caches(&self) -> Result<(Vec<RpkiCacheState>, usize), Error> {
        self.call(|response| MgmtOp::GetRpkiCaches { response })
            .await
    }

    /// Origin validation for `prefix` from `origin_as`, with the covering VRPs.
    pub async fn rpki_validation(
        &self,
        prefix: IpNetwork,
        origin_as: u32,
    ) -> Result<(RpkiValidation, Vec<Vrp>), Error> {
        self.call(|response| MgmtOp::GetRpkiValidation {
            prefix,
            origin_as,
            response,
        })
        .await
    }

    /// The running config as `service bgp { ... }` text, with its hash.
    pub async fn config(&self) -> Result<ConfigSnapshot, Error> {
        self.call(|response| MgmtOp::GetConfig { response }).await
    }

    /// Replace the whole config with `text`. With `expected_hash`, fails with
    /// `Error::Conflict` unless the running config still has it. Returns
    /// the new hash.
    pub async fn apply_config(
        &self,
        text: String,
        expected_hash: Option<String>,
    ) -> Result<String, Error> {
        self.call(|response| MgmtOp::ApplyConfig {
            text,
            expected_hash,
            response,
        })
        .await
    }
}
