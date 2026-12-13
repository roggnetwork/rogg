// Copyright 2026 rogg Authors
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

//! Helpers shared by the load tests.

use crate::create_update_message;
use crate::sender::{establish_connection, SenderConnection};
use rogg::bgp::grpc::proto::bgp_service_client::BgpServiceClient;
use rogg::bgp::grpc::proto::{
    ActionsConfig, AddPeerRequest, AddPolicyRequest, GetServerInfoRequest, ListPeersRequest,
    SessionConfig, SetPolicyAssignmentRequest, StatementConfig,
};
use rogg::bgp::wire::msg_update_types::Origin;
use rogg::conf::bgp::BgpConfig;
use rogg::net::IpNetwork;
use std::env;
use std::error::Error;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::time::sleep;
use tonic::transport::Channel;

pub(crate) type BgpClient = BgpServiceClient<Channel>;

// Memory cap for rogg-bgpd in load tests.
const BGPD_AS_LIMIT_BYTES: u64 = 6 * 1024 * 1024 * 1024;

pub(crate) const ROUTES_PER_UPDATE: usize = 100; // Routes per BGP UPDATE message

/// Create policies for eBGP load testing (RFC 8212 requires explicit policies).
pub(crate) async fn create_load_test_policies(client: &mut BgpClient) {
    tracing::info!("Creating load test policies...");
    client
        .add_policy(AddPolicyRequest {
            name: "reject-all".to_string(),
            statements: vec![StatementConfig {
                conditions: None,
                actions: Some(ActionsConfig {
                    reject: Some(true),
                    ..Default::default()
                }),
            }],
        })
        .await
        .expect("Failed to create reject-all policy");

    client
        .add_policy(AddPolicyRequest {
            name: "accept-all".to_string(),
            statements: vec![StatementConfig {
                conditions: None,
                actions: Some(ActionsConfig {
                    accept: Some(true),
                    ..Default::default()
                }),
            }],
        })
        .await
        .expect("Failed to create accept-all policy");
}

/// Verify peers are established and log their status
pub(crate) async fn verify_peers_established(client: &mut BgpClient, description: &str) {
    sleep(Duration::from_secs(1)).await;

    let peers_response = client.list_peers(ListPeersRequest {}).await.unwrap();
    let peers = peers_response.into_inner().peers;
    tracing::info!("{}: {} peers", description, peers.len());

    for peer in &peers {
        tracing::info!(
            "  Peer: {} (AS{}, state={})",
            peer.address,
            peer.asn,
            peer.state
        );
    }
}

/// Establish upstream peer connections with reject-all export policy
pub(crate) async fn establish_upstream_peers(
    bgp_addr: &str,
    client: &mut BgpClient,
    num_peers: usize,
) -> Vec<SenderConnection> {
    tracing::info!("Establishing {} upstream peer connections...", num_peers);
    let mut connections = Vec::new();

    for i in 0..num_peers {
        let target: SocketAddr = bgp_addr.parse().unwrap();
        let sender_asn = 65001 + i as u16;
        let sender_router_id = Ipv4Addr::new(2, 0, 0, 1 + i as u8);
        let bind_addr: SocketAddr = format!("127.0.0.{}:0", 1 + i).parse().unwrap();

        tracing::info!(
            "Connecting upstream peer {} (AS{}) from {}...",
            i,
            sender_asn,
            bind_addr.ip()
        );

        // Add peer via gRPC first (passive mode - we initiate connection)
        client
            .add_peer(AddPeerRequest {
                address: bind_addr.ip().to_string(),
                config: Some(SessionConfig {
                    passive_mode: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .expect("Failed to add peer");

        match establish_connection(
            target,
            sender_asn,
            sender_router_id,
            65000,
            sender_router_id,
            Some(bind_addr),
        )
        .await
        {
            Ok(conn) => {
                tracing::info!("Upstream peer {} connected", i);

                // Upstream: accept all imports, reject all exports
                client
                    .set_policy_assignment(SetPolicyAssignmentRequest {
                        peer_address: bind_addr.ip().to_string(),
                        afi: 1,
                        safi: 1,
                        direction: "import".to_string(),
                        policy_names: vec!["accept-all".to_string()],
                        default_action: None,
                    })
                    .await
                    .expect("Failed to set import policy");
                client
                    .set_policy_assignment(SetPolicyAssignmentRequest {
                        peer_address: bind_addr.ip().to_string(),
                        afi: 1,
                        safi: 1,
                        direction: "export".to_string(),
                        policy_names: vec!["reject-all".to_string()],
                        default_action: None,
                    })
                    .await
                    .expect("Failed to set export policy");

                connections.push(conn);
            }
            Err(e) => {
                tracing::error!("Failed to connect upstream peer {}: {:?}", i, e);
            }
        }
    }

    tracing::info!("{} upstream peers connected", connections.len());
    verify_peers_established(client, "Verifying upstream peers").await;
    connections
}

/// rogg-bgpd from ROGG_BGPD_BIN, else from the first directory above this
/// test binary that has one (the profile dir, e.g. `<target>/release`).
fn bgpd_bin() -> io::Result<PathBuf> {
    if let Some(path) = env::var_os("ROGG_BGPD_BIN") {
        return Ok(PathBuf::from(path));
    }
    let exe = env::current_exe()?;
    exe.ancestors()
        .map(|dir| dir.join("rogg-bgpd"))
        .find(|path| path.is_file())
        .ok_or_else(|| io::Error::other(format!("no rogg-bgpd above {}", exe.display())))
}

/// Helper to spawn rogg-bgpd binary with a config file
pub(crate) struct BgpdProcess {
    process: Child,
    _config_file: tempfile::NamedTempFile,
    _runtime_dir: tempfile::TempDir,
    pub(crate) bgp_port: u16,
    grpc_addr: String,
}

impl BgpdProcess {
    pub(crate) async fn spawn(asn: u16, router_id: Ipv4Addr) -> io::Result<Self> {
        // Create temporary config file
        let mut config_file = tempfile::NamedTempFile::new()?;
        let runtime_dir = tempfile::tempdir()?;

        // Use port 0 for dynamic BGP port, but fixed gRPC port for easy connection
        let grpc_port = 50051 + (asn - 65000); // Offset by ASN to avoid conflicts
        let grpc_addr = format!("127.0.0.1:{}", grpc_port);

        let config = BgpConfig {
            asn: asn as u32,
            listen_addr: "127.0.0.1:0".to_string(),
            router_id,
            grpc_listen_addr: grpc_addr.clone(),
            hold_time_secs: 3600, // 1 hour for long-running load tests
            connect_retry_secs: 30,
            peers: Vec::new(),
            bmp_servers: vec![],
            rpki_caches: vec![],
            defined_sets: Default::default(),
            policy_definitions: vec![],
            sys_name: None,
            sys_descr: None,
            log_level: "error".to_string(),
            cluster_id: None,
            llgr: None,
            enhanced_rr_stale_ttl: Some(360),
            bgp_ls: Default::default(),
            originate: Vec::new(),
            telemetry: None,
        };

        config_file.write_all(config.to_conf_str().as_bytes())?;
        config_file.flush()?;

        let mut command = Command::new(bgpd_bin()?);
        command
            .arg("--config")
            .arg(config_file.path())
            .arg("--runtime-dir")
            .arg(runtime_dir.path());
        unsafe {
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: BGPD_AS_LIMIT_BYTES as libc::rlim_t,
                    rlim_max: BGPD_AS_LIMIT_BYTES as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let process = command.spawn()?;

        // Wait a bit for server to start
        sleep(Duration::from_millis(500)).await;

        Ok(Self {
            process,
            _config_file: config_file,
            _runtime_dir: runtime_dir,
            bgp_port: 0, // Will be populated after connecting
            grpc_addr: format!("http://{}", grpc_addr),
        })
    }

    pub(crate) async fn connect_grpc(&mut self) -> Result<BgpClient, Box<dyn Error>> {
        // Try to connect to gRPC with retries
        for _ in 0..10 {
            match BgpClient::connect(self.grpc_addr.clone()).await {
                Ok(client) => {
                    // Get server info to find out the BGP port
                    let mut info_client = client.clone();
                    let info = info_client.get_server_info(GetServerInfoRequest {}).await?;
                    self.bgp_port = info.into_inner().listen_port as u16;
                    return Ok(client);
                }
                Err(_) => {
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
        Err("Failed to connect to gRPC".into())
    }

    pub(crate) fn kill(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Drop for BgpdProcess {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Announce `prefixes` from the upstream peer.
pub(crate) async fn announce(upstream: &mut SenderConnection, prefixes: &[IpNetwork]) {
    for chunk in prefixes.chunks(ROUTES_PER_UPDATE) {
        let msg = create_update_message(
            chunk.to_vec(),
            upstream.next_hop,
            vec![upstream.local_asn],
            Origin::IGP,
            None,
            None,
            vec![],
        );
        upstream.stream.write_all(&msg).await.unwrap();
    }
}

/// Wait until the Loc-RIB holds `count` routes.
pub(crate) async fn wait_for_routes(client: &mut BgpClient, count: usize) {
    loop {
        let info = client
            .get_server_info(GetServerInfoRequest {})
            .await
            .unwrap()
            .into_inner();
        if info.num_routes == count as u64 {
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }
}
