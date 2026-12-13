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

//! Basic management operation tests

mod utils;
pub use utils::*;

use rogg::bgp::grpc::proto::{
    add_route_request, remove_route_request, route, AddIpRouteRequest, AddLsRouteRequest,
    AddPathSendMode as ProtoAddPathSendMode, AddRouteRequest, AddRpkiCacheRequest, AdminState,
    AfiSafi as ProtoAfiSafi, AsPathSegment, AsPathSegmentType, BgpState, GracefulRestartConfig,
    LargeCommunity, ListRoutesRequest, LlgrConfig as ProtoLlgrConfig, LsAttribute, LsNlri,
    LsNlriType, LsNodeAttribute, LsNodeDescriptor, LsProtocolId,
    MaxPrefixAction as ProtoMaxPrefixAction, MaxPrefixSetting as ProtoMaxPrefixSetting, Origin,
    RemoveRouteRequest, RibType, Route, SessionConfig,
};
use rogg::bgp::metrics;
use rogg::bgp::peer::BgpState as FsmState;
use rogg::bgp::policy::DEFAULT_DENY_ALL;
use rogg::bgp::server::BgpServer;
use rogg::bgp::wire::msg_notification::{BgpError, CeaseSubcode};
use rogg::bgp::wire::msg_update::{attr_flags, attr_type_code};
use rogg::bgp::{Error as ApiError, Table};
use rogg::conf::bgp::{
    AddPathSend, Afi, AfiSafi, AfiSafiConfig, BgpConfig, BmpConfig, LlgrConfig, MaxPrefixAction,
    MaxPrefixSetting, PeerConfig as ConfPeerConfig, PrefixMatchConfig, Safi,
};
use rogg::conf::fs::prev_path_for;
use rogg::conf::language::{lines, Root, Service};
use rogg::conf::language_bgp::{
    BgpServiceBody, BodyStmt, FamilyBlock, FamilyDirective, LsLinkBlock, LsNlriKind, LsNodeBlock,
    LsPrefixBlock, OriginateLsBlock, OriginateLsRoute, OriginateRoute, PeerBlock, PeerStmt,
    PolicyBlock, PolicyRule, PrefixListBlock, PrefixListEntry, Setting,
};
use rogg::telemetry::CaptureSink;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::net::TcpSocket;
use tokio::time::timeout;
use tonic::Code;

#[tokio::test]
async fn test_add_peer_failure() {
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 90);
    // Active state exits instantly.
    config.connect_retry_secs = 0;
    let server1 = start_test_server(config).await;

    // Initially no peers
    let peers = server1.client.get_peers().await.unwrap();
    assert_eq!(peers.len(), 0);

    // Bind a port without listening, so connections to it are refused. The
    // socket stays bound for the whole test: if the port were freed, a
    // retry could pick it as its source port and connect to itself.
    let closed = TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let closed_port = closed.local_addr().unwrap().port();

    let result = server1
        .client
        .add_peer(
            "127.0.0.1".to_string(),
            Some(SessionConfig {
                port: Some(closed_port as u32),
                ..Default::default()
            }),
        )
        .await;
    assert!(result.is_ok());

    // Connection failures cycle Connect (dialing) <-> Active (listening,
    // ConnectRetry armed); the peer never reaches Established.
    poll_until_stable(
        || async {
            let peers = server1.client.get_peers().await.unwrap();
            peers.first().is_some_and(|p| {
                p.state == BgpState::Active as i32 || p.state == BgpState::Connect as i32
            })
        },
        Duration::from_millis(500),
        "Peer should stay down after connection failure",
    )
    .await;
}

#[tokio::test]
async fn test_add_peer_success() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    let server2 = start_test_server(bgp_config(
        65002,
        "127.0.0.1:0",
        Ipv4Addr::new(2, 2, 2, 2),
        90,
    ))
    .await;

    // Add peer via gRPC - bidirectional peering
    server1.add_peer(&server2).await;
    server2.add_peer(&server1).await;

    // Wait for peering to establish
    poll_until(
        || async {
            verify_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await
                && verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await
        },
        "Timeout waiting for peers to establish",
    )
    .await;

    let peer_addr = server2.address.to_string();
    let conf = server1.read_conf();
    assert!(
        conf.peers.iter().any(|p| p.address == peer_addr),
        "AddPeer saves the peer to rogg.conf; got {:?}",
        conf.peers.iter().map(|p| &p.address).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_server_without_config_file() {
    let server1 = start_test_server_in_memory(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;

    server1.add_peer(&server2).await;
    server2.add_peer(&server1).await;
    poll_until(
        || async {
            verify_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await
                && verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await
        },
        "Timeout waiting for peers to establish",
    )
    .await;

    // Changes stay in memory: no file is written.
    assert!(!server1.rogg_conf_exists());
}

#[tokio::test]
async fn test_bgp_handle() {
    let server1 = start_test_server(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;
    let bgp = &server1.bgp;
    let peer_ip = server2.address;
    let peer_config = ConfPeerConfig {
        port: server2.bgp_port,
        ..ConfPeerConfig::new(peer_ip, 65002)
    };

    bgp.add_peer(peer_config.clone()).await.unwrap();
    server2.add_peer(&server1).await;
    poll_until(
        || async {
            bgp.peer(peer_ip)
                .await
                .is_ok_and(|peer| peer.state == FsmState::Established)
        },
        "Timeout waiting for peer to establish",
    )
    .await;

    let unknown: IpAddr = "192.0.2.1".parse().unwrap();
    let errors = [
        (
            bgp.add_peer(peer_config).await.unwrap_err(),
            ApiError::PeerExists(peer_ip),
        ),
        (
            bgp.add_peer(ConfPeerConfig::default()).await.unwrap_err(),
            ApiError::InvalidArgument("invalid peer address \"\"".into()),
        ),
        (
            bgp.add_peer(ConfPeerConfig {
                afi_safis: vec![AfiSafiConfig::new(Afi::Ipv4, Safi::Multicast)],
                ..ConfPeerConfig::new(unknown, 65003)
            })
            .await
            .unwrap_err(),
            ApiError::InvalidArgument("peer 192.0.2.1: unsupported family: ipv4 multicast".into()),
        ),
        (
            bgp.add_peer(ConfPeerConfig {
                name: peer_ip.to_string(),
                ..ConfPeerConfig::new(unknown, 65003)
            })
            .await
            .unwrap_err(),
            ApiError::InvalidArgument(format!("duplicate peer name '{}'", peer_ip)),
        ),
        (
            bgp.peer(unknown).await.unwrap_err(),
            ApiError::PeerNotFound(unknown),
        ),
        (
            bgp.disable_peer(unknown).await.unwrap_err(),
            ApiError::PeerNotFound(unknown),
        ),
        (
            bgp.routes(Table::AdjIn(unknown), None).await.unwrap_err(),
            ApiError::PeerNotFound(unknown),
        ),
    ];
    for (got, want) in errors {
        assert_eq!(got, want);
    }
    assert!(bgp.routes(Table::Loc, None).await.unwrap().is_empty());
}

#[tokio::test]
async fn test_start_and_shutdown() {
    // Shut down explicitly, or by dropping the last handle. Either way peers
    // get Cease/Administrative Shutdown. The server runs on this test's
    // runtime, and its metrics still reach its sink.
    for drop_handle in [false, true] {
        let server = BgpServer::from_config(test_config(65001, 1)).unwrap();
        let capture = CaptureSink::new();
        server.telemetry.set_sink(Some(Arc::new(capture.clone())));
        let bgp = server.start().await.unwrap();
        let mut fake = FakePeer::new("127.0.0.2:0", 65002).await;
        let fake_ip: IpAddr = "127.0.0.2".parse().unwrap();
        bgp.add_peer(ConfPeerConfig {
            port: fake.port(),
            ..ConfPeerConfig::new(fake_ip, 65002)
        })
        .await
        .unwrap();
        fake.accept_and_handshake(65002, Ipv4Addr::new(2, 2, 2, 2), None)
            .await;
        poll_until(
            || async {
                bgp.peer(fake_ip)
                    .await
                    .is_ok_and(|peer| peer.state == FsmState::Established)
            },
            "Timeout waiting for peer to establish",
        )
        .await;
        poll_until(
            || async {
                !capture
                    .find(metrics::SESSION_ESTABLISHED_COUNT, &[("Peer", "127.0.0.2")])
                    .is_empty()
            },
            "Timeout waiting for SessionEstablishedCount",
        )
        .await;

        let other = bgp.clone();
        if drop_handle {
            drop(bgp);
            drop(other);
        } else {
            bgp.shutdown().await.unwrap();
            assert_eq!(other.peers().await.unwrap_err(), ApiError::Stopped);
        }

        let notification = fake.read_notification().await;
        assert_eq!(
            notification.error(),
            &BgpError::Cease(CeaseSubcode::AdministrativeShutdown),
            "drop_handle={drop_handle}"
        );
    }
}

#[tokio::test]
async fn test_remove_peer_not_found() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    // Remove non-existent peer
    let result = server1.client.remove_peer("192.168.1.1".to_string()).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_remove_peer_success() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;
    let peer_addr = server2.address.to_string();

    let peers = server1.client.get_peers().await.unwrap();
    assert_eq!(peers.len(), 1);
    let conf = server1.read_conf();
    assert!(
        conf.peers.iter().any(|p| p.address == peer_addr),
        "rogg.conf contains the added peer"
    );

    server1.remove_peer(&server2).await;
    let peers = server1.client.get_peers().await.unwrap();
    assert_eq!(peers.len(), 0);
    let conf = server1.read_conf();
    assert!(
        !conf.peers.iter().any(|p| p.address == peer_addr),
        "RemovePeer removes the peer from rogg.conf"
    );
}

#[tokio::test]
async fn test_get_peers_empty() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    let peers = server1.client.get_peers().await.unwrap();
    assert_eq!(peers.len(), 0);
}

#[tokio::test]
async fn test_get_peers_with_peers() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    let peers = server1.client.get_peers().await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address, server2.address.to_string());
    assert_eq!(peers[0].asn, server2.asn);
    assert_eq!(peers[0].state, BgpState::Established as i32);
}

#[tokio::test]
async fn test_get_peer_not_found() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    let result = server1.client.get_peer("192.168.1.1".to_string()).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_get_peer_success() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    let (peer_opt, stats_opt) = server1
        .client
        .get_peer(server2.address.to_string())
        .await
        .unwrap();

    let peer = peer_opt.unwrap();
    assert_eq!(peer.address, server2.address.to_string());
    assert_eq!(peer.asn, server2.asn);
    assert_eq!(peer.state, BgpState::Established as i32);

    // Verify statistics exist
    let stats = stats_opt.unwrap();
    assert!(stats.open_sent > 0);
    assert!(stats.open_received > 0);
}

/// GetPeer for a peer whose task is stuck writing to a full socket must not
/// stall the server loop: routes from other peers are still processed.
#[tokio::test]
async fn test_get_peer_stalled_peer_does_not_block_server() {
    let hub = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        300,
    ))
    .await;
    // Never reads, so the hub's writes to it fill the socket and block.
    let stalled = FakePeer::new_with_recv_buffer("127.0.0.2:0", 65002, 4096).await;
    let stalled = handshake_fake_peer(&hub, stalled).await;
    // iBGP, so the hub sends it nothing back to fill its socket too.
    let mut sender = connect_fake_peer(&hub, "127.0.0.3", 65001).await;

    // About 6 MB of UPDATEs, more than the stalled peer's socket holds: one
    // prefix each, padded with large communities.
    let routes = 1500u32;
    for num in 0..routes {
        let mut large = Vec::new();
        for idx in 0..330u32 {
            for word in [65001, num, idx] {
                large.extend_from_slice(&word.to_be_bytes());
            }
        }
        let mut attr_large = vec![
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE | attr_flags::EXTENDED_LENGTH,
            attr_type_code::LARGE_COMMUNITIES,
        ];
        attr_large.extend_from_slice(&(large.len() as u16).to_be_bytes());
        attr_large.extend_from_slice(&large);
        let msg = build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_empty(),
                &attr_next_hop(Ipv4Addr::new(127, 0, 0, 3)),
                &attr_local_pref(100),
                &attr_large,
            ],
            &[24, 10, (num >> 8) as u8, num as u8],
            None,
        );
        sender.send_raw(&msg).await;
    }
    let total = u64::from(routes);
    poll_until(
        || async {
            hub.client
                .get_server_info()
                .await
                .is_ok_and(|info| info.num_routes == total)
        },
        "hub did not install the flood",
    )
    .await;

    let client = hub.client.clone();
    let stalled_addr = stalled.address.clone();
    let get_peer = tokio::spawn(async move { client.get_peer(stalled_addr).await });

    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(127, 0, 0, 3)),
            &attr_local_pref(100),
        ],
        &[24, 192, 0, 2],
        None,
    );
    sender.send_raw(&msg).await;
    poll_until(
        || async {
            // Bounded, so a stalled server loop fails the test instead of hanging it.
            timeout(Duration::from_secs(5), hub.client.get_server_info())
                .await
                .is_ok_and(|info| info.is_ok_and(|info| info.num_routes == total + 1))
        },
        "server loop stalled behind GetPeer",
    )
    .await;

    let (peer, _) = get_peer.await.unwrap().unwrap();
    assert_eq!(peer.unwrap().state, BgpState::Established as i32);
}

#[tokio::test]
async fn test_get_routes_empty() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    let routes = server1
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 0);
}

#[tokio::test]
async fn test_announce_withdraw_route() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    // Announce route first
    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Verify route exists
    let routes = server1
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 1);

    // Withdraw route
    let result = server1
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await;
    assert!(result.is_ok());

    // Route should be gone
    let routes = server1
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 0);
}

#[tokio::test]
async fn test_withdraw_nonexistent_route() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    // Withdraw route that was never announced (should succeed - idempotent)
    let result = server1
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await;
    assert!(result.is_ok());

    // Routes should still be empty
    let routes = server1
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 0);
}

#[tokio::test]
async fn test_disable_enable_peer() {
    // Use short idle_hold_time to speed up reconnection after disable/enable
    let config = PeerConfig {
        idle_hold_time_secs: Some(1),
        ..Default::default()
    };
    let (server1, server2) = setup_two_peered_servers(config).await;
    let peer2 = server2.address.to_string();
    let peer1 = server1.address.to_string();

    assert_metric(
        &server1,
        "SessionEstablishedCount",
        &[("Peer", &peer2)],
        &[],
    )
    .await;
    let established_at = server1.client.get_peers().await.unwrap()[0]
        .established_at_ms
        .expect("established_at_ms on an Established peer");

    // Disable peer
    server1
        .client
        .disable_peer(server2.address.to_string())
        .await
        .unwrap();

    // Peer should go to Idle with admin_state Down
    poll_until(
        || async {
            let peers = server1.client.get_peers().await.unwrap();
            peers.len() == 1
                && peers[0].state == BgpState::Idle as i32
                && peers[0].admin_state == AdminState::Down as i32
                && peers[0].established_at_ms.is_none()
        },
        "Peer should be Idle with admin_state Down",
    )
    .await;

    // Disable sends Cease/AdministrativeShutdown (code 6, subcode 2):
    // server1 reports it sent, server2 reports it received.
    assert_metric(
        &server1,
        "NotificationSentCount",
        &[("Peer", &peer2), ("Code", "6")],
        &[("Subcode", "2")],
    )
    .await;
    assert_metric(
        &server1,
        "SessionDownCount",
        &[("Peer", &peer2)],
        &[("Reason", "local-notification")],
    )
    .await;
    assert_metric(
        &server2,
        "NotificationReceivedCount",
        &[("Peer", &peer1), ("Code", "6")],
        &[("Subcode", "2")],
    )
    .await;
    assert_metric(
        &server2,
        "SessionDownCount",
        &[("Peer", &peer1)],
        &[("Reason", "remote-notification")],
    )
    .await;

    // Disable is saved: rogg.conf records admin_down = true.
    let conf = server1.read_conf();
    let saved = conf
        .peers
        .iter()
        .find(|p| p.address == server2.address.to_string())
        .expect("peer in saved config");
    assert!(saved.admin_down, "rogg.conf must record admin_down = true");

    // Enable peer
    server1
        .client
        .enable_peer(server2.address.to_string())
        .await
        .unwrap();

    // Peer should reconnect and reach Established with admin_state Up
    // Use longer timeout to account for damping and retries
    poll_until_with_timeout(
        || async {
            let peers1 = server1.client.get_peers().await.unwrap();
            let peers2 = server2.client.get_peers().await.unwrap();
            eprintln!(
                "DEBUG: server1 peer: {:?}",
                peers1.first().map(|p| (p.state, p.admin_state))
            );
            eprintln!(
                "DEBUG: server2 peer: {:?}",
                peers2.first().map(|p| (p.state, p.admin_state))
            );
            peers1.len() == 1
                && peers1[0].state == BgpState::Established as i32
                && peers1[0].admin_state == AdminState::Up as i32
                && peers1[0].established_at_ms > Some(established_at)
        },
        "Peer should be Established with admin_state Up",
        Duration::from_secs(30),
    )
    .await;

    // Enable is saved too: rogg.conf clears admin_down.
    let conf = server1.read_conf();
    let saved = conf
        .peers
        .iter()
        .find(|p| p.address == server2.address.to_string())
        .expect("peer in saved config");
    assert!(
        !saved.admin_down,
        "rogg.conf must clear admin_down on enable"
    );
}

#[tokio::test]
async fn test_add_bmp_server() {
    let server = start_test_server(test_config(65001, 1)).await;

    let servers = server.client.get_bmp_servers().await.unwrap();
    assert_eq!(servers.len(), 0);

    let result = server
        .client
        .add_bmp_server("127.0.0.1:11019".to_string(), None)
        .await;
    assert!(result.is_ok());

    let result = server
        .client
        .add_bmp_server("127.0.0.1:11020".to_string(), None)
        .await;
    assert!(result.is_ok());

    let servers = server.client.get_bmp_servers().await.unwrap();
    assert_eq!(servers.len(), 2);
    assert!(servers.contains(&"127.0.0.1:11019".to_string()));
    assert!(servers.contains(&"127.0.0.1:11020".to_string()));
}

#[tokio::test]
async fn test_remove_bmp_server() {
    let server = start_test_server(test_config(65001, 1)).await;

    server
        .client
        .add_bmp_server("127.0.0.1:11019".to_string(), None)
        .await
        .unwrap();

    let servers = server.client.get_bmp_servers().await.unwrap();
    assert_eq!(servers.len(), 1);

    let result = server
        .client
        .remove_bmp_server("127.0.0.1:11019".to_string())
        .await;
    assert!(result.is_ok());

    let servers = server.client.get_bmp_servers().await.unwrap();
    assert_eq!(servers.len(), 0);
}

#[tokio::test]
async fn test_get_bmp_servers_empty() {
    let server = start_test_server(test_config(65001, 1)).await;

    let servers = server.client.get_bmp_servers().await.unwrap();
    assert_eq!(servers.len(), 0);
}

#[tokio::test]
async fn test_add_route_stream() {
    let server = start_test_server(test_config(65001, 1)).await;

    // Initially no routes
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 0);

    // Create multiple routes
    let routes_to_add = vec![
        AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        },
        AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "10.0.1.0/24".to_string(),
                next_hop: "192.168.1.2".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        },
        AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "10.0.2.0/24".to_string(),
                next_hop: "192.168.1.3".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        },
    ];

    // Add routes using streaming API
    let count = server.client.add_route_stream(routes_to_add).await.unwrap();

    // Should have added 3 routes
    assert_eq!(count, 3);

    // Verify routes are in RIB
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 3);
}

#[tokio::test]
async fn test_add_route_stream_with_invalid_route() {
    let server = start_test_server(test_config(65001, 1)).await;

    // Create routes with one invalid prefix
    let routes_to_add = vec![
        AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        },
        AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "invalid-prefix".to_string(),
                next_hop: "192.168.1.2".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        },
        AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "10.0.2.0/24".to_string(),
                next_hop: "192.168.1.3".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        },
    ];

    // Add routes using streaming API
    let count = server.client.add_route_stream(routes_to_add).await.unwrap();

    // Should have added 2 routes (invalid one skipped)
    assert_eq!(count, 2);

    // Verify only valid routes are in RIB
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 2);
}

async fn test_list_routes_impl(use_stream: bool) {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    // Server2 announces routes to Server1 (empty AS_PATH = local routes)
    let server2_addr = server2.address.to_string();
    for i in 0..5 {
        announce_route(
            &server2,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: format!("10.{}.0.0/24", i),
                next_hop: server2_addr.clone(),
                as_path: vec![], // Empty AS_PATH - local route,
                ..Default::default()
            })),
        )
        .await;
    }

    // Server1 also announces local routes
    for i in 10..15 {
        announce_route(
            &server1,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: format!("10.{}.0.0/24", i),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
        )
        .await;
    }

    // Wait for routes to propagate
    poll_until(
        || async {
            let routes = server1
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap();
            routes.len() == 10
        },
        "Timeout waiting for 10 routes in server1",
    )
    .await;

    // Test 1: GLOBAL - Should see all routes (5 from peer + 5 local)
    let global_routes = if use_stream {
        server1
            .client
            .list_routes_stream(ListRoutesRequest::default())
            .await
            .unwrap()
    } else {
        server1
            .client
            .list_routes(ListRoutesRequest::default())
            .await
            .unwrap()
    };
    assert_eq!(global_routes.len(), 10);

    // Test 2: ADJ_IN - Should only see routes received from server2
    let adj_in_req = ListRoutesRequest {
        rib_type: Some(RibType::AdjIn as i32),
        peer_address: Some(server2.address.to_string()),
        ..Default::default()
    };
    let adj_in_routes = if use_stream {
        server1
            .client
            .list_routes_stream(adj_in_req.clone())
            .await
            .unwrap()
    } else {
        server1
            .client
            .list_routes(adj_in_req.clone())
            .await
            .unwrap()
    };

    // Export policy prepends server2's ASN: [] -> [65002]
    // eBGP: no LOCAL_PREF
    let expected_adj_in: Vec<Route> = (0..5)
        .map(|i| {
            expected_route(
                &format!("10.{}.0.0/24", i),
                PathParams {
                    local_pref: None, // eBGP - no LOCAL_PREF
                    ..PathParams::from_peer(&server2)
                },
            )
        })
        .collect();

    assert!(routes_match(
        &adj_in_routes,
        &expected_adj_in,
        ExpectPathId::Ignore
    ));

    // Test 3: ADJ_OUT - Should see routes that server1 would send to server2
    let adj_out_req = ListRoutesRequest {
        rib_type: Some(RibType::AdjOut as i32),
        peer_address: Some(server2.address.to_string()),
        ..Default::default()
    };
    let adj_out_routes = if use_stream {
        server1
            .client
            .list_routes_stream(adj_out_req.clone())
            .await
            .unwrap()
    } else {
        server1
            .client
            .list_routes(adj_out_req.clone())
            .await
            .unwrap()
    };

    // Export policy prepends server1's ASN: [] -> [65001]
    // eBGP: no LOCAL_PREF, NEXT_HOP rewritten to local session address
    let expected_adj_out: Vec<Route> = (10..15)
        .map(|i| {
            expected_route(
                &format!("10.{}.0.0/24", i),
                PathParams {
                    peer_address: "127.0.0.1".to_string(),
                    local_pref: None, // eBGP - no LOCAL_PREF
                    ..PathParams::from_peer(&server1)
                },
            )
        })
        .collect();

    assert!(routes_match(
        &adj_out_routes,
        &expected_adj_out,
        ExpectPathId::Present
    ));
}

#[tokio::test]
async fn test_list_routes() {
    test_list_routes_impl(false).await;
}

#[tokio::test]
async fn test_list_routes_stream() {
    test_list_routes_impl(true).await;
}

#[tokio::test]
async fn test_list_peers_stream() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    let peers = server1.client.get_peers_stream().await.unwrap();
    assert_eq!(peers.len(), 1);
    assert!(verify_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await);
}

#[tokio::test]
async fn test_get_config() {
    // GetConfig returns the running `service bgp` block, as written to
    // rogg.conf.
    let server = start_test_server(bgp_config(
        65042,
        "127.0.0.1:0",
        Ipv4Addr::new(10, 0, 0, 1),
        90,
    ))
    .await;

    server
        .client
        .add_peer(
            "10.0.0.5".to_string(),
            Some(SessionConfig {
                asn: Some(65099),
                port: Some(179),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    let text = server.client.get_config().await.unwrap().text;
    assert_eq!(text, fs::read_to_string(server.config_path()).unwrap());

    // Server-level fields + peer block (address is the block header).
    assert!(text.contains("service bgp {"), "missing service: {}", text);
    assert!(text.contains("asn 65042"), "missing asn: {}", text);
    assert!(
        text.contains("router-id 10.0.0.1"),
        "missing router-id: {}",
        text
    );
    assert!(text.contains("hold-time 90"), "missing hold-time: {}", text);
    assert!(
        text.contains("peer 10.0.0.5 {"),
        "missing peer block: {}",
        text
    );
    assert!(
        text.contains("remote-as 65099"),
        "missing remote-as: {}",
        text
    );

    // Round-trip: output must reparse into an equivalent BgpConfig.
    let reparsed = BgpConfig::from_conf_str(&text).unwrap();
    assert_eq!(reparsed.asn, 65042);
    assert_eq!(reparsed.router_id, Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(reparsed.hold_time_secs, 90);
    assert_eq!(reparsed.peers.len(), 1);
    let saved = reparsed.peers.first().unwrap();
    assert_eq!(saved.address, "10.0.0.5");
    assert_eq!(saved.asn, Some(65099));
}

#[tokio::test]
async fn test_get_server_info() {
    let server = start_test_server(test_config(65001, 1)).await;

    // Initially should have 0 routes
    verify_server_info(&server, Ipv4Addr::new(127, 0, 0, 1), server.bgp_port, 0).await;

    // Add some routes
    for i in 0..5 {
        announce_route(
            &server,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: format!("10.{}.0.0/24", i),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
        )
        .await;
    }

    // Should now have 5 routes
    verify_server_info(&server, Ipv4Addr::new(127, 0, 0, 1), server.bgp_port, 5).await;

    // Remove 2 routes
    server
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await
        .unwrap();
    server
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.1.0.0/24".to_string())),
        })
        .await
        .unwrap();

    // Should now have 3 routes
    verify_server_info(&server, Ipv4Addr::new(127, 0, 0, 1), server.bgp_port, 3).await;
}

#[tokio::test]
async fn test_extended_community_roundtrip() {
    use rogg::bgp::grpc::proto::extended_community::Community;
    use rogg::bgp::grpc::proto_community::u64_to_proto_extcomm;
    use rogg::bgp::wire::ext_community::*;

    let server = start_test_server(bgp_config(
        64512,
        "127.0.0.1:0",
        Ipv4Addr::new(127, 0, 0, 1),
        90,
    ))
    .await;

    // Create route with extended communities using helper functions
    let ext_comms_u64 = [
        from_two_octet_as(2, 65000, 100), // RT:65000:100
        from_ipv4(2, u32::from(Ipv4Addr::new(192, 168, 1, 1)), 200), // RT:192.168.1.1:200
        from_four_octet_as(3, 4200000000, 300), // RO:4200000000:300
    ];
    let ext_comms: Vec<_> = ext_comms_u64
        .iter()
        .map(|ec| u64_to_proto_extcomm(*ec))
        .collect();

    server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.0.2.1".to_string(),
                origin: Origin::Igp as i32,
                local_pref: Some(100),
                extended_communities: ext_comms.clone(),
                ..Default::default()
            }))),
        })
        .await
        .unwrap();

    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].paths.len(), 1);

    let returned_ext_comms = &routes[0].paths[0].extended_communities;
    assert_eq!(returned_ext_comms.len(), 3);

    // Verify first ext comm (two-octet AS)
    let first = &returned_ext_comms[0].community;
    match first {
        Some(Community::TwoOctetAs(ec)) => {
            assert!(ec.is_transitive);
            assert_eq!(ec.sub_type, 2);
            assert_eq!(ec.asn, 65000);
            assert_eq!(ec.local_admin, 100);
        }
        _ => panic!("Expected TwoOctetAs"),
    }

    // Verify second ext comm (IPv4)
    let second = &returned_ext_comms[1].community;
    match second {
        Some(Community::Ipv4Address(ec)) => {
            assert!(ec.is_transitive);
            assert_eq!(ec.sub_type, 2);
            assert_eq!(ec.address, "192.168.1.1");
            assert_eq!(ec.local_admin, 200);
        }
        _ => panic!("Expected Ipv4Address"),
    }

    // Verify third ext comm (four-octet AS)
    let third = &returned_ext_comms[2].community;
    match third {
        Some(Community::FourOctetAs(ec)) => {
            assert!(ec.is_transitive);
            assert_eq!(ec.sub_type, 3);
            assert_eq!(ec.asn, 4200000000);
            assert_eq!(ec.local_admin, 300);
        }
        _ => panic!("Expected FourOctetAs"),
    }
}

#[tokio::test]
async fn test_add_route_with_invalid_prefix_length() {
    let server = start_test_server(test_config(65001, 1)).await;

    // Test IPv4 with prefix length > 32
    let result = server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "1.1.1.0/123".to_string(),
                next_hop: "192.0.2.1".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        })
        .await;

    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("IPv4 prefix length 123 exceeds 32"));

    // Test IPv4 with prefix length = 33
    let result = server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "10.0.0.0/33".to_string(),
                next_hop: "192.0.2.1".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        })
        .await;

    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("IPv4 prefix length 33 exceeds 32"));

    // Test IPv6 with prefix length > 128
    let result = server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "2001:db8::/200".to_string(),
                next_hop: "2001:db8::1".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        })
        .await;

    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("IPv6 prefix length 200 exceeds 128"));

    // Verify no routes were added
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 0);
}

/// API reports configured peer ASN when session is down.
#[tokio::test]
async fn test_peer_asn_api_fallback() {
    let server = start_test_server(test_config(65001, 1)).await;

    // Add peer with asn but don't start the other side
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                asn: Some(65002),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // list_peers should report configured asn when down
    let peers = server.client.get_peers().await.unwrap();
    let peer = peers.iter().find(|p| p.address == "127.0.0.2").unwrap();
    assert_eq!(peer.asn, 65002, "should show configured asn when down");
    assert_ne!(peer.state, BgpState::Established as i32);

    // get_peer should also report it
    let (peer_detail, _) = server
        .client
        .get_peer("127.0.0.2".to_string())
        .await
        .unwrap();
    assert_eq!(peer_detail.unwrap().asn, 65002);
}

#[tokio::test]
async fn test_add_peer_invalid_ttl_min() {
    let server = start_test_server(test_config(65001, 1)).await;
    for ttl in [0u32, 256, 1000] {
        let result = server
            .client
            .add_peer(
                "127.0.0.2".to_string(),
                Some(SessionConfig {
                    ttl_min: Some(ttl),
                    ..Default::default()
                }),
            )
            .await;
        assert!(result.is_err(), "ttl_min={ttl} should be rejected");
        assert_eq!(
            result.unwrap_err().code(),
            tonic::Code::InvalidArgument,
            "ttl_min={ttl}"
        );
    }
}

/// Session settings of a peer added through the API are kept in the
/// running config and in rogg.conf.
#[tokio::test]
async fn test_add_peer_saves_session_settings() {
    let server = start_test_server(test_config(65001, 1)).await;

    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                graceful_restart: Some(GracefulRestartConfig {
                    enabled: Some(true),
                    restart_time_secs: Some(90),
                }),
                llgr: Some(ProtoLlgrConfig {
                    enabled: Some(true),
                    stale_time_secs: Some(3600),
                    afi_safis: vec![ProtoAfiSafi { afi: 1, safi: 1 }],
                }),
                max_prefix: Some(ProtoMaxPrefixSetting {
                    limit: 1000,
                    action: ProtoMaxPrefixAction::Discard as i32,
                }),
                add_path_send: Some(ProtoAddPathSendMode::AddPathSendAll as i32),
                add_path_receive: Some(true),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    let (peer, _) = server
        .client
        .get_peer("127.0.0.2".to_string())
        .await
        .unwrap();
    let session_config = peer.unwrap().session_config.unwrap();
    let llgr = session_config.llgr.unwrap();
    assert_eq!(llgr.enabled, Some(true));
    assert_eq!(llgr.stale_time_secs, Some(3600));
    assert_eq!(llgr.afi_safis.len(), 1);

    let saved = server.read_conf();
    let saved_peer = saved.find_peer("127.0.0.2".parse().unwrap()).unwrap();
    assert_eq!(saved_peer.graceful_restart.restart_time, 90);
    assert_eq!(
        saved_peer.llgr,
        Some(LlgrConfig {
            enabled: true,
            stale_time: Some(3600),
            afi_safis: Some(vec![AfiSafi::new(Afi::Ipv4, Safi::Unicast)]),
        })
    );
    assert_eq!(
        saved_peer.max_prefix,
        Some(MaxPrefixSetting {
            limit: 1000,
            action: MaxPrefixAction::Discard,
        })
    );
    assert_eq!(saved_peer.add_path_send, AddPathSend::All);
    assert!(saved_peer.add_path_receive);
}

/// gRPC: Add, list, and remove RPKI caches.
#[tokio::test]
async fn test_rpki_add_list_remove() {
    let server = start_test_server(test_config(65001, 1)).await;

    // No caches initially
    let resp = server.client.list_rpki_caches().await.unwrap();
    assert!(resp.caches.is_empty());
    assert_eq!(resp.total_vrp_count, 0);

    // Add a cache via gRPC
    let msg = server
        .client
        .add_rpki_cache(AddRpkiCacheRequest {
            address: "10.0.0.2:323".to_string(),
            preference: Some(5),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(msg.contains("added"));

    // List should show the cache
    let resp = server.client.list_rpki_caches().await.unwrap();
    assert_eq!(resp.caches.len(), 1);
    assert_eq!(resp.caches[0].address, "10.0.0.2:323");
    assert_eq!(resp.caches[0].preference, 5);
    assert_eq!(resp.caches[0].transport, "tcp");
    assert!(resp.caches[0].session_active);

    // Remove the cache
    let msg = server
        .client
        .remove_rpki_cache("10.0.0.2:323".to_string())
        .await
        .unwrap();
    assert!(msg.contains("removed"));

    // List should be empty again
    let resp = server.client.list_rpki_caches().await.unwrap();
    assert!(resp.caches.is_empty());
}

/// gRPC: AddRpkiCache with SSH transport validates required fields.
#[tokio::test]
async fn test_rpki_add_ssh_missing_fields() {
    let server = start_test_server(test_config(65001, 1)).await;

    // SSH transport without username -> error
    let result = server
        .client
        .add_rpki_cache(AddRpkiCacheRequest {
            address: "10.0.0.2:22".to_string(),
            transport: Some("ssh".to_string()),
            ..Default::default()
        })
        .await;
    assert!(result.is_err());

    // SSH transport without private key -> error
    let result = server
        .client
        .add_rpki_cache(AddRpkiCacheRequest {
            address: "10.0.0.2:22".to_string(),
            transport: Some("ssh".to_string()),
            ssh_username: Some("rpki".to_string()),
            ..Default::default()
        })
        .await;
    assert!(result.is_err());
}

fn make_ls_node_nlri(as_number: u32, router_id: &[u8]) -> LsNlri {
    LsNlri {
        nlri_type: LsNlriType::LsNode as i32,
        protocol_id: LsProtocolId::LsDirect as i32,
        local_node: Some(LsNodeDescriptor {
            as_number: Some(as_number),
            igp_router_id: router_id.to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn make_ls_attr(name: &str) -> LsAttribute {
    LsAttribute {
        node: Some(LsNodeAttribute {
            name: Some(name.to_string()),
            ipv4_router_id: Some("10.0.0.1".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn test_add_ls_route() {
    let server = start_test_server(bgp_config(
        64512,
        "127.0.0.1:0",
        Ipv4Addr::new(127, 0, 0, 1),
        90,
    ))
    .await;

    let nlri = make_ls_node_nlri(65001, &[10, 0, 0, 1]);
    let attr = make_ls_attr("router1");

    server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ls(Box::new(AddLsRouteRequest {
                nlri: Some(nlri),
                attribute: Some(attr),
                next_hop: None,
            }))),
        })
        .await
        .unwrap();

    // LS route should appear in unfiltered get_routes
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    let ls_routes: Vec<&Route> = routes
        .iter()
        .filter(|r| matches!(&r.key, Some(route::Key::LsNlri(_))))
        .collect();
    assert_eq!(ls_routes.len(), 1, "expected 1 LS route in unfiltered list");

    let route = ls_routes[0];
    let nlri = match &route.key {
        Some(route::Key::LsNlri(n)) => n,
        _ => panic!("expected LS NLRI key"),
    };
    assert_eq!(nlri.nlri_type, LsNlriType::LsNode as i32);
    assert_eq!(nlri.protocol_id, LsProtocolId::LsDirect as i32);
    let local_node = nlri.local_node.as_ref().unwrap();
    assert_eq!(local_node.as_number, Some(65001));

    // Verify LS attribute roundtrip (ls_attribute moved to Path)
    let ls_attr = route.paths[0].ls_attribute.as_ref().unwrap();
    let node_attr = ls_attr.node.as_ref().unwrap();
    assert_eq!(node_attr.name, Some("router1".to_string()));
    assert_eq!(node_attr.ipv4_router_id, Some("10.0.0.1".to_string()));
}

#[tokio::test]
async fn test_remove_ls_route() {
    let server = start_test_server(bgp_config(
        64512,
        "127.0.0.1:0",
        Ipv4Addr::new(127, 0, 0, 1),
        90,
    ))
    .await;

    let nlri = make_ls_node_nlri(65001, &[10, 0, 0, 1]);
    let attr = make_ls_attr("router1");

    // Add
    server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ls(Box::new(AddLsRouteRequest {
                nlri: Some(nlri.clone()),
                attribute: Some(attr),
                next_hop: None,
            }))),
        })
        .await
        .unwrap();

    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(
        routes
            .iter()
            .filter(|r| matches!(&r.key, Some(route::Key::LsNlri(_))))
            .count(),
        1
    );

    // Remove
    server
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::LsNlri(Box::new(nlri))),
        })
        .await
        .unwrap();

    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(
        routes
            .iter()
            .filter(|r| matches!(&r.key, Some(route::Key::LsNlri(_))))
            .count(),
        0,
        "LS route should be removed"
    );
}

/// RFC 9552 Section 8.2.3: configured Instance-ID is applied to locally originated LS routes.
#[tokio::test]
async fn test_ls_instance_id_config() {
    let mut config = bgp_config(64512, "127.0.0.1:0", Ipv4Addr::new(127, 0, 0, 1), 90);
    config.bgp_ls.instance_id = 99;
    let server = start_test_server(config).await;

    // Inject LS route with identifier=0 (unset by caller)
    let nlri = make_ls_node_nlri(65001, &[10, 0, 0, 1]);
    assert_eq!(nlri.identifier, 0);

    server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ls(Box::new(AddLsRouteRequest {
                nlri: Some(nlri),
                attribute: Some(make_ls_attr("router1")),
                next_hop: None,
            }))),
        })
        .await
        .unwrap();

    let routes = server
        .client
        .list_routes(ListRoutesRequest {
            afi: Some(16388),
            safi: Some(71),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(routes.len(), 1);

    let stored_nlri = match &routes[0].key {
        Some(route::Key::LsNlri(n)) => n,
        _ => panic!("expected LS NLRI key"),
    };
    assert_eq!(
        stored_nlri.identifier, 99,
        "configured instance_id should be applied"
    );
}

#[tokio::test]
async fn test_list_routes_family_filter() {
    let server = start_test_server(bgp_config(
        64512,
        "127.0.0.1:0",
        Ipv4Addr::new(127, 0, 0, 1),
        90,
    ))
    .await;

    // Add an IP route
    server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.0.2.1".to_string(),
                origin: Origin::Igp as i32,
                ..Default::default()
            }))),
        })
        .await
        .unwrap();

    // Add an LS route
    let nlri = make_ls_node_nlri(65001, &[10, 0, 0, 1]);
    server
        .client
        .add_route(AddRouteRequest {
            route: Some(add_route_request::Route::Ls(Box::new(AddLsRouteRequest {
                nlri: Some(nlri),
                attribute: Some(make_ls_attr("router1")),
                next_hop: None,
            }))),
        })
        .await
        .unwrap();

    // Unfiltered: both routes
    let all = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(all.len(), 2, "should have 1 IP + 1 LS route");

    // Filter by IPv4 unicast (AFI=1, SAFI=1): only IP route
    let ipv4_only = server
        .client
        .list_routes(ListRoutesRequest {
            afi: Some(1),
            safi: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ipv4_only.len(), 1, "should have 1 IPv4 route");
    assert!(matches!(
        &ipv4_only[0].key,
        Some(route::Key::Prefix(p)) if !p.is_empty()
    ));

    // Filter by BGP-LS (AFI=16388, SAFI=71): only LS route
    let ls_only = server
        .client
        .list_routes(ListRoutesRequest {
            afi: Some(16388),
            safi: Some(71),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(ls_only.len(), 1, "should have 1 LS route");
    assert!(matches!(&ls_only[0].key, Some(route::Key::LsNlri(_))));
}

/// Drive a fresh config change by adding one more BMP server.
async fn commit_once(server: &TestServer, port: u16) {
    server
        .client
        .add_bmp_server(format!("127.0.0.1:{}", port), None)
        .await
        .expect("add bmp server");
}

/// Each write keeps the file it replaced as rogg.conf.prev.
#[tokio::test]
async fn test_config_write_keeps_prev() {
    let server = start_test_server(test_config(65001, 1)).await;
    commit_once(&server, 11200).await;
    assert!(server.read_prev_conf().bmp_servers.is_empty());
    commit_once(&server, 11201).await;
    assert_eq!(server.read_prev_conf().bmp_servers.len(), 1);
    assert_eq!(server.read_conf().bmp_servers.len(), 2);
}

/// An applied config keeps its order and comments, also when a single call
/// rewrites it.
#[tokio::test]
async fn test_config_keeps_comments_and_order() {
    let server = start_test_server(test_config(65001, 1)).await;
    let text = server.client.get_config().await.unwrap().text;
    let router_id = text
        .lines()
        .find(|line| line.starts_with("  router-id "))
        .unwrap();
    let written = text.replacen(&format!("{}\n", router_id), "", 1).replacen(
        "  asn ",
        &format!("{}\n  # our AS\n  asn ", router_id),
        1,
    );
    server.apply_config(written).await.unwrap();

    commit_once(&server, 11250).await;
    let saved = fs::read_to_string(server.config_path()).unwrap();
    let want = format!("{}\n  # our AS\n  asn 65001\n", router_id);
    assert!(saved.contains(&want), "{}", saved);
    assert_eq!(server.client.get_config().await.unwrap().text, saved);
    assert_eq!(server.read_conf().bmp_servers.len(), 1);
}

/// ApplyConfig with an expected hash applies only if the config still has
/// that hash. Any change, imperative calls included, changes it.
#[tokio::test]
async fn test_apply_config_expected_hash() {
    let server = start_test_server(test_config(65001, 1)).await;
    let start = server.client.get_config().await.unwrap();

    commit_once(&server, 11300).await;
    let current = server.client.get_config().await.unwrap();
    assert_ne!(current.hash, start.hash);

    let mut candidate = server.read_conf();
    candidate.bmp_servers.clear();
    let err = server
        .client
        .apply_config(candidate.to_conf_str().unwrap(), Some(start.hash))
        .await
        .expect_err("stale expected hash");
    assert_eq!(err.code(), Code::Aborted, "{}", err.message());
    assert_eq!(server.client.get_config().await.unwrap(), current);
    assert_eq!(server.read_conf().bmp_servers.len(), 1);

    let hash = server
        .client
        .apply_config(candidate.to_conf_str().unwrap(), Some(current.hash))
        .await
        .unwrap();
    let after = server.client.get_config().await.unwrap();
    assert_eq!(after.hash, hash);
    assert!(server.read_conf().bmp_servers.is_empty());
}

#[tokio::test]
async fn test_commit_validation_failure_changes_nothing() {
    let server = start_test_server(test_config(65001, 1)).await;

    // Establish a known-good state with one BMP server.
    commit_once(&server, 11500).await;
    let before = server.read_conf();
    assert_eq!(before.bmp_servers.len(), 1);
    let prev = fs::read_to_string(prev_path_for(&server.config_path())).unwrap();

    // Bad BMP address fails validation.
    let bad_candidate = format!(
        "router-id {}\nasn 65001\nlisten-addr \"{}\"\nbmp-server \"not-a-valid-address\" {{}}\n",
        before.router_id, before.listen_addr
    );
    let result = server.apply_config(bad_candidate).await;
    assert!(result.is_err(), "commit with bad BMP address must fail");

    // ASN change parses fine but fails validation.
    let mut asn_change = before.clone();
    asn_change.asn = 65099;
    let result = server.apply_config(asn_change.to_conf_str().unwrap()).await;
    assert!(result.is_err(), "commit with changed asn must fail");
    assert_metric(&server, "ConfigReloadFailureCount", &[], &[]).await;

    // rogg.conf and rogg.conf.prev unchanged.
    let after = server.read_conf();
    assert_eq!(after.bmp_servers.len(), 1);
    assert_eq!(
        after.bmp_servers[0].address, before.bmp_servers[0].address,
        "failed commit must not mutate rogg.conf"
    );
    assert_eq!(
        fs::read_to_string(prev_path_for(&server.config_path())).unwrap(),
        prev
    );
}

#[tokio::test]
async fn test_commit_write_failure_changes_nothing() {
    let server = start_test_server(test_config(65001, 1)).await;
    let before_text = server.client.get_config().await.unwrap();
    let before_file = server.read_conf();

    // A directory where the temp file goes makes the write fail.
    let tmp = server.config_path().with_extension("conf.tmp");
    fs::create_dir(&tmp).unwrap();

    let mut candidate = before_file.clone();
    candidate.bmp_servers.push(BmpConfig {
        address: "127.0.0.1:11600".to_string(),
        statistics_timeout: None,
    });
    let result = server.apply_config(candidate.to_conf_str().unwrap()).await;
    assert!(result.is_err(), "commit must fail when the write fails");
    assert_metric(&server, "ConfigReloadFailureCount", &[], &[]).await;

    assert!(server.client.get_bmp_servers().await.unwrap().is_empty());
    assert_eq!(server.client.get_config().await.unwrap(), before_text);
    assert!(server.read_conf().bmp_servers.is_empty());
}

/// A commit that changes only a policy's prefix set applies it to an
/// established session, on import and on export.
#[tokio::test]
async fn test_commit_policy_change_takes_effect() {
    for direction in ["import", "export"] {
        let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;
        // The policy lives on the receiver for import, the sender for export.
        let (policy_server, policy_peer) = match direction {
            "import" => (&server1, server2.address.to_string()),
            _ => (&server2, server1.address.to_string()),
        };
        apply_export_prefix_reject_policy(
            policy_server,
            &policy_peer,
            "blocked",
            vec![("10.1.0.0/24", None)],
        )
        .await;
        if direction == "import" {
            apply_policy_to_common_families(policy_server, &policy_peer, "import", "blocked").await;
        }

        for (prefix, next_hop) in [
            ("10.0.0.0/24", "192.168.1.1"),
            ("10.1.0.0/24", "192.168.1.2"),
        ] {
            announce_route(
                &server2,
                RouteParams::Ip(Box::new(IpRouteParams {
                    prefix: prefix.to_string(),
                    next_hop: next_hop.to_string(),
                    ..Default::default()
                })),
            )
            .await;
        }
        let received = || async {
            server1
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap()
                .iter()
                .filter_map(|route| match &route.key {
                    Some(route::Key::Prefix(prefix)) => Some(prefix.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        poll_until(
            || async { received().await == vec!["10.0.0.0/24".to_string()] },
            &format!("{}: only the unblocked route arrives", direction),
        )
        .await;

        let text = policy_server.client.get_config().await.unwrap().text;
        let mut candidate = BgpConfig::from_conf_str(&text).unwrap();
        candidate.defined_sets.prefix_sets[0]
            .prefixes
            .push(PrefixMatchConfig {
                prefix: "10.0.0.0/24".to_string(),
                masklength_range: None,
            });
        policy_server
            .apply_config(candidate.to_conf_str().unwrap())
            .await
            .expect("commit");

        poll_until(
            || async { received().await.is_empty() },
            &format!("{}: committed policy blocks both routes", direction),
        )
        .await;
    }
}

/// Graceful shutdown and policy assignment change by commit without a
/// session reset.
#[tokio::test]
async fn test_commit_live_peer_changes_keep_session() {
    struct TestCase {
        desc: &'static str,
        change: fn(&mut ConfPeerConfig),
    }
    let cases = [
        TestCase {
            desc: "graceful shutdown",
            change: |peer| peer.graceful_shutdown = true,
        },
        TestCase {
            desc: "export policy",
            change: |peer| {
                for family in &mut peer.afi_safis {
                    family.export_policy = vec![DEFAULT_DENY_ALL.to_string()];
                }
            },
        },
    ];

    for TestCase { desc, change } in cases {
        let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;
        let established_at = |server: &TestServer| {
            let client = server.client.clone();
            async move { client.get_peers().await.unwrap()[0].established_at_ms }
        };
        let before = (
            established_at(&server1).await,
            established_at(&server2).await,
        );
        assert!(
            before.0.is_some() && before.1.is_some(),
            "{desc}: not established"
        );

        let text = server2.client.get_config().await.unwrap().text;
        let mut candidate = BgpConfig::from_conf_str(&text).unwrap();
        change(candidate.find_peer_mut(server1.address).unwrap());
        server2
            .apply_config(candidate.to_conf_str().unwrap())
            .await
            .expect("commit");

        poll_while(
            || async {
                (
                    established_at(&server1).await,
                    established_at(&server2).await,
                ) == before
            },
            Duration::from_secs(2),
            &format!("{desc}: session was reset"),
        )
        .await;
    }
}

/// Committing admin-down stops the session, committing it back starts it.
#[tokio::test]
async fn test_commit_admin_down() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    for (admin_down, state, admin_state) in [
        (true, BgpState::Idle, AdminState::Down),
        (false, BgpState::Established, AdminState::Up),
    ] {
        let text = server1.client.get_config().await.unwrap().text;
        let mut candidate = BgpConfig::from_conf_str(&text).unwrap();
        candidate.find_peer_mut(server2.address).unwrap().admin_down = admin_down;
        server1
            .apply_config(candidate.to_conf_str().unwrap())
            .await
            .expect("commit");

        poll_until_with_timeout(
            || async {
                let peers = server1.client.get_peers().await.unwrap();
                peers.len() == 1
                    && peers[0].state == state as i32
                    && peers[0].admin_state == admin_state as i32
            },
            &format!("admin_down {}: peer reaches {:?}", admin_down, state),
            Duration::from_secs(30),
        )
        .await;
    }
}

/// Every call that changes config saves it, so a restart from rogg.conf
/// keeps the change.
#[tokio::test]
async fn test_config_calls_save_to_rogg_conf() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;
    let peer = server2.address.to_string();
    let client = &server1.client;

    client
        .add_bmp_server("127.0.0.1:11700".to_string(), None)
        .await
        .unwrap();
    client
        .add_rpki_cache(AddRpkiCacheRequest {
            address: "10.0.0.2:323".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    apply_export_prefix_reject_policy(&server1, &peer, "blocked", vec![("10.1.0.0/24", None)])
        .await;
    client
        .set_peer_graceful_shutdown(peer.clone(), true)
        .await
        .unwrap();

    let saved = BgpConfig::from_conf_file(&server1.config_path()).unwrap();
    assert_eq!(saved.bmp_servers[0].address, "127.0.0.1:11700");
    assert_eq!(saved.rpki_caches[0].address, "10.0.0.2:323");
    assert!(saved
        .defined_sets
        .prefix_sets
        .iter()
        .any(|set| set.name == "blocked"));
    assert!(saved
        .policy_definitions
        .iter()
        .any(|policy| policy.name == "blocked"));
    let saved_peer = saved.find_peer(server2.address).unwrap();
    assert!(saved_peer.graceful_shutdown);
    assert_eq!(
        saved_peer.export_policy_for(Afi::Ipv4, Safi::Unicast),
        ["blocked".to_string()]
    );

    client
        .remove_bmp_server("127.0.0.1:11700".to_string())
        .await
        .unwrap();
    client
        .remove_rpki_cache("10.0.0.2:323".to_string())
        .await
        .unwrap();
    let saved = BgpConfig::from_conf_file(&server1.config_path()).unwrap();
    assert!(saved.bmp_servers.is_empty());
    assert!(saved.rpki_caches.is_empty());
}

/// IP and BGP-LS routes added or removed through the API stay that way
/// after a restart from rogg.conf.
#[tokio::test]
async fn test_added_routes_survive_restart() {
    let mut config = test_config(65001, 1);
    config.originate = vec![OriginateRoute {
        prefix: "10.0.0.0/24".to_string(),
        nexthop: "192.168.1.1".to_string(),
        ..Default::default()
    }];
    config.bgp_ls.instance_id = 5;
    config.originate_ls = vec![OriginateLsRoute {
        nlri_type: LsNlriKind::Node,
        protocol: 4,
        nexthop: "0.0.0.0".parse().unwrap(),
        link_local: None,
        local_node: LsNodeBlock {
            as_number: Some(65009),
            igp_router_id: Some(vec![10, 0, 0, 9]),
            ..Default::default()
        },
        remote_node: LsNodeBlock::default(),
        link: LsLinkBlock::default(),
        prefix: LsPrefixBlock::default(),
        attribute: None,
    }];
    let server = start_test_server(config).await;
    let ip_route = |prefix: &str| AddIpRouteRequest {
        prefix: prefix.to_string(),
        next_hop: "192.168.1.1".to_string(),
        ..Default::default()
    };
    let add = |ip: AddIpRouteRequest| AddRouteRequest {
        route: Some(add_route_request::Route::Ip(Box::new(ip))),
    };

    server
        .client
        .add_route(add(AddIpRouteRequest {
            origin: Origin::Egp as i32,
            as_path: vec![
                AsPathSegment {
                    segment_type: AsPathSegmentType::AsSequence as i32,
                    asns: vec![65010, 65020],
                },
                AsPathSegment {
                    segment_type: AsPathSegmentType::AsSet as i32,
                    asns: vec![65030, 65040],
                },
            ],
            local_pref: Some(200),
            med: Some(50),
            atomic_aggregate: true,
            communities: vec![65000 << 16 | 100],
            large_communities: vec![LargeCommunity {
                global_admin: 65000,
                local_data_1: 1,
                local_data_2: 2,
            }],
            originator_id: Some("1.1.1.1".to_string()),
            cluster_list: vec!["2.2.2.2".to_string()],
            ..ip_route("10.1.0.0/24")
        }))
        .await
        .unwrap();
    let added = server
        .client
        .add_route_stream(vec![
            add(ip_route("10.2.0.0/24")),
            add(ip_route("10.3.0.0/24")),
        ])
        .await
        .unwrap();
    assert_eq!(added, 2);
    // Adding a prefix again replaces its entry.
    server
        .client
        .add_route(add(AddIpRouteRequest {
            med: Some(10),
            ..ip_route("10.3.0.0/24")
        }))
        .await
        .unwrap();
    // Removing a configured originate removes its entry.
    server
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await
        .unwrap();

    let add_ls =
        |as_number: u32, router_id: &[u8], attribute: Option<LsAttribute>| AddRouteRequest {
            route: Some(add_route_request::Route::Ls(Box::new(AddLsRouteRequest {
                nlri: Some(make_ls_node_nlri(as_number, router_id)),
                attribute,
                next_hop: None,
            }))),
        };
    for request in [
        add_ls(65001, &[10, 0, 0, 1], Some(make_ls_attr("router1"))),
        add_ls(65002, &[10, 0, 0, 2], None),
        add_ls(65002, &[10, 0, 0, 2], Some(make_ls_attr("router2"))),
    ] {
        server.client.add_route(request).await.unwrap();
    }
    // The configured entry has Identifier 5; the key sent here has 0.
    server
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::LsNlri(Box::new(
                make_ls_node_nlri(65009, &[10, 0, 0, 9]),
            ))),
        })
        .await
        .unwrap();

    let saved = server.read_conf().to_conf_str().unwrap();
    let lines: Vec<&str> = saved
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("originate "))
        .collect();
    assert_eq!(
        lines,
        [
            "originate 10.1.0.0/24 nexthop 192.168.1.1 origin egp as-path \"65010 65020 {65030 65040}\" \
             med 50 local-pref 200 atomic-aggregate community 65000:100 large-community 65000:1:2 \
             originator-id 1.1.1.1 cluster-list 2.2.2.2",
            "originate 10.2.0.0/24 nexthop 192.168.1.1",
            "originate 10.3.0.0/24 nexthop 192.168.1.1 med 10",
        ]
    );
    let ls_entry = |as_number: u32, router_id: &str, name: &str| {
        format!(
            "originate-ls node {{\n  protocol direct\n  local-node {{\n    as {as_number}\n    \
             igp-router-id {router_id}\n  }}\n  attribute {{\n    node-name {name}\n    \
             local-ipv4-router-id 10.0.0.1\n  }}\n}}"
        )
    };
    let saved_ls: Vec<String> = server
        .read_conf()
        .originate_ls
        .iter()
        .map(|route| OriginateLsBlock::from(route).to_string())
        .collect();
    assert_eq!(
        saved_ls,
        [
            ls_entry(65001, "0x0a000001", "router1"),
            ls_entry(65002, "0x0a000002", "router2"),
        ]
    );

    let routes = |server: &TestServer| {
        let client = server.client.clone();
        async move {
            let mut routes = client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap();
            for path in routes.iter_mut().flat_map(|route| route.paths.iter_mut()) {
                path.local_path_id = None;
            }
            routes.sort_by_key(|route| format!("{:?}", route.key));
            routes
        }
    };
    let before = routes(&server).await;
    assert_eq!(before.len(), 5);
    for route in &before {
        if let Some(route::Key::LsNlri(nlri)) = &route.key {
            assert_eq!(nlri.identifier, 5);
        }
    }
    let restarted = start_test_server(server.read_conf()).await;
    assert_eq!(routes(&restarted).await, before);
}

/// Validates that the brace-format text produced by ggsh's per-block AST
/// (via `Display`) round-trips through the daemon's ApplyConfig and lands
/// in both `self.config` and on-disk `rogg.conf`. The candidate is built
/// directly from `rogg::conf::language_bgp` types to mirror what the
/// `apply_set_*` functions in `ggsh/src/cmd_configure.rs` produce.
#[tokio::test]
async fn test_ggsh_set_then_commit_persists() {
    let server = start_test_server(test_config(65001, 1)).await;
    let starting = server.read_conf();
    let asn = starting.asn;
    let router_id = starting.router_id;
    let listen_addr = starting.listen_addr.clone();

    let peer = PeerBlock {
        name: "peer1".to_string(),
        items: lines([
            PeerStmt::Setting(Setting::Address("10.0.0.1".to_string())),
            PeerStmt::Setting(Setting::RemoteAs(65002)),
            PeerStmt::Setting(Setting::NextHopSelf(true)),
            PeerStmt::Family(FamilyBlock {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                items: lines([FamilyDirective::ExportPolicy("mine-only".to_string())]),
            }),
        ]),
    };
    let policy = PolicyBlock {
        name: "mine-only".to_string(),
        items: lines([
            PolicyRule::Match {
                set_name: "my-prefixes".to_string(),
                action: "accept".to_string(),
            },
            PolicyRule::Default {
                action: "reject".to_string(),
            },
        ]),
    };
    let prefix_list = PrefixListBlock {
        name: "my-prefixes".to_string(),
        items: lines([PrefixListEntry {
            prefix: "172.23.211.0/27".to_string(),
            range: None,
        }]),
    };
    let body = BgpServiceBody {
        items: lines([
            BodyStmt::Setting(Setting::Asn(asn)),
            BodyStmt::Setting(Setting::RouterId(router_id)),
            BodyStmt::Setting(Setting::ListenAddr(listen_addr.clone())),
            BodyStmt::Setting(Setting::SysName("test-bgpgg-127.0.0.1".to_string())),
            BodyStmt::Setting(Setting::SysDescr("test bgpgg router".to_string())),
            BodyStmt::Peer(peer),
            BodyStmt::Policy(policy),
            BodyStmt::PrefixList(prefix_list),
        ]),
    };
    let candidate = Root {
        items: lines([Service::Bgp(body)]),
    };

    server
        .apply_config(candidate.to_string())
        .await
        .expect("commit succeeds");

    assert_metric(&server, "ConfigReloadSuccessCount", &[], &[]).await;

    // Daemon's persisted view reflects the new peer settings.
    let after = server.read_conf();
    assert_eq!(after.peers.len(), 1, "peer added");
    let added = after.peers.first().unwrap();
    assert_eq!(added.name, "peer1");
    assert_eq!(added.address, "10.0.0.1");
    assert_eq!(added.asn, Some(65002));
    assert!(added.next_hop_self);

    // policy / prefix-list / family blocks now survive the round-trip.
    assert_eq!(after.policy_definitions.len(), 1);
    assert_eq!(after.policy_definitions[0].name, "mine-only");
    assert_eq!(after.policy_definitions[0].statements.len(), 2);

    assert_eq!(after.defined_sets.prefix_sets.len(), 1);
    assert_eq!(after.defined_sets.prefix_sets[0].name, "my-prefixes");
    assert_eq!(
        after.defined_sets.prefix_sets[0].prefixes[0].prefix,
        "172.23.211.0/27"
    );

    assert_eq!(
        added.export_policy_for(rogg::conf::bgp::Afi::Ipv4, rogg::conf::bgp::Safi::Unicast),
        ["mine-only".to_string()]
    );
}

/// Configure-mode commits with `originate` entries must reconcile with the
/// loc-RIB at runtime: adds inject local routes, removes withdraw them, and
/// nexthop changes round-trip as withdraw + announce. Pre-validation rejects
/// invalid prefixes without touching server state.
#[tokio::test]
async fn test_config_originate_route() {
    let server = start_test_server(test_config(65001, 1)).await;
    let originate = |prefix: &str, nexthop: &str| OriginateRoute {
        prefix: prefix.to_string(),
        nexthop: nexthop.to_string(),
        ..Default::default()
    };
    let commit = |entries: Vec<OriginateRoute>| async {
        let mut cfg = server.read_conf();
        cfg.originate = entries;
        server.apply_config(cfg.to_conf_str().unwrap()).await
    };
    // Locally-originated routes carry an empty AS_PATH, IGP origin, default
    // local-pref 100, and the synthetic LOCAL_ROUTE_SOURCE_STR peer address.
    let local = |prefix: &str, nexthop: &str| {
        expected_route(
            prefix,
            PathParams {
                next_hop: nexthop.to_string(),
                peer_address: "127.0.0.1".to_string(),
                local_pref: Some(100),
                ..Default::default()
            },
        )
    };

    // 1) Initial commit adds two originated routes.
    commit(vec![
        originate("10.99.0.0/24", "192.168.1.1"),
        originate("10.100.0.0/24", "192.168.1.2"),
    ])
    .await
    .expect("commit 1");
    poll_rib(&[(
        &server,
        vec![
            local("10.99.0.0/24", "192.168.1.1"),
            local("10.100.0.0/24", "192.168.1.2"),
        ],
    )])
    .await;

    // 2) Change one nexthop, keep one unchanged, add a third.
    commit(vec![
        originate("10.99.0.0/24", "192.168.1.99"),
        originate("10.100.0.0/24", "192.168.1.2"),
        originate("10.101.0.0/24", "192.168.1.3"),
    ])
    .await
    .expect("commit 2");
    poll_rib(&[(
        &server,
        vec![
            local("10.99.0.0/24", "192.168.1.99"),
            local("10.100.0.0/24", "192.168.1.2"),
            local("10.101.0.0/24", "192.168.1.3"),
        ],
    )])
    .await;

    // 3) Drop every originate. loc-RIB must end empty.
    commit(vec![]).await.expect("commit 3");
    poll_route_withdrawal(&[&server]).await;

    // 4) Bad prefix is rejected at validate-time. State stays clean.
    let err = commit(vec![originate("not-a-prefix", "192.168.1.1")])
        .await
        .expect_err("bad prefix must be rejected");
    assert!(
        err.message().contains("invalid prefix"),
        "expected validate failure, got: {}",
        err.message()
    );
    poll_route_withdrawal(&[&server]).await;
}
