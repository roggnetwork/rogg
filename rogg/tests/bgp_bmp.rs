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

//! Tests for BMP (BGP Monitoring Protocol)

mod utils;

pub use utils::bmp::*;
pub use utils::*;

use rogg::bgp::bmp::msg::MessageType as BmpMessageType;
use rogg::bgp::bmp::msg_termination::TerminationReason;
use rogg::bgp::bmp::utils::PEER_HEADER_SIZE;
use rogg::bgp::grpc::proto::{
    remove_route_request, BgpState, ListRoutesRequest, RemoveRouteRequest, SessionConfig,
};
use rogg::bgp::wire::msg::{AfiSafiMask, MessageFormat, BGP_HEADER_SIZE_BYTES, MAX_MESSAGE_SIZE};
use rogg::bgp::wire::msg_update::UpdateMessage;
use rogg::bgp::wire::msg_update_types::{attr_flags, attr_type_code};
use rogg::conf::bgp::BmpConfig;
use rogg::net::{IpNetwork, Ipv4Net};
use std::net::Ipv4Addr;

#[tokio::test]
async fn test_add_bmp_server_sends_initiation() {
    let mut bmp_server = FakeBmpServer::new().await;
    let bmp_addr = bmp_server.address();

    let server = start_test_server(test_config(65001, 1)).await;

    server.client.add_bmp_server(bmp_addr, None).await.unwrap();

    bmp_server.accept().await;
    bmp_server
        .assert_bmp_initiation(&server.config.sys_name(), &server.config.sys_descr())
        .await;
}

#[tokio::test]
async fn test_add_bmp_server_with_existing_peers() {
    let (mut server, peer1, peer2) = setup_three_meshed_servers(PeerConfig {
        hold_timer_secs: Some(90),
        ..Default::default()
    })
    .await;

    // Announce routes from peer1
    announce_route(
        &peer1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Announce routes from peer2
    announce_route(
        &peer2,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.1.0/24".to_string(),
            next_hop: "192.168.1.2".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Wait for the full mesh to converge: every server holds both routes.
    // This makes the BMP dump deterministic - the server's adj-rib-in has all
    // 4 paths (each prefix learned from both peers) before the collector
    // attaches, so no live RouteMonitoring races the initial dump.
    poll_until(
        || async {
            for srv in [&server, &peer1, &peer2] {
                let routes = srv
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                    .unwrap();
                if routes.len() != 2 {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for mesh route convergence",
    )
    .await;

    // Add a down peer (connection will fail - address doesn't exist)
    server
        .client
        .add_peer("192.168.255.1".to_string(), None)
        .await
        .unwrap();

    // Unreachable peer cycles Connect (dialing) <-> Active (retry armed)
    poll_until(
        || async {
            let peers = server.client.get_peers().await.unwrap();
            peers.len() == 3
                && peers.iter().any(|p| {
                    p.state == BgpState::Active as i32 || p.state == BgpState::Connect as i32
                })
        },
        "Timeout waiting for down peer",
    )
    .await;

    // Sort peers by address
    let mut peers = [peer1, peer2];
    peers.sort_by_key(|p| p.address);

    // Both routes in mesh
    let route_1 = IpNetwork::V4(Ipv4Net {
        address: Ipv4Addr::new(10, 0, 0, 0),
        prefix_length: 24,
    });
    let route_2 = IpNetwork::V4(Ipv4Net {
        address: Ipv4Addr::new(10, 0, 1, 0),
        prefix_length: 24,
    });

    let mut bmp_server = FakeBmpServer::new().await;
    setup_bmp_monitoring(&mut server, &mut bmp_server).await;

    // Should receive PeerUp for ONLY the 2 established peers (not the idle one)
    // and a RouteMonitoring for each peer's adj-rib-in (2 routes per peer = 4
    // total in the mesh). Read tolerant of collision churn under load.
    let (mut peer_ups, route_messages) = bmp_server
        .collect_initial_dump(&[peers[0].address, peers[1].address], &[route_1, route_2])
        .await;
    peer_ups.sort_by_key(|p| p.peer_header.peer_address);

    // Verify each peer up message
    assert_bmp_peer_up_msg(
        &peer_ups[0],
        &ExpectedPeerUp {
            local_addr: server.address,
            peer_addr: peers[0].address,
            peer_as: peers[0].asn,
            peer_bgp_id: u32::from(peers[0].client.router_id),
            peer_port: None, // Port is non-deterministic with active-active peering
        },
    );
    assert_bmp_peer_up_msg(
        &peer_ups[1],
        &ExpectedPeerUp {
            local_addr: server.address,
            peer_addr: peers[1].address,
            peer_as: peers[1].asn,
            peer_bgp_id: u32::from(peers[1].client.router_id),
            peer_port: None, // Port is non-deterministic with active-active peering
        },
    );

    // Count occurrences of each route across all messages
    let mut route_1_count = 0;
    let mut route_2_count = 0;

    for rm in &route_messages {
        let peer_addr = rm.peer_header().peer_address;
        let peer = peers.iter().find(|p| p.address == peer_addr).unwrap();
        let nlri = rm.bgp_update().nlri_prefixes();

        // Each message should have exactly one route
        assert_eq!(nlri.len(), 1, "Expected 1 NLRI per message");

        // Must be one of the two routes
        if nlri[0] == route_1 {
            route_1_count += 1;
        } else if nlri[0] == route_2 {
            route_2_count += 1;
        } else {
            panic!("Unexpected route: {:?}", nlri[0]);
        }

        assert_bmp_route_monitoring_msg(
            rm,
            &ExpectedRouteMonitoring {
                peer_addr: peer.address,
                peer_as: peer.asn,
                peer_bgp_id: u32::from(peer.client.router_id),
                peer_flags: 0,
                nlri: nlri.to_vec(),
                withdrawn: vec![],
            },
        );
    }

    // Each route should appear twice (once per peer in mesh)
    assert_eq!(route_1_count, 2, "Route 10.0.0.0/24 should appear twice");
    assert_eq!(route_2_count, 2, "Route 10.0.1.0/24 should appear twice");
}

#[tokio::test]
async fn test_peer_up_down() {
    let mut bmp_server = FakeBmpServer::new().await;
    let mut server1 = start_test_server(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;

    setup_bmp_monitoring(&mut server1, &mut bmp_server).await;

    // Server2 passive first, then server1 active. Avoids collision which can make
    // message ordering non-deterministic.
    server2
        .add_peer_with_config(
            &server1,
            SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            },
        )
        .await;
    server1.add_peer(&server2).await;

    // Wait for peer to establish
    poll_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await;

    // Remove peer
    server1.remove_peer(&server2).await;

    // Wait for peer to be removed
    poll_peers(&server1, vec![]).await;

    // Read and verify PeerUp and PeerDown messages (skip any RouteMonitoring like EOR)
    bmp_server
        .assert_messages_skip_routes(&[
            ExpectedBmpMessage::PeerUp(ExpectedPeerUp {
                local_addr: server1.address,
                peer_addr: server2.address,
                peer_as: server2.asn,
                peer_bgp_id: u32::from(server2.client.router_id),
                peer_port: None, // Port is non-deterministic
            }),
            ExpectedBmpMessage::PeerDown(ExpectedPeerDown {
                peer_addr: server2.address,
                peer_as: server2.asn,
                peer_bgp_id: u32::from(server2.client.router_id),
                reason: rogg::bgp::types::PeerDownReason::PeerDeConfigured,
            }),
        ])
        .await;
}

#[tokio::test]
async fn test_route_monitoring_on_updates() {
    let mut bmp_server = FakeBmpServer::new().await;
    let (mut server1, server2) = setup_two_peered_servers(PeerConfig {
        hold_timer_secs: Some(90),
        ..Default::default()
    })
    .await;

    setup_bmp_monitoring(&mut server1, &mut bmp_server).await;

    // Read PeerUp message (sent when BMP server added to already-established peer)
    let _peer_up = bmp_server.read_peer_up().await;

    // Announce routes from server2
    announce_route(
        &server2,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    announce_route(
        &server2,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.1.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Wait for routes to be received
    poll_until(
        || async {
            let routes = server1
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap();
            routes.len() == 2
        },
        "Timeout waiting for routes",
    )
    .await;

    // Should receive 2 RouteMonitoring messages (one per UPDATE from peer)
    bmp_server
        .assert_route_monitoring(&ExpectedRouteMonitoring {
            peer_addr: server2.address,
            peer_as: server2.asn,
            peer_bgp_id: u32::from(server2.client.router_id),
            peer_flags: 0,
            nlri: vec![IpNetwork::V4(Ipv4Net {
                address: Ipv4Addr::new(10, 0, 0, 0),
                prefix_length: 24,
            })],
            withdrawn: vec![],
        })
        .await;

    bmp_server
        .assert_route_monitoring(&ExpectedRouteMonitoring {
            peer_addr: server2.address,
            peer_as: server2.asn,
            peer_bgp_id: u32::from(server2.client.router_id),
            peer_flags: 0,
            nlri: vec![IpNetwork::V4(Ipv4Net {
                address: Ipv4Addr::new(10, 0, 1, 0),
                prefix_length: 24,
            })],
            withdrawn: vec![],
        })
        .await;

    // Withdraw one route
    server2
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await
        .unwrap();

    // Wait for route to be withdrawn
    poll_until(
        || async {
            let routes = server1
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap();
            routes.len() == 1
        },
        "Timeout waiting for route withdrawal",
    )
    .await;

    // Add a new route
    announce_route(
        &server2,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.2.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Wait for new route
    poll_until(
        || async {
            let routes = server1
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap();
            routes.len() == 2
        },
        "Timeout waiting for new route",
    )
    .await;

    // Should receive RouteMonitoring for withdrawal
    bmp_server
        .assert_route_monitoring(&ExpectedRouteMonitoring {
            peer_addr: server2.address,
            peer_as: server2.asn,
            peer_bgp_id: u32::from(server2.client.router_id),
            peer_flags: 0,
            nlri: vec![],
            withdrawn: vec![IpNetwork::V4(Ipv4Net {
                address: Ipv4Addr::new(10, 0, 0, 0),
                prefix_length: 24,
            })],
        })
        .await;

    // Should receive RouteMonitoring for new announcement
    bmp_server
        .assert_route_monitoring(&ExpectedRouteMonitoring {
            peer_addr: server2.address,
            peer_as: server2.asn,
            peer_bgp_id: u32::from(server2.client.router_id),
            peer_flags: 0,
            nlri: vec![IpNetwork::V4(Ipv4Net {
                address: Ipv4Addr::new(10, 0, 2, 0),
                prefix_length: 24,
            })],
            withdrawn: vec![],
        })
        .await;
}

#[tokio::test]
async fn test_bmp_termination_on_remove() {
    let mut bmp_server = FakeBmpServer::new().await;
    let mut server = start_test_server(test_config(65001, 1)).await;

    setup_bmp_monitoring(&mut server, &mut bmp_server).await;

    // Remove the BMP server destination
    server
        .client
        .remove_bmp_server(bmp_server.address())
        .await
        .unwrap();

    // Should receive Termination message with reason code PermanentlyAdminClose
    bmp_server
        .assert_termination(TerminationReason::PermanentlyAdminClose)
        .await;
}

#[tokio::test]
async fn test_bmp_statistics() {
    use rogg::bgp::bmp::msg_statistics::StatType;

    let mut bmp_server = FakeBmpServer::new().await;
    let server1 = start_test_server(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;

    // Add BMP server with statistics enabled (1 second interval)
    server1
        .client
        .add_bmp_server(bmp_server.address(), Some(1))
        .await
        .unwrap();

    // Accept BMP connection and read initiation
    bmp_server.accept().await;
    let _initiation = bmp_server.read_initiation().await;

    // server1 passive, server2 active: one connection, no collision -> exactly one PeerUp in BMP
    server1
        .add_peer_with_config(
            &server2,
            SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            },
        )
        .await;
    server2.add_peer(&server1).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    apply_permit_all_routes(&server1, &server2).await;

    // Wait for peer to establish
    poll_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await;

    // Read PeerUp and StatisticsReport in any order, skipping any RouteMonitoring (e.g., EOR)
    bmp_server
        .assert_messages_skip_routes(&[
            ExpectedBmpMessage::PeerUp(ExpectedPeerUp {
                local_addr: server1.address,
                peer_addr: server2.address,
                peer_as: server2.asn,
                peer_bgp_id: u32::from(server2.client.router_id),
                peer_port: None,
            }),
            ExpectedBmpMessage::Statistics(ExpectedStatistics {
                peer_addr: server2.address,
                peer_as: server2.asn,
                peer_bgp_id: u32::from(server2.client.router_id),
                stats: vec![(StatType::RoutesInAdjRibIn as u16, 0)],
            }),
        ])
        .await;

    // Add routes from server2
    announce_route(
        &server2,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    announce_route(
        &server2,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.1.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Wait for routes to be received
    poll_until(
        || async {
            let routes = server1
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap();
            routes.len() == 2
        },
        "Timeout waiting for routes",
    )
    .await;

    // Read route monitoring messages
    let _rm1 = bmp_server.read_route_monitoring().await;
    let _rm2 = bmp_server.read_route_monitoring().await;

    // Wait for statistics message (should arrive within ~1-2 seconds)
    bmp_server
        .assert_statistics(&ExpectedStatistics {
            peer_addr: server2.address,
            peer_as: server2.asn,
            peer_bgp_id: u32::from(server2.client.router_id),
            stats: vec![(StatType::RoutesInAdjRibIn as u16, 2)],
        })
        .await;
}

#[tokio::test]
async fn test_configured_bmp_server() {
    let mut bmp_server = FakeBmpServer::new().await;
    let bmp_addr = bmp_server.address();

    // Create config with BMP server configured
    let mut config = test_config(65001, 1);
    config.bmp_servers.push(BmpConfig {
        address: bmp_addr.to_string(),
        statistics_timeout: None,
    });

    let server = start_test_server(config).await;

    // BMP client should automatically connect and send initiation
    bmp_server.accept().await;
    bmp_server
        .assert_bmp_initiation(&server.config.sys_name(), &server.config.sys_descr())
        .await;

    // Verify server is in the list
    let servers = server.client.get_bmp_servers().await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0], bmp_addr.to_string());
}

/// Raw UPDATEs announcing and withdrawing `count` /24s with the same
/// attributes, `per_update` prefixes per UPDATE.
fn same_attr_updates(count: u32, per_update: usize) -> (Vec<u8>, Vec<u8>) {
    let prefixes: Vec<[u8; 4]> = (0..count)
        .map(|i| [24, 10, (i / 256) as u8, (i % 256) as u8])
        .collect();
    let as_path = build_attr_bytes(
        attr_flags::TRANSITIVE,
        attr_type_code::AS_PATH,
        6,
        &[2, 1, 0x00, 0x00, 0xfd, 0xea], // AS_SEQUENCE [65002]
    );
    let attrs = [
        attr_origin_igp(),
        as_path,
        attr_next_hop(Ipv4Addr::new(192, 168, 1, 1)),
    ];
    let attrs: Vec<&[u8]> = attrs.iter().map(Vec::as_slice).collect();
    let chunks: Vec<Vec<u8>> = prefixes
        .chunks(per_update)
        .map(|chunk| chunk.concat())
        .collect();

    let announce: Vec<u8> = chunks
        .iter()
        .flat_map(|nlri| build_raw_update(&[], &attrs, nlri, None))
        .collect();
    // All withdrawal UPDATEs in one write, so they are usually coalesced
    let withdraw: Vec<u8> = chunks
        .iter()
        .flat_map(|nlri| build_raw_update(nlri, &[], &[], None))
        .collect();
    (announce, withdraw)
}

/// Read the next BMP message. For Route Monitoring, return the BGP length
/// field and the UPDATE.
async fn read_route_monitoring_update(
    bmp_server: &mut FakeBmpServer,
) -> Option<(u16, UpdateMessage)> {
    let (message_type, body) = bmp_server.read_message().await;
    if message_type != BmpMessageType::RouteMonitoring.as_u8() {
        return None;
    }
    let format = MessageFormat {
        use_4byte_asn: true,
        add_path: AfiSafiMask::NONE,
        afi_safis: AfiSafiMask::ALL,
        is_ebgp: false,
        enhanced_rr: false,
        extended_next_hop: AfiSafiMask::NONE,
    };
    let bgp = &body[PEER_HEADER_SIZE..];
    let length = u16::from_be_bytes([bgp[16], bgp[17]]);
    let update = UpdateMessage::from_bytes(bgp[BGP_HEADER_SIZE_BYTES..].to_vec(), format).unwrap();
    Some((length, update))
}

/// RFC 7854 Section 4.6 and RFC 4271 Section 4: the table dump to a new
/// collector splits routes that share attributes into UPDATEs of at most
/// 4096 octets.
#[tokio::test]
async fn test_initial_dump_large_announcement_is_split() {
    let mut server = setup_server_with_passive_peer().await;
    let mut peer = FakePeer::connect_and_handshake(
        None,
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![build_capability_4byte_asn(65002)]),
    )
    .await;
    let count = 2000;
    let (announce, _) = same_attr_updates(count, 500);
    peer.send_raw(&announce).await;
    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| routes.len() == count as usize)
        },
        "Timeout waiting for routes",
    )
    .await;

    let mut bmp_server = FakeBmpServer::new().await;
    setup_bmp_monitoring(&mut server, &mut bmp_server).await;
    let mut announced = 0;
    while announced < count as usize {
        let Some((length, update)) = read_route_monitoring_update(&mut bmp_server).await else {
            continue;
        };
        assert!(length <= MAX_MESSAGE_SIZE, "UPDATE of {length} octets");
        announced += update.nlri_prefixes().len();
    }
    assert_eq!(announced, count as usize);
}

/// BMP mirrors received UPDATEs, but the peer task coalesces back-to-back
/// UPDATEs into one batch (up to ROUTE_FLUSH_WATERMARK, 1000 routes). The
/// mirrored announcements and withdrawals must still fit 4096 octets
/// (RFC 4271 Section 4).
#[tokio::test]
async fn test_route_monitoring_large_update_is_split() {
    let mut bmp_server = FakeBmpServer::new().await;
    let mut server = setup_server_with_passive_peer().await;
    let mut peer = FakePeer::connect_and_handshake(
        None,
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![build_capability_4byte_asn(65002)]),
    )
    .await;
    setup_bmp_monitoring(&mut server, &mut bmp_server).await;
    let _peer_up = bmp_server.read_peer_up().await;

    // 1800 /24s, 600 per UPDATE: two UPDATEs (1200 routes, 4800 octets) share a batch
    let per_update = 600;
    let (announce, withdraw) = same_attr_updates(1800, per_update);
    // The 10ms flush timer can split the batch on a slow host, so retry
    let mut coalesced = 0;
    for _ in 0..10 {
        peer.send_raw(&announce).await;
        poll_until(
            || async {
                server
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                    .is_ok_and(|routes| routes.len() == 1800)
            },
            "Timeout waiting for routes",
        )
        .await;

        peer.send_raw(&withdraw).await;
        let mut withdrawn = 0;
        while withdrawn < 1800 {
            let Some((length, update)) = read_route_monitoring_update(&mut bmp_server).await else {
                continue;
            };
            // Mirrored announcements were coalesced too
            assert!(length <= MAX_MESSAGE_SIZE, "UPDATE of {length} octets");
            let count = update.withdrawn_routes().len();
            // More than one received UPDATE's worth: coalesced, then split to fit
            if count > per_update {
                coalesced += 1;
            }
            withdrawn += count;
        }
        assert_eq!(withdrawn, 1800);
        if coalesced > 0 {
            break;
        }
    }
    assert!(
        coalesced > 0,
        "withdrawals were never coalesced, test proves nothing"
    );
}
