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

mod utils;
pub use utils::*;

use rogg::bgp::grpc::proto::{
    add_route_request, remove_route_request, route, AddIpRouteRequest, AddRouteRequest, BgpState,
    ListRoutesRequest, Origin, RemoveRouteRequest, RibType, Route, SessionConfig,
};
use rogg::bgp::server::BgpServer;
use rogg::bgp::wire::msg::{AfiSafiMask, Message, MessageFormat, MAX_MESSAGE_SIZE};
use rogg::bgp::wire::msg_notification::BgpError;
use rogg::bgp::wire::msg_update::{PathAttrValue, UpdateMessage};
use rogg::bgp::wire::msg_update_types::{attr_flags, attr_type_code, NextHopAddr, Nlri};
use rogg::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use rogg::conf::bgp::PeerConfig as ConfPeerConfig;
use rogg::conf::language_bgp::OriginateRoute;
use rogg::net::IpNetwork;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

#[tokio::test]
async fn test_announce_withdraw() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    // Server2 announces a route to Server1
    announce_and_verify_route(
        &server2,
        &[&server1],
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
        PathParams::from_peer(&server2),
    )
    .await;

    // Server2 withdraws the route
    server2
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await
        .expect("Failed to withdraw route");

    // Poll for withdrawal and verify peers are still established
    poll_route_withdrawal(&[&server1]).await;
    // Active-active: all peers have configured=true
    assert!(verify_peers(&server1, vec![server2.to_peer(BgpState::Established)],).await);
    assert!(verify_peers(&server2, vec![server1.to_peer(BgpState::Established)],).await);
}

#[tokio::test]
async fn test_announce_withdraw_mesh() {
    let (server1, server2, server3) = setup_three_meshed_servers(PeerConfig::default()).await;

    // Server1 announces a route to both server2 and server3
    announce_and_verify_route(
        &server1,
        &[&server2, &server3],
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.1.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
        PathParams::from_peer(&server1),
    )
    .await;

    // Server1 withdraws the route
    server1
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.1.0.0/24".to_string())),
        })
        .await
        .expect("Failed to withdraw route from server 1");

    // Poll for withdrawal and verify peers are still established
    // Active-active: all peers have configured=true
    poll_route_withdrawal(&[&server2, &server3]).await;
    assert!(
        verify_peers(
            &server1,
            vec![
                server2.to_peer(BgpState::Established),
                server3.to_peer(BgpState::Established),
            ],
        )
        .await
    );
    assert!(
        verify_peers(
            &server2,
            vec![
                server1.to_peer(BgpState::Established),
                server3.to_peer(BgpState::Established),
            ],
        )
        .await
    );
    assert!(
        verify_peers(
            &server3,
            vec![
                server1.to_peer(BgpState::Established),
                server2.to_peer(BgpState::Established),
            ],
        )
        .await
    );
}

#[tokio::test]
async fn test_announce_withdraw_four_node_mesh() {
    let (server1, server2, server3, server4) =
        setup_four_meshed_servers(PeerConfig::default()).await;

    // Server1 announces a route
    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.1.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Expected route for convergence check
    let expected_route = vec![expected_route(
        "10.1.0.0/24",
        PathParams::from_peer(&server1),
    )];
    let recv_1 = ExpectedStats {
        min_update_received: Some(1),
        ..Default::default()
    };
    let sent_1 = ExpectedStats {
        min_update_sent: Some(1),
        ..Default::default()
    };
    wait_convergence(
        &[
            (&server2, expected_route.clone()),
            (&server3, expected_route.clone()),
            (&server4, expected_route.clone()),
        ],
        &[
            // Each server receives UPDATE from all peers
            (&server2, &server1, recv_1),
            (&server2, &server3, recv_1),
            (&server2, &server4, recv_1),
            (&server3, &server1, recv_1),
            (&server3, &server2, recv_1),
            (&server3, &server4, recv_1),
            (&server4, &server1, recv_1),
            (&server4, &server2, recv_1),
            (&server4, &server3, recv_1),
            // Each server sends UPDATE to non-originating peers
            (&server2, &server3, sent_1),
            (&server2, &server4, sent_1),
            (&server3, &server2, sent_1),
            (&server3, &server4, sent_1),
            (&server4, &server2, sent_1),
            (&server4, &server3, sent_1),
        ],
    )
    .await;

    // Server1 withdraws the route
    server1
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.1.0.0/24".to_string())),
        })
        .await
        .expect("Failed to withdraw route from server 1");

    // Poll for withdrawal with extended timeout (40s) for full mesh path hunting
    poll_until_with_timeout(
        || async {
            for server in [&server2, &server3, &server4] {
                let Ok(routes) = server
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                else {
                    return false;
                };
                if !routes.is_empty() {
                    return false;
                }
            }
            true
        },
        "Timeout waiting for route withdrawal",
        Duration::from_secs(40),
    )
    .await;
    // Active-active: all peers have configured=true
    assert!(
        verify_peers(
            &server1,
            vec![
                server2.to_peer(BgpState::Established),
                server3.to_peer(BgpState::Established),
                server4.to_peer(BgpState::Established),
            ],
        )
        .await
    );
    assert!(
        verify_peers(
            &server2,
            vec![
                server1.to_peer(BgpState::Established),
                server3.to_peer(BgpState::Established),
                server4.to_peer(BgpState::Established),
            ],
        )
        .await
    );
    assert!(
        verify_peers(
            &server3,
            vec![
                server1.to_peer(BgpState::Established),
                server2.to_peer(BgpState::Established),
                server4.to_peer(BgpState::Established),
            ],
        )
        .await
    );
    assert!(
        verify_peers(
            &server4,
            vec![
                server1.to_peer(BgpState::Established),
                server2.to_peer(BgpState::Established),
                server3.to_peer(BgpState::Established),
            ],
        )
        .await
    );
}

#[tokio::test]
async fn test_ibgp_split_horizon() {
    // Linear topology: A--B--C (all same ASN for iBGP)
    // Tests that routes learned via iBGP are not advertised to other iBGP peers
    // iBGP: all same ASN
    let [server1, server2, server3] = chain_servers(
        [
            start_test_server(bgp_config(
                65001,
                "127.0.0.1:0",
                Ipv4Addr::new(1, 1, 1, 1),
                90,
            ))
            .await,
            start_test_server(bgp_config(
                65001,
                "127.0.0.2:0",
                Ipv4Addr::new(2, 2, 2, 2),
                90,
            ))
            .await,
            start_test_server(bgp_config(
                65001,
                "127.0.0.3:0",
                Ipv4Addr::new(3, 3, 3, 3),
                90,
            ))
            .await,
        ],
        PeerConfig::default(),
    )
    .await;

    // Server1 announces a route
    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.1.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Server2 should receive the route from Server1
    // Server3 should NOT receive the route (iBGP split horizon)
    // iBGP: NEXT_HOP preserved (not rewritten)
    poll_rib(&[
        (
            &server2,
            vec![expected_route(
                "10.1.0.0/24",
                PathParams {
                    as_path: vec![], // Empty AS_PATH for locally originated route in iBGP
                    next_hop: "192.168.1.1".to_string(), // iBGP: NEXT_HOP preserved
                    peer_address: server1.address.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                },
            )],
        ),
        (&server3, vec![]), // Server3 should have no routes due to split horizon
    ])
    .await;

    // Verify all peers are still established
    // Active-active peering: all peers have configured=true
    // Active-active: all peers have configured=true
    assert!(verify_peers(&server1, vec![server2.to_peer(BgpState::Established)],).await);
    assert!(
        verify_peers(
            &server2,
            vec![
                server1.to_peer(BgpState::Established),
                server3.to_peer(BgpState::Established),
            ],
        )
        .await
    );
    assert!(verify_peers(&server3, vec![server2.to_peer(BgpState::Established)],).await);
}

#[tokio::test]
async fn test_as_loop_prevention() {
    // Topology: AS1_A -> AS2 -> AS1_B (different speakers in AS1)
    // Test that when AS1_A announces a route, it propagates to AS2,
    // but when AS2 tries to send it to AS1_B, AS1_B rejects it due to AS loop detection
    let [server1_a, server2, server1_b] = chain_servers(
        [
            start_test_server(bgp_config(
                65001,
                "127.0.0.1:0",
                Ipv4Addr::new(1, 1, 1, 1),
                90,
            ))
            .await,
            start_test_server(bgp_config(
                65002,
                "127.0.0.2:0",
                Ipv4Addr::new(2, 2, 2, 2),
                90,
            ))
            .await,
            start_test_server(bgp_config(
                65001,
                "127.0.0.3:0",
                Ipv4Addr::new(3, 3, 3, 3),
                90,
            ))
            .await, // Same AS as server1_a
        ],
        PeerConfig::default(),
    )
    .await;

    // Server1_A announces a route to server2
    announce_and_verify_route(
        &server1_a,
        &[&server2],
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.1.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
        PathParams::from_peer(&server1_a),
    )
    .await;

    // Wait for server1_b to receive UPDATE from server2
    // This proves server2 sent it, and we can then verify server1_b rejected it
    poll_until(
        || async {
            let (_, stats) = server1_b
                .client
                .get_peer(server2.address.to_string())
                .await
                .expect("Failed to get peer");
            stats.is_some_and(|s| s.update_received == 1)
        },
        "Timeout waiting for server1_b to receive UPDATE from server2",
    )
    .await;

    // Server1_B should have NO routes in its RIB (rejected due to AS loop prevention)
    // The route from server2 was received but rejected because AS_PATH would be [65002, 65001]
    // which contains server1_b's own ASN (65001)
    let routes = server1_b
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .expect("Failed to get routes from server 1_B");
    assert_eq!(
        routes.len(),
        0,
        "Server1_B should have no routes due to AS loop prevention"
    );

    // Verify all peers are still established
    // chain_servers: server1_a -> server2 -> server1_b
    assert!(verify_peers(&server1_a, vec![server2.to_peer(BgpState::Established)],).await);
    assert!(
        verify_peers(
            &server2,
            vec![
                server1_a.to_peer(BgpState::Established),
                server1_b.to_peer(BgpState::Established),
            ],
        )
        .await
    );
    assert!(verify_peers(&server1_b, vec![server2.to_peer(BgpState::Established)],).await);
}

#[tokio::test]
async fn test_ipv6_route_exchange() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig {
        afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
        ..PeerConfig::default()
    })
    .await;

    // Server2 announces both IPv4 and IPv6 routes to Server1 via gRPC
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
            prefix: "2001:db8::/32".to_string(),
            next_hop: "2001:db8::1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Poll for both IPv4 and IPv6 routes to appear in Server1's RIB
    // eBGP: IPv4 next hop rewritten to sender's address
    // Cross-family (IPv6 route over IPv4 session): IPv6 next hop preserved
    poll_rib(&[(
        &server1,
        vec![
            expected_route("10.0.0.0/24", PathParams::from_peer(&server2)),
            expected_route(
                "2001:db8::/32",
                PathParams {
                    next_hop: "2001:db8::1".to_string(), // IPv6 next hop preserved
                    ..PathParams::from_peer(&server2)
                },
            ),
        ],
    )])
    .await;

    // Server2 withdraws both routes
    server2
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await
        .expect("Failed to withdraw IPv4 route");

    server2
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix(
                "2001:db8::/32".to_string(),
            )),
        })
        .await
        .expect("Failed to withdraw IPv6 route");

    // Poll for withdrawal and verify peers are still established
    poll_route_withdrawal(&[&server1]).await;
    assert!(verify_peers(&server1, vec![server2.to_peer(BgpState::Established)],).await);
    assert!(verify_peers(&server2, vec![server1.to_peer(BgpState::Established)],).await);
}

#[tokio::test]
async fn test_ipv6_route_over_ipv4_session_keeps_next_hop() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    let server2 = start_test_server(bgp_config(
        65002,
        "127.0.0.2:0",
        Ipv4Addr::new(2, 2, 2, 2),
        90,
    ))
    .await;

    let [server1, server2] = chain_servers(
        [server1, server2],
        PeerConfig {
            afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
            ..PeerConfig::default()
        },
    )
    .await;

    // Server2 announces IPv6 route with explicit next-hop
    announce_and_verify_route(
        &server2,
        &[&server1],
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "2001:db8::/32".to_string(),
            next_hop: "2001:db8::1".to_string(),
            ..Default::default()
        })),
        // IPv6 route over an IPv4 session keeps its explicit next hop (RFC 2545).
        PathParams {
            next_hop: "2001:db8::1".to_string(),
            ..PathParams::from_peer(&server2)
        },
    )
    .await;

    // Withdraw the route
    server2
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix(
                "2001:db8::/32".to_string(),
            )),
        })
        .await
        .expect("Failed to withdraw IPv6 route");

    poll_route_withdrawal(&[&server1]).await;
    assert!(verify_peers(&server1, vec![server2.to_peer(BgpState::Established)],).await);
    assert!(verify_peers(&server2, vec![server1.to_peer(BgpState::Established)],).await);
}
#[tokio::test]
async fn test_route_advertised_when_peer_becomes_established() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    // Add a passive peer so FakePeer connection is accepted
    server
        .client
        .add_peer(
            "127.0.0.1".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // RFC 8212: eBGP peers need explicit accept-all policies
    apply_export_accept_all(&server, "127.0.0.1").await;

    // FakePeer connects and completes OPEN handshake (reaches OpenConfirm)
    let mut fake_peer = FakePeer::connect(None, &server).await;
    fake_peer
        .handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90)
        .await;

    // Announce route while peer is still in OpenConfirm (not Established)
    announce_route(
        &server,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Complete handshake to reach Established (send KEEPALIVE)
    fake_peer.handshake_keepalive().await;

    // Read UPDATE message - route should be automatically sent when peer became Established
    let update = fake_peer.read_update().await;
    let nlri = update.nlri_prefixes();
    assert_eq!(nlri.len(), 1, "Expected one route announcement");
    assert_eq!(
        nlri[0].to_string(),
        "10.0.0.0/24",
        "Expected 10.0.0.0/24 to be announced"
    );
}

/// Two peers announce the same prefix to a middle server.
/// The middle server's loc-rib should store both paths (one per peer).
#[tokio::test]
async fn test_loc_rib_stores_multiple_paths() {
    // S1(65001) <-> S2(65002) <-> S3(65003)
    let [server1, server2, server3] = chain_servers(
        [
            start_test_server(test_config(65001, 1)).await,
            start_test_server(test_config(65002, 2)).await,
            start_test_server(test_config(65003, 3)).await,
        ],
        PeerConfig::default(),
    )
    .await;

    // Both announce 10.0.0.0/24
    for server in [&server1, &server3] {
        announce_route(
            server,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
        )
        .await;
    }

    // S2 should have 2 paths for the same prefix (one from each peer)
    poll_rib(&[(
        &server2,
        vec![Route {
            paths: vec![
                build_path(PathParams {
                    as_path: vec![as_sequence(vec![65001])],
                    next_hop: server1.address.to_string(),
                    peer_address: server1.address.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                }),
                build_path(PathParams {
                    as_path: vec![as_sequence(vec![65003])],
                    next_hop: server3.address.to_string(),
                    peer_address: server3.address.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                }),
            ],
            key: Some(route::Key::Prefix("10.0.0.0/24".to_string())),
        }],
    )])
    .await;
}

/// When the best path changes for a non-ADD-PATH peer, the adj-rib-out should
/// not accumulate stale entries from the previous best path (which had a
/// different local_path_id).
///
/// Topology: s1(65001) <-> hub(65010) <-> s2(65002), hub <-> downstream(65020)
///
/// Both s1 and s2 originate 10.0.0.0/24. Hub picks best and exports to
/// downstream. When s1 withdraws, best changes to s2's path. Hub's adj-rib-out
/// toward downstream should have exactly 1 path, not stale entries.
#[tokio::test]
async fn test_adj_rib_out_no_stale_on_best_change() {
    let [server1, hub, server2] = chain_servers(
        [
            start_test_server(test_config(65001, 1)).await,
            start_test_server(test_config(65010, 3)).await,
            start_test_server(test_config(65002, 2)).await,
        ],
        PeerConfig::default(),
    )
    .await;

    let downstream = start_test_server(test_config(65020, 4)).await;
    hub.add_peer(&downstream).await;
    downstream.add_peer(&hub).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    apply_permit_all_routes(&hub, &downstream).await;

    poll_until(
        || async { verify_peers(&downstream, vec![hub.to_peer(BgpState::Established)]).await },
        "downstream not established",
    )
    .await;

    // Both originate the same prefix
    for (server, hop) in [(&server1, "192.168.1.1"), (&server2, "192.168.2.1")] {
        announce_route(
            server,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: hop.to_string(),
                ..Default::default()
            })),
        )
        .await;
    }

    // Wait for hub to export best to downstream
    let ds_addr = downstream.address.to_string();
    poll_until(
        || async {
            hub.client
                .list_routes(ListRoutesRequest {
                    rib_type: Some(RibType::AdjOut as i32),
                    peer_address: Some(ds_addr.clone()),
                    ..Default::default()
                })
                .await
                .is_ok_and(|routes| routes.iter().any(|r| route_has_prefix(r, "10.0.0.0/24")))
        },
        "adj-rib-out toward downstream should have route",
    )
    .await;

    // s1 withdraws -> best changes to s2's path (different local_path_id)
    server1
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
        })
        .await
        .unwrap();

    // Wait for downstream to see s2's path
    poll_until(
        || async {
            downstream
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| {
                    routes.iter().any(|r| {
                        route_has_prefix(r, "10.0.0.0/24")
                            && r.paths.first().is_some_and(|p| {
                                p.as_path.iter().any(|seg| seg.asns.contains(&65002))
                            })
                    })
                })
        },
        "downstream should receive s2's route",
    )
    .await;

    // Key assertion: exactly 1 path, no stale entries
    let adj_out = hub
        .client
        .list_routes(ListRoutesRequest {
            rib_type: Some(RibType::AdjOut as i32),
            peer_address: Some(ds_addr.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let route = adj_out
        .iter()
        .find(|r| route_has_prefix(r, "10.0.0.0/24"))
        .expect("route should exist in adj-rib-out");
    assert_eq!(
        route.paths.len(),
        1,
        "adj-rib-out should have 1 path, not stale entries"
    );
}

/// MP_REACH_NLRI for IPv6 Unicast with a 16-byte next hop.
fn attr_mp_reach_ipv6(next_hop: Ipv6Addr, nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&2u16.to_be_bytes()); // AFI = IPv6
    value.push(1); // SAFI = Unicast
    value.push(16); // Next hop length
    value.extend_from_slice(&next_hop.octets());
    value.push(0); // Reserved
    value.extend_from_slice(nlri);
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        value.len() as u8,
        &value,
    )
}

/// On an IPv6 socket, the OS reports the server's address on an IPv4 session as
/// ::ffff:127.0.0.1. The server must treat it as 127.0.0.1: IPv4 routes get
/// 127.0.0.1 as next hop, IPv6 routes keep their own next hop.
#[tokio::test]
async fn test_ebgp_next_hop_with_v4_mapped_local_address() {
    let ipv6_next_hop: Ipv6Addr = "2001:db8::1".parse().unwrap();
    // (attrs after ORIGIN and AS_PATH, IPv4 NLRI, expected next hop at the other peer)
    let cases = [
        (
            attr_next_hop(Ipv4Addr::new(192, 168, 1, 1)),
            vec![24, 10, 0, 0],
            NextHopAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 1)),
        ),
        (
            attr_mp_reach_ipv6(ipv6_next_hop, &[32, 0x20, 0x01, 0x0d, 0xb8]),
            vec![],
            NextHopAddr::Ipv6(ipv6_next_hop),
        ),
    ];

    for (next_hop_attr, nlri, expected) in cases {
        let mut config = test_config(65001, 1);
        config.listen_addr = "[::ffff:127.0.0.1]:0".to_string();
        let server = start_test_server(config).await;

        for addr in ["::ffff:127.0.0.2", "::ffff:127.0.0.3"] {
            server
                .client
                .add_peer(
                    addr.to_string(),
                    Some(SessionConfig {
                        afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                        ..Default::default()
                    }),
                )
                .await
                .unwrap();
            apply_permit_all(&server, addr).await;
        }

        let mut fakes = Vec::new();
        for (local_ip, asn, router_id) in [("127.0.0.2", 65002, 2), ("127.0.0.3", 65003, 3)] {
            fakes.push(
                FakePeer::connect_and_handshake(
                    Some(local_ip),
                    &server,
                    asn,
                    Ipv4Addr::new(router_id, router_id, router_id, router_id),
                    Some(vec![
                        build_multiprotocol_capability_ipv4_unicast(),
                        build_multiprotocol_capability_ipv6_unicast(),
                        build_capability_4byte_asn(asn),
                    ]),
                )
                .await,
            );
        }

        let update = build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_4byte(vec![65002]),
                &next_hop_attr,
            ],
            &nlri,
            None,
        );
        fakes[0].send_raw(&update).await;

        let received = fakes[1].read_update().await;
        assert_eq!(received.next_hop(), Some(expected));
    }
}

/// Test next-hop-self: B rewrites NEXT_HOP to its own address before advertising
/// iBGP-learned routes to peer C. Without it, C sees the original eBGP NEXT_HOP.
///
/// Topology: A(65001) --eBGP-- B(65002) --iBGP-- C(65002)
/// A announces 10.0.0.0/24; B has next_hop_self toward C.
#[tokio::test]
async fn test_next_hop_self() {
    struct TestCase {
        name: &'static str,
        next_hop_self: bool,
    }

    let test_cases = [
        TestCase {
            name: "with next_hop_self: C sees B's address",
            next_hop_self: true,
        },
        TestCase {
            name: "without next_hop_self: C sees A's original address",
            next_hop_self: false,
        },
    ];

    for tc in test_cases {
        let server_a = start_test_server(test_config(65001, 1)).await;
        let server_b = start_test_server(test_config(65002, 2)).await;
        let server_c = start_test_server(test_config(65002, 3)).await;

        // A <-> B: standard eBGP
        server_a.add_peer(&server_b).await;
        server_b.add_peer(&server_a).await;

        // RFC 8212: eBGP peers need explicit accept-all policies
        apply_permit_all_routes(&server_a, &server_b).await;

        // B -> C: iBGP with optional next_hop_self
        server_b
            .add_peer_with_config(
                &server_c,
                SessionConfig {
                    next_hop_self: if tc.next_hop_self { Some(true) } else { None },
                    ..Default::default()
                },
            )
            .await;
        server_c.add_peer(&server_b).await;

        poll_until(
            || async {
                verify_peers(&server_a, vec![server_b.to_peer(BgpState::Established)]).await
                    && verify_peers(
                        &server_b,
                        vec![
                            server_a.to_peer(BgpState::Established),
                            server_c.to_peer(BgpState::Established),
                        ],
                    )
                    .await
                    && verify_peers(&server_c, vec![server_b.to_peer(BgpState::Established)]).await
            },
            &format!("{}: timeout waiting for topology to establish", tc.name),
        )
        .await;

        // A announces 10.0.0.0/24
        announce_route(
            &server_a,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
        )
        .await;

        let expected_next_hop = if tc.next_hop_self {
            server_b.address.to_string() // B rewrites to its own address
        } else {
            server_a.address.to_string() // C sees A's address (iBGP preserves NH)
        };

        poll_rib(&[(
            &server_c,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    as_path: vec![as_sequence(vec![65001])],
                    next_hop: expected_next_hop,
                    peer_address: server_b.address.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                },
            )],
        )])
        .await;
    }
}

/// next-hop-self has no IPv6 address of its own on an IPv4 session, so IPv6
/// routes are not sent. IPv4 routes still get our address.
#[tokio::test]
async fn test_next_hop_self_cross_family() {
    let server_a = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    let server_b = start_test_server(bgp_config(
        65001,
        "127.0.0.2:0",
        Ipv4Addr::new(2, 2, 2, 2),
        90,
    ))
    .await;
    peer_servers_with_config(
        &server_a,
        &server_b,
        SessionConfig {
            next_hop_self: Some(true),
            afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
            ..Default::default()
        },
    )
    .await;

    // The IPv4 route is announced last, so once it arrives the IPv6 route
    // has already been filtered.
    for (prefix, next_hop) in [
        ("2001:db8:1::/48", "2001:db8::1"),
        ("10.0.0.0/24", "192.168.1.1"),
    ] {
        announce_route(
            &server_a,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: prefix.to_string(),
                next_hop: next_hop.to_string(),
                ..Default::default()
            })),
        )
        .await;
    }

    poll_rib(&[(
        &server_b,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                next_hop: server_a.address.to_string(),
                peer_address: server_a.address.to_string(),
                origin: Some(Origin::Igp),
                local_pref: Some(100),
                ..Default::default()
            },
        )],
    )])
    .await;
}

/// MP_REACH_NLRI for IPv4 Unicast with a 16-byte IPv6 next hop (RFC 8950).
fn attr_mp_reach_ipv4_with_ipv6_next_hop(next_hop: Ipv6Addr, nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&1u16.to_be_bytes()); // AFI = IPv4
    value.push(1); // SAFI = Unicast
    value.push(16); // Next hop length
    value.extend_from_slice(&next_hop.octets());
    value.push(0); // Reserved
    value.extend_from_slice(nlri);
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        value.len() as u8,
        &value,
    )
}

/// RFC 8950: with Extended Next Hop Encoding negotiated over an IPv6 eBGP
/// session, IPv4 routes are sent and received with IPv6 next hops in
/// MP_REACH_NLRI. Without it, IPv4 routes keep their IPv4 next hop and an IPv6
/// next hop for IPv4 NLRI is an error.
#[tokio::test]
async fn test_extended_next_hop() {
    // (server enables extended-next-hop, fake peer advertises it)
    let cases = [(true, true), (true, false), (false, true)];

    for (server_enhe, peer_enhe) in cases {
        let negotiated = server_enhe && peer_enhe;
        let mut config = bgp_config(65001, "[::1]:0", Ipv4Addr::new(1, 1, 1, 1), 300);
        config
            .insert_peer(ConfPeerConfig {
                address: "::1".to_string(),
                passive_mode: true,
                extended_next_hop: server_enhe,
                ..Default::default()
            })
            .unwrap();
        let server = start_test_server(config).await;
        apply_permit_all(&server, "::1").await;

        let mut caps = vec![
            build_multiprotocol_capability_ipv4_unicast(),
            build_capability_4byte_asn(65002),
        ];
        if peer_enhe {
            // Capability 5: AFI 1, SAFI 1, next hop AFI 2
            caps.push(vec![5, 6, 0, 1, 0, 1, 0, 2]);
        }
        let mut peer = FakePeer::connect_and_handshake(
            Some("::1"),
            &server,
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            Some(caps),
        )
        .await;
        if negotiated {
            peer.extended_next_hop =
                AfiSafiMask::NONE.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast));
        }

        // Send: eBGP rewrites the next hop to our session address. It is IPv6,
        // so without the capability the IPv4 next hop is kept.
        announce_route(
            &server,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.1.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
        )
        .await;
        let update = peer.read_update().await;
        let (expected_next_hop, in_mp_reach) = if negotiated {
            (NextHopAddr::Ipv6(Ipv6Addr::LOCALHOST), true)
        } else {
            (NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), false)
        };
        assert_eq!(update.next_hop(), Some(expected_next_hop));
        assert_eq!(update.nlri_prefixes(), vec!["10.1.0.0/24".parse().unwrap()]);
        let has_mp_reach = update
            .path_attributes()
            .iter()
            .any(|attr| matches!(attr.value, PathAttrValue::MpReachNlri(_)));
        assert_eq!(has_mp_reach, in_mp_reach);

        // Receive: IPv4 route with an IPv6 next hop.
        let next_hop: Ipv6Addr = "2001:db8::9".parse().unwrap();
        let update = build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_4byte(vec![65002]),
                &attr_mp_reach_ipv4_with_ipv6_next_hop(next_hop, &[24, 10, 2, 0]),
            ],
            &[],
            None,
        );
        peer.send_raw(&update).await;

        if negotiated {
            poll_route_exists(
                &server,
                expected_route(
                    "10.2.0.0/24",
                    PathParams {
                        next_hop: next_hop.to_string(),
                        peer_address: "::1".to_string(),
                        as_path: vec![as_sequence(vec![65002])],
                        origin: Some(Origin::Igp),
                        local_pref: Some(100),
                        ..Default::default()
                    },
                ),
            )
            .await;
        } else {
            // RFC 7606 Section 7.11: malformed MP_REACH_NLRI resets the session
            let notif = peer.read_notification().await;
            assert!(
                matches!(notif.error(), BgpError::UpdateMessageError(_)),
                "got {:?}",
                notif.error()
            );
        }
    }
}

// ---- GTSM TTL security (RFC 5082) ----

// Happy path: both peers set ttl_min=255. Over loopback, TTL is not decremented,
// so packets arrive with TTL=255 >= 255 and the session establishes normally.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[tokio::test]
async fn test_gtsm_matching_both_peers() {
    let server1 = start_test_server(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;
    peer_servers_with_config(
        &server1,
        &server2,
        SessionConfig {
            ttl_min: Some(255),
            ..Default::default()
        },
    )
    .await;
}

// Rejection path: server1 sets ttl_min=255 (IP_MINTTL=255), server2 uses default
// TTL (64 on Linux). Over loopback the kernel does not decrement TTL, so server1
// receives packets with TTL=64 < 255 and drops them. The session never establishes.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[tokio::test]
async fn test_gtsm_rejects_low_ttl() {
    let server1 = start_test_server(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;

    // Passive so only server2 -> server1 TCP path exists; GTSM is applied
    // on accept before any BGP messages.
    server1
        .add_peer_with_config(
            &server2,
            SessionConfig {
                ttl_min: Some(255),
                passive_mode: Some(true),
                ..Default::default()
            },
        )
        .await;
    server2.add_peer(&server1).await;

    poll_while(
        || async {
            match server1.client.get_peers().await {
                Ok(peers) => peers
                    .iter()
                    .all(|p| p.state != BgpState::Established as i32),
                Err(_) => true,
            }
        },
        Duration::from_secs(5),
        "Session should not establish when peer sends with low TTL",
    )
    .await;
}

// Interop: verify that the listener sends SYN-ACKs with TTL=255 so that a
// FakePeer that sets IP_MINTTL=255 before connect() can complete the TCP
// handshake. This is the behavior used by other BGP implementations that
// enforce TTL security from the outset.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[tokio::test]
async fn test_gtsm_incoming_connection() {
    // Server configured with a passive GTSM peer at 127.0.0.1.
    // The key property under test: listener must send SYN-ACKs with TTL=255.
    let server = setup_server_with_passive_peer().await;

    // connect_with_min_ttl sets IP_MINTTL=255 before connect(), simulating a
    // remote peer that enforces GTSM from the start. The connect() succeeds
    // only if the listener sends SYN-ACK with TTL >= 255.
    let mut fake_peer = FakePeer::connect_with_min_ttl(None, &server, 255).await;

    // Complete the BGP handshake and verify session reaches Established.
    fake_peer
        .handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 300)
        .await;
    fake_peer.handshake_keepalive().await;

    poll_peers(&server, vec![fake_peer.to_peer(BgpState::Established)]).await;
}

// ---- TCP MD5 authentication (RFC 2385) ----
// Requires CAP_NET_ADMIN (root on Linux): make test-md5

#[tokio::test]
async fn test_tcp_md5_matching_keys() {
    let key_path = write_key_file("match", b"shared-bgp-secret");

    let server1 = start_test_server(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;
    peer_servers_with_config(
        &server1,
        &server2,
        SessionConfig {
            md5_key_file: Some(key_path.clone()),
            ..Default::default()
        },
    )
    .await;

    std::fs::remove_file(&key_path).ok();
}

// Test that a peer expecting MD5 rejects unsigned packets.
// Server1 expects MD5 auth, server2 sends without MD5 -> server1 drops packets.
#[tokio::test]
async fn test_tcp_md5_rejects_unsigned() {
    let key_a = write_key_file("md5-unsigned", b"server1-key");

    let server1 = start_test_server(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;

    // Server1 expects MD5 authentication, passive so it only listens.
    server1
        .add_peer_with_config(
            &server2,
            SessionConfig {
                md5_key_file: Some(key_a.clone()),
                passive_mode: Some(true),
                ..Default::default()
            },
        )
        .await;

    // Wait for server1's peer to be configured (and SADB entry installed on BSD)
    // before server2 starts connecting.
    poll_until(
        || async {
            server1
                .client
                .get_peers()
                .await
                .is_ok_and(|peers| !peers.is_empty())
        },
        "server1 peer should be configured",
    )
    .await;

    // Server2 does NOT use MD5 - sends unsigned packets
    server2.add_peer(&server1).await;

    // Server1 should drop unsigned packets from server2, preventing establishment.
    poll_while(
        || async {
            match server1.client.get_peers().await {
                Ok(peers) => peers
                    .iter()
                    .all(|p| p.state != BgpState::Established as i32),
                Err(_) => true,
            }
        },
        Duration::from_secs(5),
        "Session should not establish when peer sends unsigned packets",
    )
    .await;

    std::fs::remove_file(&key_a).ok();
}

// Test that mismatched MD5 keys prevent session establishment.
//
// Linux only: BSD TCP-MD5 requires SPI=0x1000 and is per-host only, so we cannot test
// mismatched keys on a single machine (both servers share the same SADB and one key
// overwrites the other). From tcp(4):
//   "This entry must have an SPI of 0x1000 and can therefore only be specified
//    on a per-host basis at this time."
#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_tcp_md5_mismatching_keys() {
    let key_a = write_key_file("mismatch-a", b"server1-key");
    let key_b = write_key_file("mismatch-b", b"server2-key");

    let server1 = start_test_server(test_config(65001, 1)).await;
    let server2 = start_test_server(test_config(65002, 2)).await;

    server1
        .add_peer_with_config(
            &server2,
            SessionConfig {
                md5_key_file: Some(key_a.clone()),
                ..Default::default()
            },
        )
        .await;
    server2
        .add_peer_with_config(
            &server1,
            SessionConfig {
                md5_key_file: Some(key_b.clone()),
                ..Default::default()
            },
        )
        .await;

    // The kernel drops TCP segments with an incorrect MD5 digest.
    poll_while(
        || async {
            match server1.client.get_peers().await {
                Ok(peers) => peers
                    .iter()
                    .all(|p| p.state != BgpState::Established as i32),
                Err(_) => true,
            }
        },
        Duration::from_secs(5),
        "Session should not establish when MD5 keys do not match",
    )
    .await;

    std::fs::remove_file(&key_a).ok();
    std::fs::remove_file(&key_b).ok();
}

/// Build raw MP_REACH_NLRI attribute with 32-byte IPv6 next-hop (global + link-local).
fn attr_mp_reach_ipv6_with_link_local(
    global: Ipv6Addr,
    link_local: Ipv6Addr,
    prefix_len: u8,
    prefix_bytes: &[u8],
) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&2u16.to_be_bytes()); // AFI = IPv6
    value.push(1); // SAFI = Unicast
    value.push(32); // Next hop length = 32 (global + link-local)
    value.extend_from_slice(&global.octets());
    value.extend_from_slice(&link_local.octets());
    value.push(0); // Reserved
    value.push(prefix_len);
    value.extend_from_slice(prefix_bytes);

    // Flags: Optional, non-transitive, extended-length not needed for small payloads
    let mut attr = vec![
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        value.len() as u8,
    ];
    attr.extend_from_slice(&value);
    attr
}

/// Routes from an eBGP peer with a link-local next hop reach iBGP peers
/// without the link-local, which is only valid on the eBGP peer's link.
#[tokio::test]
async fn test_ipv6_link_local_nexthop() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    let v4_v6 = vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()];

    // Add eBGP peer (FakePeer1) that will inject the 32-byte next-hop
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                afi_safis: v4_v6.clone(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    apply_permit_all(&server, "127.0.0.2").await;

    // Add iBGP peer (FakePeer2) that will receive the propagated route
    server
        .client
        .add_peer(
            "127.0.0.3".to_string(),
            Some(SessionConfig {
                asn: Some(65001),
                afi_safis: v4_v6,
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // FakePeer1 (eBGP) connects
    let mut fake1 = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv6_unicast(),
            build_capability_4byte_asn(65002),
        ]),
    )
    .await;

    // FakePeer2 (iBGP) connects
    let mut fake2 = FakePeer::connect_and_handshake(
        Some("127.0.0.3"),
        &server,
        65001,
        Ipv4Addr::new(3, 3, 3, 3),
        Some(vec![
            build_multiprotocol_capability_ipv6_unicast(),
            build_capability_4byte_asn(65001),
        ]),
    )
    .await;

    // UPDATE for an IPv6 /32 with a 32-byte next hop: global + link-local.
    let update = |prefix: &str, global: &str, link_local: &str| {
        let prefix: IpNetwork = prefix.parse().unwrap();
        let IpNetwork::V6(net) = prefix else {
            panic!("expected IPv6 prefix");
        };
        let mp_reach = attr_mp_reach_ipv6_with_link_local(
            global.parse().unwrap(),
            link_local.parse().unwrap(),
            32,
            &net.address.octets()[..4],
        );
        build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_4byte(vec![65002]),
                &mp_reach,
            ],
            &[],
            None,
        )
    };

    // fake1 sends next hop :: (no global) + fe80::1. fake2 gets nothing.
    fake1
        .send_raw(&update("2001:db9::/32", "::", "fe80::1"))
        .await;
    // fake1 sends next hop 2001:db8::1 + fe80::1. fake2 gets 2001:db8::1 only.
    fake1
        .send_raw(&update("2001:db8::/32", "2001:db8::1", "fe80::1"))
        .await;

    let received = fake2.read_update().await;
    assert_eq!(
        received.nlri_list(),
        vec![Nlri {
            prefix: "2001:db8::/32".parse().unwrap(),
            path_id: None
        }]
    );
    assert_eq!(
        received.next_hop(),
        Some(NextHopAddr::Ipv6("2001:db8::1".parse().unwrap()))
    );

    // Both routes are in the Loc-RIB with their received next hops, but only
    // 2001:db8::/32 is in the Adj-RIB-Out toward the iBGP peer.
    let expected = |prefix: &str, next_hop: &str| {
        expected_route(
            prefix,
            PathParams {
                next_hop: next_hop.to_string(),
                link_local_next_hop: Some("fe80::1".to_string()),
                peer_address: "127.0.0.2".to_string(),
                as_path: vec![as_sequence(vec![65002])],
                local_pref: Some(100),
                ..Default::default()
            },
        )
    };
    poll_rib(&[(
        &server,
        vec![
            expected("2001:db8::/32", "2001:db8::1"),
            expected("2001:db9::/32", "::"),
        ],
    )])
    .await;
    let adj_out = server
        .client
        .list_routes(ListRoutesRequest {
            rib_type: Some(RibType::AdjOut as i32),
            peer_address: Some("127.0.0.3".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(adj_out.len(), 1);
    assert!(route_has_prefix(&adj_out[0], "2001:db8::/32"));
}

#[tokio::test]
async fn test_originate_propagates_at_startup() {
    // A bad `originate` entry fails startup, like any other bad value.
    let mut bad = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 90);
    bad.originate.push(OriginateRoute {
        prefix: "not-a-prefix".to_string(),
        nexthop: "192.168.1.1".to_string(),
        ..Default::default()
    });
    assert!(BgpServer::from_config(bad).is_err());

    // The valid entry propagates to server2 over iBGP without any runtime
    // add_route call.
    let mut config1 = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 90);
    config1.originate.push(OriginateRoute {
        prefix: "10.99.0.0/24".to_string(),
        nexthop: "192.168.1.1".to_string(),
        ..Default::default()
    });
    let config2 = bgp_config(65001, "127.0.0.2:0", Ipv4Addr::new(2, 2, 2, 2), 90);

    let [server1, server2] = chain_servers(
        [
            start_test_server(config1).await,
            start_test_server(config2).await,
        ],
        PeerConfig::default(),
    )
    .await;

    poll_rib(&[(
        &server2,
        vec![expected_route(
            "10.99.0.0/24",
            PathParams {
                as_path: vec![],
                next_hop: "192.168.1.1".to_string(),
                peer_address: server1.address.to_string(),
                origin: Some(Origin::Igp),
                local_pref: Some(100),
                ..Default::default()
            },
        )],
    )])
    .await;

    assert!(has_route(&server1, "10.99.0.0/24").await);
}

/// RFC 4271 Section 4: announcements and withdrawals of many prefixes must be
/// split into UPDATEs of at most 4096 octets, both live and in the table dump
/// to a new peer.
#[tokio::test]
async fn test_large_update_is_split() {
    let [source, hub] = chain_servers(
        [
            start_test_server(test_config(65001, 1)).await,
            start_test_server(test_config(65002, 2)).await,
        ],
        PeerConfig {
            afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
            ..PeerConfig::default()
        },
    )
    .await;

    // FakePeer reads reject messages over 4096 octets
    let mut fake = connect_fake_peer(&hub, "127.0.0.3", 65003).await;

    // More of each family than fits in one 4096-octet UPDATE
    let ipv4 = (0..1100).map(|i| (format!("10.{}.{}.0/24", i / 256, i % 256), "192.168.1.1"));
    let ipv6 = (0..700).map(|i| (format!("2001:db8:{i:x}::/48"), "2001:db8::1"));
    let prefixes: Vec<_> = ipv4.chain(ipv6).collect();
    let format = MessageFormat {
        use_4byte_asn: true,
        add_path: AfiSafiMask::NONE,
        afi_safis: AfiSafiMask::ALL,
        is_ebgp: true,
        enhanced_rr: false,
        extended_next_hop: AfiSafiMask::NONE,
    };
    for is_v4 in [true, false] {
        let nlri: Vec<Nlri> = prefixes
            .iter()
            .map(|(prefix, _)| Nlri {
                prefix: prefix.parse().unwrap(),
                path_id: None,
            })
            .filter(|nlri| matches!(nlri.prefix, IpNetwork::V4(_)) == is_v4)
            .collect();
        let unsplit = UpdateMessage::new_withdraw(nlri, format).serialize().len();
        assert!(unsplit > MAX_MESSAGE_SIZE as usize, "{unsplit} octets fits");
    }
    let routes = prefixes
        .iter()
        .map(|(prefix, next_hop)| AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: prefix.clone(),
                next_hop: next_hop.to_string(),
                ..Default::default()
            }))),
        })
        .collect();
    source.client.add_route_stream(routes).await.unwrap();

    let mut announced = 0;
    while announced < prefixes.len() {
        announced += fake.read_update().await.nlri_list().len();
    }

    // A new peer gets the table dump: one batch per family, split to fit
    let mut late = connect_fake_peer(&hub, "127.0.0.4", 65004).await;
    let mut dumped = HashSet::new();
    let mut updates = 0;
    while dumped.len() < prefixes.len() {
        let update = late.read_update().await;
        dumped.extend(update.nlri_prefixes().iter().map(IpNetwork::to_string));
        updates += 1;
    }
    // 1100 IPv4 /24s and 700 IPv6 /48s: two UPDATEs each
    assert_eq!(updates, 4);
    let expected: HashSet<String> = prefixes
        .iter()
        .map(|(prefix, _)| prefix.parse::<IpNetwork>().unwrap().to_string())
        .collect();
    assert_eq!(dumped, expected);

    // Losing the source makes the hub withdraw everything at once
    hub.remove_peer(&source).await;

    let mut withdrawn = 0;
    while withdrawn < prefixes.len() {
        withdrawn += fake.read_update().await.withdrawn_routes().len();
    }
    assert_eq!(withdrawn, prefixes.len());
}

// The peer whose UPDATE changes the best path must also get the resulting
// withdrawal or replacement.
#[tokio::test]
async fn test_best_path_change_updates_originating_peer() {
    let (hub, [spoke1, spoke2]) =
        setup_hub_spoke_servers(65000, [65001, 65002], PeerConfig::default()).await;
    apply_permit_all_routes(&hub, &spoke1).await;
    apply_permit_all_routes(&hub, &spoke2).await;
    let prefix = "10.0.0.0/24";
    let route = |as_path| {
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: prefix.to_string(),
            next_hop: "192.168.1.1".to_string(),
            as_path,
            ..Default::default()
        }))
    };
    // Longer AS_PATH, so spoke2's path is preferred by the hub.
    announce_route(&spoke1, route(vec![as_sequence(vec![65100])])).await;
    poll_until(
        || has_adj_out_route(&hub, &spoke2, prefix),
        "hub did not advertise spoke1's path to spoke2",
    )
    .await;

    // spoke2 takes over the best path: the hub withdraws what it sent spoke2.
    announce_route(&spoke2, route(vec![])).await;
    poll_until(
        || async { !has_adj_out_route(&hub, &spoke2, prefix).await },
        "hub did not withdraw the old path from spoke2",
    )
    .await;

    // spoke2 withdraws: the hub sends it spoke1's path again.
    spoke2
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix(prefix.to_string())),
        })
        .await
        .expect("Failed to withdraw route");
    poll_rib(&[(
        &spoke2,
        vec![expected_route(
            prefix,
            PathParams {
                as_path: vec![as_sequence(vec![65000, 65001, 65100])],
                next_hop: hub.address.to_string(),
                peer_address: hub.address.to_string(),
                local_pref: Some(100),
                ..PathParams::from_peer(&hub)
            },
        )],
    )])
    .await;
}
