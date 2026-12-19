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

//! Tests for peer lifecycle: up, down, crash, recovery, and reconnection

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::{
    remove_route_request, AdminState, Afi, BgpState, GracefulRestartConfig, ListRoutesRequest,
    Origin, Peer, RemoveRouteRequest, ResetType, RibType, Safi, SessionConfig,
};
use ggrt::bgp::wire::community;
use ggrt::bgp::wire::msg::BgpMessage;
use ggrt::bgp::wire::msg_notification::{BgpError, OpenMessageError};
use ggrt::bgp::wire::msg_update::{attr_flags, attr_type_code};
use ggrt::bgp::wire::msg_update_types::AS_TRANS;
use ggrt::bgp::wire::multiprotocol::{self, AfiSafi};
use ggrt::net::IpNetwork;
use std::collections::HashSet;
use std::fs;
use std::net::Ipv4Addr;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn test_peer_down() {
    let hold_timer_secs = 3;
    let gr_restart_time_secs = 3; // 3-second GR timer for testing

    // Set up servers
    let [server1, mut server2] = [
        start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            hold_timer_secs,
        ))
        .await,
        start_test_server(bgp_config(
            65002,
            "127.0.0.2:0",
            Ipv4Addr::new(2, 2, 2, 2),
            hold_timer_secs,
        ))
        .await,
    ];

    // Server2 configures server1 as a passive peer with short GR timer
    // This ensures server2 advertises the short restart time
    let config2 = ggrt::bgp::grpc::proto::SessionConfig {
        graceful_restart: Some(ggrt::bgp::grpc::proto::GracefulRestartConfig {
            enabled: Some(true),
            restart_time_secs: Some(gr_restart_time_secs),
        }),
        passive_mode: Some(true),
        ..Default::default()
    };
    let mut config2 = config2;
    config2.port = Some(server1.bgp_port as u32);
    server2
        .client
        .add_peer(server1.addr.to_string(), Some(config2))
        .await
        .unwrap();

    // Server1 connects to server2 with short GR timer
    let mut config1 = session_config_with_gr_timer(gr_restart_time_secs);
    config1.port = Some(server2.bgp_port as u32);
    server1
        .client
        .add_peer(server2.addr.to_string(), Some(config1))
        .await
        .unwrap();

    // Wait for peering to establish
    poll_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await;

    // RFC 8212: eBGP peers need explicit accept-all policies
    apply_permit_all_routes(&server1, &server2).await;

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

    // Kill Server2 to simulate peer going down
    server2.kill();

    // Poll for peer state change to Idle
    poll_peers(&server1, vec![server2.to_peer(BgpState::Idle)]).await;

    // With 3-second GR timer, routes withdrawn after 3 seconds
    poll_until_with_timeout(
        || async {
            let Ok(routes) = server1
                .client
                .list_routes(ListRoutesRequest::default())
                .await
            else {
                return false;
            };
            routes.is_empty()
        },
        "Timeout waiting for route withdrawal after GR timer expires",
        Duration::from_secs(5), // 3s GR timer + 2s buffer
    )
    .await;
}

#[tokio::test]
async fn test_peer_down_four_node_mesh() {
    let (server1, server2, server3, mut server4) = setup_four_meshed_servers(PeerConfig {
        hold_timer_secs: Some(3),
        ..Default::default()
    })
    .await;

    // Server1 announces a route to all peers
    announce_and_verify_route(
        &server1,
        &[&server2, &server3, &server4],
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.1.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
        PathParams::from_peer(&server1),
    )
    .await;

    // Kill Server4 to simulate peer going down
    server4.kill();

    // Poll for all servers to detect Server4 is down (configured peers stay in Idle)
    // Active-active peering: all sides call add_peer, so configured=true for all
    poll_until(
        || async {
            verify_peers(
                &server1,
                vec![
                    server2.to_peer(BgpState::Established),
                    server3.to_peer(BgpState::Established),
                    server4.to_peer(BgpState::Idle),
                ],
            )
            .await
                && verify_peers(
                    &server2,
                    vec![
                        server1.to_peer(BgpState::Established),
                        server3.to_peer(BgpState::Established),
                        server4.to_peer(BgpState::Idle),
                    ],
                )
                .await
                && verify_peers(
                    &server3,
                    vec![
                        server1.to_peer(BgpState::Established),
                        server2.to_peer(BgpState::Established),
                        server4.to_peer(BgpState::Idle),
                    ],
                )
                .await
        },
        "Timeout waiting for Server4 peer down detection",
    )
    .await;

    // Verify Server2 and Server3 still have the route (learned from Server1, not Server4)
    // eBGP: NEXT_HOP rewritten to router IDs
    poll_rib(&[
        (
            &server2,
            vec![expected_route(
                "10.1.0.0/24",
                PathParams::from_peer(&server1),
            )],
        ),
        (
            &server3,
            vec![expected_route(
                "10.1.0.0/24",
                PathParams::from_peer(&server1),
            )],
        ),
    ])
    .await;
}

#[tokio::test]
async fn test_peer_up() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig {
        hold_timer_secs: Some(3),
        ..Default::default()
    })
    .await;

    // Poll until OPEN exchanged and at least one keepalive cycle completed.
    // open_sent is not exact: the collision loser sends OPEN on the dialed
    // connection and again on the promoted one.
    let expected = ExpectedStats {
        open_received: Some(1),
        min_keepalive_sent: Some(2),
        min_keepalive_received: Some(2),
        ..Default::default()
    };
    poll_peer_stats(&server1, &server2.addr.to_string(), expected).await;
    poll_peer_stats(&server2, &server1.addr.to_string(), expected).await;

    // Verify both peers are still in Established state
    // Active-active peering: both sides call add_peer, so configured=true on both
    assert!(verify_peers(&server1, vec![server2.to_peer(BgpState::Established)],).await);
    assert!(verify_peers(&server2, vec![server1.to_peer(BgpState::Established)],).await);
}

#[tokio::test]
async fn test_peer_up_four_node_mesh() {
    let (server1, server2, server3, server4) = setup_four_meshed_servers(PeerConfig {
        hold_timer_secs: Some(3),
        ..Default::default()
    })
    .await;

    // Poll until multiple keepalive cycles completed (proves connection stays up)
    let expected = ExpectedStats {
        min_keepalive_sent: Some(2),
        min_keepalive_received: Some(2),
        ..Default::default()
    };
    poll_peer_stats(&server1, &server2.addr.to_string(), expected).await;
    poll_peer_stats(&server1, &server3.addr.to_string(), expected).await;
    poll_peer_stats(&server1, &server4.addr.to_string(), expected).await;
    poll_peer_stats(&server2, &server1.addr.to_string(), expected).await;
    poll_peer_stats(&server2, &server3.addr.to_string(), expected).await;
    poll_peer_stats(&server2, &server4.addr.to_string(), expected).await;
    poll_peer_stats(&server3, &server1.addr.to_string(), expected).await;
    poll_peer_stats(&server3, &server2.addr.to_string(), expected).await;
    poll_peer_stats(&server3, &server4.addr.to_string(), expected).await;
    poll_peer_stats(&server4, &server1.addr.to_string(), expected).await;
    poll_peer_stats(&server4, &server2.addr.to_string(), expected).await;
    poll_peer_stats(&server4, &server3.addr.to_string(), expected).await;

    // Verify all peers are still in Established state
    // Active-active peering: all sides call add_peer, so configured=true for all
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
async fn test_peer_crash_and_recover() {
    let hold_timer_secs = 3;

    // Server2 is stable (passive, won't crash) - its port never changes
    // Server1 is active, will crash and recover
    let server2 = start_test_server(bgp_config(
        65002,
        "127.0.0.2:0",
        Ipv4Addr::new(2, 2, 2, 2),
        hold_timer_secs,
    ))
    .await;

    let mut server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        hold_timer_secs,
    ))
    .await;

    // Server2: passive peer - waits for connections, idle_hold_time_secs=0 for immediate Active
    server2
        .client
        .add_peer(
            "127.0.0.1".to_string(),
            Some(SessionConfig {
                port: Some(server1.bgp_port as u32),
                passive_mode: Some(true),
                idle_hold_time_secs: Some(0),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Server1: active peer - initiates connection to server2
    server1
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(server2.bgp_port as u32),
                idle_hold_time_secs: Some(0),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Wait for initial establishment
    poll_until(
        || async {
            verify_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await
                && verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await
        },
        "Timeout waiting for initial peer establishment",
    )
    .await;

    // Crash server1 (the active side)
    server1.kill();

    // Wait for server2's passive peer to be in Active (ready to accept connections)
    poll_until(
        || async {
            let peers = server2.client.get_peers().await.unwrap();
            peers.len() == 1 && peers[0].state == BgpState::Active as i32
        },
        "Timeout waiting for server2 peer to reach Active",
    )
    .await;

    // Restart server1 - it gets a new port, but that's fine since it initiates
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        hold_timer_secs,
    ))
    .await;

    // Server1 adds peer pointing to server2 (whose port hasn't changed)
    server1
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(server2.bgp_port as u32),
                idle_hold_time_secs: Some(0),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Wait for re-establishment
    poll_until(
        || async {
            verify_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await
                && verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await
        },
        "Timeout waiting for peers to re-establish after crash",
    )
    .await;
}

#[tokio::test]
async fn test_auto_reconnect() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        3,
    ))
    .await;
    let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
    let port = peer.port();

    // Use idle_hold_time_secs=0 for fast test (no delay before reconnect)
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(port as u32),
                idle_hold_time_secs: Some(0),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Accept first connection (server initiated connection to configured peer)
    peer.accept().await;
    peer.accept_handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90)
        .await;
    peer.handshake_keepalive().await;
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    // Disconnect
    peer.stream.as_mut().unwrap().shutdown().await.ok();

    poll_peers(
        &server,
        vec![Peer {
            name: peer.addr.to_string(),
            addr: peer.addr.to_string(),
            asn: 0, // Cleared on disconnect, re-learned on next OPEN
            state: BgpState::OpenSent as i32,
            admin_state: AdminState::Up.into(),
            import_policies: vec![],
            export_policies: vec![],
            session_config: None,
            established_at_ms: None,
        }],
    )
    .await;

    // Accept reconnection
    peer.accept().await;
    peer.accept_handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90)
        .await;
    peer.handshake_keepalive().await;
    poll_until(
        || async { verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await },
        "Timeout waiting for auto-reconnect",
    )
    .await;
}

/// Test that idle_hold_time delays reconnection attempts
#[tokio::test]
async fn test_idle_hold_time_delay() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        3,
    ))
    .await;
    let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
    let port = peer.port();

    let idle_hold_secs = 2u64;

    // Add peer with idle_hold_time
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(port as u32),
                idle_hold_time_secs: Some(idle_hold_secs),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Accept first connection and establish (server initiated connection to configured peer)
    peer.accept().await;
    peer.accept_handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90)
        .await;
    peer.handshake_keepalive().await;
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    // Disconnect
    peer.stream.as_mut().unwrap().shutdown().await.ok();

    // First wait for state to become Idle (server processed disconnect)
    poll_until(
        || async {
            let peers = server.client.get_peers().await.unwrap();
            peers.len() == 1 && peers[0].state == BgpState::Idle as i32
        },
        "Timeout waiting for Idle",
    )
    .await;

    // Now record time and wait for reconnect
    let disconnect_time = std::time::Instant::now();
    poll_until(
        || async {
            let peers = server.client.get_peers().await.unwrap();
            peers.len() == 1 && peers[0].state != BgpState::Idle as i32
        },
        "Timeout waiting for reconnect attempt",
    )
    .await;

    // Verify that at least idle_hold_time elapsed before reconnect
    let elapsed = disconnect_time.elapsed();
    assert!(
        elapsed.as_secs() >= idle_hold_secs,
        "Reconnect happened too early: {:?} < {}s",
        elapsed,
        idle_hold_secs
    );
}

/// Test that allow_automatic_start=false prevents auto-reconnect
#[tokio::test]
async fn test_allow_automatic_start_false() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        3,
    ))
    .await;
    let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
    let port = peer.port();

    // Add peer with automatic restart disabled (idle_hold_time_secs=None)
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(port as u32),
                idle_hold_time_secs: None, // Disable automatic restart
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Accept connection and establish (server initiated connection to configured peer)
    peer.accept().await;
    peer.accept_handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90)
        .await;
    peer.handshake_keepalive().await;
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    // Disconnect
    peer.stream.as_mut().unwrap().shutdown().await.ok();

    // Wait for peer to go Idle, verify it stays there (no auto-reconnect)
    poll_until_stable(
        || async {
            let peers = server.client.get_peers().await.unwrap();
            peers.len() == 1 && peers[0].state == BgpState::Idle as i32
        },
        std::time::Duration::from_secs(3),
        "Peer should stay in Idle with allow_automatic_start=false",
    )
    .await;
}

/// Test that manually stopped peer doesn't auto-reconnect even with idle_hold_time configured
#[tokio::test]
async fn test_damp_peer_oscillations() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        3,
    ))
    .await;
    let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
    let port = peer.port();

    // idle_hold_time=1s, damping=true. After 2 downs: 1s * 2^2 = 4s
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(port as u32),
                idle_hold_time_secs: Some(1),
                damp_peer_oscillations: Some(true),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // 2 rapid connect/disconnect cycles to build up consecutive_down_count
    for _ in 0..2 {
        peer.accept().await;
        peer.accept_handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90)
            .await;
        peer.handshake_keepalive().await;
        poll_until(
            || async { verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await },
            "Timeout waiting for Established",
        )
        .await;
        peer.stream.as_mut().unwrap().shutdown().await.ok();
    }

    // After 2 downs: idle_hold = 1s * 2^2 = 4s
    // Wait for Idle then verify it stays in Idle for 2s (proving backoff > base 1s)
    poll_until_stable(
        || async {
            let peers = server.client.get_peers().await.unwrap();
            peers.len() == 1 && peers[0].state == BgpState::Idle as i32
        },
        std::time::Duration::from_secs(2),
        "Damping should keep peer in Idle",
    )
    .await;
}

/// Test PassiveTcpEstablishment - server waits for remote to connect (RFC 4271 8.1.1)
#[tokio::test]
async fn test_passive_mode() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    // Add peer with passive_mode=true
    // idle_hold_time_secs enables allow_automatic_start which triggers AutomaticStartPassive
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                idle_hold_time_secs: Some(0),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Verify server does NOT initiate connection (stays in Active waiting for incoming)
    poll_while(
        || async {
            let peers = server.client.get_peers().await.unwrap();
            peers.len() == 1 && peers[0].state == BgpState::Active as i32
        },
        std::time::Duration::from_secs(2),
        "Passive peer should stay in Active",
    )
    .await;

    // Remote peer connects - should be accepted and establish
    let mut fake_peer = FakePeer::connect(Some("127.0.0.2"), &server).await;
    fake_peer
        .handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90)
        .await;
    fake_peer.handshake_keepalive().await;

    poll_until(
        || async { verify_peers(&server, vec![fake_peer.to_peer(BgpState::Established)]).await },
        "Passive peer should establish when remote connects",
    )
    .await;
}

#[tokio::test]
async fn test_delay_open() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    let mut _peer = FakePeer::new("127.0.0.2:0", 65002).await;
    let port = _peer.port();
    let delay_secs: u64 = 3;

    let start = std::time::Instant::now();

    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(port as u32),
                delay_open_time_secs: Some(delay_secs),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Accept connection - FakePeer won't send OPEN, so server's DelayOpenTimer runs
    _peer.accept().await;
    _peer
        .accept_handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90)
        .await;
    _peer.handshake_keepalive().await;

    // Wait for server to send OPEN
    poll_until(
        || async {
            let Ok((_, stats)) = server.client.get_peer("127.0.0.2".to_string()).await else {
                return false;
            };
            stats.is_some_and(|s| s.open_sent > 0)
        },
        "Timeout waiting for OPEN",
    )
    .await;

    assert!(
        start.elapsed().as_secs() >= delay_secs,
        "OPEN sent before delay_open_time elapsed"
    );
}

/// A session established while the DelayOpen timer runs must negotiate the
/// peer's capabilities and record its identity. Regression: process_delay_open
/// used PeerCapabilities::default() and skipped received_open/bgp_id, so such a
/// session negotiated no 4-byte ASN and silently dropped every route from the
/// peer (bgp_id None).
#[tokio::test]
async fn test_delay_open_negotiates_capabilities() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    let peer_asn = 4200000002u32; // 4-byte ASN (dn42-style)
    let peer_router_id = Ipv4Addr::new(2, 2, 2, 2);

    let mut fake = FakePeer::new("127.0.0.2:0", peer_asn).await;
    let port = fake.port();

    // Server dials the peer with DelayOpen set, so it withholds its OPEN.
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(port as u32),
                delay_open_time_secs: Some(3),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // eBGP peer -> needs explicit accept-all policy (RFC 8212)
    apply_permit_all(&server, "127.0.0.2").await;

    fake.accept().await;

    // Peer sends OPEN first, while the server's DelayOpen timer runs,
    // advertising multiprotocol + 4-byte ASN.
    let open = build_raw_open(
        AS_TRANS,
        90,
        u32::from(peer_router_id),
        RawOpenOptions {
            capabilities: Some(vec![
                build_multiprotocol_capability_ipv4_unicast(),
                build_capability_4byte_asn(peer_asn),
            ]),
            ..Default::default()
        },
    );
    fake.send_raw(&open).await;
    fake.supports_4byte_asn = true;

    // Server responds (BgpOpenWithDelayOpenTimer): OPEN then KEEPALIVE.
    fake.read_open().await;
    fake.send_keepalive().await;
    fake.read_keepalive().await;

    poll_peer_established(&server, "127.0.0.2").await;

    // Peer announces a route with a 4-byte ASN in AS_PATH. Decoding it requires
    // the 4-byte ASN capability, and the route only lands in the RIB if bgp_id
    // was recorded.
    fake.send_raw(&build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_4byte(vec![peer_asn]),
            &attr_next_hop(Ipv4Addr::new(192, 168, 1, 1)),
        ],
        &[24, 10, 0, 0], // 10.0.0.0/24
        None,
    ))
    .await;

    poll_rib(&[(
        &server,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams {
                as_path: vec![as_sequence(vec![peer_asn])],
                next_hop: "192.168.1.1".to_string(),
                peer_addr: "127.0.0.2".to_string(),
                local_pref: Some(100),
                ..Default::default()
            },
        )],
    )])
    .await;
}

/// Test MRAI (RFC 4271 9.2.1.1) per-peer rate limiting
#[tokio::test]
async fn test_mrai_rate_limiting() {
    let test_cases = vec![
        (0u64, 3), // MRAI=0: all UPDATEs sent immediately
        (2u64, 3), // MRAI=2s: first sent, rest queued
    ];

    for (mrai_secs, num_routes) in test_cases {
        // Set MRAI on the peer config - controls how fast server1 can send updates to server2
        let (server1, server2) = setup_two_peered_servers(PeerConfig {
            min_route_advertisement_interval_secs: Some(mrai_secs),
            ..Default::default()
        })
        .await;

        let start_time = std::time::Instant::now();

        // Rapidly announce multiple routes
        for i in 0..num_routes {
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

        // Poll until all routes propagate
        poll_rib(&[(
            &server2,
            (0..num_routes)
                .map(|i| {
                    expected_route(&format!("10.{}.0.0/24", i), PathParams::from_peer(&server1))
                })
                .collect(),
        )])
        .await;

        let elapsed = start_time.elapsed();

        // Verify MRAI timing constraint
        if mrai_secs > 0 {
            assert!(
                elapsed.as_secs() >= mrai_secs,
                "MRAI={}: routes propagated too early ({:?} < {}s)",
                mrai_secs,
                elapsed,
                mrai_secs
            );
        }

        // Verify all UPDATEs sent, plus the End-of-RIB
        poll_peer_stats(
            &server1,
            &server2.addr.to_string(),
            ExpectedStats {
                update_sent: Some(num_routes + 1),
                ..Default::default()
            },
        )
        .await;
    }
}

/// UPDATEs queued by MRAI must not outlive the session (RFC 4271 Section 8.2.2)
#[tokio::test]
async fn test_mrai_queue_cleared_on_session_reset() {
    let mrai_secs = 5;
    let (server1, server2) = setup_two_peered_servers(PeerConfig {
        min_route_advertisement_interval_secs: Some(mrai_secs),
        ..Default::default()
    })
    .await;
    let peer_addr = server2.addr.to_string();
    let server2_routes = vec![expected_route(
        "10.1.0.0/24",
        PathParams::from_peer(&server1),
    )];

    // 10.1 is sent at once and starts the MRAI window. 10.2 is queued.
    for prefix in ["10.1.0.0/24", "10.2.0.0/24"] {
        announce_route(
            &server1,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: prefix.to_string(),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
        )
        .await;
    }
    poll_rib(&[(&server2, server2_routes.clone())]).await;

    // Withdraw 10.2 while the session is down.
    server1
        .client
        .disable_peer(peer_addr.clone())
        .await
        .unwrap();
    poll_peer_state(&server1, BgpState::Idle).await;
    server1
        .client
        .remove_route(RemoveRouteRequest {
            key: Some(remove_route_request::Key::Prefix("10.2.0.0/24".to_string())),
        })
        .await
        .unwrap();
    server1.client.enable_peer(peer_addr).await.unwrap();

    // The new session must never send the stale 10.2, even after the MRAI window.
    poll_until_stable(
        || async {
            server2
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| routes_match(&routes, &server2_routes, ExpectPathId::Present))
        },
        Duration::from_secs(mrai_secs * 2 + 2),
        "server2 should hold only 10.1 after the session reset",
    )
    .await;
}

#[tokio::test]
async fn test_ipv6_peering() {
    let hold_timer_secs = 3;

    let server1 = start_test_server(bgp_config(
        65001,
        "[::1]:0",
        Ipv4Addr::new(1, 1, 1, 1),
        hold_timer_secs,
    ))
    .await;

    let server2 = start_test_server(bgp_config(
        65002,
        "[::1]:0",
        Ipv4Addr::new(2, 2, 2, 2),
        hold_timer_secs,
    ))
    .await;

    // Peer over IPv6 (both sides add peer, retry handles initial rejection)
    server1
        .client
        .add_peer(
            "::1".to_string(),
            Some(SessionConfig {
                port: Some(server2.bgp_port as u32),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    server2
        .client
        .add_peer(
            "::1".to_string(),
            Some(SessionConfig {
                port: Some(server1.bgp_port as u32),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Wait for peering to establish
    poll_until(
        || async {
            verify_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await
                && verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await
        },
        "Timeout waiting for IPv6 transport peering to establish",
    )
    .await;

    // Verify keepalive exchange works. open_sent is not exact: the collision
    // loser sends OPEN on the dialed connection and again on the promoted one.
    let expected = ExpectedStats {
        open_received: Some(1),
        min_keepalive_sent: Some(2),
        min_keepalive_received: Some(2),
        ..Default::default()
    };
    poll_peer_stats(&server1, "::1", expected).await;
    poll_peer_stats(&server2, "::1", expected).await;
}

// A dual-stack listener ([::]) matches IPv4-configured peers, including
// their MD5 keys and GTSM. We dial peers of another family than listen-addr,
// and local-addr, not listen-addr, sets the source IP.
#[tokio::test]
async fn test_peering_with_other_family_than_listen_addr() {
    let key_path = write_key_file("dual-stack", b"dual-stack-secret");
    let md5 = SessionConfig {
        md5_key_file: Some(key_path.clone()),
        ..Default::default()
    };
    let gtsm = SessionConfig {
        ttl_min: Some(255),
        ..Default::default()
    };
    let local_addr = SessionConfig {
        local_addr: Some("127.0.0.2".to_string()),
        ..Default::default()
    };
    // (name, passive listen-addr, dialer listen-addr, dialer address, passive
    // address, session config)
    let cases = [
        (
            "v4 peer, [::] listener",
            "[::]:0",
            "127.0.0.1:0",
            "127.0.0.1",
            "127.0.0.1",
            SessionConfig::default(),
        ),
        (
            "v4 peer, [::] listener, md5",
            "[::]:0",
            "127.0.0.1:0",
            "127.0.0.1",
            "127.0.0.1",
            md5,
        ),
        (
            "v4 peer, [::] listener, gtsm",
            "[::]:0",
            "127.0.0.1:0",
            "127.0.0.1",
            "127.0.0.1",
            gtsm,
        ),
        (
            "v6 peer, v4 listen-addr",
            "[::1]:0",
            "127.0.0.1:0",
            "::1",
            "::1",
            SessionConfig::default(),
        ),
        (
            "local-addr, not listen-addr, is the source",
            "127.0.0.1:0",
            "127.0.0.3:0",
            "127.0.0.2",
            "127.0.0.1",
            local_addr,
        ),
    ];
    for (name, passive_listen, dialer_listen, dialer_addr, passive_addr, session) in cases {
        let passive = start_test_server(bgp_config(
            65001,
            passive_listen,
            Ipv4Addr::new(1, 1, 1, 1),
            3,
        ))
        .await;
        let dialer = start_test_server(bgp_config(
            65001,
            dialer_listen,
            Ipv4Addr::new(2, 2, 2, 2),
            3,
        ))
        .await;

        passive
            .client
            .add_peer(
                dialer_addr.to_string(),
                Some(SessionConfig {
                    passive_mode: Some(true),
                    local_addr: None,
                    ..session.clone()
                }),
            )
            .await
            .unwrap();
        dialer
            .client
            .add_peer(
                passive_addr.to_string(),
                Some(SessionConfig {
                    port: Some(passive.bgp_port as u32),
                    ..session
                }),
            )
            .await
            .unwrap();

        poll_until(
            || async {
                let peers = dialer.client.get_peers().await.unwrap_or_default();
                peers
                    .iter()
                    .any(|peer| peer.state == BgpState::Established as i32)
            },
            &format!("Timeout waiting for peering: {name}"),
        )
        .await;
    }

    fs::remove_file(&key_path).ok();
}

// Table-driven test for soft reset combinations
#[tokio::test]
async fn test_reset_peer_soft() {
    struct TestCase {
        name: &'static str,
        reset_type: ResetType,
        afi: Option<Afi>,
        safi: Option<Safi>,
        // For SoftIn: server calling reset_peer, peer to verify updates on
        // For SoftOut: server calling reset_peer (also peer to verify updates on)
        reset_caller_is_server2: bool,
    }

    let test_cases = vec![
        TestCase {
            name: "soft_in_ipv4_unicast_explicit",
            reset_type: ResetType::SoftIn,
            afi: Some(Afi::Ipv4),
            safi: Some(Safi::Unicast),
            reset_caller_is_server2: true,
        },
        TestCase {
            name: "soft_in_all_negotiated",
            reset_type: ResetType::SoftIn,
            afi: None,
            safi: None,
            reset_caller_is_server2: true,
        },
        TestCase {
            name: "soft_out_ipv4_unicast_explicit",
            reset_type: ResetType::SoftOut,
            afi: Some(Afi::Ipv4),
            safi: Some(Safi::Unicast),
            reset_caller_is_server2: false,
        },
        TestCase {
            name: "soft_out_all_negotiated",
            reset_type: ResetType::SoftOut,
            afi: None,
            safi: None,
            reset_caller_is_server2: false,
        },
        TestCase {
            name: "soft_both_ipv4_unicast",
            reset_type: ResetType::Soft,
            afi: Some(Afi::Ipv4),
            safi: Some(Safi::Unicast),
            reset_caller_is_server2: false,
        },
        TestCase {
            name: "soft_both_all_negotiated",
            reset_type: ResetType::Soft,
            afi: None,
            safi: None,
            reset_caller_is_server2: false,
        },
    ];

    for tc in test_cases {
        println!("Running test case: {}", tc.name);
        let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

        // Server1 announces a route to server2
        announce_route(
            &server1,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
        )
        .await;

        // Wait for route to propagate
        poll_rib(&[(
            &server2,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams::from_peer(&server1),
            )],
        )])
        .await;

        // Get initial stats
        let (_, s1_initial_stats) = server1
            .client
            .get_peer(server2.addr.to_string())
            .await
            .unwrap();
        let s1_initial_update_sent = s1_initial_stats.unwrap().update_sent;

        let (_, s2_initial_stats) = server2
            .client
            .get_peer(server1.addr.to_string())
            .await
            .unwrap();
        let s2_initial_update_received = s2_initial_stats.unwrap().update_received;

        // Execute reset based on test case
        if tc.reset_caller_is_server2 {
            // SoftIn: Server2 requests routes from server1
            server2
                .client
                .reset_peer(server1.addr.to_string(), tc.reset_type, tc.afi, tc.safi)
                .await
                .unwrap();
        } else {
            // SoftOut or Soft: Server1 resends routes to server2
            server1
                .client
                .reset_peer(server2.addr.to_string(), tc.reset_type, tc.afi, tc.safi)
                .await
                .unwrap();
        }

        // Verify server1 re-sent the route to server2
        poll_peer_stats(
            &server1,
            &server2.addr.to_string(),
            ExpectedStats {
                min_update_sent: Some(s1_initial_update_sent + 1),
                ..Default::default()
            },
        )
        .await;

        // Verify server2 received the re-sent/re-advertised route from server1
        poll_peer_stats(
            &server2,
            &server1.addr.to_string(),
            ExpectedStats {
                min_update_received: Some(s2_initial_update_received + 1),
                ..Default::default()
            },
        )
        .await;
    }
}

#[tokio::test]
async fn test_hard_reset_established() {
    // Use setup with short idle_hold_time for faster reconnect
    // Disable GR so routes are withdrawn (not marked stale) on disconnect
    let (server1, server2) = setup_two_peered_servers(PeerConfig {
        idle_hold_time_secs: Some(1),
        graceful_restart: Some(GracefulRestartConfig {
            enabled: Some(false),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await;

    // Server1 announces a route to server2
    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Wait for route to propagate
    poll_rib(&[(
        &server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams::from_peer(&server1),
        )],
    )])
    .await;

    // Execute hard reset on server1's peer (server2)
    server1
        .client
        .reset_peer(server2.addr.to_string(), ResetType::Hard, None, None)
        .await
        .unwrap();

    // Verify route was withdrawn from server2 (hard reset sends NOTIFICATION)
    poll_route_withdrawal(&[&server2]).await;

    // Verify configured peers reconnect on both sides
    // Both sides have each other configured, so both stay as configured=true after reconnect
    poll_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await;
    poll_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await;

    // Verify route is automatically re-advertised after reconnection
    poll_rib(&[(
        &server2,
        vec![expected_route(
            "10.0.0.0/24",
            PathParams::from_peer(&server1),
        )],
    )])
    .await;
}

#[tokio::test]
async fn test_hard_reset_non_established_error() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        "127.0.0.1".parse().unwrap(),
        30,
    ))
    .await;

    // Add a peer that will never establish (no listening server, passive mode)
    server1
        .client
        .add_peer(
            "127.0.0.1".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                port: Some(9999),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Wait for peer to be added (will be in Idle state in passive mode)
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // Try hard reset - should fail because not in Established state
    // Note: reset_peer expects IP address, not IP:PORT
    let result = server1
        .client
        .reset_peer("127.0.0.1".to_string(), ResetType::Hard, None, None)
        .await;

    assert!(
        result.is_err(),
        "Hard reset should fail on non-Established peer"
    );
    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg.contains("not in Established state") || err_msg.contains("Established"),
        "Error message should mention Established state requirement: {}",
        err_msg
    );
}

#[tokio::test]
async fn test_hard_reset_peer_not_found() {
    let server1 = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        "127.0.0.1".parse().unwrap(),
        30,
    ))
    .await;

    // Try hard reset on non-existent peer
    // Note: reset_peer expects IP address, not IP:PORT
    let result = server1
        .client
        .reset_peer("192.168.99.99".to_string(), ResetType::Hard, None, None)
        .await;

    assert!(
        result.is_err(),
        "Hard reset should fail on non-existent peer"
    );
    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg.contains("not found"),
        "Error message should mention peer not found: {}",
        err_msg
    );
}

#[tokio::test]
async fn test_graceful_restart() {
    struct TestCase {
        name: &'static str,
        gr_enabled: bool,
        expect_routes_retained: bool,
    }

    let test_cases = vec![
        TestCase {
            name: "configured peer with GR",
            gr_enabled: true,
            expect_routes_retained: true,
        },
        TestCase {
            name: "configured peer without GR",
            gr_enabled: false,
            expect_routes_retained: false,
        },
    ];

    for tc in test_cases {
        let gr_restart_time_secs = 3;

        // Create two servers with short hold timer for faster disconnect detection
        let mut server1 = start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            3, // Short hold timer for fast disconnect detection
        ))
        .await;

        let mut server2 = start_test_server(bgp_config(
            65002,
            "127.0.0.2:0",
            Ipv4Addr::new(2, 2, 2, 2),
            3, // Short hold timer for fast disconnect detection
        ))
        .await;

        // Configure server2 as a passive peer
        let s2_session_config = if tc.gr_enabled {
            Some(SessionConfig {
                graceful_restart: Some(ggrt::bgp::grpc::proto::GracefulRestartConfig {
                    enabled: Some(true),
                    restart_time_secs: Some(gr_restart_time_secs),
                }),
                passive_mode: Some(true),
                ..Default::default()
            })
        } else {
            Some(SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            })
        };

        let mut s2_cfg = s2_session_config.unwrap_or_default();
        s2_cfg.port = Some(server1.bgp_port as u32);
        server2
            .client
            .add_peer(server1.addr.to_string(), Some(s2_cfg))
            .await
            .unwrap();

        let s1_session_config = if tc.gr_enabled {
            session_config_with_gr_timer(gr_restart_time_secs)
        } else {
            // Disable GR
            SessionConfig {
                graceful_restart: Some(ggrt::bgp::grpc::proto::GracefulRestartConfig {
                    enabled: Some(false),
                    restart_time_secs: None,
                }),
                ..Default::default()
            }
        };

        let mut s1_cfg = s1_session_config;
        s1_cfg.port = Some(server2.bgp_port as u32);
        server1
            .client
            .add_peer(server2.addr.to_string(), Some(s1_cfg))
            .await
            .unwrap();

        poll_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await;

        // RFC 8212: eBGP peers need explicit accept-all policies
        apply_import_accept_all(&server1, &server2.addr.to_string()).await;
        apply_export_accept_all(&server1, &server2.addr.to_string()).await;
        apply_import_accept_all(&server2, &server1.addr.to_string()).await;
        apply_export_accept_all(&server2, &server1.addr.to_string()).await;

        // Announce route from server1 and verify it propagates to server2
        let s1_addr = server1.addr.to_string();
        announce_and_verify_route(
            &server1,
            &[&server2],
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "192.168.1.1".to_string(),
                ..Default::default()
            })),
            PathParams {
                as_path: vec![as_sequence(vec![65001])],
                next_hop: s1_addr.clone(),
                peer_addr: s1_addr,
                origin: Some(Origin::Igp),
                local_pref: Some(100),
                ..Default::default()
            },
        )
        .await;

        // Kill server1
        server1.kill();

        if tc.expect_routes_retained {
            // For GR: peer goes to Idle but stays in HashMap
            poll_peers(&server2, vec![server1.to_peer(BgpState::Idle)]).await;

            // Routes should be retained during GR timer
            poll_while(
                || async {
                    let Ok(routes) = server2
                        .client
                        .list_routes(ListRoutesRequest::default())
                        .await
                    else {
                        return false;
                    };
                    routes.len() == 1
                },
                std::time::Duration::from_secs(1),
                &format!("{}: routes should be retained during GR timer", tc.name),
            )
            .await;

            // After GR timer, routes withdrawn
            poll_until_with_timeout(
                || async {
                    let Ok(routes) = server2
                        .client
                        .list_routes(ListRoutesRequest::default())
                        .await
                    else {
                        return false;
                    };
                    routes.is_empty()
                },
                &format!(
                    "{}: timeout waiting for route withdrawal after GR timer",
                    tc.name
                ),
                Duration::from_secs(5), // 3s GR timer + 2s buffer
            )
            .await;

            // Peer should still exist in Idle state (configured peers stay)
            poll_peers(&server2, vec![server1.to_peer(BgpState::Idle)]).await;
        } else {
            // No GR: Wait for peer to detect disconnect and routes to be withdrawn
            // Configured peer goes to Idle
            poll_peers_with_timeout(
                &server2,
                vec![server1.to_peer(BgpState::Idle)],
                Duration::from_secs(4),
            )
            .await;

            // Routes should be withdrawn immediately
            poll_route_withdrawal(&[&server2]).await;
        }

        server2.kill();
    }
}

/// Test BGP Graceful Restart reconnect scenario (RFC 4724)
///
/// Flow:
/// 1. Server peers with FakePeer (GR enabled, 5s timer, idle_hold=0 for fast reconnect)
/// 2. FakePeer announces route 10.0.0.0/24
/// 3. FakePeer drops TCP (simulates restart)
/// 4. Server retains route during GR timer, goes Idle, then reconnects
/// 5. FakePeer re-handshakes with R=1 (restart in progress)
/// 6. Route still retained after reconnect
#[tokio::test]
async fn test_graceful_restart_reconnect() {
    let gr_restart_time_secs = 5u32;

    // Create FakePeer listener (ephemeral port)
    let mut peer = FakePeer::new("127.0.0.1:0", 65002).await;
    let peer_port = peer.port();

    // Start server
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90, // Hold timer (longer than GR timer)
    ))
    .await;

    // Add peer with GR enabled and idle_hold_time=0 for immediate reconnect
    server
        .client
        .add_peer(
            "127.0.0.1".to_string(),
            Some(SessionConfig {
                port: Some(peer_port as u32),
                graceful_restart: Some(ggrt::bgp::grpc::proto::GracefulRestartConfig {
                    enabled: Some(true),
                    restart_time_secs: Some(gr_restart_time_secs),
                }),
                idle_hold_time_secs: Some(0), // Reconnect immediately after TCP drop
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Accept server's connection
    peer.accept().await;

    // Read server's OPEN
    peer.read_open().await;

    // Send OPEN with GR + Multiprotocol capabilities (no R flag - normal operation)
    // Multiprotocol capability is needed for EOR to be sent after reconnect
    peer.send_open_with_gr(
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        90,
        gr_restart_time_secs as u16,
        false,
    )
    .await;
    peer.asn = 65002;

    // Exchange KEEPALIVEs -> Established
    peer.send_keepalive().await;
    peer.read_keepalive().await;

    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    // RFC 8212: eBGP peer needs explicit accept-all policies
    apply_export_accept_all(&server, "127.0.0.1").await;

    // Server injects route locally (source=Local) so the source-peer filter
    // won't block it when re-sending to the restarting peer.
    announce_route(
        &server,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // FakePeer receives the locally-injected route
    let initial_update = peer.read_update().await;
    assert_eq!(
        initial_update.nlri_prefixes().len(),
        1,
        "Peer should receive locally-injected route"
    );

    // Drop TCP without NOTIFICATION -> triggers GR
    drop(peer.stream.take());

    // With idle_hold=0, peer reconnects immediately - just verify it's no longer Established
    poll_until(
        || async {
            server.client.get_peers().await.ok().is_some_and(|peers| {
                peers.len() == 1 && peers[0].state != BgpState::Established as i32
            })
        },
        "peer should disconnect",
    )
    .await;

    // Route retained during GR timer (verify briefly - peer reconnects fast with idle_hold=0)
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert!(
        routes.len() == 1 && route_has_prefix(&routes[0], "10.0.0.0/24"),
        "route should be retained during GR"
    );

    // Accept the reconnected connection (server already initiated TCP)
    peer.accept().await;

    // Read server's OPEN
    peer.read_open().await;

    // Send OPEN with GR + Multiprotocol capabilities and R flag (restart in progress)
    peer.send_open_with_gr(
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        90,
        gr_restart_time_secs as u16,
        true,
    )
    .await;

    // Exchange KEEPALIVEs -> Established
    peer.send_keepalive().await;
    peer.read_keepalive().await;

    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    // RFC 4724 Section 4.2: Receiving Speaker sends full table to Restarting Speaker
    let route_update = peer.read_update().await;
    assert_eq!(
        route_update.nlri_prefixes().len(),
        1,
        "Server should send retained route to restarting peer"
    );
    assert_eq!(
        route_update.nlri_prefixes()[0].to_string(),
        "10.0.0.0/24",
        "Server should send 10.0.0.0/24 route"
    );

    // Server should send End-of-RIB marker after initial update
    assert!(
        matches!(peer.read_message().await, BgpMessage::Update(update) if update.is_eor()),
        "Expected End-of-RIB marker (empty UPDATE)"
    );

    // Route still retained after reconnect
    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .ok()
                .is_some_and(|r| r.len() == 1 && route_has_prefix(&r[0], "10.0.0.0/24"))
        },
        "route should still be in RIB after reconnect",
    )
    .await;
}

/// RFC 4724 Section 4: End-of-RIB follows the initial update for each family
/// of the session, on every session. The second session is a GR restart that
/// adds IPv6.
#[tokio::test]
async fn test_eor_sent_for_each_session_family() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        300,
    ))
    .await;
    server
        .client
        .add_peer(
            "127.0.0.1".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    apply_export_accept_all(&server, "127.0.0.1").await;
    announce_route(
        &server,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "1.1.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    let ipv4 = AfiSafi::new(multiprotocol::Afi::Ipv4, multiprotocol::Safi::Unicast);
    let ipv6 = AfiSafi::new(multiprotocol::Afi::Ipv6, multiprotocol::Safi::Unicast);
    let cases = [
        (
            "IPv4",
            vec![
                build_multiprotocol_capability_ipv4_unicast(),
                build_gr_capability(120, false),
            ],
            HashSet::from([ipv4]),
        ),
        (
            "IPv4 and IPv6",
            vec![
                build_multiprotocol_capability_ipv4_unicast(),
                build_multiprotocol_capability_ipv6_unicast(),
                build_gr_capability(120, true),
            ],
            HashSet::from([ipv4, ipv6]),
        ),
    ];
    for (name, capabilities, families) in cases {
        let mut peer = FakePeer::connect_and_handshake(
            None,
            &server,
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            Some(capabilities),
        )
        .await;

        let BgpMessage::Update(first) = peer.read_message().await else {
            panic!("{name}: expected UPDATE");
        };
        assert!(!first.is_eor(), "{name}: route UPDATE before End-of-RIB");
        let mut eors = HashSet::new();
        while eors.len() < families.len() {
            if let BgpMessage::Update(update) = peer.read_message().await {
                eors.extend(update.eor_afi_safi());
            }
        }
        assert_eq!(eors, families, "{name}");

        drop(peer.stream.take());
        poll_peer_not_established(&server, "127.0.0.1").await;
    }
}

/// RFC 4724 Section 4.2: stale routes are removed from Loc-RIB and Adj-RIB-In
/// when the peer reconnects with F=0, or when End-of-RIB arrives for routes
/// the peer did not send again.
#[tokio::test]
async fn test_graceful_restart_sweeps_stale() {
    struct Case {
        name: &'static str,
        forwarding_preserved: bool,
        resend: &'static [&'static str],
        send_eor: bool,
        expected: &'static [&'static str],
    }
    let cases = [
        Case {
            name: "F=0 clears stale on reconnect",
            forwarding_preserved: false,
            resend: &[],
            send_eor: false,
            expected: &[],
        },
        Case {
            name: "EoR sweeps routes not sent again",
            forwarding_preserved: true,
            resend: &["10.1.0.0/24"],
            send_eor: true,
            expected: &["10.1.0.0/24"],
        },
    ];

    let gr_restart_time_secs = 30u32;
    let announce = |prefix: &str| {
        let IpNetwork::V4(net) = prefix.parse().unwrap() else {
            panic!("expected IPv4 prefix: {prefix}");
        };
        let octets = net.addr.octets();
        build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_2byte(vec![65002]),
                &attr_next_hop(Ipv4Addr::new(192, 168, 1, 1)),
            ],
            &[net.prefix_length, octets[0], octets[1], octets[2]],
            None,
        )
    };

    for case in cases {
        let mut peer = FakePeer::new("127.0.0.1:0", 65002).await;
        let server = start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            90,
        ))
        .await;
        server
            .client
            .add_peer(
                "127.0.0.1".to_string(),
                Some(SessionConfig {
                    port: Some(peer.port() as u32),
                    graceful_restart: Some(GracefulRestartConfig {
                        enabled: Some(true),
                        restart_time_secs: Some(gr_restart_time_secs),
                    }),
                    idle_hold_time_secs: Some(0),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();

        let prefixes = |rib_type: RibType| {
            let client = server.client.clone();
            async move {
                let mut prefixes: Vec<String> = client
                    .list_routes(ListRoutesRequest {
                        rib_type: Some(rib_type as i32),
                        peer_addr: Some("127.0.0.1".to_string()),
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .iter()
                    .map(|route| route_prefix(route).to_string())
                    .collect();
                prefixes.sort();
                prefixes
            }
        };

        // First session: R=0, F=1
        peer.accept().await;
        peer.read_open().await;
        peer.send_open_with_gr_fbit(
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            90,
            gr_restart_time_secs as u16,
            false,
            true,
        )
        .await;
        peer.send_keepalive().await;
        peer.read_keepalive().await;
        poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
        apply_import_accept_all(&server, "127.0.0.1").await;

        for prefix in ["10.1.0.0/24", "10.2.0.0/24"] {
            peer.send_raw(&announce(prefix)).await;
        }
        poll_until(
            || async { prefixes(RibType::Global).await.len() == 2 },
            &format!("{}: routes should be in loc-rib", case.name),
        )
        .await;

        // Drop TCP without NOTIFICATION -> GR, routes marked stale
        drop(peer.stream.take());
        poll_peer_not_established(&server, "127.0.0.1").await;

        // Second session: R=1
        peer.accept().await;
        peer.read_open().await;
        peer.send_open_with_gr_fbit(
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            90,
            gr_restart_time_secs as u16,
            true,
            case.forwarding_preserved,
        )
        .await;
        peer.send_keepalive().await;
        peer.read_keepalive().await;
        poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

        for prefix in case.resend {
            peer.send_raw(&announce(prefix)).await;
        }
        if case.send_eor {
            peer.send_raw(&build_raw_update(&[], &[], &[], None)).await;
        }

        poll_until(
            || async {
                prefixes(RibType::Global).await == case.expected
                    && prefixes(RibType::AdjIn).await == case.expected
            },
            &format!(
                "{}: loc-rib and adj-rib-in should hold {:?}",
                case.name, case.expected
            ),
        )
        .await;
    }
}

/// RFC 4724 Section 4.2: the Restart Time bounds re-establishment only. Once
/// the session is Established again, stale routes survive it.
#[tokio::test]
async fn test_graceful_restart_timer_cancelled_on_reestablish() {
    let restart_time = 5u16;
    let server = start_test_server(test_config(65001, 1)).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                graceful_restart: Some(GracefulRestartConfig {
                    enabled: Some(true),
                    restart_time_secs: Some(restart_time as u32),
                }),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    let mut fake = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![build_gr_capability(restart_time, false)]),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;
    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 0], "10.0.0.0/24").await;

    drop(fake);
    poll_peer_not_established(&server, "127.0.0.2").await;
    let _fake = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![build_gr_capability(restart_time, true)]),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;

    poll_while(
        || has_route(&server, "10.0.0.0/24"),
        Duration::from_secs(restart_time as u64 + 1),
        "stale route must survive the Restart Time while the session is up",
    )
    .await;
}

/// RFC 4724: GR reconnection - when the session is Established with GR and a
/// new incoming connection arrives, the peer task adopts it: the old session
/// is closed without NOTIFICATION so routes are preserved.
#[tokio::test]
async fn test_gr_reconnection_accepts_new_connection() {
    // FakePeer listens - server will connect outgoing
    let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
    let peer_port = peer.port();

    // Start server with GR enabled
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 90);
    config
        .insert_peer(ggrt::conf::bgp::PeerConfig {
            addr: "127.0.0.2".to_string(),
            port: peer_port,
            graceful_restart: ggrt::conf::bgp::GracefulRestartConfig {
                enabled: true,
                restart_time: 120,
            },
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;

    // Accept server's outgoing connection
    peer.accept().await;
    peer.read_open().await;

    // Send OPEN with GR capability
    peer.send_open_with_gr(65002, Ipv4Addr::new(2, 2, 2, 2), 90, 120, false)
        .await;
    peer.asn = 65002;
    peer.send_keepalive().await;
    peer.read_keepalive().await;

    // Verify Established
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    // FakePeer announces a route; it must survive the GR reconnect
    apply_import_accept_all(&server, "127.0.0.2").await;
    let update = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65002]),
            &attr_next_hop(Ipv4Addr::new(192, 168, 1, 1)),
        ],
        &[24, 10, 0, 0], // 10.0.0.0/24
        None,
    );
    peer.send_raw(&update).await;
    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .ok()
                .is_some_and(|r| r.len() == 1 && route_has_prefix(&r[0], "10.0.0.0/24"))
        },
        "route should be in RIB",
    )
    .await;

    // Now FakePeer "restarts" - connects to server as new incoming connection
    // This simulates peer restart where old TCP is stale but server doesn't know yet
    let mut reconnecting_peer = FakePeer::connect(Some("127.0.0.2"), &server).await;

    // Server should accept the new connection (trigger GR, close old)
    // Read server's OPEN on new connection
    let open = reconnecting_peer.read_open().await;
    assert_eq!(open.asn as u32, 65001);

    // Complete handshake on new connection
    reconnecting_peer
        .send_open_with_gr(65002, Ipv4Addr::new(2, 2, 2, 2), 90, 120, true) // R=1 (restarting)
        .await;
    reconnecting_peer.asn = 65002;
    reconnecting_peer.send_keepalive().await;
    reconnecting_peer.read_keepalive().await;

    // Verify peer reaches Established on new connection
    poll_peers(
        &server,
        vec![reconnecting_peer.to_peer(BgpState::Established)],
    )
    .await;

    // RFC 4724: the route survived the reconnect (retained as stale)
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert_eq!(routes.len(), 1, "route should survive GR reconnection");
}

/// When the session is Established without GR capability, a new incoming
/// connection is rejected to protect the existing session.
#[tokio::test]
async fn test_reject_incoming_when_established_no_gr() {
    // FakePeer listens - server will connect outgoing
    let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
    let peer_port = peer.port();

    // Start server with GR disabled
    let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 90);
    config
        .insert_peer(ggrt::conf::bgp::PeerConfig {
            addr: "127.0.0.2".to_string(),
            port: peer_port,
            graceful_restart: ggrt::conf::bgp::GracefulRestartConfig {
                enabled: false,
                restart_time: 0,
            },
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;

    // Accept server's outgoing connection
    peer.accept().await;
    peer.read_open().await;

    // Send OPEN WITHOUT GR capability
    peer.send_open(65002, Ipv4Addr::new(2, 2, 2, 2), 90).await;
    peer.asn = 65002;
    peer.send_keepalive().await;
    peer.read_keepalive().await;

    // Verify Established
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    // Now FakePeer tries to connect as new incoming connection
    let reconnecting_peer = FakePeer::connect(Some("127.0.0.2"), &server).await;

    // Server should reject - notification sent async, may or may not arrive
    use tokio::io::AsyncReadExt;
    let mut stream = reconnecting_peer.stream.unwrap();
    let mut buf = [0u8; 1024];
    let result =
        tokio::time::timeout(std::time::Duration::from_millis(500), stream.read(&mut buf)).await;

    // Should get EOF (connection closed), NOTIFICATION, or timeout
    match result {
        Ok(Ok(0)) => {} // EOF - connection closed
        Ok(Ok(n)) if n >= 19 => {
            // Got NOTIFICATION - verify it's ConnectionRejected
            assert_eq!(buf[19], 6, "Expected CEASE error code");
            assert_eq!(buf[20], 5, "Expected ConnectionRejected subcode");
        }
        Ok(Ok(_)) => panic!("Unexpected short read"),
        Ok(Err(_)) => {} // Read error - connection rejected
        Err(_) => {}     // Timeout - acceptable
    }

    // Original session should still be Established
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
}

/// RFC 6793: Test peering establishment between peers with large ASNs
#[tokio::test]
async fn test_large_asn_peering() {
    let [s1, s2] = &mut create_asn_chain([4200000001, 4200000002], None).await;

    verify_peers(s1, vec![s2.to_peer(BgpState::Established)]).await;
    verify_peers(s2, vec![s1.to_peer(BgpState::Established)]).await;
}

/// RFC 6793 Section 4.2.1: Peering between NEW and OLD speakers
/// is only possible if NEW speaker has a two-octet AS number.
///
/// Test verifies that when local ASN > 65535, the session is rejected
/// if peer doesn't support 4-byte ASN capability (detected during OPEN exchange).
#[tokio::test]
async fn test_large_asn_requires_4byte_capability() {
    // Create server with large ASN (> 65535)
    let large_asn = 4200000001;
    let server = start_test_server(bgp_config(
        large_asn,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        300,
    ))
    .await;

    // Add peer as passive so we can connect to it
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

    // OLD speaker connects (FakePeer will send OPEN without capability 65)
    let mut peer = FakePeer::connect(None, &server).await;

    // Read the server's OPEN message
    // Server will send AS_TRANS (23456) in wire format but also capability 65 with real ASN
    let msg = peer.read_open().await;
    // The parsed OPEN contains the real ASN from capability 65
    assert_eq!(msg.asn, large_asn);

    // OLD speaker sends OPEN without capability 65 (no optional parameters)
    // This simulates an OLD BGP speaker that doesn't understand 4-byte ASNs
    let old_speaker_open = build_raw_open(
        65002,                                // OLD speaker ASN
        300,                                  // hold_time
        u32::from(Ipv4Addr::new(2, 2, 2, 2)), // router_id
        RawOpenOptions::default(),            // No capabilities for OLD speaker
    );
    peer.send_raw(&old_speaker_open).await;

    // Server should reject the session and send NOTIFICATION
    // RFC 6793: Cannot peer with OLD speaker when local ASN > 65535
    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::OpenMessageError(OpenMessageError::UnsupportedOptionalParameter),
        "Server should reject OLD speaker when local ASN > 65535"
    );
}

/// Configured peer ASN validates remote ASN during OPEN exchange.
/// Matching ASN establishes, mismatched ASN is rejected, None accepts any.
#[tokio::test]
async fn test_peer_asn_validation() {
    // (name, configured asn on server1, peer_asn for server2, should_establish)
    let cases: Vec<(&str, Option<u32>, u32, bool)> = vec![
        ("matching", Some(65002), 65002, true),
        ("mismatch", Some(65002), 65099, false),
        ("none", None, 65099, true),
    ];

    for (name, configured_asn, peer_asn, should_establish) in cases {
        let server1 = start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            90,
        ))
        .await;
        let server2 = start_test_server(bgp_config(
            peer_asn,
            "127.0.0.2:0",
            Ipv4Addr::new(2, 2, 2, 2),
            90,
        ))
        .await;

        // Server1 passive with asn config; server2 actively connects
        server1
            .add_peer_with_config(
                &server2,
                SessionConfig {
                    passive_mode: Some(true),
                    asn: configured_asn,
                    ..Default::default()
                },
            )
            .await;
        server2.add_peer(&server1).await;

        if should_establish {
            poll_until(
                || async {
                    verify_peers(&server1, vec![server2.to_peer(BgpState::Established)]).await
                },
                &format!("{}: should reach Established", name),
            )
            .await;
        } else {
            poll_while(
                || async {
                    server1.client.get_peers().await.is_ok_and(|peers| {
                        peers
                            .iter()
                            .all(|p| p.state != BgpState::Established as i32)
                    })
                },
                std::time::Duration::from_secs(3),
                &format!("{}: should NOT reach Established", name),
            )
            .await;
        }
    }
}

#[tokio::test]
async fn test_peer_without_capabilities() {
    // Test RFC 4271 compliance: peer sends OPEN with no capabilities
    // Should default to IPv4 unicast only (no multiprotocol extensions)
    let server = start_test_server(test_config(65001, 1)).await;

    // Configure peer in passive mode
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

    let mut peer = FakePeer::connect_with_open(
        None,
        &server,
        65002,
        u32::from(Ipv4Addr::new(2, 2, 2, 2)),
        RawOpenOptions::default(), // No capabilities
    )
    .await;

    // RFC 8212: eBGP peer needs explicit export policy
    apply_export_accept_all(&server, "127.0.0.1").await;

    // Add IPv4 route - should be propagated (default behavior)
    announce_route(
        &server,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // Should receive IPv4 UPDATE
    let update = peer.read_update().await;
    assert!(
        !update.nlri_prefixes().is_empty(),
        "should receive IPv4 route"
    );
}

/// RFC 8326 Section 4.1: eBGP receiver MUST set LOCAL_PREF=0 when GRACEFUL_SHUTDOWN
/// community is present. No configuration required.
#[tokio::test]
async fn test_graceful_session_shutdown_receiver() {
    let (server, mut peer) = setup_server_and_fake_peer().await;
    apply_import_accept_all(&server, &peer.addr).await;

    let next_hop = Ipv4Addr::new(127, 0, 0, 2);

    // Send a route WITH GRACEFUL_SHUTDOWN community
    let nlri_with_gshut = &[24u8, 10, 1, 0]; // 10.1.0.0/24
    let update_gshut = build_ebgp_update_with_communities(
        65002,
        next_hop,
        &[community::GRACEFUL_SHUTDOWN],
        nlri_with_gshut,
    );
    peer.send_raw(&update_gshut).await;

    // Send a route WITHOUT GRACEFUL_SHUTDOWN community
    let nlri_no_gshut = &[24u8, 10, 2, 0]; // 10.2.0.0/24
    let update_no_gshut = build_ebgp_update_with_communities(65002, next_hop, &[], nlri_no_gshut);
    peer.send_raw(&update_no_gshut).await;

    let next_hop_str = "127.0.0.2".to_string();
    poll_rib(&[(
        &server,
        vec![
            expected_route(
                "10.1.0.0/24",
                PathParams {
                    as_path: vec![as_sequence(vec![65002])],
                    next_hop: next_hop_str.clone(),
                    peer_addr: peer.addr.clone(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(0),
                    communities: vec![community::GRACEFUL_SHUTDOWN],
                    ..Default::default()
                },
            ),
            expected_route(
                "10.2.0.0/24",
                PathParams {
                    as_path: vec![as_sequence(vec![65002])],
                    next_hop: next_hop_str,
                    peer_addr: peer.addr.clone(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                },
            ),
        ],
    )])
    .await;
}

/// RFC 8326: graceful_shutdown is per-peer on the sender side.
/// Only the peer with the flag set receives the GRACEFUL_SHUTDOWN community.
/// Other eBGP peers and iBGP peers must NOT receive it.
///
/// Topology:
///   S1 (AS65001) -- eBGP -- S2 (AS65002)  [graceful_shutdown=true]
///   S1 (AS65001) -- eBGP -- S3 (AS65003)  [graceful_shutdown=false]
///   S1 (AS65001) -- iBGP -- S4 (AS65001)  [graceful_shutdown=false]
#[tokio::test]
async fn test_graceful_session_shutdown_initiator() {
    let (server1, [server2, server3, server4]) =
        setup_hub_spoke_servers(65001, [65002, 65003, 65001], PeerConfig::default()).await;
    // RFC 8212: eBGP spokes need accept-all policies
    apply_permit_all_routes(&server1, &server2).await;
    apply_permit_all_routes(&server1, &server3).await;

    server1
        .client
        .set_peer_graceful_shutdown(server2.addr.to_string(), true)
        .await
        .unwrap();

    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    poll_rib(&[
        (
            &server2,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    local_pref: Some(0),
                    communities: vec![community::GRACEFUL_SHUTDOWN],
                    ..PathParams::from_peer(&server1)
                },
            )],
        ),
        (
            &server3,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams::from_peer(&server1),
            )],
        ),
        (
            &server4,
            vec![expected_route(
                "10.0.0.0/24",
                PathParams {
                    next_hop: "192.168.1.1".to_string(),
                    peer_addr: server1.addr.to_string(),
                    origin: Some(Origin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                },
            )],
        ),
    ])
    .await;
}

/// RFC 8326: graceful shutdown can be enabled/disabled at runtime without
/// tearing down the session. All existing routes are re-propagated.
#[tokio::test]
async fn test_dynamic_graceful_shutdown_toggle() {
    let (server1, server2) = setup_two_peered_servers(PeerConfig::default()).await;

    announce_route(
        &server1,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "192.168.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    let route_at = |communities: Vec<u32>, local_pref: u32| {
        expected_route(
            "10.0.0.0/24",
            PathParams {
                local_pref: Some(local_pref),
                communities,
                ..PathParams::from_peer(&server1)
            },
        )
    };

    poll_rib(&[(&server2, vec![route_at(vec![], 100)])]).await;

    server1
        .client
        .set_peer_graceful_shutdown(server2.addr.to_string(), true)
        .await
        .unwrap();
    poll_rib(&[(
        &server2,
        vec![route_at(vec![community::GRACEFUL_SHUTDOWN], 0)],
    )])
    .await;

    server1
        .client
        .set_peer_graceful_shutdown(server2.addr.to_string(), false)
        .await
        .unwrap();
    poll_rib(&[(&server2, vec![route_at(vec![], 100)])]).await;
}

/// RFC 4724: GR restart_time=0 should sweep stale routes immediately.
/// When peer advertises restart_time=0, the GR timer fires instantly and
/// routes are removed without any waiting period.
#[tokio::test]
async fn test_gr_restart_time_zero_sweeps_immediately() {
    let mut peer = FakePeer::new("127.0.0.1:0", 65002).await;
    let peer_port = peer.port();

    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;

    server
        .client
        .add_peer(
            "127.0.0.1".to_string(),
            Some(SessionConfig {
                port: Some(peer_port as u32),
                graceful_restart: Some(GracefulRestartConfig {
                    enabled: Some(true),
                    restart_time_secs: Some(30),
                }),
                idle_hold_time_secs: Some(0),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    peer.accept().await;
    peer.read_open().await;

    // Peer advertises restart_time=0
    peer.send_open_with_gr(65002, Ipv4Addr::new(2, 2, 2, 2), 90, 0, false)
        .await;
    peer.asn = 65002;
    peer.send_keepalive().await;
    peer.read_keepalive().await;
    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    // RFC 8212: eBGP peer needs explicit import policy
    apply_import_accept_all(&server, "127.0.0.1").await;

    // Announce route
    let update = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65002]),
            &attr_next_hop(Ipv4Addr::new(192, 168, 1, 1)),
        ],
        &[24, 10, 0, 0],
        None,
    );
    peer.send_raw(&update).await;

    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .ok()
                .is_some_and(|r| r.len() == 1)
        },
        "route should be in RIB",
    )
    .await;

    // Drop TCP - GR timer should fire immediately (restart_time=0), sweeping routes
    drop(peer.stream.take());
    poll_route_withdrawal(&[&server]).await;
}

/// RFC 5492: a BGP speaker MUST be prepared to receive an OPEN message that contains
/// multiple Capabilities Optional Parameters.
#[tokio::test]
async fn test_split_capabilities_in_open() {
    let server = setup_server_with_passive_peer().await;
    let mut peer = FakePeer::connect(None, &server).await;

    let _server_open = peer.read_open().await;

    // Each capability is a separate entry -> build_raw_open wraps each in its
    // own type-2 Optional Parameter (the legacy split form).
    let mp_ipv4 = vec![1, 4, 0, 1, 0, 1]; // Multiprotocol IPv4 Unicast
    let four_byte_asn = build_capability_4byte_asn(65002);
    let open = build_raw_open(
        65002,
        300,
        u32::from(Ipv4Addr::new(2, 2, 2, 2)),
        RawOpenOptions {
            capabilities: Some(vec![mp_ipv4, four_byte_asn]),
            ..Default::default()
        },
    );
    peer.send_raw(&open).await;
    peer.asn = 65002;

    let _keepalive = peer.read_keepalive().await;
    peer.send_keepalive().await;

    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
}

/// RFC 5492: after receiving NOTIFICATION "Unsupported Optional Parameter"
/// (code 2, subcode 4), retry OPEN without capabilities.
#[tokio::test]
async fn test_retry_open_without_capabilities() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
    let port = peer.port();

    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(port as u32),
                idle_hold_time_secs: Some(0),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Accept first connection, read OPEN (should have capabilities)
    peer.accept().await;
    let first_open = peer.read_open().await;
    assert!(
        first_open.optional_params_len > 0,
        "first OPEN should have capabilities"
    );

    // Send NOTIFICATION: Unsupported Optional Parameter (code 2, subcode 4)
    let notif = build_raw_notification(2, 4, &[], None);
    peer.send_raw(&notif).await;
    drop(peer.stream.take());

    // Accept reconnection, read OPEN (should have no capabilities)
    peer.accept().await;
    let second_open = peer.read_open().await;
    assert_eq!(
        second_open.optional_params_len, 0,
        "second OPEN should have no capabilities after Unsupported Optional Parameter"
    );
}

/// RFC 5492 Section 5: send NOTIFICATION Unsupported Capability (code 2,
/// subcode 7) when peer's multiprotocol capabilities have no overlap with ours.
#[tokio::test]
async fn test_no_common_afi_safi_sends_unsupported_capability() {
    let server = setup_server_with_passive_peer().await;
    let mut peer = FakePeer::connect(None, &server).await;

    let _server_open = peer.read_open().await;

    // Send OPEN with only BGP-LS multiprotocol (AFI=16388 SAFI=71) — no overlap
    // with server's default IPv4/IPv6 Unicast.
    let mp_ls = vec![1, 4, 0x40, 0x04, 0x00, 0x47]; // Multiprotocol AFI=16388 SAFI=71
    let four_byte_asn = build_capability_4byte_asn(65002);
    let open = build_raw_open(
        65002,
        300,
        u32::from(Ipv4Addr::new(2, 2, 2, 2)),
        RawOpenOptions {
            capabilities: Some(vec![mp_ls, four_byte_asn]),
            ..Default::default()
        },
    );
    peer.send_raw(&open).await;

    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::OpenMessageError(OpenMessageError::UnsupportedCapability),
        "should send Unsupported Capability when no common AFI/SAFI"
    );
}

/// RFC 5492 Section 5: after a peer rejects our capabilities, we send a bare
/// OPEN and must not use any capability, even one the peer advertises. With
/// no 4-octet ASN capability on our side, AS_PATH goes out with 2-octet ASNs
/// (RFC 6793 Section 4.2.2).
#[tokio::test]
async fn test_bare_open_ignores_peer_capabilities() {
    let server = setup_server_with_passive_peer().await;

    // Reject our capabilities: Unsupported Optional Parameter
    let mut peer = FakePeer::connect(None, &server).await;
    assert!(!peer.read_open().await.optional_params.is_empty());
    peer.send_raw(&build_raw_notification(2, 4, &[], None))
        .await;
    drop(peer);
    poll_peer_state(&server, BgpState::Idle).await;

    // Next OPEN is bare; the peer still advertises 4-octet ASN
    let mut peer = FakePeer::connect(None, &server).await;
    assert!(peer.read_open().await.optional_params.is_empty());
    let open = build_raw_open(
        65002,
        300,
        u32::from(Ipv4Addr::new(2, 2, 2, 2)),
        RawOpenOptions {
            capabilities: Some(vec![
                build_multiprotocol_capability_ipv4_unicast(),
                build_capability_4byte_asn(65002),
            ]),
            ..Default::default()
        },
    );
    peer.send_raw(&open).await;
    peer.read_keepalive().await;
    peer.send_keepalive().await;
    poll_peer_state(&server, BgpState::Established).await;

    announce_route(
        &server,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "1.1.1.1".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // FakePeer decodes with 2-octet ASNs: a 4-octet AS_PATH fails to parse
    let update = peer.read_update().await;
    let asns: Vec<u32> = update
        .as_path()
        .unwrap()
        .into_iter()
        .flat_map(|segment| segment.asn_list)
        .collect();
    assert_eq!(asns, vec![65001]);
}

/// RFC 4724 Section 4.2: a family negotiated but absent from the peer's GR
/// capability is removed when the session drops; the GR family stays stale.
#[tokio::test]
async fn test_gr_non_gr_family_removed_on_disconnect() {
    let server = start_test_server(test_config(65001, 1)).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                graceful_restart: Some(GracefulRestartConfig {
                    enabled: Some(true),
                    restart_time_secs: Some(60),
                }),
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();

    // Peer negotiates IPv4 + IPv6 unicast but lists only IPv4 in its GR capability
    let mut fake = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv4_unicast(),
            build_multiprotocol_capability_ipv6_unicast(),
            build_gr_capability(60, false),
        ]),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;

    let v4_update = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &fake.as_path(),
            &attr_next_hop(Ipv4Addr::new(127, 0, 0, 2)),
            &attr_local_pref(100),
        ],
        &[24, 10, 0, 0],
        None,
    );
    let mut mp_value = vec![0, 2, 1, 16];
    mp_value.extend_from_slice(
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    mp_value.push(0);
    mp_value.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    let mp_reach = build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        mp_value.len() as u8,
        &mp_value,
    );
    let v6_update = build_raw_update(
        &[],
        &[&attr_origin_igp(), &fake.as_path(), &mp_reach],
        &[],
        None,
    );
    fake.send_raw(&v4_update).await;
    fake.send_raw(&v6_update).await;

    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| {
                    routes.iter().any(|r| route_has_prefix(r, "10.0.0.0/24"))
                        && routes.iter().any(|r| route_has_prefix(r, "2001:db8::/32"))
                })
        },
        "Timeout waiting for both routes to be installed",
    )
    .await;

    drop(fake);

    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| !routes.iter().any(|r| route_has_prefix(r, "2001:db8::/32")))
        },
        "Timeout waiting for the non-GR family route to be removed",
    )
    .await;

    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    assert!(
        routes.iter().any(|r| route_has_prefix(r, "10.0.0.0/24")),
        "GR family route must be retained as stale"
    );
}

/// Routes received just before the session drops must not be installed
/// after the peer reconnects.
#[tokio::test]
async fn test_routes_before_disconnect_not_installed_after_reconnect() {
    let server = start_test_server(test_config(65001, 1)).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    let connect = || {
        FakePeer::connect_and_handshake(
            Some("127.0.0.2"),
            &server,
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            None,
        )
    };
    let mut fake = connect().await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;
    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 0], "10.0.0.0/24").await;

    // UPDATE and NOTIFICATION in one write: the session drops right after
    // the UPDATE is read.
    let update = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(127, 0, 0, 2)),
            &attr_local_pref(100),
        ],
        &[24, 10, 0, 1], // 10.0.1.0/24
        None,
    );
    let cease = build_raw_notification(6, 2, &[], None);
    fake.send_raw(&[update, cease].concat()).await;
    drop(fake);
    poll_peer_not_established(&server, "127.0.0.2").await;

    let _fake = connect().await;
    poll_peer_established(&server, "127.0.0.2").await;

    poll_route_withdrawal(&[&server]).await;
    poll_while(
        || async { !has_route(&server, "10.0.1.0/24").await },
        Duration::from_secs(2),
        "route from the dropped session must not be installed",
    )
    .await;
}
