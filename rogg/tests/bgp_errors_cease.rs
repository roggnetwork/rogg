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

//! Tests for BGP CEASE notifications per RFC 4271 Section 6.7

mod utils;
pub use utils::*;

use rogg::bgp::grpc::proto::{
    remove_route_request, AdminState, BgpState, ListRoutesRequest, MaxPrefixAction,
    MaxPrefixSetting, Peer, RemoveRouteRequest, SessionConfig,
};
use rogg::bgp::metrics;
use rogg::bgp::wire::msg_notification::{BgpError, CeaseSubcode};
use std::net::Ipv4Addr;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

#[tokio::test]
async fn test_max_prefix_limit() {
    // (name, action, allow_automatic_stop, expect_disconnect)
    let test_cases = vec![
        // Terminate with allow_automatic_stop=true: disconnects
        ("terminate", MaxPrefixAction::Terminate as i32, None, true),
        // Discard: stays connected
        ("discard", MaxPrefixAction::Discard as i32, None, false),
        // Terminate with allow_automatic_stop=false: stays connected
        (
            "terminate_no_auto_stop",
            MaxPrefixAction::Terminate as i32,
            Some(false),
            false,
        ),
    ];

    for (name, action, allow_automatic_stop, expect_disconnect) in test_cases {
        // Server1: will inject routes
        let server1 = start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            300,
        ))
        .await;

        // Server2: will receive routes with max_prefix limit
        let server2 = start_test_server(bgp_config(
            65002,
            "127.0.0.2:0",
            Ipv4Addr::new(2, 2, 2, 2),
            300,
        ))
        .await;

        // Server1 adds Server2 (so it accepts the connection)
        server1.add_peer(&server2).await;

        // Server2 connects to Server1 with max_prefix limit of 2
        server2
            .client
            .add_peer(
                "127.0.0.1".to_string(),
                Some(SessionConfig {
                    port: Some(server1.bgp_port as u32),
                    max_prefix: Some(MaxPrefixSetting { limit: 2, action }),
                    allow_automatic_stop,
                    ..Default::default()
                }),
            )
            .await
            .expect("Failed to add peer");

        // RFC 8212: eBGP peers need explicit accept-all policies
        apply_permit_all_routes(&server1, &server2).await;

        // Wait for peering to establish
        poll_until(
            || async { verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await },
            "Timeout waiting for peering",
        )
        .await;

        // Server1 adds 3 routes (exceeds limit of 2)
        for i in 0..3 {
            announce_route(
                &server1,
                RouteParams::Ip(Box::new(IpRouteParams {
                    prefix: format!("10.{}.0.0/24", i),
                    next_hop: "1.1.1.1".to_string(),
                    ..Default::default()
                })),
            )
            .await;
        }

        if expect_disconnect {
            // Terminate: session should be closed (CEASE sent), configured peer stays in Idle
            // AdminState is set to PrefixLimitReached which maps to admin_down=true
            poll_until(
                || async {
                    verify_peers(
                        &server2,
                        vec![Peer {
                            name: server1.address.to_string(),
                            address: server1.address.to_string(),
                            asn: 0, // Cleared on disconnect
                            state: BgpState::Idle.into(),
                            admin_state: AdminState::PrefixLimitExceeded.into(),
                            import_policies: vec![],
                            export_policies: vec![],
                            session_config: None,
                            established_at_ms: None,
                        }],
                    )
                    .await
                },
                &format!("Test case {}: timeout waiting for peer to go Idle", name),
            )
            .await;

            // Back under the limit, EnablePeer brings the session up again
            server1
                .client
                .remove_route(RemoveRouteRequest {
                    key: Some(remove_route_request::Key::Prefix("10.2.0.0/24".to_string())),
                })
                .await
                .expect("Failed to remove route");
            server2
                .client
                .enable_peer(server1.address.to_string())
                .await
                .expect("Failed to enable peer");
            poll_until(
                || async {
                    verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await
                },
                &format!("Test case {}: timeout waiting for re-establishment", name),
            )
            .await;
        } else {
            // Discard: peer stays connected, routes are limited
            tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

            assert!(
                verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await,
                "Test case {}: peer should remain established",
                name
            );

            // Verify no CEASE notification was sent
            poll_peer_stats(
                &server2,
                &server1.address.to_string(),
                ExpectedStats {
                    notification_sent: Some(0),
                    ..Default::default()
                },
            )
            .await;

            let routes = server2
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .expect("Failed to get routes");
            assert!(
                routes.len() <= 2,
                "Test case {}: should have at most 2 routes, got {}",
                name,
                routes.len()
            );
        }
    }
}

/// Over the limit, only new prefixes are discarded: updates to accepted
/// prefixes and withdrawals still apply, and discarded prefixes don't count.
#[tokio::test]
async fn test_max_prefix_over_limit_keeps_accepted_prefixes() {
    // (name, action, allow_automatic_stop)
    let test_cases = vec![
        ("discard", MaxPrefixAction::Discard, None),
        (
            "terminate_no_auto_stop",
            MaxPrefixAction::Terminate,
            Some(false),
        ),
    ];

    for (name, action, allow_automatic_stop) in test_cases {
        let server1 = start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            300,
        ))
        .await;
        let server2 = start_test_server(bgp_config(
            65002,
            "127.0.0.2:0",
            Ipv4Addr::new(2, 2, 2, 2),
            300,
        ))
        .await;

        server1.add_peer(&server2).await;
        server2
            .client
            .add_peer(
                "127.0.0.1".to_string(),
                Some(SessionConfig {
                    port: Some(server1.bgp_port as u32),
                    max_prefix: Some(MaxPrefixSetting {
                        limit: 2,
                        action: action as i32,
                    }),
                    allow_automatic_stop,
                    ..Default::default()
                }),
            )
            .await
            .expect("Failed to add peer");
        apply_permit_all_routes(&server1, &server2).await;
        poll_until(
            || async { verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await },
            "Timeout waiting for peering",
        )
        .await;

        // 10.0 and 10.1 fit, 10.2 and 10.3 are over the limit, then 10.1 is
        // re-announced with a new MED.
        let steps = [
            ("10.0.0.0/24", None),
            ("10.1.0.0/24", None),
            ("10.2.0.0/24", None),
            ("10.3.0.0/24", None),
            ("10.1.0.0/24", Some(50)),
        ];
        for (count, (prefix, med)) in steps.iter().enumerate() {
            announce_route(
                &server1,
                RouteParams::Ip(Box::new(IpRouteParams {
                    prefix: prefix.to_string(),
                    next_hop: "1.1.1.1".to_string(),
                    med: *med,
                    ..Default::default()
                })),
            )
            .await;
            poll_peer_stats(
                &server2,
                &server1.address.to_string(),
                ExpectedStats {
                    min_update_received: Some(count as u64 + 1),
                    ..Default::default()
                },
            )
            .await;
        }
        // Exact RIB: 10.2 and 10.3 were discarded, 10.1 has the new MED
        poll_rib(&[(
            &server2,
            vec![
                expected_route("10.0.0.0/24", PathParams::from_peer(&server1)),
                expected_route(
                    "10.1.0.0/24",
                    PathParams {
                        med: Some(50),
                        ..PathParams::from_peer(&server1)
                    },
                ),
            ],
        )])
        .await;

        // The withdrawal applies and frees room for a new prefix
        server1
            .client
            .remove_route(RemoveRouteRequest {
                key: Some(remove_route_request::Key::Prefix("10.0.0.0/24".to_string())),
            })
            .await
            .expect("Failed to remove route");
        poll_rib(&[(
            &server2,
            vec![expected_route(
                "10.1.0.0/24",
                PathParams {
                    med: Some(50),
                    ..PathParams::from_peer(&server1)
                },
            )],
        )])
        .await;

        announce_route(
            &server1,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.4.0.0/24".to_string(),
                next_hop: "1.1.1.1".to_string(),
                ..Default::default()
            })),
        )
        .await;
        poll_rib(&[(
            &server2,
            vec![
                expected_route(
                    "10.1.0.0/24",
                    PathParams {
                        med: Some(50),
                        ..PathParams::from_peer(&server1)
                    },
                ),
                expected_route("10.4.0.0/24", PathParams::from_peer(&server1)),
            ],
        )])
        .await;
        assert!(
            verify_peers(&server2, vec![server1.to_peer(BgpState::Established)]).await,
            "Test case {}: peer should remain established",
            name
        );
    }
}

/// Routes we treat as withdraw don't count toward max-prefix.
#[tokio::test]
async fn test_max_prefix_ignores_withdrawn_routes() {
    let server = start_test_server(test_config(65001, 1)).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                passive_mode: Some(true),
                max_prefix: Some(MaxPrefixSetting {
                    limit: 2,
                    action: MaxPrefixAction::Terminate as i32,
                }),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    apply_permit_all(&server, "127.0.0.2").await;
    let mut peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![build_capability_4byte_asn(65002)]),
    )
    .await;

    // 3 prefixes with our AS in the AS_PATH, then 2 valid ones
    let next_hop = attr_next_hop(Ipv4Addr::new(127, 0, 0, 2));
    for (as_path, nlri) in [
        (
            vec![65002, 65001],
            vec![24, 10, 9, 1, 24, 10, 9, 2, 24, 10, 9, 3],
        ),
        (vec![65002], vec![24, 10, 0, 1, 24, 10, 0, 2]),
    ] {
        let attrs = [
            attr_origin_igp(),
            attr_as_path_4byte(as_path),
            next_hop.clone(),
        ];
        let attrs: Vec<&[u8]> = attrs.iter().map(|attr| attr.as_slice()).collect();
        peer.send_raw(&build_raw_update(&[], &attrs, &nlri, None))
            .await;
    }

    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| routes.len() == 2)
        },
        "Timeout waiting for the 2 valid routes",
    )
    .await;
}

/// RemovePeer sends Cease/PeerDeconfigured and closes the connection. During
/// DelayOpen (Connect/Active) Cease is only sent with SendNOTIFICATIONwithoutOPEN
/// (RFC 4271 Section 8.2.2).
#[tokio::test]
async fn test_remove_peer_sends_cease_notification() {
    // (name, passive, delay_open, send_notif_without_open, expect_cease)
    let test_cases = [
        ("established", true, false, false, true),
        ("connect_delay_open", false, true, false, false),
        ("active_delay_open", true, true, false, false),
        ("connect_delay_open_send_notif", false, true, true, true),
        ("active_delay_open_send_notif", true, true, true, true),
    ];

    for (name, passive, delay_open, send_notif, expect_cease) in test_cases {
        let server = start_test_server(bgp_config(
            65001,
            "127.0.0.1:0",
            Ipv4Addr::new(1, 1, 1, 1),
            300,
        ))
        .await;

        let mut session = SessionConfig {
            passive_mode: Some(passive),
            delay_open_time_secs: delay_open.then_some(60),
            send_notification_without_open: Some(send_notif),
            ..Default::default()
        };
        let mut peer = if passive {
            server
                .client
                .add_peer("127.0.0.1".to_string(), Some(session))
                .await
                .unwrap();
            FakePeer::connect(None, &server).await
        } else {
            let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
            session.port = Some(peer.port() as u32);
            server
                .client
                .add_peer("127.0.0.2".to_string(), Some(session))
                .await
                .unwrap();
            peer.accept().await;
            peer
        };

        // The TCP handshake alone doesn't mean the peer task holds the
        // connection: wait for it, or RemovePeer may come first.
        let direction = if passive { "Accepted" } else { "Dialed" };
        assert_metric(
            &server,
            metrics::TCP_CONNECTION_COUNT,
            &[
                ("Peer", &peer.address.to_string()),
                ("Direction", direction),
            ],
            &[],
        )
        .await;

        if !delay_open {
            peer.handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 300)
                .await;
            peer.handshake_keepalive().await;
            poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;
        }

        server
            .client
            .remove_peer(peer.address.to_string())
            .await
            .unwrap();

        if expect_cease {
            let notif = peer.read_notification().await;
            assert_eq!(
                notif.error(),
                &BgpError::Cease(CeaseSubcode::PeerDeconfigured),
                "{name}"
            );
        }

        let mut buf = [0u8; 64];
        let stream = peer.stream.as_mut().unwrap();
        let read = timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
        assert!(
            matches!(read, Ok(Ok(0))),
            "{name}: connection not closed: {read:?}"
        );
    }
}

#[tokio::test]
async fn test_disable_peer_sends_admin_shutdown() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        300,
    ))
    .await;

    // Add passive peer so FakePeer connection is accepted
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

    let mut peer = FakePeer::connect(None, &server).await;
    peer.handshake_open(65002, Ipv4Addr::new(2, 2, 2, 2), 300)
        .await;
    peer.handshake_keepalive().await;

    poll_peers(&server, vec![peer.to_peer(BgpState::Established)]).await;

    server
        .client
        .disable_peer(peer.address.to_string())
        .await
        .expect("Failed to disable peer");

    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::Cease(CeaseSubcode::AdministrativeShutdown)
    );
}
