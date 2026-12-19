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

//! Tests for BGP UPDATE message error handling per RFC 7606 and RFC 4271 Section 6.3

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::{
    route, BgpState, ListRoutesRequest, Origin as ProtoOrigin, SessionConfig,
};
use ggrt::bgp::wire::msg::MessageType;
use ggrt::bgp::wire::msg::BGP_MARKER;
use ggrt::bgp::wire::msg_notification::{BgpError, MessageHeaderError, UpdateMessageError};
use ggrt::bgp::wire::msg_update::{attr_flags, attr_type_code, Origin};
use ggrt::conf::bgp::{Afi, Safi};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// RFC 7606: missing well-known mandatory attribute -> treat-as-withdraw (session stays up)
#[tokio::test]
async fn test_update_missing_well_known_attribute() {
    let test_cases = vec![
        (
            "origin",
            vec![
                attr_as_path_empty(),
                attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
            ],
        ),
        (
            "as_path",
            vec![attr_origin_igp(), attr_next_hop(Ipv4Addr::new(10, 0, 0, 1))],
        ),
        ("next_hop", vec![attr_origin_igp(), attr_as_path_empty()]),
        // RFC 4760 Section 3: MP_REACH_NLRI's next hop is not a NEXT_HOP for
        // the classic NLRI, so the UPDATE is still missing one.
        (
            "next_hop with mp_reach",
            vec![
                attr_origin_igp(),
                attr_as_path_empty(),
                attr_mp_reach(1, &[10, 0, 0, 1], &[24, 10, 11, 13]),
            ],
        ),
    ];

    for (name, attrs) in test_cases {
        let (server, mut peer) = setup_server_and_fake_peer().await;

        let nlri = &[24, 10, 11, 12]; // 10.11.12.0/24
        let msg = build_raw_update(
            &[],
            &attrs.iter().map(|a| a.as_slice()).collect::<Vec<_>>(),
            nlri,
            None,
        );

        peer.send_raw(&msg).await;

        // RFC 7606: treat-as-withdraw, session stays up
        poll_peer_stats(
            &server,
            &peer.addr,
            ExpectedStats {
                update_received: Some(1),
                ..Default::default()
            },
        )
        .await;

        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "Test case: {} - peer should stay established (treat-as-withdraw)",
            name
        );

        // Route should NOT be installed
        let routes = server
            .client
            .list_routes(ListRoutesRequest::default())
            .await
            .expect("get routes");
        assert!(
            routes.is_empty(),
            "Test case: {} - route should be withdrawn",
            name
        );
    }
}

#[tokio::test]
async fn test_update_malformed_attribute_list() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // Withdrawn route: 10.11.12.0/24 (prefix length byte followed by prefix bytes)
    let withdrawn_data = &[24, 10, 11, 12];

    // Build UPDATE claiming 100 bytes of attributes but provide none
    // Withdrawn Routes Length (4) + Total Attribute Length (100) + 4 exceeds actual message length
    let msg = build_raw_update(withdrawn_data, &[], &[], Some(100));

    peer.send_raw(&msg).await;

    // This is a framing error -> still session reset
    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList)
    );
    assert_eq!(notif.data(), &[] as &[u8]);

    let peer_ip = peer.addr.clone();
    // UpdateMessageError = code 3, MalformedAttributeList = subcode 1
    assert_metric(
        &server,
        "NotificationSentCount",
        &[("Peer", &peer_ip), ("Code", "3")],
        &[("Subcode", "1")],
    )
    .await;
    assert_metric(
        &server,
        "SessionDownCount",
        &[("Peer", &peer_ip)],
        &[("Reason", "local-notification")],
    )
    .await;
}

/// RFC 7606: ORIGIN flag errors -> treat-as-withdraw (session stays up)
#[tokio::test]
async fn test_update_attribute_flags_error_origin() {
    let test_cases = vec![
        (
            "optional_transitive",
            attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        ),
        (
            "transitive_partial",
            attr_flags::TRANSITIVE | attr_flags::PARTIAL,
        ),
    ];

    for (name, wrong_flags) in test_cases {
        let (server, mut peer) = setup_server_and_fake_peer().await;

        let malformed_attr =
            build_attr_bytes(wrong_flags, attr_type_code::ORIGIN, 1, &[Origin::IGP as u8]);
        let nlri = &[24, 10, 11, 12];
        let msg = build_raw_update(
            &[],
            &[
                &malformed_attr,
                &attr_as_path_empty(),
                &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
            ],
            nlri,
            None,
        );

        peer.send_raw(&msg).await;

        // RFC 7606: treat-as-withdraw, session stays up
        poll_peer_stats(
            &server,
            &peer.addr,
            ExpectedStats {
                update_received: Some(1),
                ..Default::default()
            },
        )
        .await;

        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "Test case: {} - peer should stay established",
            name
        );

        let routes = server
            .client
            .list_routes(ListRoutesRequest::default())
            .await
            .expect("get routes");
        assert!(
            routes.is_empty(),
            "Test case: {} - route should be withdrawn",
            name
        );
    }
}

/// RFC 7606 Section 7.4: MED flag errors -> treat-as-withdraw (session stays up, route withdrawn)
#[tokio::test]
async fn test_update_attribute_flags_error_med_missing_optional_bit() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // Build MED attribute with WRONG flags (missing OPTIONAL bit)
    let wrong_flags = attr_flags::TRANSITIVE; // Should have OPTIONAL too
    let malformed_attr = build_attr_bytes(
        wrong_flags,
        attr_type_code::MULTI_EXIT_DISC,
        4,
        &[0, 0, 0, 100],
    );
    let nlri = &[24, 10, 11, 12];
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
            &malformed_attr,
        ],
        nlri,
        None,
    );

    peer.send_raw(&msg).await;

    // RFC 7606 Section 7.4: treat-as-withdraw for MED, session stays up
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "Peer should stay established (treat-as-withdraw for MED)"
    );

    // Route should NOT be installed (treat-as-withdraw)
    poll_while(
        || async {
            let routes = server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap_or_default();
            routes.iter().all(|r| !route_has_prefix(r, "10.11.12.0/24"))
        },
        Duration::from_secs(1),
        "route 10.11.12.0/24 should not be installed",
    )
    .await;
}

/// RFC 7606 Section 5.2: attribute length errors with no NLRI/withdrawn
/// escalate to session reset (no routes to withdraw)
#[tokio::test]
async fn test_update_attribute_length_error_no_nlri() {
    // Only attributes whose error action is treat-as-withdraw escalate via
    // Section 5.2 when there are no NLRI. LOCAL_PREF is excluded because
    // on eBGP sessions (setup_server_and_fake_peer) it's attribute-discard
    // per RFC 7606 Section 7.5.
    let test_cases = vec![
        (
            "origin_wrong_length",
            build_attr_bytes(
                attr_flags::TRANSITIVE,
                attr_type_code::ORIGIN,
                2,
                &[Origin::IGP as u8],
            ),
        ),
        (
            "next_hop_wrong_length",
            build_attr_bytes(
                attr_flags::TRANSITIVE,
                attr_type_code::NEXT_HOP,
                5,
                &[10, 0, 0, 1, 0],
            ),
        ),
    ];

    for (name, malformed_attr) in test_cases {
        let (_server, mut peer) = setup_server_and_fake_peer().await;

        // No NLRI -> Section 5.2 escalation -> session reset
        let msg = build_raw_update(&[], &[&malformed_attr], &[], None);
        peer.send_raw(&msg).await;

        let notif = peer.read_notification().await;
        assert_eq!(
            notif.error(),
            &BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
            "Test case: {}",
            name
        );
    }
}

/// RFC 7606 Section 5.2: UPDATE with withdrawn routes + malformed attr + no reachable NLRI
/// must escalate to session reset even though withdrawn routes exist.
#[tokio::test]
async fn test_update_section_5_2_no_reachable_nlri_escalation() {
    let (_server, mut peer) = setup_server_and_fake_peer().await;

    // Malformed ORIGIN (length=2 instead of 1) -> normally treat-as-withdraw
    let malformed_origin =
        build_attr_bytes(attr_flags::TRANSITIVE, attr_type_code::ORIGIN, 2, &[0, 0]);

    // UPDATE has withdrawn routes but NO reachable NLRI
    let withdrawn = &[24, 10, 11, 12]; // 10.11.12.0/24
    let msg = build_raw_update(withdrawn, &[&malformed_origin], &[], None);
    peer.send_raw(&msg).await;

    // Section 5.2: path attributes present (not just MP_UNREACH_NLRI),
    // no reachable NLRI, error is not attribute-discard -> session reset
    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
    );
}

/// RFC 7606: attribute length error with NLRI -> treat-as-withdraw (session stays up)
#[tokio::test]
async fn test_update_attribute_length_error_with_nlri() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // NEXT_HOP with wrong length (5 instead of 4) - but correctly sized in the wire buffer
    let malformed_attr = build_attr_bytes(
        attr_flags::TRANSITIVE,
        attr_type_code::NEXT_HOP,
        5,
        &[10, 0, 0, 1, 0],
    );

    let nlri = &[24, 10, 11, 12];
    // Send only the malformed attr (other missing attrs also trigger treat-as-withdraw)
    let msg = build_raw_update(&[], &[&malformed_attr], nlri, None);
    peer.send_raw(&msg).await;

    // RFC 7606: treat-as-withdraw, session stays up
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "Peer should stay established (treat-as-withdraw)",
    );

    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .expect("get routes");
    assert!(routes.is_empty(), "Route should be withdrawn");
}

/// Unrecognized well-known attribute still causes session reset
#[tokio::test]
async fn test_update_unrecognized_well_known_attribute() {
    let (_server, mut peer) = setup_server_and_fake_peer().await;

    // Unrecognized well-known attribute (OPTIONAL=0, unassigned type code)
    let unrecognized_attr = build_attr_bytes(attr_flags::TRANSITIVE, 200, 2, &[0xaa, 0xbb]);
    let msg = build_raw_update(&[], &[&unrecognized_attr], &[], None);

    peer.send_raw(&msg).await;

    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::UpdateMessageError(UpdateMessageError::UnrecognizedWellKnownAttribute)
    );
    assert_eq!(notif.data(), &[attr_flags::TRANSITIVE, 200, 2, 0xaa, 0xbb]);
}

/// RFC 7606: invalid ORIGIN value -> treat-as-withdraw (session stays up)
#[tokio::test]
async fn test_update_invalid_origin_attribute() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    let invalid_origin_attr =
        build_attr_bytes(attr_flags::TRANSITIVE, attr_type_code::ORIGIN, 1, &[3]); // 3 is invalid

    let nlri = &[24, 10, 11, 12];
    let msg = build_raw_update(
        &[],
        &[
            &invalid_origin_attr,
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        nlri,
        None,
    );

    peer.send_raw(&msg).await;

    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "Peer should stay established (treat-as-withdraw for invalid ORIGIN)"
    );

    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .expect("get routes");
    assert!(routes.is_empty(), "Route should be withdrawn");
}

/// RFC 7606: invalid NEXT_HOP -> treat-as-withdraw (session stays up). Same
/// for an MP_REACH_NLRI next hop (RFC 4760 Section 3).
#[tokio::test]
async fn test_update_invalid_next_hop_attribute() {
    let next_hop = |ip_bytes: &[u8]| {
        build_attr_bytes(
            attr_flags::TRANSITIVE,
            attr_type_code::NEXT_HOP,
            4,
            ip_bytes,
        )
    };
    let mp_reach_v6 = |addrs: &[&str]| {
        let next_hop: Vec<u8> = addrs
            .iter()
            .flat_map(|addr| addr.parse::<Ipv6Addr>().unwrap().octets())
            .collect();
        attr_mp_reach(2, &next_hop, &[48, 0x20, 0x01, 0x0d, 0xb8, 0, 0x71])
    };
    let classic_nlri: &[u8] = &[24, 10, 11, 12];
    // (name, next hop attribute, classic NLRI)
    let test_cases = vec![
        ("0.0.0.0", next_hop(&[0, 0, 0, 0]), classic_nlri),
        (
            "255.255.255.255",
            next_hop(&[0xff, 0xff, 0xff, 0xff]),
            classic_nlri,
        ),
        ("224.0.0.1", next_hop(&[0xe0, 0, 0, 1]), classic_nlri),
        (
            "mp 0.0.0.0",
            attr_mp_reach(1, &[0, 0, 0, 0], &[24, 10, 60, 3]),
            &[],
        ),
        ("mp ::", mp_reach_v6(&["::"]), &[]),
        ("mp ff02::5", mp_reach_v6(&["ff02::5"]), &[]),
        (
            "mp ff02::5 + fe80::1",
            mp_reach_v6(&["ff02::5", "fe80::1"]),
            &[],
        ),
        (
            "mp :: + 2001:db8::2",
            mp_reach_v6(&["::", "2001:db8::2"]),
            &[],
        ),
    ];

    for (name, next_hop_attr, nlri) in test_cases {
        let (server, mut peer) = setup_dual_stack_fake_peer().await;
        let msg = build_raw_update(
            &[],
            &[&attr_origin_igp(), &attr_as_path_empty(), &next_hop_attr],
            nlri,
            None,
        );
        peer.send_raw(&msg).await;

        poll_peer_stats(
            &server,
            &peer.addr,
            ExpectedStats {
                update_received: Some(1),
                ..Default::default()
            },
        )
        .await;

        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "{name}: peer should stay established (treat-as-withdraw)"
        );
        let routes = server
            .client
            .list_routes(ListRoutesRequest::default())
            .await
            .expect("get routes");
        assert!(routes.is_empty(), "{name}: route should be withdrawn");
    }
}

// RFC 4271 5.1.3 NEXT_HOP semantic validation tests

#[tokio::test]
async fn test_next_hop_is_local_addr_rejected() {
    // Server bound to 127.0.0.1, FakePeer sends UPDATE with NEXT_HOP = 127.0.0.1
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // Send UPDATE with NEXT_HOP = server's local address (127.0.0.1)
    let nlri = &[24, 10, 11, 12]; // 10.11.12.0/24
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(127, 0, 0, 1)), // Server's local addr
        ],
        nlri,
        None,
    );
    peer.send_raw(&msg).await;

    // Give server time to process
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    // Route should NOT be installed (NEXT_HOP = local address)
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .expect("Failed to get routes");
    assert!(
        routes.is_empty(),
        "Route should be rejected when NEXT_HOP is local address"
    );
}

/// RFC 7606: malformed AS_PATH (parse errors) -> treat-as-withdraw (session stays up)
#[tokio::test]
async fn test_update_malformed_as_path() {
    let test_cases = vec![
        (
            "invalid_segment_type",
            build_attr_bytes(
                attr_flags::TRANSITIVE,
                attr_type_code::AS_PATH,
                4,
                &[0x00, 0x01, 0x00, 0x0a], // segment_type=0 (invalid), len=1, ASN=10
            ),
        ),
        (
            "truncated_asn_data",
            build_attr_bytes(
                attr_flags::TRANSITIVE,
                attr_type_code::AS_PATH,
                4,
                &[0x02, 0x02, 0x00, 0x0a], // AS_SEQUENCE, claims 2 ASNs but only 1 provided
            ),
        ),
    ];

    for (name, malformed_as_path) in test_cases {
        let (server, mut peer) = setup_server_and_fake_peer().await;

        let nlri = &[24, 10, 11, 12];
        let msg = build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &malformed_as_path,
                &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
            ],
            nlri,
            None,
        );

        peer.send_raw(&msg).await;

        poll_peer_stats(
            &server,
            &peer.addr,
            ExpectedStats {
                update_received: Some(1),
                ..Default::default()
            },
        )
        .await;

        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "Test case: {} - peer should stay established (treat-as-withdraw)",
            name
        );

        let routes = server
            .client
            .list_routes(ListRoutesRequest::default())
            .await
            .expect("get routes");
        assert!(
            routes.is_empty(),
            "Test case: {} - route should be withdrawn",
            name
        );
    }
}

/// RFC 4271 Section 6.3, RFC 7606 Section 7.2: eBGP first-AS mismatch ->
/// treat-as-withdraw (session stays up). AS_TRANS is never the peer's AS, and
/// an empty AS_PATH has no first AS.
#[tokio::test]
async fn test_update_as_path_first_as_mismatch() {
    // OLD peer (2-byte), AS_PATH [65002, 23456] + AS4_PATH [4200000001]
    let as4_path = build_attr_bytes(
        attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        attr_type_code::AS4_PATH,
        6,
        &[0x02, 0x01, 0xfa, 0x56, 0xea, 0x01],
    );
    // (name, 4-byte peer, AS_PATH, extra attrs, installed)
    let test_cases = vec![
        (
            "old_mismatch",
            false,
            attr_as_path_2byte(vec![65027, 65028]),
            vec![],
            false,
        ),
        (
            "old_as_trans_first",
            false,
            attr_as_path_2byte(vec![23456, 65027]),
            vec![],
            false,
        ),
        (
            "old_as4_path_merged",
            false,
            attr_as_path_2byte(vec![65002, 23456]),
            vec![as4_path],
            true,
        ),
        (
            "new_mismatch",
            true,
            attr_as_path_4byte(vec![65027]),
            vec![],
            false,
        ),
        (
            "new_as_trans_first",
            true,
            attr_as_path_4byte(vec![23456, 65027]),
            vec![],
            false,
        ),
        (
            "new_as_trans_only",
            true,
            attr_as_path_4byte(vec![23456]),
            vec![],
            false,
        ),
        (
            "new_as_trans_then_peer",
            true,
            attr_as_path_4byte(vec![23456, 65002, 65027]),
            vec![],
            false,
        ),
        ("old_empty", false, attr_as_path_empty(), vec![], false),
        ("new_empty", true, attr_as_path_empty(), vec![], false),
        (
            "new_match",
            true,
            attr_as_path_4byte(vec![65002, 65027]),
            vec![],
            true,
        ),
    ];

    for (name, four_byte, as_path, extra_attrs, installed) in test_cases {
        let server = setup_server_with_passive_peer().await;
        let capabilities = four_byte.then(|| vec![build_capability_4byte_asn(65002)]);
        let mut peer = FakePeer::connect_and_handshake(
            None,
            &server,
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            capabilities,
        )
        .await;

        let origin = attr_origin_igp();
        let next_hop = attr_next_hop(Ipv4Addr::new(10, 0, 0, 1));
        let mut attrs: Vec<&[u8]> = vec![&origin, &as_path, &next_hop];
        attrs.extend(extra_attrs.iter().map(|attr| attr.as_slice()));
        peer.send_raw(&build_raw_update(&[], &attrs, &[24, 10, 11, 12], None))
            .await;

        // A valid route after it, so the first UPDATE has been processed once
        // this one shows up.
        let good_as_path = if four_byte {
            attr_as_path_4byte(vec![65002])
        } else {
            attr_as_path_2byte(vec![65002])
        };
        let good = build_raw_update(
            &[],
            &[&origin, &good_as_path, &next_hop],
            &[24, 10, 11, 13],
            None,
        );
        peer.send_raw(&good).await;

        poll_until(
            || async {
                server
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                    .is_ok_and(|routes| routes.iter().any(|r| route_has_prefix(r, "10.11.13.0/24")))
            },
            name,
        )
        .await;

        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "Test case: {} - peer should stay established (treat-as-withdraw)",
            name
        );

        let routes = server
            .client
            .list_routes(ListRoutesRequest::default())
            .await
            .expect("get routes");
        assert_eq!(
            routes.iter().any(|r| route_has_prefix(r, "10.11.12.0/24")),
            installed,
            "Test case: {}",
            name
        );
    }
}

/// RFC 7606: optional attribute errors -> attribute-discard (session stays up, route installed)
#[tokio::test]
async fn test_update_optional_attribute_error() {
    // MED is now treat-as-withdraw (RFC 7606 Section 7.4), so only
    // AGGREGATOR remains as a true attribute-discard case here.
    let (server, mut peer) = setup_server_and_fake_peer().await;
    apply_import_accept_all(&server, &peer.addr).await;

    let invalid_attr = build_attr_bytes(
        attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        attr_type_code::AGGREGATOR,
        4,
        &[0x00, 0x01, 0x01, 0x01],
    );
    let nlri = &[24, 10, 11, 12];
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65002]),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
            &invalid_attr,
        ],
        nlri,
        None,
    );

    peer.send_raw(&msg).await;

    // RFC 7606 Section 7.7: attribute-discard for AGGREGATOR, route installed
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "Peer should stay established (attribute-discard for AGGREGATOR)"
    );

    // Route should be installed (bad optional attr discarded, rest valid)
    poll_until(
        || async {
            let routes = server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap_or_default();
            routes.iter().any(|r| route_has_prefix(r, "10.11.12.0/24"))
        },
        "route 10.11.12.0/24 should be installed",
    )
    .await;
}

/// RFC 7606: duplicate non-MP attributes are silently discarded (keep first)
#[tokio::test]
async fn test_update_duplicate_attribute() {
    let (server, mut peer) = setup_server_and_fake_peer().await;
    apply_import_accept_all(&server, &peer.addr).await;

    // Send UPDATE with two ORIGIN attributes (duplicate) - silently keep first
    let nlri = &[24, 10, 11, 12];
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65002]),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        nlri,
        None,
    );

    peer.send_raw(&msg).await;

    // RFC 7606: duplicate non-MP attrs silently discarded, session stays up
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "Peer should stay established (duplicate attr discarded)"
    );

    // Route should be installed successfully
    poll_until(
        || async {
            let routes = server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap_or_default();
            routes.iter().any(|r| route_has_prefix(r, "10.11.12.0/24"))
        },
        "route 10.11.12.0/24 should be installed",
    )
    .await;
}

#[tokio::test]
async fn test_update_no_nlri_valid() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // UPDATE with valid attributes but no NLRI
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        &[], // No NLRI
        None,
    );

    peer.send_raw(&msg).await;

    // Wait for UPDATE to be received
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    // Peer should still be established (no NOTIFICATION sent)
    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "Peer should remain established after valid UPDATE with no NLRI"
    );
}

#[tokio::test]
async fn test_update_multicast_nlri_ignored() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // Send UPDATE with multicast NLRI (224.0.0.0/24)
    let multicast_nlri = &[24, 224, 0, 0];
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        multicast_nlri,
        None,
    );

    peer.send_raw(&msg).await;

    // Wait for UPDATE to be received
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    // Multicast prefix should be silently ignored, not installed
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .expect("Failed to get routes");
    assert!(routes.is_empty(), "Multicast NLRI should be ignored");
}

/// RFC 7606: eBGP peers should have LOCAL_PREF silently stripped by parser
#[tokio::test]
async fn test_update_ebgp_local_pref_stripped() {
    // setup_server_and_fake_peer: server=AS65001, peer=AS65002 -> eBGP
    let (server, mut peer) = setup_server_and_fake_peer().await;
    apply_import_accept_all(&server, &peer.addr).await;

    // Send UPDATE with LOCAL_PREF=200 (should be stripped for eBGP)
    let nlri = &[24, 10, 11, 12]; // 10.11.12.0/24
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65002]),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
            &attr_local_pref(200),
        ],
        nlri,
        None,
    );

    peer.send_raw(&msg).await;

    // Route should be installed (LOCAL_PREF silently stripped, not an error)
    poll_until(
        || async {
            let routes = server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap_or_default();
            routes
                .iter()
                .any(|route| route_has_prefix(route, "10.11.12.0/24"))
        },
        "route 10.11.12.0/24 should be installed",
    )
    .await;

    // Verify LOCAL_PREF was stripped -> defaults to 100 in Loc-RIB
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .expect("get routes");
    let route = routes
        .iter()
        .find(|route| route_has_prefix(route, "10.11.12.0/24"))
        .expect("route should exist");
    let path = &route.paths[0];
    assert_eq!(
        path.local_pref,
        Some(100),
        "LOCAL_PREF should be stripped from eBGP and default to 100 (got {:?})",
        path.local_pref
    );
}

/// RFC 7606: when multiple attribute errors occur, the strongest strategy wins
/// TreatAsWithdraw > AttributeDiscard
#[tokio::test]
async fn test_update_multiple_errors_strongest_wins() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // Invalid ORIGIN value -> TreatAsWithdraw
    let invalid_origin = build_attr_bytes(attr_flags::TRANSITIVE, attr_type_code::ORIGIN, 1, &[3]);
    // Invalid MED length (3 instead of 4) -> AttributeDiscard
    let invalid_med = build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MULTI_EXIT_DISC,
        3,
        &[0, 0, 1],
    );

    let nlri = &[24, 10, 11, 12]; // 10.11.12.0/24
    let msg = build_raw_update(
        &[],
        &[
            &invalid_origin,
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
            &invalid_med,
        ],
        nlri,
        None,
    );

    peer.send_raw(&msg).await;

    // TreatAsWithdraw wins over AttributeDiscard -> session stays up, route withdrawn
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "Peer should stay established (treat-as-withdraw, not session reset)"
    );

    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .expect("get routes");
    assert!(
        routes.is_empty(),
        "Route should be withdrawn (treat-as-withdraw wins)"
    );
}

/// RFC 7606 Section 3(g): duplicate MP attributes -> session reset
#[tokio::test]
async fn test_update_duplicate_mp_attributes() {
    let prefix = nlri("10.11.12.0/24", None);
    let reach = mp_reach(Afi::Ipv4, Safi::Unicast, &prefix);
    let unreach = mp_unreach(Afi::Ipv4, Safi::Unicast, &prefix);
    // IPv4 Multicast isn't negotiated, so it's discarded but still counted
    let unreach_multicast = mp_unreach(Afi::Ipv4, Safi::Multicast, &[]);

    // (name, first, second)
    let test_cases: Vec<(&str, &[u8], &[u8])> = vec![
        ("duplicate_mp_reach", &reach, &reach),
        ("duplicate_mp_unreach", &unreach, &unreach),
        (
            "duplicate_mp_unreach_unnegotiated",
            &unreach_multicast,
            &unreach_multicast,
        ),
        ("unnegotiated_then_negotiated", &unreach_multicast, &unreach),
    ];

    for (name, first, second) in test_cases {
        let (_server, mut peer) = setup_server_and_fake_peer().await;

        let msg = build_raw_update(
            &[],
            &[&attr_origin_igp(), &attr_as_path_empty(), first, second],
            &[],
            None,
        );

        peer.send_raw(&msg).await;

        let notif = peer.read_notification().await;
        assert_eq!(
            notif.error(),
            &BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
            "Test case: {} - duplicate MP attribute should cause session reset",
            name
        );
    }
}

/// RFC 7606 Section 4: runt attribute header (fewer than 3 bytes remaining) -> treat-as-withdraw
#[tokio::test]
async fn test_update_runt_attribute_header() {
    let test_cases = vec![
        ("1_trailing_byte", vec![0xFFu8]),
        ("2_trailing_bytes", vec![0xFF, 0xFF]),
    ];

    for (name, trailing) in test_cases {
        let (server, mut peer) = setup_server_and_fake_peer().await;

        // Build valid attributes, then append trailing runt bytes
        let origin = attr_origin_igp();
        let as_path = attr_as_path_empty();
        let next_hop = attr_next_hop(Ipv4Addr::new(10, 0, 0, 1));
        let valid_len = origin.len() + as_path.len() + next_hop.len();
        let total_len = (valid_len + trailing.len()) as u16;

        // Manually construct the UPDATE body with trailing bytes in the attributes section
        let nlri = &[24, 10, 11, 12]; // 10.11.12.0/24
        let mut body = Vec::new();
        body.extend_from_slice(&0u16.to_be_bytes()); // withdrawn routes length
        body.extend_from_slice(&total_len.to_be_bytes()); // total attr length (includes runt)
        body.extend_from_slice(&origin);
        body.extend_from_slice(&as_path);
        body.extend_from_slice(&next_hop);
        body.extend_from_slice(&trailing);
        body.extend_from_slice(nlri);
        let msg = build_raw_message(BGP_MARKER, None, 2, &body); // type 2 = UPDATE

        peer.send_raw(&msg).await;

        // RFC 7606 Section 4: treat-as-withdraw, session stays up
        poll_peer_stats(
            &server,
            &peer.addr,
            ExpectedStats {
                update_received: Some(1),
                ..Default::default()
            },
        )
        .await;

        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "Test case: {} - peer should stay established",
            name
        );

        let routes = server
            .client
            .list_routes(ListRoutesRequest::default())
            .await
            .expect("get routes");
        assert!(
            routes.is_empty(),
            "Test case: {} - route should be withdrawn",
            name
        );
    }
}

/// RFC 7606 Section 4: attribute length exceeds remaining buffer -> treat-as-withdraw
#[tokio::test]
async fn test_update_attribute_length_overrun() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // Build an attribute that claims more data than available.
    // ORIGIN with length=10 but only 1 byte of value data
    let overrun_attr = build_attr_bytes(
        attr_flags::TRANSITIVE,
        attr_type_code::ORIGIN,
        10,      // claims 10 bytes
        &[0x00], // only 1 byte
    );

    let nlri = &[24, 10, 11, 12]; // 10.11.12.0/24

    // Override total_attr_len to match the actual bytes we provide (not the claimed length)
    // The parser will see the attribute header claiming 10 bytes but only having a few available
    let msg = build_raw_update(&[], &[&overrun_attr], nlri, None);

    peer.send_raw(&msg).await;

    // RFC 7606 Section 4: treat-as-withdraw, session stays up
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "peer should stay established"
    );

    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .expect("get routes");
    assert!(routes.is_empty(), "route should be withdrawn");
}

/// RFC 7606: per-attribute malformed handling.
///
/// Each attribute type has a defined error action from malformed_attr_action():
///   - TreatAsWithdraw: session stays up, route withdrawn
///   - Discard: session stays up, route installed (bad attr dropped)
///
/// LOCAL_PREF, ORIGINATOR_ID, and CLUSTER_LIST differ by session type
/// (eBGP -> Discard, iBGP -> TreatAsWithdraw).
#[tokio::test]
async fn test_malformed_attribute_actions() {
    /// Which attribute should be absent after attribute-discard.
    /// None means treat-as-withdraw (route removed entirely).
    enum DiscardedAttr {
        LocalPref,
        AtomicAggregate,
        Aggregator,
        OriginatorId,
        ClusterList,
    }

    struct Case {
        name: &'static str,
        peer_asn: u32, // 65001 = iBGP, 65002 = eBGP
        /// Capabilities for the FakePeer OPEN. None = no 4-byte ASN.
        capabilities: Option<Vec<Vec<u8>>>,
        attrs: Vec<Vec<u8>>,
        treat_as_withdraw: bool,
        /// For attribute-discard cases: verify the specific attribute is absent.
        discarded_attr: Option<DiscardedAttr>,
    }

    let valid_origin = attr_origin_igp();
    let valid_as_path = attr_as_path_2byte(vec![65002]);
    let valid_next_hop = attr_next_hop(Ipv4Addr::new(10, 0, 0, 1));
    let valid_local_pref = attr_local_pref(200);

    let mut test_cases = vec![
        // Section 7.1: ORIGIN wrong length
        Case {
            name: "origin_wrong_length",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                build_attr_bytes(attr_flags::TRANSITIVE, attr_type_code::ORIGIN, 2, &[0, 0]),
                valid_as_path.clone(),
                valid_next_hop.clone(),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.2: AS_PATH invalid segment type
        Case {
            name: "as_path_invalid_segment",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                build_attr_bytes(
                    attr_flags::TRANSITIVE,
                    attr_type_code::AS_PATH,
                    4,
                    &[0x00, 0x01, 0x00, 0x0a], // segment_type=0 invalid
                ),
                valid_next_hop.clone(),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.3: NEXT_HOP wrong length
        Case {
            name: "next_hop_wrong_length",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                build_attr_bytes(
                    attr_flags::TRANSITIVE,
                    attr_type_code::NEXT_HOP,
                    5,
                    &[10, 0, 0, 1, 0],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.4: MED wrong length
        Case {
            name: "med_wrong_length",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL,
                    attr_type_code::MULTI_EXIT_DISC,
                    3,
                    &[0, 0, 1],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.5: LOCAL_PREF wrong length (eBGP -> Discard)
        Case {
            name: "local_pref_wrong_length_ebgp",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::TRANSITIVE,
                    attr_type_code::LOCAL_PREF,
                    3,
                    &[0, 0, 1],
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::LocalPref),
        },
        // Section 7.5: LOCAL_PREF wrong length (iBGP -> TreatAsWithdraw)
        Case {
            name: "local_pref_wrong_length_ibgp",
            peer_asn: 65001,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::TRANSITIVE,
                    attr_type_code::LOCAL_PREF,
                    3,
                    &[0, 0, 1],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.6: ATOMIC_AGGREGATE wrong length
        Case {
            name: "atomic_aggregate_wrong_length",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::TRANSITIVE,
                    attr_type_code::ATOMIC_AGGREGATE,
                    1,
                    &[0],
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::AtomicAggregate),
        },
        // RFC 7607 Section 2: AS 0 in AS_PATH
        Case {
            name: "as_path_as_zero",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                attr_as_path_2byte(vec![65002, 0]),
                valid_next_hop.clone(),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // RFC 7607 Section 2: AS 0 in AGGREGATOR
        Case {
            name: "aggregator_as_zero",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type_code::AGGREGATOR,
                    6,
                    &[0, 0, 10, 0, 0, 1],
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::Aggregator),
        },
        // Section 7.7: AGGREGATOR wrong length
        Case {
            name: "aggregator_wrong_length",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type_code::AGGREGATOR,
                    4,
                    &[0, 1, 1, 1],
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::Aggregator),
        },
        // Section 7.7: AGGREGATOR length=6 wrong when 4-byte ASN negotiated
        Case {
            name: "aggregator_2byte_len_with_4byte_asn",
            peer_asn: 65002,
            capabilities: Some(vec![build_capability_4byte_asn(65002)]),
            attrs: vec![
                valid_origin.clone(),
                attr_as_path_4byte(vec![65002]),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type_code::AGGREGATOR,
                    6,
                    &[0, 1, 10, 0, 0, 1], // 2-byte ASN format (wrong for 4-byte session)
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::Aggregator),
        },
        // Section 7.7: AGGREGATOR length=8 wrong when 4-byte ASN NOT negotiated
        Case {
            name: "aggregator_4byte_len_without_4byte_asn",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type_code::AGGREGATOR,
                    8,
                    &[0, 0, 0, 1, 10, 0, 0, 1], // 4-byte ASN format (wrong for 2-byte session)
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::Aggregator),
        },
        // Section 7.8: COMMUNITIES wrong length (not multiple of 4)
        Case {
            name: "communities_wrong_length",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type_code::COMMUNITIES,
                    3,
                    &[0, 0, 1],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.9: ORIGINATOR_ID wrong length (eBGP -> Discard)
        Case {
            name: "originator_id_wrong_length_ebgp",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL,
                    attr_type_code::ORIGINATOR_ID,
                    3,
                    &[1, 1, 1],
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::OriginatorId),
        },
        // Section 7.9: ORIGINATOR_ID wrong length (iBGP -> TreatAsWithdraw)
        Case {
            name: "originator_id_wrong_length_ibgp",
            peer_asn: 65001,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL,
                    attr_type_code::ORIGINATOR_ID,
                    3,
                    &[1, 1, 1],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.10: CLUSTER_LIST wrong length (eBGP -> Discard)
        Case {
            name: "cluster_list_wrong_length_ebgp",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL,
                    attr_type_code::CLUSTER_LIST,
                    3,
                    &[1, 1, 1],
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::ClusterList),
        },
        // Section 7.10: CLUSTER_LIST wrong length (iBGP -> TreatAsWithdraw)
        Case {
            name: "cluster_list_wrong_length_ibgp",
            peer_asn: 65001,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL,
                    attr_type_code::CLUSTER_LIST,
                    3,
                    &[1, 1, 1],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.14: EXTENDED_COMMUNITIES wrong length (not multiple of 8)
        Case {
            name: "extended_communities_wrong_length",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type_code::EXTENDED_COMMUNITIES,
                    7,
                    &[0; 7],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 8: LARGE_COMMUNITIES wrong length (not multiple of 12)
        Case {
            name: "large_communities_wrong_length",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
                    attr_type_code::LARGE_COMMUNITIES,
                    11,
                    &[0; 11],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // Section 7.9: valid ORIGINATOR_ID from eBGP -> Discard (stripped)
        Case {
            name: "originator_id_valid_ebgp_stripped",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                attr_originator_id(Ipv4Addr::new(1, 1, 1, 1)),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::OriginatorId),
        },
        // Section 7.10: valid CLUSTER_LIST from eBGP -> Discard (stripped)
        Case {
            name: "cluster_list_valid_ebgp_stripped",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                attr_cluster_list(&[Ipv4Addr::new(1, 1, 1, 1)]),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::ClusterList),
        },
        // RFC 7606 Section 3(c): ORIGIN wrong flags -> treat-as-withdraw
        Case {
            name: "origin_wrong_flags",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                // ORIGIN with OPTIONAL flag set (should be well-known=0)
                build_attr_bytes(attr_flags::OPTIONAL, attr_type_code::ORIGIN, 1, &[0]),
                valid_as_path.clone(),
                valid_next_hop.clone(),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // RFC 7606 Section 3(f): ATOMIC_AGGREGATE wrong flags -> attribute-discard
        Case {
            name: "atomic_aggregate_wrong_flags",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                // ATOMIC_AGGREGATE with OPTIONAL flag set (should be well-known=0)
                build_attr_bytes(
                    attr_flags::OPTIONAL,
                    attr_type_code::ATOMIC_AGGREGATE,
                    0,
                    &[],
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::AtomicAggregate),
        },
        // RFC 7606 Section 3(f): AGGREGATOR wrong flags -> attribute-discard
        Case {
            name: "aggregator_wrong_flags",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                // AGGREGATOR with TRANSITIVE only (missing OPTIONAL)
                build_attr_bytes(
                    attr_flags::TRANSITIVE,
                    attr_type_code::AGGREGATOR,
                    6,
                    &[0, 1, 1, 1, 1, 1],
                ),
            ],
            treat_as_withdraw: false,
            discarded_attr: Some(DiscardedAttr::Aggregator),
        },
        // RFC 7606 Section 3(c): AS4_PATH wrong flags -> treat-as-withdraw
        Case {
            name: "as4_path_wrong_flags",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(attr_flags::TRANSITIVE, attr_type_code::AS4_PATH, 0, &[]),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
        // RFC 7606 Section 3(c): AS4_AGGREGATOR wrong flags -> treat-as-withdraw
        Case {
            name: "as4_aggregator_wrong_flags",
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::TRANSITIVE,
                    attr_type_code::AS4_AGGREGATOR,
                    0,
                    &[],
                ),
            ],
            treat_as_withdraw: true,
            discarded_attr: None,
        },
    ];

    // RFC 9012 Section 13
    let ip_in_ip = |endpoint: [u8; 4]| {
        let mut tlv = vec![0, 7, 0, 12, 6, 10, 0, 0, 0, 0, 0, 1];
        tlv.extend_from_slice(&endpoint);
        tlv
    };
    let tunnel_cases = [
        (
            "tunnel_encap_valid",
            attr_flags::TRANSITIVE,
            ip_in_ip([10, 0, 0, 1]),
            false,
        ),
        (
            "tunnel_encap_not_transitive",
            0,
            ip_in_ip([10, 0, 0, 1]),
            true,
        ),
        (
            "tunnel_encap_martian_endpoint",
            attr_flags::TRANSITIVE,
            ip_in_ip([127, 0, 0, 1]),
            true,
        ),
        (
            "tunnel_encap_no_endpoint",
            attr_flags::TRANSITIVE,
            vec![0, 7, 0, 3, 7, 1, 0],
            true,
        ),
        (
            "tunnel_encap_tlv_overrun",
            attr_flags::TRANSITIVE,
            vec![0, 7, 0, 12, 6, 10],
            true,
        ),
        (
            "tunnel_encap_unknown_type",
            attr_flags::TRANSITIVE,
            vec![0, 8, 0, 0],
            false,
        ),
    ];
    for (name, transitive, value, treat_as_withdraw) in tunnel_cases {
        test_cases.push(Case {
            name,
            peer_asn: 65002,
            capabilities: None,
            attrs: vec![
                valid_origin.clone(),
                valid_as_path.clone(),
                valid_next_hop.clone(),
                build_attr_bytes(
                    attr_flags::OPTIONAL | transitive,
                    attr_type_code::TUNNEL_ENCAPSULATION,
                    value.len() as u8,
                    &value,
                ),
            ],
            treat_as_withdraw,
            discarded_attr: None,
        });
    }

    for case in test_cases {
        let install_as_path = if case.capabilities.is_some() {
            attr_as_path_4byte(vec![65002])
        } else {
            valid_as_path.clone()
        };
        let mut config = bgp_config(65001, "127.0.0.1:0", Ipv4Addr::new(1, 1, 1, 1), 300);
        add_passive_peer(&mut config, "127.0.0.1");
        // RFC 9012 Section 11: filtered tunnels aren't validated
        config.peers[0].tunnel_encap_accept = true;
        let server = start_test_server(config).await;
        apply_export_accept_all(&server, "127.0.0.1").await;
        let mut peer = FakePeer::connect_and_handshake(
            None,
            &server,
            case.peer_asn,
            Ipv4Addr::new(2, 2, 2, 2),
            case.capabilities,
        )
        .await;
        apply_import_accept_all(&server, &peer.addr).await;

        // First install the route with a valid UPDATE
        peer.send_raw(&build_raw_update(
            &[],
            &[
                &valid_origin,
                &install_as_path,
                &valid_next_hop,
                &valid_local_pref,
            ],
            &[24, 10, 11, 12], // 10.11.12.0/24
            None,
        ))
        .await;

        let install_msg = format!(
            "Test case: {} - route should be installed before malformed UPDATE",
            case.name
        );
        poll_until(
            || async {
                let routes = server
                    .client
                    .list_routes(ListRoutesRequest::default())
                    .await
                    .unwrap_or_default();
                routes
                    .iter()
                    .any(|route| route_has_prefix(route, "10.11.12.0/24"))
            },
            &install_msg,
        )
        .await;

        // Now send the malformed UPDATE for the same prefix
        peer.send_raw(&build_raw_update(
            &[],
            &case.attrs.iter().map(|a| a.as_slice()).collect::<Vec<_>>(),
            &[24, 10, 11, 12],
            None,
        ))
        .await;

        poll_peer_stats(
            &server,
            &peer.addr,
            ExpectedStats {
                update_received: Some(2),
                ..Default::default()
            },
        )
        .await;

        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "Test case: {} - peer should stay established",
            case.name
        );

        if case.treat_as_withdraw {
            poll_route_withdrawal(&[&server]).await;
        } else {
            let routes = server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .expect("get routes");
            let route = routes
                .iter()
                .find(|route| route_has_prefix(route, "10.11.12.0/24"))
                .unwrap_or_else(|| {
                    panic!(
                        "Test case: {} - route should still be installed (attribute-discard)",
                        case.name
                    )
                });
            if let Some(ref attr) = case.discarded_attr {
                let path = &route.paths[0];
                match attr {
                    DiscardedAttr::LocalPref => assert_eq!(
                        path.local_pref,
                        Some(100),
                        "Test case: {} - LOCAL_PREF should revert to default (100) after discard",
                        case.name
                    ),
                    DiscardedAttr::AtomicAggregate => assert!(
                        !path.atomic_aggregate,
                        "Test case: {} - ATOMIC_AGGREGATE should be discarded",
                        case.name
                    ),
                    DiscardedAttr::Aggregator => assert!(
                        path.aggregator.is_none(),
                        "Test case: {} - AGGREGATOR should be discarded",
                        case.name
                    ),
                    DiscardedAttr::OriginatorId => assert!(
                        path.originator_id.is_none(),
                        "Test case: {} - ORIGINATOR_ID should be discarded",
                        case.name
                    ),
                    DiscardedAttr::ClusterList => assert!(
                        path.cluster_list.is_empty(),
                        "Test case: {} - CLUSTER_LIST should be discarded",
                        case.name
                    ),
                }
            }
        }
    }
}

/// RFC 7606 Section 3: syntactically incorrect Withdrawn Routes field -> treat-as-withdraw.
/// The announced route should be treated as withdrawn, session stays up.
#[tokio::test]
async fn test_malformed_withdrawn_routes_nlri() {
    let server = setup_server_with_passive_peer().await;
    let mut peer =
        FakePeer::connect_and_handshake(None, &server, 65002, Ipv4Addr::new(2, 2, 2, 2), None)
            .await;
    apply_import_accept_all(&server, &peer.addr).await;

    // First install a route via valid UPDATE
    peer.send_raw(&build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65002]),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        &[24, 10, 11, 12], // 10.11.12.0/24
        None,
    ))
    .await;

    poll_until(
        || async {
            let routes = server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap_or_default();
            routes
                .iter()
                .any(|route| route_has_prefix(route, "10.11.12.0/24"))
        },
        "route should be installed before malformed UPDATE",
    )
    .await;

    // Build UPDATE with malformed withdrawn routes (prefix_len=33, invalid for IPv4)
    // and a valid NLRI announcement for the same prefix.
    // The malformed withdrawn field should trigger treat-as-withdraw,
    // converting the announced NLRI into a withdrawal.
    let malformed_withdrawn = vec![33, 10, 11, 12, 0, 0]; // prefix_len=33 is invalid
    let attrs: Vec<Vec<u8>> = vec![
        attr_origin_igp(),
        attr_as_path_2byte(vec![65002]),
        attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
    ];
    let nlri = vec![24, 10, 11, 12]; // 10.11.12.0/24

    // Build the raw UPDATE manually since build_raw_update uses correct withdrawn bytes
    let mut body = Vec::new();
    body.extend_from_slice(&(malformed_withdrawn.len() as u16).to_be_bytes());
    body.extend_from_slice(&malformed_withdrawn);
    let total_attr_len: usize = attrs.iter().map(|attr| attr.len()).sum();
    body.extend_from_slice(&(total_attr_len as u16).to_be_bytes());
    for attr in &attrs {
        body.extend_from_slice(attr);
    }
    body.extend_from_slice(&nlri);
    let update = build_raw_message(BGP_MARKER, None, MessageType::Update.as_u8(), &body);
    peer.send_raw(&update).await;

    // The announced route should be withdrawn (treat-as-withdraw)
    poll_route_withdrawal(&[&server]).await;

    // Session should remain up
    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "peer should stay established after malformed withdrawn routes"
    );
}

/// RFC 7606 Section 3(j): malformed NLRI field (prefix_len > 32) makes it impossible
/// to use treat-as-withdraw, so session reset applies.
#[tokio::test]
async fn test_malformed_nlri_field_session_reset() {
    let (_server, mut peer) = setup_server_and_fake_peer().await;

    // prefix_len=33 is invalid for IPv4
    let bad_nlri = &[33, 10, 11, 12, 0, 0];
    let msg = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_empty(),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        bad_nlri,
        None,
    );

    peer.send_raw(&msg).await;

    // NLRI can't be parsed -> session reset
    let notif = peer.read_notification().await;
    assert_eq!(
        notif.error(),
        &BgpError::UpdateMessageError(UpdateMessageError::InvalidNetworkField),
    );
}

/// RFC 7606 Section 5.2 negative case: discard-only error with no NLRI should NOT
/// escalate to session reset. Malformed ATOMIC_AGGREGATE is attribute-discard,
/// so the UPDATE is processed normally (no routes affected).
#[tokio::test]
async fn test_discard_only_no_nlri_no_escalation() {
    let (server, mut peer) = setup_server_and_fake_peer().await;

    // Malformed ATOMIC_AGGREGATE (length=1 instead of 0) -> attribute-discard
    let malformed_atomic_agg = build_attr_bytes(
        attr_flags::TRANSITIVE,
        attr_type_code::ATOMIC_AGGREGATE,
        1,
        &[0],
    );

    // No NLRI, no withdrawn routes - just the malformed attribute
    let msg = build_raw_update(&[], &[&malformed_atomic_agg], &[], None);
    peer.send_raw(&msg).await;

    // Attribute-discard errors should NOT trigger Section 5.2 escalation
    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(1),
            ..Default::default()
        },
    )
    .await;

    assert!(
        verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
        "Peer should stay established (discard-only error, no Section 5.2 escalation)"
    );
}

/// UPDATE whose length fields don't fit the body -> NOTIFICATION, no panic.
#[tokio::test]
async fn test_update_truncated_length_fields() {
    let bad_length = BgpError::MessageHeaderError(MessageHeaderError::BadMessageLength);
    let malformed = BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList);
    let test_cases: Vec<(&str, Vec<u8>, BgpError)> = vec![
        ("empty body", vec![], bad_length.clone()),
        ("1-byte body", vec![0x00], bad_length.clone()),
        ("3-byte body", vec![0x00, 0x00, 0x00], bad_length),
        (
            "withdrawn len exceeds body",
            vec![0x00, 0x10, 0x00, 0x00],
            malformed.clone(),
        ),
        (
            "body ends inside attr len",
            vec![0x00, 0x01, 0x08, 0x00],
            malformed,
        ),
    ];

    for (name, body, expected) in test_cases {
        let (_server, mut peer) = setup_server_and_fake_peer().await;
        let msg = build_raw_message(BGP_MARKER, None, MessageType::Update.as_u8(), &body);
        peer.send_raw(&msg).await;

        let notif = peer.read_notification().await;
        assert_eq!(notif.error(), &expected, "{}", name);
    }
}

/// Server with an ADD-PATH (IPv4 + IPv6 receive) session to a FakePeer.
async fn setup_addpath_fake_peer() -> (TestServer, FakePeer) {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    let mut fake = FakePeer::new("127.0.0.2:0", 65002).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(fake.port() as u32),
                add_path_receive: Some(true),
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    fake.accept_and_handshake(
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv4_unicast(),
            build_multiprotocol_capability_ipv6_unicast(),
            // One ADD-PATH capability, send+receive for IPv4 and IPv6 unicast
            vec![69, 8, 0, 1, 1, 3, 0, 2, 1, 3],
        ]),
    )
    .await;
    poll_peer_established(&server, &fake.addr).await;
    (server, fake)
}

/// MP_REACH_NLRI attribute with the given AFI, next hop and raw NLRI bytes.
fn attr_mp_reach(afi: u16, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut value = afi.to_be_bytes().to_vec();
    value.push(1); // SAFI unicast
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    value.push(0); // Reserved
    value.extend_from_slice(nlri);
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        value.len() as u8,
        &value,
    )
}

/// RFC 4760 Section 3: in an UPDATE with both NLRI fields, the classic NLRI
/// take the NEXT_HOP attribute and the MP_REACH_NLRI routes take that
/// attribute's next hop, whatever its family.
#[tokio::test]
async fn test_update_classic_nlri_keeps_next_hop_attr() {
    let classic_next_hop = Ipv4Addr::new(172, 31, 160, 52);
    let v4_mp_next_hop = Ipv4Addr::new(172, 31, 160, 51);
    let v6_mp_next_hop: Ipv6Addr = "fd00:162::51".parse().unwrap();
    let v6_nlri: &[u8] = &[48, 0x20, 0x01, 0x0d, 0xb8, 0, 0x71];
    let unspecified_with_link_local: Vec<u8> = [Ipv6Addr::UNSPECIFIED, "fe80::1".parse().unwrap()]
        .iter()
        .flat_map(Ipv6Addr::octets)
        .collect();
    // (name, MP_REACH_NLRI, its prefix, its next hop, its link-local next hop)
    let cases = [
        (
            "ipv4 mp_reach",
            attr_mp_reach(1, &v4_mp_next_hop.octets(), &[24, 10, 60, 3]),
            "10.60.3.0/24",
            v4_mp_next_hop.to_string(),
            None,
        ),
        (
            "ipv6 mp_reach",
            attr_mp_reach(2, &v6_mp_next_hop.octets(), v6_nlri),
            "2001:db8:71::/48",
            v6_mp_next_hop.to_string(),
            None,
        ),
        // RFC 2545 wants a global address, but peers send :: with a link-local.
        (
            "ipv6 mp_reach, :: + link-local",
            attr_mp_reach(2, &unspecified_with_link_local, v6_nlri),
            "2001:db8:71::/48",
            "::".to_string(),
            Some("fe80::1"),
        ),
    ];

    for (name, mp_reach, mp_prefix, mp_next_hop, mp_link_local) in cases {
        let (server, mut peer) = setup_dual_stack_fake_peer().await;

        let msg = build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &attr_as_path_4byte(vec![65002]),
                &attr_next_hop(classic_next_hop),
                &mp_reach,
            ],
            &[24, 10, 60, 103], // 10.60.103.0/24
            None,
        );
        peer.send_raw(&msg).await;

        let route = |prefix: &str, next_hop: String, link_local: Option<&str>| {
            expected_route(
                prefix,
                PathParams {
                    next_hop,
                    link_local_next_hop: link_local.map(str::to_string),
                    peer_addr: peer.addr.clone(),
                    as_path: vec![as_sequence(vec![65002])],
                    origin: Some(ProtoOrigin::Igp),
                    local_pref: Some(100),
                    ..Default::default()
                },
            )
        };
        poll_rib(&[(
            &server,
            vec![
                route("10.60.103.0/24", classic_next_hop.to_string(), None),
                route(mp_prefix, mp_next_hop, mp_link_local),
            ],
        )])
        .await;
        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "{name}: peer should stay established"
        );
    }
}

/// Server with an eBGP FakePeer at 127.0.0.2 that negotiated IPv4 and IPv6
/// unicast.
async fn setup_dual_stack_fake_peer() -> (TestServer, FakePeer) {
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
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    apply_permit_all(&server, "127.0.0.2").await;
    let peer = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv4_unicast(),
            build_multiprotocol_capability_ipv6_unicast(),
            build_capability_4byte_asn(65002),
        ]),
    )
    .await;
    (server, peer)
}

/// RFC 7911: ADD-PATH NLRI that ends right after the path ID -> NOTIFICATION, no panic.
#[tokio::test]
async fn test_update_addpath_bare_path_id() {
    // Valid as plain NLRI (four 0.0.0.0/0), so only the ADD-PATH parser rejects it
    let bare_path_id: &[u8] = &[0, 0, 0, 0];
    let v4_next_hop = Ipv4Addr::new(10, 0, 0, 1).octets();
    let v6_next_hop = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
    let base_attrs = [
        attr_origin_igp(),
        attr_as_path_2byte(vec![65002]),
        attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
    ];

    let test_cases: Vec<(&str, Vec<u8>, &[u8], BgpError)> = vec![
        (
            "ipv4 nlri field",
            vec![],
            bare_path_id,
            BgpError::UpdateMessageError(UpdateMessageError::InvalidNetworkField),
        ),
        (
            "mp_reach ipv4",
            attr_mp_reach(1, &v4_next_hop, bare_path_id),
            &[],
            BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
        ),
        (
            "mp_reach ipv6",
            attr_mp_reach(2, &v6_next_hop, bare_path_id),
            &[],
            BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
        ),
    ];

    for (name, mp_attr, nlri, expected) in test_cases {
        let (_server, mut peer) = setup_addpath_fake_peer().await;
        let mut attrs: Vec<&[u8]> = base_attrs.iter().map(|a| a.as_slice()).collect();
        if !mp_attr.is_empty() {
            attrs.push(&mp_attr);
        }
        let msg = build_raw_update(&[], &attrs, nlri, None);
        peer.send_raw(&msg).await;

        let notif = peer.read_notification().await;
        assert_eq!(notif.error(), &expected, "{}", name);
    }
}

/// RFC 4271 Section 9.1.2: UPDATEs coalesced into one batch are validated
/// separately. An AS_PATH loop in one rejects only that UPDATE's routes.
#[tokio::test]
async fn test_update_batch_validated_per_update() {
    let clean = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65002]),
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        &[24, 10, 0, 0], // 10.0.0.0/24
        None,
    );
    let looped = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &attr_as_path_2byte(vec![65002, 65001]), // contains local AS
            &attr_next_hop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        &[24, 10, 1, 0], // 10.1.0.0/24
        None,
    );
    let (server, mut peer) = setup_server_and_fake_peer().await;
    // One write, so both UPDATEs land in the same batch
    peer.send_raw(&[clean, looped].concat()).await;

    poll_peer_stats(
        &server,
        &peer.addr,
        ExpectedStats {
            update_received: Some(2),
            ..Default::default()
        },
    )
    .await;
    poll_until(
        || async {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .is_ok_and(|routes| {
                    routes.len() == 1 && route_has_prefix(&routes[0], "10.0.0.0/24")
                })
        },
        "only the clean route should be installed",
    )
    .await;
}

/// A prefix in NLRI encoding, with an ADD-PATH path ID if given.
fn nlri(prefix: &str, path_id: Option<u32>) -> Vec<u8> {
    let (addr, len) = prefix.split_once('/').unwrap();
    let len: u8 = len.parse().unwrap();
    let octets = match addr.parse::<IpAddr>().unwrap() {
        IpAddr::V4(addr) => addr.octets().to_vec(),
        IpAddr::V6(addr) => addr.octets().to_vec(),
    };
    let mut bytes = path_id
        .map(|id| id.to_be_bytes().to_vec())
        .unwrap_or_default();
    bytes.push(len);
    bytes.extend_from_slice(&octets[..len.div_ceil(8) as usize]);
    bytes
}

/// MP_UNREACH_NLRI withdrawing `nlri` from the given family.
fn mp_unreach(afi: Afi, safi: Safi, nlri: &[u8]) -> Vec<u8> {
    let mut value = (afi as u16).to_be_bytes().to_vec();
    value.push(safi as u8);
    value.extend_from_slice(nlri);
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_UNREACH_NLRI,
        value.len() as u8,
        &value,
    )
}

/// MP_REACH_NLRI announcing `nlri` in the given family, next hop 10.0.0.1
/// or 2001:db8::1.
fn mp_reach(afi: Afi, safi: Safi, nlri: &[u8]) -> Vec<u8> {
    let next_hop = match afi {
        Afi::Ipv6 => "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
        _ => Ipv4Addr::new(10, 0, 0, 1).octets().to_vec(),
    };
    let mut value = (afi as u16).to_be_bytes().to_vec();
    value.push(safi as u8);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(&next_hop);
    value.push(0); // Reserved
    value.extend_from_slice(nlri);
    build_attr_bytes(
        attr_flags::OPTIONAL,
        attr_type_code::MP_REACH_NLRI,
        value.len() as u8,
        &value,
    )
}

/// UPDATE withdrawing `prefix` from the given family.
fn withdraw(afi: Afi, safi: Safi, prefix: &str, path_id: Option<u32>) -> Vec<u8> {
    let mp_unreach = mp_unreach(afi, safi, &nlri(prefix, path_id));
    build_raw_update(&[], &[&mp_unreach], &[], None)
}

/// UPDATE announcing `prefix` in the given family.
fn announce(afi: Afi, safi: Safi, prefix: &str, path_id: Option<u32>) -> Vec<u8> {
    let mp_reach = mp_reach(afi, safi, &nlri(prefix, path_id));
    let attrs = [attr_origin_igp(), attr_as_path_2byte(vec![65002])];
    build_raw_update(&[], &[&attrs[0], &attrs[1], &mp_reach], &[], None)
}

async fn route_prefixes(server: &TestServer) -> Vec<String> {
    let routes = server
        .client
        .list_routes(ListRoutesRequest::default())
        .await
        .unwrap();
    let mut prefixes: Vec<String> = routes
        .into_iter()
        .filter_map(|route| match route.key {
            Some(route::Key::Prefix(prefix)) => Some(prefix),
            _ => None,
        })
        .collect();
    prefixes.sort();
    prefixes
}

/// RFC 4760 Section 6: MP_REACH_NLRI / MP_UNREACH_NLRI for a family that
/// wasn't negotiated are discarded. The session negotiates only IPv4 and IPv6
/// unicast, with ADD-PATH.
#[tokio::test]
async fn test_update_unnegotiated_afi_safi_discarded() {
    let (server, mut peer) = setup_addpath_fake_peer().await;
    apply_import_accept_all(&server, &peer.addr).await;

    // Two unicast routes, path ID 1
    peer.send_raw(&announce(Afi::Ipv4, Safi::Unicast, "10.1.0.0/24", Some(1)))
        .await;
    peer.send_raw(&announce(
        Afi::Ipv6,
        Safi::Unicast,
        "2001:db8:1::/48",
        Some(1),
    ))
    .await;
    let unicast = vec!["10.1.0.0/24".to_string(), "2001:db8:1::/48".to_string()];
    poll_until(
        || async { route_prefixes(&server).await == unicast },
        "unicast routes not installed",
    )
    .await;

    // None of the families below was negotiated, so every UPDATE is dropped
    // and none is accepted. The session stays up.
    let test_cases = vec![
        // Dropped: 2001:db8:1::/48 stays installed
        (
            "withdraw IPv6 BGP-LS",
            withdraw(Afi::Ipv6, Safi::LinkState, "2001:db8:1::/48", None),
        ),
        // Dropped: 2001:db8:1::/48 stays installed
        (
            "withdraw IPv6 BGP-LS VPN",
            withdraw(Afi::Ipv6, Safi::LinkStateVpn, "2001:db8:1::/48", None),
        ),
        // Dropped: 2001:db8:1::/48 stays installed, no reset on the path ID
        (
            "withdraw IPv6 BGP-LS with path ID",
            withdraw(Afi::Ipv6, Safi::LinkState, "2001:db8:1::/48", Some(1)),
        ),
        // Dropped: 10.1.0.0/24 stays installed
        (
            "withdraw IPv4 labeled",
            withdraw(Afi::Ipv4, Safi::MplsLabel, "10.1.0.0/24", None),
        ),
        // Dropped: 10.1.0.0/24 stays installed
        (
            "withdraw IPv4 multicast",
            withdraw(Afi::Ipv4, Safi::Multicast, "10.1.0.0/24", None),
        ),
        // Dropped: 2001:db8:5::/48 is not installed
        (
            "announce IPv6 labeled",
            announce(Afi::Ipv6, Safi::MplsLabel, "2001:db8:5::/48", None),
        ),
        // Dropped: 10.50.0.0/24 is not installed
        (
            "announce IPv4 multicast",
            announce(Afi::Ipv4, Safi::Multicast, "10.50.0.0/24", None),
        ),
    ];
    for (name, update) in &test_cases {
        peer.send_raw(update).await;
        assert!(
            verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await,
            "{name}: session reset"
        );
    }

    // UPDATEs are processed in order: once 10.9.0.0/24 is in, the ones above are too
    peer.send_raw(&announce(Afi::Ipv4, Safi::Unicast, "10.9.0.0/24", Some(1)))
        .await;
    poll_until(
        || async {
            route_prefixes(&server)
                .await
                .contains(&"10.9.0.0/24".to_string())
        },
        "10.9.0.0/24 not installed",
    )
    .await;
    let expected = vec![
        "10.1.0.0/24".to_string(),
        "10.9.0.0/24".to_string(),
        "2001:db8:1::/48".to_string(),
    ];
    assert_eq!(route_prefixes(&server).await, expected);
    assert!(verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await);
}

/// RFC 4760 Section 7: IPv4 NLRI from a peer that negotiated only IPv6
/// unicast is ignored, but the IPv6 routes in the same UPDATE are applied.
#[tokio::test]
async fn test_update_unnegotiated_nlri_mixed_with_mp() {
    let server = start_test_server(bgp_config(
        65001,
        "127.0.0.1:0",
        Ipv4Addr::new(1, 1, 1, 1),
        90,
    ))
    .await;
    let mut peer = FakePeer::new("127.0.0.2:0", 65002).await;
    server
        .client
        .add_peer(
            "127.0.0.2".to_string(),
            Some(SessionConfig {
                port: Some(peer.port() as u32),
                afi_safis: vec![afi_safi_ipv4_unicast(), afi_safi_ipv6_unicast()],
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    peer.accept_and_handshake(
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![build_multiprotocol_capability_ipv6_unicast()]),
    )
    .await;
    poll_peer_established(&server, &peer.addr).await;
    apply_import_accept_all(&server, &peer.addr).await;

    peer.send_raw(&announce(Afi::Ipv6, Safi::Unicast, "2001:db8:1::/48", None))
        .await;
    peer.send_raw(&announce(Afi::Ipv6, Safi::Unicast, "2001:db8:2::/48", None))
        .await;
    poll_until(
        || async { route_prefixes(&server).await.len() == 2 },
        "IPv6 routes not installed",
    )
    .await;

    let origin = attr_origin_igp();
    let as_path = attr_as_path_2byte(vec![65002]);
    let next_hop = attr_next_hop(Ipv4Addr::new(10, 0, 0, 1));
    let unreach = mp_unreach(Afi::Ipv6, Safi::Unicast, &nlri("2001:db8:1::/48", None));
    let reach = mp_reach(Afi::Ipv6, Safi::Unicast, &nlri("2001:db8:3::/48", None));
    let test_cases = [
        // IPv4 NLRI + IPv6 withdraw: 2001:db8:1::/48 is withdrawn
        build_raw_update(
            &[],
            &[&origin, &as_path, &next_hop, &unreach],
            &nlri("10.1.1.0/24", None),
            None,
        ),
        // IPv4 NLRI + IPv6 announce: 2001:db8:3::/48 is installed
        build_raw_update(
            &[],
            &[&origin, &as_path, &next_hop, &reach],
            &nlri("10.1.2.0/24", None),
            None,
        ),
    ];
    for update in &test_cases {
        peer.send_raw(update).await;
    }

    let expected = vec!["2001:db8:2::/48".to_string(), "2001:db8:3::/48".to_string()];
    poll_until(
        || async { route_prefixes(&server).await == expected },
        "IPv6 routes in mixed UPDATEs not applied",
    )
    .await;
    assert!(verify_peers(&server, vec![peer.to_peer(BgpState::Established)]).await);
}
