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

//! Tests for Route Refresh (RFC 2918) and Enhanced Route Refresh (RFC 7313)

mod utils;
pub use utils::*;

use ggrt::bgp::grpc::proto::{ListRoutesRequest, ResetType};
use ggrt::bgp::wire::msg::BgpMessage;
use ggrt::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use ggrt::conf::bgp::PeerConfig as ConfPeerConfig;
use std::net::Ipv4Addr;

/// Create server with a passive peer and connect FakePeer with basic route refresh.
/// Without `multiprotocol`, the peer has only implicit IPv4 Unicast (RFC 4760).
async fn setup_basic_rr_peers(multiprotocol: bool) -> (TestServer, FakePeer) {
    let mut config = test_config(65001, 1);
    add_passive_peer(&mut config, "127.0.0.2");
    let server = start_test_server(config).await;

    let rr_cap = vec![2, 0]; // Route Refresh but no Enhanced Route Refresh
    let mut caps = vec![rr_cap, build_capability_4byte_asn(65002)];
    if multiprotocol {
        caps.push(build_multiprotocol_capability_ipv4_unicast());
    }
    let fake = FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(caps),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_permit_all(&server, "127.0.0.2").await;

    (server, fake)
}

/// Create server with a passive peer and connect FakePeer with enhanced RR.
async fn setup_enhanced_rr_peers() -> (TestServer, FakePeer) {
    let mut config = test_config(65001, 1);
    add_passive_peer(&mut config, "127.0.0.2");
    let server = start_test_server(config).await;
    let fake = FakePeer::connect_and_handshake_enhanced_rr(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_permit_all(&server, "127.0.0.2").await;
    (server, fake)
}

/// Create server with a passive peer that accepts a reconnect right away.
async fn start_gr_server() -> TestServer {
    let mut config = test_config(65001, 1);
    config
        .insert_peer(ConfPeerConfig {
            addr: "127.0.0.2".to_string(),
            passive_mode: true,
            idle_hold_time_secs: Some(0),
            ..Default::default()
        })
        .unwrap();
    start_test_server(config).await
}

/// Handshake a FakePeer with Enhanced Route Refresh, IPv4 Unicast and `gr_cap`.
async fn connect_enhanced_rr_gr(server: &TestServer, gr_cap: Vec<u8>) -> FakePeer {
    FakePeer::connect_and_handshake(
        Some("127.0.0.2"),
        server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
        Some(vec![
            build_multiprotocol_capability_ipv4_unicast(),
            vec![2, 0],
            build_enhanced_route_refresh_capability(),
            build_capability_4byte_asn(65002),
            gr_cap,
        ]),
    )
    .await
}

/// RFC 2918: Basic route refresh without enhanced RR.
/// Server should resend routes without BoRR/EoRR wrapping, and ResetPeer
/// should work, with or without the Multiprotocol capability.
#[tokio::test]
async fn test_basic_route_refresh() {
    for multiprotocol in [true, false] {
        let (server, mut fake) = setup_basic_rr_peers(multiprotocol).await;

        // Inject a route so server has something to resend
        announce_route(
            &server,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: "10.0.0.0/24".to_string(),
                next_hop: "127.0.0.2".to_string(),
                ..Default::default()
            })),
        )
        .await;
        fake.read_update().await;

        // Send route refresh: server should resend UPDATE (no BoRR/EoRR wrapping)
        fake.send_raw(&build_raw_route_refresh(1, 0, 1)).await;
        let msg = fake.read_message().await;
        assert!(
            matches!(msg, BgpMessage::Update(_)),
            "multiprotocol={}: expected UPDATE after route refresh, got {:?}",
            multiprotocol,
            msg
        );

        let reset = |reset_type| {
            server
                .client
                .reset_peer("127.0.0.2".to_string(), reset_type, None, None)
        };
        reset(ResetType::SoftOut).await.unwrap();
        fake.read_update().await;

        reset(ResetType::SoftIn).await.unwrap();
        let msg = fake.read_message().await;
        assert!(
            matches!(msg, BgpMessage::RouteRefresh(_)),
            "multiprotocol={}: expected ROUTE_REFRESH, got {:?}",
            multiprotocol,
            msg
        );

        reset(ResetType::Hard).await.unwrap();
        fake.read_notification().await;
    }
}

/// RFC 7313: BoRR marks routes stale, re-advertisement replaces them,
/// EoRR purges routes that were not re-advertised.
#[tokio::test]
async fn test_borr_eorr_stale_sweep() {
    let (server, mut fake) = setup_enhanced_rr_peers().await;

    // Announce two routes
    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;
    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 2], "10.0.2.0/24").await;

    // Send BoRR for IPv4 Unicast -> marks both routes stale
    let borr = build_raw_route_refresh(1, 1, 1); // AFI=1, subtype=1 (BoRR), SAFI=1
    fake.send_raw(&borr).await;

    // Re-announce only 10.0.1.0/24 (10.0.2.0/24 remains stale)
    let update = build_raw_update(
        &[],
        &[
            &attr_origin_igp(),
            &fake.as_path(),
            &attr_next_hop(fake.addr.parse().unwrap()),
            &attr_local_pref(100),
        ],
        &[24, 10, 0, 1],
        None,
    );
    fake.send_raw(&update).await;

    // Send EoRR -> should purge 10.0.2.0/24 (still stale)
    let eorr = build_raw_route_refresh(1, 2, 1); // AFI=1, subtype=2 (EoRR), SAFI=1
    fake.send_raw(&eorr).await;

    // Wait for 10.0.2.0/24 to be withdrawn
    poll_until(
        || async { !has_route(&server, "10.0.2.0/24").await },
        "Timeout waiting for stale route 10.0.2.0/24 to be purged",
    )
    .await;

    // 10.0.1.0/24 should still exist
    assert!(
        has_route(&server, "10.0.1.0/24").await,
        "10.0.1.0/24 should survive EoRR"
    );
}

/// RFC 7313: Normal route refresh (subtype 0) should still work when
/// enhanced route refresh is negotiated, without stale marking.
#[tokio::test]
async fn test_normal_route_refresh() {
    let (server, mut fake) = setup_enhanced_rr_peers().await;

    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;

    // Send normal route refresh (subtype 0)
    let rr = build_raw_route_refresh(1, 0, 1);
    fake.send_raw(&rr).await;

    // Route should still exist (not marked stale, just re-advertised)
    poll_while(
        || async { has_route(&server, "10.0.1.0/24").await },
        Duration::from_secs(2),
        "Route disappeared after normal route refresh",
    )
    .await;
}

/// RFC 7313 Section 5: Unknown subtypes (not 0, 1, 2) must be silently ignored.
#[tokio::test]
async fn test_unknown_subtype_ignored() {
    let (server, mut fake) = setup_enhanced_rr_peers().await;

    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;

    // Send route refresh with unknown subtype 5
    let rr = build_raw_route_refresh(1, 5, 1);
    fake.send_raw(&rr).await;

    // Route should still exist
    poll_while(
        || async { has_route(&server, "10.0.1.0/24").await },
        Duration::from_secs(2),
        "Route disappeared after unknown route refresh subtype",
    )
    .await;
}

/// RFC 7313: When enhanced RR is not negotiated, BoRR/EoRR should be ignored.
#[tokio::test]
async fn test_borr_ignored_without_capability() {
    let (server, mut fake) = setup_basic_rr_peers(true).await;

    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;

    // Send BoRR + EoRR - should be ignored since capability not negotiated
    fake.send_raw(&build_raw_route_refresh(1, 1, 1)).await;
    fake.send_raw(&build_raw_route_refresh(1, 2, 1)).await;

    // Route should still exist (BoRR ignored, routes not marked stale)
    poll_while(
        || async { has_route(&server, "10.0.1.0/24").await },
        Duration::from_secs(2),
        "Route disappeared despite enhanced RR not being negotiated",
    )
    .await;
}

/// RFC 7313: Sender wraps resend with BoRR/EoRR when enhanced RR is negotiated.
/// Inject a route via gRPC so the server has something to re-advertise,
/// then verify the response is: BoRR, UPDATE, EoRR.
#[tokio::test]
async fn test_sender_wraps_with_borr_eorr() {
    let (server, mut fake) = setup_enhanced_rr_peers().await;

    // Inject a route so the server has something to re-advertise
    announce_route(
        &server,
        RouteParams::Ip(Box::new(IpRouteParams {
            prefix: "10.0.0.0/24".to_string(),
            next_hop: "127.0.0.2".to_string(),
            ..Default::default()
        })),
    )
    .await;

    // FakePeer sends normal route refresh request to server
    let rr = build_raw_route_refresh(1, 0, 1);
    fake.send_raw(&rr).await;

    // Skip any messages before BoRR (EoR markers, initial UPDATEs)
    let msg = loop {
        let msg = fake.read_message().await;
        if matches!(msg, BgpMessage::RouteRefresh(ref rr) if rr.subtype == RouteRefreshSubtype::BoRR)
        {
            break msg;
        }
    };
    assert!(
        matches!(msg, BgpMessage::RouteRefresh(ref rr) if rr.subtype == RouteRefreshSubtype::BoRR),
        "Expected BoRR, got {:?}",
        msg
    );

    let msg = fake.read_message().await;
    assert!(
        matches!(msg, BgpMessage::Update(_)),
        "Expected UPDATE, got {:?}",
        msg
    );

    let msg = fake.read_message().await;
    assert!(
        matches!(msg, BgpMessage::RouteRefresh(ref rr) if rr.subtype == RouteRefreshSubtype::EoRR),
        "Expected EoRR, got {:?}",
        msg
    );
}

/// RFC 7313 Section 4: with MRAI set, the queued UPDATEs of a resend must go
/// out before EoRR.
#[tokio::test]
async fn test_eorr_after_mrai_queued_updates() {
    let mut config = test_config(65001, 1);
    config
        .insert_peer(ConfPeerConfig {
            addr: "127.0.0.2".to_string(),
            passive_mode: true,
            min_route_advertisement_interval_secs: Some(2),
            ..Default::default()
        })
        .unwrap();
    let server = start_test_server(config).await;
    let mut fake = FakePeer::connect_and_handshake_enhanced_rr(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_permit_all(&server, "127.0.0.2").await;

    // The second route waits in the MRAI queue
    for prefix in ["10.0.0.0/24", "10.0.1.0/24"] {
        announce_route(
            &server,
            RouteParams::Ip(Box::new(IpRouteParams {
                prefix: prefix.to_string(),
                next_hop: "127.0.0.2".to_string(),
                ..Default::default()
            })),
        )
        .await;
    }

    fake.send_raw(&build_raw_route_refresh(1, 0, 1)).await;

    let mut updates_after_borr = 0;
    let mut seen_borr = false;
    loop {
        match fake.read_message().await {
            BgpMessage::RouteRefresh(rr) if rr.subtype == RouteRefreshSubtype::BoRR => {
                seen_borr = true;
            }
            BgpMessage::RouteRefresh(rr) if rr.subtype == RouteRefreshSubtype::EoRR => break,
            BgpMessage::Update(_) if seen_borr => updates_after_borr += 1,
            _ => {}
        }
    }
    assert!(seen_borr, "expected BoRR before EoRR");
    // Both routes share attributes, so the resend is one UPDATE
    assert_eq!(updates_after_borr, 1, "resent UPDATE must precede EoRR");
}

/// RFC 7313: Stale TTL timer sweeps stale routes when EoRR is not received.
#[tokio::test]
async fn test_enhanced_rr_stale_ttl_expiry() {
    let mut config = test_config(65001, 1);
    config.enhanced_rr_stale_ttl = Some(1);
    add_passive_peer(&mut config, "127.0.0.2");
    let server = start_test_server(config).await;
    let mut fake = FakePeer::connect_and_handshake_enhanced_rr(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_import_accept_all(&server, "127.0.0.2").await;

    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;

    // Send BoRR but do NOT send EoRR -> timer should sweep after 1s
    fake.send_raw(&build_raw_route_refresh(1, 1, 1)).await;

    poll_until_with_timeout(
        || async { !has_route(&server, "10.0.1.0/24").await },
        "Stale TTL (1s) did not sweep route within 3s",
        Duration::from_secs(3),
    )
    .await;
}

/// A GR peer that drops after BoRR keeps its routes as GR-stale. BoRR
/// staleness is not a previous restart (RFC 4724 Section 4.2).
#[tokio::test]
async fn test_gr_drop_after_borr_keeps_routes() {
    let server = start_gr_server().await;
    let mut fake = connect_enhanced_rr_gr(&server, build_gr_capability(120, false)).await;
    poll_peer_established(&server, "127.0.0.2").await;
    apply_permit_all(&server, "127.0.0.2").await;

    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;
    fake.send_raw(&build_raw_update(&[], &[], &[], None)).await; // End-of-RIB
    fake.send_raw(&build_raw_route_refresh(1, 1, 1)).await;

    // Drop TCP without NOTIFICATION mid refresh.
    drop(fake.stream.take());
    poll_peer_not_established(&server, "127.0.0.2").await;

    poll_while(
        || async { has_route(&server, "10.0.1.0/24").await },
        Duration::from_secs(2),
        "GR drop after BoRR deleted the route",
    )
    .await;
}

/// RFC 7313: EoRR sweeps all stale routes when none are re-advertised.
#[tokio::test]
async fn test_eorr_sweeps_all_routes() {
    let (server, mut fake) = setup_enhanced_rr_peers().await;

    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;
    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 2], "10.0.2.0/24").await;

    // BoRR + EoRR with no routes re-advertised between them
    fake.send_raw(&build_raw_route_refresh(1, 1, 1)).await;
    fake.send_raw(&build_raw_route_refresh(1, 2, 1)).await;

    // All routes should be purged
    poll_route_withdrawal(&[&server]).await;
}

/// RFC 7313 Section 4: an UPDATE received just before BoRR belongs to the
/// old set, so BoRR marks it stale and EoRR purges it if not re-advertised.
#[tokio::test]
async fn test_update_before_borr_marked_stale() {
    let (server, mut fake) = setup_enhanced_rr_peers().await;

    fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;

    let update = |nlri: &[u8]| {
        build_raw_update(
            &[],
            &[
                &attr_origin_igp(),
                &fake.as_path(),
                &attr_next_hop(fake.addr.parse().unwrap()),
                &attr_local_pref(100),
            ],
            nlri,
            None,
        )
    };
    // One write: UPDATE 10.0.2.0/24, BoRR, UPDATE 10.0.1.0/24, EoRR, then
    // 10.0.3.0/24 so we know when the server has processed the EoRR.
    let mut bytes = update(&[24, 10, 0, 2]);
    bytes.extend(build_raw_route_refresh(1, 1, 1));
    bytes.extend(update(&[24, 10, 0, 1]));
    bytes.extend(build_raw_route_refresh(1, 2, 1));
    bytes.extend(update(&[24, 10, 0, 3]));
    fake.send_raw(&bytes).await;

    poll_until(
        || async { has_route(&server, "10.0.3.0/24").await },
        "Timeout waiting for 10.0.3.0/24",
    )
    .await;
    assert!(
        !has_route(&server, "10.0.2.0/24").await,
        "10.0.2.0/24 sent before BoRR should be purged by EoRR"
    );
    assert!(
        has_route(&server, "10.0.1.0/24").await,
        "10.0.1.0/24 should survive EoRR"
    );
}

/// RFC 7313: EoRR removes only the sender's stale paths. Another peer's path
/// at the same prefix and its other routes stay.
#[tokio::test]
async fn test_eorr_keeps_other_peer_routes() {
    let mut config = test_config(65001, 1);
    add_passive_peer(&mut config, "127.0.0.2");
    add_passive_peer(&mut config, "127.0.0.3");
    let server = start_test_server(config).await;
    let mut refresher = FakePeer::connect_and_handshake_enhanced_rr(
        Some("127.0.0.2"),
        &server,
        65002,
        Ipv4Addr::new(2, 2, 2, 2),
    )
    .await;
    let mut other = FakePeer::connect_and_handshake(
        Some("127.0.0.3"),
        &server,
        65003,
        Ipv4Addr::new(3, 3, 3, 3),
        None,
    )
    .await;
    poll_peer_established(&server, "127.0.0.2").await;
    poll_peer_established(&server, "127.0.0.3").await;
    apply_permit_all(&server, "127.0.0.2").await;
    apply_permit_all(&server, "127.0.0.3").await;

    fake_announce_prefix(&server, &mut other, &[24, 10, 0, 1], "10.0.1.0/24").await;
    fake_announce_prefix(&server, &mut other, &[24, 20, 0, 0], "20.0.0.0/24").await;
    fake_announce_prefix(&server, &mut refresher, &[24, 10, 0, 1], "10.0.1.0/24").await;
    fake_announce_prefix(&server, &mut refresher, &[24, 10, 0, 2], "10.0.2.0/24").await;
    let path_count = |prefix: &'static str| {
        let server = &server;
        async move {
            server
                .client
                .list_routes(ListRoutesRequest::default())
                .await
                .unwrap()
                .iter()
                .find(|route| route_has_prefix(route, prefix))
                .map_or(0, |route| route.paths.len())
        }
    };
    poll_until(
        || async { path_count("10.0.1.0/24").await == 2 },
        "Timeout waiting for both paths at 10.0.1.0/24",
    )
    .await;

    refresher.send_raw(&build_raw_route_refresh(1, 1, 1)).await;
    refresher.send_raw(&build_raw_route_refresh(1, 2, 1)).await;

    poll_until(
        || async { !has_route(&server, "10.0.2.0/24").await },
        "EoRR did not purge 10.0.2.0/24",
    )
    .await;
    assert_eq!(path_count("10.0.1.0/24").await, 1);
    assert!(has_route(&server, "20.0.0.0/24").await);
}

/// A GR peer restarts and sends EoRR before End-of-RIB:
///
///   session 1:  10.0.1.0/24, 10.0.2.0/24
///   TCP drop:   both kept as GR-stale
///   session 2:  [BoRR] -> 10.0.1.0/24 -> EoRR -> End-of-RIB
///
/// RFC 7313 Section 4 makes us ignore a BoRR before End-of-RIB. We ignore the
/// EoRR too, so it can't delete 10.0.2.0/24 early. End-of-RIB deletes it.
#[tokio::test]
async fn test_eorr_before_eor_keeps_gr_stale_routes() {
    for send_borr in [false, true] {
        let server = start_gr_server().await;
        let mut fake = connect_enhanced_rr_gr(&server, build_gr_capability(120, false)).await;
        poll_peer_established(&server, "127.0.0.2").await;
        apply_permit_all(&server, "127.0.0.2").await;
        fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;
        fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 2], "10.0.2.0/24").await;

        // Drop TCP without NOTIFICATION: both routes stay as GR-stale.
        drop(fake.stream.take());
        poll_peer_not_established(&server, "127.0.0.2").await;

        let mut fake = connect_enhanced_rr_gr(&server, build_gr_capability(120, true)).await;
        poll_peer_established(&server, "127.0.0.2").await;
        if send_borr {
            fake.send_raw(&build_raw_route_refresh(1, 1, 1)).await; // BoRR
        }
        fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;
        fake.send_raw(&build_raw_route_refresh(1, 2, 1)).await; // EoRR

        poll_while(
            || has_route(&server, "10.0.2.0/24"),
            Duration::from_secs(2),
            &format!("EoRR deleted 10.0.2.0/24 before End-of-RIB (BoRR sent: {send_borr})"),
        )
        .await;

        // End-of-RIB deletes only the route that was not re-sent.
        fake.send_raw(&build_raw_update(&[], &[], &[], None)).await;
        poll_until(
            || async { !has_route(&server, "10.0.2.0/24").await },
            "Timeout waiting for End-of-RIB to delete 10.0.2.0/24",
        )
        .await;
        assert!(has_route(&server, "10.0.1.0/24").await);
    }
}

/// RFC 7313 Section 4: with GR, a refresh before End-of-RIB is ignored and
/// one after it is honored, on a first session and after a restart.
#[tokio::test]
async fn test_borr_needs_eor_in_session() {
    // GR capability for IPv6 Unicast only, R-bit set.
    let gr_cap_ipv6 = vec![64, 6, 0x80, 120, 0, 2, 1, 0x80];
    let cases = [
        ("first session", build_gr_capability(120, false), false),
        ("after restart", gr_cap_ipv6, true),
    ];
    for (name, gr_cap, restart_first) in cases {
        let server = start_gr_server().await;
        let mut fake = connect_enhanced_rr_gr(&server, gr_cap.clone()).await;
        poll_peer_established(&server, "127.0.0.2").await;
        apply_permit_all(&server, "127.0.0.2").await;
        if restart_first {
            drop(fake.stream.take());
            poll_peer_not_established(&server, "127.0.0.2").await;
            fake = connect_enhanced_rr_gr(&server, gr_cap).await;
            poll_peer_established(&server, "127.0.0.2").await;
        }
        fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;
        fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 2], "10.0.2.0/24").await;

        fake.send_raw(&build_raw_route_refresh(1, 1, 1)).await; // BoRR
        fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;
        fake.send_raw(&build_raw_route_refresh(1, 2, 1)).await; // EoRR
        poll_while(
            || has_route(&server, "10.0.2.0/24"),
            Duration::from_secs(2),
            &format!("{name}: refresh before End-of-RIB deleted 10.0.2.0/24"),
        )
        .await;

        fake.send_raw(&build_raw_update(&[], &[], &[], None)).await; // End-of-RIB
        fake.send_raw(&build_raw_route_refresh(1, 1, 1)).await;
        fake_announce_prefix(&server, &mut fake, &[24, 10, 0, 1], "10.0.1.0/24").await;
        fake.send_raw(&build_raw_route_refresh(1, 2, 1)).await;
        poll_until(
            || async { !has_route(&server, "10.0.2.0/24").await },
            &format!("{name}: refresh after End-of-RIB kept 10.0.2.0/24"),
        )
        .await;
        assert!(has_route(&server, "10.0.1.0/24").await, "{name}");
    }
}
