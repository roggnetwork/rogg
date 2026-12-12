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

//! Load tests for ROUTE-REFRESH and BoRR/EoRR floods.

use crate::load_test::{
    create_load_test_policies, establish_upstream_peers, BgpClient, BgpdProcess, ROUTES_PER_UPDATE,
};
use crate::sender::SenderConnection;
use crate::{create_update_message, generate_test_routes};
use rogg::bgp::grpc::proto::{
    AddPeerRequest, GetServerInfoRequest, SessionConfig, SetPolicyAssignmentRequest,
};
use rogg::bgp::wire::msg::{
    read_bgp_message, read_bgp_message_bytes, AfiSafiMask, BgpMessage, Message, MessageFormat,
};
use rogg::bgp::wire::msg_keepalive::KeepaliveMessage;
use rogg::bgp::wire::msg_route_refresh::RouteRefreshSubtype;
use rogg::bgp::wire::msg_update_types::Origin;
use rogg::net::IpNetwork;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpSocket;
use tokio::sync::mpsc;
use tokio::time::sleep;

const TABLE_ROUTES: usize = 200_000;
const REQUESTS: usize = 100;
const MARKER_PAIRS: usize = 1000;
const FLOODER_ADDR: &str = "127.0.0.31";

/// OPEN from AS 65200 with 4-byte ASN, route refresh and enhanced route
/// refresh capabilities.
const FLOODER_OPEN: [u8; 41] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0, 41, 1, // length, OPEN
    4, 0xfe, 0xb0, // version, AS 65200
    0x0e, 0x10, // hold time 3600
    4, 0, 0, 1, // BGP ID
    12, 2, 10, // optional params, capabilities
    65, 4, 0, 0, 0xfe, 0xb0, // 4-byte ASN
    2, 0, // route refresh
    70, 0, // enhanced route refresh
];

/// ROUTE-REFRESH for IPv4 unicast.
const ROUTE_REFRESH: [u8; 23] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0, 23, 5, // length, ROUTE-REFRESH
    0, 1, 0, 1, // AFI 1, normal request, SAFI 1
];

/// BoRR for IPv4 unicast.
const BORR: [u8; 23] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0, 23, 5, // length, ROUTE-REFRESH
    0, 1, 1, 1, // AFI 1, BoRR, SAFI 1
];

/// EoRR for IPv4 unicast.
const EORR: [u8; 23] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // marker
    0, 23, 5, // length, ROUTE-REFRESH
    0, 1, 2, 1, // AFI 1, EoRR, SAFI 1
];

/// Announce `prefixes` from the upstream peer.
async fn announce(upstream: &mut SenderConnection, prefixes: &[IpNetwork]) {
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
async fn wait_for_routes(client: &mut BgpClient, count: usize) {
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

/// UPDATE from the flooder for `prefix`.
fn flooder_update(prefix: IpNetwork) -> Vec<u8> {
    let next_hop: Ipv4Addr = FLOODER_ADDR.parse().unwrap();
    create_update_message(
        vec![prefix],
        next_hop,
        vec![65200],
        Origin::IGP,
        None,
        None,
        vec![],
    )
}

/// Add a peer that is exported the full table and can send route refresh.
/// Returns its write half and a channel of the BoRR/EoRR it receives.
async fn connect_flooder(
    client: &mut BgpClient,
    target: SocketAddr,
) -> (OwnedWriteHalf, mpsc::UnboundedReceiver<RouteRefreshSubtype>) {
    client
        .add_peer(AddPeerRequest {
            address: FLOODER_ADDR.to_string(),
            config: Some(SessionConfig {
                passive_mode: Some(true),
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    for direction in ["import", "export"] {
        client
            .set_policy_assignment(SetPolicyAssignmentRequest {
                peer_address: FLOODER_ADDR.to_string(),
                afi: 1,
                safi: 1,
                direction: direction.to_string(),
                policy_names: vec!["accept-all".to_string()],
                default_action: None,
            })
            .await
            .unwrap();
    }

    let socket = TcpSocket::new_v4().unwrap();
    socket
        .bind(format!("{FLOODER_ADDR}:0").parse().unwrap())
        .unwrap();
    let mut stream = socket.connect(target).await.unwrap();
    stream.write_all(&FLOODER_OPEN).await.unwrap();
    read_bgp_message_bytes(&mut stream).await.unwrap(); // OPEN
    stream
        .write_all(&KeepaliveMessage {}.serialize())
        .await
        .unwrap();

    let (mut read, write) = stream.into_split();
    let (rr_tx, rr_rx) = mpsc::unbounded_channel();
    let format = MessageFormat {
        use_4byte_asn: true,
        add_path: AfiSafiMask::NONE,
        afi_safis: AfiSafiMask::ALL,
        is_ebgp: true,
        enhanced_rr: true,
        extended_next_hop: AfiSafiMask::NONE,
    };
    tokio::spawn(async move {
        while let Ok(msg) = read_bgp_message(&mut read, format).await {
            if let BgpMessage::RouteRefresh(rr) = msg {
                let _ = rr_tx.send(rr.subtype);
            }
        }
    });
    (write, rr_rx)
}

/// A burst of ROUTE-REFRESH from one peer must not delay another peer's
/// UPDATEs by one full resend per request.
#[tokio::test]
async fn test_route_refresh_flood_latency() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let mut bgpd = BgpdProcess::spawn(65000, Ipv4Addr::new(1, 1, 1, 1))
        .await
        .unwrap();
    let mut client = bgpd.connect_grpc().await.unwrap();
    let target: SocketAddr = format!("127.0.0.1:{}", bgpd.bgp_port).parse().unwrap();
    create_load_test_policies(&mut client).await;

    let mut upstream = establish_upstream_peers(&target.to_string(), &mut client, 1)
        .await
        .pop()
        .unwrap();
    let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), TABLE_ROUTES, 24);
    announce(&mut upstream, &table).await;
    wait_for_routes(&mut client, TABLE_ROUTES).await;

    let (mut flooder, mut rr_rx) = connect_flooder(&mut client, target).await;

    // Time one resend
    let start = Instant::now();
    flooder.write_all(&ROUTE_REFRESH).await.unwrap();
    assert_eq!(rr_rx.recv().await, Some(RouteRefreshSubtype::BoRR));
    assert_eq!(rr_rx.recv().await, Some(RouteRefreshSubtype::EoRR));
    let one_resend = start.elapsed();

    // Send a burst. Once its first resend starts, the burst is queued ahead
    // of anything the upstream peer sends next.
    flooder
        .write_all(&ROUTE_REFRESH.repeat(REQUESTS))
        .await
        .unwrap();
    assert_eq!(rr_rx.recv().await, Some(RouteRefreshSubtype::BoRR));

    // Time a new upstream route
    let start = Instant::now();
    let new_route = generate_test_routes(Ipv4Addr::new(200, 0, 0, 0), 1, 24);
    announce(&mut upstream, &new_route).await;
    wait_for_routes(&mut client, TABLE_ROUTES + 1).await;
    let delay = start.elapsed();

    tracing::info!("one resend: {one_resend:?}, new route after {REQUESTS} requests: {delay:?}");
    // One resend per request would take about REQUESTS * one_resend
    assert!(
        delay < one_resend * 10,
        "new route took {delay:?}, one resend takes {one_resend:?}"
    );

    bgpd.kill();
}

/// BoRR/EoRR from a peer without routes must not scan the whole Loc-RIB.
#[tokio::test]
async fn test_borr_eorr_flood_latency() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let mut bgpd = BgpdProcess::spawn(65000, Ipv4Addr::new(1, 1, 1, 1))
        .await
        .unwrap();
    let mut client = bgpd.connect_grpc().await.unwrap();
    let target: SocketAddr = format!("127.0.0.1:{}", bgpd.bgp_port).parse().unwrap();
    create_load_test_policies(&mut client).await;

    let mut upstream = establish_upstream_peers(&target.to_string(), &mut client, 1)
        .await
        .pop()
        .unwrap();
    let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), TABLE_ROUTES, 24);
    let start = Instant::now();
    announce(&mut upstream, &table).await;
    wait_for_routes(&mut client, TABLE_ROUTES).await;
    let table_load_time = start.elapsed();

    let (mut flooder, mut rr_rx) = connect_flooder(&mut client, target).await;
    // Wait until the initial table is sent to the flooder
    flooder.write_all(&ROUTE_REFRESH).await.unwrap();
    assert_eq!(rr_rx.recv().await, Some(RouteRefreshSubtype::BoRR));
    assert_eq!(rr_rx.recv().await, Some(RouteRefreshSubtype::EoRR));

    // The flooder's route after the markers lands once all of them are
    // processed.
    let own = generate_test_routes(Ipv4Addr::new(201, 0, 0, 0), 1, 24);
    let mut burst = [BORR, EORR].concat().repeat(MARKER_PAIRS);
    burst.extend(flooder_update(own[0]));
    let start = Instant::now();
    flooder.write_all(&burst).await.unwrap();
    let new_route = generate_test_routes(Ipv4Addr::new(200, 0, 0, 0), 1, 24);
    announce(&mut upstream, &new_route).await;
    wait_for_routes(&mut client, TABLE_ROUTES + 2).await;
    let elapsed = start.elapsed();

    tracing::info!("table load: {table_load_time:?}, {MARKER_PAIRS} BoRR/EoRR pairs: {elapsed:?}");
    // A Loc-RIB scan per marker makes the flood take about 30 table loads
    assert!(
        elapsed < table_load_time * 3,
        "{MARKER_PAIRS} pairs took {elapsed:?}, table load took {table_load_time:?}"
    );

    bgpd.kill();
}
