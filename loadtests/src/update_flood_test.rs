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

//! Load test for a peer flooding UPDATEs.

use crate::generate_test_routes;
use crate::utils::{
    announce, create_load_test_policies, establish_upstream_peers, wait_for_routes, BgpClient,
    BgpdProcess,
};
use rogg::bgp::grpc::proto::{GetServerInfoRequest, ListRoutesRequest, RibType};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::time::sleep;

const FLOOD_ROUTES: usize = 1_000_000;
const PROBE_PEER: &str = "127.0.0.2";

/// Routes in the Adj-RIB-In of the probe peer.
async fn probe_routes(client: &mut BgpClient) -> usize {
    client
        .list_routes(ListRoutesRequest {
            rib_type: Some(RibType::AdjIn as i32),
            peer_address: Some(PROBE_PEER.to_string()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .routes
        .len()
}

/// A peer flooding UPDATEs must not delay another peer's route until the
/// whole flood is processed.
#[tokio::test]
async fn test_update_flood_latency() {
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

    let mut peers = establish_upstream_peers(&target.to_string(), &mut client, 2).await;
    let mut probe = peers.pop().unwrap();
    let mut flooder = peers.pop().unwrap();

    let start = Instant::now();
    let flood = tokio::spawn(async move {
        let table = generate_test_routes(Ipv4Addr::new(10, 0, 0, 0), FLOOD_ROUTES, 32);
        announce(&mut flooder, &table).await;
        flooder
    });

    // Let the flood get going
    loop {
        let info = client
            .get_server_info(GetServerInfoRequest {})
            .await
            .unwrap()
            .into_inner();
        if info.num_routes >= FLOOD_ROUTES as u64 / 10 {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }

    let probe_start = Instant::now();
    let route = generate_test_routes(Ipv4Addr::new(200, 0, 0, 0), 1, 24);
    announce(&mut probe, &route).await;
    while probe_routes(&mut client).await == 0 {
        sleep(Duration::from_millis(10)).await;
    }
    let probe_delay = probe_start.elapsed();

    wait_for_routes(&mut client, FLOOD_ROUTES + 1).await;
    let flood_time = start.elapsed();
    let _flooder = flood.await.unwrap();

    tracing::info!("{FLOOD_ROUTES} routes: {flood_time:?}, probe route: {probe_delay:?}");
    assert!(
        probe_delay * 10 < flood_time,
        "probe route took {probe_delay:?}, flood took {flood_time:?}"
    );

    bgpd.kill();
}
