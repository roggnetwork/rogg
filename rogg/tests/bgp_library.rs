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

use rogg::bgp::{
    ActionsConfig, Afi, AfiSafi, BgpState, Config, Error, NextHopAddr, PathAttrs, PeerConfig,
    PolicyDirection, RouteKey, RouteSource, Safi, Server, StatementConfig, Table,
};
use rogg::net::IpNetwork;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::time::{sleep, Instant};

async fn poll_until<F, Fut>(mut check: F, msg: &str)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(30);
    while !check().await {
        assert!(Instant::now() < deadline, "{msg}");
        sleep(Duration::from_millis(50)).await;
    }
}

async fn start(asn: u32, ip: Ipv4Addr) -> Server {
    let mut config = Config::new(asn, ip).with_listen_addr(SocketAddr::new(IpAddr::V4(ip), 0));
    config.connect_retry_secs = 1;
    Server::start(config).await.unwrap()
}

// Two servers built only from the rogg facade peer with each other, and a
// route one announces reaches the other.
#[tokio::test]
async fn test_peer_and_announce() {
    let ip1 = Ipv4Addr::new(127, 0, 0, 1);
    let ip2 = Ipv4Addr::new(127, 0, 0, 2);
    let bgp1 = start(65001, ip1).await;
    let bgp2 = start(65002, ip2).await;
    let port1 = bgp1.server_info().await.unwrap().listen_port;
    let port2 = bgp2.server_info().await.unwrap().listen_port;

    for (bgp, local_ip, peer_ip, asn, port) in [
        (&bgp1, ip1, ip2, 65002, port2),
        (&bgp2, ip2, ip1, 65001, port1),
    ] {
        bgp.add_peer(PeerConfig {
            port,
            local_addr: Some(IpAddr::V4(local_ip)),
            ..PeerConfig::new(IpAddr::V4(peer_ip), asn)
        })
        .await
        .unwrap();
    }
    // eBGP sends and accepts nothing without a policy (RFC 8212).
    let permit_all = StatementConfig {
        name: None,
        conditions: Default::default(),
        actions: ActionsConfig {
            accept: Some(true),
            ..Default::default()
        },
    };
    let ipv4_unicast = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
    for (bgp, peer_ip, direction) in [
        (&bgp1, ip2, PolicyDirection::Export),
        (&bgp2, ip1, PolicyDirection::Import),
    ] {
        bgp.add_policy("permit-all".into(), vec![permit_all.clone()])
            .await
            .unwrap();
        bgp.set_policy_assignment(
            IpAddr::V4(peer_ip),
            ipv4_unicast,
            direction,
            vec!["permit-all".into()],
            None,
        )
        .await
        .unwrap();
    }
    poll_until(
        || async {
            bgp1.peer(IpAddr::V4(ip2))
                .await
                .is_ok_and(|peer| peer.state == BgpState::Established)
        },
        "Timeout waiting for peer to establish",
    )
    .await;

    let prefix: IpNetwork = "10.0.0.0/24".parse().unwrap();
    let next_hop = NextHopAddr::from(IpAddr::V4(ip1));
    bgp1.add_route(RouteKey::Prefix(prefix), PathAttrs::local(next_hop))
        .await
        .unwrap();

    poll_until(
        || async {
            let routes = bgp2.routes(Table::Loc, None).await.unwrap();
            routes.iter().any(|route| {
                route.key == RouteKey::Prefix(prefix)
                    && route.paths.iter().any(|path| {
                        matches!(path.source(), RouteSource::Ebgp { peer_ip, .. } if peer_ip == IpAddr::V4(ip1))
                            && path.as_path().iter().any(|seg| seg.asn_list == vec![65001])
                    })
            })
        },
        "Timeout waiting for route on server 2",
    )
    .await;

    bgp1.shutdown().await.unwrap();
    bgp2.shutdown().await.unwrap();
    assert_eq!(bgp1.peers().await.unwrap_err(), Error::Stopped);
}
