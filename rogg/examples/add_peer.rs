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

//! Start a BGP server in this process, add one peer and announce a route.
//!
//! cargo run -p rogg --example add_peer -- <peer-ip> <peer-asn>

use rogg::bgp::{
    ActionsConfig, Afi, AfiSafi, Config, NextHopAddr, PathAttrs, PeerConfig, PolicyDirection,
    RouteKey, Safi, Server, StatementConfig,
};
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let peer_ip: IpAddr = args.get(1).map_or("127.0.0.2", String::as_str).parse()?;
    let peer_asn: u32 = args.get(2).map_or("65002", String::as_str).parse()?;

    // Port 1179 so the example runs without root.
    let listen: SocketAddr = "0.0.0.0:1179".parse()?;
    let config = Config::new(65001, Ipv4Addr::new(1, 1, 1, 1)).with_listen_addr(listen);
    let bgp = Server::start(config).await?;

    bgp.add_peer(PeerConfig::new(peer_ip, peer_asn)).await?;
    let peer = bgp.peer(peer_ip).await?;
    println!("peer {} AS{} is {:?}", peer_ip, peer_asn, peer.state);

    // eBGP peers get no routes without an export policy (RFC 8212).
    let permit_all = StatementConfig {
        name: None,
        conditions: Default::default(),
        actions: ActionsConfig {
            accept: Some(true),
            ..Default::default()
        },
    };
    bgp.add_policy("permit-all".into(), vec![permit_all])
        .await?;
    bgp.set_policy_assignment(
        peer_ip,
        AfiSafi::new(Afi::Ipv4, Safi::Unicast),
        PolicyDirection::Export,
        vec!["permit-all".into()],
        None,
    )
    .await?;

    let next_hop: IpAddr = "192.0.2.1".parse()?;
    let prefix = RouteKey::Prefix("10.0.0.0/24".parse()?);
    bgp.add_route(prefix, PathAttrs::local(NextHopAddr::from(next_hop)))
        .await?;
    println!("announced 10.0.0.0/24");

    println!("running, Ctrl-C to stop");
    tokio::signal::ctrl_c().await?;
    bgp.shutdown().await?;
    Ok(())
}
