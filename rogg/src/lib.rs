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

//! Run rogg routing protocols in your own program and drive them with typed
//! calls. No daemon or gRPC needed.
//!
//! Each protocol is a module behind a cargo feature of the same name. Today
//! there is `bgp` (on by default). Shared by all protocols: `conf` (the
//! `rogg.conf` language and config model), `net` (address types, sockets) and
//! `telemetry` (metric sinks).
//!
//! ```no_run
//! use rogg::bgp::{Config, NextHopAddr, PathAttrs, PeerConfig, RouteKey, Server};
//! use std::net::{IpAddr, Ipv4Addr};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let bgp = Server::start(Config::new(65001, Ipv4Addr::new(1, 1, 1, 1))).await?;
//! bgp.add_peer(PeerConfig::new("192.0.2.2".parse()?, 65002)).await?;
//!
//! let next_hop: IpAddr = "192.0.2.1".parse()?;
//! let prefix = RouteKey::Prefix("10.0.0.0/24".parse()?);
//! bgp.add_route(prefix, PathAttrs::local(NextHopAddr::from(next_hop))).await?;
//!
//! bgp.shutdown().await?;
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "bgp")]
pub mod bgp;
pub mod conf;
pub mod net;
#[cfg(feature = "telemetry")]
pub mod telemetry;
