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

//! BGP-side commit orchestration. `commit_config` validates the new config,
//! writes `rogg.conf`, then applies it in memory. Also converts between
//! `originate` config and Loc-RIB routes.
//! Disk primitives live in `crate::conf::fs`.

use super::Error;
use super::{rpki_cache_to_transport, BgpServer, SERVICE_KIND};
use crate::bgp::log::{error, info};
use crate::bgp::metrics;
use crate::bgp::policy::PolicyContext;
use crate::bgp::table::rib_loc::RouteDelta;
use crate::bgp::table::PathAttrs;
use crate::bgp::wire::ext_community::{format_extended_community, parse_extended_community};
use crate::bgp::wire::large_community::LargeCommunity;
use crate::bgp::wire::msg_update::{NextHopAddr, Origin};
use crate::bgp::wire::msg_update_types::{Aggregator, AsPathSegment, AsPathSegmentType};
use crate::conf::bgp::{BgpConfig, TelemetrySink};
use crate::conf::fs::write_service_block;
use crate::conf::language_bgp::{AsSegment, AsSegmentType, OriginateRoute, RouteOrigin};
use crate::net::IpNetwork;
use crate::telemetry::{EmfSink, JsonSink, Sink, Unit};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

/// A validated config and the policies built from it.
pub(crate) struct ValidatedConfig {
    config: BgpConfig,
    policy_ctx: PolicyContext,
}

/// Commit a whole config: `change_config` plus reload metrics.
pub(crate) async fn commit_config(
    server: &mut BgpServer,
    new_config: BgpConfig,
    bind_addr: SocketAddr,
) -> Result<(), Error> {
    let start = Instant::now();
    let result = change_config(server, new_config, bind_addr).await;
    let name = if result.is_ok() {
        metrics::CONFIG_RELOAD_SUCCESS_COUNT
    } else {
        metrics::CONFIG_RELOAD_FAILURE_COUNT
    };
    server.telemetry.metric(
        name,
        1,
        Unit::Count,
        &[],
        &[],
        &[("DurationMs", &start.elapsed().as_millis())],
    );
    result
}

/// Validate, write, apply. A failed validation or write changes nothing.
pub(crate) async fn change_config(
    server: &mut BgpServer,
    new_config: BgpConfig,
    bind_addr: SocketAddr,
) -> Result<(), Error> {
    let validated = validate_and_write(server, new_config)?;
    apply_config(server, validated, bind_addr).await;
    Ok(())
}

fn validate_and_write(server: &BgpServer, new_config: BgpConfig) -> Result<ValidatedConfig, Error> {
    let validated = validate_config(&server.config, new_config)?;
    write_config(server, &validated.config.to_conf_str())?;
    Ok(validated)
}

/// Validate everything in a new config that can fail to apply.
pub(crate) fn validate_config(old: &BgpConfig, new: BgpConfig) -> Result<ValidatedConfig, Error> {
    validate_changes(old, &new).map_err(Error::InvalidArgument)?;
    let policy_ctx = validate_values(&new).map_err(Error::InvalidArgument)?;
    Ok(ValidatedConfig {
        config: new,
        policy_ctx,
    })
}

/// Validate every value in `config` and build its policy context.
pub(crate) fn validate_values(config: &BgpConfig) -> Result<PolicyContext, String> {
    config.validate()?;
    for cache in &config.rpki_caches {
        rpki_cache_to_transport(cache)?;
    }
    validate_originate(&config.originate)?;
    PolicyContext::from_config(config)
}

/// Write the `service bgp` block `text` to `rogg.conf`. No-op without a
/// config file.
fn write_config(server: &BgpServer, text: &str) -> Result<(), Error> {
    let Some(path) = &server.config_path else {
        return Ok(());
    };
    write_service_block(path, SERVICE_KIND, text).map_err(|e| {
        error!(error = %e, "failed to write rogg.conf");
        Error::Internal(format!("failed to write rogg.conf: {}", e))
    })
}

/// Apply a validated config in memory. Runtime failures, such as a
/// listener bind, are logged.
async fn apply_config(server: &mut BgpServer, validated: ValidatedConfig, bind_addr: SocketAddr) {
    let ValidatedConfig { config, policy_ctx } = validated;
    let old_config = server.config.clone();
    server.policy_ctx = policy_ctx;
    let changed_policy_peers = server.reconfigure_peers(&config, bind_addr).await;
    server
        .reconfigure_originate_routes(&old_config, &config)
        .await;
    server.reconfigure_bmp_servers(&old_config, &config);
    server.reconfigure_rpki_caches(&old_config, &config);
    server.reconfigure_prometheus(&config);

    let old_sink = old_config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.sink.as_ref());
    let new_sink = config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.sink.as_ref());
    if old_sink != new_sink {
        server.telemetry.set_sink(build_telemetry_sink(&config));
    }

    let policies_changed = old_config.policy_definitions != config.policy_definitions
        || old_config.defined_sets != config.defined_sets;
    server.config = config;
    let peers = if policies_changed {
        server.peers.keys().copied().collect()
    } else {
        changed_policy_peers
    };
    if !peers.is_empty() {
        refresh_peers(server, &peers).await;
    }
}

/// Rebuild the peers' policies, re-run import on their Adj-RIB-In and
/// resend exports.
async fn refresh_peers(server: &mut BgpServer, peer_ips: &[IpAddr]) {
    let mut delta = RouteDelta::new();
    for peer_ip in peer_ips {
        server.refresh_peer_policies(*peer_ip);
        delta.extend(server.reapply_import_policy(*peer_ip, None));
    }
    if delta.has_changes() {
        server.propagate_routes(delta).await;
    }
    for peer_ip in peer_ips {
        let families = server
            .peers
            .get(peer_ip)
            .and_then(|peer| peer.established_conn())
            .and_then(|conn| conn.capabilities.as_ref())
            .map(|caps| caps.afi_safis())
            .unwrap_or_default();
        for family in families {
            server.resend_routes_to_peer(*peer_ip, family.afi, family.safi);
        }
    }
    info!(
        peers = peer_ips.len(),
        "policies refreshed after config change"
    );
}

/// Map telemetry config to a metric sink. Shared by daemon startup and
/// config commit (hot reload).
pub fn build_telemetry_sink(config: &BgpConfig) -> Option<Arc<dyn Sink>> {
    match config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.sink.as_ref())
    {
        Some(TelemetrySink::Json) => Some(Arc::new(JsonSink::new())),
        Some(TelemetrySink::CloudwatchEmf { namespace }) => {
            Some(Arc::new(EmfSink::new(namespace.clone())))
        }
        None => None,
    }
}

/// Reject changes to fields that require a daemon restart: identity (asn,
/// router-id) and the bound listener addresses.
fn validate_changes(old: &BgpConfig, new: &BgpConfig) -> Result<(), String> {
    if old.asn != new.asn {
        return Err("changing 'asn' requires daemon restart".into());
    }
    if old.router_id != new.router_id {
        return Err("changing 'router-id' requires daemon restart".into());
    }
    if old.listen_addr != new.listen_addr {
        return Err("changing 'listen-addr' requires daemon restart".into());
    }
    if old.grpc_listen_addr != new.grpc_listen_addr {
        return Err("changing 'grpc-listen-addr' requires daemon restart".into());
    }
    Ok(())
}

/// Replace the `originate` entries for these prefixes and save the
/// config. A prefix listed twice keeps its last entry.
pub(crate) async fn save_originates(
    server: &mut BgpServer,
    entries: Vec<(IpNetwork, OriginateRoute)>,
    bind_addr: SocketAddr,
) -> Result<(), Error> {
    let last: HashMap<IpNetwork, usize> = entries
        .iter()
        .enumerate()
        .map(|(idx, (prefix, _))| (*prefix, idx))
        .collect();
    let mut new_config = server.config.clone();
    remove_originates(&mut new_config, |prefix| last.contains_key(prefix));
    new_config.originate.extend(
        entries
            .into_iter()
            .enumerate()
            .filter(|(idx, (prefix, _))| last.get(prefix) == Some(idx))
            .map(|(_, (_, entry))| entry),
    );
    if new_config.originate == server.config.originate {
        return Ok(());
    }
    info!(
        count = new_config.originate.len(),
        "saving originated routes via request"
    );
    change_config(server, new_config, bind_addr).await
}

/// Remove the `originate` entry for a prefix and save the config. Returns
/// whether there was one.
pub(crate) async fn remove_originate(
    server: &mut BgpServer,
    prefix: &IpNetwork,
    bind_addr: SocketAddr,
) -> Result<bool, Error> {
    let mut new_config = server.config.clone();
    if !remove_originates(&mut new_config, |other| other == prefix) {
        return Ok(false);
    }
    change_config(server, new_config, bind_addr).await?;
    Ok(true)
}

/// Remove the `originate` entries whose prefix matches. Returns whether there
/// were any.
fn remove_originates(config: &mut BgpConfig, matches: impl Fn(&IpNetwork) -> bool) -> bool {
    let before = config.originate.len();
    config.originate.retain(|entry| {
        IpNetwork::from_str(&entry.prefix).map_or(true, |prefix| !matches(&prefix))
    });
    config.originate.len() != before
}

impl OriginateRoute {
    /// The prefix and path attributes of this entry.
    pub(crate) fn to_route(&self) -> Result<(IpNetwork, PathAttrs), String> {
        let prefix = IpNetwork::from_str(&self.prefix)
            .map_err(|err| format!("invalid prefix '{}': {}", self.prefix, err))?;
        let addr: IpAddr = self
            .nexthop
            .parse()
            .map_err(|_| format!("invalid nexthop '{}'", self.nexthop))?;
        let next_hop = match (addr, self.link_local) {
            (IpAddr::V4(v4), None) => NextHopAddr::Ipv4(v4),
            (IpAddr::V6(v6), None) => NextHopAddr::Ipv6(v6),
            (IpAddr::V6(global), Some(link_local)) => {
                NextHopAddr::Ipv6WithLinkLocal(global, link_local)
            }
            (IpAddr::V4(_), Some(_)) => return Err("link-local needs an IPv6 nexthop".to_string()),
        };
        let extended_communities = self
            .ext_communities
            .iter()
            .map(|value| {
                parse_extended_community(value)
                    .map_err(|err| format!("invalid ext-community '{}': {}", value, err))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let attrs = PathAttrs {
            origin: match self.origin {
                RouteOrigin::Igp => Origin::IGP,
                RouteOrigin::Egp => Origin::EGP,
                RouteOrigin::Incomplete => Origin::INCOMPLETE,
            },
            as_path: self
                .as_path
                .iter()
                .map(|seg| AsPathSegment {
                    segment_type: match seg.segment_type {
                        AsSegmentType::Sequence => AsPathSegmentType::AsSequence,
                        AsSegmentType::Set => AsPathSegmentType::AsSet,
                        AsSegmentType::ConfedSequence => AsPathSegmentType::AsConfedSequence,
                        AsSegmentType::ConfedSet => AsPathSegmentType::AsConfedSet,
                    },
                    asn_list: seg.asns.clone(),
                })
                .collect(),
            local_pref: self.local_pref,
            med: self.med,
            atomic_aggregate: self.atomic_aggregate,
            aggregator: self
                .aggregator
                .map(|(asn, ip_addr)| Aggregator { asn, ip_addr }),
            communities: self.communities.clone(),
            extended_communities,
            large_communities: self
                .large_communities
                .iter()
                .map(|&(ga, ld1, ld2)| LargeCommunity::new(ga, ld1, ld2))
                .collect(),
            originator_id: self.originator_id,
            cluster_list: self.cluster_list.clone(),
            ..PathAttrs::local(next_hop)
        };
        Ok((prefix, attrs))
    }

    /// The entry for a route. Fails for attributes the config can't hold:
    /// unknown attributes and a BGP-LS attribute.
    pub(crate) fn from_route(prefix: &IpNetwork, attrs: &PathAttrs) -> Result<Self, String> {
        if !attrs.unknown_attrs.is_empty() {
            return Err("routes with unknown attributes can't be saved to the config".to_string());
        }
        if attrs.ls_attr.is_some() {
            return Err("an IP route can't carry a BGP-LS attribute".to_string());
        }
        let (nexthop, link_local) = match attrs.next_hop {
            NextHopAddr::Ipv4(addr) => (addr.to_string(), None),
            NextHopAddr::Ipv6(addr) => (addr.to_string(), None),
            NextHopAddr::Ipv6WithLinkLocal(global, link_local) => {
                (global.to_string(), Some(link_local))
            }
        };
        Ok(Self {
            prefix: prefix.to_string(),
            nexthop,
            link_local,
            origin: match attrs.origin {
                Origin::IGP => RouteOrigin::Igp,
                Origin::EGP => RouteOrigin::Egp,
                Origin::INCOMPLETE => RouteOrigin::Incomplete,
            },
            as_path: attrs
                .as_path
                .iter()
                .map(|seg| AsSegment {
                    segment_type: match seg.segment_type {
                        AsPathSegmentType::AsSequence => AsSegmentType::Sequence,
                        AsPathSegmentType::AsSet => AsSegmentType::Set,
                        AsPathSegmentType::AsConfedSequence => AsSegmentType::ConfedSequence,
                        AsPathSegmentType::AsConfedSet => AsSegmentType::ConfedSet,
                    },
                    asns: seg.asn_list.clone(),
                })
                .collect(),
            med: attrs.med,
            local_pref: attrs.local_pref,
            atomic_aggregate: attrs.atomic_aggregate,
            aggregator: attrs.aggregator.as_ref().map(|agg| (agg.asn, agg.ip_addr)),
            communities: attrs.communities.clone(),
            ext_communities: attrs
                .extended_communities
                .iter()
                .map(|value| format_ext_community(*value))
                .collect(),
            large_communities: attrs
                .large_communities
                .iter()
                .map(|lc| (lc.global_admin, lc.local_data_1, lc.local_data_2))
                .collect(),
            originator_id: attrs.originator_id,
            cluster_list: attrs.cluster_list.clone(),
        })
    }
}

/// Check every `originate` entry and that no prefix is listed twice.
pub(crate) fn validate_originate(entries: &[OriginateRoute]) -> Result<(), String> {
    let mut prefixes = HashSet::new();
    for entry in entries {
        let (prefix, _) = entry.to_route()?;
        if !prefixes.insert(prefix) {
            return Err(format!("originate {} is listed twice", prefix));
        }
    }
    Ok(())
}

/// An extended community in a form that parses back to the same value.
fn format_ext_community(value: u64) -> String {
    let text = format_extended_community(value);
    match parse_extended_community(&text) {
        Ok(parsed) if parsed == value => text,
        _ => format!("0x{:016x}", value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::bgp::TelemetryConfig;
    use std::net::Ipv4Addr;
    use AsPathSegmentType::{AsSequence, AsSet};

    fn seg(segment_type: AsPathSegmentType, asns: &[u32]) -> AsPathSegment {
        AsPathSegment {
            segment_type,
            asn_list: asns.to_vec(),
        }
    }

    #[test]
    fn test_build_telemetry_sink() {
        let mut config = BgpConfig::default();
        assert!(build_telemetry_sink(&config).is_none());

        config.telemetry = Some(TelemetryConfig {
            sink: None,
            prometheus: None,
        });
        assert!(build_telemetry_sink(&config).is_none());

        config.telemetry = Some(TelemetryConfig {
            sink: Some(TelemetrySink::Json),
            prometheus: None,
        });
        assert!(build_telemetry_sink(&config).is_some());

        config.telemetry = Some(TelemetryConfig {
            sink: Some(TelemetrySink::CloudwatchEmf {
                namespace: "Rogg/Bgpgg".to_string(),
            }),
            prometheus: None,
        });
        assert!(build_telemetry_sink(&config).is_some());
    }

    #[test]
    fn test_originate_round_trip() {
        let next_hop = NextHopAddr::Ipv6WithLinkLocal(
            "2001:db8::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        );
        let attrs = PathAttrs {
            origin: Origin::EGP,
            as_path: vec![seg(AsSequence, &[65010, 65020]), seg(AsSet, &[65030])],
            local_pref: Some(200),
            med: Some(50),
            atomic_aggregate: true,
            aggregator: Some(Aggregator {
                asn: 65001,
                ip_addr: Ipv4Addr::new(1, 1, 1, 1),
            }),
            communities: vec![65000 << 16 | 100, 0xFFFFFF01],
            extended_communities: vec![
                parse_extended_community("rt:65000:1").unwrap(),
                0x4304_0000_0000_0001,
            ],
            large_communities: vec![LargeCommunity::new(65000, 1, 2)],
            originator_id: Some(Ipv4Addr::new(1, 1, 1, 1)),
            cluster_list: vec![Ipv4Addr::new(2, 2, 2, 2), Ipv4Addr::new(3, 3, 3, 3)],
            ..PathAttrs::local(next_hop)
        };
        let local = PathAttrs::local(NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)));
        for (prefix, attrs) in [("2001:db8:1::/48", attrs), ("10.0.0.0/24", local)] {
            let prefix = IpNetwork::from_str(prefix).unwrap();
            let entry = OriginateRoute::from_route(&prefix, &attrs).unwrap();
            assert_eq!(entry.to_route().unwrap(), (prefix, attrs));
        }
    }

    #[test]
    fn test_originate_invalid() {
        let base = OriginateRoute {
            prefix: "10.0.0.0/24".to_string(),
            nexthop: "192.168.1.1".to_string(),
            ..Default::default()
        };
        let cases = vec![
            OriginateRoute {
                prefix: "10.0.0.0/33".to_string(),
                ..base.clone()
            },
            OriginateRoute {
                nexthop: "x".to_string(),
                ..base.clone()
            },
            OriginateRoute {
                link_local: Some("fe80::1".parse().unwrap()),
                ..base.clone()
            },
            OriginateRoute {
                ext_communities: vec!["xx:1:2".to_string()],
                ..base.clone()
            },
        ];
        for entry in cases {
            assert!(entry.to_route().is_err(), "{:?}", entry);
        }
        let twice = vec![
            base.clone(),
            OriginateRoute {
                nexthop: "192.168.1.2".to_string(),
                ..base.clone()
            },
        ];
        assert!(validate_originate(&twice).is_err());
    }
}
