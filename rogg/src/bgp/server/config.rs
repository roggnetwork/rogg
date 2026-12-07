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
//! writes `rogg.conf`, then applies it in memory.
//! Disk primitives live in `crate::conf::fs`.

use super::Error;
use super::{parse_prefix_and_nexthop, rpki_cache_to_transport, BgpServer};
use crate::bgp::log::{error, info};
use crate::bgp::metrics;
use crate::bgp::policy::PolicyContext;
use crate::conf::bgp::{BgpConfig, TelemetrySink};
use crate::conf::fs::persist_service_config;
use crate::conf::language::Service;
use crate::telemetry::{EmfSink, JsonSink, Sink, Unit};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

/// A validated config and the policies built from it.
pub(crate) struct ValidatedConfig {
    config: BgpConfig,
    policy_ctx: PolicyContext,
}

/// Validate, write, apply. A failed validation or write changes nothing.
pub(crate) async fn commit_config(
    server: &mut BgpServer,
    new_config: BgpConfig,
    bind_addr: SocketAddr,
) -> Result<(), Error> {
    let start = Instant::now();
    let result = match validate_and_write(server, new_config) {
        Ok(validated) => {
            apply_config(server, validated, bind_addr).await;
            Ok(())
        }
        Err(e) => Err(e),
    };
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

fn validate_and_write(server: &BgpServer, new_config: BgpConfig) -> Result<ValidatedConfig, Error> {
    let validated = validate_config(&server.config, new_config)?;
    write_config(server, &validated.config)?;
    Ok(validated)
}

/// Validate everything in a new config that can fail to apply.
pub(crate) fn validate_config(old: &BgpConfig, new: BgpConfig) -> Result<ValidatedConfig, Error> {
    for peer in &new.peers {
        peer.validate().map_err(Error::InvalidArgument)?;
    }
    for entry in &new.originate {
        parse_prefix_and_nexthop(&entry.prefix, &entry.nexthop).map_err(Error::InvalidArgument)?;
    }
    validate_changes(old, &new).map_err(Error::InvalidArgument)?;
    validate_addresses(&new).map_err(Error::InvalidArgument)?;
    let policy_ctx = PolicyContext::from_config(&new).map_err(Error::InvalidArgument)?;
    Ok(ValidatedConfig {
        config: new,
        policy_ctx,
    })
}

/// Validate the BMP, RPKI and Prometheus addresses.
fn validate_addresses(config: &BgpConfig) -> Result<(), String> {
    for bmp in &config.bmp_servers {
        bmp.address
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid BMP server address '{}': {}", bmp.address, e))?;
    }
    for cache in &config.rpki_caches {
        cache
            .address
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid RPKI cache address '{}': {}", cache.address, e))?;
        rpki_cache_to_transport(cache)?;
    }
    if let Some(prometheus) = config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.prometheus.as_ref())
    {
        prometheus.listen.parse::<SocketAddr>().map_err(|e| {
            format!(
                "invalid prometheus listen address '{}': {}",
                prometheus.listen, e
            )
        })?;
    }
    Ok(())
}

/// Write `config` to `rogg.conf`. No-op without a config file.
fn write_config(server: &BgpServer, config: &BgpConfig) -> Result<(), Error> {
    let Some(path) = &server.config_path else {
        return Ok(());
    };
    let service = Service::Bgp(config.to_bgp_service_body());
    persist_service_config(path, service).map_err(|e| {
        error!(error = %e, "failed to write rogg.conf");
        Error::Internal(format!("failed to write rogg.conf: {}", e))
    })
}

/// Apply a validated config in memory.
async fn apply_config(server: &mut BgpServer, validated: ValidatedConfig, bind_addr: SocketAddr) {
    let ValidatedConfig { config, policy_ctx } = validated;
    let old_config = server.config.clone();
    server.policy_ctx = policy_ctx;
    if let Err(e) = reconfigure_all(server, &old_config, &config, bind_addr).await {
        error!(error = %e, "reconfigure failed after validation passed");
    }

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
    if policies_changed {
        reapply_policies(server).await;
    }
}

/// Rebuild every peer's policies, re-run import and resend exports.
async fn reapply_policies(server: &mut BgpServer) {
    let peer_ips: Vec<IpAddr> = server.peers.keys().copied().collect();
    for peer_ip in &peer_ips {
        server.refresh_peer_policies(*peer_ip);
    }
    let delta = server.reevaluate_routes(None);
    if delta.has_changes() {
        server.propagate_routes(delta).await;
    }
    for peer_ip in &peer_ips {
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
    info!("policies reapplied after config change");
}

/// Persist `server.config` to `server.config_path`. Used by the
/// gRPC-imperative path which mutates `self.config` in place and asks the
/// operator (or `auto-save`) to flush on demand.
pub(crate) fn save_config(server: &BgpServer) -> Result<(), Error> {
    let path = server.config_path.as_ref().ok_or(Error::NoConfigFile)?;
    let service = Service::Bgp(server.config.to_bgp_service_body());
    persist_service_config(path, service)
        .map_err(|e| Error::Internal(format!("failed to persist rogg.conf: {}", e)))
}

/// Apply the new config to runtime, one subsystem at a time. First failure
/// aborts the rest and bubbles up; runtime is left in whatever partial state
/// the failure produced.
async fn reconfigure_all(
    server: &mut BgpServer,
    old: &BgpConfig,
    new: &BgpConfig,
    bind_addr: SocketAddr,
) -> Result<(), String> {
    server.reconfigure_peers(new, bind_addr).await;
    server.reconfigure_originate_routes(old, new).await;
    server.reconfigure_bmp_servers(old, new).await?;
    server.reconfigure_rpki_caches(old, new).await?;
    server.reconfigure_prometheus(new)?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::{build_telemetry_sink, BgpConfig, TelemetrySink};
    use crate::conf::bgp::TelemetryConfig;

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
}
