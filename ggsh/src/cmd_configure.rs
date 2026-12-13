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

use std::collections::BTreeSet;
use std::str::FromStr;

use rogg::bgp::ConfigSnapshot;
use rogg::conf::bgp::{Afi, Safi};
use rogg::conf::language::{
    lines, parse, push_block, push_stmt, remove_stmts, set_stmt, stmts, Item, Root, Service,
};
use rogg::conf::language_bgp::{
    BgpLsBlock, BgpLsKey, BgpLsStmt, BgpServiceBody, BmpServerBlock, BmpServerKey, BmpServerStmt,
    BodyStmt, CloudwatchEmfBlock, CloudwatchEmfStmt, FamilyDirective, FamilyDirectiveKey,
    JsonBlock, OriginateRoute, PeerBlock, PeerKey, PeerStmt, PolicyBlock, PolicyRule,
    PrefixListBlock, PrefixListEntry, PrometheusBlock, PrometheusStmt, RpkiCacheBlock,
    RpkiCacheKey, RpkiCacheStmt, Setting, TelemetryBlock, TelemetryStmt, TopKey,
};
use tonic::Code;

use crate::parser::Command;
use crate::shell::{Candidate, Shell, ShellLevel};

pub async fn enter_configure(shell: &mut Shell) -> Result<(), String> {
    if shell.levels.last() != Some(&ShellLevel::Root) {
        return Err("already in configure mode".into());
    }
    let config = fetch_config(shell).await?;
    start_candidate(shell, config)?;
    shell.enter_level(ShellLevel::Configure)
}

/// Start a candidate from the daemon's config.
pub fn start_candidate(shell: &mut Shell, config: ConfigSnapshot) -> Result<(), String> {
    shell.candidate = Some(Candidate {
        config: parse_config(&config.text)?,
        running_config_hash: config.hash,
        edits: Vec::new(),
    });
    Ok(())
}

async fn fetch_config(shell: &mut Shell) -> Result<ConfigSnapshot, String> {
    let client = shell.bgp().await?;
    client
        .get_config()
        .await
        .map_err(|status| format!("failed to fetch config: {}", status.message()))
}

fn parse_config(text: &str) -> Result<Root, String> {
    if text.trim().is_empty() {
        return Ok(Root::default());
    }
    parse(text).map_err(|e| format!("failed to parse config: {}", e))
}

/// Apply the candidate with ApplyConfig. If the config changed since
/// `configure`, start over from the new config, replay the typed commands
/// and show the diff, so the operator can review and commit again.
pub async fn commit_configure(shell: &mut Shell) -> Result<(), String> {
    if !matches!(
        shell.levels.last(),
        Some(ShellLevel::Configure | ShellLevel::BgpService)
    ) {
        return Err("not in configure mode".into());
    }
    let candidate = shell
        .candidate
        .as_ref()
        .ok_or_else(|| "no candidate config".to_string())?;
    let text = candidate.config.to_string();
    let expected_hash = candidate.running_config_hash.clone();

    let result = {
        let client = shell.bgp().await?;
        client.apply_config(text, Some(expected_hash)).await
    };

    match result {
        Ok(_) => {
            // Pop everything above Root and drop the candidate.
            while !matches!(shell.levels.last(), Some(ShellLevel::Root) | None) {
                shell.levels.pop();
            }
            shell.exit_configure_mode();
            Ok(())
        }
        Err(status) if status.code() == Code::Aborted => {
            rebase_candidate(shell).await?;
            show_diff(shell).await?;
            Err(
                "config changed since configure: your commands were applied to the new \
                 config, review the diff and commit again"
                    .into(),
            )
        }
        Err(status) => Err(format!("commit failed: {}", status.message())),
    }
}

/// Fetch the current config and replay the typed commands on it.
async fn rebase_candidate(shell: &mut Shell) -> Result<(), String> {
    let config = fetch_config(shell).await?;
    rebase_onto(shell, config)
}

/// Replay the typed commands on `config`. If a command fails, the
/// candidate stays as it was.
fn rebase_onto(shell: &mut Shell, config: ConfigSnapshot) -> Result<(), String> {
    let old = shell.candidate.take();
    let edits = old
        .as_ref()
        .map(|candidate| candidate.edits.clone())
        .unwrap_or_default();
    let replayed = replay_edits(shell, config, edits);
    if replayed.is_err() {
        shell.candidate = old;
    }
    replayed
}

fn replay_edits(
    shell: &mut Shell,
    config: ConfigSnapshot,
    edits: Vec<(Command, Vec<String>)>,
) -> Result<(), String> {
    start_candidate(shell, config)?;
    for (cmd, args) in &edits {
        apply_edit(shell, *cmd, args).map_err(|e| {
            format!(
                "config changed since configure and a command failed on the new config: {}",
                e
            )
        })?;
    }
    if let Some(candidate) = shell.candidate.as_mut() {
        candidate.edits = edits;
    }
    Ok(())
}

pub async fn show_running_config(shell: &mut Shell) -> Result<(), String> {
    let config = fetch_config(shell).await?;
    print!("{}", config.text);
    Ok(())
}

pub fn show_candidate(shell: &mut Shell) -> Result<(), String> {
    let candidate = shell
        .candidate
        .as_ref()
        .ok_or_else(|| "no candidate config".to_string())?;
    print!("{}", candidate.config);
    Ok(())
}

pub async fn show_diff(shell: &mut Shell) -> Result<(), String> {
    let candidate = shell
        .candidate
        .as_ref()
        .map(|candidate| candidate.config.clone())
        .ok_or_else(|| "no candidate config".to_string())?;
    let running = parse_config(&fetch_config(shell).await?.text)?;

    let candidate_lines: BTreeSet<String> = flatten(&candidate).into_iter().collect();
    let running_lines: BTreeSet<String> = flatten(&running).into_iter().collect();

    for line in running_lines.difference(&candidate_lines) {
        println!("- {}", line);
    }
    for line in candidate_lines.difference(&running_lines) {
        println!("+ {}", line);
    }
    Ok(())
}

/// Apply one set/unset command to the candidate.
pub fn apply_edit(shell: &mut Shell, cmd: Command, args: &[String]) -> Result<(), String> {
    match cmd {
        Command::SetTop(key) => apply_set_top(shell, key, &args[0])?,
        Command::SetTopOriginate => apply_set_top_originate(shell, &args[0], &args[1])?,
        Command::SetPeer(key) => apply_set_peer(shell, key, &args[0], &args[1])?,
        Command::SetPeerFamily(directive) => {
            apply_set_peer_family(shell, directive, &args[0], &args[1], &args[2], &args[3])?
        }
        Command::SetPolicyMatch => apply_set_policy_match(shell, &args[0], &args[1], &args[2])?,
        Command::SetPolicyDefault => apply_set_policy_default(shell, &args[0], &args[1])?,
        Command::SetPrefixListEntry => apply_set_prefix_list_entry(shell, &args[0], &args[1])?,
        Command::SetBmpServer(key) => apply_set_bmp_server(shell, key, &args[0], &args[1])?,
        Command::SetRpkiCache(key) => apply_set_rpki_cache(shell, key, &args[0], &args[1])?,
        Command::SetBgpLs(key) => apply_set_bgp_ls(shell, key, &args[0])?,
        Command::SetTelemetryJson => apply_set_telemetry_json(shell)?,
        Command::SetTelemetryCloudwatchEmf => apply_set_telemetry_cloudwatch_emf(shell, &args[0])?,
        Command::SetTelemetryPrometheus => apply_set_telemetry_prometheus(shell)?,
        Command::SetTelemetryPrometheusListen => {
            apply_set_telemetry_prometheus_listen(shell, &args[0])?
        }

        Command::UnsetTop(key) => apply_unset_top(shell, key)?,
        Command::UnsetTopOriginate => apply_unset_top_originate(shell, &args[0])?,
        Command::UnsetPeer => apply_unset_peer(shell, &args[0])?,
        Command::UnsetPeerSetting(key) => apply_unset_peer_setting(shell, key, &args[0])?,
        Command::UnsetPeerFamily => apply_unset_peer_family(shell, &args[0], &args[1], &args[2])?,
        Command::UnsetPeerFamilyDirective(directive) => {
            apply_unset_peer_family_directive(shell, directive, &args[0], &args[1], &args[2])?
        }
        Command::UnsetPolicy => apply_unset_policy(shell, &args[0])?,
        Command::UnsetPrefixList => apply_unset_prefix_list(shell, &args[0])?,
        Command::UnsetPrefixListEntry => apply_unset_prefix_list_entry(shell, &args[0], &args[1])?,
        Command::UnsetBmpServer => apply_unset_bmp_server(shell, &args[0])?,
        Command::UnsetBmpServerSetting(key) => {
            apply_unset_bmp_server_setting(shell, key, &args[0])?
        }
        Command::UnsetRpkiCache => apply_unset_rpki_cache(shell, &args[0])?,
        Command::UnsetRpkiCacheSetting(key) => {
            apply_unset_rpki_cache_setting(shell, key, &args[0])?
        }
        Command::UnsetBgpLs => apply_unset_bgp_ls(shell)?,
        Command::UnsetBgpLsSetting(key) => apply_unset_bgp_ls_setting(shell, key)?,
        Command::UnsetTelemetry => apply_unset_telemetry(shell)?,
        Command::UnsetTelemetryJson => apply_unset_telemetry_json(shell)?,
        Command::UnsetTelemetryCloudwatchEmf => apply_unset_telemetry_cloudwatch_emf(shell)?,
        Command::UnsetTelemetryPrometheus => apply_unset_telemetry_prometheus(shell)?,
        Command::UnsetTelemetryPrometheusListen => apply_unset_telemetry_prometheus_listen(shell)?,
        _ => return Err(format!("{:?} is not a config edit", cmd)),
    }
    Ok(())
}

pub fn apply_set_top(shell: &mut Shell, key: TopKey, value: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let setting = Setting::parse(key.as_str(), Some(value))?;
    set_stmt(
        &mut body.items,
        BodyStmt::Setting(setting),
        |stmt| matches!(stmt, BodyStmt::Setting(old) if key.matches(old)),
    );
    Ok(())
}

pub fn apply_set_top_originate(
    shell: &mut Shell,
    prefix: &str,
    nexthop: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let route = OriginateRoute {
        prefix: prefix.to_string(),
        nexthop: nexthop.to_string(),
        ..Default::default()
    };
    let stmt = BodyStmt::Setting(Setting::Originate(Box::new(route)));
    set_stmt(&mut body.items, stmt, |stmt| is_originate(stmt, prefix));
    Ok(())
}

pub fn apply_set_peer(
    shell: &mut Shell,
    key: PeerKey,
    peer_name: &str,
    value: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let setting = Setting::parse(key.as_str(), Some(value))?;
    peer_mut(body, peer_name)?.set(key, setting);
    Ok(())
}

pub fn apply_set_peer_family(
    shell: &mut Shell,
    directive: FamilyDirectiveKey,
    peer_name: &str,
    afi_str: &str,
    safi_str: &str,
    name: &str,
) -> Result<(), String> {
    let afi = parse_afi(afi_str)?;
    let safi = parse_safi(safi_str)?;
    let body = bgp_body_mut(shell)?;
    let family = peer_mut(body, peer_name)?
        .family_mut(afi, safi)
        .ok_or_else(|| format!("family {} {} not found", afi_str, safi_str))?;
    let new = match directive {
        FamilyDirectiveKey::ExportPolicy => FamilyDirective::ExportPolicy(name.to_string()),
        FamilyDirectiveKey::ImportPolicy => FamilyDirective::ImportPolicy(name.to_string()),
    };
    set_stmt(&mut family.items, new, |old| directive.matches(old));
    Ok(())
}

pub fn apply_set_policy_match(
    shell: &mut Shell,
    name: &str,
    set: &str,
    action: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let policy = policy_mut(body, name)?;
    let rule = PolicyRule::Match {
        set_name: set.to_string(),
        action: action.to_string(),
    };
    set_stmt(
        &mut policy.items,
        rule,
        |rule| matches!(rule, PolicyRule::Match { set_name, .. } if set_name == set),
    );
    Ok(())
}

pub fn apply_set_policy_default(shell: &mut Shell, name: &str, action: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let policy = policy_mut(body, name)?;
    let rule = PolicyRule::Default {
        action: action.to_string(),
    };
    set_stmt(&mut policy.items, rule, |rule| {
        matches!(rule, PolicyRule::Default { .. })
    });
    Ok(())
}

pub fn apply_set_prefix_list_entry(
    shell: &mut Shell,
    name: &str,
    prefix: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let plist = prefix_list_mut(body, name)?;
    if !plist.prefixes().any(|entry| entry.prefix == prefix) {
        let entry = PrefixListEntry {
            prefix: prefix.to_string(),
            range: None,
        };
        push_stmt(&mut plist.items, entry);
    }
    Ok(())
}

pub fn apply_set_bmp_server(
    shell: &mut Shell,
    key: BmpServerKey,
    addr: &str,
    value: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let bmp = bmp_server_mut(body, addr)?;
    let stmt = match key {
        BmpServerKey::StatisticsTimeout => {
            BmpServerStmt::StatisticsTimeout(parse_value::<u64>(key.as_str(), value)?)
        }
    };
    set_stmt(&mut bmp.items, stmt, |_| true);
    Ok(())
}

pub fn apply_set_rpki_cache(
    shell: &mut Shell,
    key: RpkiCacheKey,
    addr: &str,
    value: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let rpki = rpki_cache_mut(body, addr)?;
    let stmt = RpkiCacheStmt::parse(key, value)?;
    set_stmt(&mut rpki.items, stmt, |old| old.key() == key);
    Ok(())
}

pub fn apply_set_bgp_ls(shell: &mut Shell, key: BgpLsKey, value: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let stmt = match key {
        BgpLsKey::InstanceId => BgpLsStmt::InstanceId(parse_value(key.as_str(), value)?),
        BgpLsKey::MaxLsEntries => BgpLsStmt::MaxLsEntries(parse_value(key.as_str(), value)?),
    };
    if body.bgp_ls().is_none() {
        push_block(&mut body.items, BodyStmt::BgpLs(BgpLsBlock::default()));
    }
    let block = body
        .bgp_ls_blocks_mut()
        .next()
        .ok_or_else(|| "bgp-ls not found".to_string())?;
    set_stmt(&mut block.items, stmt, |old| old.key() == key);
    Ok(())
}

pub fn apply_set_telemetry_json(shell: &mut Shell) -> Result<(), String> {
    let telemetry = telemetry_mut(bgp_body_mut(shell)?)?;
    if telemetry.cloudwatch_emf().is_some() {
        return Err(
            "json and cloudwatch-emf are mutually exclusive; unset telemetry cloudwatch-emf first"
                .into(),
        );
    }
    if !telemetry.json() {
        push_stmt(
            &mut telemetry.items,
            TelemetryStmt::Json(JsonBlock::default()),
        );
    }
    Ok(())
}

pub fn apply_set_telemetry_cloudwatch_emf(
    shell: &mut Shell,
    namespace: &str,
) -> Result<(), String> {
    let telemetry = telemetry_mut(bgp_body_mut(shell)?)?;
    if telemetry.json() {
        return Err(
            "json and cloudwatch-emf are mutually exclusive; unset telemetry json first".into(),
        );
    }
    let emf = CloudwatchEmfBlock {
        items: lines([CloudwatchEmfStmt::Namespace(namespace.to_string())]),
    };
    set_stmt(
        &mut telemetry.items,
        TelemetryStmt::CloudwatchEmf(emf),
        |stmt| matches!(stmt, TelemetryStmt::CloudwatchEmf(_)),
    );
    Ok(())
}

pub fn apply_set_telemetry_prometheus(shell: &mut Shell) -> Result<(), String> {
    prometheus_mut(bgp_body_mut(shell)?)?;
    Ok(())
}

pub fn apply_set_telemetry_prometheus_listen(shell: &mut Shell, addr: &str) -> Result<(), String> {
    let prometheus = prometheus_mut(bgp_body_mut(shell)?)?;
    set_stmt(
        &mut prometheus.items,
        PrometheusStmt::Listen(addr.to_string()),
        |_| true,
    );
    Ok(())
}

pub fn apply_unset_top(shell: &mut Shell, key: TopKey) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BodyStmt::Setting(old) if key.matches(old)),
    );
    if !removed {
        return Err(format!("{} not set", key.as_str()));
    }
    Ok(())
}

pub fn apply_unset_top_originate(shell: &mut Shell, prefix: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    if !remove_stmts(&mut body.items, |stmt| is_originate(stmt, prefix)) {
        return Err(format!("originate {} not set", prefix));
    }
    Ok(())
}

pub fn apply_unset_peer(shell: &mut Shell, peer_name: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BodyStmt::Peer(peer) if peer.name == peer_name),
    );
    if !removed {
        return Err(format!("peer {} not found", peer_name));
    }
    Ok(())
}

pub fn apply_unset_peer_setting(
    shell: &mut Shell,
    key: PeerKey,
    peer_name: &str,
) -> Result<(), String> {
    let peer = find_peer_mut(bgp_body_mut(shell)?, peer_name)?;
    if !peer.unset(key) {
        return Err(format!("{} not set on peer {}", key.as_str(), peer_name));
    }
    Ok(())
}

pub fn apply_unset_peer_family(
    shell: &mut Shell,
    peer_name: &str,
    afi_str: &str,
    safi_str: &str,
) -> Result<(), String> {
    let afi = parse_afi(afi_str)?;
    let safi = parse_safi(safi_str)?;
    let peer = find_peer_mut(bgp_body_mut(shell)?, peer_name)?;
    let removed = remove_stmts(
        &mut peer.items,
        |stmt| matches!(stmt, PeerStmt::Family(family) if family.afi == afi && family.safi == safi),
    );
    if !removed {
        return Err(format!(
            "family {} {} not set on peer {}",
            afi_str, safi_str, peer_name
        ));
    }
    Ok(())
}

pub fn apply_unset_peer_family_directive(
    shell: &mut Shell,
    directive: FamilyDirectiveKey,
    peer_name: &str,
    afi_str: &str,
    safi_str: &str,
) -> Result<(), String> {
    let afi = parse_afi(afi_str)?;
    let safi = parse_safi(safi_str)?;
    let peer = find_peer_mut(bgp_body_mut(shell)?, peer_name)?;
    let family = peer
        .families_mut()
        .find(|family| family.afi == afi && family.safi == safi)
        .ok_or_else(|| {
            format!(
                "family {} {} not set on peer {}",
                afi_str, safi_str, peer_name
            )
        })?;
    if !remove_stmts(&mut family.items, |old| directive.matches(old)) {
        return Err(format!(
            "{} policy not set on peer {} family {} {}",
            directive.as_str(),
            peer_name,
            afi_str,
            safi_str
        ));
    }
    Ok(())
}

pub fn apply_unset_policy(shell: &mut Shell, name: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BodyStmt::Policy(policy) if policy.name == name),
    );
    if !removed {
        return Err(format!("policy {} not found", name));
    }
    Ok(())
}

pub fn apply_unset_prefix_list(shell: &mut Shell, name: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BodyStmt::PrefixList(plist) if plist.name == name),
    );
    if !removed {
        return Err(format!("prefix-list {} not found", name));
    }
    Ok(())
}

pub fn apply_unset_prefix_list_entry(
    shell: &mut Shell,
    name: &str,
    prefix: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let plist = body
        .prefix_lists_mut()
        .find(|plist| plist.name == name)
        .ok_or_else(|| format!("prefix-list {} not found", name))?;
    if !remove_stmts(&mut plist.items, |entry| entry.prefix == prefix) {
        return Err(format!("prefix {} not in prefix-list {}", prefix, name));
    }
    Ok(())
}

pub fn apply_unset_bmp_server(shell: &mut Shell, addr: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BodyStmt::BmpServer(bmp) if bmp.addr == addr),
    );
    if !removed {
        return Err(format!("bmp-server {} not found", addr));
    }
    Ok(())
}

pub fn apply_unset_bmp_server_setting(
    shell: &mut Shell,
    key: BmpServerKey,
    addr: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let bmp = body
        .bmp_servers_mut()
        .find(|bmp| bmp.addr == addr)
        .ok_or_else(|| format!("bmp-server {} not found", addr))?;
    let removed = remove_stmts(&mut bmp.items, |stmt| match (key, stmt) {
        (BmpServerKey::StatisticsTimeout, BmpServerStmt::StatisticsTimeout(_)) => true,
    });
    if !removed {
        return Err(format!("{} not set on bmp-server {}", key.as_str(), addr));
    }
    Ok(())
}

pub fn apply_unset_rpki_cache(shell: &mut Shell, addr: &str) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = remove_stmts(
        &mut body.items,
        |stmt| matches!(stmt, BodyStmt::RpkiCache(rpki) if rpki.addr == addr),
    );
    if !removed {
        return Err(format!("rpki-cache {} not found", addr));
    }
    Ok(())
}

pub fn apply_unset_rpki_cache_setting(
    shell: &mut Shell,
    key: RpkiCacheKey,
    addr: &str,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let rpki = body
        .rpki_caches_mut()
        .find(|rpki| rpki.addr == addr)
        .ok_or_else(|| format!("rpki-cache {} not found", addr))?;
    if !remove_stmts(&mut rpki.items, |stmt| stmt.key() == key) {
        return Err(format!("{} not set on rpki-cache {}", key.as_str(), addr));
    }
    Ok(())
}

pub fn apply_unset_bgp_ls(shell: &mut Shell) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    if !remove_stmts(&mut body.items, |stmt| matches!(stmt, BodyStmt::BgpLs(_))) {
        return Err("bgp-ls not set".into());
    }
    Ok(())
}

pub fn apply_unset_bgp_ls_setting(shell: &mut Shell, key: BgpLsKey) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let block = body
        .bgp_ls_blocks_mut()
        .next()
        .ok_or_else(|| "bgp-ls not set".to_string())?;
    if !remove_stmts(&mut block.items, |stmt| stmt.key() == key) {
        return Err(format!("bgp-ls {} not set", key.as_str()));
    }
    Ok(())
}

pub fn apply_unset_telemetry(shell: &mut Shell) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    if !remove_stmts(&mut body.items, |stmt| {
        matches!(stmt, BodyStmt::Telemetry(_))
    }) {
        return Err("telemetry not set".into());
    }
    Ok(())
}

pub fn apply_unset_telemetry_json(shell: &mut Shell) -> Result<(), String> {
    unset_telemetry_stmt(shell, "json", |stmt| matches!(stmt, TelemetryStmt::Json(_)))
}

pub fn apply_unset_telemetry_cloudwatch_emf(shell: &mut Shell) -> Result<(), String> {
    unset_telemetry_stmt(shell, "cloudwatch-emf", |stmt| {
        matches!(stmt, TelemetryStmt::CloudwatchEmf(_))
    })
}

pub fn apply_unset_telemetry_prometheus(shell: &mut Shell) -> Result<(), String> {
    unset_telemetry_stmt(shell, "prometheus", |stmt| {
        matches!(stmt, TelemetryStmt::Prometheus(_))
    })
}

pub fn apply_unset_telemetry_prometheus_listen(shell: &mut Shell) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = body
        .telemetry_blocks_mut()
        .flat_map(|telemetry| telemetry.prometheus_blocks_mut())
        .any(|prometheus| remove_stmts(&mut prometheus.items, |_| true));
    if !removed {
        return Err("telemetry prometheus listen not set".into());
    }
    Ok(())
}

/// Remove the statements of the `telemetry` block that match `remove`.
fn unset_telemetry_stmt(
    shell: &mut Shell,
    what: &str,
    remove: impl Fn(&TelemetryStmt) -> bool,
) -> Result<(), String> {
    let body = bgp_body_mut(shell)?;
    let removed = body
        .telemetry_blocks_mut()
        .any(|telemetry| remove_stmts(&mut telemetry.items, &remove));
    if !removed {
        return Err(format!("telemetry {} not set", what));
    }
    Ok(())
}

fn bgp_body_mut(shell: &mut Shell) -> Result<&mut BgpServiceBody, String> {
    let candidate = &mut shell
        .candidate
        .as_mut()
        .ok_or_else(|| "no candidate config".to_string())?
        .config;
    if candidate.bgp().is_none() {
        if !matches!(candidate.items.last(), None | Some(Item::Newline)) {
            candidate.items.push(Item::Newline);
        }
        candidate
            .items
            .push(Item::Stmt(Service::Bgp(BgpServiceBody::default())));
        candidate.items.push(Item::Newline);
    }
    candidate
        .bgp_mut()
        .ok_or_else(|| "no service bgp block".to_string())
}

fn is_originate(stmt: &BodyStmt, prefix: &str) -> bool {
    matches!(stmt, BodyStmt::Setting(Setting::Originate(route)) if route.prefix == prefix)
}

fn find_peer_mut<'a>(
    body: &'a mut BgpServiceBody,
    peer_name: &str,
) -> Result<&'a mut PeerBlock, String> {
    body.peers_mut()
        .find(|peer| peer.name == peer_name)
        .ok_or_else(|| format!("peer {} not found", peer_name))
}

/// The `peer` block named `peer_name`, added if there is none.
fn peer_mut<'a>(
    body: &'a mut BgpServiceBody,
    peer_name: &str,
) -> Result<&'a mut PeerBlock, String> {
    if !body.peers().any(|peer| peer.name == peer_name) {
        let peer = PeerBlock {
            name: peer_name.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BodyStmt::Peer(peer));
    }
    find_peer_mut(body, peer_name)
}

/// The `policy` block named `name`, added if there is none.
fn policy_mut<'a>(body: &'a mut BgpServiceBody, name: &str) -> Result<&'a mut PolicyBlock, String> {
    if !body.policies().any(|policy| policy.name == name) {
        let policy = PolicyBlock {
            name: name.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BodyStmt::Policy(policy));
    }
    body.policies_mut()
        .find(|policy| policy.name == name)
        .ok_or_else(|| format!("policy {} not found", name))
}

/// The `prefix-list` block named `name`, added if there is none.
fn prefix_list_mut<'a>(
    body: &'a mut BgpServiceBody,
    name: &str,
) -> Result<&'a mut PrefixListBlock, String> {
    if !body.prefix_lists().any(|plist| plist.name == name) {
        let plist = PrefixListBlock {
            name: name.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BodyStmt::PrefixList(plist));
    }
    body.prefix_lists_mut()
        .find(|plist| plist.name == name)
        .ok_or_else(|| format!("prefix-list {} not found", name))
}

/// The `bmp-server` block for `addr`, added if there is none.
fn bmp_server_mut<'a>(
    body: &'a mut BgpServiceBody,
    addr: &str,
) -> Result<&'a mut BmpServerBlock, String> {
    if !body.bmp_servers().any(|bmp| bmp.addr == addr) {
        let bmp = BmpServerBlock {
            addr: addr.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BodyStmt::BmpServer(bmp));
    }
    body.bmp_servers_mut()
        .find(|bmp| bmp.addr == addr)
        .ok_or_else(|| format!("bmp-server {} not found", addr))
}

/// The `rpki-cache` block for `addr`, added if there is none.
fn rpki_cache_mut<'a>(
    body: &'a mut BgpServiceBody,
    addr: &str,
) -> Result<&'a mut RpkiCacheBlock, String> {
    if !body.rpki_caches().any(|rpki| rpki.addr == addr) {
        let rpki = RpkiCacheBlock {
            addr: addr.to_string(),
            items: Vec::new(),
        };
        push_block(&mut body.items, BodyStmt::RpkiCache(rpki));
    }
    body.rpki_caches_mut()
        .find(|rpki| rpki.addr == addr)
        .ok_or_else(|| format!("rpki-cache {} not found", addr))
}

/// The `telemetry` block, added if there is none.
fn telemetry_mut(body: &mut BgpServiceBody) -> Result<&mut TelemetryBlock, String> {
    if body.telemetry().is_none() {
        push_block(
            &mut body.items,
            BodyStmt::Telemetry(TelemetryBlock::default()),
        );
    }
    body.telemetry_blocks_mut()
        .next()
        .ok_or_else(|| "telemetry not found".to_string())
}

/// The `prometheus` block of `telemetry`, added if there is none.
fn prometheus_mut(body: &mut BgpServiceBody) -> Result<&mut PrometheusBlock, String> {
    let telemetry = telemetry_mut(body)?;
    if telemetry.prometheus().is_none() {
        push_stmt(
            &mut telemetry.items,
            TelemetryStmt::Prometheus(PrometheusBlock::default()),
        );
    }
    telemetry
        .prometheus_blocks_mut()
        .next()
        .ok_or_else(|| "telemetry prometheus not found".to_string())
}

fn parse_afi(s: &str) -> Result<Afi, String> {
    Afi::from_str(s).map_err(|e| format!("invalid afi '{}': {}", s, e))
}

fn parse_safi(s: &str) -> Result<Safi, String> {
    Safi::from_str(s).map_err(|e| format!("invalid safi '{}': {}", s, e))
}

fn parse_value<T>(key: &str, value: &str) -> Result<T, String>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    value
        .parse::<T>()
        .map_err(|e| format!("invalid {} '{}': {}", key, value, e))
}

/// Flat one-line-per-leaf serialization in the same shape the operator types
/// at the `(config-bgp)` prompt. Used by `show diff`.
fn flatten(root: &Root) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(body) = root.bgp() else {
        return lines;
    };
    for stmt in stmts(&body.items) {
        match stmt {
            BodyStmt::Setting(setting) => lines.push(setting.to_string()),
            BodyStmt::Peer(peer) => {
                for stmt in stmts(&peer.items) {
                    match stmt {
                        PeerStmt::Family(family) => {
                            for directive in family.directives() {
                                lines.push(format!(
                                    "peer {} family {} {} {}",
                                    peer.name,
                                    family.afi.as_config_str(),
                                    family.safi.as_config_str(),
                                    directive
                                ));
                            }
                        }
                        PeerStmt::GracefulRestart(block) => {
                            for stmt in stmts(&block.items) {
                                lines.push(format!("peer {} graceful-restart {}", peer.name, stmt));
                            }
                        }
                        PeerStmt::Llgr(block) => {
                            for stmt in stmts(&block.items) {
                                lines.push(format!("peer {} llgr {}", peer.name, stmt));
                            }
                        }
                        PeerStmt::Setting(_)
                        | PeerStmt::MaxPrefix { .. }
                        | PeerStmt::AddPathSend(_) => {
                            lines.push(format!("peer {} {}", peer.name, stmt))
                        }
                    }
                }
            }
            BodyStmt::Policy(policy) => {
                for rule in policy.rules() {
                    lines.push(format!("policy {} {}", policy.name, rule));
                }
            }
            BodyStmt::PrefixList(plist) => {
                for prefix in plist.prefixes() {
                    lines.push(format!("prefix-list {} {}", plist.name, prefix));
                }
            }
            BodyStmt::BmpServer(bmp) => {
                for stmt in stmts(&bmp.items) {
                    lines.push(format!("bmp-server {} {}", bmp.addr, stmt));
                }
            }
            BodyStmt::RpkiCache(rpki) => {
                for stmt in stmts(&rpki.items) {
                    lines.push(format!("rpki-cache {} {}", rpki.addr, stmt));
                }
            }
            BodyStmt::BgpLs(bgp_ls) => {
                for stmt in stmts(&bgp_ls.items) {
                    lines.push(format!("bgp-ls {}", stmt));
                }
            }
            BodyStmt::Llgr(llgr) => {
                for stmt in stmts(&llgr.items) {
                    lines.push(format!("llgr {}", stmt));
                }
            }
            BodyStmt::Telemetry(telemetry) => {
                for stmt in stmts(&telemetry.items) {
                    match stmt {
                        TelemetryStmt::Json(_) => lines.push("telemetry json".to_string()),
                        TelemetryStmt::CloudwatchEmf(emf) => {
                            for stmt in stmts(&emf.items) {
                                lines.push(format!("telemetry cloudwatch-emf {}", stmt));
                            }
                        }
                        TelemetryStmt::Prometheus(prometheus) => match prometheus.listen() {
                            Some(addr) => {
                                lines.push(format!("telemetry prometheus listen {}", addr))
                            }
                            None => lines.push("telemetry prometheus".to_string()),
                        },
                    }
                }
            }
            BodyStmt::NeighborSet(_)
            | BodyStmt::AsPathSet(_)
            | BodyStmt::CommunitySet(_)
            | BodyStmt::ExtCommunitySet(_)
            | BodyStmt::LargeCommunitySet(_)
            | BodyStmt::TunnelSet(_)
            | BodyStmt::OriginateLs(_) => {}
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use rogg::conf::bgp::TransportType;
    use std::collections::HashMap;

    fn test_shell() -> Shell {
        Shell::new(HashMap::new(), None)
    }

    /// A shell in `(config-bgp)` with an empty candidate.
    fn setup_bgp() -> Shell {
        let mut shell = test_shell();
        start_candidate(
            &mut shell,
            ConfigSnapshot {
                hash: "v1".into(),
                text: String::new(),
            },
        )
        .unwrap();
        shell.enter_level(ShellLevel::Configure).unwrap();
        shell.enter_level(ShellLevel::BgpService).unwrap();
        shell
    }

    /// Apply `cmd` and record it, as the shell does for a typed command.
    fn type_edit(shell: &mut Shell, cmd: Command, args: &[&str]) {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        apply_edit(shell, cmd, &args).unwrap();
        shell.candidate.as_mut().unwrap().edits.push((cmd, args));
    }

    #[test]
    fn test_exit_at_root_quits_shell() {
        let mut shell = test_shell();
        // Stack starts at [Root]; exit pops Root and signals shell quit.
        assert_eq!(shell.exit_level(), Some(0));
    }

    #[test]
    fn test_exit_from_bgp_service_keeps_candidate() {
        let mut shell = setup_bgp();
        apply_set_top(&mut shell, TopKey::Asn, "65001").unwrap();

        // Stack: [Root, Configure, BgpService]. Pop BgpService -> Configure.
        assert_eq!(shell.exit_level(), None);
        assert_eq!(shell.levels.last(), Some(&ShellLevel::Configure));
        let body = shell.candidate.as_ref().unwrap().config.bgp().unwrap();
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(65001)));

        // Pop Configure -> Root: the candidate and its edits are dropped.
        assert_eq!(shell.exit_level(), None);
        assert_eq!(shell.levels.last(), Some(&ShellLevel::Root));
        assert!(shell.candidate.is_none());
    }

    #[test]
    fn test_rebase_onto() {
        let mut shell = setup_bgp();
        type_edit(&mut shell, Command::SetTop(TopKey::Asn), &["65001"]);
        type_edit(
            &mut shell,
            Command::SetPeer(PeerKey::Address),
            &["edge1", "10.0.0.1"],
        );
        type_edit(
            &mut shell,
            Command::SetPeer(PeerKey::RemoteAs),
            &["edge1", "65002"],
        );
        // A fresh config with a peer someone else added.
        rebase_onto(
            &mut shell,
            ConfigSnapshot {
                hash: "v2".into(),
                text: "service bgp {\n  asn 1\n  router-id 1.1.1.1\n  peer edge9 {\n    addr 10.0.0.9\n    remote-as 9\n  }\n}\n".into(),
            },
        )
        .unwrap();
        let candidate = shell.candidate.as_ref().unwrap();
        assert_eq!(candidate.running_config_hash, "v2");
        assert_eq!(candidate.edits.len(), 3);
        let text = candidate.config.to_string();
        for want in ["asn 65001", "peer edge9", "peer edge1", "remote-as 65002"] {
            assert!(text.contains(want), "{} missing from:\n{}", want, text);
        }

        // Someone else removed the peer: the unset fails on replay and the
        // candidate, hash and edits stay as they were.
        type_edit(&mut shell, Command::UnsetPeer, &["edge9"]);
        let before = shell.candidate.as_ref().unwrap().config.to_string();
        let err = rebase_onto(
            &mut shell,
            ConfigSnapshot {
                hash: "v3".into(),
                text: "service bgp {\n  asn 1\n  router-id 1.1.1.1\n}\n".into(),
            },
        )
        .unwrap_err();
        assert!(err.contains("config changed"), "got: {}", err);
        let candidate = shell.candidate.as_ref().unwrap();
        assert_eq!(candidate.running_config_hash, "v2");
        assert_eq!(candidate.edits.len(), 4);
        assert_eq!(candidate.config.to_string(), before);
    }

    #[test]
    fn test_apply_set_top() {
        let mut shell = setup_bgp();

        apply_set_top(&mut shell, TopKey::Asn, "65001").unwrap();
        apply_set_top(&mut shell, TopKey::RouterId, "1.2.3.4").unwrap();
        apply_set_top(&mut shell, TopKey::HoldTime, "120").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(65001)));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::RouterId("1.2.3.4".parse().unwrap())));
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::HoldTime(120)));
    }

    #[test]
    fn test_apply_set_top_replaces() {
        let mut shell = setup_bgp();

        apply_set_top(&mut shell, TopKey::Asn, "65001").unwrap();
        apply_set_top(&mut shell, TopKey::Asn, "65002").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let asns: Vec<_> = body
            .settings()
            .filter(|s| matches!(s, Setting::Asn(_)))
            .collect();
        assert_eq!(asns.len(), 1);
        assert!(body
            .settings()
            .any(|setting| setting == &Setting::Asn(65002)));
    }

    #[test]
    fn test_apply_set_top_originate_replaces_in_place() {
        let mut shell = setup_bgp();

        apply_set_top_originate(&mut shell, "10.0.0.0/24", "192.168.1.1").unwrap();
        apply_set_top_originate(&mut shell, "10.0.1.0/24", "192.168.1.1").unwrap();
        // Same prefix, different nexthop -- last write wins.
        apply_set_top_originate(&mut shell, "10.0.0.0/24", "192.168.1.2").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let originates: Vec<_> = body
            .settings()
            .filter_map(|s| match s {
                Setting::Originate(r) => Some((r.prefix.clone(), r.nexthop.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            originates,
            vec![
                ("10.0.0.0/24".to_string(), "192.168.1.2".to_string()),
                ("10.0.1.0/24".to_string(), "192.168.1.1".to_string()),
            ]
        );
    }

    #[test]
    fn test_apply_set_peer_creates_block() {
        let mut shell = setup_bgp();

        apply_set_peer(&mut shell, PeerKey::RemoteAs, "spine1", "65001").unwrap();
        apply_set_peer(&mut shell, PeerKey::Address, "spine1", "fe80::2%eth0").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(body.peers().count(), 1);
        let peer = body.peers().next().unwrap();
        assert_eq!(peer.name, "spine1");
        assert!(peer
            .settings()
            .any(|setting| setting == &Setting::RemoteAs(65001)));
        assert!(peer
            .settings()
            .any(|setting| setting == &Setting::Address("fe80::2%eth0".into())));
    }

    #[test]
    fn test_apply_set_peer_replaces_setting() {
        let mut shell = setup_bgp();

        apply_set_peer(&mut shell, PeerKey::RemoteAs, "10.0.0.1", "65001").unwrap();
        apply_set_peer(&mut shell, PeerKey::RemoteAs, "10.0.0.1", "65002").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let peer = body.peers().next().unwrap();
        let asns: Vec<_> = peer
            .settings()
            .filter(|s| matches!(s, Setting::RemoteAs(_)))
            .collect();
        assert_eq!(asns.len(), 1);
        assert!(peer
            .settings()
            .any(|setting| setting == &Setting::RemoteAs(65002)));
    }

    #[test]
    fn test_apply_set_peer_family_directive() {
        let mut shell = setup_bgp();

        apply_set_peer_family(
            &mut shell,
            FamilyDirectiveKey::ExportPolicy,
            "10.0.0.1",
            "ipv4",
            "unicast",
            "mine-only",
        )
        .unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let peer = body.peers().next().unwrap();
        assert_eq!(peer.families().count(), 1);
        assert_eq!(peer.families().next().unwrap().afi, Afi::Ipv4);
        assert_eq!(peer.families().next().unwrap().safi, Safi::Unicast);
        assert!(matches!(
            peer.families().next().unwrap().directives().next().unwrap(),
            FamilyDirective::ExportPolicy(name) if name == "mine-only"
        ));
    }

    #[test]
    fn test_apply_set_policy_match_then_default() {
        let mut shell = setup_bgp();

        apply_set_policy_match(&mut shell, "mine-only", "my-prefixes", "accept").unwrap();
        apply_set_policy_default(&mut shell, "mine-only", "reject").unwrap();
        // Replace match for same set:
        apply_set_policy_match(&mut shell, "mine-only", "my-prefixes", "reject").unwrap();
        // New match for different set is appended:
        apply_set_policy_match(&mut shell, "mine-only", "other", "accept").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(body.policies().count(), 1);
        let policy = body.policies().next().unwrap();
        assert_eq!(policy.rules().count(), 3);
        assert!(policy.rules().any(|r| matches!(r,
            PolicyRule::Match { set_name, action } if set_name == "my-prefixes" && action == "reject")));
        assert!(policy.rules().any(|r| matches!(r,
            PolicyRule::Match { set_name, action } if set_name == "other" && action == "accept")));
        assert!(policy.rules().any(|r| matches!(r,
            PolicyRule::Default { action } if action == "reject")));
    }

    #[test]
    fn test_apply_set_prefix_list_appends_dedups() {
        let mut shell = setup_bgp();

        apply_set_prefix_list_entry(&mut shell, "p", "10.0.0.0/24").unwrap();
        apply_set_prefix_list_entry(&mut shell, "p", "10.0.1.0/24").unwrap();
        apply_set_prefix_list_entry(&mut shell, "p", "10.0.0.0/24").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let prefixes: Vec<&str> = body
            .prefix_lists()
            .next()
            .unwrap()
            .prefixes()
            .map(|e| e.prefix.as_str())
            .collect();
        assert_eq!(prefixes, vec!["10.0.0.0/24", "10.0.1.0/24"]);
    }

    #[test]
    fn test_apply_set_bmp_server() {
        let mut shell = setup_bgp();

        apply_set_bmp_server(
            &mut shell,
            BmpServerKey::StatisticsTimeout,
            "127.0.0.1:1790",
            "60",
        )
        .unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(body.bmp_servers().next().unwrap().addr, "127.0.0.1:1790");
        assert_eq!(
            body.bmp_servers().next().unwrap().statistics_timeout(),
            Some(60)
        );
    }

    #[test]
    fn test_apply_set_rpki_cache_partial_update() {
        let mut shell = setup_bgp();

        apply_set_rpki_cache(&mut shell, RpkiCacheKey::Preference, "127.0.0.1:323", "1").unwrap();
        apply_set_rpki_cache(&mut shell, RpkiCacheKey::Transport, "127.0.0.1:323", "ssh").unwrap();
        apply_set_rpki_cache(
            &mut shell,
            RpkiCacheKey::SshUsername,
            "127.0.0.1:323",
            "rtr",
        )
        .unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let rpki = body.rpki_caches().next().unwrap();
        assert_eq!(rpki.preference(), Some(1));
        assert!(matches!(rpki.transport(), Some(TransportType::Ssh)));
        assert_eq!(rpki.ssh_username(), Some("rtr"));
        assert!(rpki.ssh_private_key_file().is_none());
    }

    #[test]
    fn test_apply_set_bgp_ls() {
        let mut shell = setup_bgp();

        apply_set_bgp_ls(&mut shell, BgpLsKey::InstanceId, "99").unwrap();
        apply_set_bgp_ls(&mut shell, BgpLsKey::MaxLsEntries, "100").unwrap();
        apply_set_bgp_ls(&mut shell, BgpLsKey::InstanceId, "7").unwrap();
        let bgp_ls = bgp_body_mut(&mut shell).unwrap().bgp_ls().unwrap().clone();
        assert_eq!(bgp_ls.instance_id(), Some(7));
        assert_eq!(bgp_ls.max_ls_entries(), Some(100));

        apply_unset_bgp_ls_setting(&mut shell, BgpLsKey::InstanceId).unwrap();
        let bgp_ls = bgp_body_mut(&mut shell).unwrap().bgp_ls().unwrap().clone();
        assert_eq!(bgp_ls.instance_id(), None);
        assert_eq!(bgp_ls.max_ls_entries(), Some(100));
    }

    #[test]
    fn test_apply_set_telemetry() {
        let mut shell = setup_bgp();

        apply_set_telemetry_json(&mut shell).unwrap();
        apply_set_telemetry_prometheus(&mut shell).unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        let telemetry = body.telemetry().unwrap();
        assert!(telemetry.json());
        assert_eq!(
            telemetry.prometheus().map(PrometheusBlock::listen),
            Some(None)
        );

        // json blocks cloudwatch-emf and vice versa.
        let err = apply_set_telemetry_cloudwatch_emf(&mut shell, "Rogg/Bgpgg").unwrap_err();
        assert!(err.contains("mutually exclusive"));

        apply_unset_telemetry_json(&mut shell).unwrap();
        apply_set_telemetry_cloudwatch_emf(&mut shell, "Rogg/Bgpgg").unwrap();
        let err = apply_set_telemetry_json(&mut shell).unwrap_err();
        assert!(err.contains("mutually exclusive"));

        let body = bgp_body_mut(&mut shell).unwrap();
        let telemetry = body.telemetry().unwrap();
        assert!(!telemetry.json());
        assert_eq!(
            telemetry.cloudwatch_emf().unwrap().namespace(),
            Some("Rogg/Bgpgg")
        );
    }

    fn prometheus_listen(shell: &mut Shell) -> Option<String> {
        let body = bgp_body_mut(shell).unwrap();
        let telemetry = body.telemetry().unwrap();
        telemetry.prometheus().unwrap().listen().map(str::to_string)
    }

    #[test]
    fn test_apply_set_telemetry_prometheus_listen() {
        let mut shell = setup_bgp();

        apply_set_telemetry_prometheus_listen(&mut shell, "0.0.0.0:9273").unwrap();
        assert_eq!(
            prometheus_listen(&mut shell).as_deref(),
            Some("0.0.0.0:9273")
        );

        // Bare `telemetry prometheus` keeps the configured listen.
        apply_set_telemetry_prometheus(&mut shell).unwrap();
        assert_eq!(
            prometheus_listen(&mut shell).as_deref(),
            Some("0.0.0.0:9273")
        );

        apply_unset_telemetry_prometheus_listen(&mut shell).unwrap();
        assert!(prometheus_listen(&mut shell).is_none());
    }

    #[test]
    fn test_apply_unset_telemetry() {
        let mut shell = setup_bgp();

        apply_set_telemetry_json(&mut shell).unwrap();
        apply_set_telemetry_prometheus(&mut shell).unwrap();

        apply_unset_telemetry_prometheus(&mut shell).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.telemetry().unwrap().prometheus().is_none());

        apply_unset_telemetry(&mut shell).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.telemetry().is_none());

        for err in [
            apply_unset_telemetry(&mut shell),
            apply_unset_telemetry_json(&mut shell),
            apply_unset_telemetry_cloudwatch_emf(&mut shell),
            apply_unset_telemetry_prometheus(&mut shell),
            apply_unset_telemetry_prometheus_listen(&mut shell),
        ] {
            assert!(err.is_err(), "expected unset error");
        }
    }

    #[test]
    fn test_flatten_telemetry() {
        let mut shell = setup_bgp();

        apply_set_telemetry_json(&mut shell).unwrap();
        apply_set_telemetry_prometheus(&mut shell).unwrap();

        let mut lines = flatten(&shell.candidate.as_ref().unwrap().config);
        lines.sort();
        assert_eq!(
            lines,
            vec![
                "telemetry json".to_string(),
                "telemetry prometheus".to_string()
            ]
        );

        apply_set_telemetry_prometheus_listen(&mut shell, "0.0.0.0:9273").unwrap();
        let lines = flatten(&shell.candidate.as_ref().unwrap().config);
        assert!(lines.contains(&"telemetry prometheus listen 0.0.0.0:9273".to_string()));
    }

    #[test]
    fn test_apply_unset_top() {
        let mut shell = setup_bgp();
        apply_set_top(&mut shell, TopKey::Asn, "65001").unwrap();

        apply_unset_top(&mut shell, TopKey::Asn).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(!body.settings().any(|s| matches!(s, Setting::Asn(_))));

        let err = apply_unset_top(&mut shell, TopKey::Asn).unwrap_err();
        assert!(err.contains("not set"));
    }

    #[test]
    fn test_apply_unset_peer_removes_block() {
        let mut shell = setup_bgp();
        apply_set_peer(&mut shell, PeerKey::RemoteAs, "10.0.0.1", "65001").unwrap();

        apply_unset_peer(&mut shell, "10.0.0.1").unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.peers().next().is_none());

        let err = apply_unset_peer(&mut shell, "10.0.0.1").unwrap_err();
        assert!(err.contains("not found"));
    }

    #[test]
    fn test_apply_unset_peer_setting() {
        let mut shell = setup_bgp();
        apply_set_peer(&mut shell, PeerKey::RemoteAs, "10.0.0.1", "65001").unwrap();
        apply_set_peer(&mut shell, PeerKey::Address, "10.0.0.1", "10.0.0.1").unwrap();

        apply_unset_peer_setting(&mut shell, PeerKey::Address, "10.0.0.1").unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        let peer = body.peers().next().unwrap();
        assert!(peer
            .settings()
            .any(|setting| setting == &Setting::RemoteAs(65001)));
        assert!(!peer.settings().any(|s| matches!(s, Setting::Address(_))));
    }

    #[test]
    fn test_apply_unset_policy() {
        let mut shell = setup_bgp();
        apply_set_policy_default(&mut shell, "p", "reject").unwrap();
        apply_unset_policy(&mut shell, "p").unwrap();

        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.policies().next().is_none());
    }

    #[test]
    fn test_apply_unset_prefix_list_entry() {
        let mut shell = setup_bgp();
        apply_set_prefix_list_entry(&mut shell, "p", "10.0.0.0/24").unwrap();
        apply_set_prefix_list_entry(&mut shell, "p", "10.0.1.0/24").unwrap();

        apply_unset_prefix_list_entry(&mut shell, "p", "10.0.0.0/24").unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        let prefixes: Vec<&str> = body
            .prefix_lists()
            .next()
            .unwrap()
            .prefixes()
            .map(|e| e.prefix.as_str())
            .collect();
        assert_eq!(prefixes, vec!["10.0.1.0/24"]);
    }

    #[test]
    fn test_apply_unset_rpki_cache_setting() {
        let mut shell = setup_bgp();
        apply_set_rpki_cache(&mut shell, RpkiCacheKey::Preference, "127.0.0.1:323", "1").unwrap();
        apply_set_rpki_cache(&mut shell, RpkiCacheKey::Transport, "127.0.0.1:323", "tcp").unwrap();

        apply_unset_rpki_cache_setting(&mut shell, RpkiCacheKey::Transport, "127.0.0.1:323")
            .unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert_eq!(body.rpki_caches().next().unwrap().preference(), Some(1));
        assert!(body.rpki_caches().next().unwrap().transport().is_none());
    }

    #[test]
    fn test_apply_unset_bgp_ls() {
        let mut shell = setup_bgp();
        apply_set_bgp_ls(&mut shell, BgpLsKey::InstanceId, "5").unwrap();

        apply_unset_bgp_ls(&mut shell).unwrap();
        let body = bgp_body_mut(&mut shell).unwrap();
        assert!(body.bgp_ls().is_none());
    }

    #[test]
    fn test_apply_unset_not_found_errors() {
        let mut shell = setup_bgp();

        for err in [
            apply_unset_top(&mut shell, TopKey::Asn),
            apply_unset_peer(&mut shell, "10.0.0.1"),
            apply_unset_policy(&mut shell, "p"),
            apply_unset_prefix_list(&mut shell, "p"),
            apply_unset_bmp_server(&mut shell, "127.0.0.1:1790"),
            apply_unset_rpki_cache(&mut shell, "127.0.0.1:323"),
            apply_unset_bgp_ls(&mut shell),
        ] {
            assert!(err.is_err(), "expected unset error");
        }
    }

    #[test]
    fn test_flatten_sorted_deterministic() {
        let mut shell = setup_bgp();

        apply_set_top(&mut shell, TopKey::Asn, "65001").unwrap();
        apply_set_peer(&mut shell, PeerKey::RemoteAs, "spine1", "65002").unwrap();
        apply_set_peer(&mut shell, PeerKey::Address, "spine1", "fe80::2%eth0").unwrap();
        apply_set_top(&mut shell, TopKey::RouterId, "1.2.3.4").unwrap();

        let mut lines = flatten(&shell.candidate.as_ref().unwrap().config);
        lines.sort();
        let expected = vec![
            "asn 65001".to_string(),
            "peer spine1 addr fe80::2%eth0".to_string(),
            "peer spine1 remote-as 65002".to_string(),
            "router-id 1.2.3.4".to_string(),
        ];
        assert_eq!(lines, expected);
    }
}
