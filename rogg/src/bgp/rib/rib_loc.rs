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

use crate::bgp::log::{debug, info, warn};
use crate::bgp::peer::PendingRoute;
use crate::bgp::rib::family_tables::PrefixTables;
use crate::bgp::rib::path_id::{BitmapPathIdAllocator, PathIdAllocator};
use crate::bgp::rib::stale::transition_to_llgr;
use crate::bgp::rib::types::RouteKey;
use crate::bgp::rib::{
    rank_paths, Path, PathAttrs, PeerPaths, Route, RoutePath, RouteSource, DEFAULT_LOCAL_PREF,
};
use crate::bgp::rpki::vrp::RpkiValidation;
use crate::bgp::rpki::vrp::Vrp;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi};
use crate::net::IpNetwork;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug)]
pub enum LocRibError {
    /// The LS table is at capacity (max_ls_entries limit).
    MaxLsEntriesReached { limit: u32 },
}

/// Result of applying a peer update to the Loc-RIB.
#[derive(Debug)]
pub struct RouteDelta {
    /// Routes where the best path changed (for non-ADD-PATH peers)
    pub best_changed: Vec<RouteKey>,
    /// All routes with any path added or removed (for ADD-PATH peers)
    pub changed: Vec<RouteKey>,
}

impl Default for RouteDelta {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteDelta {
    pub fn new() -> Self {
        Self {
            best_changed: Vec::new(),
            changed: Vec::new(),
        }
    }

    pub fn has_changes(&self) -> bool {
        !self.best_changed.is_empty() || !self.changed.is_empty()
    }

    pub fn extend(&mut self, other: RouteDelta) {
        self.best_changed.extend(other.best_changed);
        self.changed.extend(other.changed);
    }
}

#[cfg(test)]
use std::net::Ipv4Addr;

/// Configuration for the Loc-RIB.
#[derive(Debug, Clone, Default)]
pub struct LocRibConfig {
    /// Maximum number of BGP-LS entries. 0 = unlimited.
    pub max_ls_entries: u32,
}

/// Loc-RIB: Local routing table
///
/// Contains the best paths selected after applying import policies
/// and the BGP best path selection algorithm.
pub struct LocRib<A: PathIdAllocator = BitmapPathIdAllocator> {
    /// Routes per family. Prefix families keep a trie for subtree queries.
    tables: PrefixTables<Route>,

    /// ADD-PATH local path ID allocator (RFC 7911)
    path_ids: A,

    config: LocRibConfig,
}

// Path manipulation helpers — operate on Route, independent of container type.

/// Insert or update a path in a route's path list.
/// - If a matching path exists and attrs differ, replace it (inheriting local_path_id).
/// - If attrs match but rpki_state differs, update in place
///   to preserve Arc identity (ADD-PATH propagation relies on ptr_eq).
/// - If no match, allocate a fresh local_path_id and append.
fn upsert_path_in_route<A: PathIdAllocator>(
    route: &mut Route,
    mut path: Arc<Path>,
    path_ids: &mut A,
) {
    match route.paths.iter_mut().find(|p| p.matches_remote(&path)) {
        Some(existing) if existing.attrs == path.attrs => {
            // Attrs unchanged — update local metadata in place to preserve
            // Arc identity (ADD-PATH relies on ptr_eq for propagation).
            if existing.rpki_state != path.rpki_state {
                Arc::make_mut(existing).rpki_state = path.rpki_state;
            }
        }
        Some(existing) => {
            Arc::make_mut(&mut path).local_path_id = existing.local_path_id;
            *existing = path;
            rank_paths(&mut route.paths);
        }
        None => {
            Arc::make_mut(&mut path).local_path_id = Some(path_ids.alloc());
            route.paths.push(path);
            rank_paths(&mut route.paths);
        }
    }
}

/// Remove paths matching a predicate from a route. Returns freed local_path_ids.
fn remove_paths_from_route(route: &mut Route, should_remove: impl Fn(&Path) -> bool) -> Vec<u32> {
    let freed_path_ids: Vec<u32> = route
        .paths
        .iter()
        .filter(|p| should_remove(p))
        .filter_map(|p| p.local_path_id)
        .collect();
    let before = route.paths.len();
    route.paths.retain(|p| !should_remove(p));
    // Removing a path can change the order of the rest.
    if route.paths.len() != before {
        rank_paths(&mut route.paths);
    }
    freed_path_ids
}

impl<A: PathIdAllocator> LocRib<A> {
    /// Remove paths matching a predicate and clean up empty entries.
    fn remove_paths(&mut self, key: &RouteKey, should_remove: impl Fn(&Path) -> bool) -> Vec<u32> {
        let Some(route) = self.tables.get_mut(key) else {
            return Vec::new();
        };
        let freed = remove_paths_from_route(route, should_remove);
        if route.paths.is_empty() {
            self.tables.remove(key);
        }
        freed
    }

    /// Insert or update a path. Returns false if rejected due to max_ls_entries limit.
    fn upsert_path(&mut self, key: RouteKey, path: Arc<Path>) -> bool {
        if let RouteKey::LinkState(nlri) = &key {
            let limit = self.config.max_ls_entries as usize;
            if limit > 0
                && !self.tables.contains_key(&key)
                && self
                    .tables
                    .family_count(&AfiSafi::new(Afi::LinkState, nlri.safi()))
                    >= limit
            {
                return false;
            }
        }
        let route = self.tables.get_or_insert_with(&key, || Route {
            key: key.clone(),
            paths: vec![],
        });
        upsert_path_in_route(route, path, &mut self.path_ids);
        true
    }

    fn get_peer_route_keys(&self, peer_ip: IpAddr) -> Vec<RouteKey> {
        self.tables
            .values(None)
            .filter(|route| route.paths.iter().any(|p| p.is_from_peer(peer_ip)))
            .map(|route| route.key.clone())
            .collect()
    }

    /// Remove paths from a specific peer for a given route key.
    /// When `remote_path_id` is Some, only the path with that remote_path_id is removed.
    /// When None, all paths from that peer are removed (non-ADD-PATH behavior).
    /// Returns true if a path was actually removed.
    fn remove_peer_path(
        &mut self,
        key: &RouteKey,
        peer_ip: IpAddr,
        remote_path_id: Option<u32>,
    ) -> bool {
        let freed = self.remove_paths(key, |p| {
            p.is_from_peer(peer_ip) && remote_path_id.is_none_or(|id| p.remote_path_id == Some(id))
        });
        let had_path = !freed.is_empty();
        self.path_ids.free_all(freed);
        had_path
    }

    pub fn get_routes(&self, afi_safi: Option<AfiSafi>) -> Vec<&Route> {
        self.tables.values(afi_safi).collect()
    }

    /// Update Loc-RIB from ordered pending routes.
    /// Routes are processed in order to preserve causality across coalesced updates.
    pub(super) fn apply_peer_update<F>(
        &mut self,
        peer_ip: IpAddr,
        pending_routes: &[PendingRoute],
        import_policy: F,
    ) -> RouteDelta
    where
        F: Fn(&RouteKey, &mut Path) -> bool,
    {
        let affected: Vec<RouteKey> = pending_routes
            .iter()
            .map(|route| route.route_key())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let old_best: HashMap<RouteKey, Arc<Path>> = affected
            .iter()
            .filter_map(|key| {
                self.get_best_path(key)
                    .map(|best| (key.clone(), Arc::clone(best)))
            })
            .collect();

        let mut rejected: HashSet<RouteKey> = HashSet::new();
        for pending_route in pending_routes {
            match pending_route {
                PendingRoute::Withdraw((key, remote_path_id)) => {
                    info!(route_key = ?key, peer_ip = %peer_ip, "withdrawing route from Loc-RIB");
                    self.remove_peer_path(key, peer_ip, *remote_path_id);
                }
                PendingRoute::Announce(RoutePath {
                    key,
                    path: path_arc,
                }) => {
                    let mut path = (**path_arc).clone();
                    if import_policy(key, &mut path) {
                        if self.upsert_path(key.clone(), Arc::new(path)) {
                            info!(route_key = ?key, peer_ip = %peer_ip, "adding route to Loc-RIB");
                        } else {
                            warn!(route_key = ?key, peer_ip = %peer_ip, "route rejected: max LS entries reached");
                            rejected.insert(key.clone());
                        }
                    } else {
                        debug!(route_key = ?key, peer_ip = %peer_ip, "route rejected by import policy");
                        self.remove_peer_path(key, peer_ip, path_arc.remote_path_id);
                    }
                }
            }
        }

        let affected: Vec<RouteKey> = affected
            .into_iter()
            .filter(|key| !rejected.contains(key))
            .collect();
        let best_changed = affected
            .iter()
            .filter(|key| self.best_path_changed(key, old_best.get(*key)))
            .cloned()
            .collect();
        RouteDelta {
            best_changed,
            changed: affected,
        }
    }
}

impl Default for LocRib {
    fn default() -> Self {
        Self::new(LocRibConfig::default())
    }
}

impl LocRib {
    pub fn new(config: LocRibConfig) -> Self {
        LocRib {
            tables: PrefixTables::new(),
            path_ids: BitmapPathIdAllocator::new(),
            config,
        }
    }
}

impl<A: PathIdAllocator> LocRib<A> {
    pub fn with_path_ids(path_ids: A) -> Self {
        LocRib {
            tables: PrefixTables::new(),
            path_ids,
            config: LocRibConfig::default(),
        }
    }

    /// Add a locally originated route.
    /// Returns Err if the route was rejected (e.g. max LS entries reached).
    pub(super) fn add_local_route(
        &mut self,
        key: RouteKey,
        path_attrs: PathAttrs,
    ) -> Result<RouteDelta, LocRibError> {
        let old_best = self.get_best_path(&key).map(Arc::clone);
        let path = Arc::new(Path {
            local_path_id: None,
            remote_path_id: None,
            stale: false,
            rpki_state: RpkiValidation::NotFound,
            attrs: Arc::new(PathAttrs {
                source: RouteSource::Local,
                local_pref: path_attrs.local_pref.or(Some(DEFAULT_LOCAL_PREF)),
                ..path_attrs
            }),
        });
        if !self.upsert_path(key.clone(), path) {
            return Err(LocRibError::MaxLsEntriesReached {
                limit: self.config.max_ls_entries,
            });
        }
        let best_changed = if self.best_path_changed(&key, old_best.as_ref()) {
            vec![key.clone()]
        } else {
            vec![]
        };
        Ok(RouteDelta {
            best_changed,
            changed: vec![key],
        })
    }

    /// Remove a locally originated route
    pub(super) fn remove_local_route(&mut self, key: &RouteKey) -> RouteDelta {
        info!(key = ?key, "removing local route from Loc-RIB");

        let key = key.clone();
        let old_best = self.get_best_path(&key).map(Arc::clone);
        let freed = self.remove_paths(&key, |p| p.attrs.source == RouteSource::Local);
        if freed.is_empty() {
            return RouteDelta::new();
        }
        self.path_ids.free_all(freed);
        let best_changed = if self.best_path_changed(&key, old_best.as_ref()) {
            vec![key.clone()]
        } else {
            vec![]
        };
        RouteDelta {
            best_changed,
            changed: vec![key],
        }
    }

    /// Remove all routes from a peer. Returns a RouteDelta with best_changed
    /// (prefixes where best path changed) and changed (all affected prefixes).
    pub(super) fn remove_routes_from_peer(&mut self, peer_ip: IpAddr) -> RouteDelta {
        self.retain_peer_routes(peer_ip, &[])
    }

    /// Keep a peer's routes only in the `keep` families; remove the rest.
    pub(super) fn retain_peer_routes(&mut self, peer_ip: IpAddr, keep: &[AfiSafi]) -> RouteDelta {
        let changed: Vec<RouteKey> = self
            .get_peer_route_keys(peer_ip)
            .into_iter()
            .filter(|key| !keep.contains(&key.afi_safi()))
            .collect();

        let old_best: HashMap<RouteKey, Arc<Path>> = changed
            .iter()
            .filter_map(|key| {
                self.get_best_path(key)
                    .map(|best| (key.clone(), Arc::clone(best)))
            })
            .collect();

        for key in &changed {
            self.remove_peer_path(key, peer_ip, None);
        }

        let best_changed = changed
            .iter()
            .filter(|key| self.best_path_changed(key, old_best.get(key)))
            .cloned()
            .collect();

        RouteDelta {
            best_changed,
            changed,
        }
    }

    pub fn routes_len(&self) -> usize {
        self.tables.len()
    }

    pub fn paths_len(&self) -> usize {
        self.tables
            .values(None)
            .map(|route| route.paths.len())
            .sum()
    }

    /// Route count per address family this table holds. Zero counts included.
    pub fn family_counts(&self) -> [(AfiSafi, usize); 3] {
        self.tables.family_counts()
    }

    /// Returns true if the best path for a route key differs from the old snapshot.
    fn best_path_changed(&self, key: &RouteKey, old: Option<&Arc<Path>>) -> bool {
        match (old, self.get_best_path(key)) {
            (Some(old), Some(new)) => !Arc::ptr_eq(old, new),
            (None, None) => false,
            _ => true,
        }
    }

    pub fn get_best_path(&self, key: &RouteKey) -> Option<&Arc<Path>> {
        self.tables.get(key).and_then(|route| route.paths.first())
    }

    pub fn get_all_paths(&self, key: &RouteKey) -> Vec<Arc<Path>> {
        self.tables
            .get(key)
            .map(|route| route.paths.clone())
            .unwrap_or_default()
    }

    pub fn has_route(&self, key: &RouteKey) -> bool {
        self.tables.contains_key(key)
    }

    /// Get paths for an AFI/SAFI. If `all_paths` is true, returns every path
    /// (ADD-PATH); otherwise returns only the best path per route key.
    pub fn get_paths(&self, afi_safi: AfiSafi, all_paths: bool) -> Vec<RoutePath> {
        let routes = self.get_routes(Some(afi_safi));
        if all_paths {
            routes
                .into_iter()
                .flat_map(|route| {
                    let key = route.key.clone();
                    route.paths.iter().map(move |path| RoutePath {
                        key: key.clone(),
                        path: Arc::clone(path),
                    })
                })
                .collect()
        } else {
            routes
                .into_iter()
                .filter_map(|route| {
                    route.paths.first().map(|path| RoutePath {
                        key: route.key.clone(),
                        path: Arc::clone(path),
                    })
                })
                .collect()
        }
    }

    /// Remove the peer's paths at `paths`.
    pub(super) fn remove_peer_paths(&mut self, peer_ip: IpAddr, paths: &[PeerPaths]) -> RouteDelta {
        self.edit_peer_paths(peer_ip, paths, |_| false)
    }

    /// RFC 9494: move the peer's paths at `paths` to the LLGR phase.
    pub(super) fn apply_llgr(&mut self, peer_ip: IpAddr, paths: &[PeerPaths]) -> RouteDelta {
        self.edit_peer_paths(peer_ip, paths, transition_to_llgr)
    }

    /// Keep the peer's paths at `paths` for which `keep` returns true.
    fn edit_peer_paths(
        &mut self,
        peer_ip: IpAddr,
        paths: &[PeerPaths],
        keep: impl Fn(&mut Arc<Path>) -> bool,
    ) -> RouteDelta {
        let mut delta = RouteDelta::new();
        for (key, remote_path_ids) in paths {
            let Some(route) = self.tables.get_mut(key) else {
                continue;
            };
            let old_best = route.paths.first().map(Arc::clone);
            let mut visited = false;
            let mut freed = Vec::new();
            route.paths.retain_mut(|path| {
                if !path.is_from_peer(peer_ip) || !remote_path_ids.contains(&path.remote_path_id) {
                    return true;
                }
                visited = true;
                if keep(path) {
                    return true;
                }
                freed.extend(path.local_path_id);
                false
            });
            if !visited {
                continue;
            }
            rank_paths(&mut route.paths);
            if route.paths.is_empty() {
                self.tables.remove(key);
            }
            self.path_ids.free_all(freed);
            delta.changed.push(key.clone());
            if self.best_path_changed(key, old_best.as_ref()) {
                delta.best_changed.push(key.clone());
            }
        }
        delta
    }

    /// Find all route prefixes in the RIB affected by VRP additions and removals.
    pub fn affected_prefixes(&self, added: &[Vrp], removed: &[Vrp]) -> HashSet<IpNetwork> {
        let mut affected = HashSet::new();
        for vrp in added.iter().chain(removed) {
            for prefix in self.subtree_prefixes(&vrp.prefix) {
                affected.insert(prefix);
            }
        }
        affected
    }

    /// Find all prefixes in the RIB that are subnets of (or equal to) the given prefix.
    pub fn subtree_prefixes(&self, prefix: &IpNetwork) -> Vec<IpNetwork> {
        self.tables.subtree(prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::*;
    use crate::bgp::wire::bgpls_nlri::LsNlri;
    use crate::bgp::wire::community;
    use crate::bgp::wire::msg_update::{AsPathSegment, AsPathSegmentType, NextHopAddr, Origin};
    use crate::bgp::wire::multiprotocol::Safi;
    use crate::net::{Ipv4Net, Ipv6Net};
    use std::net::Ipv6Addr;

    fn test_peer_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    }

    fn test_bgp_id() -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, 1)
    }

    fn test_peer_ip2() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
    }

    fn test_bgp_id2() -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, 2)
    }

    #[test]
    fn test_new_loc_rib() {
        let loc_rib = LocRib::default();
        assert!(loc_rib.get_routes(None).is_empty());
        assert_eq!(loc_rib.routes_len(), 0);
    }

    #[test]
    fn test_upsert_path() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();
        let path = create_test_path(peer_ip, test_bgp_id());

        loc_rib.upsert_path(RouteKey::Prefix(prefix), path.clone());

        let routes = loc_rib.get_routes(None);
        assert_eq!(routes.len(), 1);
        let expected_path = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.local_path_id = Some(1);
        });
        assert_eq!(
            *routes[0],
            Route {
                key: RouteKey::Prefix(prefix),
                paths: vec![expected_path]
            }
        );
    }

    #[test]
    fn test_add_multiple_routes_different_prefixes() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let peer_ip = test_peer_ip();

        let prefix1 = create_test_prefix();
        let prefix2 = IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, 1, 0, 0),
            prefix_length: 24,
        });

        loc_rib.upsert_path(
            RouteKey::Prefix(prefix1),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix2),
            create_test_path(peer_ip, test_bgp_id()),
        );

        let mut routes = loc_rib.get_routes(None);
        routes.sort_by_key(|r| format!("{:?}", r.key));

        let expected_path1 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.local_path_id = Some(1);
        });
        let expected_path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.local_path_id = Some(2);
        });
        let mut expected = [
            Route {
                key: RouteKey::Prefix(prefix1),
                paths: vec![expected_path1],
            },
            Route {
                key: RouteKey::Prefix(prefix2),
                paths: vec![expected_path2],
            },
        ];
        expected.sort_by_key(|r| format!("{:?}", r.key));

        let expected_refs: Vec<&Route> = expected.iter().collect();
        assert_eq!(routes, expected_refs);
    }

    #[test]
    fn test_add_multiple_paths_same_prefix_different_peers() {
        let mut loc_rib = LocRib::default();
        let peer1 = test_peer_ip();
        let peer2 = test_peer_ip2();
        let prefix = create_test_prefix();

        let path1 = create_test_path(peer1, test_bgp_id());
        let path2 = create_test_path(peer2, test_bgp_id2());

        loc_rib.upsert_path(RouteKey::Prefix(prefix), path1.clone());
        loc_rib.upsert_path(RouteKey::Prefix(prefix), path2.clone());

        let routes = loc_rib.get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].key, RouteKey::Prefix(prefix));

        let mut paths = routes[0].paths.clone();
        paths.sort_by_key(|p| format!("{:?}", p.source()));

        let mut expected_paths = [path1, path2];
        expected_paths.sort_by_key(|p| format!("{:?}", p.source()));

        assert_eq!(paths.len(), expected_paths.len());
        for (path, exp) in paths.iter().zip(expected_paths.iter()) {
            assert_eq!(path.attrs, exp.attrs);
        }
    }

    #[test]
    fn test_upsert_path_same_peer_updates_path() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();

        let path1 = create_test_path(peer_ip, test_bgp_id());
        let path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.attrs_mut().as_path = vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![300, 400],
            }];
        });

        loc_rib.upsert_path(RouteKey::Prefix(prefix), path1);
        loc_rib.upsert_path(RouteKey::Prefix(prefix), Arc::clone(&path2));

        let routes = loc_rib.get_routes(None);
        assert_eq!(routes.len(), 1);
        let expected_path = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.local_path_id = Some(1);
            p.attrs_mut().as_path = path2.attrs.as_path.clone();
        });
        assert_eq!(
            *routes[0],
            Route {
                key: RouteKey::Prefix(prefix),
                paths: vec![expected_path]
            }
        );
    }

    #[test]
    fn test_upsert_path_updates_rpki_state_in_place() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();

        let path = create_test_path(peer_ip, test_bgp_id());
        loc_rib.upsert_path(RouteKey::Prefix(prefix), path);

        let ptr_before = Arc::as_ptr(&loc_rib.get_routes(None)[0].paths[0]);

        // Same attrs, different rpki_state — should update in place, same Arc.
        let path_valid = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.rpki_state = RpkiValidation::Valid;
        });
        loc_rib.upsert_path(RouteKey::Prefix(prefix), path_valid);

        let routes = loc_rib.get_routes(None);
        assert_eq!(routes[0].paths[0].rpki_state, RpkiValidation::Valid);
        // Arc identity preserved — no replacement, just in-place mutation.
        assert_eq!(ptr_before, Arc::as_ptr(&routes[0].paths[0]));
    }

    #[test]
    fn test_remove_routes_from_peer() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let peer1 = test_peer_ip();
        let peer2 = test_peer_ip2();
        let prefix = create_test_prefix();

        let path1 = create_test_path(peer1, test_bgp_id());
        let path2 = create_test_path(peer2, test_bgp_id2());

        loc_rib.upsert_path(RouteKey::Prefix(prefix), path1);
        loc_rib.upsert_path(RouteKey::Prefix(prefix), path2.clone());

        loc_rib.remove_routes_from_peer(peer1);

        let routes = loc_rib.get_routes(None);
        assert_eq!(routes.len(), 1);
        let expected_path = create_test_path_with(peer2, test_bgp_id2(), |p| {
            p.local_path_id = Some(2);
        });
        assert_eq!(
            *routes[0],
            Route {
                key: RouteKey::Prefix(prefix),
                paths: vec![expected_path]
            }
        );
    }

    #[test]
    fn test_remove_routes_from_peer_removes_empty_routes() {
        let mut loc_rib = LocRib::default();
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();
        let path = create_test_path(peer_ip, test_bgp_id());

        loc_rib.upsert_path(RouteKey::Prefix(prefix), path);
        loc_rib.remove_routes_from_peer(peer_ip);

        assert!(loc_rib.get_routes(None).is_empty());
        assert_eq!(loc_rib.routes_len(), 0);
    }

    #[test]
    fn test_add_and_remove_local_route() {
        let mut loc_rib = LocRib::default();
        let prefix = create_test_prefix();
        let next_hop = Ipv4Addr::new(192, 0, 2, 1);

        let key = RouteKey::Prefix(prefix);
        loc_rib
            .add_local_route(
                key.clone(),
                PathAttrs {
                    next_hop: NextHopAddr::Ipv4(next_hop),
                    origin: Origin::IGP,
                    as_path: vec![],
                    source: RouteSource::Local,
                    local_pref: None,
                    med: None,
                    atomic_aggregate: false,
                    aggregator: None,
                    communities: vec![],
                    extended_communities: vec![],
                    large_communities: vec![],
                    unknown_attrs: vec![],
                    originator_id: None,
                    cluster_list: vec![],
                    ls_attr: None,
                },
            )
            .expect("add_local_route should succeed");
        assert_eq!(loc_rib.routes_len(), 1);
        assert!(loc_rib.has_route(&key));

        assert!(loc_rib.remove_local_route(&key).has_changes());
        assert_eq!(loc_rib.routes_len(), 0);
        assert!(!loc_rib.has_route(&key));

        // Removing again should return no changes
        assert!(!loc_rib.remove_local_route(&key).has_changes());
    }

    #[test]
    fn test_add_local_route_with_custom_local_pref() {
        let mut loc_rib = LocRib::default();
        let prefix = create_test_prefix();
        let next_hop = Ipv4Addr::new(192, 0, 2, 1);

        loc_rib
            .add_local_route(
                RouteKey::Prefix(prefix),
                PathAttrs {
                    next_hop: NextHopAddr::Ipv4(next_hop),
                    origin: Origin::IGP,
                    as_path: vec![],
                    source: RouteSource::Local,
                    local_pref: Some(200),
                    med: None,
                    atomic_aggregate: false,
                    aggregator: None,
                    communities: vec![],
                    extended_communities: vec![],
                    large_communities: vec![],
                    unknown_attrs: vec![],
                    originator_id: None,
                    cluster_list: vec![],
                    ls_attr: None,
                },
            )
            .expect("add_local_route should succeed");

        let path = loc_rib.get_best_path(&RouteKey::Prefix(prefix)).unwrap();
        assert_eq!(path.local_pref(), Some(200));
    }

    #[test]
    fn test_mixed_ipv4_ipv6_routes() {
        let mut loc_rib = LocRib::default();
        let peer_ip = test_peer_ip();

        let prefix_v4 = IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        });
        let prefix_v6 = IpNetwork::V6(Ipv6Net {
            address: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        });

        loc_rib.upsert_path(
            RouteKey::Prefix(prefix_v4),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix_v6),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix_v4),
            create_test_path(test_peer_ip2(), test_bgp_id2()),
        );

        assert_eq!(loc_rib.routes_len(), 2);
        assert_eq!(loc_rib.paths_len(), 3);
        assert!(loc_rib.has_route(&RouteKey::Prefix(prefix_v4)));
        assert!(loc_rib.has_route(&RouteKey::Prefix(prefix_v6)));

        let routes = loc_rib.get_routes(None);
        assert_eq!(routes.len(), 2);
    }

    #[test]
    fn test_get_routes_family_filter() {
        let mut loc_rib = LocRib::default();
        let peer_ip = test_peer_ip();
        let path = create_test_path(peer_ip, test_bgp_id());

        let v4_key = RouteKey::Prefix(create_test_prefix());
        let v6_key = RouteKey::Prefix(IpNetwork::V6(Ipv6Net {
            address: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        }));
        let ls_key = RouteKey::LinkState(Box::new(test_ls_nlri(1)));

        loc_rib.upsert_path(v4_key.clone(), Arc::clone(&path));
        loc_rib.upsert_path(v6_key.clone(), Arc::clone(&path));
        loc_rib.upsert_path(ls_key.clone(), Arc::clone(&path));

        // upsert_path assigns local_path_id sequentially: 1, 2, 3
        fn make_expected(key: RouteKey, path: &Arc<Path>, path_id: u32) -> Route {
            let mut expected_path = (**path).clone();
            expected_path.local_path_id = Some(path_id);
            Route {
                key,
                paths: vec![Arc::new(expected_path)],
            }
        }
        let v4_route = make_expected(v4_key, &path, 1);
        let v6_route = make_expected(v6_key, &path, 2);
        let ls_route = make_expected(ls_key, &path, 3);

        let cases: Vec<(&str, Option<AfiSafi>, Vec<&Route>)> = vec![
            ("all", None, vec![&v4_route, &v6_route, &ls_route]),
            (
                "ipv4",
                Some(AfiSafi::new(Afi::Ipv4, Safi::Unicast)),
                vec![&v4_route],
            ),
            (
                "ipv6",
                Some(AfiSafi::new(Afi::Ipv6, Safi::Unicast)),
                vec![&v6_route],
            ),
            (
                "ls",
                Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)),
                vec![&ls_route],
            ),
            (
                "unsupported",
                Some(AfiSafi::new(Afi::Ipv4, Safi::LinkState)),
                vec![],
            ),
        ];

        for (name, filter, expected) in &cases {
            let mut actual = loc_rib.get_routes(*filter);
            actual.sort_by_key(|r| format!("{:?}", r.key));
            let mut expected: Vec<&Route> = expected.clone();
            expected.sort_by_key(|r| format!("{:?}", r.key));
            assert_eq!(actual, expected, "filter={name}");
        }
    }

    #[test]
    fn test_remove_routes_from_peer_mixed() {
        let mut loc_rib = LocRib::default();
        let peer1 = test_peer_ip();
        let peer2 = test_peer_ip2();

        let prefix_v4 = create_test_prefix();
        let prefix_v6 = IpNetwork::V6(Ipv6Net {
            address: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        });

        loc_rib.upsert_path(
            RouteKey::Prefix(prefix_v4),
            create_test_path(peer1, test_bgp_id()),
        );
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix_v6),
            create_test_path(peer2, test_bgp_id2()),
        );

        let delta = loc_rib.remove_routes_from_peer(peer1);

        assert_eq!(delta.best_changed.len(), 1);
        assert_eq!(delta.best_changed[0], RouteKey::Prefix(prefix_v4));
        assert_eq!(delta.changed.len(), 1);
        assert_eq!(delta.changed[0], RouteKey::Prefix(prefix_v4));
        assert!(!loc_rib.has_route(&RouteKey::Prefix(prefix_v4)));
        assert!(loc_rib.has_route(&RouteKey::Prefix(prefix_v6)));
    }

    #[test]
    fn test_empty_tables() {
        let loc_rib = LocRib::default();
        assert_eq!(loc_rib.routes_len(), 0);
        assert_eq!(loc_rib.get_routes(None).len(), 0);
    }

    // --- Path ID allocation tests ---

    #[test]
    fn test_path_id_allocated_on_add() {
        let mut loc_rib = LocRib::default();
        let prefix = create_test_prefix();
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        loc_rib.upsert_path(RouteKey::Prefix(prefix), path);

        let stored = loc_rib.get_best_path(&RouteKey::Prefix(prefix)).unwrap();
        assert!(
            stored.local_path_id.is_some(),
            "loc-rib path should have allocated ID"
        );
    }

    #[test]
    fn test_path_id_reused_on_replace() {
        let mut loc_rib = LocRib::default();
        let prefix = create_test_prefix();
        let peer_ip = test_peer_ip();

        // Add initial path
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix),
            create_test_path(peer_ip, test_bgp_id()),
        );
        let id1 = loc_rib
            .get_best_path(&RouteKey::Prefix(prefix))
            .unwrap()
            .local_path_id;

        let before = Arc::clone(loc_rib.get_best_path(&RouteKey::Prefix(prefix)).unwrap());

        // Replace with updated path (same source, same remote_path_id=None)
        let path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.attrs_mut().med = Some(50);
        });
        loc_rib.upsert_path(RouteKey::Prefix(prefix), path2);
        let after = loc_rib.get_best_path(&RouteKey::Prefix(prefix)).unwrap();

        assert_eq!(
            id1, after.local_path_id,
            "replaced path should inherit local_path_id"
        );
        assert!(
            !Arc::ptr_eq(&before, after),
            "path should be replaced, not reused"
        );
    }

    #[test]
    fn test_identical_path_is_noop() {
        let mut loc_rib = LocRib::default();
        let prefix = create_test_prefix();
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        loc_rib.upsert_path(RouteKey::Prefix(prefix), Arc::clone(&path));
        let stored = loc_rib.get_best_path(&RouteKey::Prefix(prefix)).unwrap();
        let ptr_before = Arc::as_ptr(stored);

        // Re-add identical path — should not replace the Arc
        loc_rib.upsert_path(RouteKey::Prefix(prefix), Arc::clone(&path));
        let stored = loc_rib.get_best_path(&RouteKey::Prefix(prefix)).unwrap();
        assert!(
            std::ptr::eq(ptr_before, Arc::as_ptr(stored)),
            "identical path should keep existing Arc"
        );
    }

    #[test]
    fn test_path_id_different_sources_get_unique_ids() {
        let mut loc_rib = LocRib::default();
        let prefix = create_test_prefix();

        loc_rib.upsert_path(
            RouteKey::Prefix(prefix),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix),
            create_test_path(test_peer_ip2(), test_bgp_id2()),
        );

        let routes = loc_rib.get_routes(None);
        let ids: Vec<Option<u32>> = routes[0].paths.iter().map(|p| p.local_path_id).collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1], "different sources should get different IDs");
    }

    #[test]
    fn test_path_id_different_remote_path_id_coexist() {
        let mut loc_rib = LocRib::default();
        let prefix = create_test_prefix();
        let peer_ip = test_peer_ip();

        // Add two paths from same peer with different remote path IDs
        let path1 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.remote_path_id = Some(1);
        });
        loc_rib.upsert_path(RouteKey::Prefix(prefix), path1);

        let path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.remote_path_id = Some(2);
        });
        loc_rib.upsert_path(RouteKey::Prefix(prefix), path2);

        let routes = loc_rib.get_routes(None);
        assert_eq!(
            routes[0].paths.len(),
            2,
            "different remote_path_ids should coexist"
        );

        let ids: Vec<Option<u32>> = routes[0].paths.iter().map(|p| p.local_path_id).collect();
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn test_path_id_freed_on_peer_removal() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let prefix = create_test_prefix();
        let peer_ip = test_peer_ip();

        loc_rib.upsert_path(
            RouteKey::Prefix(prefix),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.remove_routes_from_peer(peer_ip);

        assert_eq!(loc_rib.path_ids.freed, vec![1]);
    }

    #[test]
    fn test_path_id_freed_on_local_route_removal() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let prefix = create_test_prefix();

        let key = RouteKey::Prefix(prefix);
        loc_rib
            .add_local_route(
                key.clone(),
                PathAttrs {
                    next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                    origin: Origin::IGP,
                    as_path: vec![],
                    source: RouteSource::Local,
                    local_pref: None,
                    med: None,
                    atomic_aggregate: false,
                    aggregator: None,
                    communities: vec![],
                    extended_communities: vec![],
                    large_communities: vec![],
                    unknown_attrs: vec![],
                    originator_id: None,
                    cluster_list: vec![],
                    ls_attr: None,
                },
            )
            .expect("add_local_route should succeed");
        loc_rib.remove_local_route(&key);

        assert_eq!(loc_rib.path_ids.freed, vec![1]);
    }

    #[test]
    fn test_path_id_freed_on_remove_all_peer_paths() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let peer_ip = test_peer_ip();

        loc_rib.upsert_path(
            RouteKey::Prefix(create_test_prefix_n(0)),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.upsert_path(
            RouteKey::Prefix(create_test_prefix_n(1)),
            create_test_path(peer_ip, test_bgp_id()),
        );
        loc_rib.remove_routes_from_peer(peer_ip);

        let mut freed = loc_rib.path_ids.freed.clone();
        freed.sort();
        assert_eq!(freed, vec![1, 2]);
    }

    #[test]
    fn test_get_all_paths() {
        let mut loc_rib = LocRib::default();
        let prefix = create_test_prefix();

        // Empty prefix -> empty vec
        assert!(loc_rib.get_all_paths(&RouteKey::Prefix(prefix)).is_empty());

        // One path
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        assert_eq!(loc_rib.get_all_paths(&RouteKey::Prefix(prefix)).len(), 1);

        // Two paths from different peers
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix),
            create_test_path(test_peer_ip2(), test_bgp_id2()),
        );
        let paths = loc_rib.get_all_paths(&RouteKey::Prefix(prefix));
        assert_eq!(paths.len(), 2);
        // Best first: same neighbor AS and MED, lower BGP ID wins.
        assert_eq!(paths[0].source().peer_ip(), Some(test_peer_ip()));
    }

    #[test]
    fn test_apply_peer_update_returns_changed() {
        let mut loc_rib = LocRib::default();
        let peer1 = test_peer_ip();
        let peer2 = test_peer_ip2();
        let prefix = create_test_prefix();

        // Add a route from peer1 (the best)
        loc_rib.upsert_path(
            RouteKey::Prefix(prefix),
            create_test_path(peer1, test_bgp_id()),
        );

        // Now announce from peer2 with a worse path (longer AS path)
        let worse_path = create_test_path_with(peer2, test_bgp_id2(), |p| {
            p.attrs_mut().as_path = vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![100, 200, 300],
            }];
        });

        let delta = loc_rib.apply_peer_update(
            peer2,
            &[PendingRoute::Announce(RoutePath {
                key: RouteKey::Prefix(prefix),
                path: worse_path,
            })],
            |_, _| true,
        );

        // Best didn't change (peer1's path is still best)
        assert!(
            delta.best_changed.is_empty(),
            "best should not have changed"
        );
        // But the prefix IS affected (new path added)
        assert_eq!(
            delta.changed,
            vec![RouteKey::Prefix(prefix)],
            "prefix should be in changed"
        );
        // Both paths should exist
        assert_eq!(loc_rib.get_all_paths(&RouteKey::Prefix(prefix)).len(), 2);
    }

    #[test]
    fn test_edit_peer_paths() {
        // Only the given peer paths change. Another peer's path stays.
        let mut loc_rib = LocRib::default();
        let peer_ip = test_peer_ip();
        let key = |octet: u8| {
            RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
                address: Ipv4Addr::new(10, 0, octet, 0),
                prefix_length: 24,
            }))
        };
        let path = |remote_path_id: Option<u32>, communities: Vec<u32>| {
            create_test_path_with(peer_ip, test_bgp_id(), |p| {
                p.remote_path_id = remote_path_id;
                p.attrs_mut().communities = communities;
            })
        };
        loc_rib.upsert_path(key(1), path(Some(1), vec![]));
        loc_rib.upsert_path(key(1), path(Some(2), vec![]));
        loc_rib.upsert_path(key(1), create_test_path(test_peer_ip2(), test_bgp_id2()));
        loc_rib.upsert_path(key(2), path(None, vec![community::NO_LLGR]));

        let delta =
            loc_rib.remove_peer_paths(peer_ip, &[(key(1), vec![Some(2)]), (key(3), vec![None])]);
        assert_eq!(delta.changed, vec![key(1)]);
        let remote_path_ids: Vec<_> = loc_rib
            .get_all_paths(&key(1))
            .iter()
            .filter(|p| p.is_from_peer(peer_ip))
            .map(|p| p.remote_path_id)
            .collect();
        assert_eq!(remote_path_ids, vec![Some(1)]);

        let delta = loc_rib.apply_llgr(peer_ip, &[(key(1), vec![Some(1)]), (key(2), vec![None])]);
        assert_eq!(delta.changed, vec![key(1), key(2)]);
        let tagged = |path: &Arc<Path>| path.attrs.communities.contains(&community::LLGR_STALE);
        for path in loc_rib.get_all_paths(&key(1)) {
            assert_eq!(tagged(&path), path.is_from_peer(peer_ip));
        }
        assert!(!loc_rib.has_route(&key(2)));
    }

    #[test]
    fn test_route_delta_has_changes() {
        let prefix_key = RouteKey::Prefix(create_test_prefix());
        let cases = vec![
            ("empty", vec![], vec![], false),
            ("best_changed only", vec![prefix_key.clone()], vec![], true),
            ("changed only", vec![], vec![prefix_key.clone()], true),
            (
                "both",
                vec![prefix_key.clone()],
                vec![prefix_key.clone()],
                true,
            ),
        ];
        for (desc, best_changed, changed, expected) in cases {
            let delta = RouteDelta {
                best_changed,
                changed,
            };
            assert_eq!(delta.has_changes(), expected, "{desc}");
        }
    }

    /// Regression test: when a better path (lower bgp_id) arrives after a worse one,
    /// best_changed must include the prefix so adj-rib-out gets updated.
    #[test]
    fn test_best_changed_detects_better_path_from_second_peer() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let prefix = create_test_prefix();

        // Peer with higher bgp_id (worse) sends first
        let peer_high = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
        let bgp_id_high = Ipv4Addr::new(127, 0, 0, 4);
        let path_high = create_test_path(peer_high, bgp_id_high);

        let delta1 = loc_rib.apply_peer_update(
            peer_high,
            &[PendingRoute::Announce(RoutePath {
                key: RouteKey::Prefix(prefix),
                path: path_high,
            })],
            |_prefix, _path| true,
        );
        assert!(
            delta1.best_changed.contains(&RouteKey::Prefix(prefix)),
            "first path should trigger best_changed"
        );

        // Peer with lower bgp_id (better) sends second
        let peer_low = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id_low = Ipv4Addr::new(127, 0, 0, 1);
        let path_low = create_test_path(peer_low, bgp_id_low);

        let delta2 = loc_rib.apply_peer_update(
            peer_low,
            &[PendingRoute::Announce(RoutePath {
                key: RouteKey::Prefix(prefix),
                path: path_low,
            })],
            |_prefix, _path| true,
        );
        assert!(
            delta2.best_changed.contains(&RouteKey::Prefix(prefix)),
            "better path from second peer must trigger best_changed"
        );

        // Verify the best path is from the lower bgp_id peer
        let best = loc_rib.get_best_path(&RouteKey::Prefix(prefix)).unwrap();
        assert_eq!(
            best.source().peer_ip(),
            Some(peer_low),
            "best path should be from peer with lower bgp_id"
        );
    }

    #[test]
    fn test_announce_then_withdraw_same_path() {
        let mut loc_rib = LocRib::default();
        let peer_ip = test_peer_ip();
        let prefix = create_test_prefix();
        let path = create_test_path(peer_ip, test_bgp_id());
        let remote_path_id = path.remote_path_id;

        let routes = vec![
            PendingRoute::Announce(RoutePath {
                key: RouteKey::Prefix(prefix),
                path: path.clone(),
            }),
            PendingRoute::Withdraw((RouteKey::Prefix(prefix), remote_path_id)),
        ];

        loc_rib.apply_peer_update(peer_ip, &routes, |_, _| true);

        assert!(
            loc_rib.get_best_path(&RouteKey::Prefix(prefix)).is_none(),
            "path should be gone: withdraw after announce must win"
        );
    }

    #[test]
    fn test_route_delta_extend() {
        let net1 = IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 24,
        });
        let net2 = IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, 0, 1, 0),
            prefix_length: 24,
        });

        let key1 = RouteKey::Prefix(net1);
        let key2 = RouteKey::Prefix(net2);

        let mut delta1 = RouteDelta {
            best_changed: vec![key1.clone()],
            changed: vec![key1.clone()],
        };
        let delta2 = RouteDelta {
            best_changed: vec![key2.clone()],
            changed: vec![key2.clone()],
        };

        delta1.extend(delta2);

        assert_eq!(delta1.best_changed, vec![key1.clone(), key2.clone()]);
        assert_eq!(delta1.changed, vec![key1, key2]);
    }

    fn test_ls_nlri(router_id: u8) -> LsNlri {
        use crate::bgp::wire::bgpls_nlri::{
            build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
        };

        build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::IsIsL1,
            0,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    igp_router_id: Some(vec![router_id]),
                    ..NodeDescriptor::default()
                },
            },
            None,
        )
    }

    fn ls_key(nlri: LsNlri) -> RouteKey {
        RouteKey::LinkState(Box::new(nlri))
    }

    #[test]
    fn test_upsert_ls_path() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let nlri = test_ls_nlri(1);
        let key = ls_key(nlri.clone());
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        loc_rib.upsert_path(key.clone(), path);

        assert_eq!(
            loc_rib
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            1
        );
        let best = loc_rib.get_best_path(&key);
        assert!(best.is_some());
        assert_eq!(best.unwrap().local_path_id, Some(1));
    }

    #[test]
    fn test_ls_best_path_selection() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let key = ls_key(test_ls_nlri(1));

        let path_low = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.attrs_mut().local_pref = Some(50);
        });
        let path_high = create_test_path_with(test_peer_ip2(), test_bgp_id2(), |p| {
            p.attrs_mut().local_pref = Some(200);
        });

        loc_rib.upsert_path(key.clone(), path_low);
        loc_rib.upsert_path(key.clone(), path_high);

        let best = loc_rib.get_best_path(&key).unwrap();
        assert_eq!(best.local_pref(), Some(200));
        assert_eq!(loc_rib.get_all_paths(&key).len(), 2);
    }

    #[test]
    fn test_withdraw_ls_route() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let key = ls_key(test_ls_nlri(1));
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        loc_rib.upsert_path(key.clone(), path);
        assert_eq!(
            loc_rib
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            1
        );

        let removed = loc_rib.remove_peer_path(&key, test_peer_ip(), None);
        assert!(removed);
        assert_eq!(
            loc_rib
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            0
        );
        assert!(loc_rib.get_best_path(&key).is_none());
    }

    #[test]
    fn test_replace_ls_route() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let key = ls_key(test_ls_nlri(1));

        let path1 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.attrs_mut().med = Some(10);
        });
        loc_rib.upsert_path(key.clone(), path1);

        let path2 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.attrs_mut().med = Some(20);
        });
        loc_rib.upsert_path(key.clone(), path2);

        assert_eq!(
            loc_rib
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            1
        );
        let best = loc_rib.get_best_path(&key).unwrap();
        assert_eq!(best.med(), Some(20));
    }

    #[test]
    fn test_remove_ls_routes_from_peer() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let key1 = ls_key(test_ls_nlri(1));
        let key2 = ls_key(test_ls_nlri(2));

        loc_rib.upsert_path(
            key1.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        loc_rib.upsert_path(
            key2.clone(),
            create_test_path(test_peer_ip2(), test_bgp_id2()),
        );

        let delta = loc_rib.remove_routes_from_peer(test_peer_ip());

        assert_eq!(
            loc_rib
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            1
        );
        assert!(loc_rib.get_best_path(&key1).is_none());
        assert!(loc_rib.get_best_path(&key2).is_some());
        assert!(delta.best_changed.contains(&key1));
        assert!(delta.changed.contains(&key1));
    }

    #[test]
    fn test_ls_different_nlri_key() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let key1 = ls_key(test_ls_nlri(1));
        let key2 = ls_key(test_ls_nlri(2));

        loc_rib.upsert_path(
            key1.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        loc_rib.upsert_path(
            key2.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );

        assert_eq!(
            loc_rib
                .get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)))
                .len(),
            2
        );
        assert!(loc_rib.get_best_path(&key1).is_some());
        assert!(loc_rib.get_best_path(&key2).is_some());
    }

    #[test]
    fn test_apply_peer_update_ls_route() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let key = ls_key(test_ls_nlri(1));
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        let routes = vec![PendingRoute::Announce(RoutePath {
            key: key.clone(),
            path,
        })];
        let delta = loc_rib.apply_peer_update(test_peer_ip(), &routes, |_key, _path| true);

        assert!(loc_rib.get_best_path(&key).is_some());
        assert!(delta.best_changed.contains(&key));
        assert!(delta.changed.contains(&key));
    }

    #[test]
    fn test_apply_peer_update_ls_withdrawal() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let key = ls_key(test_ls_nlri(1));
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        // Insert first
        let routes = vec![PendingRoute::Announce(RoutePath {
            key: key.clone(),
            path,
        })];
        loc_rib.apply_peer_update(test_peer_ip(), &routes, |_key, _path| true);
        assert!(loc_rib.get_best_path(&key).is_some());

        // Withdraw
        let routes = vec![PendingRoute::Withdraw((key.clone(), None))];
        let delta = loc_rib.apply_peer_update(test_peer_ip(), &routes, |_key, _path| true);

        assert!(loc_rib.get_best_path(&key).is_none());
        assert!(delta.best_changed.contains(&key));
    }

    #[test]
    fn test_get_paths_ls() {
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        let key1 = ls_key(test_ls_nlri(1));
        let key2 = ls_key(test_ls_nlri(2));

        loc_rib.upsert_path(
            key1.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );
        loc_rib.upsert_path(
            key2.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        );

        let paths = loc_rib.get_paths(AfiSafi::new(Afi::LinkState, Safi::LinkState), false);
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().any(|rp| rp.key == key1));
        assert!(paths.iter().any(|rp| rp.key == key2));
    }

    #[test]
    fn test_max_ls_entries() {
        let cases = vec![
            // (max_ls_entries, num_inserts, expected_count)
            (0, 5, 5), // unlimited
            (3, 5, 3), // capped at 3
            (5, 3, 3), // under limit
            (1, 1, 1), // exactly at limit
        ];
        for (max_ls, num_inserts, expected) in cases {
            let mut loc_rib = LocRib::new(LocRibConfig {
                max_ls_entries: max_ls,
            });
            for i in 0..num_inserts {
                let nlri = test_ls_nlri(i as u8);
                let key = ls_key(nlri);
                let path = create_test_path(test_peer_ip(), test_bgp_id());
                loc_rib.upsert_path(key, path);
            }
            let routes = loc_rib.get_routes(Some(AfiSafi::new(Afi::LinkState, Safi::LinkState)));
            assert_eq!(
                routes.len(),
                expected as usize,
                "max_ls={max_ls}, inserts={num_inserts}"
            );
        }
    }

    #[test]
    fn test_max_ls_entries_update_existing_allowed() {
        let mut loc_rib = LocRib::new(LocRibConfig { max_ls_entries: 1 });
        let nlri = test_ls_nlri(1);
        let key = ls_key(nlri);

        // First insert succeeds
        let path1 = create_test_path(test_peer_ip(), test_bgp_id());
        assert!(loc_rib.upsert_path(key.clone(), path1));

        // Update to same key succeeds even at capacity
        let path2 = create_test_path("10.0.0.2".parse().unwrap(), Ipv4Addr::new(2, 2, 2, 2));
        assert!(loc_rib.upsert_path(key.clone(), path2));

        // New key rejected
        let nlri2 = test_ls_nlri(2);
        let key2 = ls_key(nlri2);
        let path3 = create_test_path(test_peer_ip(), test_bgp_id());
        assert!(!loc_rib.upsert_path(key2, path3));
    }

    #[test]
    fn test_max_ls_entries_does_not_affect_ip() {
        let mut loc_rib = LocRib::new(LocRibConfig { max_ls_entries: 1 });

        // Fill LS table to capacity
        let nlri = test_ls_nlri(1);
        let key = ls_key(nlri);
        loc_rib.upsert_path(key, create_test_path(test_peer_ip(), test_bgp_id()));

        // IPv4 insert still works
        let prefix_key = RouteKey::Prefix(create_test_prefix());
        assert!(loc_rib.upsert_path(
            prefix_key.clone(),
            create_test_path(test_peer_ip(), test_bgp_id()),
        ));
        assert!(loc_rib.get_best_path(&prefix_key).is_some());
    }

    #[test]
    fn test_add_local_route_rejected_at_capacity() {
        let mut loc_rib = LocRib::new(LocRibConfig { max_ls_entries: 1 });
        let nlri1 = test_ls_nlri(1);
        let key1 = ls_key(nlri1);
        let attrs = PathAttrs::clone(&create_test_path(test_peer_ip(), test_bgp_id()).attrs);
        assert!(loc_rib.add_local_route(key1, attrs.clone()).is_ok());

        let nlri2 = test_ls_nlri(2);
        let key2 = ls_key(nlri2);
        let result = loc_rib.add_local_route(key2, attrs);
        assert!(
            matches!(result, Err(LocRibError::MaxLsEntriesReached { limit: 1 })),
            "expected MaxLsEntriesReached, got {result:?}"
        );
    }

    fn med_path(peer: u8, bgp_id: u8, asn: u32, med: u32) -> Arc<Path> {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer));
        create_test_path_with(peer_ip, Ipv4Addr::new(9, 9, 9, bgp_id), |path| {
            let attrs = path.attrs_mut();
            attrs.as_path = vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![asn],
            }];
            attrs.med = Some(med);
        })
    }

    #[test]
    fn test_med_best_path_order_independent() {
        // A and B share neighbor AS 100, so B loses on MED. C beats A on BGP ID.
        let path_a = med_path(1, 3, 100, 10);
        let path_b = med_path(2, 1, 100, 20);
        let path_c = med_path(3, 2, 200, 0);
        let orders = [
            [&path_a, &path_b, &path_c],
            [&path_a, &path_c, &path_b],
            [&path_b, &path_a, &path_c],
            [&path_b, &path_c, &path_a],
            [&path_c, &path_a, &path_b],
            [&path_c, &path_b, &path_a],
        ];
        let key = RouteKey::Prefix(create_test_prefix());
        for (idx, order) in orders.into_iter().enumerate() {
            let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
            for path in order {
                loc_rib.upsert_path(key.clone(), path.clone());
            }
            let best = loc_rib.get_best_path(&key).unwrap();
            assert_eq!(
                best.source().peer_ip(),
                path_c.source().peer_ip(),
                "order {idx}"
            );
        }
    }

    #[test]
    fn test_med_best_path_after_removal() {
        // Ranked C, A, B. Without A, B no longer loses on MED and beats C on BGP ID.
        let path_a = med_path(1, 3, 100, 10);
        let path_b = med_path(2, 1, 100, 20);
        let path_c = med_path(3, 2, 200, 0);
        let key = RouteKey::Prefix(create_test_prefix());
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        for path in [&path_a, &path_b, &path_c] {
            loc_rib.upsert_path(key.clone(), path.clone());
        }
        let best = loc_rib.get_best_path(&key).unwrap();
        assert_eq!(best.source().peer_ip(), path_c.source().peer_ip());

        loc_rib.remove_routes_from_peer(path_a.source().peer_ip().unwrap());
        let best = loc_rib.get_best_path(&key).unwrap();
        assert_eq!(best.source().peer_ip(), path_b.source().peer_ip());
    }

    #[test]
    fn test_med_best_path_many_paths_flap() {
        // 24 paths from 3 neighbor ASes. Each peer flaps, then changes MED.
        // A non-total sort order panics in sort_by with more than 20 paths.
        let key = RouteKey::Prefix(create_test_prefix());
        let make = |peer: u8, med_step: u32| {
            let med = u32::from(peer) * med_step % 50;
            med_path(peer, 25 - peer, 300 + u32::from(peer % 3), med)
        };
        let peer_ips = |loc_rib: &LocRib<FakeAllocator>| {
            loc_rib
                .get_all_paths(&key)
                .iter()
                .map(|path| path.source().peer_ip())
                .collect::<Vec<_>>()
        };
        let mut paths: Vec<Arc<Path>> = (1..=24u8).map(|peer| make(peer, 7)).collect();
        let mut loc_rib = LocRib::with_path_ids(FakeAllocator::new());
        for path in &paths {
            loc_rib.upsert_path(key.clone(), path.clone());
        }
        for idx in 0..paths.len() {
            let peer = idx as u8 + 1;
            loc_rib.remove_routes_from_peer(paths[idx].source().peer_ip().unwrap());
            loc_rib.upsert_path(key.clone(), paths[idx].clone());
            paths[idx] = make(peer, 11);
            loc_rib.upsert_path(key.clone(), paths[idx].clone());

            // Same paths inserted in reverse order must rank the same.
            let mut fresh = LocRib::with_path_ids(FakeAllocator::new());
            for path in paths.iter().rev() {
                fresh.upsert_path(key.clone(), path.clone());
            }
            assert_eq!(peer_ips(&loc_rib), peer_ips(&fresh), "flap {idx}");
        }
    }
}
