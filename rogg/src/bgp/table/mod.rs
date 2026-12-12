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

//! BGP's route tables (RFC 4271 Section 3.2). Each is a kind of
//! RouteTable: routes by key, one map per address family. This is the
//! single place that dispatches a RouteKey or AfiSafi to its family map.
//! - Adj-RIB-In: routes received from each peer, with their GR/LLGR stale
//!   state
//! - Loc-RIB: every route, best path first
//! - Adj-RIB-Out: routes sent to each peer
//! - Rib: all of them, owned by the server

mod path;
pub mod path_id;
mod rib;
pub mod rib_in;
pub mod rib_loc;
pub mod rib_out;
mod stale;
mod types;

use crate::bgp::wire::bgpls_nlri::LsNlri;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::net::prefix::{Prefix, PrefixMap};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};
use std::collections::HashMap;
use std::hash::Hash;
use std::iter;
use std::sync::Arc;

// Re-exports
pub use path::{rank_paths, Path, PathAttrs, DEFAULT_LOCAL_PREF};
pub use rib::Rib;
pub use rib_loc::RouteDelta;
pub use rib_out::AdjRibOut;
pub use types::{
    split_withdrawals, PeerPaths, Route, RouteKey, RoutePath, RouteSource, Withdrawal,
};

/// One family's table.
pub trait FamilyMap<K, V>: Default {
    fn get(&self, key: &K) -> Option<&V>;
    fn get_mut(&mut self, key: &K) -> Option<&mut V>;
    fn get_or_insert_with(&mut self, key: K, default: impl FnOnce() -> V) -> &mut V;
    fn remove(&mut self, key: &K) -> Option<V>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn clear(&mut self);
    fn iter<'a>(&'a self) -> impl Iterator<Item = (&'a K, &'a V)>
    where
        K: 'a,
        V: 'a;
    fn values_mut<'a>(&'a mut self) -> impl Iterator<Item = &'a mut V>
    where
        V: 'a;
    fn retain(&mut self, keep: impl FnMut(&K, &mut V) -> bool);
    fn drain(&mut self) -> Vec<(K, V)>;
}

impl<K: Hash + Eq, V> FamilyMap<K, V> for HashMap<K, V> {
    fn get(&self, key: &K) -> Option<&V> {
        HashMap::get(self, key)
    }
    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        HashMap::get_mut(self, key)
    }
    fn get_or_insert_with(&mut self, key: K, default: impl FnOnce() -> V) -> &mut V {
        self.entry(key).or_insert_with(default)
    }
    fn remove(&mut self, key: &K) -> Option<V> {
        HashMap::remove(self, key)
    }
    fn len(&self) -> usize {
        HashMap::len(self)
    }
    fn clear(&mut self) {
        HashMap::clear(self)
    }
    fn iter<'a>(&'a self) -> impl Iterator<Item = (&'a K, &'a V)>
    where
        K: 'a,
        V: 'a,
    {
        HashMap::iter(self)
    }
    fn values_mut<'a>(&'a mut self) -> impl Iterator<Item = &'a mut V>
    where
        V: 'a,
    {
        HashMap::values_mut(self)
    }
    fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        HashMap::retain(self, |key, val| keep(key, val))
    }
    fn drain(&mut self) -> Vec<(K, V)> {
        HashMap::drain(self).collect()
    }
}

impl<K: Prefix + Hash, V> FamilyMap<K, V> for PrefixMap<K, V> {
    fn get(&self, key: &K) -> Option<&V> {
        PrefixMap::get(self, key)
    }
    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        PrefixMap::get_mut(self, key)
    }
    fn get_or_insert_with(&mut self, key: K, default: impl FnOnce() -> V) -> &mut V {
        PrefixMap::get_or_insert_with(self, key, default)
    }
    fn remove(&mut self, key: &K) -> Option<V> {
        PrefixMap::remove(self, key)
    }
    fn len(&self) -> usize {
        PrefixMap::len(self)
    }
    fn clear(&mut self) {
        PrefixMap::clear(self)
    }
    fn iter<'a>(&'a self) -> impl Iterator<Item = (&'a K, &'a V)>
    where
        K: 'a,
        V: 'a,
    {
        PrefixMap::iter(self)
    }
    fn values_mut<'a>(&'a mut self) -> impl Iterator<Item = &'a mut V>
    where
        V: 'a,
    {
        PrefixMap::values_mut(self)
    }
    fn retain(&mut self, keep: impl FnMut(&K, &mut V) -> bool) {
        PrefixMap::retain(self, keep)
    }
    fn drain(&mut self) -> Vec<(K, V)> {
        PrefixMap::drain(self)
    }
}

/// A kind of route table, such as the Adj-RIB-In. It picks the maps for
/// IPv4 and IPv6 prefixes and holds the kind's own state.
pub trait TableKind {
    type V4Map: FamilyMap<Ipv4Net, Route>;
    type V6Map: FamilyMap<Ipv6Net, Route>;
}

/// A kind of Adj-RIB, whose paths are found by one path ID.
pub trait AdjKind: TableKind {
    /// The ID of `path` in this table.
    fn path_id(path: &Path) -> Option<u32>;
}

/// Routes by key, one map per family.
pub struct RouteTable<K: TableKind> {
    ipv4_unicast: K::V4Map,
    ipv6_unicast: K::V6Map,
    link_state: HashMap<LsNlri, Route>,
    kind: K,
}

/// The family maps of an AfiSafi we hold routes for.
#[derive(Clone, Copy)]
enum Family {
    Ipv4Unicast,
    Ipv6Unicast,
    LinkState,
}

impl Family {
    fn of(afi_safi: AfiSafi) -> Option<Family> {
        match (afi_safi.afi, afi_safi.safi) {
            (Afi::Ipv4, Safi::Unicast) => Some(Family::Ipv4Unicast),
            (Afi::Ipv6, Safi::Unicast) => Some(Family::Ipv6Unicast),
            (Afi::LinkState, Safi::LinkState | Safi::LinkStateVpn) => Some(Family::LinkState),
            _ => None,
        }
    }
}

impl<K: TableKind> RouteTable<K> {
    fn with_kind(kind: K) -> Self {
        Self {
            ipv4_unicast: K::V4Map::default(),
            ipv6_unicast: K::V6Map::default(),
            link_state: HashMap::new(),
            kind,
        }
    }

    pub fn get(&self, key: &RouteKey) -> Option<&Route> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.get(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.get(net),
            RouteKey::LinkState(nlri) => self.link_state.get(nlri),
        }
    }

    fn get_mut(&mut self, key: &RouteKey) -> Option<&mut Route> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.get_mut(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.get_mut(net),
            RouteKey::LinkState(nlri) => self.link_state.get_mut(nlri),
        }
    }

    pub fn contains_key(&self, key: &RouteKey) -> bool {
        self.get(key).is_some()
    }

    /// The route at `key`, added with no paths if missing.
    fn entry(&mut self, key: &RouteKey) -> &mut Route {
        self.entry_and_kind(key).0
    }

    /// The route at `key`, added with no paths if missing, and the kind's
    /// state.
    fn entry_and_kind(&mut self, key: &RouteKey) -> (&mut Route, &mut K) {
        let new_route = || Route {
            key: key.clone(),
            paths: vec![],
        };
        let route = match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => {
                self.ipv4_unicast.get_or_insert_with(*net, new_route)
            }
            RouteKey::Prefix(IpNetwork::V6(net)) => {
                self.ipv6_unicast.get_or_insert_with(*net, new_route)
            }
            RouteKey::LinkState(nlri) => self
                .link_state
                .entry((**nlri).clone())
                .or_insert_with(new_route),
        };
        (route, &mut self.kind)
    }

    fn remove(&mut self, key: &RouteKey) -> Option<Route> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.remove(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.remove(net),
            RouteKey::LinkState(nlri) => self.link_state.remove(nlri),
        }
    }

    /// Remove the paths at `key` for which `remove` is true, and the route
    /// if no path is left. Returns the removed paths.
    fn remove_paths(
        &mut self,
        key: &RouteKey,
        mut remove: impl FnMut(&Path) -> bool,
    ) -> Vec<Arc<Path>> {
        let Some(route) = self.get_mut(key) else {
            return vec![];
        };
        let mut removed = Vec::new();
        route.paths.retain(|path| {
            if remove(path) {
                removed.push(Arc::clone(path));
                return false;
            }
            true
        });
        if route.paths.is_empty() {
            self.remove(key);
        }
        removed
    }

    /// Clear one family. Returns how many routes were removed.
    fn clear_family(&mut self, family: AfiSafi) -> usize {
        let Some(family) = Family::of(family) else {
            return 0;
        };
        let count = self.len_of(family);
        match family {
            Family::Ipv4Unicast => self.ipv4_unicast.clear(),
            Family::Ipv6Unicast => self.ipv6_unicast.clear(),
            Family::LinkState => self.link_state.clear(),
        }
        count
    }

    fn len_of(&self, family: Family) -> usize {
        match family {
            Family::Ipv4Unicast => self.ipv4_unicast.len(),
            Family::Ipv6Unicast => self.ipv6_unicast.len(),
            Family::LinkState => self.link_state.len(),
        }
    }

    /// Route count across all families.
    pub fn len(&self) -> usize {
        self.ipv4_unicast.len() + self.ipv6_unicast.len() + self.link_state.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Path count across all families.
    pub fn paths_len(&self) -> usize {
        self.routes(None).map(|route| route.paths.len()).sum()
    }

    /// Route count per family. Zero counts included.
    pub fn family_counts(&self) -> [(AfiSafi, usize); 3] {
        [
            (
                AfiSafi::new(Afi::Ipv4, Safi::Unicast),
                self.ipv4_unicast.len(),
            ),
            (
                AfiSafi::new(Afi::Ipv6, Safi::Unicast),
                self.ipv6_unicast.len(),
            ),
            (
                AfiSafi::new(Afi::LinkState, Safi::LinkState),
                self.link_state.len(),
            ),
        ]
    }

    /// Route count for one family.
    pub fn family_count(&self, family: &AfiSafi) -> usize {
        Family::of(*family).map_or(0, |family| self.len_of(family))
    }

    /// Routes of one family, or all.
    pub fn routes(&self, family: Option<AfiSafi>) -> impl Iterator<Item = &Route> {
        let (ipv4, ipv6, link_state) = match family.map(Family::of) {
            None => (true, true, true),
            Some(None) => (false, false, false),
            Some(Some(Family::Ipv4Unicast)) => (true, false, false),
            Some(Some(Family::Ipv6Unicast)) => (false, true, false),
            Some(Some(Family::LinkState)) => (false, false, true),
        };
        let ipv4_routes = self.ipv4_unicast.iter().filter(move |_| ipv4);
        let ipv6_routes = self.ipv6_unicast.iter().filter(move |_| ipv6);
        let link_state_routes = self.link_state.iter().filter(move |_| link_state);
        ipv4_routes
            .map(|(_, route)| route)
            .chain(ipv6_routes.map(|(_, route)| route))
            .chain(link_state_routes.map(|(_, route)| route))
    }

    /// Mutable routes of one family.
    fn routes_mut(&mut self, family: AfiSafi) -> Box<dyn Iterator<Item = &mut Route> + '_> {
        match Family::of(family) {
            Some(Family::Ipv4Unicast) => Box::new(self.ipv4_unicast.values_mut()),
            Some(Family::Ipv6Unicast) => Box::new(self.ipv6_unicast.values_mut()),
            Some(Family::LinkState) => Box::new(self.link_state.values_mut()),
            None => Box::new(iter::empty()),
        }
    }

    /// Keep only the routes of one family for which `keep` returns true.
    fn retain_family(&mut self, family: AfiSafi, mut keep: impl FnMut(&mut Route) -> bool) {
        match Family::of(family) {
            Some(Family::Ipv4Unicast) => self.ipv4_unicast.retain(|_, route| keep(route)),
            Some(Family::Ipv6Unicast) => self.ipv6_unicast.retain(|_, route| keep(route)),
            Some(Family::LinkState) => self.link_state.retain(|_, route| keep(route)),
            None => {}
        }
    }

    /// Remove and return every route of one family.
    fn drain_family(&mut self, family: AfiSafi) -> Vec<Route> {
        match Family::of(family) {
            Some(Family::Ipv4Unicast) => self
                .ipv4_unicast
                .drain()
                .into_iter()
                .map(|(_, route)| route)
                .collect(),
            Some(Family::Ipv6Unicast) => self
                .ipv6_unicast
                .drain()
                .into_iter()
                .map(|(_, route)| route)
                .collect(),
            Some(Family::LinkState) => self.link_state.drain().map(|(_, route)| route).collect(),
            None => vec![],
        }
    }
}

impl<K> RouteTable<K>
where
    K: TableKind<V4Map = PrefixMap<Ipv4Net, Route>, V6Map = PrefixMap<Ipv6Net, Route>>,
{
    /// Prefixes in the table that are subnets of (or equal to) `prefix`.
    pub fn subtree(&self, prefix: &IpNetwork) -> Vec<IpNetwork> {
        match prefix {
            IpNetwork::V4(v4) => self
                .ipv4_unicast
                .subtree(v4)
                .into_iter()
                .map(|net| IpNetwork::V4(*net))
                .collect(),
            IpNetwork::V6(v6) => self
                .ipv6_unicast
                .subtree(v6)
                .into_iter()
                .map(|net| IpNetwork::V6(*net))
                .collect(),
        }
    }
}

impl<K: AdjKind> RouteTable<K> {
    /// Add `path` at `key`, in place of the path with the same ID.
    pub fn insert_path(&mut self, key: RouteKey, path: Arc<Path>) {
        let path_id = K::path_id(&path);
        let route = self.entry(&key);
        match route
            .paths
            .iter_mut()
            .find(|existing| K::path_id(existing) == path_id)
        {
            Some(existing) => *existing = path,
            None => route.paths.push(path),
        }
    }

    /// Remove the path with `path_id` at `key`, and the route if no path is
    /// left.
    pub fn remove_path(&mut self, key: &RouteKey, path_id: Option<u32>) {
        self.remove_paths(key, |path| K::path_id(path) == path_id);
    }
}

impl<K: TableKind + Default> Default for RouteTable<K> {
    fn default() -> Self {
        Self::with_kind(K::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::create_test_path_with;
    use std::net::{IpAddr, Ipv4Addr};

    fn key(octet: u8) -> RouteKey {
        RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, 0, octet, 0),
            prefix_length: 24,
        }))
    }

    fn path(id: u32, med: u32) -> Arc<Path> {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        create_test_path_with(peer_ip, Ipv4Addr::new(192, 0, 2, 1), |p| {
            p.remote_path_id = Some(id);
            p.attrs_mut().med = Some(med);
        })
    }

    struct Plain;

    impl TableKind for Plain {
        type V4Map = HashMap<Ipv4Net, Route>;
        type V6Map = HashMap<Ipv6Net, Route>;
    }

    impl AdjKind for Plain {
        fn path_id(path: &Path) -> Option<u32> {
            path.remote_path_id
        }
    }

    #[test]
    fn test_paths() {
        let v4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let mut table = RouteTable::with_kind(Plain);
        table.insert_path(key(1), path(1, 10));
        table.insert_path(key(1), path(2, 20));
        table.insert_path(key(1), path(1, 30));
        table.insert_path(key(2), path(1, 40));
        let meds: Vec<_> = table
            .get(&key(1))
            .unwrap()
            .paths
            .iter()
            .map(|p| p.attrs.med)
            .collect();
        assert_eq!(meds, vec![Some(30), Some(20)]);
        assert_eq!(
            (table.len(), table.paths_len(), table.family_count(&v4)),
            (2, 3, 2)
        );

        table.remove_path(&key(1), Some(1));
        assert!(table.contains_key(&key(1)));
        table.remove_path(&key(1), Some(2));
        assert!(!table.contains_key(&key(1)));

        assert_eq!(table.drain_family(v4).len(), 1);
        assert_eq!(table.len(), 0);
    }
}
