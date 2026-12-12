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

//! Per-family route tables shared by the RIBs. One table per address
//! family, keyed by the family's native key type. This is the single place
//! that dispatches a RouteKey or AfiSafi to its family table.

use crate::bgp::rib::types::RouteKey;
use crate::bgp::table::{Prefix, PrefixMap};
use crate::bgp::wire::bgpls_nlri::LsNlri;
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};
use std::collections::HashMap;
use std::hash::Hash;
use std::iter;

/// One family's table.
pub(crate) trait FamilyMap<K, V>: Default {
    fn get(&self, key: &K) -> Option<&V>;
    fn get_mut(&mut self, key: &K) -> Option<&mut V>;
    fn get_or_insert_with(&mut self, key: K, default: impl FnOnce() -> V) -> &mut V;
    fn remove(&mut self, key: &K) -> Option<V>;
    fn len(&self) -> usize;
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

/// Tables for every family. Prefix families use `M4` and `M6`.
pub(crate) struct FamilyTables<V, M4 = HashMap<Ipv4Net, V>, M6 = HashMap<Ipv6Net, V>> {
    ipv4_unicast: M4,
    ipv6_unicast: M6,
    link_state: HashMap<LsNlri, V>,
}

/// Family tables with a prefix trie, for subtree queries.
pub(crate) type PrefixTables<V> = FamilyTables<V, PrefixMap<Ipv4Net, V>, PrefixMap<Ipv6Net, V>>;

/// The family tables of an AfiSafi we hold routes for.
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

impl<V, M4, M6> FamilyTables<V, M4, M6>
where
    M4: FamilyMap<Ipv4Net, V>,
    M6: FamilyMap<Ipv6Net, V>,
{
    pub fn new() -> Self {
        Self {
            ipv4_unicast: M4::default(),
            ipv6_unicast: M6::default(),
            link_state: HashMap::new(),
        }
    }

    pub fn get(&self, key: &RouteKey) -> Option<&V> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.get(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.get(net),
            RouteKey::LinkState(nlri) => self.link_state.get(nlri),
        }
    }

    pub fn get_mut(&mut self, key: &RouteKey) -> Option<&mut V> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.get_mut(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.get_mut(net),
            RouteKey::LinkState(nlri) => self.link_state.get_mut(nlri),
        }
    }

    pub fn contains_key(&self, key: &RouteKey) -> bool {
        self.get(key).is_some()
    }

    pub fn get_or_insert_with(&mut self, key: &RouteKey, default: impl FnOnce() -> V) -> &mut V {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => {
                self.ipv4_unicast.get_or_insert_with(*net, default)
            }
            RouteKey::Prefix(IpNetwork::V6(net)) => {
                self.ipv6_unicast.get_or_insert_with(*net, default)
            }
            RouteKey::LinkState(nlri) => self
                .link_state
                .entry((**nlri).clone())
                .or_insert_with(default),
        }
    }

    pub fn remove(&mut self, key: &RouteKey) -> Option<V> {
        match key {
            RouteKey::Prefix(IpNetwork::V4(net)) => self.ipv4_unicast.remove(net),
            RouteKey::Prefix(IpNetwork::V6(net)) => self.ipv6_unicast.remove(net),
            RouteKey::LinkState(nlri) => self.link_state.remove(nlri),
        }
    }

    pub fn clear(&mut self) {
        self.ipv4_unicast.clear();
        self.ipv6_unicast.clear();
        self.link_state.clear();
    }

    /// Clear one family. Returns how many entries were removed.
    pub fn clear_family(&mut self, family: AfiSafi) -> usize {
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

    /// Clear every family under an AFI. Returns how many entries were removed.
    pub fn clear_afi(&mut self, afi: Afi) -> usize {
        match afi {
            Afi::Ipv4 => self.clear_family(AfiSafi::new(Afi::Ipv4, Safi::Unicast)),
            Afi::Ipv6 => self.clear_family(AfiSafi::new(Afi::Ipv6, Safi::Unicast)),
            Afi::LinkState => self.clear_family(AfiSafi::new(Afi::LinkState, Safi::LinkState)),
        }
    }

    fn len_of(&self, family: Family) -> usize {
        match family {
            Family::Ipv4Unicast => self.ipv4_unicast.len(),
            Family::Ipv6Unicast => self.ipv6_unicast.len(),
            Family::LinkState => self.link_state.len(),
        }
    }

    /// Total entry count across all families.
    pub fn len(&self) -> usize {
        self.ipv4_unicast.len() + self.ipv6_unicast.len() + self.link_state.len()
    }

    /// Entry count per family. Zero counts included.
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

    /// Entry count for one family.
    pub fn family_count(&self, family: &AfiSafi) -> usize {
        Family::of(*family).map_or(0, |family| self.len_of(family))
    }

    /// Iterate one family (or all), reconstructing each entry's RouteKey.
    pub fn iter(&self, family: Option<AfiSafi>) -> impl Iterator<Item = (RouteKey, &V)> {
        let (ipv4, ipv6, link_state) = match family.map(Family::of) {
            None => (true, true, true),
            Some(None) => (false, false, false),
            Some(Some(Family::Ipv4Unicast)) => (true, false, false),
            Some(Some(Family::Ipv6Unicast)) => (false, true, false),
            Some(Some(Family::LinkState)) => (false, false, true),
        };
        self.ipv4_unicast
            .iter()
            .filter(move |_| ipv4)
            .map(|(net, val)| (RouteKey::Prefix(IpNetwork::V4(*net)), val))
            .chain(
                self.ipv6_unicast
                    .iter()
                    .filter(move |_| ipv6)
                    .map(|(net, val)| (RouteKey::Prefix(IpNetwork::V6(*net)), val)),
            )
            .chain(
                self.link_state
                    .iter()
                    .filter(move |_| link_state)
                    .map(|(nlri, val)| (RouteKey::LinkState(Box::new(nlri.clone())), val)),
            )
    }

    /// Values of one family (or all).
    pub fn values(&self, family: Option<AfiSafi>) -> impl Iterator<Item = &V> {
        self.iter(family).map(|(_, val)| val)
    }

    /// Mutable values of one family.
    pub fn values_mut(&mut self, family: AfiSafi) -> Box<dyn Iterator<Item = &mut V> + '_> {
        match Family::of(family) {
            Some(Family::Ipv4Unicast) => Box::new(self.ipv4_unicast.values_mut()),
            Some(Family::Ipv6Unicast) => Box::new(self.ipv6_unicast.values_mut()),
            Some(Family::LinkState) => Box::new(self.link_state.values_mut()),
            None => Box::new(iter::empty()),
        }
    }

    /// Keep only the values of one family for which `keep` returns true.
    pub fn retain_family(&mut self, family: AfiSafi, mut keep: impl FnMut(&mut V) -> bool) {
        match Family::of(family) {
            Some(Family::Ipv4Unicast) => self.ipv4_unicast.retain(|_, val| keep(val)),
            Some(Family::Ipv6Unicast) => self.ipv6_unicast.retain(|_, val| keep(val)),
            Some(Family::LinkState) => self.link_state.retain(|_, val| keep(val)),
            None => {}
        }
    }

    /// Drain one family, reconstructing each entry's RouteKey.
    pub fn drain_family(&mut self, family: AfiSafi) -> Vec<(RouteKey, V)> {
        match Family::of(family) {
            Some(Family::Ipv4Unicast) => self
                .ipv4_unicast
                .drain()
                .into_iter()
                .map(|(net, val)| (RouteKey::Prefix(IpNetwork::V4(net)), val))
                .collect(),
            Some(Family::Ipv6Unicast) => self
                .ipv6_unicast
                .drain()
                .into_iter()
                .map(|(net, val)| (RouteKey::Prefix(IpNetwork::V6(net)), val))
                .collect(),
            Some(Family::LinkState) => self
                .link_state
                .drain()
                .map(|(nlri, val)| (RouteKey::LinkState(Box::new(nlri)), val))
                .collect(),
            None => vec![],
        }
    }
}

impl<V> PrefixTables<V> {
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

impl<V, M4, M6> Default for FamilyTables<V, M4, M6>
where
    M4: FamilyMap<Ipv4Net, V>,
    M6: FamilyMap<Ipv6Net, V>,
{
    fn default() -> Self {
        Self::new()
    }
}
