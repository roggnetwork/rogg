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

use crate::bgp::rib::family_tables::FamilyTables;
use crate::bgp::rib::stale::transition_to_llgr;
use crate::bgp::rib::types::RouteKey;
use crate::bgp::rib::{Path, PeerPaths, Route};
use crate::bgp::wire::multiprotocol::AfiSafi;
use std::collections::HashSet;
use std::sync::Arc;

/// Adj-RIB-In: Per-peer input routing table
///
/// Stores routes received from a specific BGP peer before any import policy
/// or best path selection has been applied.
pub struct AdjRibIn {
    tables: FamilyTables<Route>,
}

impl Default for AdjRibIn {
    fn default() -> Self {
        Self::new()
    }
}

impl AdjRibIn {
    pub fn new() -> Self {
        AdjRibIn {
            tables: FamilyTables::new(),
        }
    }

    /// Add or replace a path. Matches by remote_path_id.
    pub(super) fn add_route(&mut self, key: RouteKey, path: Arc<Path>) {
        let route = self.tables.get_or_insert_with(&key, || Route {
            key: key.clone(),
            paths: vec![],
        });
        if let Some(existing) = route
            .paths
            .iter_mut()
            .find(|p| p.remote_path_id == path.remote_path_id)
        {
            *existing = path;
        } else {
            route.paths.push(path);
        }
    }

    /// Remove a path by remote_path_id. Removes the Route entry if no paths remain.
    pub(super) fn remove_route(&mut self, key: &RouteKey, remote_path_id: Option<u32>) {
        if let Some(route) = self.tables.get_mut(key) {
            route.paths.retain(|p| p.remote_path_id != remote_path_id);
            if route.paths.is_empty() {
                self.tables.remove(key);
            }
        }
    }

    pub fn get_route(&self, key: &RouteKey) -> Option<&Route> {
        self.tables.get(key)
    }

    pub fn get_routes(&self, afi_safi: Option<AfiSafi>) -> Vec<Route> {
        self.tables
            .iter(afi_safi)
            .map(|(_, route)| route.clone())
            .collect()
    }

    pub fn prefix_count(&self) -> usize {
        self.tables.len()
    }

    /// Route count per address family. Zero counts included.
    pub fn family_counts(&self) -> [(AfiSafi, usize); 3] {
        self.tables.family_counts()
    }

    /// Return the route count for a specific address family.
    pub fn family_count(&self, family: &AfiSafi) -> usize {
        self.tables.family_count(family)
    }

    /// True if adding `key` would take its family over `limit` prefixes.
    /// Replacing a prefix already stored never does.
    pub fn exceeds_limit(&self, key: &RouteKey, limit: usize) -> bool {
        self.get_route(key).is_none() && self.family_count(&key.afi_safi()) >= limit
    }

    pub(super) fn clear_afi_safi(&mut self, afi_safi: AfiSafi) -> usize {
        self.tables.clear_family(afi_safi)
    }

    /// Mark every path of the family stale. Returns the count of paths marked.
    pub(super) fn mark_stale(&mut self, afi_safi: AfiSafi) -> usize {
        let mut count = 0;
        for route in self.tables.values_mut(afi_safi) {
            for path in &mut route.paths {
                Arc::make_mut(path).stale = true;
                count += 1;
            }
        }
        count
    }

    /// Families that hold stale paths.
    pub fn stale_afi_safis(&self) -> HashSet<AfiSafi> {
        self.tables
            .iter(None)
            .filter(|(_, route)| route.paths.iter().any(|path| path.stale))
            .map(|(key, _)| key.afi_safi())
            .collect()
    }

    /// Remove the stale paths of the given families. Returns the removed paths.
    pub(super) fn sweep_stale(&mut self, afi_safis: &[AfiSafi]) -> Vec<PeerPaths> {
        self.edit_stale(afi_safis, |_| false)
    }

    /// RFC 9494: move the stale paths of the given families to the LLGR
    /// phase. Returns the stale paths, removed or kept.
    pub(super) fn apply_llgr(&mut self, afi_safis: &[AfiSafi]) -> Vec<PeerPaths> {
        self.edit_stale(afi_safis, transition_to_llgr)
    }

    /// Keep the stale paths for which `keep` returns true. Returns every
    /// stale path it visited.
    fn edit_stale(
        &mut self,
        afi_safis: &[AfiSafi],
        keep: impl Fn(&mut Arc<Path>) -> bool,
    ) -> Vec<PeerPaths> {
        let mut visited = Vec::new();
        for afi_safi in afi_safis {
            self.tables.retain_family(*afi_safi, |route| {
                let mut remote_path_ids = Vec::new();
                route.paths.retain_mut(|path| {
                    if !path.stale {
                        return true;
                    }
                    remote_path_ids.push(path.remote_path_id);
                    keep(path)
                });
                if !remote_path_ids.is_empty() {
                    visited.push((route.key.clone(), remote_path_ids));
                }
                !route.paths.is_empty()
            });
        }
        visited
    }

    /// Remove every path of the family. Returns the removed paths.
    pub(super) fn drain_afi_safi(&mut self, afi_safi: AfiSafi) -> Vec<PeerPaths> {
        self.tables
            .drain_family(afi_safi)
            .into_iter()
            .map(|(key, route)| {
                let remote_path_ids = route.paths.iter().map(|p| p.remote_path_id).collect();
                (key, remote_path_ids)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::*;
    use crate::bgp::wire::community;
    use crate::bgp::wire::msg_update::{AsPathSegment, AsPathSegmentType};
    use crate::bgp::wire::multiprotocol::{Afi, Safi};
    use crate::net::{IpNetwork, Ipv4Net, Ipv6Net};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn test_peer_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    }

    fn test_bgp_id() -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, 1)
    }

    fn sorted(mut paths: Vec<PeerPaths>) -> Vec<PeerPaths> {
        paths.sort_by_key(|(key, _)| format!("{key:?}"));
        paths
    }

    fn prefix_key(prefix: IpNetwork) -> RouteKey {
        RouteKey::Prefix(prefix)
    }

    #[test]
    fn test_stale() {
        // A path sent again after mark_stale is fresh. The rest are swept or
        // moved to LLGR, and reported for the Loc-RIB.
        let v4 = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        let key = |octet: u8| {
            prefix_key(IpNetwork::V4(Ipv4Net {
                address: Ipv4Addr::new(10, 0, octet, 0),
                prefix_length: 24,
            }))
        };
        let path = |remote_path_id: Option<u32>, communities: Vec<u32>| {
            create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
                p.remote_path_id = remote_path_id;
                p.attrs_mut().communities = communities;
            })
        };
        let setup = || {
            let mut rib_in = AdjRibIn::new();
            rib_in.add_route(key(1), path(Some(1), vec![]));
            rib_in.add_route(key(1), path(Some(2), vec![]));
            rib_in.add_route(key(2), path(None, vec![community::NO_LLGR]));
            assert_eq!(rib_in.mark_stale(v4), 3);
            rib_in.add_route(key(1), path(Some(1), vec![]));
            assert_eq!(rib_in.stale_afi_safis(), HashSet::from([v4]));
            rib_in
        };
        let stale_paths = vec![(key(1), vec![Some(2)]), (key(2), vec![None])];
        let remote_path_ids = |rib_in: &AdjRibIn, key| -> Vec<Option<u32>> {
            rib_in.get_route(&key).map_or(vec![], |route| {
                route.paths.iter().map(|p| p.remote_path_id).collect()
            })
        };

        let mut rib_in = setup();
        assert_eq!(sorted(rib_in.sweep_stale(&[v4])), stale_paths);
        assert_eq!(remote_path_ids(&rib_in, key(1)), vec![Some(1)]);
        assert!(rib_in.get_route(&key(2)).is_none());
        assert!(rib_in.stale_afi_safis().is_empty());

        let mut rib_in = setup();
        assert_eq!(sorted(rib_in.apply_llgr(&[v4])), stale_paths);
        assert_eq!(remote_path_ids(&rib_in, key(1)), vec![Some(1), Some(2)]);
        let tagged: Vec<bool> = rib_in
            .get_route(&key(1))
            .unwrap()
            .paths
            .iter()
            .map(|p| p.attrs.communities.contains(&community::LLGR_STALE))
            .collect();
        assert_eq!(tagged, vec![false, true]);
        assert!(rib_in.get_route(&key(2)).is_none());
        assert_eq!(rib_in.stale_afi_safis(), HashSet::from([v4]));
    }

    #[test]
    fn test_new_adj_rib_in() {
        let rib_in = AdjRibIn::new();
        assert_eq!(rib_in.get_routes(None).len(), 0);
    }

    #[test]
    fn test_add_route() {
        let mut rib_in = AdjRibIn::new();
        let prefix = create_test_prefix();
        let path = create_test_path(test_peer_ip(), test_bgp_id());

        rib_in.add_route(prefix_key(prefix), path.clone());

        let routes = rib_in.get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].key, RouteKey::Prefix(prefix));
        assert_eq!(routes[0].paths[0].attrs, path.attrs);
    }

    #[test]
    fn test_add_multiple_routes() {
        let peer_ip = test_peer_ip();
        let mut rib_in = AdjRibIn::new();

        let prefix1 = create_test_prefix();
        let prefix2 = IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, 1, 0, 0),
            prefix_length: 24,
        });

        let path1 = create_test_path(peer_ip, test_bgp_id());
        let path2 = create_test_path(peer_ip, test_bgp_id());

        rib_in.add_route(prefix_key(prefix1), path1.clone());
        rib_in.add_route(prefix_key(prefix2), path2.clone());

        let mut routes = rib_in.get_routes(None);
        routes.sort_by_key(|r| format!("{:?}", r.key));

        let mut expected = [
            Route {
                key: RouteKey::Prefix(prefix1),
                paths: vec![path1],
            },
            Route {
                key: RouteKey::Prefix(prefix2),
                paths: vec![path2],
            },
        ];
        expected.sort_by_key(|r| format!("{:?}", r.key));

        assert_eq!(routes, expected);
    }

    #[test]
    fn test_exceeds_limit() {
        let ipv4 = |octet: u8| {
            prefix_key(IpNetwork::V4(Ipv4Net {
                address: Ipv4Addr::new(10, octet, 0, 0),
                prefix_length: 24,
            }))
        };
        let ipv6 = prefix_key(IpNetwork::V6(Ipv6Net {
            address: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        }));
        let mut rib_in = AdjRibIn::new();
        for octet in 0..2 {
            rib_in.add_route(ipv4(octet), create_test_path(test_peer_ip(), test_bgp_id()));
        }

        // (name, key, limit, expected)
        let test_cases = vec![
            ("new prefix at limit", ipv4(2), 2, true),
            ("new prefix under limit", ipv4(2), 3, false),
            ("stored prefix at limit", ipv4(0), 2, false),
            ("other family at limit", ipv6, 2, false),
            ("new prefix with zero limit", ipv4(2), 0, true),
        ];
        for (name, key, limit, expected) in test_cases {
            assert_eq!(rib_in.exceeds_limit(&key, limit), expected, "{}", name);
        }
    }

    #[test]
    fn test_add_route_overwrite() {
        let peer_ip = test_peer_ip();
        let mut rib_in = AdjRibIn::new();
        let prefix = create_test_prefix();

        let path1 = create_test_path(peer_ip, test_bgp_id());
        let path2 = create_test_path_with(peer_ip, test_bgp_id(), |p| {
            p.attrs_mut().as_path = vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![300, 400],
            }];
        });

        rib_in.add_route(prefix_key(prefix), path1);
        rib_in.add_route(prefix_key(prefix), Arc::clone(&path2));

        let routes = rib_in.get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(
            routes[0].paths[0].as_path(),
            &vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![300, 400],
            }]
        );
    }

    #[test]
    fn test_remove_route() {
        let peer_ip = test_peer_ip();
        let mut rib_in = AdjRibIn::new();
        let prefix1 = create_test_prefix();
        let prefix2 = IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, 1, 0, 0),
            prefix_length: 24,
        });

        let path1 = create_test_path(peer_ip, test_bgp_id());
        let path2 = create_test_path(peer_ip, test_bgp_id());

        rib_in.add_route(prefix_key(prefix1), path1);
        rib_in.add_route(prefix_key(prefix2), path2.clone());

        rib_in.remove_route(&prefix_key(prefix1), None);

        let routes = rib_in.get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(
            routes[0],
            Route {
                key: RouteKey::Prefix(prefix2),
                paths: vec![path2]
            }
        );
    }

    #[test]
    fn test_remove_nonexistent_route() {
        let mut rib_in = AdjRibIn::new();
        let prefix = create_test_prefix();

        rib_in.remove_route(&prefix_key(prefix), None);
        assert_eq!(rib_in.get_routes(None).len(), 0);
    }

    #[test]
    fn test_clear_afi_safi() {
        use crate::bgp::wire::multiprotocol::{Afi, AfiSafi, Safi};

        let peer_ip = test_peer_ip();
        let mut rib_in = AdjRibIn::new();

        let ipv4_prefix = create_test_prefix();
        let ipv6_prefix = IpNetwork::V6(crate::net::Ipv6Net {
            address: std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            prefix_length: 64,
        });

        rib_in.add_route(
            prefix_key(ipv4_prefix),
            create_test_path(peer_ip, test_bgp_id()),
        );
        rib_in.add_route(
            prefix_key(ipv6_prefix),
            create_test_path(peer_ip, test_bgp_id()),
        );

        assert_eq!(rib_in.prefix_count(), 2);

        let count = rib_in.clear_afi_safi(AfiSafi::new(Afi::Ipv4, Safi::Unicast));
        assert_eq!(count, 1);
        assert_eq!(rib_in.prefix_count(), 1);

        let count = rib_in.clear_afi_safi(AfiSafi::new(Afi::Ipv6, Safi::Unicast));
        assert_eq!(count, 1);
        assert_eq!(rib_in.prefix_count(), 0);

        let count = rib_in.clear_afi_safi(AfiSafi::new(Afi::Ipv4, Safi::Unicast));
        assert_eq!(count, 0);
    }

    #[test]
    fn test_addpath_multiple_paths_coexist() {
        let mut rib_in = AdjRibIn::new();
        let prefix = create_test_prefix();

        let path1 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.remote_path_id = Some(1);
        });
        let path2 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.remote_path_id = Some(2);
            p.attrs_mut().as_path = vec![AsPathSegment {
                segment_type: AsPathSegmentType::AsSequence,
                asn_list: vec![100, 200, 300],
            }];
        });

        rib_in.add_route(prefix_key(prefix), path1);
        rib_in.add_route(prefix_key(prefix), path2);

        let routes = rib_in.get_routes(None);
        assert_eq!(routes.len(), 1, "same prefix should be one Route");
        assert_eq!(routes[0].paths.len(), 2, "two paths should coexist");
    }

    #[test]
    fn test_addpath_replace_by_remote_path_id() {
        let mut rib_in = AdjRibIn::new();
        let prefix = create_test_prefix();

        let path1 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.remote_path_id = Some(1);
            p.attrs_mut().med = Some(10);
        });
        let path1_updated = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.remote_path_id = Some(1);
            p.attrs_mut().med = Some(20);
        });

        rib_in.add_route(prefix_key(prefix), path1);
        rib_in.add_route(prefix_key(prefix), path1_updated);

        let routes = rib_in.get_routes(None);
        assert_eq!(routes[0].paths.len(), 1, "same path_id should replace");
        assert_eq!(routes[0].paths[0].med(), Some(20));
    }

    #[test]
    fn test_addpath_withdraw_one_path() {
        let mut rib_in = AdjRibIn::new();
        let prefix = create_test_prefix();

        let path1 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.remote_path_id = Some(1);
        });
        let path2 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.remote_path_id = Some(2);
        });

        rib_in.add_route(prefix_key(prefix), path1);
        rib_in.add_route(prefix_key(prefix), path2);
        assert_eq!(rib_in.get_routes(None)[0].paths.len(), 2);

        rib_in.remove_route(&prefix_key(prefix), Some(1));
        let routes = rib_in.get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].paths.len(), 1);
        assert_eq!(routes[0].paths[0].remote_path_id, Some(2));
    }

    #[test]
    fn test_addpath_withdraw_all_removes_entry() {
        let mut rib_in = AdjRibIn::new();
        let prefix = create_test_prefix();

        let path1 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.remote_path_id = Some(1);
        });

        rib_in.add_route(prefix_key(prefix), path1);
        rib_in.remove_route(&prefix_key(prefix), Some(1));

        assert_eq!(rib_in.prefix_count(), 0, "entry should be removed");
    }

    #[test]
    fn test_non_addpath() {
        let mut rib_in = AdjRibIn::new();
        let prefix = create_test_prefix();

        let path1 = create_test_path(test_peer_ip(), test_bgp_id());
        let path2 = create_test_path_with(test_peer_ip(), test_bgp_id(), |p| {
            p.attrs_mut().med = Some(50);
        });

        rib_in.add_route(prefix_key(prefix), path1);
        rib_in.add_route(prefix_key(prefix), path2);

        let routes = rib_in.get_routes(None);
        assert_eq!(routes[0].paths.len(), 1);
        assert_eq!(routes[0].paths[0].med(), Some(50));

        rib_in.remove_route(&prefix_key(prefix), None);
        assert_eq!(rib_in.prefix_count(), 0);
    }

    #[test]
    fn test_family_count() {
        use crate::bgp::wire::bgpls_nlri::{
            build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
        };

        let mut rib_in = AdjRibIn::new();

        // Add IPv4 route
        let prefix = create_test_prefix();
        let path = create_test_path(test_peer_ip(), test_bgp_id());
        rib_in.add_route(prefix_key(prefix), path);

        // Add LS route
        let nlri = build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::IsIsL1,
            0,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    igp_router_id: Some(vec![1]),
                    ..NodeDescriptor::default()
                },
            },
            None,
        );
        let ls_path = create_test_path(test_peer_ip(), test_bgp_id());
        rib_in.add_route(RouteKey::LinkState(Box::new(nlri)), ls_path);

        let cases = vec![
            (Afi::Ipv4, Safi::Unicast, 1),
            (Afi::Ipv6, Safi::Unicast, 0),
            (Afi::LinkState, Safi::LinkState, 1),
        ];
        for (afi, safi, expected) in cases {
            let family = AfiSafi::new(afi, safi);
            assert_eq!(rib_in.family_count(&family), expected, "family={family}");
        }
        assert_eq!(rib_in.prefix_count(), 2);
    }
}
