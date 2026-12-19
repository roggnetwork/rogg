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

use crate::bgp::table::{AdjKind, RouteTable, TableKind};
use crate::bgp::table::{Path, Route, RouteKey, RoutePath};
use crate::bgp::wire::multiprotocol::{Afi, AfiSafi};
use crate::net::{Ipv4Net, Ipv6Net};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Adj-RIB-Out: the routes we sent a peer, matched by local_path_id.
pub type AdjRibOut = RouteTable<AdjOut>;

/// The Adj-RIB-Out kind of route table.
#[derive(Default)]
pub struct AdjOut;

impl TableKind for AdjOut {
    type V4Map = HashMap<Ipv4Net, Route>;
    type V6Map = HashMap<Ipv6Net, Route>;
}

impl AdjKind for AdjOut {
    fn path_id(path: &Path) -> Option<u32> {
        path.local_path_id
    }
}

impl AdjRibOut {
    pub fn new() -> Self {
        Self::default()
    }

    /// Get all path_ids for a given route key.
    pub fn path_ids(&self, key: &RouteKey) -> Vec<u32> {
        self.get(key)
            .map(|route| route.paths.iter().filter_map(|p| p.local_path_id).collect())
            .unwrap_or_default()
    }

    /// Paths in adj-rib-out that are not in the active set.
    pub fn withdrawn_paths(&self, key: &RouteKey, active: &[RoutePath]) -> Vec<Arc<Path>> {
        let Some(route) = self.get(key) else {
            return vec![];
        };

        let active_ids: HashSet<u32> = active
            .iter()
            .filter_map(|rp| rp.path.local_path_id)
            .collect();

        route
            .paths
            .iter()
            .filter(|path| {
                path.local_path_id
                    .is_some_and(|pid| !active_ids.contains(&pid))
            })
            .cloned()
            .collect()
    }

    /// Get all route keys for a given AFI.
    pub fn keys_for_afi(&self, afi: Afi) -> Vec<RouteKey> {
        self.routes(None)
            .filter(|route| route.key.afi_safi().afi == afi)
            .map(|route| route.key.clone())
            .collect()
    }

    /// Get all routes, suitable for gRPC responses.
    pub fn get_routes(&self, afi_safi: Option<AfiSafi>) -> Vec<Route> {
        self.routes(afi_safi).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::create_test_path_with;
    use crate::net::IpNetwork;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_path(path_id: u32) -> Arc<Path> {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let bgp_id = Ipv4Addr::new(1, 1, 1, 1);
        create_test_path_with(peer_ip, bgp_id, |path| {
            path.local_path_id = Some(path_id);
        })
    }

    fn route_key_v4(s: &str) -> RouteKey {
        let prefix: IpNetwork = s.parse().unwrap();
        RouteKey::Prefix(prefix)
    }

    #[test]
    fn test_insert_and_get_routes() {
        let mut rib = AdjRibOut::new();
        let key = route_key_v4("10.0.0.0/24");
        let path = make_path(1);

        rib.insert_path(key.clone(), path.clone());

        let routes = rib.get_routes(None);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].key, key);
        assert_eq!(routes[0].paths.len(), 1);
    }

    #[test]
    fn test_remove_path() {
        let mut rib = AdjRibOut::new();
        let key = route_key_v4("10.0.0.0/24");
        rib.insert_path(key.clone(), make_path(1));
        rib.insert_path(key.clone(), make_path(2));

        rib.remove_path(&key, Some(1));
        let ids = rib.path_ids(&key);
        assert_eq!(ids, vec![2]);
    }

    #[test]
    fn test_path_ids() {
        let mut rib = AdjRibOut::new();
        let key_a = route_key_v4("10.0.0.0/24");
        let key_b = route_key_v4("10.0.1.0/24");
        rib.insert_path(key_a.clone(), make_path(1));
        rib.insert_path(key_a.clone(), make_path(2));
        rib.insert_path(key_b, make_path(3));

        let mut ids = rib.path_ids(&key_a);
        ids.sort();
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn test_withdrawn_paths() {
        let key = route_key_v4("10.0.0.0/24");

        struct Case {
            name: &'static str,
            in_rib: Vec<u32>,
            active: Vec<u32>,
            expected: Vec<u32>,
        }

        let cases = vec![
            Case {
                name: "key not in rib",
                in_rib: vec![],
                active: vec![],
                expected: vec![],
            },
            Case {
                name: "all paths active",
                in_rib: vec![1, 2],
                active: vec![1, 2],
                expected: vec![],
            },
            Case {
                name: "some paths withdrawn",
                in_rib: vec![1, 2, 3],
                active: vec![2],
                expected: vec![1, 3],
            },
            Case {
                name: "all paths withdrawn",
                in_rib: vec![1, 2],
                active: vec![],
                expected: vec![1, 2],
            },
            Case {
                name: "active has ids not in rib",
                in_rib: vec![1],
                active: vec![1, 99],
                expected: vec![],
            },
        ];

        for tc in cases {
            let mut rib = AdjRibOut::new();
            for id in &tc.in_rib {
                rib.insert_path(key.clone(), make_path(*id));
            }
            let active: Vec<RoutePath> = tc
                .active
                .iter()
                .map(|id| RoutePath {
                    key: key.clone(),
                    path: make_path(*id),
                })
                .collect();

            let mut withdrawn_ids: Vec<u32> = rib
                .withdrawn_paths(&key, &active)
                .iter()
                .filter_map(|p| p.local_path_id)
                .collect();
            withdrawn_ids.sort_unstable();

            let mut expected = tc.expected.clone();
            expected.sort_unstable();

            assert_eq!(withdrawn_ids, expected, "case: {}", tc.name);
        }
    }
}
