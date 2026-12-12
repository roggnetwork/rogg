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

use crate::bgp::peer::PendingRoute;
use crate::bgp::rib::rib_in::AdjRibIn;
use crate::bgp::rib::rib_loc::{LocRib, LocRibConfig, LocRibError, RouteDelta};
use crate::bgp::rib::{Path, PathAttrs, RouteKey, RoutePath};
use crate::bgp::wire::multiprotocol::AfiSafi;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// Each peer's Adj-RIB-In and the Loc-RIB. A peer's routes change only
/// here: each change goes to its Adj-RIB-In first, then to the same paths
/// in the Loc-RIB, so every peer path in the Loc-RIB has an Adj-RIB-In
/// entry.
pub struct Ribs {
    adj_rib_in: HashMap<IpAddr, AdjRibIn>,
    loc_rib: LocRib,
}

impl Default for Ribs {
    fn default() -> Self {
        Self::new(LocRibConfig::default())
    }
}

impl Ribs {
    pub fn new(config: LocRibConfig) -> Self {
        Self {
            adj_rib_in: HashMap::new(),
            loc_rib: LocRib::new(config),
        }
    }

    pub fn loc_rib(&self) -> &LocRib {
        &self.loc_rib
    }

    /// The peer's Adj-RIB-In. None if we hold no routes from it.
    pub fn adj_rib_in(&self, peer_ip: IpAddr) -> Option<&AdjRibIn> {
        self.adj_rib_in.get(&peer_ip)
    }

    /// Add a locally originated route.
    pub fn add_local_route(
        &mut self,
        key: RouteKey,
        attrs: PathAttrs,
    ) -> Result<RouteDelta, LocRibError> {
        self.loc_rib.add_local_route(key, attrs)
    }

    /// Remove a locally originated route.
    pub fn remove_local_route(&mut self, key: &RouteKey) -> RouteDelta {
        self.loc_rib.remove_local_route(key)
    }

    /// Store the routes of an UPDATE in the peer's Adj-RIB-In, in arrival
    /// order, then apply them to the Loc-RIB through `import`. A new prefix
    /// that would take its family over `limits` is dropped. `check` edits
    /// the routes in between, e.g. treat-as-withdraw. Returns the delta and
    /// the families that hit their limit.
    pub fn apply_update(
        &mut self,
        peer_ip: IpAddr,
        routes: &mut Vec<PendingRoute>,
        limits: &HashMap<AfiSafi, usize>,
        check: impl FnOnce(&mut [PendingRoute]),
        import: impl Fn(&RouteKey, &mut Path) -> bool,
    ) -> (RouteDelta, HashSet<AfiSafi>) {
        let adj_rib_in = self.adj_rib_in.entry(peer_ip).or_default();
        let mut over_limit = HashSet::new();
        routes.retain(|route| match route {
            PendingRoute::Withdraw((key, path_id)) => {
                adj_rib_in.remove_route(key, *path_id);
                true
            }
            PendingRoute::Announce(route_path) => {
                let family = route_path.key.afi_safi();
                let over = limits
                    .get(&family)
                    .is_some_and(|limit| adj_rib_in.exceeds_limit(&route_path.key, *limit));
                if over {
                    over_limit.insert(family);
                    return false;
                }
                adj_rib_in.add_route(route_path.key.clone(), Arc::clone(&route_path.path));
                true
            }
        });
        check(routes);
        let delta = self.loc_rib.apply_peer_update(peer_ip, routes, import);
        (delta, over_limit)
    }

    /// Run `import` again on the peer's paths at `keys`.
    pub fn reimport(
        &mut self,
        peer_ip: IpAddr,
        keys: &[RouteKey],
        import: impl Fn(&RouteKey, &mut Path) -> bool,
    ) -> RouteDelta {
        let Some(adj_rib_in) = self.adj_rib_in.get(&peer_ip) else {
            return RouteDelta::new();
        };
        let routes: Vec<PendingRoute> = keys
            .iter()
            .filter_map(|key| adj_rib_in.get_route(key))
            .flat_map(|route| {
                route.paths.iter().map(|path| {
                    PendingRoute::Announce(RoutePath {
                        key: route.key.clone(),
                        path: Arc::clone(path),
                    })
                })
            })
            .collect();
        if routes.is_empty() {
            return RouteDelta::new();
        }
        self.loc_rib.apply_peer_update(peer_ip, &routes, import)
    }

    /// Remove every path of the family from the peer.
    pub fn remove_family(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) -> RouteDelta {
        let Some(adj_rib_in) = self.adj_rib_in.get_mut(&peer_ip) else {
            return RouteDelta::new();
        };
        let removed = adj_rib_in.drain_afi_safi(afi_safi);
        self.loc_rib.remove_peer_paths(peer_ip, &removed)
    }

    /// Keep the peer's paths of the `keep` families. Remove the rest.
    pub fn retain_families(&mut self, peer_ip: IpAddr, keep: &[AfiSafi]) -> RouteDelta {
        if let Some(adj_rib_in) = self.adj_rib_in.get_mut(&peer_ip) {
            for (afi_safi, _) in adj_rib_in.family_counts() {
                if !keep.contains(&afi_safi) {
                    adj_rib_in.clear_afi_safi(afi_safi);
                }
            }
        }
        self.loc_rib.retain_peer_routes(peer_ip, keep)
    }

    /// Remove every path from the peer.
    pub fn remove_peer(&mut self, peer_ip: IpAddr) -> RouteDelta {
        self.adj_rib_in.remove(&peer_ip);
        self.loc_rib.remove_routes_from_peer(peer_ip)
    }

    /// Mark every path of the family from the peer stale. Returns the count.
    pub fn mark_stale(&mut self, peer_ip: IpAddr, afi_safi: AfiSafi) -> usize {
        self.adj_rib_in
            .get_mut(&peer_ip)
            .map_or(0, |adj_rib_in| adj_rib_in.mark_stale(afi_safi))
    }

    /// Families with stale paths from the peer.
    pub fn stale_afi_safis(&self, peer_ip: IpAddr) -> HashSet<AfiSafi> {
        self.adj_rib_in
            .get(&peer_ip)
            .map(AdjRibIn::stale_afi_safis)
            .unwrap_or_default()
    }

    /// Remove the peer's stale paths of the families.
    pub fn sweep_stale(&mut self, peer_ip: IpAddr, afi_safis: &[AfiSafi]) -> RouteDelta {
        let Some(adj_rib_in) = self.adj_rib_in.get_mut(&peer_ip) else {
            return RouteDelta::new();
        };
        let removed = adj_rib_in.sweep_stale(afi_safis);
        self.loc_rib.remove_peer_paths(peer_ip, &removed)
    }

    /// RFC 9494: move the peer's stale paths of the families to the LLGR
    /// phase.
    pub fn apply_llgr(&mut self, peer_ip: IpAddr, afi_safis: &[AfiSafi]) -> RouteDelta {
        let Some(adj_rib_in) = self.adj_rib_in.get_mut(&peer_ip) else {
            return RouteDelta::new();
        };
        let stale = adj_rib_in.apply_llgr(afi_safis);
        self.loc_rib.apply_llgr(peer_ip, &stale)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::*;
    use crate::bgp::wire::multiprotocol::{Afi, Safi};
    use crate::net::{IpNetwork, Ipv4Net};
    use std::net::Ipv4Addr;

    type PathIds = Vec<(RouteKey, Option<u32>)>;

    fn test_peer_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    }

    fn v4() -> AfiSafi {
        AfiSafi::new(Afi::Ipv4, Safi::Unicast)
    }

    fn key(octet: u8) -> RouteKey {
        RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, 0, octet, 0),
            prefix_length: 24,
        }))
    }

    fn announce(octet: u8, remote_path_id: Option<u32>) -> PendingRoute {
        PendingRoute::Announce(RoutePath {
            key: key(octet),
            path: create_test_path_with(test_peer_ip(), Ipv4Addr::new(192, 0, 2, 1), |p| {
                p.remote_path_id = remote_path_id;
            }),
        })
    }

    fn update(ribs: &mut Ribs, mut routes: Vec<PendingRoute>, accept: bool) -> HashSet<AfiSafi> {
        let limits = HashMap::from([(v4(), 2)]);
        let (_, over_limit) =
            ribs.apply_update(test_peer_ip(), &mut routes, &limits, |_| {}, |_, _| accept);
        over_limit
    }

    /// The peer's (key, remote path ID) pairs in the Loc-RIB.
    fn loc_paths(ribs: &Ribs) -> PathIds {
        let mut paths: PathIds = ribs
            .loc_rib()
            .get_routes(None)
            .into_iter()
            .flat_map(|route| {
                route
                    .paths
                    .iter()
                    .filter(|path| path.is_from_peer(test_peer_ip()))
                    .map(|path| (route.key.clone(), path.remote_path_id))
            })
            .collect();
        paths.sort_by_key(|(key, id)| (format!("{key:?}"), *id));
        paths
    }

    #[test]
    fn test_ribs() {
        // Start: 10.0.1.0/24 with path IDs 1 and 2, 10.0.2.0/24 without.
        // (name, op, peer paths in the Loc-RIB after)
        type Op = fn(&mut Ribs);
        let cases: Vec<(&str, Op, PathIds)> = vec![
            (
                "withdraw",
                |ribs| {
                    update(ribs, vec![PendingRoute::Withdraw((key(1), Some(2)))], true);
                },
                vec![(key(1), Some(1)), (key(2), None)],
            ),
            (
                "import rejects",
                |ribs| {
                    update(ribs, vec![announce(2, None)], false);
                },
                vec![(key(1), Some(1)), (key(1), Some(2))],
            ),
            (
                "over the limit",
                |ribs| {
                    let over_limit = update(ribs, vec![announce(3, None)], true);
                    assert_eq!(over_limit, HashSet::from([v4()]));
                },
                vec![(key(1), Some(1)), (key(1), Some(2)), (key(2), None)],
            ),
            (
                "reimport rejects",
                |ribs| {
                    ribs.reimport(test_peer_ip(), &[key(1), key(3)], |_, _| false);
                },
                vec![(key(2), None)],
            ),
            (
                "sweep without mark",
                |ribs| {
                    ribs.sweep_stale(test_peer_ip(), &[v4()]);
                },
                vec![(key(1), Some(1)), (key(1), Some(2)), (key(2), None)],
            ),
            (
                "mark, resend one, sweep",
                |ribs| {
                    ribs.mark_stale(test_peer_ip(), v4());
                    update(ribs, vec![announce(1, Some(1))], true);
                    ribs.sweep_stale(test_peer_ip(), &[v4()]);
                },
                vec![(key(1), Some(1))],
            ),
            (
                "remove family",
                |ribs| {
                    ribs.remove_family(test_peer_ip(), v4());
                },
                vec![],
            ),
            (
                "retain other families",
                |ribs| {
                    let v6 = AfiSafi::new(Afi::Ipv6, Safi::Unicast);
                    ribs.retain_families(test_peer_ip(), &[v6]);
                },
                vec![],
            ),
            (
                "remove peer",
                |ribs| {
                    ribs.remove_peer(test_peer_ip());
                },
                vec![],
            ),
        ];
        for (name, op, want) in cases {
            let mut ribs = Ribs::default();
            let routes = vec![
                announce(1, Some(1)),
                announce(1, Some(2)),
                announce(2, None),
            ];
            update(&mut ribs, routes, true);
            op(&mut ribs);
            assert_eq!(loc_paths(&ribs), want, "{name}");
            for (key, remote_path_id) in &want {
                let in_adj_rib_in = ribs
                    .adj_rib_in(test_peer_ip())
                    .and_then(|adj_rib_in| adj_rib_in.get_route(key))
                    .is_some_and(|route| {
                        route
                            .paths
                            .iter()
                            .any(|p| p.remote_path_id == *remote_path_id)
                    });
                assert!(in_adj_rib_in, "{name}: {key:?} {remote_path_id:?}");
            }
        }
    }
}
