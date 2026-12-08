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

// Loc-RIB against a model. Peers send batches of announcements and
// withdrawals (some rejected by import policy) and go down; after each step
// the Loc-RIB must hold exactly the model's paths, pick a best path no other
// path beats, and report every change, or peers aren't told. At the end the
// best paths must not depend on the order routes arrived in, and the
// best-path comparison must be a total order (Vec::sort_by needs one).
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use rogg::bgp::peer::PendingRoute;
use rogg::bgp::rib::rib_loc::{LocRib, LocRibConfig, RouteDelta};
use rogg::bgp::rib::{Path, PathAttrs, RouteKey, RoutePath, RouteSource};
use rogg::bgp::wire::msg_update_types::{AsPathSegment, AsPathSegmentType, NextHopAddr, Origin};
use rogg::bgp::RpkiValidation;
use rogg::net::{IpNetwork, Ipv4Net, Ipv6Net};
use rogg_fuzz::check;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const PEERS: u8 = 6;
const LLGR_STALE: u32 = 0xffff_0006;
const REJECT: u32 = 0xfffe_0001;

#[derive(Arbitrary, Debug)]
enum Op {
    Update { peer: u8, routes: Vec<Route> },
    PeerDown { peer: u8 },
}

#[derive(Arbitrary, Debug)]
struct Route {
    prefix: u8,
    path_id: Option<u8>,
    withdraw: bool,
    attrs: Attrs,
}

#[derive(Arbitrary, Debug)]
struct Attrs {
    local_pref: Option<u8>,
    med: Option<u8>,
    as_path: Vec<u8>,
    as_set: bool,
    origin: u8,
    next_hop: u8,
    originator_id: Option<u8>,
    cluster_len: u8,
    llgr_stale: bool,
    reject: bool,
}

/// (prefix index, peer index, remote path ID)
type Slot = (u8, u8, Option<u32>);

/// Who sent a path (peer index, remote path ID) and what.
type Identity = (Option<u8>, Option<u32>, PathAttrs);

fn prefix(index: u8) -> RouteKey {
    let v4 = |a, b, len| {
        IpNetwork::V4(Ipv4Net {
            address: Ipv4Addr::new(10, a, b, 0),
            prefix_length: len,
        })
    };
    RouteKey::Prefix(match index % 6 {
        0 => v4(0, 0, 8),
        1 => v4(1, 0, 16),
        2 => v4(1, 1, 24),
        3 => v4(2, 0, 24),
        4 => IpNetwork::V6(Ipv6Net {
            address: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            prefix_length: 32,
        }),
        _ => IpNetwork::V6(Ipv6Net {
            address: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0),
            prefix_length: 48,
        }),
    })
}

fn peer_ip(peer: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer + 1))
}

/// Peers 0-2 are eBGP, 3-5 iBGP. Every peer has its own BGP ID.
fn source(peer: u8) -> RouteSource {
    let bgp_id = Ipv4Addr::new(1, 1, 1, peer + 1);
    if peer < 3 {
        RouteSource::Ebgp {
            peer_ip: peer_ip(peer),
            bgp_id,
        }
    } else {
        RouteSource::Ibgp {
            peer_ip: peer_ip(peer),
            bgp_id,
            rr_client: false,
        }
    }
}

fn path(peer: u8, path_id: Option<u32>, attrs: &Attrs) -> Path {
    // Few distinct ASNs, so paths share neighbor ASes and MED is compared.
    let asns: Vec<u32> = attrs
        .as_path
        .iter()
        .take(4)
        .map(|asn| 65001 + u32::from(asn % 3))
        .collect();
    let mut as_path = Vec::new();
    if !asns.is_empty() {
        let segment_type = if attrs.as_set {
            AsPathSegmentType::AsSet
        } else {
            AsPathSegmentType::AsSequence
        };
        as_path.push(AsPathSegment {
            segment_type,
            asn_list: asns,
        });
    }
    let mut communities = Vec::new();
    if attrs.llgr_stale {
        communities.push(LLGR_STALE);
    }
    if attrs.reject {
        communities.push(REJECT);
    }
    Path {
        local_path_id: None,
        remote_path_id: path_id,
        stale: false,
        rpki_state: RpkiValidation::NotFound,
        attrs: Arc::new(PathAttrs {
            origin: match attrs.origin % 3 {
                0 => Origin::IGP,
                1 => Origin::EGP,
                _ => Origin::INCOMPLETE,
            },
            as_path,
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 0, 2, attrs.next_hop % 4)),
            source: source(peer),
            local_pref: attrs.local_pref.map(|pref| u32::from(pref % 4) * 50),
            med: attrs.med.map(|med| u32::from(med % 4)),
            atomic_aggregate: false,
            aggregator: None,
            communities,
            extended_communities: vec![],
            large_communities: vec![],
            unknown_attrs: vec![],
            originator_id: attrs.originator_id.map(|id| Ipv4Addr::new(2, 2, 2, id % 4)),
            cluster_list: (0..attrs.cluster_len % 3)
                .map(|i| Ipv4Addr::new(3, 3, 3, i))
                .collect(),
            ls_attr: None,
        }),
    }
}

fn import(_key: &RouteKey, path: &mut Path) -> bool {
    !path.attrs.communities.contains(&REJECT)
}

fn peer_of(path: &Path) -> Option<u8> {
    (0..PEERS).find(|&peer| path.is_from_peer(peer_ip(peer)))
}

/// A path's identity for comparing best paths: who sent it, and what.
fn identity(path: &Path) -> Identity {
    (peer_of(path), path.remote_path_id, (*path.attrs).clone())
}

struct Model {
    paths: BTreeMap<Slot, Path>,
}

impl Model {
    fn remove(&mut self, prefix: u8, peer: u8, path_id: Option<u32>) {
        // A withdrawal without a path ID removes all of the peer's paths.
        self.paths.retain(|&(p, q, id), _| {
            !(p == prefix && q == peer && (path_id.is_none() || id == path_id))
        });
    }

    fn slots(&self, prefix: u8) -> BTreeSet<(u8, Option<u32>)> {
        self.paths
            .keys()
            .filter(|slot| slot.0 == prefix)
            .map(|&(_, peer, id)| (peer, id))
            .collect()
    }
}

fn best_identities(rib: &LocRib) -> Vec<Option<Identity>> {
    (0..6)
        .map(|index| rib.get_best_path(&prefix(index)).map(|best| identity(best)))
        .collect()
}

fn check_rib(
    rib: &LocRib,
    model: &Model,
    before: &[Option<Identity>],
    changed: &HashSet<u8>,
    delta: &RouteDelta,
    step: usize,
) {
    let after = best_identities(rib);
    for index in 0..6 {
        let key = prefix(index);
        let paths = rib.get_all_paths(&key);
        let got: BTreeSet<(u8, Option<u32>)> = paths
            .iter()
            .map(|path| (peer_of(path).unwrap_or(u8::MAX), path.remote_path_id))
            .collect();
        let want = model.slots(index);
        check!(
            "rib-paths",
            got == want,
            "step {step}, {key:?}: Loc-RIB has paths {got:?}, expected {want:?}"
        );
        for stored in &paths {
            let slot = (
                index,
                peer_of(stored).unwrap_or(u8::MAX),
                stored.remote_path_id,
            );
            if let Some(sent) = model.paths.get(&slot) {
                check!(
                    "rib-attrs",
                    stored.attrs == sent.attrs,
                    "step {step}, {key:?} {slot:?}: stored attributes are not the last ones sent"
                );
            }
        }
        let ids: Vec<_> = paths.iter().map(|path| path.local_path_id).collect();
        let unique: HashSet<_> = ids.iter().collect();
        check!(
            "rib-path-id",
            ids.iter().all(Option::is_some) && unique.len() == ids.len(),
            "step {step}, {key:?}: local path IDs {ids:?}"
        );
        let best = rib.get_best_path(&key);
        check!(
            "rib-best",
            best.is_some() == !want.is_empty(),
            "step {step}, {key:?}: best path {best:?} with {} paths",
            want.len()
        );
        if let Some(best) = best {
            for other in &paths {
                check!(
                    "rib-best",
                    best.best_path_cmp(other) != Ordering::Less,
                    "step {step}, {key:?}: best path {:?} loses to {:?}",
                    identity(best),
                    identity(other)
                );
            }
        }
        if before[index as usize] != after[index as usize] {
            check!(
                "rib-delta:best",
                delta.best_changed.contains(&key),
                "step {step}, {key:?}: best path changed from {:?} to {:?} but best_changed doesn't list it",
                before[index as usize],
                after[index as usize]
            );
        }
        if changed.contains(&index) {
            check!(
                "rib-delta:changed",
                delta.changed.contains(&key),
                "step {step}, {key:?}: paths changed but changed doesn't list it"
            );
        }
    }
    let routes = (0..6)
        .filter(|&index| !model.slots(index).is_empty())
        .count();
    check!(
        "rib-count",
        rib.routes_len() == routes,
        "routes_len {} != {routes}",
        rib.routes_len()
    );
    check!(
        "rib-count",
        rib.paths_len() == model.paths.len(),
        "paths_len {} != {}",
        rib.paths_len(),
        model.paths.len()
    );
}

fn check_order(model: &Model, rib: &LocRib) {
    let mut reversed: LocRib = LocRib::new(LocRibConfig::default());
    for (&(index, peer, _), path) in model.paths.iter().rev() {
        let route = PendingRoute::Announce(RoutePath {
            key: prefix(index),
            path: Arc::new(path.clone()),
        });
        reversed.apply_peer_update(peer_ip(peer), &[route], |_, _| true);
    }
    for index in 0..6 {
        let key = prefix(index);
        // Equally good paths may come out in either order; a strictly
        // better one may not.
        if let (Some(forward), Some(backward)) =
            (rib.get_best_path(&key), reversed.get_best_path(&key))
        {
            check!(
                "rib-order",
                forward.best_path_cmp(backward) == Ordering::Equal,
                "{key:?}: best path depends on arrival order: {:?} vs {:?}",
                identity(forward),
                identity(backward)
            );
        }
    }
}

fn check_total_order(model: &Model) {
    for index in 0..6 {
        let paths: Vec<&Path> = model
            .paths
            .iter()
            .filter(|(slot, _)| slot.0 == index)
            .map(|(_, path)| path)
            .collect();
        for a in &paths {
            for b in &paths {
                check!(
                    "rib-cmp:antisymmetric",
                    a.best_path_cmp(b) == b.best_path_cmp(a).reverse(),
                    "cmp({:?}, {:?}) is not the reverse of cmp(b, a)",
                    identity(a),
                    identity(b)
                );
                for c in &paths {
                    let (ab, bc, ac) = (a.best_path_cmp(b), b.best_path_cmp(c), a.best_path_cmp(c));
                    let ordered = ab != Ordering::Less && bc != Ordering::Less;
                    let strict = ab == Ordering::Greater || bc == Ordering::Greater;
                    check!(
                        "rib-cmp:transitive",
                        !ordered || (ac != Ordering::Less && (!strict || ac == Ordering::Greater)),
                        "a >= b >= c ({ab:?}, {bc:?}) but cmp(a, c) is {ac:?}:\na = {:?}\nb = {:?}\nc = {:?}",
                        identity(a),
                        identity(b),
                        identity(c)
                    );
                }
            }
        }
    }
}

fuzz_target!(|ops: Vec<Op>| {
    let mut rib: LocRib = LocRib::new(LocRibConfig::default());
    let mut model = Model {
        paths: BTreeMap::new(),
    };
    for (step, op) in ops.iter().take(64).enumerate() {
        let before = best_identities(&rib);
        let mut changed = HashSet::new();
        let delta = match op {
            Op::Update { peer, routes } => {
                let peer = peer % PEERS;
                let mut pending = Vec::new();
                for route in routes.iter().take(16) {
                    let index = route.prefix % 6;
                    let path_id = route.path_id.map(|id| u32::from(id % 4));
                    changed.insert(index);
                    if route.withdraw {
                        model.remove(index, peer, path_id);
                        pending.push(PendingRoute::Withdraw((prefix(index), path_id)));
                    } else {
                        let path = path(peer, path_id, &route.attrs);
                        if route.attrs.reject {
                            model.remove(index, peer, path_id);
                        } else {
                            model.paths.insert((index, peer, path_id), path.clone());
                        }
                        pending.push(PendingRoute::Announce(RoutePath {
                            key: prefix(index),
                            path: Arc::new(path),
                        }));
                    }
                }
                rib.apply_peer_update(peer_ip(peer), &pending, import)
            }
            Op::PeerDown { peer } => {
                let peer = peer % PEERS;
                for (index, _, _) in model.paths.keys().filter(|slot| slot.1 == peer) {
                    changed.insert(*index);
                }
                model.paths.retain(|slot, _| slot.1 != peer);
                rib.remove_routes_from_peer(peer_ip(peer))
            }
        };
        check_rib(&rib, &model, &before, &changed, &delta, step);
    }
    check_total_order(&model);
    check_order(&model, &rib);
});
