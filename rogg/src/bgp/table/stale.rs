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

use crate::bgp::table::Path;
use crate::bgp::wire::community;
use std::sync::Arc;

/// RFC 9494: move a stale path to the LLGR phase. Returns false
/// for a NO_LLGR path, which is not retained. Tags the rest LLGR_STALE.
pub(crate) fn transition_to_llgr(path: &mut Arc<Path>) -> bool {
    if path.attrs.communities.contains(&community::NO_LLGR) {
        return false;
    }
    if !path.attrs.communities.contains(&community::LLGR_STALE) {
        Arc::make_mut(path)
            .attrs_mut()
            .communities
            .push(community::LLGR_STALE);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_transition_to_llgr() {
        // (name, communities, retained, LLGR_STALE count after)
        let cases = [
            ("clean", vec![], true, 1),
            ("NO_LLGR", vec![community::NO_LLGR], false, 0),
            ("already tagged", vec![community::LLGR_STALE], true, 1),
        ];
        for (name, communities, retained, tags) in cases {
            let mut path = create_test_path_with(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                Ipv4Addr::new(192, 0, 2, 1),
                |p| p.attrs_mut().communities = communities,
            );
            assert_eq!(transition_to_llgr(&mut path), retained, "{name}");
            if retained {
                let count = path
                    .attrs
                    .communities
                    .iter()
                    .filter(|c| **c == community::LLGR_STALE)
                    .count();
                assert_eq!(count, tags, "{name}");
            }
        }
    }
}
