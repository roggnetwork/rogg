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

/// RFC 9494 Section 4.2: NO_LLGR paths are not retained in the LLGR phase.
fn has_no_llgr(path: &Path) -> bool {
    path.attrs.communities.contains(&community::NO_LLGR)
}

/// Add LLGR_STALE if missing.
fn mark_llgr_stale(path: &mut Path) {
    if !path.attrs.communities.contains(&community::LLGR_STALE) {
        path.attrs_mut().communities.push(community::LLGR_STALE);
    }
}

/// Keeps a path unless it has NO_LLGR. Adds LLGR_STALE to the paths it keeps.
pub(crate) fn filter_and_mark_llgr_stale(path: &mut Path) -> bool {
    if has_no_llgr(path) {
        return false;
    }
    mark_llgr_stale(path);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::test_helpers::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    fn path_with(communities: Vec<u32>) -> Arc<Path> {
        create_test_path_with(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            Ipv4Addr::new(192, 0, 2, 1),
            |p| p.attrs_mut().communities = communities,
        )
    }

    #[test]
    fn test_has_no_llgr() {
        let cases = [
            (vec![], false),
            (vec![community::NO_LLGR], true),
            (vec![community::LLGR_STALE], false),
        ];
        for (communities, want) in cases {
            let path = path_with(communities.clone());
            assert_eq!(has_no_llgr(&path), want, "{communities:?}");
        }
    }

    #[test]
    fn test_mark_llgr_stale() {
        // Adds LLGR_STALE once, keeps other communities.
        let cases = [
            (vec![], vec![community::LLGR_STALE]),
            (
                vec![community::NO_LLGR],
                vec![community::NO_LLGR, community::LLGR_STALE],
            ),
            (vec![community::LLGR_STALE], vec![community::LLGR_STALE]),
        ];
        for (communities, want) in cases {
            let mut path = path_with(communities.clone());
            mark_llgr_stale(Arc::make_mut(&mut path));
            assert_eq!(path.attrs.communities, want, "{communities:?}");
        }
    }
}
