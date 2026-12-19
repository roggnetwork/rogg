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

use crate::bgp::log::{info, warn};
use crate::bgp::table::{Path, RouteKey, RoutePath, RouteSource};
use crate::bgp::wire::msg_update::{NlriField, UpdateMessage};
use std::sync::Arc;

use super::{Peer, RouteChanges, SessionType, Withdrawal};

impl Peer {
    /// Parse a BGP UPDATE message into structured route changes.
    /// Pure wire-protocol deserialization — no routing validation.
    /// Validation (AS loop, nexthop, etc.) happens on the server.
    pub(super) fn handle_update(&mut self, mut update_msg: UpdateMessage) -> RouteChanges {
        // RFC 6793 Section 4.1: NEW speakers MUST NOT send AS4_PATH/AS4_AGGREGATOR.
        // Strip these from NEW speakers before building Path (wire cleanup).
        let peer_supports_4byte_asn = self.capabilities.four_octet_asn.is_some();
        if peer_supports_4byte_asn {
            let has_as4_path = update_msg.as4_path().is_some();
            let has_as4_aggregator = update_msg.as4_aggregator().is_some();
            if has_as4_path || has_as4_aggregator {
                warn!(peer_ip = %self.addr, has_as4_path, has_as4_aggregator,
                      "received AS4_PATH/AS4_AGGREGATOR from NEW speaker, discarding per RFC 6793");
                update_msg.strip_as4_attributes();
            }
        }

        // RFC 9012 Section 11
        if !self.config.tunnel_encap_accept {
            update_msg.strip_encapsulation_communities();
        }

        let withdrawn = self.process_withdrawals(&update_msg);
        let announced = self.process_announcements(&update_msg);
        (announced, withdrawn)
    }

    /// Extract withdrawn routes from an UPDATE message (IP + BGP-LS).
    fn process_withdrawals(&self, update_msg: &UpdateMessage) -> Vec<Withdrawal> {
        let mut withdrawn = Vec::new();
        for entry in update_msg.withdrawn_routes() {
            info!(prefix = ?entry.prefix, peer_ip = %self.addr, "withdrawing route");
            withdrawn.push((RouteKey::Prefix(entry.prefix), entry.path_id));
        }
        for ls_nlri in update_msg.ls_withdrawn_list() {
            info!(nlri_type = ls_nlri.nlri_type, peer_ip = %self.addr, "withdrawing LS route");
            withdrawn.push((RouteKey::LinkState(Box::new(ls_nlri)), None));
        }
        withdrawn
    }

    /// Build Path objects from UPDATE attributes and extract NLRI.
    /// Pure deserialization — no validation or filtering.
    fn process_announcements(&self, update_msg: &UpdateMessage) -> Vec<RoutePath> {
        let Some(peer_bgp_id) = self.bgp_id else {
            return vec![];
        };
        let session_type = self.session_type.unwrap_or(SessionType::Ebgp);
        let source =
            RouteSource::from_session(session_type, self.addr, peer_bgp_id, self.config.rr_client);

        [NlriField::Classic, NlriField::MpReach]
            .into_iter()
            .flat_map(|field| self.received_routes(update_msg, field, source))
            .collect()
    }

    /// Routes in `field` of the UPDATE.
    fn received_routes(
        &self,
        update_msg: &UpdateMessage,
        field: NlriField,
        source: RouteSource,
    ) -> Vec<RoutePath> {
        let (nlri, ls_nlri) = match field {
            NlriField::Classic => (update_msg.classic_nlri().to_vec(), vec![]),
            NlriField::MpReach => (update_msg.mp_reach_nlri(), update_msg.ls_nlri_list()),
        };
        if nlri.is_empty() && ls_nlri.is_empty() {
            return vec![];
        }
        let peer_supports_4byte_asn = self.capabilities.four_octet_asn.is_some();
        let Some(path) = Path::from_update_msg(update_msg, field, source, peer_supports_4byte_asn)
        else {
            warn!(peer_ip = %self.addr, "UPDATE has NLRI but missing required attributes, skipping announcements");
            return vec![];
        };

        let mut announced = Vec::new();
        for entry in &nlri {
            let mut path_clone = path.clone();
            path_clone.remote_path_id = entry.path_id;
            let path_arc = Arc::new(path_clone);
            info!(prefix = ?entry.prefix, peer_ip = %self.addr, med = ?path_arc.med(), "announcing route");
            announced.push(RoutePath {
                key: RouteKey::Prefix(entry.prefix),
                path: path_arc,
            });
        }
        for ls_nlri in ls_nlri {
            info!(nlri_type = ls_nlri.nlri_type, peer_ip = %self.addr, "announcing LS route");
            announced.push(RoutePath {
                key: RouteKey::LinkState(Box::new(ls_nlri)),
                path: Arc::new(path.clone()),
            });
        }
        announced
    }
}
