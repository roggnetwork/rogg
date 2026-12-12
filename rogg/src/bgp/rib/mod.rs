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

//! Routing Information Base (RIB) module
//!
//! This module implements BGP's RIB components:
//! - Adj-RIB-In: Per-peer input tables storing routes received from peers,
//!   with their GR/LLGR stale state
//! - Loc-RIB: Local routing table containing best paths
//! - Ribs: every peer's Adj-RIB-In and the Loc-RIB, changed together
//!   (owned by BgpServer)
//! - Adj-RIB-Out: Per-peer output tables tracking routes exported to peers

mod family_tables;
mod path;
pub mod path_id;
pub mod rib_in;
pub mod rib_loc;
pub mod rib_out;
mod ribs;
mod stale;
mod types;

// Re-exports
pub use path::{rank_paths, Path, PathAttrs, DEFAULT_LOCAL_PREF};
pub use rib_loc::RouteDelta;
pub use rib_out::AdjRibOut;
pub use ribs::Ribs;
pub use types::{
    split_withdrawals, PeerPaths, Route, RouteKey, RoutePath, RouteSource, Withdrawal,
};
