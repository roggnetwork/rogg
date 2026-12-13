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

// Tunnel Encapsulation attribute values (RFC 9012). An attribute we decode
// encodes back to the same bytes (we pass it on unchanged). Removing invalid
// tunnels never adds one, and what is left decodes to the same attribute.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rogg::bgp::wire::tunnel_encap::TunnelEncap;
use rogg_fuzz::{check, hex};

fuzz_target!(|data: &[u8]| {
    let Some(attr) = TunnelEncap::from_bytes(data, false) else {
        return;
    };
    let out = attr.to_bytes();
    check!(
        "tunnel-encap-roundtrip",
        out == data,
        "{} encodes as {}",
        hex(data),
        hex(&out)
    );
    let mut valid = attr.clone();
    let removed = valid.remove_invalid_tunnels();
    check!(
        "tunnel-encap-cleanup",
        valid.tunnels.len() + removed == attr.tunnels.len()
            && valid.is_valid() == !valid.tunnels.is_empty()
            && valid
                .tunnels
                .iter()
                .all(|tunnel| attr.tunnels.contains(tunnel)),
        "{} cleans up to {valid:?}",
        hex(data)
    );
    let again = TunnelEncap::from_bytes(&valid.to_bytes(), false);
    check!(
        "tunnel-encap-cleanup-decode",
        again.as_ref().map(|again| &again.tunnels) == Some(&valid.tunnels),
        "{} cleans up to {valid:?}, which decodes as {again:?}",
        hex(data)
    );
});
