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

// RPKI-to-Router PDUs from a cache (RFC 8210). A PDU rogg accepts must
// serialize to bytes that parse back to the same PDU.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rogg::bgp::rpki::rtr::Message;
use rogg_fuzz::{check, hex};

fuzz_target!(|data: &[u8]| {
    let Ok((msg, used)) = Message::from_bytes(data) else {
        return;
    };
    check!(
        "rtr-length",
        used <= data.len(),
        "consumed {used} of {} bytes",
        data.len()
    );
    let out = msg.serialize();
    let again = Message::from_bytes(&out);
    check!(
        "rtr-roundtrip",
        again.as_ref().ok() == Some(&(msg.clone(), out.len())),
        "{msg:?} serializes to {} which parses as {again:?}",
        hex(&out)
    );
});
