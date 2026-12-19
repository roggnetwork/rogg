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

// tonic APIs return Result<_, tonic::Status>, and Status is large.
#[allow(clippy::result_large_err)]
pub mod client;
pub mod proto_community;
pub(crate) mod proto_ls;
mod proto_policy;
mod proto_tunnel;
pub mod service;

// Include generated protobuf code
#[allow(clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("ggrt.bgp");
}

pub use client::{channel, BgpClient, ServerInfo};
pub use service::BgpGrpcService;

/// Largest config chunk GetConfig and ApplyConfig send, well under gRPC's
/// 4 MiB default message limit.
const CONFIG_CHUNK_BYTES: usize = 64 * 1024;

/// Split `text` into chunks of at most `max` bytes, on char boundaries.
/// Empty text is one empty chunk, so the first chunk can carry the hash.
fn config_chunks(text: &str, max: usize) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut rest = text;
    while rest.len() > max {
        let mut end = max;
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (chunk, tail) = rest.split_at(end);
        chunks.push(chunk);
        rest = tail;
    }
    chunks.push(rest);
    chunks
}

#[cfg(test)]
mod tests {
    use super::config_chunks;

    #[test]
    fn test_config_chunks() {
        // (text, max, expected)
        let cases: [(&str, usize, Vec<&str>); 4] = [
            ("", 4, vec![""]),
            ("abcd", 4, vec!["abcd"]),
            ("abcdefghij", 4, vec!["abcd", "efgh", "ij"]),
            // 'e' with an acute accent is 2 bytes: never split inside it.
            ("ab\u{e9}cd", 3, vec!["ab", "\u{e9}c", "d"]),
        ];
        for (text, max, expected) in cases {
            assert_eq!(config_chunks(text, max), expected, "{:?}", text);
        }
    }
}
