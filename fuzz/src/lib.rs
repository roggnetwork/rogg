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

//! Shared code for the fuzz targets: input formats, named checks and an
//! UPDATE decoder written independently of rogg's, used as an oracle.

use rogg::bgp::wire::msg::{AfiSafiMask, MessageFormat, BGP_MARKER};
use rogg::bgp::wire::msg_update_types::Nlri;
use rogg::net::IpNetwork;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

/// Fails a named check. The message starts with `[<id>]`, so crashes can be
/// told apart by the property that broke. FUZZ_KNOWN switches checks off
/// while their bug is being fixed (`FUZZ_KNOWN=foreign-safi,rib-order`), so
/// fuzzing goes on past it.
#[macro_export]
macro_rules! check {
    ($id:expr, $cond:expr, $($arg:tt)+) => {
        if !($cond) && !$crate::known($id) {
            panic!("[{}] {}", $id, format!($($arg)+));
        }
    };
}

/// Whether check `id` is listed in FUZZ_KNOWN. An entry matches the id
/// itself and its sub-ids: `roundtrip` matches `roundtrip:med`. `all`
/// matches every check, e.g. to measure a corpus's coverage.
pub fn known(id: &str) -> bool {
    static KNOWN: OnceLock<Vec<String>> = OnceLock::new();
    let known = KNOWN.get_or_init(|| {
        std::env::var("FUZZ_KNOWN")
            .unwrap_or_default()
            .split([',', ' ', '\n'])
            .filter(|entry| !entry.is_empty())
            .map(str::to_string)
            .collect()
    });
    matches_known(known, id)
}

fn matches_known(entries: &[String], id: &str) -> bool {
    entries
        .iter()
        .any(|entry| entry == "all" || id == entry || id.starts_with(&format!("{entry}:")))
}

/// Session format from the first input byte: 1 = 4-byte ASN, 2 = ADD-PATH
/// on every family, 4 = eBGP, 8 = enhanced route refresh, 16 = extended
/// next hop on every family.
pub fn format(flags: u8) -> MessageFormat {
    let mask = |on: bool| {
        if on {
            AfiSafiMask::ALL
        } else {
            AfiSafiMask::NONE
        }
    };
    MessageFormat {
        use_4byte_asn: flags & 1 != 0,
        add_path: mask(flags & 2 != 0),
        afi_safis: AfiSafiMask::ALL,
        is_ebgp: flags & 4 != 0,
        enhanced_rr: flags & 8 != 0,
        extended_next_hop: mask(flags & 16 != 0),
    }
}

/// A whole BGP message: header, then body.
pub fn full(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = (19 + body.len()).min(u16::MAX as usize) as u16;
    let mut msg = BGP_MARKER.to_vec();
    msg.extend_from_slice(&len.to_be_bytes());
    msg.push(msg_type);
    msg.extend_from_slice(body);
    msg
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An IP prefix as the wire carries it, host bits cleared.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    pub afi: u16,
    pub len: u8,
    pub addr: [u8; 16],
    pub path_id: Option<u32>,
}

impl Prefix {
    fn new(afi: u16, len: u8, bytes: &[u8], path_id: Option<u32>) -> Self {
        let mut addr = [0u8; 16];
        addr[..bytes.len()].copy_from_slice(bytes);
        for (i, byte) in addr.iter_mut().enumerate() {
            let bits = (len as usize).saturating_sub(i * 8).min(8);
            *byte &= (0xffu16 << (8 - bits)) as u8;
        }
        Prefix {
            afi,
            len,
            addr,
            path_id,
        }
    }

    pub fn from_ip(addr: IpAddr, len: u8, path_id: Option<u32>) -> Self {
        match addr {
            IpAddr::V4(addr) => Prefix::new(1, len, &addr.octets(), path_id),
            IpAddr::V6(addr) => Prefix::new(2, len, &addr.octets(), path_id),
        }
    }

    pub fn from_rogg(nlri: &Nlri) -> Self {
        match nlri.prefix {
            IpNetwork::V4(net) => {
                Prefix::new(1, net.prefix_length, &net.address.octets(), nlri.path_id)
            }
            IpNetwork::V6(net) => {
                Prefix::new(2, net.prefix_length, &net.address.octets(), nlri.path_id)
            }
        }
    }
}

pub fn prefix_set(nlri: &[Nlri]) -> HashSet<Prefix> {
    nlri.iter().map(Prefix::from_rogg).collect()
}

/// NLRI of an UPDATE, decoded without rogg.
#[derive(Debug, Default)]
pub struct Decoded {
    /// IPv4/IPv6 unicast withdrawals (classic field and MP_UNREACH_NLRI).
    pub withdrawn: HashSet<Prefix>,
    /// IPv4/IPv6 unicast announcements (classic field and MP_REACH_NLRI).
    pub announced: HashSet<Prefix>,
    /// Prefixes in MP attributes with an IP AFI but another SAFI, read as
    /// plain prefixes both with and without path IDs. These must never
    /// reach the unicast tables.
    pub foreign: HashSet<Prefix>,
}

/// Reads a list of prefixes. None if it's malformed.
pub fn read_prefixes(buf: &[u8], afi: u16, add_path: bool) -> Option<Vec<Prefix>> {
    let (list, complete) = read_prefixes_partial(buf, afi, add_path);
    complete.then_some(list)
}

/// Reads prefixes up to the first malformed one; true if it read them all.
pub fn read_prefixes_partial(mut buf: &[u8], afi: u16, add_path: bool) -> (Vec<Prefix>, bool) {
    let max = if afi == 1 { 32 } else { 128 };
    let mut out = Vec::new();
    while !buf.is_empty() {
        let path_id = if add_path {
            let Some((id, rest)) = buf.split_first_chunk::<4>() else {
                return (out, false);
            };
            buf = rest;
            Some(u32::from_be_bytes(*id))
        } else {
            None
        };
        let Some((&len, rest)) = buf.split_first() else {
            return (out, false);
        };
        let nbytes = (len as usize).div_ceil(8);
        if len > max || rest.len() < nbytes {
            return (out, false);
        }
        out.push(Prefix::new(afi, len, &rest[..nbytes], path_id));
        buf = &rest[nbytes..];
    }
    (out, true)
}

fn split_u16(buf: &[u8]) -> Option<(usize, &[u8])> {
    let (len, rest) = buf.split_first_chunk::<2>()?;
    Some((u16::from_be_bytes(*len) as usize, rest))
}

/// Decodes the unicast NLRI of an UPDATE body. None if the layout is
/// malformed. Like rogg, ignores classic NLRI when there are no attributes.
pub fn decode_update(body: &[u8], add_path: bool) -> Option<Decoded> {
    let mut decoded = Decoded::default();
    let (wlen, rest) = split_u16(body)?;
    let withdrawn = rest.get(..wlen)?;
    let (alen, rest) = split_u16(&rest[wlen..])?;
    let mut attrs = rest.get(..alen)?;
    let nlri = &rest[alen..];
    decoded
        .withdrawn
        .extend(read_prefixes(withdrawn, 1, add_path)?);
    while !attrs.is_empty() {
        let (&[flags, code], rest) = attrs.split_first_chunk::<2>()?;
        let (len, rest) = if flags & 0x10 != 0 {
            split_u16(rest)?
        } else {
            let (&len, rest) = rest.split_first()?;
            (len as usize, rest)
        };
        let value = rest.get(..len)?;
        attrs = &rest[len..];
        let (afi, safi, prefixes) = match code {
            14 => {
                let (&[a0, a1, safi, nh_len], rest) = value.split_first_chunk::<4>()?;
                let rest = rest.get(nh_len as usize + 1..)?;
                (u16::from_be_bytes([a0, a1]), safi, rest)
            }
            15 => {
                let (&[a0, a1, safi], rest) = value.split_first_chunk::<3>()?;
                (u16::from_be_bytes([a0, a1]), safi, rest)
            }
            _ => continue,
        };
        if afi != 1 && afi != 2 {
            continue;
        }
        if safi == 1 {
            let list = read_prefixes(prefixes, afi, add_path)?;
            if code == 14 {
                decoded.announced.extend(list);
            } else {
                decoded.withdrawn.extend(list);
            }
        } else {
            for with_ids in [false, true] {
                decoded
                    .foreign
                    .extend(read_prefixes_partial(prefixes, afi, with_ids).0);
            }
        }
    }
    if alen > 0 {
        decoded.announced.extend(read_prefixes(nlri, 1, add_path)?);
    }
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_update() {
        // Withdraw 10.0.0.0/8; MP_REACH IPv6 unicast 2001:db8::/32;
        // MP_UNREACH IPv4 multicast 10.1.0.0/16; classic NLRI 192.168.1.1/24.
        let body = [
            &[0x00, 0x02, 8, 10][..],
            &[0x00, 38],
            &[0x80, 14, 26, 0, 2, 1, 16],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            &[0, 32, 0x20, 0x01, 0x0d, 0xb8],
            &[0x80, 15, 6, 0, 1, 2, 16, 10, 1],
            &[24, 192, 168, 1],
        ]
        .concat();
        let decoded = decode_update(&body, false).unwrap();
        assert_eq!(
            decoded.withdrawn,
            HashSet::from([Prefix::new(1, 8, &[10], None)])
        );
        assert_eq!(
            decoded.announced,
            HashSet::from([
                Prefix::new(2, 32, &[0x20, 0x01, 0x0d, 0xb8], None),
                Prefix::new(1, 24, &[192, 168, 1], None),
            ])
        );
        assert!(decoded
            .foreign
            .contains(&Prefix::new(1, 16, &[10, 1], None)));
    }

    #[test]
    fn test_read_prefixes() {
        let cases: [(&[u8], u16, bool, Option<usize>); 6] = [
            (&[], 1, false, Some(0)),
            (&[0], 1, false, Some(1)),
            (&[24, 10, 0, 0, 16, 10, 1], 1, false, Some(2)),
            (&[33, 1, 2, 3, 4, 5], 1, false, None),
            (&[24, 10, 0], 1, false, None),
            (&[0, 0, 0, 7, 8, 10], 1, true, Some(1)),
        ];
        for (buf, afi, add_path, expected) in cases {
            let got = read_prefixes(buf, afi, add_path).map(|list| list.len());
            assert_eq!(got, expected, "{buf:?}");
        }
    }

    #[test]
    fn test_matches_known() {
        let entries = |list: &[&str]| {
            list.iter()
                .map(|entry| entry.to_string())
                .collect::<Vec<_>>()
        };
        let cases = [
            (&["roundtrip", "rib-order"][..], "roundtrip:med", true),
            (&["roundtrip", "rib-order"], "rib-order", true),
            (&["roundtrip", "rib-order"], "rib-orders", false),
            (&["roundtrip"], "fixpoint", false),
            (&["all"], "foreign-safi", true),
            (&[], "foreign-safi", false),
        ];
        for (list, id, expected) in cases {
            assert_eq!(matches_known(&entries(list), id), expected, "{list:?} {id}");
        }
    }

    #[test]
    fn test_prefix_clears_host_bits() {
        assert_eq!(
            Prefix::new(1, 20, &[10, 1, 0xff], None),
            Prefix::new(1, 20, &[10, 1, 0xf0], None)
        );
    }
}
