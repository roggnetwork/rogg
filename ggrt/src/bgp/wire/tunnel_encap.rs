// Copyright 2026 ggrt Authors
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

//! Tunnel Encapsulation attribute (RFC 9012), IP-in-IP tunnels.

use super::byte_reader::{ByteReader, Truncated};
use crate::net::is_martian;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// IP-in-IP tunnel type (RFC 9012 Section 14.3).
pub const IP_IN_IP: u16 = 7;

/// Tunnel types config can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelType {
    IpInIp,
}

impl TunnelType {
    /// Tunnel type code (RFC 9012 Section 14.3).
    pub fn code(self) -> u16 {
        match self {
            TunnelType::IpInIp => IP_IN_IP,
        }
    }
}

impl FromStr for TunnelType {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        match name {
            "ip-in-ip" => Ok(TunnelType::IpInIp),
            _ => Err(format!("invalid tunnel type '{}': expected ip-in-ip", name)),
        }
    }
}

impl fmt::Display for TunnelType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelType::IpInIp => write!(f, "ip-in-ip"),
        }
    }
}

/// Sub-TLV type codes we decode.
pub mod sub_tlv_code {
    /// RFC 9012 Section 3.4.1
    pub const PROTOCOL_TYPE: u8 = 2;
    /// RFC 9012 Section 3.4.2
    pub const COLOR: u8 = 4;
    /// RFC 9012 Section 3.1
    pub const EGRESS_ENDPOINT: u8 = 6;
    /// RFC 9012 Section 3.3.1
    pub const DS: u8 = 7;
}

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
const AFI_IPV4: u16 = 1;
const AFI_IPV6: u16 = 2;
/// Color extended community type and subtype (RFC 9012 Section 4.3).
const COLOR_EXT_COMMUNITY: [u8; 2] = [0x03, 0x0b];
/// Reserved field and Address Family of an egress endpoint.
const ENDPOINT_HEADER_LEN: usize = 6;

/// Path attribute 23.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TunnelEncap {
    pub tunnels: Vec<Tunnel>,
}

/// One Tunnel TLV (RFC 9012 Section 2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tunnel {
    pub tunnel_type: u16,
    sub_tlvs: Vec<SubTlv>,
}

/// One sub-TLV. `raw` is what goes on the wire; `value` is a view of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubTlv {
    code: u8,
    raw: Vec<u8>,
    value: SubTlvValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SubTlvValue {
    EgressEndpoint(TunnelEndpoint),
    ProtocolType(u16),
    Color(u32),
    Ds(u8),
    /// Malformed: kept and passed on, but not used (RFC 9012 Section 13).
    Malformed,
    /// Not decoded: other codes, other tunnel types.
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TunnelEndpoint {
    /// Address Family 0: the route's next hop.
    NextHop,
    Addr(IpAddr),
    /// An address family we don't recognize (RFC 9012 Section 3.1).
    Other {
        afi: u16,
    },
}

/// What counts in an IP-in-IP tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpInIp {
    pub endpoint: Option<TunnelEndpoint>,
    pub colors: Vec<u32>,
    pub protocols: Vec<u16>,
    pub ds: Option<u8>,
}

impl TunnelEncap {
    /// Decode the attribute value. None when a TLV or sub-TLV overruns its
    /// container (RFC 9012 Section 13).
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        let mut reader = ByteReader::new(data);
        let mut tunnels = Vec::new();
        while !reader.is_empty() {
            tunnels.push(read_tunnel(&mut reader).ok()?);
        }
        Some(TunnelEncap { tunnels })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for tunnel in &self.tunnels {
            let mut value = Vec::new();
            for sub_tlv in &tunnel.sub_tlvs {
                sub_tlv.write(&mut value);
            }
            bytes.extend_from_slice(&tunnel.tunnel_type.to_be_bytes());
            bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
            bytes.extend_from_slice(&value);
        }
        bytes
    }

    /// Whether any tunnel is valid. False is treat-as-withdraw (RFC 9012
    /// Section 13).
    pub fn is_valid(&self) -> bool {
        self.tunnels.iter().any(valid_tunnel)
    }

    /// Remove IP-in-IP tunnels whose egress endpoint is malformed or not
    /// exactly one (RFC 9012 Sections 3.1 and 13). Returns how many.
    pub fn remove_invalid_tunnels(&mut self) -> usize {
        let before = self.tunnels.len();
        self.tunnels.retain(valid_tunnel);
        before - self.tunnels.len()
    }
}

impl Tunnel {
    /// An IP-in-IP tunnel to `endpoint`.
    pub fn new_ip_in_ip(endpoint: TunnelEndpoint) -> Self {
        let mut tunnel = Tunnel {
            tunnel_type: IP_IN_IP,
            sub_tlvs: Vec::new(),
        };
        tunnel.push(sub_tlv_code::EGRESS_ENDPOINT, endpoint.to_bytes());
        tunnel
    }

    pub fn with_color(mut self, color: u32) -> Self {
        let mut raw = COLOR_EXT_COMMUNITY.to_vec();
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&color.to_be_bytes());
        self.push(sub_tlv_code::COLOR, raw);
        self
    }

    pub fn with_protocol(mut self, ethertype: u16) -> Self {
        self.push(
            sub_tlv_code::PROTOCOL_TYPE,
            ethertype.to_be_bytes().to_vec(),
        );
        self
    }

    pub fn with_ds(mut self, ds: u8) -> Self {
        self.push(sub_tlv_code::DS, vec![ds]);
        self
    }

    fn push(&mut self, code: u8, raw: Vec<u8>) {
        let value = match self.tunnel_type {
            IP_IN_IP => decode_ip_in_ip(code, &raw),
            _ => SubTlvValue::Raw,
        };
        self.sub_tlvs.push(SubTlv { code, raw, value });
    }

    pub fn sub_tlvs(&self) -> &[SubTlv] {
        &self.sub_tlvs
    }

    /// What counts in an IP-in-IP tunnel (RFC 9012 Section 13); None for
    /// other types.
    pub fn ip_in_ip(&self) -> Option<IpInIp> {
        if self.tunnel_type != IP_IN_IP {
            return None;
        }
        let mut view = IpInIp {
            endpoint: None,
            colors: Vec::new(),
            protocols: Vec::new(),
            ds: None,
        };
        for sub_tlv in &self.sub_tlvs {
            match &sub_tlv.value {
                SubTlvValue::EgressEndpoint(endpoint) if view.endpoint.is_none() => {
                    view.endpoint = Some(endpoint.clone());
                }
                SubTlvValue::Color(color) => view.colors.push(*color),
                // RFC 9012 Section 3.4.1: IP-in-IP carries IP only
                SubTlvValue::ProtocolType(ethertype @ (ETHERTYPE_IPV4 | ETHERTYPE_IPV6)) => {
                    view.protocols.push(*ethertype)
                }
                SubTlvValue::Ds(ds) if view.ds.is_none() => view.ds = Some(*ds),
                _ => {}
            }
        }
        Some(view)
    }
}

impl SubTlv {
    pub fn code(&self) -> u8 {
        self.code
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn value(&self) -> &SubTlvValue {
        &self.value
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.code);
        // RFC 9012 Section 2: 2-octet length for codes 128-255
        if self.code >= 128 {
            out.extend_from_slice(&(self.raw.len() as u16).to_be_bytes());
        } else {
            out.push(self.raw.len() as u8);
        }
        out.extend_from_slice(&self.raw);
    }
}

impl TunnelEndpoint {
    /// Address family number (RFC 9012 Section 3.1).
    pub fn afi(&self) -> u16 {
        match self {
            TunnelEndpoint::NextHop => 0,
            TunnelEndpoint::Addr(IpAddr::V4(_)) => AFI_IPV4,
            TunnelEndpoint::Addr(IpAddr::V6(_)) => AFI_IPV6,
            TunnelEndpoint::Other { afi } => *afi,
        }
    }

    /// The Tunnel Egress Endpoint sub-TLV value, reserved bytes zero.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = vec![0; 4];
        raw.extend_from_slice(&self.afi().to_be_bytes());
        match self {
            TunnelEndpoint::Addr(IpAddr::V4(addr)) => raw.extend_from_slice(&addr.octets()),
            TunnelEndpoint::Addr(IpAddr::V6(addr)) => raw.extend_from_slice(&addr.octets()),
            TunnelEndpoint::NextHop | TunnelEndpoint::Other { .. } => {}
        }
        raw
    }
}

fn read_tunnel(reader: &mut ByteReader) -> Result<Tunnel, Truncated> {
    let tunnel_type = reader.u16()?;
    let len = reader.u16()?;
    let mut value = reader.take(len.into())?;
    let mut tunnel = Tunnel {
        tunnel_type,
        sub_tlvs: Vec::new(),
    };
    while !value.is_empty() {
        let code = value.u8()?;
        let len = match code {
            0..=127 => value.u8()?.into(),
            _ => value.u16()?,
        };
        tunnel.push(code, value.bytes(len.into())?.to_vec());
    }
    Ok(tunnel)
}

fn decode_ip_in_ip(code: u8, raw: &[u8]) -> SubTlvValue {
    match code {
        sub_tlv_code::EGRESS_ENDPOINT => decode_endpoint(raw),
        // RFC 9012 Section 3.4.1: 0xFFFF is reserved, malformed
        sub_tlv_code::PROTOCOL_TYPE => match raw.try_into().map(u16::from_be_bytes) {
            Ok(0xffff) | Err(_) => SubTlvValue::Malformed,
            Ok(ethertype) => SubTlvValue::ProtocolType(ethertype),
        },
        // RFC 9012 Section 3.4.2
        sub_tlv_code::COLOR => match raw.strip_prefix(&COLOR_EXT_COMMUNITY[..]) {
            Some([_, _, color @ ..]) => match color.try_into() {
                Ok(octets) => SubTlvValue::Color(u32::from_be_bytes(octets)),
                Err(_) => SubTlvValue::Malformed,
            },
            _ => SubTlvValue::Malformed,
        },
        sub_tlv_code::DS => match raw {
            [ds] => SubTlvValue::Ds(*ds),
            _ => SubTlvValue::Malformed,
        },
        _ => SubTlvValue::Raw,
    }
}

/// RFC 9012 Section 3.1.
fn decode_endpoint(raw: &[u8]) -> SubTlvValue {
    let Some((header, addr)) = raw.split_at_checked(ENDPOINT_HEADER_LEN) else {
        return SubTlvValue::Malformed;
    };
    let afi = u16::from_be_bytes([header[4], header[5]]);
    let endpoint = match (afi, addr.len()) {
        (0, 0) => TunnelEndpoint::NextHop,
        (AFI_IPV4, 4) => {
            let octets: [u8; 4] = addr.try_into().unwrap_or_default();
            TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        (AFI_IPV6, 16) => {
            let octets: [u8; 16] = addr.try_into().unwrap_or_default();
            TunnelEndpoint::Addr(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        (0 | AFI_IPV4 | AFI_IPV6, _) => return SubTlvValue::Malformed,
        (afi, _) => TunnelEndpoint::Other { afi },
    };
    SubTlvValue::EgressEndpoint(endpoint)
}

/// RFC 9012 Sections 3.1 and 13: an IP-in-IP tunnel needs exactly one
/// egress endpoint, well formed and not a martian. Other types are valid.
fn valid_tunnel(tunnel: &Tunnel) -> bool {
    if tunnel.tunnel_type != IP_IN_IP {
        return true;
    }
    let mut endpoints = tunnel
        .sub_tlvs
        .iter()
        .filter(|sub_tlv| sub_tlv.code == sub_tlv_code::EGRESS_ENDPOINT);
    let (Some(endpoint), None) = (endpoints.next(), endpoints.next()) else {
        return false;
    };
    match &endpoint.value {
        SubTlvValue::EgressEndpoint(TunnelEndpoint::Addr(addr)) => !is_martian(*addr),
        SubTlvValue::EgressEndpoint(_) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice;

    fn tlv(tunnel_type: u16, sub_tlvs: &[Vec<u8>]) -> Vec<u8> {
        let value = sub_tlvs.concat();
        let mut bytes = tunnel_type.to_be_bytes().to_vec();
        bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&value);
        bytes
    }

    fn sub(code: u8, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![code];
        if code >= 128 {
            bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        } else {
            bytes.push(value.len() as u8);
        }
        bytes.extend_from_slice(value);
        bytes
    }

    fn endpoint(afi: u16, addr: &[u8]) -> Vec<u8> {
        let mut value = vec![0, 0, 0, 0];
        value.extend_from_slice(&afi.to_be_bytes());
        value.extend_from_slice(addr);
        sub(sub_tlv_code::EGRESS_ENDPOINT, &value)
    }

    fn endpoint_v4(octets: [u8; 4]) -> Vec<u8> {
        endpoint(AFI_IPV4, &octets)
    }

    fn values(encap: &TunnelEncap) -> Vec<Vec<SubTlvValue>> {
        encap
            .tunnels
            .iter()
            .map(|tunnel| {
                tunnel
                    .sub_tlvs()
                    .iter()
                    .map(|sub_tlv| sub_tlv.value().clone())
                    .collect()
            })
            .collect()
    }

    fn v4(octets: [u8; 4]) -> SubTlvValue {
        SubTlvValue::EgressEndpoint(TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::from(octets))))
    }

    #[test]
    fn test_round_trip() {
        let v6: Ipv6Addr = "2600::1".parse().unwrap();
        let cases = vec![
            ("empty attribute", vec![], vec![]),
            (
                "ipv4 endpoint",
                tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1])]),
                vec![vec![v4([10, 0, 0, 1])]],
            ),
            (
                "ipv6 endpoint",
                tlv(IP_IN_IP, &[endpoint(AFI_IPV6, &v6.octets())]),
                vec![vec![SubTlvValue::EgressEndpoint(TunnelEndpoint::Addr(
                    IpAddr::V6(v6),
                ))]],
            ),
            (
                "next hop endpoint",
                tlv(IP_IN_IP, &[endpoint(0, &[])]),
                vec![vec![SubTlvValue::EgressEndpoint(TunnelEndpoint::NextHop)]],
            ),
            (
                // RFC 9012 Section 3.1: Reserved propagated unchanged
                "reserved bytes kept",
                tlv(
                    IP_IN_IP,
                    &[sub(
                        sub_tlv_code::EGRESS_ENDPOINT,
                        &[1, 2, 3, 4, 0, 1, 10, 0, 0, 1],
                    )],
                ),
                vec![vec![v4([10, 0, 0, 1])]],
            ),
            (
                "protocol, color with flags, ds",
                tlv(
                    IP_IN_IP,
                    &[
                        endpoint_v4([10, 0, 0, 1]),
                        sub(sub_tlv_code::PROTOCOL_TYPE, &[0x86, 0xdd]),
                        sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0x80, 0x01, 0, 0, 0, 10]),
                        sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0, 0, 0, 0, 0, 20]),
                        sub(sub_tlv_code::DS, &[46]),
                    ],
                ),
                vec![vec![
                    v4([10, 0, 0, 1]),
                    SubTlvValue::ProtocolType(ETHERTYPE_IPV6),
                    SubTlvValue::Color(10),
                    SubTlvValue::Color(20),
                    SubTlvValue::Ds(46),
                ]],
            ),
            (
                "unknown sub-TLV",
                tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1]), sub(99, &[1, 2, 3])]),
                vec![vec![v4([10, 0, 0, 1]), SubTlvValue::Raw]],
            ),
            (
                // RFC 9012 Section 2: 2-octet length for codes 128-255
                "2-octet sub-TLV length",
                tlv(IP_IN_IP, &[sub(200, &[7; 300]), endpoint_v4([10, 0, 0, 1])]),
                vec![vec![SubTlvValue::Raw, v4([10, 0, 0, 1])]],
            ),
            (
                "unknown tunnel type",
                tlv(
                    8,
                    &[endpoint_v4([10, 0, 0, 1]), sub(sub_tlv_code::DS, &[1])],
                ),
                vec![vec![SubTlvValue::Raw, SubTlvValue::Raw]],
            ),
            (
                "two tunnels",
                [
                    tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1])]),
                    tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 2])]),
                ]
                .concat(),
                vec![vec![v4([10, 0, 0, 1])], vec![v4([10, 0, 0, 2])]],
            ),
        ];
        for (name, bytes, want) in cases {
            let encap = TunnelEncap::from_bytes(&bytes).unwrap();
            assert_eq!(values(&encap), want, "{name}");
            assert_eq!(encap.to_bytes(), bytes, "{name}");
        }
    }

    #[test]
    fn test_truncated() {
        // RFC 9012 Section 13: a TLV must end with its last sub-TLV
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("short TLV header", vec![0, 7, 0]),
            ("TLV overruns attribute", vec![0, 7, 0, 12, 6, 10, 0, 0]),
            (
                "sub-TLV overruns TLV",
                tlv(IP_IN_IP, &[vec![6, 10, 0, 0, 0, 0]]),
            ),
            (
                "sub-TLV header cut",
                tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1]), vec![7]]),
            ),
            ("2-octet length cut", tlv(IP_IN_IP, &[vec![200, 0]])),
            (
                "bytes after a TLV",
                [tlv(IP_IN_IP, &[endpoint_v4([10, 0, 0, 1])]), vec![0]].concat(),
            ),
        ];
        for (name, bytes) in cases {
            assert_eq!(TunnelEncap::from_bytes(&bytes), None, "{name}");
        }
    }

    #[test]
    fn test_validate() {
        let good = endpoint_v4([10, 0, 0, 1]);
        // (name, attribute, tunnels kept, removed)
        let cases: Vec<(&str, Vec<u8>, usize, usize)> = vec![
            (
                "Section 3.1: ipv4 endpoint",
                tlv(IP_IN_IP, slice::from_ref(&good)),
                1,
                0,
            ),
            (
                "Section 3.1: next hop endpoint",
                tlv(IP_IN_IP, &[endpoint(0, &[])]),
                1,
                0,
            ),
            (
                "Section 3.1: ipv4 endpoint of 9 octets",
                tlv(IP_IN_IP, &[endpoint(AFI_IPV4, &[10, 0, 0])]),
                0,
                1,
            ),
            (
                "Section 3.1: ipv6 endpoint of 21 octets",
                tlv(IP_IN_IP, &[endpoint(AFI_IPV6, &[0x26; 15])]),
                0,
                1,
            ),
            (
                "Section 3.1: next hop endpoint with an address",
                tlv(IP_IN_IP, &[endpoint(0, &[10, 0, 0, 1])]),
                0,
                1,
            ),
            (
                "Section 3.1: endpoint shorter than its header",
                tlv(
                    IP_IN_IP,
                    &[sub(sub_tlv_code::EGRESS_ENDPOINT, &[0, 0, 0, 0, 0])],
                ),
                0,
                1,
            ),
            (
                "Section 3.1: martian ipv4 endpoint",
                tlv(IP_IN_IP, &[endpoint_v4([127, 0, 0, 1])]),
                0,
                1,
            ),
            (
                "Section 3.1: martian ipv6 endpoint",
                tlv(
                    IP_IN_IP,
                    &[endpoint(AFI_IPV6, &Ipv6Addr::LOCALHOST.octets())],
                ),
                0,
                1,
            ),
            (
                "Section 3.1: unrecognized address family kept",
                tlv(IP_IN_IP, &[endpoint(25, &[1, 2])]),
                1,
                0,
            ),
            (
                "Section 13: no endpoint",
                tlv(IP_IN_IP, &[sub(sub_tlv_code::DS, &[1])]),
                0,
                1,
            ),
            (
                "Section 13: two endpoints",
                tlv(IP_IN_IP, &[good.clone(), endpoint_v4([10, 0, 0, 2])]),
                0,
                1,
            ),
            ("Section 13: unknown tunnel type kept", tlv(8, &[]), 1, 0),
            (
                "Section 13: bad tunnel removed, good one kept",
                [tlv(IP_IN_IP, &[]), tlv(IP_IN_IP, slice::from_ref(&good))].concat(),
                1,
                1,
            ),
            (
                "Section 13: malformed sub-TLVs kept",
                tlv(
                    IP_IN_IP,
                    &[
                        good.clone(),
                        sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0, 0, 0, 0, 1]),
                        sub(sub_tlv_code::DS, &[1, 2]),
                    ],
                ),
                1,
                0,
            ),
            ("Section 13: no TLV", vec![], 0, 0),
        ];
        for (name, bytes, kept, removed) in cases {
            let mut encap = TunnelEncap::from_bytes(&bytes).unwrap();
            assert_eq!(encap.is_valid(), kept > 0, "{name}");
            assert_eq!(encap.remove_invalid_tunnels(), removed, "{name}");
            assert_eq!(encap.tunnels.len(), kept, "{name}");
        }
    }

    #[test]
    fn test_sub_tlvs_that_dont_count_are_kept() {
        // RFC 9012 Section 13: kept and passed on, but not used
        let cases = vec![
            (
                "Section 3.4.1: MPLS in IP-in-IP",
                sub(sub_tlv_code::PROTOCOL_TYPE, &[0x88, 0x47]),
                SubTlvValue::ProtocolType(0x8847),
            ),
            (
                "Section 3.4.1: reserved 0xFFFF",
                sub(sub_tlv_code::PROTOCOL_TYPE, &[0xff, 0xff]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 3.4.1: protocol of 1 octet",
                sub(sub_tlv_code::PROTOCOL_TYPE, &[0x08]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 3.4.2: not a Color community",
                sub(sub_tlv_code::COLOR, &[0x03, 0x0c, 0, 0, 0, 0, 0, 1]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 3.4.2: Color of 7 octets",
                sub(sub_tlv_code::COLOR, &[0x03, 0x0b, 0, 0, 0, 0, 1]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 3.3.1: DS of 2 octets",
                sub(sub_tlv_code::DS, &[1, 2]),
                SubTlvValue::Malformed,
            ),
            (
                "Section 13: second DS",
                sub(sub_tlv_code::DS, &[9]),
                SubTlvValue::Ds(9),
            ),
        ];
        for (name, extra, value) in cases {
            let bytes = tlv(
                IP_IN_IP,
                &[
                    endpoint_v4([10, 0, 0, 1]),
                    sub(sub_tlv_code::DS, &[46]),
                    extra,
                ],
            );
            let encap = TunnelEncap::from_bytes(&bytes).unwrap();
            assert_eq!(encap.tunnels[0].sub_tlvs()[2].value(), &value, "{name}");
            let view = encap.tunnels[0].ip_in_ip().unwrap();
            assert_eq!(view.ds, Some(46), "{name}");
            assert!(
                view.colors.is_empty() && view.protocols.is_empty(),
                "{name}"
            );
            assert_eq!(encap.to_bytes(), bytes, "{name}");
        }
    }

    #[test]
    fn test_constructors() {
        let v6: Ipv6Addr = "2600::1".parse().unwrap();
        let tunnels = vec![
            Tunnel::new_ip_in_ip(TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
                .with_color(10)
                .with_color(20)
                .with_protocol(ETHERTYPE_IPV4)
                .with_ds(46),
            Tunnel::new_ip_in_ip(TunnelEndpoint::Addr(IpAddr::V6(v6))),
            Tunnel::new_ip_in_ip(TunnelEndpoint::NextHop),
        ];
        let encap = TunnelEncap { tunnels };
        let decoded = TunnelEncap::from_bytes(&encap.to_bytes()).unwrap();
        assert_eq!(decoded, encap);
        assert_eq!(
            encap.tunnels[0].ip_in_ip(),
            Some(IpInIp {
                endpoint: Some(TunnelEndpoint::Addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))),
                colors: vec![10, 20],
                protocols: vec![ETHERTYPE_IPV4],
                ds: Some(46),
            })
        );
        assert_eq!(
            encap.tunnels[1].ip_in_ip().unwrap().endpoint,
            Some(TunnelEndpoint::Addr(IpAddr::V6(v6)))
        );
        let other = TunnelEncap::from_bytes(&tlv(8, &[])).unwrap();
        assert_eq!(other.tunnels[0].ip_in_ip(), None);
    }
}
