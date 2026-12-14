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

use super::bgpls_attr::parse_ls_attr;
use super::bgpls_nlri::{parse_ls_nlri_list, write_ls_nlri_list, RD_LEN};
use super::byte_reader::{exact, ByteReader, Truncated, WrongLength};
use super::msg::MessageFormat;
use super::msg_notification::{BgpError, UpdateMessageError};
use super::msg_update_types::{
    attr_type_code, malformed_attr_action, Aggregator, AsPath, AsPathSegment, AsPathSegmentType,
    AttrType, LargeCommunity, MpReachNlri, MpUnreachNlri, NextHopAddr, Nlri, Origin, PathAttrError,
    PathAttrFlag, PathAttrValue, PathAttribute,
};
use super::multiprotocol::{Afi, AfiSafi, Safi};
use super::tunnel_encap::TunnelEncap;
use super::utils::{is_valid_unicast_ipv4, parse_nlri_list, parse_nlri_v6_list, ParserError};
use crate::bgp::log::warn;
use crate::net::IpNetwork;
use std::collections::HashSet;
use std::net::Ipv4Addr;

pub(super) fn validate_attribute_flags(
    flags: u8,
    attr_type: &AttrType,
    attr_type_code: u8,
    attr_len: u16,
) -> Result<(), ParserError> {
    let expected = attr_type.expected_flags();
    let mask = PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE;

    // Validate Optional and Transitive bits match the attribute type
    if (flags & mask) != expected {
        let mut data = vec![flags, attr_type_code];
        if flags & PathAttrFlag::EXTENDED_LENGTH != 0 {
            data.extend_from_slice(&attr_len.to_be_bytes());
        } else {
            data.push(attr_len as u8);
        }
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::AttributeFlagsError),
            data,
        });
    }

    // Partial bit must be 0 for well-known attributes
    if attr_type.is_well_known() && (flags & PathAttrFlag::PARTIAL != 0) {
        let mut data = vec![flags, attr_type_code];
        if flags & PathAttrFlag::EXTENDED_LENGTH != 0 {
            data.extend_from_slice(&attr_len.to_be_bytes());
        } else {
            data.push(attr_len as u8);
        }
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::AttributeFlagsError),
            data,
        });
    }

    Ok(())
}

pub(super) fn validate_attribute_length(
    attr_type: &AttrType,
    attr_len: u16,
    attr_bytes: &[u8],
    use_4byte_asn: bool,
) -> Result<(), ParserError> {
    let valid = match attr_type {
        AttrType::Origin => attr_len == 1,
        AttrType::NextHop => attr_len == 4, // Only IPv4 per RFC 4271
        AttrType::MultiExtiDisc => attr_len == 4,
        AttrType::LocalPref => attr_len == 4,
        AttrType::AtomicAggregate => attr_len == 0,
        // RFC 7606 Section 7.7: 6 bytes without 4-byte ASN, 8 bytes with
        AttrType::Aggregator if use_4byte_asn => attr_len == 8,
        AttrType::Aggregator => attr_len == 6,
        AttrType::AsPath => true, // Variable length
        AttrType::Communities => attr_len > 0 && attr_len.is_multiple_of(4), // RFC 7606 Section 7.8
        // RFC 4456: ORIGINATOR_ID is 4 bytes (IPv4 address)
        AttrType::OriginatorId => attr_len == 4,
        // RFC 7606 Section 7.10: non-zero multiple of 4
        AttrType::ClusterList => attr_len > 0 && attr_len.is_multiple_of(4),
        AttrType::MpReachNlri => true,   // Variable length
        AttrType::MpUnreachNlri => true, // Variable length
        AttrType::ExtendedCommunities => attr_len > 0 && attr_len.is_multiple_of(8), // RFC 7606 Section 7.14
        AttrType::As4Path => true,       // Variable length (RFC 6793)
        AttrType::As4Aggregator => true, // Variable length - validation in parser (RFC 6793)
        AttrType::LinkState => true,     // Variable length (RFC 9552)
        AttrType::TunnelEncap => true,   // Validated when decoded (RFC 9012 Section 13)
        AttrType::LargeCommunities => attr_len > 0 && attr_len.is_multiple_of(12), // Non-zero multiple of 12
    };

    if !valid {
        // RFC 4271 Section 6.3: for recognized optional attributes, use OptionalAttributeError
        let error = if attr_type.is_optional() {
            UpdateMessageError::OptionalAttributeError
        } else {
            UpdateMessageError::AttributeLengthError
        };
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(error),
            data: attr_bytes.to_vec(),
        });
    }

    Ok(())
}

/// `has_classic_nlri`: whether the classic NLRI field holds routes.
pub(super) fn validate_well_known_mandatory_attributes(
    path_attributes: &[PathAttribute],
    has_classic_nlri: bool,
) -> bool {
    let has_origin = path_attributes
        .iter()
        .any(|attr| matches!(attr.value, PathAttrValue::Origin(_)));
    let has_as_path = path_attributes
        .iter()
        .any(|attr| matches!(attr.value, PathAttrValue::AsPath(_)));
    let has_next_hop = path_attributes
        .iter()
        .any(|attr| matches!(attr.value, PathAttrValue::NextHop(_)));

    if !has_origin {
        warn!("missing ORIGIN attribute, treat-as-withdraw per RFC 7606");
        return false;
    }

    if !has_as_path {
        warn!("missing AS_PATH attribute, treat-as-withdraw per RFC 7606");
        return false;
    }

    // RFC 4760 Section 3: NEXT_HOP is required when the classic NLRI field
    // is not empty, even if MP_REACH_NLRI is present (RFC 7606 Section 3(d)).
    if !has_next_hop && has_classic_nlri {
        warn!("missing NEXT_HOP attribute, treat-as-withdraw");
        return false;
    }

    true
}

fn validate_nlri_afi(afi: &Afi, nlri_list: &[Nlri]) -> bool {
    for nlri in nlri_list {
        match (afi, &nlri.prefix) {
            (Afi::Ipv4, IpNetwork::V4(_)) | (Afi::Ipv6, IpNetwork::V6(_)) => {}
            _ => return false,
        }
    }
    true
}

/// Format bytes as space-separated hex for RFC 7606 Section 8 logging.
/// Truncates at 256 bytes with a "... (N total)" suffix.
pub(super) fn format_bytes_hex(bytes: &[u8]) -> String {
    const MAX_BYTES: usize = 256;
    if bytes.len() <= MAX_BYTES {
        bytes
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        let truncated: String = bytes
            .iter()
            .take(MAX_BYTES)
            .map(|byte| format!("{:02x}", byte))
            .collect::<Vec<_>>()
            .join(" ");
        format!("{}... ({} total)", truncated, bytes.len())
    }
}

fn optional_attribute_error(attr_bytes: &[u8]) -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
        data: attr_bytes.to_vec(),
    }
}

fn attribute_length_error() -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::AttributeLengthError),
        data: Vec::new(),
    }
}

fn invalid_next_hop() -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::InvalidNextHopAttribute),
        data: Vec::new(),
    }
}

/// Checks the MP_REACH_NLRI next hop length against the AFI/SAFI.
fn validate_mp_next_hop_len(
    afi: &Afi,
    safi: &Safi,
    next_hop_len: usize,
    format: MessageFormat,
) -> Result<(), ParserError> {
    // IPv4=4, IPv6=16 or 32 (global or global+link-local per RFC 2545).
    // IPv4 families may also use an IPv6 next hop if negotiated (RFC 8950 Section 3).
    // BGP-LS uses IPv4 or IPv6 next hop based on session type (RFC 9552 Section 5.5).
    // BGP-LS-VPN (SAFI 72) prepends an 8-byte all-zero RD to the next hop.
    let valid = match (afi, safi) {
        (Afi::Ipv4, _)
            if format
                .extended_next_hop
                .contains(&AfiSafi::new(*afi, *safi)) =>
        {
            next_hop_len == 4 || next_hop_len == 16 || next_hop_len == 32
        }
        (Afi::Ipv4, Safi::Unicast | Safi::Multicast | Safi::MplsLabel) => next_hop_len == 4,
        (Afi::Ipv6, Safi::Unicast | Safi::Multicast | Safi::MplsLabel) => {
            next_hop_len == 16 || next_hop_len == 32
        }
        (Afi::LinkState, Safi::LinkStateVpn) => {
            next_hop_len == RD_LEN + 4 || next_hop_len == RD_LEN + 16
        }
        (Afi::LinkState, Safi::LinkState) => {
            next_hop_len == 4 || next_hop_len == 16 || next_hop_len == 32
        }
        _ => false,
    };
    if !valid {
        return Err(attribute_length_error());
    }
    Ok(())
}

/// Parse an MP_REACH_NLRI next hop. Its length is already validated.
fn parse_mp_next_hop(next_hop: &[u8], afi: Afi) -> Result<NextHopAddr, ParserError> {
    match afi {
        // RFC 8950: IPv6 next hop for IPv4 NLRI. Length was checked against
        // the negotiated capability.
        Afi::Ipv4 if next_hop.len() != 4 => parse_ipv6_next_hop(next_hop),
        Afi::Ipv4 => exact::<4>(next_hop)
            .map(|octets| NextHopAddr::Ipv4(octets.into()))
            .map_err(|_| invalid_next_hop()),
        Afi::Ipv6 => parse_ipv6_next_hop(next_hop),
        // VPN (SAFI 72) prepends 8-byte all-zero RD: skip it to reach the address.
        Afi::LinkState => {
            let addr = match next_hop.len() {
                n if n == RD_LEN + 4 || n == RD_LEN + 16 => next_hop
                    .split_at_checked(RD_LEN)
                    .map_or(next_hop, |(_rd, addr)| addr),
                _ => next_hop,
            };
            match addr.len() {
                4 => exact::<4>(addr)
                    .map(|octets| NextHopAddr::Ipv4(octets.into()))
                    .map_err(|_| invalid_next_hop()),
                _ => parse_ipv6_next_hop(addr),
            }
        }
    }
}

/// Whether an MP_REACH_NLRI next hop can be a host address (RFC 4760
/// Section 3, RFC 4271 Section 6.3). An unspecified IPv6 global address is
/// allowed with a link-local address.
fn valid_mp_next_hop(mp_reach: &MpReachNlri) -> bool {
    // RFC 9552 Section 5.5: BGP-LS next hop has no forwarding semantic.
    if mp_reach.afi == Afi::LinkState {
        return true;
    }
    match mp_reach.next_hop {
        NextHopAddr::Ipv4(addr) => is_valid_unicast_ipv4(u32::from(addr)),
        NextHopAddr::Ipv6(global) => !global.is_unspecified() && !global.is_multicast(),
        NextHopAddr::Ipv6WithLinkLocal(global, link_local) if global.is_unspecified() => {
            link_local.is_unicast_link_local()
        }
        NextHopAddr::Ipv6WithLinkLocal(global, _) => !global.is_multicast(),
    }
}

/// IPv6 next hop: 16-byte global, or 32-byte global + link-local (RFC 2545).
fn parse_ipv6_next_hop(bytes: &[u8]) -> Result<NextHopAddr, ParserError> {
    if bytes.len() == 16 {
        let global = exact::<16>(bytes).map_err(|_| invalid_next_hop())?;
        return Ok(NextHopAddr::Ipv6(global.into()));
    }
    let (global, link_local) = bytes.split_at_checked(16).ok_or_else(invalid_next_hop)?;
    let (Ok(global), Ok(link_local)) = (exact::<16>(global), exact::<16>(link_local)) else {
        return Err(invalid_next_hop());
    };
    Ok(NextHopAddr::Ipv6WithLinkLocal(
        global.into(),
        link_local.into(),
    ))
}

pub(super) fn parse_attr_type(
    attr_bytes: &[u8],
    flags: &PathAttrFlag,
    attr_type_code: u8,
) -> Result<Option<AttrType>, ParserError> {
    match AttrType::try_from(attr_type_code) {
        Ok(attr_type) => Ok(Some(attr_type)),
        Err(_) => {
            // Unrecognized well-known attribute (OPTIONAL=0)
            // RFC 4271 Section 6.3: return error with full attribute data
            if flags.0 & PathAttrFlag::OPTIONAL == 0 {
                Err(ParserError::BgpError {
                    error: BgpError::UpdateMessageError(
                        UpdateMessageError::UnrecognizedWellKnownAttribute,
                    ),
                    data: attr_bytes.to_vec(),
                })
            } else {
                // RFC 4271 Section 6.3: optional attributes (transitive or non-transitive)
                // Return None to signal this should be stored as Unknown variant
                Ok(None)
            }
        }
    }
}

pub(super) fn read_attr_as_path(bytes: &[u8], use_4byte_asn: bool) -> Result<AsPath, ParserError> {
    // Empty AS_PATH is valid (iBGP or locally originated routes)
    if bytes.is_empty() {
        return Ok(AsPath { segments: vec![] });
    }

    // RFC 6793: Use encoding based on negotiated four-octet AS capability
    let asn_size = if use_4byte_asn { 4 } else { 2 };
    try_read_as_path(bytes, asn_size)
}

fn malformed_as_path() -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::MalformedASPath),
        data: Vec::new(),
    }
}

/// AS 0 is malformed in AS_PATH and AS4_PATH (RFC 7607 Section 2).
fn validate_asn(asn: u32) -> Result<(), ParserError> {
    if asn == 0 {
        return Err(malformed_as_path());
    }
    Ok(())
}

fn try_read_as_path(bytes: &[u8], asn_size: usize) -> Result<AsPath, ParserError> {
    let mut reader = ByteReader::new(bytes);
    let mut segments = vec![];

    while !reader.is_empty() {
        let (Ok(segment_type), Ok(segment_len)) = (reader.u8(), reader.u8()) else {
            return Err(malformed_as_path());
        };
        let segment_type = AsPathSegmentType::try_from(segment_type)?;

        // Path segment length cannot be zero
        if segment_len == 0 {
            return Err(malformed_as_path());
        }

        let mut segment = reader
            .take(usize::from(segment_len) * asn_size)
            .map_err(|_| malformed_as_path())?;
        let mut asn_list = Vec::with_capacity(segment_len.into());
        while !segment.is_empty() {
            let asn = match asn_size {
                4 => segment.u32(),
                _ => segment.u16().map(u32::from),
            };
            let asn = asn.map_err(|_| malformed_as_path())?;
            validate_asn(asn)?;
            asn_list.push(asn);
        }

        segments.push(AsPathSegment {
            segment_type,
            asn_list,
        });
    }

    Ok(AsPath { segments })
}

pub(super) fn read_attr_as4_path(bytes: &[u8]) -> Result<AsPath, ParserError> {
    // RFC 6793 §10: AS4_PATH validation
    // - Attribute length must be at least 6 bytes to carry one AS number
    // - Attribute length must be multiple of 2
    if bytes.len() < 6 || !bytes.len().is_multiple_of(2) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::MalformedASPath),
            data: Vec::new(),
        });
    }

    // Parse using the common AS_PATH parser with 4-byte ASNs
    let mut path = try_read_as_path(bytes, 4)?;

    // RFC 6793: AS_CONFED_SEQUENCE and AS_CONFED_SET MUST NOT be carried in AS4_PATH
    // If received, discard these segments
    let original_len = path.segments.len();
    path.segments.retain(|seg| {
        !matches!(
            seg.segment_type,
            AsPathSegmentType::AsConfedSequence | AsPathSegmentType::AsConfedSet
        )
    });

    // Log if we discarded confederation segments
    if path.segments.len() < original_len {
        warn!("discarded AS_CONFED segments from AS4_PATH per RFC 6793");
    }

    Ok(path)
}

/// NEXT_HOP is exactly 4 bytes (RFC 4271 Section 5.1.3).
pub(super) fn read_attr_next_hop(bytes: &[u8]) -> Result<Ipv4Addr, WrongLength> {
    exact::<4>(bytes).map(Ipv4Addr::from)
}

/// AGGREGATOR is exactly 8 bytes with 4-byte ASNs, 6 without (RFC 6793).
pub(super) fn read_attr_aggregator(bytes: &[u8]) -> Result<Aggregator, WrongLength> {
    let (asn, ip_addr) = match bytes.len() {
        8 => {
            let [a0, a1, a2, a3, ip @ ..] = exact::<8>(bytes)?;
            (u32::from_be_bytes([a0, a1, a2, a3]), ip)
        }
        _ => {
            let [a0, a1, ip @ ..] = exact::<6>(bytes)?;
            (u16::from_be_bytes([a0, a1]).into(), ip)
        }
    };
    Ok(Aggregator {
        asn,
        ip_addr: Ipv4Addr::from(ip_addr),
    })
}

pub(super) fn read_attr_as4_aggregator(bytes: &[u8]) -> Result<Aggregator, ParserError> {
    let optional_attribute_error = || ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
        data: Vec::new(),
    };
    if bytes.len() != 8 {
        return Err(optional_attribute_error());
    }

    let aggregator = read_attr_aggregator(bytes).map_err(|_| optional_attribute_error())?;
    // RFC 7607 Section 2
    if aggregator.asn == 0 {
        return Err(optional_attribute_error());
    }
    Ok(aggregator)
}

/// Check if a segment type is a confederation segment
fn is_confed_segment(segment_type: AsPathSegmentType) -> bool {
    matches!(
        segment_type,
        AsPathSegmentType::AsConfedSequence | AsPathSegmentType::AsConfedSet
    )
}

/// Count non-confederation ASNs in an AS path
fn count_non_confed_asns(path: &AsPath) -> usize {
    path.segments
        .iter()
        .filter(|seg| !is_confed_segment(seg.segment_type))
        .map(|seg| seg.asn_list.len())
        .sum()
}

/// Merge AS_PATH and AS4_PATH per RFC 6793 Section 4.2.3
/// This is used when receiving routes from a 2-byte-only speaker that added AS4_PATH
pub fn merge_as_paths(as_path: &AsPath, as4_path: &AsPath) -> AsPath {
    // Count non-confederation ASNs in each path
    let as_path_count = count_non_confed_asns(as_path);
    let as4_path_count = count_non_confed_asns(as4_path);

    // RFC 6793: If AS4_PATH is longer than AS_PATH, discard it (malformed)
    if as4_path_count > as_path_count {
        return as_path.clone();
    }

    // Calculate how many ASNs to prepend from AS_PATH
    let prepend_count = as_path_count - as4_path_count;

    let mut result_segments = Vec::new();
    let mut prepended = 0;

    // RFC 6793: Copy prepend_count ASNs from AS_PATH
    // Include confederation segments only if they are leading or adjacent to prepended segments
    for segment in &as_path.segments {
        if is_confed_segment(segment.segment_type) {
            // Only include confederation segments if we're still prepending
            if prepended < prepend_count {
                result_segments.push(segment.clone());
            } else {
                // Done prepending - stop processing AS_PATH
                break;
            }
        } else if prepended < prepend_count {
            let take_count = (prepend_count - prepended).min(segment.asn_list.len());
            if take_count > 0 {
                result_segments.push(AsPathSegment {
                    segment_type: segment.segment_type,
                    asn_list: segment.asn_list[..take_count].to_vec(),
                });
                prepended += take_count;
            }
        } else {
            // Done prepending - stop processing AS_PATH
            break;
        }
    }

    // Then, append all non-confederation segments from AS4_PATH
    for segment in &as4_path.segments {
        if !is_confed_segment(segment.segment_type) {
            result_segments.push(segment.clone());
        }
    }

    AsPath {
        segments: result_segments,
    }
}

pub(super) fn read_attr_communities(bytes: &[u8]) -> Result<Vec<u32>, ParserError> {
    // Length must be multiple of 4 (each community is 4 octets)
    if !bytes.len().is_multiple_of(4) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
            data: Vec::new(),
        });
    }

    let communities = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| u32::from_be_bytes(*chunk))
        .collect();

    Ok(communities)
}

pub(super) fn read_attr_extended_communities(bytes: &[u8]) -> Result<Vec<u64>, ParserError> {
    // Length must be multiple of 8 (each extended community is 8 octets)
    if !bytes.len().is_multiple_of(8) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
            data: Vec::new(),
        });
    }

    let ext_communities = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|chunk| u64::from_be_bytes(*chunk))
        .collect();

    Ok(ext_communities)
}

pub(super) fn read_attr_large_communities(
    bytes: &[u8],
) -> Result<Vec<LargeCommunity>, ParserError> {
    // Length must be multiple of 12 (each large community is 12 octets)
    if !bytes.len().is_multiple_of(12) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
            data: Vec::new(),
        });
    }

    let large_communities = bytes
        .as_chunks::<12>()
        .0
        .iter()
        .map(|chunk| LargeCommunity::from_bytes(*chunk))
        .collect();

    Ok(large_communities)
}

/// RFC 4456: Read ORIGINATOR_ID attribute (4 bytes = IPv4 address)
pub(super) fn read_attr_originator_id(bytes: &[u8]) -> Result<Ipv4Addr, WrongLength> {
    exact::<4>(bytes).map(Ipv4Addr::from)
}

/// RFC 4456: Read CLUSTER_LIST attribute (N*4 bytes = list of IPv4 addresses)
pub(super) fn read_attr_cluster_list(bytes: &[u8]) -> Vec<Ipv4Addr> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| Ipv4Addr::from(*chunk))
        .collect()
}

pub(super) fn read_attr_mp_reach_nlri(
    bytes: &[u8],
    format: MessageFormat,
) -> Result<MpReachNlri, ParserError> {
    // MP_REACH_NLRI: AFI(2) + SAFI(1) + NextHopLen(1) + NextHop + Reserved(1) + NLRI
    let mut reader = ByteReader::new(bytes);
    let (Ok(afi), Ok(safi), Ok(next_hop_len)) = (reader.u16(), reader.u8(), reader.u8()) else {
        return Err(optional_attribute_error(&[]));
    };
    let afi = Afi::try_from(afi)?;
    let safi = Safi::try_from(safi)?;
    let next_hop_len = usize::from(next_hop_len);

    // Resolve ADD-PATH from the AFI/SAFI declared in this attribute
    let add_path = format.add_path.contains(&AfiSafi::new(afi, safi));

    validate_mp_next_hop_len(&afi, &safi, next_hop_len, format)?;
    let (Ok(next_hop), Ok(_reserved)) = (reader.bytes(next_hop_len), reader.u8()) else {
        return Err(attribute_length_error());
    };
    let next_hop = parse_mp_next_hop(next_hop, afi)?;
    let nlri_bytes = reader.rest();

    let (nlri, ls_nlri) = match afi {
        Afi::Ipv4 => (parse_nlri_list(nlri_bytes, add_path)?, vec![]),
        Afi::Ipv6 => (parse_nlri_v6_list(nlri_bytes, add_path)?, vec![]),
        Afi::LinkState => (vec![], parse_ls_nlri_list(nlri_bytes, safi)?),
    };

    Ok(MpReachNlri {
        afi,
        safi,
        next_hop,
        nlri,
        ls_nlri,
    })
}

pub(super) fn read_attr_mp_unreach_nlri(
    bytes: &[u8],
    format: MessageFormat,
) -> Result<MpUnreachNlri, ParserError> {
    // MP_UNREACH_NLRI: AFI(2) + SAFI(1) + Withdrawn Routes
    let mut reader = ByteReader::new(bytes);
    let (Ok(afi), Ok(safi)) = (reader.u16(), reader.u8()) else {
        return Err(optional_attribute_error(&[]));
    };
    let afi = Afi::try_from(afi)?;
    let safi = Safi::try_from(safi)?;

    // Resolve ADD-PATH from the AFI/SAFI declared in this attribute
    let add_path = format.add_path.contains(&AfiSafi::new(afi, safi));

    let nlri_bytes = reader.rest();
    let (withdrawn_routes, ls_withdrawn) = match afi {
        Afi::Ipv4 => (parse_nlri_list(nlri_bytes, add_path)?, vec![]),
        Afi::Ipv6 => (parse_nlri_v6_list(nlri_bytes, add_path)?, vec![]),
        Afi::LinkState => (vec![], parse_ls_nlri_list(nlri_bytes, safi)?),
    };

    Ok(MpUnreachNlri {
        afi,
        safi,
        withdrawn_routes,
        ls_withdrawn,
    })
}

pub(super) fn write_attr_mp_reach_nlri(mp_reach: &MpReachNlri) -> Vec<u8> {
    let mut bytes = Vec::new();

    // AFI (2 bytes)
    bytes.extend_from_slice(&(mp_reach.afi as u16).to_be_bytes());

    // SAFI (1 byte)
    bytes.push(mp_reach.safi as u8);

    let vpn = mp_reach.safi == Safi::LinkStateVpn;

    // Next hop length and address.
    // RFC 9552 Section 5.5: VPN SAFI prepends 8-byte all-zero RD to next hop.
    match &mp_reach.next_hop {
        NextHopAddr::Ipv4(addr) => {
            if vpn {
                bytes.push((RD_LEN + 4) as u8);
                bytes.extend_from_slice(&[0u8; RD_LEN]);
            } else {
                bytes.push(4);
            }
            bytes.extend_from_slice(&addr.octets());
        }
        NextHopAddr::Ipv6(addr) => {
            if vpn {
                bytes.push((RD_LEN + 16) as u8);
                bytes.extend_from_slice(&[0u8; RD_LEN]);
            } else {
                bytes.push(16);
            }
            bytes.extend_from_slice(&addr.octets());
        }
        NextHopAddr::Ipv6WithLinkLocal(global, link_local) => {
            if vpn {
                bytes.push((RD_LEN + 32) as u8);
                bytes.extend_from_slice(&[0u8; RD_LEN]);
            } else {
                bytes.push(32);
            }
            bytes.extend_from_slice(&global.octets());
            bytes.extend_from_slice(&link_local.octets());
        }
    }

    // Reserved (1 byte)
    bytes.push(0);

    // NLRI - IP prefixes or BGP-LS NLRIs
    if mp_reach.afi == Afi::LinkState {
        bytes.extend_from_slice(&write_ls_nlri_list(&mp_reach.ls_nlri));
    } else {
        bytes.extend_from_slice(&write_nlri_list(&mp_reach.nlri));
    }

    bytes
}

pub(super) fn write_attr_mp_unreach_nlri(mp_unreach: &MpUnreachNlri) -> Vec<u8> {
    let mut bytes = Vec::new();

    // AFI (2 bytes)
    bytes.extend_from_slice(&(mp_unreach.afi as u16).to_be_bytes());

    // SAFI (1 byte)
    bytes.push(mp_unreach.safi as u8);

    if mp_unreach.afi == Afi::LinkState {
        bytes.extend_from_slice(&write_ls_nlri_list(&mp_unreach.ls_withdrawn));
    } else {
        bytes.extend_from_slice(&write_nlri_list(&mp_unreach.withdrawn_routes));
    }

    bytes
}

/// Parse a single path attribute from the byte stream.
///
/// Parse the value of a known attribute type.
///
/// Returns Some(value) on success, None if the attribute is malformed.
fn parse_attr_value(
    attr_type: &AttrType,
    attr_data: &[u8],
    format: MessageFormat,
) -> Option<PathAttrValue> {
    let use_4byte_asn = format.use_4byte_asn;

    let value = match attr_type {
        AttrType::Origin => match attr_data {
            [0] => PathAttrValue::Origin(Origin::IGP),
            [1] => PathAttrValue::Origin(Origin::EGP),
            [2] => PathAttrValue::Origin(Origin::INCOMPLETE),
            value => {
                warn!(
                    "invalid ORIGIN value {:?}, treat-as-withdraw per RFC 7606",
                    value
                );
                return None;
            }
        },
        AttrType::AsPath => match read_attr_as_path(attr_data, use_4byte_asn) {
            Ok(as_path) => PathAttrValue::AsPath(as_path),
            Err(_) => {
                warn!("malformed AS_PATH per RFC 7606");
                return None;
            }
        },
        AttrType::NextHop => match read_attr_next_hop(attr_data) {
            Ok(addr) if is_valid_unicast_ipv4(u32::from(addr)) => {
                PathAttrValue::NextHop(NextHopAddr::Ipv4(addr))
            }
            _ => {
                warn!("invalid NEXT_HOP per RFC 7606");
                return None;
            }
        },
        AttrType::MultiExtiDisc => match exact(attr_data).map(u32::from_be_bytes) {
            Ok(med) => PathAttrValue::MultiExtiDisc(med),
            Err(_) => {
                warn!("malformed MED per RFC 7606");
                return None;
            }
        },
        AttrType::LocalPref => {
            if format.is_ebgp {
                warn!("discarding LOCAL_PREF from eBGP peer");
                return None;
            }
            match exact(attr_data).map(u32::from_be_bytes) {
                Ok(local_pref) => PathAttrValue::LocalPref(local_pref),
                Err(_) => {
                    warn!("malformed LOCAL_PREF per RFC 7606");
                    return None;
                }
            }
        }
        AttrType::AtomicAggregate => PathAttrValue::AtomicAggregate,
        AttrType::Aggregator => match read_attr_aggregator(attr_data) {
            // RFC 7607 Section 2
            Ok(aggregator) if aggregator.asn != 0 => PathAttrValue::Aggregator(aggregator),
            Ok(_) | Err(_) => {
                warn!("malformed AGGREGATOR per RFC 7606");
                return None;
            }
        },
        AttrType::Communities => match read_attr_communities(attr_data) {
            Ok(communities) => PathAttrValue::Communities(communities),
            Err(_) => {
                warn!("malformed COMMUNITIES per RFC 7606");
                return None;
            }
        },
        AttrType::OriginatorId => {
            if format.is_ebgp {
                warn!("discarding ORIGINATOR_ID from eBGP peer");
                return None;
            }
            match read_attr_originator_id(attr_data) {
                Ok(originator_id) => PathAttrValue::OriginatorId(originator_id),
                Err(_) => {
                    warn!("malformed ORIGINATOR_ID per RFC 7606");
                    return None;
                }
            }
        }
        AttrType::ClusterList => {
            if format.is_ebgp {
                warn!("discarding CLUSTER_LIST from eBGP peer");
                return None;
            }
            PathAttrValue::ClusterList(read_attr_cluster_list(attr_data))
        }
        AttrType::MpReachNlri => match read_attr_mp_reach_nlri(attr_data, format) {
            Ok(mp_reach) if validate_nlri_afi(&mp_reach.afi, &mp_reach.nlri) => {
                PathAttrValue::MpReachNlri(mp_reach)
            }
            _ => {
                warn!("malformed MP_REACH_NLRI per RFC 7606");
                return None;
            }
        },
        AttrType::MpUnreachNlri => match read_attr_mp_unreach_nlri(attr_data, format) {
            Ok(mp_unreach) if validate_nlri_afi(&mp_unreach.afi, &mp_unreach.withdrawn_routes) => {
                PathAttrValue::MpUnreachNlri(mp_unreach)
            }
            _ => {
                warn!("malformed MP_UNREACH_NLRI per RFC 7606");
                return None;
            }
        },
        AttrType::ExtendedCommunities => match read_attr_extended_communities(attr_data) {
            Ok(ext_communities) => PathAttrValue::ExtendedCommunities(ext_communities),
            Err(_) => {
                warn!("malformed EXTENDED_COMMUNITIES per RFC 7606");
                return None;
            }
        },
        AttrType::LargeCommunities => match read_attr_large_communities(attr_data) {
            Ok(large_communities) => PathAttrValue::LargeCommunities(large_communities),
            Err(_) => {
                warn!("malformed LARGE_COMMUNITIES per RFC 7606");
                return None;
            }
        },
        AttrType::As4Path => match read_attr_as4_path(attr_data) {
            Ok(as4_path) => PathAttrValue::As4Path(as4_path),
            Err(_) => {
                warn!("malformed AS4_PATH per RFC 6793");
                return None;
            }
        },
        AttrType::As4Aggregator => match read_attr_as4_aggregator(attr_data) {
            Ok(as4_aggregator) => PathAttrValue::As4Aggregator(as4_aggregator),
            Err(_) => {
                warn!("malformed AS4_AGGREGATOR per RFC 6793");
                return None;
            }
        },
        AttrType::TunnelEncap => match TunnelEncap::from_bytes(attr_data) {
            Some(tunnel_encap) => PathAttrValue::TunnelEncap(tunnel_encap),
            None => {
                warn!("malformed Tunnel Encapsulation attribute per RFC 9012 Section 13");
                return None;
            }
        },
        AttrType::LinkState => match parse_ls_attr(attr_data) {
            Some(ls_attr) => PathAttrValue::LsAttr(ls_attr),
            None => {
                warn!("malformed BGP-LS attribute per RFC 9552 Section 8.2");
                return None;
            }
        },
    };

    Some(value)
}

/// Result of parsing a single path attribute per RFC 7606.
#[derive(Debug, PartialEq)]
pub(super) enum PathAttrResult {
    /// Successfully parsed attribute.
    Parsed(PathAttribute),
    /// Malformed attribute with RFC 7606 error action.
    Malformed(PathAttrError),
    /// MP_REACH_NLRI with an invalid next hop. Kept so its NLRI can be
    /// withdrawn.
    InvalidNextHop(PathAttribute),
    /// MP_REACH_NLRI or MP_UNREACH_NLRI for an AFI/SAFI that wasn't
    /// negotiated, discarded. Holds the type code.
    Unnegotiated(u8),
    /// Attribute whose type is in the skip list, discarded unparsed.
    Skipped,
}

impl PathAttrResult {
    #[cfg(test)]
    pub(in crate::bgp::wire) fn unwrap(self) -> PathAttribute {
        match self {
            PathAttrResult::Parsed(attr) => attr,
            other => panic!("expected Parsed, got {:?}", other),
        }
    }
}

/// The AFI/SAFI of an MP_REACH_NLRI or MP_UNREACH_NLRI attribute if it is
/// known but not negotiated. Unknown codes are left to the attribute parser.
fn unnegotiated_mp_afi_safi(
    attr_type: &AttrType,
    attr_data: &[u8],
    format: MessageFormat,
) -> Option<AfiSafi> {
    if !matches!(attr_type, AttrType::MpReachNlri | AttrType::MpUnreachNlri) {
        return None;
    }
    let mut reader = ByteReader::new(attr_data);
    let afi = Afi::try_from(reader.u16().ok()?).ok()?;
    let safi = Safi::try_from(reader.u8().ok()?).ok()?;
    let afi_safi = AfiSafi::new(afi, safi);
    (!format.afi_safis.contains(&afi_safi)).then_some(afi_safi)
}

/// Read an attribute header: flags, type code and length (1 or 2 bytes,
/// RFC 4271 Section 4.3).
fn read_attr_header(reader: &mut ByteReader) -> Result<(PathAttrFlag, u8, u16), Truncated> {
    let flags = PathAttrFlag(reader.u8()?);
    let type_code = reader.u8()?;
    let len = match flags.extended_len() {
        true => reader.u16()?,
        false => reader.u8()?.into(),
    };
    Ok((flags, type_code, len))
}

/// Returns `(result, bytes_consumed)`. Attributes whose type is in
/// `skip_attrs` are skipped without being parsed.
///
/// Only returns Err for session-reset-level errors (unrecognized well-known
/// attributes, or malformed MP_REACH_NLRI per RFC 7606 Section 7.11).
pub(super) fn read_path_attribute(
    bytes: &[u8],
    format: MessageFormat,
    skip_attrs: &[u8],
) -> Result<(PathAttrResult, u16), ParserError> {
    let mut reader = ByteReader::new(bytes);

    // RFC 7606 Section 4: remaining bytes must fit the attribute header
    let Ok((attribute_flag, attr_type_code, attr_len)) = read_attr_header(&mut reader) else {
        warn!(
            remaining = bytes.len(),
            attr_hex = %format_bytes_hex(bytes),
            "truncated attribute header, treat-as-withdraw per RFC 7606 Section 4"
        );
        return Ok((
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw),
            bytes.len() as u16,
        ));
    };
    let header_len = attribute_flag.header_len();
    let total_offset = header_len + usize::from(attr_len);

    // RFC 7606 Section 4: attribute length exceeds remaining buffer
    let Ok(attr_data) = reader.bytes(attr_len.into()) else {
        warn!(
            attr_type_code,
            claimed = total_offset,
            available = bytes.len(),
            attr_hex = %format_bytes_hex(bytes),
            "attribute length overrun, treat-as-withdraw per RFC 7606 Section 4"
        );
        return Ok((
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw),
            bytes.len() as u16,
        ));
    };
    // Header and value, for NOTIFICATION data and logs
    let attr_bytes = bytes.get(..total_offset).unwrap_or(bytes);

    if skip_attrs.contains(&attr_type_code) {
        return Ok((PathAttrResult::Skipped, total_offset as u16));
    }

    // Unrecognized well-known attribute -> always session reset
    let known_type = parse_attr_type(attr_bytes, &attribute_flag, attr_type_code)?;

    let attr_val = match known_type {
        Some(attr_type) => {
            // RFC 7606 Section 3(c): flag errors SHOULD use treat-as-withdraw,
            // except ATOMIC_AGGREGATE/AGGREGATOR which use attribute-discard per Section 3(f).
            if let Err(err) =
                validate_attribute_flags(attribute_flag.0, &attr_type, attr_type_code, attr_len)
            {
                warn!(
                    type_code = attr_type_code,
                    attr_hex = %format_bytes_hex(attr_bytes),
                    "attribute flag error per RFC 7606 Section 3(c)"
                );
                if attr_type_code == attr_type_code::MP_REACH_NLRI {
                    return Err(err);
                }
                let action = match attr_type_code {
                    attr_type_code::ATOMIC_AGGREGATE | attr_type_code::AGGREGATOR => {
                        PathAttrError::Discard
                    }
                    _ => PathAttrError::TreatAsWithdraw,
                };
                return Ok((PathAttrResult::Malformed(action), total_offset as u16));
            }

            // Length errors use per-attribute actions from malformed_attr_action()
            if let Err(err) =
                validate_attribute_length(&attr_type, attr_len, attr_bytes, format.use_4byte_asn)
            {
                warn!(
                    type_code = attr_type_code,
                    attr_hex = %format_bytes_hex(attr_bytes),
                    "malformed attribute length per RFC 7606"
                );
                if attr_type_code == attr_type_code::MP_REACH_NLRI {
                    return Err(err);
                }
                let malformed_result = PathAttrResult::Malformed(malformed_attr_action(
                    attr_type_code,
                    format.is_ebgp,
                ));
                return Ok((malformed_result, total_offset as u16));
            }

            if let Some(afi_safi) = unnegotiated_mp_afi_safi(&attr_type, attr_data, format) {
                warn!(type_code = attr_type_code, afi = ?afi_safi.afi, safi = ?afi_safi.safi,
                      "discarding MP attribute for AFI/SAFI not negotiated per RFC 4760 Section 6");
                return Ok((
                    PathAttrResult::Unnegotiated(attr_type_code),
                    total_offset as u16,
                ));
            }

            match parse_attr_value(&attr_type, attr_data, format) {
                Some(value) => value,
                None => {
                    // RFC 7606 Section 7.11: MP_REACH_NLRI -> session reset
                    if attr_type_code == attr_type_code::MP_REACH_NLRI {
                        return Err(optional_attribute_error(attr_bytes));
                    }
                    let malformed_result = PathAttrResult::Malformed(malformed_attr_action(
                        attr_type_code,
                        format.is_ebgp,
                    ));
                    return Ok((malformed_result, total_offset as u16));
                }
            }
        }
        None => {
            // Unknown optional attribute
            // RFC 4271 Section 6.3: set PARTIAL bit for transitive, store raw data
            let data = attr_data.to_vec();

            let mut flags = attribute_flag.0;
            if flags & PathAttrFlag::TRANSITIVE != 0 {
                flags |= PathAttrFlag::PARTIAL;
            }

            PathAttrValue::Unknown {
                type_code: attr_type_code,
                flags,
                data,
            }
        }
    };

    // Update PathAttribute flags if PARTIAL bit was set for unknown transitive
    let final_flags = match &attr_val {
        PathAttrValue::Unknown { flags, .. } => PathAttrFlag(*flags),
        _ => attribute_flag,
    };

    let attribute = PathAttribute {
        flags: final_flags,
        value: attr_val,
    };

    if let PathAttrValue::MpReachNlri(mp_reach) = &attribute.value {
        if !valid_mp_next_hop(mp_reach) {
            warn!(next_hop = ?mp_reach.next_hop, "invalid MP_REACH_NLRI next hop, treat-as-withdraw");
            return Ok((
                PathAttrResult::InvalidNextHop(attribute),
                total_offset as u16,
            ));
        }
    }

    Ok((PathAttrResult::Parsed(attribute), total_offset as u16))
}

/// Record an attribute's type code. Returns false for a duplicate, which is
/// discarded (RFC 7606 Section 3(g)), and Err for a duplicate MP attribute.
fn first_of_type(seen_type_codes: &mut HashSet<u8>, type_code: u8) -> Result<bool, ParserError> {
    if seen_type_codes.insert(type_code) {
        return Ok(true);
    }
    if matches!(
        type_code,
        attr_type_code::MP_REACH_NLRI | attr_type_code::MP_UNREACH_NLRI
    ) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::MalformedAttributeList),
            data: Vec::new(),
        });
    }
    warn!(type_code, "discarded duplicate attribute per RFC 7606");
    Ok(false)
}

/// Parse all path attributes from the byte stream.
///
/// Returns `(attributes, treat_as_withdraw)`. The flag is set if any
/// per-attribute error escalated to treat-as-withdraw.
///
/// Only returns Err for session-reset-level errors.
pub(super) fn read_path_attributes(
    bytes: &[u8],
    format: MessageFormat,
    skip_attrs: &[u8],
) -> Result<(Vec<PathAttribute>, bool), ParserError> {
    let mut reader = ByteReader::new(bytes);
    let mut path_attributes: Vec<PathAttribute> = Vec::new();
    let mut seen_type_codes: HashSet<u8> = HashSet::new();
    let mut treat_as_withdraw = false;

    while !reader.is_empty() {
        let (result, consumed) = read_path_attribute(reader.rest(), format, skip_attrs)?;
        // read_path_attribute consumes at least one byte and never more than it got
        if consumed == 0 || reader.bytes(consumed.into()).is_err() {
            break;
        }

        match result {
            PathAttrResult::Parsed(attribute) => {
                if first_of_type(&mut seen_type_codes, attribute.type_code())? {
                    path_attributes.push(attribute);
                }
            }
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw) => {
                treat_as_withdraw = true;
            }
            PathAttrResult::InvalidNextHop(attribute) => {
                if first_of_type(&mut seen_type_codes, attribute.type_code())? {
                    path_attributes.push(attribute);
                }
                treat_as_withdraw = true;
            }
            PathAttrResult::Malformed(PathAttrError::Discard) | PathAttrResult::Skipped => {}
            PathAttrResult::Unnegotiated(type_code) => {
                first_of_type(&mut seen_type_codes, type_code)?;
            }
        }
    }

    Ok((path_attributes, treat_as_withdraw))
}

/// Encode NLRI entries to wire format. Each entry's optional path_id (RFC 7911)
/// is prepended when present.
pub(super) fn write_nlri_list(nlri_list: &[Nlri]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for nlri in nlri_list {
        if let Some(pid) = nlri.path_id {
            bytes.extend_from_slice(&pid.to_be_bytes());
        }
        match &nlri.prefix {
            IpNetwork::V4(net) => {
                bytes.push(net.prefix_length);
                let octets = net.addr.octets();
                let num_octets = net.prefix_length.div_ceil(8) as usize;
                bytes.extend_from_slice(&octets[..num_octets]);
            }
            IpNetwork::V6(net) => {
                bytes.push(net.prefix_length);
                let octets = net.addr.octets();
                let num_octets = net.prefix_length.div_ceil(8) as usize;
                bytes.extend_from_slice(&octets[..num_octets]);
            }
        }
    }
    bytes
}

fn encode_asn(asn: u32, use_4byte_asn: bool) -> Vec<u8> {
    if use_4byte_asn {
        asn.to_be_bytes().to_vec()
    } else {
        (asn as u16).to_be_bytes().to_vec()
    }
}

/// Max ASNs in one AS_PATH segment: the length field is 1 octet (RFC 4271
/// Section 4.3). Longer segments are split on encode (RFC 4271 Section 5.1.2).
const MAX_AS_PATH_SEGMENT_LEN: usize = 255;

pub(super) fn write_path_attribute(attr: &PathAttribute, use_4byte_asn: bool) -> Vec<u8> {
    let mut bytes = Vec::new();

    // Serialize attribute value first to determine length
    let attr_value_bytes = match &attr.value {
        PathAttrValue::Origin(origin) => {
            vec![*origin as u8]
        }
        PathAttrValue::AsPath(as_path) => {
            let mut path_bytes = Vec::new();
            for segment in &as_path.segments {
                for chunk in segment.asn_list.chunks(MAX_AS_PATH_SEGMENT_LEN) {
                    path_bytes.push(segment.segment_type as u8);
                    path_bytes.push(chunk.len() as u8);
                    for asn in chunk {
                        path_bytes.extend_from_slice(&encode_asn(*asn, use_4byte_asn));
                    }
                }
            }
            path_bytes
        }
        PathAttrValue::NextHop(next_hop) => match next_hop {
            NextHopAddr::Ipv4(addr) => addr.octets().to_vec(),
            NextHopAddr::Ipv6(addr) => addr.octets().to_vec(),
            NextHopAddr::Ipv6WithLinkLocal(_, _) => {
                // NEXT_HOP attr is IPv4-only (RFC 4271). IPv6 uses MP_REACH_NLRI.
                // This is a logic bug if reached — skip rather than send a malformed attribute.
                warn!("attempted to write Ipv6WithLinkLocal as NEXT_HOP attribute, skipping");
                return vec![];
            }
        },
        PathAttrValue::MultiExtiDisc(value) => value.to_be_bytes().to_vec(),
        PathAttrValue::LocalPref(value) => value.to_be_bytes().to_vec(),
        PathAttrValue::AtomicAggregate => vec![],
        PathAttrValue::Aggregator(agg) => {
            let mut agg_bytes = encode_asn(agg.asn, use_4byte_asn);
            agg_bytes.extend_from_slice(&agg.ip_addr.octets());
            agg_bytes
        }
        PathAttrValue::Communities(communities) => {
            let mut comm_bytes = Vec::new();
            for &community in communities {
                comm_bytes.extend_from_slice(&community.to_be_bytes());
            }
            comm_bytes
        }
        PathAttrValue::OriginatorId(originator_id) => originator_id.octets().to_vec(),
        PathAttrValue::ClusterList(cluster_list) => {
            let mut cluster_bytes = Vec::new();
            for &cluster_id in cluster_list {
                cluster_bytes.extend_from_slice(&cluster_id.octets());
            }
            cluster_bytes
        }
        PathAttrValue::MpReachNlri(mp_reach) => write_attr_mp_reach_nlri(mp_reach),
        PathAttrValue::MpUnreachNlri(mp_unreach) => write_attr_mp_unreach_nlri(mp_unreach),
        PathAttrValue::ExtendedCommunities(ext_communities) => {
            let mut ext_comm_bytes = Vec::new();
            for &ext_comm in ext_communities {
                ext_comm_bytes.extend_from_slice(&ext_comm.to_be_bytes());
            }
            ext_comm_bytes
        }
        PathAttrValue::LargeCommunities(large_communities) => {
            let mut large_comm_bytes = Vec::new();
            for lc in large_communities {
                large_comm_bytes.extend_from_slice(&lc.to_bytes());
            }
            large_comm_bytes
        }
        PathAttrValue::As4Path(as_path) => {
            // RFC 6793: AS4_PATH always uses 4-byte ASN encoding
            let mut path_bytes = Vec::new();
            for segment in &as_path.segments {
                for chunk in segment.asn_list.chunks(MAX_AS_PATH_SEGMENT_LEN) {
                    path_bytes.push(segment.segment_type as u8);
                    path_bytes.push(chunk.len() as u8);
                    for asn in chunk {
                        path_bytes.extend_from_slice(&asn.to_be_bytes());
                    }
                }
            }
            path_bytes
        }
        PathAttrValue::As4Aggregator(agg) => {
            // RFC 6793: AS4_AGGREGATOR always uses 4-byte ASN encoding
            let mut agg_bytes = Vec::new();
            let asn_4byte = agg.asn.to_be_bytes();
            agg_bytes.extend_from_slice(&asn_4byte);
            agg_bytes.extend_from_slice(&agg.ip_addr.octets());
            agg_bytes
        }
        PathAttrValue::LsAttr(ls_attr) => ls_attr.raw.clone(),
        PathAttrValue::TunnelEncap(tunnel_encap) => tunnel_encap.to_bytes(),
        PathAttrValue::Unknown { data, .. } => data.clone(),
    };

    // Set EXTENDED_LENGTH when the value exceeds 255 bytes (Unknown keeps its own flags).
    let base_flags = match &attr.value {
        PathAttrValue::Unknown { flags, .. } => *flags,
        _ => attr.flags.0,
    };
    let extended_len =
        attr_value_bytes.len() > 255 || base_flags & PathAttrFlag::EXTENDED_LENGTH != 0;
    let flags = if extended_len {
        base_flags | PathAttrFlag::EXTENDED_LENGTH
    } else {
        base_flags
    };
    bytes.push(flags);

    // Write attribute type (Unknown stores its own type)
    let attr_type = match &attr.value {
        PathAttrValue::Origin(_) => AttrType::Origin as u8,
        PathAttrValue::AsPath(_) => AttrType::AsPath as u8,
        PathAttrValue::NextHop(_) => AttrType::NextHop as u8,
        PathAttrValue::MultiExtiDisc(_) => AttrType::MultiExtiDisc as u8,
        PathAttrValue::LocalPref(_) => AttrType::LocalPref as u8,
        PathAttrValue::AtomicAggregate => AttrType::AtomicAggregate as u8,
        PathAttrValue::Aggregator(_) => AttrType::Aggregator as u8,
        PathAttrValue::Communities(_) => AttrType::Communities as u8,
        PathAttrValue::OriginatorId(_) => AttrType::OriginatorId as u8,
        PathAttrValue::ClusterList(_) => AttrType::ClusterList as u8,
        PathAttrValue::MpReachNlri(_) => AttrType::MpReachNlri as u8,
        PathAttrValue::MpUnreachNlri(_) => AttrType::MpUnreachNlri as u8,
        PathAttrValue::ExtendedCommunities(_) => AttrType::ExtendedCommunities as u8,
        PathAttrValue::As4Path(_) => AttrType::As4Path as u8,
        PathAttrValue::As4Aggregator(_) => AttrType::As4Aggregator as u8,
        PathAttrValue::LargeCommunities(_) => AttrType::LargeCommunities as u8,
        PathAttrValue::LsAttr(_) => AttrType::LinkState as u8,
        PathAttrValue::TunnelEncap(_) => AttrType::TunnelEncap as u8,
        PathAttrValue::Unknown { type_code, .. } => *type_code,
    };
    bytes.push(attr_type);

    // Write length
    let attr_len = attr_value_bytes.len();
    if extended_len {
        bytes.extend_from_slice(&(attr_len as u16).to_be_bytes());
    } else {
        bytes.push(attr_len as u8);
    }

    // Write attribute value
    bytes.extend_from_slice(&attr_value_bytes);

    bytes
}

pub(super) fn write_path_attributes(
    path_attributes: &[PathAttribute],
    use_4byte_asn: bool,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    for attr in path_attributes {
        bytes.extend_from_slice(&write_path_attribute(attr, use_4byte_asn));
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::bgpls::LsTlv;
    use crate::bgp::wire::bgpls_attr::{
        build_ls_attr, LinkAttrTlv, LsAttr, LsAttrTlv, NodeAttrTlv,
    };
    use crate::bgp::wire::bgpls_nlri::{
        build_ls_nlri, LsDescriptors, LsNlriType, LsProtocolId, NodeDescriptor,
    };
    use crate::bgp::wire::msg::AfiSafiMask;
    use crate::bgp::wire::msg_notification::{BgpError, UpdateMessageError};
    use crate::bgp::wire::msg_update_types::AttrType;
    use crate::bgp::wire::{
        nlri_v4, ADDPATH_FORMAT, DEFAULT_FORMAT, PATH_ATTR_COMMUNITIES_TWO,
        PATH_ATTR_EXTENDED_COMMUNITIES_TWO,
    };
    use crate::net::Ipv6Net;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // Sample MP_REACH_NLRI for IPv4 (192.168.1.1, NLRI=10.0.0.0/8)
    const MP_REACH_IPV4_SAMPLE: &[u8] = &[
        0x00, 0x01, // AFI = IPv4 (1)
        0x01, // SAFI = 1 (unicast)
        0x04, // Next hop length = 4
        0xc0, 0xa8, 0x01, 0x01, // Next hop 192.168.1.1
        0x00, // Reserved
        0x08, 0x0a, // NLRI: 10.0.0.0/8
    ];

    const PATH_ATTR_ORIGIN_EGP: &[u8] =
        &[PathAttrFlag::TRANSITIVE, AttrType::Origin as u8, 0x01, 1];

    #[test]
    fn test_read_path_attribute_origin() {
        let (result, offset) =
            read_path_attribute(PATH_ATTR_ORIGIN_EGP, DEFAULT_FORMAT, &[]).unwrap();
        let attribute = result.unwrap();

        assert_eq!(
            attribute,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Origin(Origin::try_from(1).unwrap()),
            }
        );
        assert_eq!(offset, 4);
    }

    #[test]
    fn test_read_path_attribute_origin_invalid_value() {
        let input: &[u8] = &[PathAttrFlag::TRANSITIVE, AttrType::Origin as u8, 0x01, 0x03];

        // RFC 7606: invalid ORIGIN value -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 4);
    }

    #[test]
    fn test_read_path_attribute_communities() {
        let (result, offset) =
            read_path_attribute(PATH_ATTR_COMMUNITIES_TWO, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();

        assert_eq!(
            attr,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Communities(vec![0x00010064, 0xFFFFFF01]),
            }
        );
        assert_eq!(offset, 11);
    }

    #[test]
    fn test_write_path_attribute_communities() {
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::Communities(vec![0x00010064, 0xFFFFFF01]),
        };

        let bytes = write_path_attribute(&attr, false);
        assert_eq!(bytes, PATH_ATTR_COMMUNITIES_TWO);
    }

    #[test]
    fn test_communities_roundtrip() {
        let original_communities = vec![0x00010064, 0xFFFFFF01, 0xFFFFFF02];
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::Communities(original_communities.clone()),
        };

        let bytes = write_path_attribute(&attr, false);
        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        let parsed_attr = result.unwrap();

        if let PathAttrValue::Communities(communities) = parsed_attr.value {
            assert_eq!(communities, original_communities);
        } else {
            panic!("Expected Communities attribute after roundtrip");
        }
    }

    const PATH_ATTR_COMMUNITIES_EMPTY: &[u8] = &[
        PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
        AttrType::Communities as u8,
        0x00, // Length: 0
    ];

    const PATH_ATTR_COMMUNITIES_WELL_KNOWN: &[u8] = &[
        PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
        AttrType::Communities as u8,
        0x0c, // Length: 12 bytes (3 communities)
        0xFF,
        0xFF,
        0xFF,
        0x01, // NO_EXPORT
        0xFF,
        0xFF,
        0xFF,
        0x02, // NO_ADVERTISE
        0xFF,
        0xFF,
        0xFF,
        0x03, // NO_EXPORT_SUBCONFED
    ];

    #[test]
    fn test_read_path_attribute_communities_empty() {
        // RFC 7606 Section 7.8: length must be non-zero multiple of 4
        let (result, offset) =
            read_path_attribute(PATH_ATTR_COMMUNITIES_EMPTY, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 3);
    }

    #[test]
    fn test_read_path_attribute_communities_well_known() {
        let (result, _) =
            read_path_attribute(PATH_ATTR_COMMUNITIES_WELL_KNOWN, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();

        if let PathAttrValue::Communities(communities) = attr.value {
            assert_eq!(communities.len(), 3);
            assert_eq!(communities[0], 0xFFFFFF01); // NO_EXPORT
            assert_eq!(communities[1], 0xFFFFFF02); // NO_ADVERTISE
            assert_eq!(communities[2], 0xFFFFFF03); // NO_EXPORT_SUBCONFED
        } else {
            panic!("Expected Communities attribute");
        }
    }

    #[test]
    fn test_read_path_attribute_communities_invalid_length() {
        // Length not multiple of 4
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::Communities as u8,
            0x03, // Invalid length: 3 bytes (not multiple of 4)
            0x00,
            0x01,
            0x00,
        ];

        // RFC 7606: COMMUNITIES length error -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 6);
    }

    #[test]
    fn test_write_path_attribute_communities_empty() {
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::Communities(vec![]),
        };

        let bytes = write_path_attribute(&attr, false);
        assert_eq!(bytes, PATH_ATTR_COMMUNITIES_EMPTY);
    }

    #[test]
    fn test_write_path_attribute_extended_communities() {
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::ExtendedCommunities(vec![
                0x0002FDE800000064, // rt:65000:100
                0x0102C0A801010064, // rt:192.168.1.1:100
            ]),
        };

        let bytes = write_path_attribute(&attr, false);
        assert_eq!(bytes, PATH_ATTR_EXTENDED_COMMUNITIES_TWO);
    }

    #[test]
    fn test_extended_communities_roundtrip() {
        use crate::bgp::wire::msg_update_types::{
            from_ipv4, from_two_octet_as, SUBTYPE_ROUTE_TARGET,
        };

        let original_ext_communities = vec![
            from_two_octet_as(SUBTYPE_ROUTE_TARGET, 65000, 100),
            from_ipv4(
                SUBTYPE_ROUTE_TARGET,
                u32::from(Ipv4Addr::new(192, 168, 1, 1)),
                100,
            ),
        ];
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::ExtendedCommunities(original_ext_communities.clone()),
        };

        let bytes = write_path_attribute(&attr, false);
        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        let parsed_attr = result.unwrap();

        if let PathAttrValue::ExtendedCommunities(ext_communities) = parsed_attr.value {
            assert_eq!(ext_communities, original_ext_communities);
        } else {
            panic!("Expected ExtendedCommunities attribute after roundtrip");
        }
    }

    // AS_PATH attribute tests
    const PATH_ATTR_AS_PATH: &[u8] = &[
        PathAttrFlag::TRANSITIVE,
        AttrType::AsPath as u8,
        0x0a, // 1 + 1 + 2*4 = 10 bytes (4-byte ASN)
        AsPathSegmentType::AsSet as u8,
        0x02,
        0x00,
        0x00,
        0x00,
        0x10, // ASN 16
        0x00,
        0x00,
        0x01,
        0x12, // ASN 274
    ];

    #[test]
    fn test_read_path_attribute_as_path() {
        let (result, offset) = read_path_attribute(PATH_ATTR_AS_PATH, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        let segments = vec![AsPathSegment {
            segment_type: AsPathSegmentType::AsSet,
            asn_list: vec![16, 274],
        }];

        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath { segments }),
            }
        );
        assert_eq!(offset, 13);
    }

    #[test]
    fn test_write_as_path_splits_segments_over_255() {
        let sequence = |asn_list: Vec<u32>| AsPathSegment {
            segment_type: AsPathSegmentType::AsSequence,
            asn_list,
        };
        let segment = sequence((1..=256).collect());
        // 255 ASNs fit one segment, the 256th starts a second
        let expected = vec![sequence((1..=255).collect()), sequence(vec![256])];
        let attrs = [
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath {
                    segments: vec![segment.clone()],
                }),
            },
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::As4Path(AsPath {
                    segments: vec![segment],
                }),
            },
        ];

        for attr in &attrs {
            let bytes = write_path_attribute(attr, true);
            let (parsed, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
            let segments = match parsed.unwrap().value {
                PathAttrValue::AsPath(p) | PathAttrValue::As4Path(p) => p.segments,
                other => panic!("unexpected attribute {:?}", other),
            };
            assert_eq!(segments, expected);
        }
    }

    #[test]
    fn test_read_path_attribute_as_path_truncated_header() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AsPath as u8,
            0x01,
            AsPathSegmentType::AsSet as u8,
        ];

        // RFC 7606: malformed AS_PATH -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 4);
    }

    #[test]
    fn test_read_path_attribute_as_path_truncated_asn_data() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AsPath as u8,
            0x04,
            AsPathSegmentType::AsSequence as u8,
            0x02,
            0x00,
            0x10,
        ];

        // RFC 7606: malformed AS_PATH -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_read_path_attribute_as_path_empty() {
        let input: &[u8] = &[PathAttrFlag::TRANSITIVE, AttrType::AsPath as u8, 0x00];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath { segments: vec![] }),
            }
        );
        assert_eq!(offset, 3);
    }

    #[test]
    fn test_read_path_attribute_as_path_multiple_segments() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AsPath as u8,
            0x10, // 10 + 6 = 16 bytes (4-byte ASN)
            AsPathSegmentType::AsSequence as u8,
            0x02,
            0x00,
            0x00,
            0x00,
            0x0a, // ASN 10
            0x00,
            0x00,
            0x00,
            0x14, // ASN 20
            AsPathSegmentType::AsSet as u8,
            0x01,
            0x00,
            0x00,
            0x00,
            0x1e, // ASN 30
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AsPath(AsPath {
                    segments: vec![
                        AsPathSegment {
                            segment_type: AsPathSegmentType::AsSequence,
                            asn_list: vec![10, 20],
                        },
                        AsPathSegment {
                            segment_type: AsPathSegmentType::AsSet,
                            asn_list: vec![30],
                        }
                    ]
                }),
            }
        );
        assert_eq!(offset, 19);
    }

    // NEXT_HOP attribute tests
    const PATH_ATTR_NEXT_HOP_IPV4: &[u8] = &[
        PathAttrFlag::TRANSITIVE,
        AttrType::NextHop as u8,
        0x04,
        0xc8,
        0xc9,
        0xca,
        0xcb,
    ];

    #[test]
    fn test_read_path_attribute_next_hop_ipv4() {
        let (result, offset) =
            read_path_attribute(PATH_ATTR_NEXT_HOP_IPV4, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::NextHop(NextHopAddr::Ipv4(Ipv4Addr::new(200, 201, 202, 203))),
            }
        );
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_read_path_attribute_next_hop_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::NextHop as u8,
            0x05,
            0x0a,
            0x0b,
            0x0c,
            0x0d,
            0x0e,
        ];

        // RFC 7606: NEXT_HOP length error -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 8);
    }

    #[test]
    fn test_read_path_attribute_next_hop_invalid_addr() {
        let test_cases = vec![
            ("0.0.0.0", [0x00, 0x00, 0x00, 0x00]),
            ("255.255.255.255", [0xff, 0xff, 0xff, 0xff]),
            ("224.0.0.1", [0xe0, 0x00, 0x00, 0x01]),
            ("239.255.255.255", [0xef, 0xff, 0xff, 0xff]),
        ];

        for (name, ip_bytes) in test_cases {
            let input: Vec<u8> = vec![
                PathAttrFlag::TRANSITIVE,
                AttrType::NextHop as u8,
                0x04,
                ip_bytes[0],
                ip_bytes[1],
                ip_bytes[2],
                ip_bytes[3],
            ];

            // RFC 7606: invalid NEXT_HOP address -> treat-as-withdraw
            let (result, offset) = read_path_attribute(&input, DEFAULT_FORMAT, &[]).unwrap();
            assert!(
                matches!(
                    result,
                    PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
                ),
                "Failed for {}",
                name
            );
            assert_eq!(offset, 7, "Failed for {}", name);
        }
    }

    // MED attribute tests
    #[test]
    fn test_read_path_attribute_multi_exit_disc() {
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL,
            AttrType::MultiExtiDisc as u8,
            0x04,
            0x00,
            0x01,
            0x00,
            0x01,
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL),
                value: PathAttrValue::MultiExtiDisc(65537),
            }
        );
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_read_path_attribute_optional_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL,
            AttrType::MultiExtiDisc as u8,
            0x03,
            0x00,
            0x00,
            0x01,
        ];

        // RFC 7606 Section 7.4: MED error -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 6);
    }

    // LOCAL_PREF attribute tests
    #[test]
    fn test_read_path_attribute_local_pref() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::LocalPref as u8,
            0x04,
            0x00,
            0x00,
            0x0f,
            0x01,
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::LocalPref(3841),
            }
        );
        assert_eq!(offset, 7);
    }

    #[test]
    fn test_read_path_attribute_local_pref_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::LocalPref as u8,
            0x03,
            0x00,
            0x00,
            0x0f,
        ];

        // RFC 7606: LOCAL_PREF length error -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 6);
    }

    // ATOMIC_AGGREGATE attribute tests
    #[test]
    fn test_read_path_attribute_atomic_aggregate() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AtomicAggregate as u8,
            0x00,
        ];

        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::AtomicAggregate,
            }
        );
        assert_eq!(offset, 3);
    }

    #[test]
    fn test_read_path_attribute_atomic_aggregate_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AtomicAggregate as u8,
            0x01,
            0x00,
        ];

        // RFC 7606: ATOMIC_AGGREGATE length error -> attribute-discard (not treat-as-withdraw)
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::Discard)
        ));
        assert_eq!(offset, 4);
    }

    // AGGREGATOR attribute tests
    #[test]
    fn test_read_path_attribute_aggregator_ipv4() {
        use std::str::FromStr;

        // 2-byte ASN format (6 bytes) with a non-4byte-ASN session
        let format_2byte = MessageFormat {
            use_4byte_asn: false,
            ..DEFAULT_FORMAT
        };

        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::Aggregator as u8,
            0x06,
            0x00,
            0x10,
            0x0a,
            0x0b,
            0x0c,
            0x0d,
        ];

        let (result, offset) = read_path_attribute(input, format_2byte, &[]).unwrap();
        let as_path = result.unwrap();
        assert_eq!(
            as_path,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::Aggregator(Aggregator {
                    asn: 16,
                    ip_addr: Ipv4Addr::from_str("10.11.12.13").unwrap(),
                }),
            }
        );
        assert_eq!(offset, 9);
    }

    #[test]
    fn test_validate_asn() {
        let cases = [(0, false), (1, true), (65535, true), (u32::MAX, true)];
        for (asn, valid) in cases {
            assert_eq!(validate_asn(asn).is_ok(), valid, "asn {asn}");
        }
    }

    #[test]
    fn test_read_path_attribute_aggregator_invalid_length() {
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::Aggregator as u8,
            0x03,
            0x00,
            0x10,
            0x0a,
        ];

        // RFC 7606: AGGREGATOR length error -> attribute-discard (not treat-as-withdraw)
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::Discard)
        ));
        assert_eq!(offset, 6);
    }

    #[test]
    fn test_read_path_attribute_extended_communities() {
        let (result, offset) =
            read_path_attribute(PATH_ATTR_EXTENDED_COMMUNITIES_TWO, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();

        assert_eq!(
            attr,
            PathAttribute {
                flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
                value: PathAttrValue::ExtendedCommunities(vec![
                    0x0002FDE800000064, // rt:65000:100
                    0x0102C0A801010064, // rt:192.168.1.1:100
                ]),
            }
        );
        assert_eq!(offset, 19);
    }

    #[test]
    fn test_large_communities_roundtrip() {
        let original_large_communities = vec![
            LargeCommunity::new(65536, 100, 200),
            LargeCommunity::new(4200000000, 1, 2),
            LargeCommunity::new(0, 0, 0),
        ];
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::LargeCommunities(original_large_communities.clone()),
        };

        let bytes = write_path_attribute(&attr, false);
        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        let parsed_attr = result.unwrap();

        if let PathAttrValue::LargeCommunities(large_communities) = parsed_attr.value {
            assert_eq!(large_communities, original_large_communities);
        } else {
            panic!("Expected LargeCommunities attribute after roundtrip");
        }
    }

    #[test]
    fn test_large_attribute_sets_extended_length() {
        // 30 large communities = 360 bytes. Encoder must set EXTENDED_LENGTH
        // even though the caller's flags don't, or the length truncates.
        let original_large_communities: Vec<LargeCommunity> = (0..30)
            .map(|i| LargeCommunity::new(i, i * 2, i * 3))
            .collect();
        let attr = PathAttribute {
            flags: PathAttrFlag(PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE),
            value: PathAttrValue::LargeCommunities(original_large_communities.clone()),
        };

        let bytes = write_path_attribute(&attr, false);

        // Flag byte must carry EXTENDED_LENGTH, length must be the real 2-byte value.
        assert_ne!(bytes[0] & PathAttrFlag::EXTENDED_LENGTH, 0);
        assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]), 360);

        let (result, _) = read_path_attribute(&bytes, DEFAULT_FORMAT, &[]).unwrap();
        let parsed_attr = result.unwrap();
        if let PathAttrValue::LargeCommunities(large_communities) = parsed_attr.value {
            assert_eq!(large_communities, original_large_communities);
        } else {
            panic!("Expected LargeCommunities attribute after roundtrip");
        }
    }

    #[test]
    fn test_read_attr_large_communities() {
        // Wire format: [GA:4][LD1:4][LD2:4] for each community
        let bytes = vec![
            0x00, 0x01, 0x00, 0x00, // GA = 65536
            0x00, 0x00, 0x00, 0x64, // LD1 = 100
            0x00, 0x00, 0x00, 0xC8, // LD2 = 200
            0xFA, 0x56, 0xEA, 0x00, // GA = 4200000000
            0x00, 0x00, 0x00, 0x01, // LD1 = 1
            0x00, 0x00, 0x00, 0x02, // LD2 = 2
        ];

        let large_communities = read_attr_large_communities(&bytes).unwrap();
        assert_eq!(large_communities.len(), 2);

        assert_eq!(large_communities[0], LargeCommunity::new(65536, 100, 200));
        assert_eq!(large_communities[1], LargeCommunity::new(4200000000, 1, 2));

        // Verify field extraction
        assert_eq!(large_communities[0].global_admin, 65536);
        assert_eq!(large_communities[0].local_data_1, 100);
        assert_eq!(large_communities[0].local_data_2, 200);
    }

    #[test]
    fn test_read_attr_large_communities_invalid_length() {
        // Length not multiple of 12
        let bytes = vec![0x00, 0x01, 0x00, 0x00, 0x00];

        let result = read_attr_large_communities(&bytes);
        assert!(result.is_err());
        match result {
            Err(ParserError::BgpError { error, .. }) => {
                assert_eq!(
                    error,
                    BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError)
                );
            }
            _ => panic!("Expected OptionalAttributeError for invalid length"),
        }
    }

    #[test]
    fn test_validate_nlri_afi_mismatch() {
        let ipv6_route = Nlri {
            prefix: IpNetwork::V6(Ipv6Net {
                addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                prefix_length: 64,
            }),
            path_id: None,
        };
        let ipv4_route = nlri_v4(192, 168, 1, 0, 24, None);

        // AFI mismatch should fail
        assert!(!validate_nlri_afi(&Afi::Ipv4, &[ipv6_route]));
        assert!(!validate_nlri_afi(&Afi::Ipv6, &[ipv4_route]));

        // AFI match should succeed
        assert!(validate_nlri_afi(&Afi::Ipv4, &[ipv4_route]));
        assert!(validate_nlri_afi(&Afi::Ipv6, &[ipv6_route]));
    }

    #[test]
    fn test_read_attr_mp_reach_nlri_ipv4() {
        // (name, input, format, expected_nlri)
        let tests: Vec<(&str, &[u8], MessageFormat, Vec<Nlri>)> = vec![
            (
                "without add_path",
                MP_REACH_IPV4_SAMPLE,
                DEFAULT_FORMAT,
                vec![nlri_v4(10, 0, 0, 0, 8, None)],
            ),
            (
                "with add_path",
                &[
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    0x04, // Next hop length = 4
                    0xc0, 0xa8, 0x01, 0x01, // Next hop 192.168.1.1
                    0x00, // Reserved
                    // NLRI: path_id=42, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x2a, 0x08, 0x0a,
                ],
                ADDPATH_FORMAT,
                vec![nlri_v4(10, 0, 0, 0, 8, Some(42))],
            ),
            (
                "with add_path multiple NLRIs",
                &[
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    0x04, // Next hop length = 4
                    0xc0, 0xa8, 0x01, 0x01, // Next hop 192.168.1.1
                    0x00, // Reserved
                    // NLRI 1: path_id=1, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x01, 0x08, 0x0a,
                    // NLRI 2: path_id=2, 172.16.0.0/16
                    0x00, 0x00, 0x00, 0x02, 0x10, 0xac, 0x10,
                ],
                ADDPATH_FORMAT,
                vec![
                    nlri_v4(10, 0, 0, 0, 8, Some(1)),
                    nlri_v4(172, 16, 0, 0, 16, Some(2)),
                ],
            ),
        ];

        for (name, input, format, expected_nlri) in tests {
            let result = read_attr_mp_reach_nlri(input, format).unwrap();
            assert_eq!(result.afi, Afi::Ipv4, "{name}");
            assert_eq!(result.safi, Safi::Unicast, "{name}");
            assert_eq!(
                result.next_hop,
                NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
                "{name}"
            );
            assert_eq!(result.nlri, expected_nlri, "{name}");
        }
    }

    #[test]
    fn test_mp_reach_ipv4_addpath_roundtrip() {
        let mp_reach = MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1)),
            nlri: vec![
                nlri_v4(10, 0, 0, 0, 8, Some(1)),
                nlri_v4(172, 16, 0, 0, 16, Some(2)),
            ],
            ls_nlri: vec![],
        };

        let bytes = write_attr_mp_reach_nlri(&mp_reach);
        let parsed = read_attr_mp_reach_nlri(&bytes, ADDPATH_FORMAT).unwrap();

        assert_eq!(parsed.afi, mp_reach.afi);
        assert_eq!(parsed.safi, mp_reach.safi);
        assert_eq!(parsed.next_hop, mp_reach.next_hop);
        assert_eq!(parsed.nlri, mp_reach.nlri);
    }

    #[test]
    fn test_mp_reach_ipv6_link_local_roundtrip() {
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xade0);
        let mp_reach = MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop: NextHopAddr::Ipv6WithLinkLocal(global, link_local),
            nlri: vec![Nlri {
                prefix: IpNetwork::V6(Ipv6Net {
                    addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                    prefix_length: 32,
                }),
                path_id: None,
            }],
            ls_nlri: vec![],
        };

        let bytes = write_attr_mp_reach_nlri(&mp_reach);
        let parsed = read_attr_mp_reach_nlri(&bytes, DEFAULT_FORMAT).unwrap();

        assert_eq!(
            parsed.next_hop,
            NextHopAddr::Ipv6WithLinkLocal(global, link_local)
        );
        assert_eq!(parsed.nlri, mp_reach.nlri);
    }

    #[test]
    fn test_mp_reach_ipv6_32byte_parse() {
        // 32-byte next-hop: global 2001:db8::1 + link-local fe80::1
        let input: Vec<u8> = vec![
            0x00, 0x02, // AFI = IPv6
            0x01, // SAFI = unicast
            0x20, // Next hop length = 32
            // Global: 2001:db8::1
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, // Link-local: fe80::1
            0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, // Reserved
            // NLRI: 2001:db8::/32
            0x20, 0x20, 0x01, 0x0d, 0xb8,
        ];

        let result = read_attr_mp_reach_nlri(&input, DEFAULT_FORMAT).unwrap();
        assert_eq!(
            result.next_hop,
            NextHopAddr::Ipv6WithLinkLocal(
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            )
        );
    }

    #[test]
    fn test_mp_reach_ipv4_with_ipv6_next_hop() {
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let enhe_format = MessageFormat {
            extended_next_hop: AfiSafiMask::NONE.with(&AfiSafi::new(Afi::Ipv4, Safi::Unicast)),
            ..DEFAULT_FORMAT
        };
        let enhe_multicast = |next_hop| MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::Multicast,
            next_hop,
            nlri: vec![nlri_v4(10, 0, 0, 0, 8, None)],
            ls_nlri: vec![],
        };
        let ipv4_unicast = |next_hop| MpReachNlri {
            safi: Safi::Unicast,
            ..enhe_multicast(next_hop)
        };

        // (name, attr, format, parses)
        let cases = vec![
            (
                "16-byte next hop, negotiated",
                ipv4_unicast(NextHopAddr::Ipv6(global)),
                enhe_format,
                true,
            ),
            (
                "32-byte next hop, negotiated",
                ipv4_unicast(NextHopAddr::Ipv6WithLinkLocal(global, link_local)),
                enhe_format,
                true,
            ),
            (
                "4-byte next hop, negotiated",
                ipv4_unicast(NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1))),
                enhe_format,
                true,
            ),
            (
                "16-byte next hop, not negotiated",
                ipv4_unicast(NextHopAddr::Ipv6(global)),
                DEFAULT_FORMAT,
                false,
            ),
            (
                "multicast, only unicast negotiated",
                enhe_multicast(NextHopAddr::Ipv6(global)),
                enhe_format,
                false,
            ),
        ];

        for (name, mp_reach, format, parses) in cases {
            let bytes = write_attr_mp_reach_nlri(&mp_reach);
            match read_attr_mp_reach_nlri(&bytes, format) {
                Ok(parsed) => {
                    assert!(parses, "{name}: expected error");
                    assert_eq!(parsed, mp_reach, "{name}");
                }
                Err(err) => {
                    assert!(!parses, "{name}: unexpected error {err:?}");
                    assert_eq!(err, attribute_length_error(), "{name}");
                }
            }
        }
    }

    #[test]
    fn test_mp_reach_bad_next_hop_len() {
        // (name, AFI, next hop length)
        let cases: [(&str, u16, u8); 4] = [
            ("ipv4 empty", 1, 0),
            ("ipv4 short", 1, 3),
            ("ipv6 empty", 2, 0),
            ("ipv6 ipv4-sized", 2, 4),
        ];
        for (name, afi, next_hop_len) in cases {
            let mut bytes = afi.to_be_bytes().to_vec();
            bytes.extend([1, next_hop_len]); // SAFI unicast, next hop length
            bytes.extend(vec![0; usize::from(next_hop_len)]);
            bytes.push(0); // Reserved
            let err = read_attr_mp_reach_nlri(&bytes, DEFAULT_FORMAT).unwrap_err();
            assert_eq!(err, attribute_length_error(), "{name}");
        }
    }

    #[test]
    fn test_valid_mp_next_hop() {
        let v4 = |addr: &str| NextHopAddr::Ipv4(addr.parse().unwrap());
        let v6 = |addr: &str| NextHopAddr::Ipv6(addr.parse().unwrap());
        let v6_ll = |global: &str, link_local: &str| {
            NextHopAddr::Ipv6WithLinkLocal(global.parse().unwrap(), link_local.parse().unwrap())
        };
        // (AFI, next hop, valid)
        let cases = [
            (Afi::Ipv4, v4("10.0.0.1"), true),
            (Afi::Ipv4, v4("0.0.0.0"), false),
            (Afi::Ipv4, v4("224.0.0.1"), false),
            (Afi::Ipv4, v6("2001:db8::1"), true),
            (Afi::Ipv4, v6("::"), false),
            (Afi::Ipv6, v6("2001:db8::1"), true),
            (Afi::Ipv6, v6("::1"), true),
            (Afi::Ipv6, v6("::"), false),
            (Afi::Ipv6, v6("ff02::5"), false),
            (Afi::Ipv6, v6_ll("2001:db8::1", "fe80::1"), true),
            (Afi::Ipv6, v6_ll("::", "fe80::1"), true),
            (Afi::Ipv6, v6_ll("::", "2001:db8::2"), false),
            (Afi::Ipv6, v6_ll("ff02::5", "fe80::1"), false),
            (Afi::LinkState, v4("0.0.0.0"), true),
        ];
        for (afi, next_hop, valid) in cases {
            let mp_reach = MpReachNlri {
                afi,
                safi: Safi::Unicast,
                next_hop,
                nlri: vec![],
                ls_nlri: vec![],
            };
            assert_eq!(valid_mp_next_hop(&mp_reach), valid, "{afi:?} {next_hop:?}");
        }
    }

    #[test]
    fn test_mp_reach_ls_roundtrip() {
        let ls_entries = vec![build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::Direct,
            1,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    as_number: Some(65001),
                    igp_router_id: Some(vec![10, 0, 0, 1]),
                    ..Default::default()
                },
            },
            None,
        )];

        let mp_reach = MpReachNlri {
            afi: Afi::LinkState,
            safi: Safi::LinkState,
            next_hop: NextHopAddr::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            nlri: vec![],
            ls_nlri: ls_entries,
        };

        let reach_bytes = write_attr_mp_reach_nlri(&mp_reach);
        let parsed = read_attr_mp_reach_nlri(&reach_bytes, DEFAULT_FORMAT).unwrap();

        assert_eq!(parsed.afi, Afi::LinkState);
        assert_eq!(parsed.safi, Safi::LinkState);
        assert!(parsed.nlri.is_empty());
        assert_eq!(parsed.ls_nlri.len(), 1);
        assert_eq!(parsed.ls_nlri[0].nlri_type, LsNlriType::Node as u16);
        let body = parsed.ls_nlri[0]
            .body
            .as_ref()
            .expect("expected parsed body");
        assert_eq!(body.protocol_id(), Some(LsProtocolId::Direct));
    }

    #[test]
    fn test_mp_unreach_ls_roundtrip() {
        let ls_entries = vec![build_ls_nlri(
            LsNlriType::Node,
            LsProtocolId::Direct,
            1,
            LsDescriptors::Node {
                local_node: NodeDescriptor {
                    as_number: Some(65001),
                    igp_router_id: Some(vec![10, 0, 0, 1]),
                    ..Default::default()
                },
            },
            None,
        )];

        let mp_unreach = MpUnreachNlri {
            afi: Afi::LinkState,
            safi: Safi::LinkState,
            withdrawn_routes: vec![],
            ls_withdrawn: ls_entries,
        };

        let unreach_bytes = write_attr_mp_unreach_nlri(&mp_unreach);
        let parsed = read_attr_mp_unreach_nlri(&unreach_bytes, DEFAULT_FORMAT).unwrap();

        assert_eq!(parsed.afi, Afi::LinkState);
        assert_eq!(parsed.safi, Safi::LinkState);
        assert!(parsed.withdrawn_routes.is_empty());
        assert_eq!(parsed.ls_withdrawn.len(), 1);
    }

    #[test]
    fn test_ls_attribute_roundtrip() {
        let cases: Vec<(&str, LsAttr)> = vec![
            (
                "with TLVs",
                build_ls_attr(vec![
                    LsAttrTlv::Node(NodeAttrTlv::Name("router1".to_string())),
                    LsAttrTlv::Link(LinkAttrTlv::IgpMetric(10)),
                ]),
            ),
            ("empty", build_ls_attr(vec![])),
            (
                "unknown TLV preserved",
                build_ls_attr(vec![LsAttrTlv::Unknown(LsTlv {
                    tlv_type: 60000,
                    value: vec![0xCA, 0xFE],
                })]),
            ),
        ];

        for (name, ls_attr) in cases {
            let attr = PathAttribute::new(
                PathAttrFlag(PathAttrFlag::OPTIONAL),
                PathAttrValue::LsAttr(ls_attr.clone()),
            );
            let wire = write_path_attribute(&attr, true);
            let (result, consumed) = read_path_attribute(&wire, DEFAULT_FORMAT, &[]).unwrap();
            assert_eq!(consumed as usize, wire.len(), "{name}: all bytes consumed");
            let parsed = result.unwrap();
            assert_eq!(parsed.value, PathAttrValue::LsAttr(ls_attr), "{name}");
        }
    }

    #[test]
    fn test_ls_attribute_malformed_discard() {
        // Type 29 with truncated TLV inside -- should trigger Attribute Discard
        let mut value = Vec::new();
        value.extend_from_slice(&1026u16.to_be_bytes()); // TLV type
        value.extend_from_slice(&100u16.to_be_bytes()); // length claims 100 bytes
        value.extend_from_slice(&[0x01, 0x02]); // only 2 bytes available

        let mut wire = Vec::new();
        wire.push(PathAttrFlag::OPTIONAL); // flags
        wire.push(AttrType::LinkState as u8); // type 29
        wire.push(value.len() as u8); // length
        wire.extend_from_slice(&value);

        let (result, _) = read_path_attribute(&wire, DEFAULT_FORMAT, &[]).unwrap();
        assert_eq!(result, PathAttrResult::Malformed(PathAttrError::Discard));
    }

    #[test]
    fn test_read_attr_mp_reach_nlri_ipv6() {
        // Common IPv6 header: AFI=IPv6, SAFI=1, next_hop=2001:db8::1
        let ipv6_header: &[u8] = &[
            0x00, 0x02, // AFI = IPv6 (2)
            0x01, // SAFI = 1 (unicast)
            0x10, // Next hop length = 16
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, // Next hop 2001:db8::1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, // Reserved
        ];

        // (name, nlri_bytes, format, expected_nlri)
        let tests: Vec<(&str, &[u8], MessageFormat, Vec<Nlri>)> = vec![
            (
                "without add_path",
                // 2001:db8::/32
                &[0x20, 0x20, 0x01, 0x0d, 0xb8],
                DEFAULT_FORMAT,
                vec![Nlri {
                    prefix: IpNetwork::V6(Ipv6Net {
                        addr: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                        prefix_length: 32,
                    }),
                    path_id: None,
                }],
            ),
            (
                "with add_path",
                // path_id=100, 2001:db8::/32
                &[0x00, 0x00, 0x00, 0x64, 0x20, 0x20, 0x01, 0x0d, 0xb8],
                ADDPATH_FORMAT,
                vec![Nlri {
                    prefix: IpNetwork::V6(Ipv6Net {
                        addr: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                        prefix_length: 32,
                    }),
                    path_id: Some(100),
                }],
            ),
        ];

        for (name, nlri_bytes, format, expected_nlri) in tests {
            let mut input = ipv6_header.to_vec();
            input.extend_from_slice(nlri_bytes);

            let result = read_attr_mp_reach_nlri(&input, format).unwrap();
            assert_eq!(result.afi, Afi::Ipv6, "{name}");
            assert_eq!(result.safi, Safi::Unicast, "{name}");
            assert_eq!(
                result.next_hop,
                NextHopAddr::Ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                "{name}"
            );
            assert_eq!(result.nlri, expected_nlri, "{name}");
        }
    }

    #[test]
    fn test_read_attr_mp_unreach_nlri_ipv4() {
        // (name, input, format, expected_withdrawn)
        let tests: Vec<(&str, Vec<u8>, MessageFormat, Vec<Nlri>)> = vec![
            (
                "without add_path",
                vec![
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    0x08, 0x0a, // Withdrawn: 10.0.0.0/8
                ],
                DEFAULT_FORMAT,
                vec![nlri_v4(10, 0, 0, 0, 8, None)],
            ),
            (
                "with add_path",
                vec![
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    // path_id=5, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x05, 0x08, 0x0a,
                ],
                ADDPATH_FORMAT,
                vec![nlri_v4(10, 0, 0, 0, 8, Some(5))],
            ),
            (
                "with add_path same prefix different path_ids",
                vec![
                    0x00, 0x01, // AFI = IPv4
                    0x01, // SAFI = unicast
                    // path_id=1, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x01, 0x08, 0x0a, // path_id=2, 10.0.0.0/8
                    0x00, 0x00, 0x00, 0x02, 0x08, 0x0a,
                ],
                ADDPATH_FORMAT,
                vec![
                    nlri_v4(10, 0, 0, 0, 8, Some(1)),
                    nlri_v4(10, 0, 0, 0, 8, Some(2)),
                ],
            ),
        ];

        for (name, input, format, expected_withdrawn) in tests {
            let result = read_attr_mp_unreach_nlri(&input, format).unwrap();
            assert_eq!(result.afi, Afi::Ipv4, "{name}");
            assert_eq!(result.safi, Safi::Unicast, "{name}");
            assert_eq!(result.withdrawn_routes, expected_withdrawn, "{name}");
        }
    }

    #[test]
    fn test_read_attr_mp_unreach_nlri_ipv6() {
        // (name, input, format, expected_withdrawn)
        let tests: Vec<(&str, &[u8], MessageFormat, Vec<Nlri>)> = vec![
            (
                "without add_path",
                &[
                    0x00, 0x02, // AFI = IPv6
                    0x01, // SAFI = unicast
                    0x20, 0x20, 0x01, 0x0d, 0xb8, // Withdrawn: 2001:db8::/32
                ],
                DEFAULT_FORMAT,
                vec![Nlri {
                    prefix: IpNetwork::V6(Ipv6Net {
                        addr: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                        prefix_length: 32,
                    }),
                    path_id: None,
                }],
            ),
            (
                "with add_path",
                &[
                    0x00, 0x02, // AFI = IPv6
                    0x01, // SAFI = unicast
                    // path_id=7, 2001:db8::/32
                    0x00, 0x00, 0x00, 0x07, 0x20, 0x20, 0x01, 0x0d, 0xb8,
                ],
                ADDPATH_FORMAT,
                vec![Nlri {
                    prefix: IpNetwork::V6(Ipv6Net {
                        addr: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                        prefix_length: 32,
                    }),
                    path_id: Some(7),
                }],
            ),
        ];

        for (name, input, format, expected_withdrawn) in tests {
            let result = read_attr_mp_unreach_nlri(input, format).unwrap();
            assert_eq!(result.afi, Afi::Ipv6, "{name}");
            assert_eq!(result.safi, Safi::Unicast, "{name}");
            assert_eq!(result.withdrawn_routes, expected_withdrawn, "{name}");
        }
    }

    #[test]
    fn test_next_hop_with_mp_reach_ignored() {
        // RFC 4760 Section 3: when MP_REACH_NLRI is present, NEXT_HOP is ignored.
        // NEXT_HOP says 10.10.10.10, MP_REACH says 192.168.1.1 -- MP_REACH wins.
        let mut attrs_bytes = Vec::new();

        // NEXT_HOP attribute with a different address than MP_REACH
        attrs_bytes.extend_from_slice(&[
            0x40, // flags: TRANSITIVE
            0x03, // type: NEXT_HOP
            0x04, // length: 4
            10, 10, 10, 10, // next_hop: 10.10.10.10
        ]);

        // MP_REACH_NLRI with next_hop 192.168.1.1
        attrs_bytes.extend_from_slice(&[
            0x80,                             // flags: OPTIONAL
            0x0e,                             // type: MP_REACH_NLRI
            MP_REACH_IPV4_SAMPLE.len() as u8, // length
        ]);
        attrs_bytes.extend_from_slice(MP_REACH_IPV4_SAMPLE);

        let (attrs, _) = read_path_attributes(&attrs_bytes, DEFAULT_FORMAT, &[]).unwrap();

        // MP_REACH next-hop is used, not the NEXT_HOP attribute
        let mp_reach = attrs.iter().find_map(|attr| match &attr.value {
            PathAttrValue::MpReachNlri(mp) => Some(mp),
            _ => None,
        });
        assert_eq!(
            mp_reach.unwrap().next_hop,
            NextHopAddr::Ipv4(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn test_skipped_attr_is_not_parsed() {
        // A malformed Tunnel Encapsulation attribute is treat-as-withdraw
        // (RFC 9012 Section 13) unless it is skipped.
        let mut attrs_bytes = vec![0xc0, attr_type_code::TUNNEL_ENCAPSULATION, 2, 0xff, 0xff];
        attrs_bytes.extend_from_slice(&[0x40, attr_type_code::ORIGIN, 1, 0]);

        // (skip_attrs, expected type codes, treat-as-withdraw)
        let cases: [(&[u8], Vec<u8>, bool); 2] = [
            (&[attr_type_code::TUNNEL_ENCAPSULATION], vec![1], false),
            (&[], vec![1], true),
        ];
        for (skip_attrs, expected_types, expected_withdraw) in cases {
            let (attrs, treat_as_withdraw) =
                read_path_attributes(&attrs_bytes, DEFAULT_FORMAT, skip_attrs).unwrap();
            let types: Vec<u8> = attrs.iter().map(|attr| attr.type_code()).collect();
            assert_eq!(types, expected_types, "skip {skip_attrs:?}");
            assert_eq!(treat_as_withdraw, expected_withdraw, "skip {skip_attrs:?}");
        }
    }

    // RFC 6793 Attribute Discard Tests

    #[test]
    fn test_malformed_as4_path_aggreator_attributes_discarded() {
        struct TestCase {
            name: &'static str,
            input: &'static [u8],
            expected_offset: Option<u16>,
        }

        let tests = vec![
            TestCase {
                name: "AS4_PATH truncated - segment length claims 2 ASNs but only 1 present",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x06, // Length: 6 bytes
                    AsPathSegmentType::AsSequence as u8,
                    0x02, // Segment length claims 2 ASNs (but we only have data for 1)
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // First ASN: 10 (second ASN missing)
                ],
                expected_offset: Some(9),
            },
            TestCase {
                name: "AS4_PATH invalid segment type",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x06, // Length: 6 bytes
                    0xFF, // Invalid segment type (255)
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                ],
                expected_offset: None,
            },
            TestCase {
                name: "AS4_AGGREGATOR wrong length",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Aggregator as u8,
                    0x06, // Length: 6 bytes (should be 8)
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                    0xc0,
                    0xa8, // IP incomplete
                ],
                expected_offset: Some(9),
            },
            TestCase {
                name: "AS4_PATH too short",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x04, // Length: 4 bytes (too short - need at least 6)
                    AsPathSegmentType::AsSequence as u8,
                    0x00, // Segment length: 0
                    0x00,
                    0x00,
                ],
                expected_offset: None,
            },
            TestCase {
                name: "AS4_PATH odd length",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x07, // Length: 7 bytes (not multiple of 2)
                    AsPathSegmentType::AsSequence as u8,
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                    0x00, // Extra odd byte
                ],
                expected_offset: None,
            },
            TestCase {
                name: "AS4_PATH with AS 0",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x06,
                    AsPathSegmentType::AsSequence as u8,
                    0x01,
                    0x00,
                    0x00,
                    0x00,
                    0x00, // ASN: 0
                ],
                expected_offset: Some(9),
            },
            TestCase {
                name: "AS4_AGGREGATOR with AS 0",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Aggregator as u8,
                    0x08,
                    0x00,
                    0x00,
                    0x00,
                    0x00, // ASN: 0
                    0x0a,
                    0x00,
                    0x00,
                    0x01,
                ],
                expected_offset: Some(11),
            },
            TestCase {
                name: "AS4_PATH zero segment length",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x06, // Length: 6 bytes
                    AsPathSegmentType::AsSequence as u8,
                    0x00, // Segment length: 0 (invalid)
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                ],
                expected_offset: None,
            },
        ];

        for test in tests {
            let result = read_path_attribute(test.input, DEFAULT_FORMAT, &[]);
            assert!(result.is_ok(), "{}: should return Ok", test.name);
            let (result, offset) = result.unwrap();
            assert!(
                !matches!(result, PathAttrResult::Parsed(_)),
                "{}: malformed attribute should be discarded",
                test.name
            );
            if let Some(expected) = test.expected_offset {
                assert_eq!(offset, expected, "{}: offset mismatch", test.name);
            }
        }
    }

    #[test]
    fn test_as4_path_well_formed_accepted() {
        // Well-formed AS4_PATH should still be accepted
        let input: &[u8] = &[
            PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
            AttrType::As4Path as u8,
            0x0a, // Length: 10 bytes
            AsPathSegmentType::AsSequence as u8,
            0x02, // Segment length: 2 ASNs
            0x00,
            0x00,
            0x00,
            0x0a, // First ASN: 10
            0x00,
            0x00,
            0x00,
            0x14, // Second ASN: 20
        ];

        let (result, _) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        let attr = result.unwrap();
        if let PathAttrValue::As4Path(as_path) = attr.value {
            assert_eq!(as_path.segments.len(), 1);
            assert_eq!(as_path.segments[0].asn_list, vec![10, 20]);
        } else {
            panic!("Expected As4Path attribute");
        }
    }

    #[test]
    fn test_malformed_as_path() {
        // Segment claims 2 ASNs but data is truncated
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AsPath as u8,
            0x06, // Length: 6 bytes (segment header=2, 1 ASN=4)
            AsPathSegmentType::AsSequence as u8,
            0x02, // Segment length claims: 2 ASNs (but only 1 ASN worth of data follows)
            0x00,
            0x00,
            0x00,
            0x0a, // First ASN: 10 (second ASN missing - truncated)
        ];

        // RFC 7606: malformed AS_PATH -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 9);
    }

    #[test]
    fn test_as4_path_confed_segment_filtering() {
        struct TestCase {
            name: &'static str,
            input: &'static [u8],
            expected_segments: usize,
            expected_asns: Vec<u32>,
        }

        let tests = vec![
            TestCase {
                name: "only confederation segments - result is empty",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x0a, // Length: 10 bytes
                    AsPathSegmentType::AsConfedSequence as u8,
                    0x02, // Segment length: 2 ASNs
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                    0x00,
                    0x00,
                    0x00,
                    0x14, // ASN: 20
                ],
                expected_segments: 0,
                expected_asns: vec![],
            },
            TestCase {
                name: "mixed regular and confederation segments",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x12, // Length: 18 bytes (3 segments: 6+6+6)
                    // First segment: regular AS_SEQUENCE
                    AsPathSegmentType::AsSequence as u8,
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                    // Second segment: AS_CONFED_SEQUENCE (filtered)
                    AsPathSegmentType::AsConfedSequence as u8,
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x14, // ASN: 20
                    // Third segment: AS_CONFED_SET (filtered)
                    AsPathSegmentType::AsConfedSet as u8,
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x1e, // ASN: 30
                ],
                expected_segments: 1,
                expected_asns: vec![10],
            },
        ];

        for test in tests {
            let result = read_path_attribute(test.input, DEFAULT_FORMAT, &[]);
            assert!(result.is_ok(), "{}: should return Ok", test.name);
            let (result, _) = result.unwrap();
            let attr = result.unwrap();
            if let PathAttrValue::As4Path(as_path) = attr.value {
                assert_eq!(
                    as_path.segments.len(),
                    test.expected_segments,
                    "{}: segment count mismatch",
                    test.name
                );
                if test.expected_segments > 0 {
                    assert_eq!(
                        as_path.segments[0].segment_type,
                        AsPathSegmentType::AsSequence,
                        "{}: segment type mismatch",
                        test.name
                    );
                    assert_eq!(
                        as_path.segments[0].asn_list, test.expected_asns,
                        "{}: ASN list mismatch",
                        test.name
                    );
                }
            } else {
                panic!("{}: Expected As4Path attribute", test.name);
            }
        }
    }

    // Helper function to create AS path segments
    fn make_as_path(segments: Vec<(AsPathSegmentType, Vec<u32>)>) -> AsPath {
        AsPath {
            segments: segments
                .into_iter()
                .map(|(segment_type, asn_list)| AsPathSegment {
                    segment_type,
                    asn_list,
                })
                .collect(),
        }
    }

    #[test]
    fn test_merge_as_paths() {
        use AsPathSegmentType::{AsConfedSequence, AsSequence};

        struct TestCase {
            name: &'static str,
            as_path: Vec<(AsPathSegmentType, Vec<u32>)>,
            as4_path: Vec<(AsPathSegmentType, Vec<u32>)>,
            expected: Vec<(AsPathSegmentType, Vec<u32>)>,
        }

        let tests = vec![
            TestCase {
                name: "normal merge",
                as_path: vec![(AsSequence, vec![100, 200, 300])],
                as4_path: vec![(AsSequence, vec![300])],
                expected: vec![(AsSequence, vec![100, 200]), (AsSequence, vec![300])],
            },
            TestCase {
                name: "malformed as4_path longer than as_path",
                as_path: vec![(AsSequence, vec![100, 200])],
                as4_path: vec![(AsSequence, vec![100, 200, 300])],
                expected: vec![(AsSequence, vec![100, 200])],
            },
            TestCase {
                name: "same length paths",
                as_path: vec![(AsSequence, vec![100, 200])],
                as4_path: vec![(AsSequence, vec![100, 200])],
                expected: vec![(AsSequence, vec![100, 200])],
            },
            TestCase {
                name: "leading confederation segments",
                as_path: vec![
                    (AsConfedSequence, vec![50, 60]),
                    (AsSequence, vec![100, 200, 300]),
                ],
                as4_path: vec![(AsSequence, vec![300])],
                expected: vec![
                    (AsConfedSequence, vec![50, 60]),
                    (AsSequence, vec![100, 200]),
                    (AsSequence, vec![300]),
                ],
            },
            TestCase {
                name: "trailing confederation segments discarded",
                as_path: vec![
                    (AsSequence, vec![100, 200, 300]),
                    (AsConfedSequence, vec![50, 60]),
                ],
                as4_path: vec![(AsSequence, vec![300])],
                expected: vec![(AsSequence, vec![100, 200]), (AsSequence, vec![300])],
            },
            TestCase {
                name: "multiple segments",
                as_path: vec![(AsSequence, vec![100, 200]), (AsSequence, vec![300, 400])],
                as4_path: vec![(AsSequence, vec![400])],
                expected: vec![
                    (AsSequence, vec![100, 200]),
                    (AsSequence, vec![300]),
                    (AsSequence, vec![400]),
                ],
            },
            TestCase {
                name: "partial segment prepend",
                as_path: vec![(AsSequence, vec![100, 200, 300])],
                as4_path: vec![(AsSequence, vec![200, 300])],
                expected: vec![(AsSequence, vec![100]), (AsSequence, vec![200, 300])],
            },
            TestCase {
                name: "as4_path with confed segments filtered",
                as_path: vec![(AsSequence, vec![100, 200])],
                as4_path: vec![(AsConfedSequence, vec![50]), (AsSequence, vec![200])],
                expected: vec![(AsSequence, vec![100]), (AsSequence, vec![200])],
            },
        ];

        for test in tests {
            let as_path = make_as_path(test.as_path);
            let as4_path = make_as_path(test.as4_path);
            let expected = make_as_path(test.expected);

            let result = merge_as_paths(&as_path, &as4_path);

            assert_eq!(
                result.segments.len(),
                expected.segments.len(),
                "{}: segment count mismatch",
                test.name
            );

            for (i, (result_seg, expected_seg)) in result
                .segments
                .iter()
                .zip(expected.segments.iter())
                .enumerate()
            {
                assert_eq!(
                    result_seg.segment_type, expected_seg.segment_type,
                    "{}: segment {} type mismatch",
                    test.name, i
                );
                assert_eq!(
                    result_seg.asn_list, expected_seg.asn_list,
                    "{}: segment {} ASN list mismatch",
                    test.name, i
                );
            }
        }
    }

    #[test]
    fn test_count_non_confed_asns() {
        let path = make_as_path(vec![
            (AsPathSegmentType::AsConfedSequence, vec![50, 60]),
            (AsPathSegmentType::AsSequence, vec![100, 200]),
            (AsPathSegmentType::AsConfedSet, vec![70]),
            (AsPathSegmentType::AsSequence, vec![300]),
        ]);

        assert_eq!(count_non_confed_asns(&path), 3); // 100, 200, 300
    }

    #[test]
    fn test_is_confed_segment() {
        assert!(is_confed_segment(AsPathSegmentType::AsConfedSequence));
        assert!(is_confed_segment(AsPathSegmentType::AsConfedSet));
        assert!(!is_confed_segment(AsPathSegmentType::AsSequence));
        assert!(!is_confed_segment(AsPathSegmentType::AsSet));
    }

    #[test]
    fn test_validate_attribute_length() {
        // (name, attr_type, attr_len, use_4byte_asn, expect_ok)
        let tests: Vec<(&str, AttrType, u16, bool, bool)> = vec![
            // Origin: must be exactly 1
            ("origin valid", AttrType::Origin, 1, true, true),
            ("origin too short", AttrType::Origin, 0, true, false),
            ("origin too long", AttrType::Origin, 2, true, false),
            // NextHop: must be exactly 4
            ("nexthop valid", AttrType::NextHop, 4, true, true),
            ("nexthop too short", AttrType::NextHop, 3, true, false),
            ("nexthop too long", AttrType::NextHop, 5, true, false),
            // MED: must be exactly 4
            ("med valid", AttrType::MultiExtiDisc, 4, true, true),
            ("med too short", AttrType::MultiExtiDisc, 3, true, false),
            // LocalPref: must be exactly 4
            ("localpref valid", AttrType::LocalPref, 4, true, true),
            ("localpref too long", AttrType::LocalPref, 5, true, false),
            // AtomicAggregate: must be exactly 0
            ("atomic_agg valid", AttrType::AtomicAggregate, 0, true, true),
            (
                "atomic_agg nonzero",
                AttrType::AtomicAggregate,
                1,
                true,
                false,
            ),
            // RFC 7606 Section 7.7: AGGREGATOR length depends on 4-byte ASN
            (
                "aggregator 8 with 4byte",
                AttrType::Aggregator,
                8,
                true,
                true,
            ),
            (
                "aggregator 6 with 4byte",
                AttrType::Aggregator,
                6,
                true,
                false,
            ),
            (
                "aggregator 6 without 4byte",
                AttrType::Aggregator,
                6,
                false,
                true,
            ),
            (
                "aggregator 8 without 4byte",
                AttrType::Aggregator,
                8,
                false,
                false,
            ),
            ("aggregator 7", AttrType::Aggregator, 7, true, false),
            ("aggregator 0", AttrType::Aggregator, 0, true, false),
            // AsPath: variable length, always valid
            ("aspath empty", AttrType::AsPath, 0, true, true),
            ("aspath any", AttrType::AsPath, 100, true, true),
            // Communities: non-zero multiple of 4
            ("communities 4", AttrType::Communities, 4, true, true),
            ("communities 8", AttrType::Communities, 8, true, true),
            ("communities 0", AttrType::Communities, 0, true, false),
            ("communities 3", AttrType::Communities, 3, true, false),
            ("communities 5", AttrType::Communities, 5, true, false),
            // OriginatorId: must be exactly 4
            ("originator_id valid", AttrType::OriginatorId, 4, true, true),
            (
                "originator_id short",
                AttrType::OriginatorId,
                3,
                true,
                false,
            ),
            // ClusterList: non-zero multiple of 4
            ("cluster_list 4", AttrType::ClusterList, 4, true, true),
            ("cluster_list 8", AttrType::ClusterList, 8, true, true),
            ("cluster_list 0", AttrType::ClusterList, 0, true, false),
            ("cluster_list 5", AttrType::ClusterList, 5, true, false),
            // ExtendedCommunities: non-zero multiple of 8
            ("ext_comm 8", AttrType::ExtendedCommunities, 8, true, true),
            ("ext_comm 16", AttrType::ExtendedCommunities, 16, true, true),
            ("ext_comm 0", AttrType::ExtendedCommunities, 0, true, false),
            ("ext_comm 7", AttrType::ExtendedCommunities, 7, true, false),
            // LargeCommunities: non-zero multiple of 12
            ("large_comm 12", AttrType::LargeCommunities, 12, true, true),
            ("large_comm 24", AttrType::LargeCommunities, 24, true, true),
            ("large_comm 0", AttrType::LargeCommunities, 0, true, false),
            ("large_comm 11", AttrType::LargeCommunities, 11, true, false),
            // Variable length types: always valid
            ("mp_reach", AttrType::MpReachNlri, 50, true, true),
            ("mp_unreach", AttrType::MpUnreachNlri, 50, true, true),
            ("as4_path", AttrType::As4Path, 10, true, true),
            ("as4_aggregator", AttrType::As4Aggregator, 8, true, true),
        ];

        for (name, attr_type, attr_len, use_4byte_asn, expect_ok) in &tests {
            let result = validate_attribute_length(attr_type, *attr_len, &[], *use_4byte_asn);
            assert_eq!(result.is_ok(), *expect_ok, "{name}");
        }
    }

    #[test]
    fn test_validate_attribute_length_error_subcodes() {
        // Well-known attribute (Origin) -> AttributeLengthError
        let result = validate_attribute_length(&AttrType::Origin, 0, &[], true);
        if let Err(ParserError::BgpError { error, .. }) = result {
            assert_eq!(
                error,
                BgpError::UpdateMessageError(UpdateMessageError::AttributeLengthError),
            );
        } else {
            panic!("Expected AttributeLengthError for well-known Origin");
        }

        // Optional attribute (MED) -> OptionalAttributeError
        let result = validate_attribute_length(&AttrType::MultiExtiDisc, 3, &[], true);
        if let Err(ParserError::BgpError { error, .. }) = result {
            assert_eq!(
                error,
                BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
            );
        } else {
            panic!("Expected OptionalAttributeError for optional MED");
        }
    }

    #[test]
    fn test_read_attr_originator_id() {
        assert_eq!(
            read_attr_originator_id(&[192, 168, 1, 1]),
            Ok(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(
            read_attr_originator_id(&[10, 0, 0, 1]),
            Ok(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert!(read_attr_originator_id(&[10, 0, 0]).is_err());
        assert!(read_attr_originator_id(&[10, 0, 0, 1, 0]).is_err());
    }

    #[test]
    fn test_read_attr_aggregator() {
        let ip_addr = Ipv4Addr::new(10, 0, 0, 1);
        let cases: Vec<(&[u8], Option<Aggregator>)> = vec![
            (
                &[0xfd, 0xe9, 10, 0, 0, 1],
                Some(Aggregator {
                    asn: 65001,
                    ip_addr,
                }),
            ),
            (
                &[0x00, 0x01, 0x00, 0x00, 10, 0, 0, 1],
                Some(Aggregator {
                    asn: 65536,
                    ip_addr,
                }),
            ),
            (&[0xfd, 0xe9, 10, 0, 0], None),
            (&[0xfd, 0xe9, 10, 0, 0, 1, 0], None),
            (&[0x00, 0x01, 0x00, 0x00, 10, 0, 0, 1, 0], None),
        ];
        for (bytes, expected) in cases {
            assert_eq!(read_attr_aggregator(bytes).ok(), expected, "{bytes:?}");
        }
    }

    #[test]
    fn test_read_attr_cluster_list() {
        assert_eq!(
            read_attr_cluster_list(&[192, 168, 1, 1]),
            vec![Ipv4Addr::new(192, 168, 1, 1)]
        );
        assert_eq!(
            read_attr_cluster_list(&[192, 168, 1, 1, 10, 0, 0, 1, 172, 16, 0, 1]),
            vec![
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(172, 16, 0, 1),
            ]
        );
        assert!(read_attr_cluster_list(&[]).is_empty());
    }
}
