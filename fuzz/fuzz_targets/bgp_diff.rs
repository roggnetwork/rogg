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

// ggrt's UPDATE parser against bgpkit-parser, an independent implementation.
// Same input as bgp_message. Where bgpkit-parser reads an UPDATE cleanly (no
// RFC 7606 warnings), ggrt must not reset the session over it, and the two
// must agree on the unicast routes and the attributes that decide routing.
// A difference is a lead, not proof: confirm it against FRR, GoBGP or BIRD.
#![no_main]

use bgpkit_parser::models::{
    AsPathSegment as KitSegment, AsnLength, AttrType, Community, MetaCommunity, NetworkPrefix,
    Safi as KitSafi,
};
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use ggrt::bgp::wire::msg_update::UpdateMessage;
use ggrt::bgp::wire::msg_update_types::AsPathSegmentType;
use ggrt_fuzz::{check, decode_update, hex, prefix_set, Prefix};
use std::collections::HashSet;

fn kit_prefixes(list: &[NetworkPrefix]) -> HashSet<Prefix> {
    list.iter()
        .map(|p| Prefix::from_ip(p.prefix.addr(), p.prefix.prefix_len(), p.path_id))
        .collect()
}

fn kit_community(community: &Community) -> u32 {
    match community {
        Community::NoExport => 0xffff_ff01,
        Community::NoAdvertise => 0xffff_ff02,
        Community::NoExportSubConfed => 0xffff_ff03,
        Community::Custom(asn, value) => (u32::from(*asn) << 16) | u32::from(*value),
    }
}

/// A difference id names the field, so each kind is grouped on its own.
fn differ<T: PartialEq + std::fmt::Debug>(field: &str, ggrt: T, kit: T, body: &[u8]) {
    check!(
        &format!("diff:{field}"),
        ggrt == kit,
        "{field}: ggrt {ggrt:?}, bgpkit-parser {kit:?}\nbody: {}",
        hex(body)
    );
}

/// `UpdateMessageError:MalformedAttributeList` from a ParserError's Debug.
fn error_kind(debug: &str) -> String {
    debug
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| word.starts_with(|c: char| c.is_ascii_uppercase()) && *word != "BgpError")
        .take(2)
        .collect::<Vec<_>>()
        .join(":")
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data[1] != 2 || data.len() > 4096 - 19 + 2 {
        return;
    }
    let fmt = ggrt_fuzz::format(data[0]);
    let body = &data[2..];
    let add_path = !fmt.add_path.is_empty();
    let asn_len = if fmt.use_4byte_asn {
        AsnLength::Bits32
    } else {
        AsnLength::Bits16
    };
    let Ok(kit) = parse_bgp_update_message(Bytes::copy_from_slice(body), add_path, &asn_len) else {
        return;
    };
    let attrs = &kit.attributes;
    if attrs.has_validation_warnings() {
        return;
    }
    let decoded = decode_update(body, add_path);
    let ggrt = match UpdateMessage::from_bytes(body.to_vec(), fmt, &[]) {
        Ok(ggrt) => ggrt,
        // bgpkit-parser skips some framing errors without a warning; only
        // trust it where our own decoder also finds the layout sound.
        Err(_) if decoded.is_none() => return,
        Err(err) => {
            let debug = format!("{err:?}");
            check!(
                &format!("diff-reject:{}", error_kind(&debug)),
                false,
                "ggrt rejects an UPDATE bgpkit-parser reads cleanly: {debug}\nformat: {fmt:?}\nbody: {}\nbgpkit-parser: {kit:?}",
                hex(body)
            );
            return;
        }
    };

    let mut kit_announced = kit_prefixes(&kit.announced_prefixes);
    let mut kit_withdrawn = kit_prefixes(&kit.withdrawn_prefixes);
    let unicast = |safi: KitSafi| safi == KitSafi::Unicast;
    if let Some(nlri) = attrs.get_reachable_nlri().filter(|nlri| unicast(nlri.safi)) {
        kit_announced.extend(kit_prefixes(&nlri.prefixes));
    }
    if let Some(nlri) = attrs
        .get_unreachable_nlri()
        .filter(|nlri| unicast(nlri.safi))
    {
        kit_withdrawn.extend(kit_prefixes(&nlri.prefixes));
    }
    let foreign = decoded.map(|d| d.foreign).unwrap_or_default();
    let ggrt_announced: HashSet<_> = prefix_set(&ggrt.nlri_list())
        .difference(&foreign)
        .cloned()
        .collect();
    let ggrt_withdrawn: HashSet<_> = prefix_set(&ggrt.withdrawn_routes())
        .difference(&foreign)
        .cloned()
        .collect();
    if ggrt_announced.is_empty() && !kit_announced.is_empty() {
        // ggrt treated it as withdraw; bgpkit-parser has no such notion.
        return;
    }
    differ("announced", ggrt_announced, kit_announced, body);
    differ("withdrawn", ggrt_withdrawn, kit_withdrawn, body);

    if attrs.has_attr(AttrType::ORIGIN) {
        differ(
            "origin",
            ggrt.origin().map(|o| o as u8),
            Some(attrs.origin() as u8),
            body,
        );
    }
    let ggrt_path = ggrt.as_path().map(|segments| {
        segments
            .iter()
            .map(|seg| {
                let kind = match seg.segment_type {
                    AsPathSegmentType::AsSet => 1,
                    AsPathSegmentType::AsSequence => 2,
                    AsPathSegmentType::AsConfedSequence => 3,
                    AsPathSegmentType::AsConfedSet => 4,
                };
                (kind, seg.asn_list.clone())
            })
            .collect::<Vec<_>>()
    });
    let kit_path = attrs.as_path().map(|path| {
        path.segments
            .iter()
            .map(|seg| {
                let (kind, asns) = match seg {
                    KitSegment::AsSet(asns) => (1, asns),
                    KitSegment::AsSequence(asns) => (2, asns),
                    KitSegment::ConfedSequence(asns) => (3, asns),
                    KitSegment::ConfedSet(asns) => (4, asns),
                };
                (
                    kind,
                    asns.iter().map(|asn| u32::from(*asn)).collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>()
    });
    differ("as_path", ggrt_path, kit_path, body);
    differ("med", ggrt.med(), attrs.multi_exit_discriminator(), body);
    differ(
        "atomic_aggregate",
        ggrt.atomic_aggregate(),
        attrs.atomic_aggregate(),
        body,
    );
    // RFC 4271 Section 5.1.5, RFC 7606 Sections 7.5, 7.9, 7.10: ggrt drops
    // these from eBGP peers; bgpkit-parser has no session to judge by.
    if !fmt.is_ebgp {
        differ(
            "local_pref",
            ggrt.local_pref(),
            attrs.local_preference(),
            body,
        );
        differ(
            "originator_id",
            ggrt.originator_id(),
            attrs.origin_id(),
            body,
        );
        differ(
            "cluster_list",
            ggrt.cluster_list()
                .map(|list| list.iter().map(|id| u32::from(*id)).collect::<Vec<_>>()),
            attrs.clusters().map(<[u32]>::to_vec),
            body,
        );
    }
    let mut kit_communities = Vec::new();
    let mut kit_large = Vec::new();
    for community in attrs.iter_communities() {
        match community {
            MetaCommunity::Plain(c) => kit_communities.push(kit_community(&c)),
            MetaCommunity::Large(c) => {
                kit_large.push((c.global_admin, c.local_data[0], c.local_data[1]))
            }
            _ => {}
        }
    }
    differ(
        "communities",
        ggrt.communities().unwrap_or_default(),
        kit_communities,
        body,
    );
    let ggrt_large: Vec<_> = ggrt
        .large_communities()
        .unwrap_or_default()
        .iter()
        .map(|c| (c.global_admin, c.local_data_1, c.local_data_2))
        .collect();
    differ("large_communities", ggrt_large, kit_large, body);
});
