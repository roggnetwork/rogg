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

// A BGP message body under any session format. Input: byte 0 = format
// flags (rogg_fuzz::format), byte 1 = message type, rest = body.
//
// Checks, for a message rogg accepts:
// - it serializes, rogg accepts the result, and serializing that again gives
//   the same bytes (what rogg sends is what it means);
// - an UPDATE means the same routes and attributes after the round trip;
// - its unicast NLRI match an independent decoder (rogg_fuzz::decode_update),
//   and NLRI of other SAFIs never show up as unicast routes;
// - a message that fit in 4096 bytes still does (RFC 8654).
#![no_main]

use libfuzzer_sys::fuzz_target;
use rogg::bgp::table::{Path, RouteSource};
use rogg::bgp::wire::msg::{BgpMessage, MessageFormat};
use rogg::bgp::wire::msg_update::{NlriField, UpdateMessage};
use rogg_fuzz::{check, decode_update, full, hex, prefix_set};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

fn same<T: PartialEq + std::fmt::Debug>(field: &str, first: T, second: T) {
    check!(
        &format!("roundtrip:{field}"),
        first == second,
        "{field} changed in the round trip: {first:?} -> {second:?}"
    );
}

fn update_checks(fmt: MessageFormat, body: &[u8], first: &UpdateMessage, second: &UpdateMessage) {
    same(
        "withdrawn",
        prefix_set(&first.withdrawn_routes()),
        prefix_set(&second.withdrawn_routes()),
    );
    same(
        "nlri",
        prefix_set(&first.nlri_list()),
        prefix_set(&second.nlri_list()),
    );
    same("ls_nlri", first.ls_nlri_list(), second.ls_nlri_list());
    same(
        "ls_withdrawn",
        first.ls_withdrawn_list(),
        second.ls_withdrawn_list(),
    );
    same("origin", first.origin(), second.origin());
    same("as_path", first.as_path(), second.as_path());
    same("next_hop", first.next_hop(), second.next_hop());
    same("med", first.med(), second.med());
    same("local_pref", first.local_pref(), second.local_pref());
    same(
        "atomic_aggregate",
        first.atomic_aggregate(),
        second.atomic_aggregate(),
    );
    same("aggregator", first.aggregator(), second.aggregator());
    same("communities", first.communities(), second.communities());
    same(
        "ext_communities",
        first.extended_communities(),
        second.extended_communities(),
    );
    same(
        "large_communities",
        first.large_communities(),
        second.large_communities(),
    );
    same(
        "originator_id",
        first.originator_id(),
        second.originator_id(),
    );
    same("cluster_list", first.cluster_list(), second.cluster_list());
    same("ls_attr", first.ls_attr(), second.ls_attr());
    same(
        "tunnel_encap",
        first
            .tunnel_encap()
            .map(|attr| (attr.to_bytes(), attr.partial)),
        second
            .tunnel_encap()
            .map(|attr| (attr.to_bytes(), attr.partial)),
    );
    same(
        "unknown_attrs",
        first.unknown_attrs(),
        second.unknown_attrs(),
    );

    // Building a path is what the peer task does next.
    let source = RouteSource::Ebgp {
        peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        bgp_id: Ipv4Addr::new(192, 0, 2, 1),
    };
    for field in [NlriField::Classic, NlriField::MpReach] {
        let _ = Path::from_update_msg(first, field, source, fmt.use_4byte_asn);
    }

    let add_path = !fmt.add_path.is_empty();
    let Some(expected) = decode_update(body, add_path) else {
        return;
    };
    let withdrawn = prefix_set(&first.withdrawn_routes());
    let announced = prefix_set(&first.nlri_list());
    let unicast: HashSet<_> = expected
        .withdrawn
        .union(&expected.announced)
        .cloned()
        .collect();
    let leaked: Vec<_> = withdrawn
        .union(&announced)
        .filter(|prefix| expected.foreign.contains(*prefix) && !unicast.contains(*prefix))
        .collect();
    check!(
        "foreign-safi",
        leaked.is_empty(),
        "NLRI of a non-unicast SAFI used as unicast routes: {leaked:?}"
    );
    let withdrawn: HashSet<_> = withdrawn.difference(&expected.foreign).cloned().collect();
    let announced: HashSet<_> = announced.difference(&expected.foreign).cloned().collect();
    let as_sent = withdrawn == expected.withdrawn && announced == expected.announced;
    // RFC 7606 treat-as-withdraw: every route in the UPDATE is withdrawn.
    let treat_as_withdraw = announced.is_empty() && withdrawn == unicast;
    check!(
        "nlri-mismatch",
        as_sent || treat_as_withdraw,
        "rogg read withdrawn {withdrawn:?} announced {announced:?}, the wire has withdrawn {:?} announced {:?}",
        expected.withdrawn,
        expected.announced
    );
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > 65535 - 19 + 2 {
        return;
    }
    let fmt = rogg_fuzz::format(data[0]);
    let msg_type = data[1];
    let body = &data[2..];
    let input = full(msg_type, body);
    let Ok(msg) = BgpMessage::from_bytes(msg_type, body.to_vec(), &input, fmt) else {
        return;
    };
    let out = msg.serialize();
    check!(
        "short",
        out.len() >= 19,
        "serialized message shorter than a header"
    );
    if out.len() < 19 {
        return;
    }
    check!(
        "oversize",
        input.len() > 4096 || out.len() <= 4096,
        "a {}-byte message serializes to {} bytes",
        input.len(),
        out.len()
    );
    let again = BgpMessage::from_bytes(out[18], out[19..].to_vec(), &out, fmt);
    check!(
        "reparse",
        again.is_ok(),
        "rogg rejects its own serialization: {:?}\nformat: {:?}\nfirst parse: {:?}\nserialized: {}",
        again.as_ref().err(),
        fmt,
        msg,
        hex(&out)
    );
    let Ok(again) = again else {
        return;
    };
    let out2 = again.serialize();
    check!(
        "fixpoint",
        out2 == out,
        "serializing the reparsed message changes it:\n{}\n{}",
        hex(&out),
        hex(&out2)
    );
    if let (BgpMessage::Update(first), BgpMessage::Update(second)) = (&msg, &again) {
        update_checks(fmt, body, first, second);
    }
});
