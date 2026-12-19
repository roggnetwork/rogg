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

//! Tunnels of the Tunnel Encapsulation attribute (RFC 9012) to proto.

use super::proto;
use super::proto::tunnel_encap_sub_tlv::{SubTlv as ProtoSubTlv, Unknown};
use crate::bgp::wire::tunnel_encap::{SubTlv, SubTlvValue, Tunnel, TunnelEndpoint};

pub fn tunnel_to_proto(tunnel: &Tunnel) -> proto::TunnelEncapTlv {
    proto::TunnelEncapTlv {
        tunnel_type: tunnel.tunnel_type.into(),
        sub_tlvs: tunnel.sub_tlvs().iter().map(sub_tlv_to_proto).collect(),
    }
}

fn sub_tlv_to_proto(sub_tlv: &SubTlv) -> proto::TunnelEncapSubTlv {
    let decoded = match sub_tlv.value() {
        SubTlvValue::EgressEndpoint(endpoint @ TunnelEndpoint::NextHop) => {
            ProtoSubTlv::TunnelEgressEndpoint(proto::TunnelEgressEndpointSubTlv {
                address_family: endpoint.afi().into(),
                address: String::new(),
            })
        }
        SubTlvValue::EgressEndpoint(endpoint @ TunnelEndpoint::Addr(addr)) => {
            ProtoSubTlv::TunnelEgressEndpoint(proto::TunnelEgressEndpointSubTlv {
                address_family: endpoint.afi().into(),
                address: addr.to_string(),
            })
        }
        SubTlvValue::ProtocolType(ethertype) => {
            ProtoSubTlv::ProtocolType(proto::ProtocolTypeSubTlv {
                ethertype: (*ethertype).into(),
            })
        }
        SubTlvValue::Color(color) => ProtoSubTlv::Color(proto::ColorSubTlv {
            color_value: *color,
        }),
        SubTlvValue::Ds(ds) => ProtoSubTlv::DsField(proto::DsFieldSubTlv {
            ds_value: (*ds).into(),
        }),
        SubTlvValue::EgressEndpoint(TunnelEndpoint::Other { .. })
        | SubTlvValue::Malformed
        | SubTlvValue::Raw => ProtoSubTlv::Unknown(Unknown {
            sub_tlv_type: sub_tlv.code().into(),
            sub_tlv_value: sub_tlv.raw().to_vec(),
        }),
    };
    proto::TunnelEncapSubTlv {
        sub_tlv: Some(decoded),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::tunnel_encap::TunnelEncap;

    #[test]
    fn test_tunnel_to_proto_shows_sub_tlvs_as_received() {
        // IP-in-IP: endpoint, color, DS twice, protocol MPLS, bad color,
        // unknown 99; next-hop IP-in-IP; type 8 with one sub-TLV.
        let bytes = [
            &[0, 7, 0, 38][..],
            &[6, 10, 0, 0, 0, 0, 0, 1, 10, 0, 0, 10],
            &[4, 8, 0x03, 0x0b, 0, 0, 0, 0, 0, 10],
            &[7, 1, 46],
            &[7, 1, 10],
            &[2, 2, 0x88, 0x47],
            &[4, 2, 0, 0],
            &[99, 0],
            &[0, 7, 0, 8, 6, 6, 0, 0, 0, 0, 0, 0],
            &[0, 8, 0, 3, 50, 1, 0xff],
        ]
        .concat();
        let encap = TunnelEncap::from_bytes(&bytes).unwrap();
        let tunnels: Vec<_> = encap.tunnels.iter().map(tunnel_to_proto).collect();
        let sub_tlv = |decoded| proto::TunnelEncapSubTlv {
            sub_tlv: Some(decoded),
        };
        let endpoint = |address_family, address: &str| {
            sub_tlv(ProtoSubTlv::TunnelEgressEndpoint(
                proto::TunnelEgressEndpointSubTlv {
                    address_family,
                    address: address.to_string(),
                },
            ))
        };
        let unknown = |code, value: &[u8]| {
            sub_tlv(ProtoSubTlv::Unknown(Unknown {
                sub_tlv_type: code,
                sub_tlv_value: value.to_vec(),
            }))
        };
        assert_eq!(
            tunnels,
            vec![
                proto::TunnelEncapTlv {
                    tunnel_type: 7,
                    sub_tlvs: vec![
                        endpoint(1, "10.0.0.10"),
                        sub_tlv(ProtoSubTlv::Color(proto::ColorSubTlv { color_value: 10 })),
                        sub_tlv(ProtoSubTlv::DsField(proto::DsFieldSubTlv { ds_value: 46 })),
                        sub_tlv(ProtoSubTlv::DsField(proto::DsFieldSubTlv { ds_value: 10 })),
                        sub_tlv(ProtoSubTlv::ProtocolType(proto::ProtocolTypeSubTlv {
                            ethertype: 0x8847
                        })),
                        unknown(4, &[0, 0]),
                        unknown(99, &[]),
                    ],
                },
                proto::TunnelEncapTlv {
                    tunnel_type: 7,
                    sub_tlvs: vec![endpoint(0, "")],
                },
                proto::TunnelEncapTlv {
                    tunnel_type: 8,
                    sub_tlvs: vec![unknown(50, &[0xff])],
                },
            ]
        );
    }
}
