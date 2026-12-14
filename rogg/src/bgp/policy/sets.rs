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

use crate::bgp::table::PathAttrs;
use crate::bgp::wire::ext_community::{from_encapsulation, is_encapsulation};
use crate::bgp::wire::msg_update_types::LargeCommunity;
use crate::bgp::wire::tunnel_encap::{
    Tunnel, TunnelEncap, TunnelEndpoint, ETHERTYPE_IPV4, ETHERTYPE_IPV6, IP_IN_IP,
};
use crate::conf::bgp::{DefinedSetsConfig, PrefixMatchConfig, TunnelConfig, TunnelSetConfig};
use crate::conf::language_bgp::{TunnelEndpointConfig, TunnelProtocol};
use crate::net::{is_martian, IpNetwork};
use regex::Regex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

#[cfg(test)]
use crate::conf::bgp::{AsPathSetConfig, CommunitySetConfig, NeighborSetConfig, PrefixSetConfig};

/// Type of defined set
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefinedSetType {
    PrefixSet,
    AsPathSet,
    CommunitySet,
    ExtCommunitySet,
    LargeCommunitySet,
    NeighborSet,
}

impl DefinedSetType {
    /// Parse set type from string (kebab-case)
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "prefix-set" => Ok(DefinedSetType::PrefixSet),
            "as-path-set" => Ok(DefinedSetType::AsPathSet),
            "community-set" => Ok(DefinedSetType::CommunitySet),
            "ext-community-set" => Ok(DefinedSetType::ExtCommunitySet),
            "large-community-set" => Ok(DefinedSetType::LargeCommunitySet),
            "neighbor-set" => Ok(DefinedSetType::NeighborSet),
            _ => Err(format!("invalid set type: {}", s)),
        }
    }

    /// Convert set type to string (kebab-case)
    pub fn as_str(&self) -> &'static str {
        match self {
            DefinedSetType::PrefixSet => "prefix-set",
            DefinedSetType::AsPathSet => "as-path-set",
            DefinedSetType::CommunitySet => "community-set",
            DefinedSetType::ExtCommunitySet => "ext-community-set",
            DefinedSetType::LargeCommunitySet => "large-community-set",
            DefinedSetType::NeighborSet => "neighbor-set",
        }
    }
}

/// Runtime representation of defined sets with compiled regexes and parsed values
#[derive(Debug, Clone, Default)]
pub struct DefinedSets {
    pub prefix_sets: HashMap<String, PrefixSet>,
    pub neighbor_sets: HashMap<String, NeighborSet>,
    pub as_path_sets: HashMap<String, AsPathSet>,
    pub community_sets: HashMap<String, CommunitySet>,
    pub ext_community_sets: HashMap<String, ExtCommunitySet>,
    pub large_community_sets: HashMap<String, LargeCommunitySet>,
    pub tunnel_sets: HashMap<String, TunnelSet>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrefixSet {
    pub name: String,
    pub prefixes: Vec<PrefixMatch>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrefixMatch {
    pub network: IpNetwork,
    pub min_len: u8,
    pub max_len: u8,
}

impl PrefixMatch {
    /// Create new PrefixMatch from config, parsing and validating the prefix and masklength range
    pub fn new(config: &PrefixMatchConfig) -> Result<Self, String> {
        // Parse the base prefix
        let network = IpNetwork::from_str(&config.prefix)
            .map_err(|e| format!("invalid prefix '{}': {}", config.prefix, e))?;

        let prefix_len = match &network {
            IpNetwork::V4(net) => net.prefix_length,
            IpNetwork::V6(net) => net.prefix_length,
        };

        let max_len = match &network {
            IpNetwork::V4(_) => 32,
            IpNetwork::V6(_) => 128,
        };

        // Parse masklength range
        let (min_len, max_len) = if let Some(ref range_str) = config.masklength_range {
            parse_masklength_range(range_str, prefix_len, max_len)?
        } else {
            // No range specified -> exact match
            (prefix_len, prefix_len)
        };

        Ok(PrefixMatch {
            network,
            min_len,
            max_len,
        })
    }

    /// Check if a prefix matches this prefix match (within network and length range)
    pub fn contains(&self, prefix: &IpNetwork) -> bool {
        // Check if prefix length is in range
        let prefix_len = prefix.prefix_len();
        if prefix_len < self.min_len || prefix_len > self.max_len {
            return false;
        }

        // Check if prefix is within network
        self.network.contains(prefix)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NeighborSet {
    pub name: String,
    pub neighbors: Vec<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct AsPathSet {
    pub name: String,
    pub patterns: Vec<Regex>,
}

// Manual PartialEq for AsPathSet since Regex doesn't implement PartialEq
impl PartialEq for AsPathSet {
    fn eq(&self, other: &Self) -> bool {
        if self.name != other.name || self.patterns.len() != other.patterns.len() {
            return false;
        }
        // Compare regex pattern strings
        self.patterns
            .iter()
            .zip(other.patterns.iter())
            .all(|(a, b)| a.as_str() == b.as_str())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommunitySet {
    pub name: String,
    pub communities: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExtCommunitySet {
    pub name: String,
    pub ext_communities: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LargeCommunitySet {
    pub name: String,
    pub large_communities: Vec<LargeCommunity>,
}

/// Tunnels that policy and origination attach (RFC 9012).
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelSet {
    pub name: String,
    /// Tunnels for the Tunnel Encapsulation attribute.
    pub tunnels: Vec<Tunnel>,
    /// Barebones tunnels, as Encapsulation extended communities (RFC 9012
    /// Section 4.1).
    pub encap_communities: Vec<u64>,
}

impl TunnelSet {
    pub fn new(config: &TunnelSetConfig) -> Result<Self, String> {
        // `set tunnel-encap remove` would name the set
        if matches!(config.name.as_str(), "remove" | "remove-type") {
            return Err(format!("tunnel-set name '{}' is reserved", config.name));
        }
        let mut set = TunnelSet {
            name: config.name.clone(),
            tunnels: Vec::new(),
            encap_communities: Vec::new(),
        };
        for tunnel in &config.tunnels {
            if is_barebones(tunnel) {
                let community = from_encapsulation(IP_IN_IP);
                if !set.encap_communities.contains(&community) {
                    set.encap_communities.push(community);
                }
                continue;
            }
            let endpoint = match tunnel.endpoint {
                TunnelEndpointConfig::NextHop => TunnelEndpoint::NextHop,
                // RFC 9012 Section 3.1: such an endpoint makes the tunnel invalid
                TunnelEndpointConfig::Addr(addr) if is_martian(addr) => {
                    return Err(format!(
                        "tunnel-set '{}': endpoint {} is a special-purpose address",
                        config.name, addr
                    ));
                }
                TunnelEndpointConfig::Addr(addr) => TunnelEndpoint::Addr(addr),
            };
            let mut built = Tunnel::new_ip_in_ip(endpoint);
            for color in &tunnel.colors {
                built = built.with_color(*color);
            }
            for protocol in &tunnel.protocols {
                built = built.with_protocol(match protocol {
                    TunnelProtocol::Ipv4 => ETHERTYPE_IPV4,
                    TunnelProtocol::Ipv6 => ETHERTYPE_IPV6,
                });
            }
            if let Some(ds) = tunnel.ds {
                built = built.with_ds(ds);
            }
            set.tunnels.push(built);
        }
        Ok(set)
    }

    /// Replace the tunnels in `attrs`, attribute and Encapsulation extended
    /// communities, with this set's.
    pub fn attach(&self, attrs: &mut PathAttrs) {
        attrs
            .extended_communities
            .retain(|ec| !is_encapsulation(*ec));
        attrs
            .extended_communities
            .extend_from_slice(&self.encap_communities);
        attrs.tunnel_encap = (!self.tunnels.is_empty()).then(|| {
            Arc::new(TunnelEncap {
                tunnels: self.tunnels.clone(),
            })
        });
    }
}

/// A tunnel to the next hop with no other sub-TLV (RFC 9012 Section 4.1).
fn is_barebones(tunnel: &TunnelConfig) -> bool {
    tunnel.endpoint == TunnelEndpointConfig::NextHop
        && tunnel.colors.is_empty()
        && tunnel.protocols.is_empty()
        && tunnel.ds.is_none()
}

impl DefinedSets {
    /// Create new DefinedSets from config, validating and compiling all sets
    pub fn new(config: &DefinedSetsConfig) -> Result<Self, String> {
        let mut sets = DefinedSets::default();

        // Build prefix sets
        for prefix_set in &config.prefix_sets {
            let mut prefixes = Vec::new();
            for pm in &prefix_set.prefixes {
                prefixes.push(PrefixMatch::new(pm)?);
            }
            sets.prefix_sets.insert(
                prefix_set.name.clone(),
                PrefixSet {
                    name: prefix_set.name.clone(),
                    prefixes,
                },
            );
        }

        // Build neighbor sets
        for neighbor_set in &config.neighbor_sets {
            let mut neighbors = Vec::new();
            for neighbor_str in &neighbor_set.neighbors {
                let addr = IpAddr::from_str(neighbor_str).map_err(|e| {
                    format!(
                        "neighbor-set '{}': invalid IP '{}': {}",
                        neighbor_set.name, neighbor_str, e
                    )
                })?;
                neighbors.push(addr);
            }
            sets.neighbor_sets.insert(
                neighbor_set.name.clone(),
                NeighborSet {
                    name: neighbor_set.name.clone(),
                    neighbors,
                },
            );
        }

        // Build AS path sets
        for as_path_set in &config.as_path_sets {
            let mut patterns = Vec::new();
            for pattern_str in &as_path_set.patterns {
                let regex = Regex::new(pattern_str).map_err(|e| {
                    format!(
                        "as-path-set '{}': invalid regex '{}': {}",
                        as_path_set.name, pattern_str, e
                    )
                })?;
                patterns.push(regex);
            }
            sets.as_path_sets.insert(
                as_path_set.name.clone(),
                AsPathSet {
                    name: as_path_set.name.clone(),
                    patterns,
                },
            );
        }

        // Build community sets
        for community_set in &config.community_sets {
            let mut communities = Vec::new();
            for community_str in &community_set.communities {
                let value = parse_community(community_str).map_err(|e| {
                    format!(
                        "community-set '{}': invalid community '{}': {}",
                        community_set.name, community_str, e
                    )
                })?;
                communities.push(value);
            }
            sets.community_sets.insert(
                community_set.name.clone(),
                CommunitySet {
                    name: community_set.name.clone(),
                    communities,
                },
            );
        }

        // Build extended community sets
        for ext_community_set in &config.ext_community_sets {
            let mut ext_communities = Vec::new();
            for ext_community_str in &ext_community_set.ext_communities {
                let value =
                    crate::bgp::wire::ext_community::parse_extended_community(ext_community_str)
                        .map_err(|e| {
                            format!(
                                "ext-community-set '{}': invalid extended community '{}': {}",
                                ext_community_set.name, ext_community_str, e
                            )
                        })?;
                ext_communities.push(value);
            }
            sets.ext_community_sets.insert(
                ext_community_set.name.clone(),
                ExtCommunitySet {
                    name: ext_community_set.name.clone(),
                    ext_communities,
                },
            );
        }

        // Build large community sets
        for large_community_set in &config.large_community_sets {
            let mut large_communities = Vec::new();
            for large_community_str in &large_community_set.large_communities {
                let value =
                    crate::bgp::wire::large_community::parse_large_community(large_community_str)
                        .map_err(|e| {
                        format!(
                            "large-community-set '{}': invalid large community '{}': {}",
                            large_community_set.name, large_community_str, e
                        )
                    })?;
                large_communities.push(value);
            }
            sets.large_community_sets.insert(
                large_community_set.name.clone(),
                LargeCommunitySet {
                    name: large_community_set.name.clone(),
                    large_communities,
                },
            );
        }

        for tunnel_set in &config.tunnel_sets {
            sets.tunnel_sets
                .insert(tunnel_set.name.clone(), TunnelSet::new(tunnel_set)?);
        }

        Ok(sets)
    }

    /// Check if a set with given name exists for the specified type
    pub fn contains(&self, set_type: DefinedSetType, name: &str) -> bool {
        match set_type {
            DefinedSetType::PrefixSet => self.prefix_sets.contains_key(name),
            DefinedSetType::AsPathSet => self.as_path_sets.contains_key(name),
            DefinedSetType::CommunitySet => self.community_sets.contains_key(name),
            DefinedSetType::ExtCommunitySet => self.ext_community_sets.contains_key(name),
            DefinedSetType::LargeCommunitySet => self.large_community_sets.contains_key(name),
            DefinedSetType::NeighborSet => self.neighbor_sets.contains_key(name),
        }
    }

    /// Remove a set with given name for the specified type, returns true if removed
    pub fn remove(&mut self, set_type: DefinedSetType, name: &str) -> bool {
        match set_type {
            DefinedSetType::PrefixSet => self.prefix_sets.remove(name).is_some(),
            DefinedSetType::AsPathSet => self.as_path_sets.remove(name).is_some(),
            DefinedSetType::CommunitySet => self.community_sets.remove(name).is_some(),
            DefinedSetType::ExtCommunitySet => self.ext_community_sets.remove(name).is_some(),
            DefinedSetType::LargeCommunitySet => self.large_community_sets.remove(name).is_some(),
            DefinedSetType::NeighborSet => self.neighbor_sets.remove(name).is_some(),
        }
    }

    /// Clear all sets of the specified type
    pub fn clear(&mut self, set_type: DefinedSetType) {
        match set_type {
            DefinedSetType::PrefixSet => self.prefix_sets.clear(),
            DefinedSetType::AsPathSet => self.as_path_sets.clear(),
            DefinedSetType::CommunitySet => self.community_sets.clear(),
            DefinedSetType::ExtCommunitySet => self.ext_community_sets.clear(),
            DefinedSetType::LargeCommunitySet => self.large_community_sets.clear(),
            DefinedSetType::NeighborSet => self.neighbor_sets.clear(),
        }
    }
}

/// Parse community string in format "65000:100" or decimal
fn parse_community(s: &str) -> Result<u32, String> {
    // Try decimal format first
    if let Ok(val) = s.parse::<u32>() {
        return Ok(val);
    }

    // Try "65000:100" format
    if let Some((high, low)) = s.split_once(':') {
        let high_val = high
            .parse::<u16>()
            .map_err(|_| format!("invalid high part '{}'", high))?;
        let low_val = low
            .parse::<u16>()
            .map_err(|_| format!("invalid low part '{}'", low))?;
        return Ok((high_val as u32) << 16 | (low_val as u32));
    }

    Err(format!(
        "invalid community format '{}' (expected '65000:100' or decimal)",
        s
    ))
}

/// Parse masklength range string
/// Formats:
/// - "exact" -> (prefix_len, prefix_len)
/// - "21..24" -> (21, 24)
/// - "..24" -> (prefix_len, 24)
/// - "21.." -> (21, max_len)
fn parse_masklength_range(s: &str, prefix_len: u8, max_len: u8) -> Result<(u8, u8), String> {
    if s == "exact" {
        return Ok((prefix_len, prefix_len));
    }

    if let Some((min_str, max_str)) = s.split_once("..") {
        let min = if min_str.is_empty() {
            prefix_len
        } else {
            min_str
                .parse::<u8>()
                .map_err(|_| format!("invalid min length '{}'", min_str))?
        };

        let max = if max_str.is_empty() {
            max_len
        } else {
            max_str
                .parse::<u8>()
                .map_err(|_| format!("invalid max length '{}'", max_str))?
        };

        if min > max {
            return Err(format!("min length {} > max length {}", min, max));
        }

        if min < prefix_len {
            return Err(format!("min length {} < prefix length {}", min, prefix_len));
        }

        if max > max_len {
            return Err(format!("max length {} > max allowed {}", max, max_len));
        }

        return Ok((min, max));
    }

    Err(format!("invalid masklength range format '{}'", s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Ipv4Net;
    use std::net::Ipv4Addr;

    #[test]
    fn test_parse_community() {
        // Decimal format
        assert_eq!(parse_community("65536").unwrap(), 65536);

        // AS:NN format
        assert_eq!(parse_community("65000:100").unwrap(), (65000 << 16) | 100);

        // Invalid formats
        assert!(parse_community("invalid").is_err());
        assert!(parse_community("65000:").is_err());
        assert!(parse_community(":100").is_err());
    }

    #[test]
    fn test_parse_masklength_range_exact() {
        let (min, max) = parse_masklength_range("exact", 24, 32).unwrap();
        assert_eq!(min, 24);
        assert_eq!(max, 24);
    }

    #[test]
    fn test_parse_masklength_range_explicit() {
        let (min, max) = parse_masklength_range("16..24", 8, 32).unwrap();
        assert_eq!(min, 16);
        assert_eq!(max, 24);
    }

    #[test]
    fn test_parse_masklength_range_le() {
        let (min, max) = parse_masklength_range("..24", 16, 32).unwrap();
        assert_eq!(min, 16);
        assert_eq!(max, 24);
    }

    #[test]
    fn test_parse_masklength_range_ge() {
        let (min, max) = parse_masklength_range("16..", 8, 32).unwrap();
        assert_eq!(min, 16);
        assert_eq!(max, 32);
    }

    #[test]
    fn test_prefix_match_contains() {
        let compiled = PrefixMatch {
            network: IpNetwork::V4(Ipv4Net {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix_length: 8,
            }),
            min_len: 16,
            max_len: 24,
        };

        // Within range
        let prefix16 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 1, 0, 0),
            prefix_length: 16,
        });
        assert!(compiled.contains(&prefix16));

        let prefix24 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 1, 1, 0),
            prefix_length: 24,
        });
        assert!(compiled.contains(&prefix24));

        // Too short
        let prefix8 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix_length: 8,
        });
        assert!(!compiled.contains(&prefix8));

        // Too long
        let prefix32 = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(10, 1, 1, 1),
            prefix_length: 32,
        });
        assert!(!compiled.contains(&prefix32));

        // Outside network
        let outside = IpNetwork::V4(Ipv4Net {
            addr: Ipv4Addr::new(192, 168, 0, 0),
            prefix_length: 16,
        });
        assert!(!compiled.contains(&outside));
    }

    #[test]
    fn test_compile_defined_sets() {
        let config = DefinedSetsConfig {
            prefix_sets: vec![PrefixSetConfig {
                name: "test-set".to_string(),
                prefixes: vec![PrefixMatchConfig {
                    prefix: "10.0.0.0/8".to_string(),
                    masklength_range: Some("16..24".to_string()),
                }],
            }],
            neighbor_sets: vec![NeighborSetConfig {
                name: "test-neighbors".to_string(),
                neighbors: vec!["10.0.0.1".to_string()],
            }],
            as_path_sets: vec![AsPathSetConfig {
                name: "test-as-path".to_string(),
                patterns: vec!["_65001$".to_string()],
            }],
            community_sets: vec![CommunitySetConfig {
                name: "test-community".to_string(),
                communities: vec!["65000:100".to_string()],
            }],
            ext_community_sets: vec![],
            large_community_sets: vec![],
            tunnel_sets: vec![],
        };

        let sets = DefinedSets::new(&config).unwrap();

        assert!(sets.prefix_sets.contains_key("test-set"));
        assert!(sets.neighbor_sets.contains_key("test-neighbors"));
        assert!(sets.as_path_sets.contains_key("test-as-path"));
        assert!(sets.community_sets.contains_key("test-community"));
    }

    #[test]
    fn test_tunnel_set() {
        let config = TunnelSetConfig {
            name: "edge".to_string(),
            tunnels: vec![
                TunnelConfig {
                    endpoint: TunnelEndpointConfig::Addr("10.0.0.10".parse().unwrap()),
                    colors: vec![10, 20],
                    protocols: vec![TunnelProtocol::Ipv4, TunnelProtocol::Ipv6],
                    ds: Some(46),
                },
                // Not barebones: it has a color
                TunnelConfig {
                    endpoint: TunnelEndpointConfig::NextHop,
                    colors: vec![30],
                    protocols: vec![],
                    ds: None,
                },
                // Barebones, twice: one community
                TunnelConfig {
                    endpoint: TunnelEndpointConfig::NextHop,
                    colors: vec![],
                    protocols: vec![],
                    ds: None,
                },
                TunnelConfig {
                    endpoint: TunnelEndpointConfig::NextHop,
                    colors: vec![],
                    protocols: vec![],
                    ds: None,
                },
            ],
        };
        let set = TunnelSet::new(&config).unwrap();
        assert_eq!(
            set.tunnels,
            vec![
                Tunnel::new_ip_in_ip(TunnelEndpoint::Addr("10.0.0.10".parse().unwrap()))
                    .with_color(10)
                    .with_color(20)
                    .with_protocol(ETHERTYPE_IPV4)
                    .with_protocol(ETHERTYPE_IPV6)
                    .with_ds(46),
                Tunnel::new_ip_in_ip(TunnelEndpoint::NextHop).with_color(30),
            ]
        );
        assert_eq!(set.encap_communities, vec![from_encapsulation(IP_IN_IP)]);
    }

    #[test]
    fn test_tunnel_set_errors() {
        let tunnel = |endpoint: &str| TunnelConfig {
            endpoint: TunnelEndpointConfig::Addr(endpoint.parse().unwrap()),
            colors: vec![],
            protocols: vec![],
            ds: None,
        };
        let cases = [
            (
                "t",
                "127.0.0.1",
                "tunnel-set 't': endpoint 127.0.0.1 is a special-purpose address",
            ),
            (
                "t",
                "192.0.2.1",
                "tunnel-set 't': endpoint 192.0.2.1 is a special-purpose address",
            ),
            ("remove", "10.0.0.1", "tunnel-set name 'remove' is reserved"),
            (
                "remove-type",
                "10.0.0.1",
                "tunnel-set name 'remove-type' is reserved",
            ),
        ];
        for (name, endpoint, want) in cases {
            let config = DefinedSetsConfig {
                tunnel_sets: vec![TunnelSetConfig {
                    name: name.to_string(),
                    tunnels: vec![tunnel(endpoint)],
                }],
                ..Default::default()
            };
            assert_eq!(DefinedSets::new(&config).unwrap_err(), want);
        }
    }
}
