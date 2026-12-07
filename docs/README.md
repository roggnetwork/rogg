# rogg docs

rogg is a routing stack written in async Rust. BGP is the first protocol.

- **rogg-bgpd** - BGP daemon. Reads `rogg.conf`, listens for peers and gRPC, streams to BMP collectors.
- **ggsh** - gg shell. Interactive and scripting client; speaks gRPC to `rogg-bgpd` and rewrites `rogg.conf` on commit.
- **rogg** - Rust library. Runs BGP inside your own program.

## Using rogg

- [Configuration](configuration.md) - `rogg.conf` reference
- [Policy](policy.md) - import and export policies, defined sets
- [ggsh Reference](cli-reference.md) - the gg shell
- [Metrics](metrics.md) - telemetry sinks and the metric reference
- [Rust Library](library.md) - run BGP from Rust code

## Developing rogg

- [Contributing](contributing.md) - dev setup, building and testing
- [Testing](testing.md) - how to write tests
- [Architecture](architecture.md) - BGP internals

## Protocol Support

- **RFC 1997** - BGP Communities Attribute
- **RFC 2385** - Protection of BGP Sessions via the TCP MD5 Signature Option
- **RFC 2918** - Route Refresh Capability for BGP-4
- **RFC 4271** - A Border Gateway Protocol 4 (BGP-4)
- **RFC 4360** - BGP Extended Communities Attribute
- **RFC 4456** - BGP Route Reflection
- **RFC 4486** - Subcodes for BGP Cease Notification Message
- **RFC 4724** - Graceful Restart Mechanism for BGP
- **RFC 4760** - Multiprotocol Extensions for BGP-4
- **RFC 5082** - The Generalized TTL Security Mechanism (GTSM)
- **RFC 6286** - Autonomous-System-Wide Unique BGP Identifier for BGP-4
- **RFC 6793** - BGP Support for Four-Octet Autonomous System (AS) Number Space
- **RFC 6811** - BGP Prefix Origin Validation (RPKI)
- **RFC 7313** - Enhanced Route Refresh Capability for BGP-4
- **RFC 7606** - Revised Error Handling for BGP UPDATE Messages
- **RFC 7854** - BGP Monitoring Protocol (BMP)
- **RFC 7911** - Advertisement of Multiple Paths in BGP (ADD-PATH)
- **RFC 7947** - Internet Exchange BGP Route Server
- **RFC 8092** - BGP Large Communities Attribute
- **RFC 8097** - BGP Prefix Origin Validation State Extended Community
- **RFC 8210** - The Resource Public Key Infrastructure (RPKI) to Router Protocol
- **RFC 8212** - Default External BGP (EBGP) Route Propagation Behavior without Policies
- **RFC 8326** - Graceful BGP Session Shutdown
- **RFC 8950** - Advertising IPv4 Network Layer Reachability Information (NLRI) with an IPv6 Next Hop
- **RFC 9494** - Long-Lived Graceful Restart for BGP
- **RFC 9552** - Distribution of Link-State and Traffic Engineering Information Using BGP
