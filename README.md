# rogg

A memory-safe, fast, observable routing stack written in Rust. It runs [AS4242423930](https://dn42.roggnetwork.com/) on dn42.

* **rogg-bgpd** - BGP (Border Gateway Protocol) daemon
* **ggsh** - "gg shell" for managing rogg
* **rogg** - Rust library to run the protocols in your own program

## Features

- **Observable.** Native metrics as CloudWatch EMF, JSON, or Prometheus. No sidecar needed.
- **Programmable.** A gRPC API for peers, routes, and policy, or run BGP inside your own Rust program.
- **Memory-safe.** Written in Rust.
- **Operable.** ggsh shows and configures state. The daemon owns its config file and every change goes through its API.

## Get Started

Download the [latest release](https://github.com/roggnetwork/rogg/releases/latest) for your platform:

```bash
VERSION=v0.7.0
curl -LO https://github.com/roggnetwork/rogg/releases/download/$VERSION/rogg-$VERSION-x86_64-linux.tar.gz
tar xzf rogg-$VERSION-x86_64-linux.tar.gz --strip-components=1
```

Create a config file:

```bash
cat > rogg.conf <<'EOF'
service bgp {
  asn 65000
  router-id 1.1.1.1
  listen-addr 0.0.0.0:17900

  peer upstream {
    address 192.168.1.1
    remote-as 65001
    port 17900
  }
}
EOF
```

Start the daemon:

```bash
./rogg-bgpd --config rogg.conf
```

In another terminal, use **ggsh** to manage it:

```
$ ./ggsh
ggsh> show bgp summary
BGP router listening on 0.0.0.0:17900
RIB entries 1200, 2400 paths
Peers 2, 2 established

Neighbor             AS            MsgRcvd  MsgSent  State/PfxRcd
10.0.0.1             65001            4821     3200  Established

ggsh> show bgp routes
> 10.0.0.0/24
    via 10.0.0.1  lp 100  path 65001  [best]

ggsh> exit
```

For scripting: `./ggsh show bgp summary`

### Other Ways

Build from source, with the `rogg.conf` from above:

```bash
git clone https://github.com/roggnetwork/rogg.git
cd rogg
make
./target/release/rogg-bgpd --config ../rogg.conf
```

Or use Docker. The image runs `rogg-bgpd` with `/etc/rogg/rogg.conf`:

```bash
cat > rogg.conf <<'EOF'
service bgp {
  asn 65000
  router-id 1.1.1.1
  listen-addr 0.0.0.0:179
}
EOF
docker run --mount type=bind,src="$PWD/rogg.conf",dst=/etc/rogg/rogg.conf roggnetwork/rogg
```

Or two peered routers with Docker Compose:

```bash
curl -LO https://raw.githubusercontent.com/roggnetwork/rogg/master/docker/docker-compose.yml
docker compose up -d
docker exec rogg1 ggsh show bgp summary
```

### As a Rust Library

Run BGP in your own program, no daemon or gRPC needed:

```toml
[dependencies]
rogg = { git = "https://github.com/roggnetwork/rogg" }
tokio = { version = "1", features = ["full"] }
```

```rust
use rogg::bgp::{Config, NextHopAddr, PathAttrs, PeerConfig, RouteKey, Server};
use std::net::{IpAddr, Ipv4Addr};

let bgp = Server::start(Config::new(65001, Ipv4Addr::new(1, 1, 1, 1))).await?;
bgp.add_peer(PeerConfig::new("192.0.2.2".parse()?, 65002)).await?;

let next_hop: IpAddr = "192.0.2.1".parse()?;
let prefix = RouteKey::Prefix("10.0.0.0/24".parse()?);
bgp.add_route(prefix, PathAttrs::local(NextHopAddr::from(next_hop))).await?;
```

eBGP peers send and accept no routes until you assign a policy (RFC 8212).
See [docs/content/library.md](docs/content/library.md) and [rogg/examples/add_peer.rs](rogg/examples/add_peer.rs).

## Docs

See [docs/](docs/README.md): configuration, policy, ggsh, metrics and the Rust library.

To contribute, see [docs/content/contributing.md](docs/content/contributing.md).

## License

Apache 2.0.
