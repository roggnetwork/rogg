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

// A whole rogg-bgpd in process, driven over TCP. Each input is one session
// from an eBGP peer (127.0.0.1, AS 65002): byte 0 picks the capabilities in
// its OPEN (1 = 4-byte ASN, 2 = ADD-PATH, 8 = enhanced route refresh, 16 =
// extended next hop), then come messages as [type][length u16][body], sent
// after the session is up (type 255 sends the body as raw bytes, header and
// all). Then the peer hangs up.
//
// A second eBGP peer (127.0.0.2, AS 65003) stays up the whole time and reads
// everything rogg sends it. Checks:
// - nothing in rogg panics (a peer's message must not kill a task);
// - rogg never resets the observer's session, and everything it sends the
//   observer parses, carries AS 65001 first, no LOCAL_PREF, ORIGINATOR_ID or
//   CLUSTER_LIST, and only unrecognized attributes that are optional
//   transitive with the Partial bit set (RFC 4271 Section 5, RFC 4456);
// - once the fuzzed peer is gone, none of its routes stay in the Loc-RIB.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rogg::bgp::table::{PathAttrs, RouteKey};
use rogg::bgp::wire::msg::AfiSafiMask;
use rogg::bgp::wire::msg::{BgpMessage, MessageFormat};
use rogg::bgp::wire::msg_update_types::{AsPathSegmentType, NextHopAddr, PathAttrValue};
use rogg::bgp::{BgpState, Server, Table};
use rogg::conf::bgp::BgpConfig;
use rogg::net::{IpNetwork, Ipv4Net};
use rogg_fuzz::{check, full, hex};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::runtime::Runtime;
use tokio::time::{sleep, timeout, Instant};

const CONFIG: &str = "
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr 127.0.0.1:0
  peer peer1 {
    addr 127.0.0.1
    remote-as 65002
    passive true
    idle-hold-time-secs 0
    damp-peer-oscillations false
    tunnel-encap-accept true
    min-route-advertisement-interval-secs 0
    family ipv4 unicast {
      import policy all
      export policy all
    }
    family ipv6 unicast {
      import policy all
      export policy all
    }
  }
  peer peer2 {
    addr 127.0.0.2
    remote-as 65003
    passive true
    tunnel-encap-send true
    min-route-advertisement-interval-secs 0
    family ipv4 unicast {
      import policy all
      export policy all
    }
    family ipv6 unicast {
      import policy all
      export policy all
    }
  }
  policy all {
    default accept
  }
}
";

const FUZZED: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
const OBSERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
const OBSERVER_FORMAT: MessageFormat = MessageFormat {
    use_4byte_asn: true,
    add_path: AfiSafiMask::NONE,
    afi_safis: AfiSafiMask::ALL,
    is_ebgp: true,
    enhanced_rr: false,
    extended_next_hop: AfiSafiMask::NONE,
};
const WAIT: Duration = Duration::from_secs(3);

struct Harness {
    runtime: Runtime,
    server: Server,
    port: u16,
    /// Sentinel prefixes the observer has seen announced.
    seen: Mutex<mpsc::Receiver<Ipv4Addr>>,
}

fn open(asn: u16, bgp_id: [u8; 4], flags: u8) -> Vec<u8> {
    let mut caps: Vec<u8> = vec![1, 4, 0, 1, 0, 1, 1, 4, 0, 2, 0, 1];
    if flags & 1 != 0 {
        caps.extend([65, 4, 0, 0]);
        caps.extend(asn.to_be_bytes());
    }
    if flags & 2 != 0 {
        caps.extend([69, 8, 0, 1, 1, 3, 0, 2, 1, 3]);
    }
    if flags & 8 != 0 {
        caps.extend([2, 0, 70, 0]);
    }
    if flags & 16 != 0 {
        caps.extend([5, 6, 0, 1, 0, 1, 0, 2]);
    }
    let mut body = vec![4];
    body.extend(asn.to_be_bytes());
    body.extend([0, 0]); // hold time 0: no keepalives
    body.extend(bgp_id);
    body.push(caps.len() as u8 + 2);
    body.extend([2, caps.len() as u8]);
    body.extend(caps);
    full(1, &body)
}

async fn read_message(stream: &mut TcpStream) -> Option<(u8, Vec<u8>, Vec<u8>)> {
    let mut header = [0u8; 19];
    stream.read_exact(&mut header).await.ok()?;
    let len = u16::from_be_bytes([header[16], header[17]]) as usize;
    let mut body = vec![0u8; len.checked_sub(19)?];
    stream.read_exact(&mut body).await.ok()?;
    let mut whole = header.to_vec();
    whole.extend(&body);
    Some((header[18], body, whole))
}

/// Connects to rogg from `local`, or from 127.0.0.1 without binding first,
/// so connect() can reuse ports in TIME_WAIT (net.ipv4.tcp_tw_reuse).
async fn connect(local: Option<IpAddr>, port: u16) -> Option<TcpStream> {
    let socket = TcpSocket::new_v4().ok()?;
    if let Some(local) = local {
        socket.set_reuseaddr(true).ok()?;
        socket.bind(SocketAddr::new(local, 0)).ok()?;
    }
    timeout(WAIT, socket.connect(SocketAddr::new(FUZZED, port)))
        .await
        .ok()?
        .ok()
}

/// Sends OPEN and KEEPALIVE and reads rogg's. False if rogg hangs up.
async fn handshake(stream: &mut TcpStream, open: &[u8]) -> bool {
    if stream.write_all(open).await.is_err() || stream.write_all(&full(4, &[])).await.is_err() {
        return false;
    }
    let mut got_open = false;
    while let Ok(Some((kind, _, _))) = timeout(WAIT, read_message(stream)).await {
        match kind {
            1 => got_open = true,
            4 if got_open => return true,
            _ => return false,
        }
    }
    false
}

fn check_observed(kind: u8, body: Vec<u8>, whole: &[u8]) -> Option<Ipv4Addr> {
    check!(
        "observer-reset",
        kind != 3,
        "rogg sent the observer a NOTIFICATION: {}",
        hex(whole)
    );
    let msg = BgpMessage::from_bytes(kind, body, whole, OBSERVER_FORMAT, &[]);
    check!(
        "observer-parse",
        msg.is_ok(),
        "rogg sent the observer a message it can't parse: {:?}\n{}",
        msg.as_ref().err(),
        hex(whole)
    );
    let Ok(BgpMessage::Update(update)) = msg else {
        return None;
    };
    if update.nlri_list().is_empty() {
        return None;
    }
    for attr in update.path_attributes() {
        match &attr.value {
            PathAttrValue::LocalPref(_)
            | PathAttrValue::OriginatorId(_)
            | PathAttrValue::ClusterList(_) => {
                check!(
                    "observer-ibgp-attr",
                    false,
                    "eBGP UPDATE carries {:?}: {}",
                    attr.value,
                    hex(whole)
                );
            }
            PathAttrValue::Unknown {
                type_code, flags, ..
            } => {
                check!(
                    "observer-unknown-attr",
                    flags & 0xc0 == 0xc0 && flags & 0x20 != 0,
                    "forwarded unrecognized attribute {type_code} with flags {flags:#04x}: {}",
                    hex(whole)
                );
            }
            _ => {}
        }
    }
    let first = update.as_path().and_then(|segments| {
        let segment = segments.first()?;
        (segment.segment_type == AsPathSegmentType::AsSequence)
            .then(|| segment.asn_list.first().copied())?
    });
    check!(
        "observer-as-path",
        first == Some(65001),
        "eBGP UPDATE doesn't start AS_PATH with 65001: {:?}\n{}",
        update.as_path(),
        hex(whole)
    );
    update
        .nlri_list()
        .iter()
        .find_map(|nlri| match nlri.prefix {
            IpNetwork::V4(net) if net.addr.octets()[..3] == [198, 51, 100] => Some(net.addr),
            _ => None,
        })
}

fn harness() -> &'static Harness {
    static HARNESS: OnceLock<Harness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (tx, seen) = mpsc::channel();
        let (server, port) = runtime.block_on(async {
            let config = BgpConfig::from_conf_str(CONFIG).expect("config");
            let server = Server::start(config).await.expect("server start");
            let port = server.server_info().await.expect("server info").listen_port;
            let mut observer = connect(Some(OBSERVER), port)
                .await
                .expect("observer connect");
            assert!(
                handshake(&mut observer, &open(65003, [3, 3, 3, 3], 1)).await,
                "observer handshake"
            );
            tokio::spawn(async move {
                while let Some((kind, body, whole)) = read_message(&mut observer).await {
                    if let Some(sentinel) = check_observed(kind, body, &whole) {
                        let _ = tx.send(sentinel);
                    }
                }
                panic!("[observer-reset] rogg closed the observer's session");
            });
            (server, port)
        });
        Harness {
            runtime,
            server,
            port,
            seen: Mutex::new(seen),
        }
    })
}

async fn peer_state(server: &Server, addr: IpAddr) -> Option<BgpState> {
    server.peer(addr).await.ok().map(|peer| peer.state)
}

async fn wait_for(what: &str, mut done: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done().await {
        check!(
            &format!("session-stuck:{what}"),
            Instant::now() < deadline,
            "timed out waiting until {what}"
        );
        if Instant::now() >= deadline {
            return;
        }
        sleep(Duration::from_millis(1)).await;
    }
}

async fn run(harness: &Harness, data: &[u8]) {
    let server = &harness.server;
    wait_for("the fuzzed peer can connect", async || {
        matches!(
            peer_state(server, FUZZED).await,
            Some(BgpState::Active | BgpState::Idle)
        )
    })
    .await;
    let Some(mut stream) = connect(None, harness.port).await else {
        return;
    };
    if !handshake(&mut stream, &open(65002, [2, 2, 2, 2], data[0])).await {
        return;
    }
    let mut rest = &data[1..];
    let mut sent = Vec::new();
    while let Some((&[kind, hi, lo], tail)) = rest.split_first_chunk::<3>() {
        let len = (usize::from(hi) << 8 | usize::from(lo)).min(tail.len());
        let body = &tail[..len];
        rest = &tail[len..];
        if kind == 255 {
            sent.extend_from_slice(body);
        } else {
            sent.extend(full(kind, body));
        }
    }
    let _ = stream.write_all(&sent).await;
    let _ = stream.shutdown().await;
    // Drain what rogg sends until it closes the session.
    let mut sink = vec![0u8; 65536];
    let _ = timeout(WAIT, async {
        while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
    })
    .await;
    drop(stream);
    wait_for("the fuzzed peer is down", async || {
        !matches!(
            peer_state(server, FUZZED).await,
            Some(BgpState::Established) | None
        )
    })
    .await;
    wait_for("the fuzzed peer's routes are gone", async || {
        let routes = server.routes(Table::Loc, None).await.unwrap_or_default();
        !routes
            .iter()
            .any(|route| route.paths.iter().any(|path| path.is_from_peer(FUZZED)))
    })
    .await;
    let leaked: Vec<_> = server
        .routes(Table::Loc, None)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|route| route.paths.iter().any(|path| path.is_from_peer(FUZZED)))
        .map(|route| route.key)
        .collect();
    check!(
        "session-rib-leak",
        leaked.is_empty(),
        "routes from the fuzzed peer outlive its session: {leaked:?}\ninput: {}",
        hex(data)
    );
}

/// Announces a sentinel route and waits until the observer has it, so
/// everything rogg sent for this input has been checked.
async fn drain(harness: &Harness, n: u32) {
    let addr = Ipv4Addr::new(198, 51, 100, (n % 250) as u8);
    let key = RouteKey::Prefix(IpNetwork::V4(Ipv4Net {
        addr,
        prefix_length: 32,
    }));
    let attrs = PathAttrs::local(NextHopAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 1)));
    let _ = harness.server.add_route(key.clone(), attrs).await;
    let deadline = Instant::now() + WAIT;
    loop {
        let next = harness
            .seen
            .lock()
            .map(|seen| seen.try_recv())
            .unwrap_or(Err(mpsc::TryRecvError::Disconnected));
        match next {
            Ok(seen) if seen == addr => break,
            Ok(_) => continue,
            Err(_) if Instant::now() < deadline => sleep(Duration::from_millis(1)).await,
            Err(_) => {
                check!(
                    "session-stuck:observer",
                    false,
                    "the observer never got sentinel {addr}"
                );
                break;
            }
        }
    }
    let _ = harness.server.remove_route(key).await;
}

fuzz_target!(|data: &[u8]| {
    static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if data.is_empty() || data.len() > 16384 {
        return;
    }
    let harness = harness();
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    harness.runtime.block_on(async {
        run(harness, data).await;
        drain(harness, n).await;
    });
});
