// Copyright 2026 bgpgg Authors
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

mod common;

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::{poll_until_ok, Ggrt};
use ggrt::bgp::grpc::proto::{
    add_route_request, extended_community, AddIpRouteRequest, AddRouteRequest, ExtendedCommunity,
    LargeCommunity, Origin, SessionConfig,
};
use tonic::Code;

/// Seed for read-only/show tests: includes a configured peer so
/// `show bgp peers` etc. have something to report.
const SEED_WITH_PEER: &str = "service bgp {
  asn 65042
  router-id 4.4.4.4
  listen-addr 127.0.0.1:0

  peer edge1 {
    addr 192.0.2.1
    remote-as 65043
    tunnel-encap-accept true
  }
}
";

/// Seed for configure-mode tests: peer-free so each test starts from a
/// clean slate and can add/remove peers without colliding.
const SEED_EMPTY: &str = "service bgp {
  asn 65000
  router-id 5.5.5.5
  listen-addr 127.0.0.1:0
}
";

/// Run `cmd` through all three invocation modes and assert each output
/// contains every expected substring. Modes: one-shot (`ggsh show ...`),
/// piped (`echo ... | ggsh`), interactive (PTY-attached prompt).
fn assert_all_modes(ggrt: &Ggrt, cmd: &str, expected: &[&str]) {
    let args: Vec<&str> = cmd.split_whitespace().collect();
    let outs = [
        ("one-shot", ggrt.ggsh_cmd(&args)),
        ("piped", ggrt.ggsh(&format!("{}\n", cmd))),
        ("interactive", ggrt.ggsh_pty_run(cmd)),
    ];
    for (mode, out) in &outs {
        for substr in expected {
            assert!(
                out.contains(substr),
                "{:?} in {} mode missing {:?}: {}",
                cmd,
                mode,
                substr,
                out
            );
        }
    }
}

/// Regression: show commands must work when the RIB is bigger than
/// tonic's 4 MB unary decode limit.
#[tokio::test]
async fn show_bgp_large_table() {
    let ggrt = Ggrt::new(SEED_EMPTY).await;
    let num_routes: u32 = 4000;
    let large_communities: Vec<LargeCommunity> = (0..200)
        .map(|i| LargeCommunity {
            global_admin: 65000,
            local_data_1: i,
            local_data_2: i,
        })
        .collect();
    let routes: Vec<AddRouteRequest> = (0..num_routes)
        .map(|i| AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: format!("10.{}.{}.0/24", i / 256, i % 256),
                next_hop: "192.0.2.1".to_string(),
                origin: Origin::Igp as i32,
                large_communities: large_communities.clone(),
                ..Default::default()
            }))),
        })
        .collect();
    let added = ggrt.client.add_route_stream(routes).await.unwrap();
    assert_eq!(added, num_routes as u64);

    let summary = format!("RIB entries {}, {} paths", num_routes, num_routes);
    let cases: &[(&[&str], &str)] = &[
        (&["show", "bgp", "summary"], &summary),
        (&["show", "bgp", "routes"], "10.15.159.0/24"),
        (
            &["show", "bgp", "routes", "10.15.159.0/24"],
            "10.15.159.0/24",
        ),
        (&["show", "bgp", "routes", "ipv4"], "10.15.159.0/24"),
    ];
    for (args, expected) in cases {
        let out = ggrt.ggsh_cmd(args);
        assert!(out.contains(expected), "{:?} missing {:?}", args, expected);
    }
}

#[tokio::test]
async fn show_version() {
    let ggrt = Ggrt::new(SEED_WITH_PEER).await;
    assert_all_modes(&ggrt, "show version", &["ggsh"]);
}

#[tokio::test]
async fn show_bgp_summary() {
    let ggrt = Ggrt::new(SEED_WITH_PEER).await;
    assert_all_modes(&ggrt, "show bgp summary", &["BGP router listening"]);
}

#[tokio::test]
async fn show_bgp_peers() {
    let ggrt = Ggrt::new(SEED_WITH_PEER).await;
    assert_all_modes(&ggrt, "show bgp peers", &["edge1", "192.0.2.1"]);
}

#[tokio::test]
async fn show_bgp_peer() {
    let ggrt = Ggrt::new(SEED_WITH_PEER).await;
    assert_all_modes(
        &ggrt,
        "show bgp peers edge1",
        &[
            "Address:        192.0.2.1",
            "65043",
            "Uptime:         -",
            "Tunnel Encap:   accept in, filter out",
        ],
    );
    assert_all_modes(&ggrt, "show bgp peers 192.0.2.1", &["Peer: edge1", "65043"]);
}

#[tokio::test]
async fn show_bgp_routes() {
    let ggrt = Ggrt::new(SEED_WITH_PEER).await;
    // No assertion on content -- empty RIB, just verify the command runs
    // cleanly in every mode (the harness asserts exit 0).
    assert_all_modes(&ggrt, "show bgp routes", &[]);
}

/// The Encapsulation extended community shows its tunnel type by name for
/// IP-in-IP (RFC 9012 Section 4.1), and each tunnel of the Tunnel
/// Encapsulation attribute gets a line.
#[tokio::test]
async fn show_bgp_routes_encapsulation() {
    let ggrt = Ggrt::new(
        "service bgp {
  asn 65000
  router-id 5.5.5.5
  listen-addr 127.0.0.1:0
  tunnel-set edge {
    tunnel ip-in-ip {
      endpoint 10.0.0.10
      color 10
      protocol ipv6
      ds 46
    }
    tunnel ip-in-ip {
      endpoint next-hop
      color 20
    }
  }
  originate 10.3.0.0/16 nexthop 192.0.2.1 tunnel-encap edge
}
",
    )
    .await;
    let encap = |tunnel_type| ExtendedCommunity {
        community: Some(extended_community::Community::Encapsulation(
            extended_community::Encapsulation {
                is_transitive: true,
                tunnel_type,
            },
        )),
    };
    let routes: Vec<AddRouteRequest> = [("10.1.0.0/16", 7), ("10.2.0.0/16", 8)]
        .into_iter()
        .map(|(prefix, tunnel_type)| AddRouteRequest {
            route: Some(add_route_request::Route::Ip(Box::new(AddIpRouteRequest {
                prefix: prefix.to_string(),
                next_hop: "192.0.2.1".to_string(),
                origin: Origin::Igp as i32,
                extended_communities: vec![encap(tunnel_type)],
                ..Default::default()
            }))),
        })
        .collect();
    ggrt.client.add_route_stream(routes).await.unwrap();
    assert_all_modes(
        &ggrt,
        "show bgp routes",
        &[
            "10.1.0.0/16",
            "communities: encap:ip-in-ip(7)",
            "10.2.0.0/16",
            "communities: encap:8",
            "10.3.0.0/16",
            "tunnel: ip-in-ip  endpoint 10.0.0.10  color 10  protocol ipv6  ds 46",
            "tunnel: ip-in-ip  endpoint next-hop  color 20",
        ],
    );
}

#[tokio::test]
async fn running_config_round_trips() {
    let ggrt = Ggrt::new(SEED_WITH_PEER).await;
    let cfg = ggrt.running_config().await;
    assert_eq!(cfg.asn, 65042);
}

/// The daemon serves gRPC on a socket that owner and group can use, and
/// removes it on SIGTERM. ggsh then fails and names the socket.
#[tokio::test]
async fn daemon_removes_socket_on_shutdown() {
    let mut ggrt = Ggrt::new(SEED_EMPTY).await;
    let mode = fs::metadata(ggrt.grpc_socket())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o660);

    assert!(ggrt.stop().success());
    assert!(!ggrt.grpc_socket().exists());

    let out = ggrt
        .ggsh_command()
        .args(["show", "bgp", "summary"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&ggrt.grpc_socket().display().to_string()),
        "{}",
        stderr
    );
}

/// Type `exit` at the interactive prompt and the ggsh process exits cleanly.
#[tokio::test]
async fn test_interactive_exit() {
    let ggrt = Ggrt::new(SEED_EMPTY).await;
    let (mut pty, mut child) = ggrt.ggsh_pty();

    // Drain output so ggsh doesn't block on a full PTY buffer (small on BSD).
    let mut reader = pty.try_clone().expect("dup pty");
    let drain = std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while reader.read(&mut chunk).unwrap_or(0) > 0 {}
    });

    std::thread::sleep(Duration::from_millis(300));
    pty.write_all(b"exit\n").unwrap();

    let status = poll_until_ok::<_, _, _, ()>(Duration::from_secs(5), || {
        let polled = child.try_wait().ok().flatten().ok_or(());
        async move { polled }
    })
    .await
    .expect("ggsh did not exit after `exit` command");

    drop(pty);
    let _ = drain.join();
    assert!(status.success(), "ggsh exit -> non-zero status: {}", status);
}

#[tokio::test]
async fn configure_peer_lifecycle() {
    let ggrt = Ggrt::new(SEED_EMPTY).await;

    ggrt.ggsh(
        "configure
service bgp
peer edge10 addr 192.0.2.10
peer edge10 remote-as 65099
commit
",
    );

    let cfg = ggrt.read_ggrt_conf();
    assert!(
        cfg.peers
            .iter()
            .any(|p| p.name == "edge10" && p.addr == "192.0.2.10"),
        "peer not in ggrt.conf: {:?}",
        cfg.peers
    );
    let peers = ggrt.client.get_peers().await.unwrap();
    assert!(
        peers.iter().any(|p| p.addr == "192.0.2.10"),
        "peer not in running: {:?}",
        peers
    );

    ggrt.ggsh(
        "configure
service bgp
peer edge10 remote-as 65100
commit
",
    );
    let cfg = ggrt.read_ggrt_conf();
    let peer = cfg
        .peers
        .iter()
        .find(|p| p.addr == "192.0.2.10")
        .expect("peer present");
    assert_eq!(peer.asn, Some(65100));

    ggrt.ggsh(
        "configure
service bgp
unset peer edge10
commit
",
    );
    let cfg = ggrt.read_ggrt_conf();
    assert!(cfg.peers.is_empty(), "peer still present: {:?}", cfg.peers);
    let peers = ggrt.client.get_peers().await.unwrap();
    assert!(
        !peers.iter().any(|p| p.addr == "192.0.2.10"),
        "peer still running: {:?}",
        peers
    );
}

#[tokio::test]
async fn configure_exit_discards() {
    let ggrt = Ggrt::new(SEED_EMPTY).await;
    let before = fs::read_to_string(ggrt.config_path()).unwrap();

    ggrt.ggsh(
        "configure
service bgp
peer 192.0.2.20 remote-as 65043
exit
exit
",
    );

    let after = fs::read_to_string(ggrt.config_path()).unwrap();
    assert_eq!(before, after, "exit must not touch ggrt.conf");
    assert!(ggrt.client.get_peers().await.unwrap().is_empty());
}

#[tokio::test]
async fn configure_rejects_invalid() {
    let ggrt = Ggrt::new(SEED_EMPTY).await;

    // Bad value -> grammar rejects it -> candidate untouched. We then
    // `exit` instead of `commit` so the candidate is discarded.
    let out = ggrt.ggsh(
        "configure
service bgp
peer 192.0.2.30 remote-as not-a-number
exit
exit
",
    );
    let lower = out.to_lowercase();
    assert!(
        lower.contains("error") || lower.contains("unknown"),
        "expected rejection message, got: {}",
        out
    );

    // The bogus peer was never parsed, so the on-disk and running configs
    // both stay peer-free.
    assert!(ggrt.read_ggrt_conf().peers.is_empty());
    assert!(ggrt.client.get_peers().await.unwrap().is_empty());
}

#[tokio::test]
async fn imperative_call_saves() {
    let ggrt = Ggrt::new(SEED_EMPTY).await;

    ggrt.client
        .add_peer(
            "192.0.2.40".into(),
            Some(SessionConfig {
                asn: Some(65055),
                ..Default::default()
            }),
        )
        .await
        .expect("add_peer");

    let cfg = ggrt.read_ggrt_conf();
    assert!(
        cfg.peers.iter().any(|p| p.addr == "192.0.2.40"),
        "peer not persisted: {:?}",
        cfg.peers
    );
}

/// The daemon rewrites only its own block: comments and other daemons'
/// blocks stay byte for byte. Its own block keeps its order and comments
/// through single calls and ggsh commits.
#[tokio::test]
async fn config_write_keeps_other_blocks() {
    let head = "# shared by all daemons\nservice ospf {\n  area 0 { } # backbone\n}\n\n";
    let tail = "\n# end\n";
    let own_lines = "  router-id 5.5.5.5\n  # our AS\n  asn 65000 # public\n";
    let bgp = SEED_EMPTY.replace("  asn 65000\n  router-id 5.5.5.5\n", own_lines);
    let ggrt = Ggrt::new(&format!("{}{}{}", head, bgp, tail)).await;

    ggrt.client
        .add_peer(
            "192.0.2.80".into(),
            Some(SessionConfig {
                asn: Some(65080),
                ..Default::default()
            }),
        )
        .await
        .expect("add_peer");

    ggrt.ggsh(
        "configure
service bgp
peer p81 addr 192.0.2.81
peer p81 remote-as 65081
commit
",
    );

    let text = fs::read_to_string(ggrt.config_path()).unwrap();
    assert!(text.starts_with(head), "{}", text);
    assert!(text.ends_with(tail), "{}", text);
    assert!(text.contains(own_lines), "{}", text);
    assert!(text.contains("192.0.2.80"), "{}", text);
    assert!(text.contains("192.0.2.81"), "{}", text);
}

/// ApplyConfig with a stale expected hash is rejected and changes nothing.
/// A config larger than gRPC's 4 MiB message limit goes through in chunks.
#[tokio::test]
async fn apply_config_hashes() {
    let ggrt = Ggrt::new(SEED_EMPTY).await;
    let start = ggrt.client.get_config().await.unwrap();

    let trunk = SEED_EMPTY.trim_end_matches("}\n");
    let text_a = format!(
        "{}  peer a {{ addr 192.0.2.50\n remote-as 65060 }}\n}}\n",
        trunk
    );
    let hash_a = ggrt
        .client
        .apply_config(text_a, Some(start.hash.clone()))
        .await
        .unwrap();
    assert_ne!(hash_a, start.hash);
    assert_eq!(ggrt.client.get_config().await.unwrap().hash, hash_a);

    let text_b = format!(
        "{}  peer b {{ addr 192.0.2.51\n remote-as 65061 }}\n}}\n",
        trunk
    );
    let err = ggrt
        .client
        .apply_config(text_b, Some(start.hash))
        .await
        .expect_err("stale expected hash");
    assert_eq!(err.code(), Code::Aborted, "{}", err.message());
    let addrs: Vec<String> = ggrt
        .read_ggrt_conf()
        .peers
        .into_iter()
        .map(|p| p.addr)
        .collect();
    assert_eq!(addrs, vec!["192.0.2.50"]);

    let mut entries = String::new();
    for i in 0..260_000u32 {
        let [_, b, c, d] = i.to_be_bytes();
        entries.push_str(&format!("    10.{}.{}.{}/32\n", b, c, d));
    }
    let big = format!("{}  prefix-list big {{\n{}  }}\n}}\n", trunk, entries);
    assert!(big.len() > 4 * 1024 * 1024);
    ggrt.client.apply_config(big.clone(), None).await.unwrap();
    let got = ggrt.client.get_config().await.unwrap();
    assert_eq!(got.text.matches("/32").count(), 260_000);
}

/// A commit after someone else changed the config fails, replays the typed
/// commands on the new config and shows the diff. The next commit applies.
#[tokio::test]
async fn configure_commit_conflict() {
    let ggrt = Ggrt::new(SEED_EMPTY).await;

    let mut ggsh = ggrt.ggsh_spawn(
        "configure
service bgp
peer edge60 addr 192.0.2.60
peer edge60 remote-as 65043
show candidate
",
    );
    let mut stdout = ggsh.stdout.take().unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&out).contains("192.0.2.60") {
        let read = stdout.read(&mut buf).unwrap();
        assert!(read > 0, "ggsh exited: {}", String::from_utf8_lossy(&out));
        out.extend_from_slice(&buf[..read]);
    }

    ggrt.client
        .add_peer(
            "192.0.2.70".into(),
            Some(SessionConfig {
                asn: Some(65077),
                ..Default::default()
            }),
        )
        .await
        .expect("add_peer");

    let stdin = ggsh.stdin.as_mut().unwrap();
    stdin.write_all(b"commit\ncommit\n").unwrap();
    drop(ggsh.stdin.take());
    stdout.read_to_end(&mut out).unwrap();
    let mut stderr = String::new();
    ggsh.stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let _ = ggsh.wait();

    let out = String::from_utf8_lossy(&out);
    assert!(stderr.contains("config changed"), "stderr: {}", stderr);
    assert!(out.contains("+ "), "expected a diff, got: {}", out);
    let mut addrs: Vec<String> = ggrt
        .read_ggrt_conf()
        .peers
        .into_iter()
        .map(|p| p.addr)
        .collect();
    addrs.sort();
    assert_eq!(addrs, vec!["192.0.2.60", "192.0.2.70"]);
}
