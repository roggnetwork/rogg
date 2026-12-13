#!/usr/bin/env bash
# Linux-specific system tests. Requires root (uses network namespaces).

set -euo pipefail

if [ "$(uname)" != "Linux" ]; then
    echo "Error: Linux-only tests"
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: requires root (run with sudo)"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
# Same dir cargo builds into, so a CARGO_TARGET_DIR outside the repo works.
RELEASE_DIR="${CARGO_TARGET_DIR:-$PROJECT_DIR/target}/release"
BGPD="${BGPD:-$RELEASE_DIR/rogg-bgpd}"
GGSH="${GGSH:-$RELEASE_DIR/ggsh}"

# Drive ggsh through configure mode inside a netns. Each `cmd` arg is one
# line inside `service bgp`. NS is the netns to exec the ggsh in.
ggsh_configure() {
    local ns=$1 grpc=$2 conf=$3
    shift 3
    {
        echo configure
        echo service bgp
        for line in "$@"; do echo "$line"; done
        echo commit
        echo exit
        echo exit
    } | ip netns exec "$ns" "$GGSH" --bgp-addr "$grpc" --config "$conf" >/dev/null
}

PEER1_PID=
PEER2_PID=
PEER3_PID=
NS1=bgpgg-test-ns1
NS2=bgpgg-test-ns2
NS3=bgpgg-test-ns3
VETH1=bgpgg-v1
VETH2=bgpgg-v2
VETH3=bgpgg-v3
VETH4=bgpgg-v4
TMPDIR=$(mktemp -d)

cleanup() {
    [ -n "$PEER1_PID" ] && kill "$PEER1_PID" 2>/dev/null || true
    [ -n "$PEER2_PID" ] && kill "$PEER2_PID" 2>/dev/null || true
    [ -n "$PEER3_PID" ] && kill "$PEER3_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    PEER1_PID=
    PEER2_PID=
    PEER3_PID=
    ip netns del "$NS1" 2>/dev/null || true
    ip netns del "$NS2" 2>/dev/null || true
    ip netns del "$NS3" 2>/dev/null || true
    ip link del "$VETH1" 2>/dev/null || true
    ip link del "$VETH3" 2>/dev/null || true
    rm -rf "$TMPDIR"
}
trap cleanup EXIT INT TERM

poll_until() {
    local desc=$1 timeout=$2
    shift 2
    for _ in $(seq 1 "$timeout"); do
        if eval "$*" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    echo "Timed out: $desc"
    return 1
}

# Fails if the condition turns false within `timeout` seconds.
poll_while() {
    local desc=$1 timeout=$2
    shift 2
    for _ in $(seq 1 "$timeout"); do
        if ! eval "$*" 2>/dev/null; then
            echo "Failed: $desc"
            return 1
        fi
        sleep 1
    done
}

test_link_local_peering() {
    echo "=== Link-local IPv6 peering ==="
    local p1_grpc=http://127.0.0.1:50071
    local p2_grpc=http://127.0.0.2:50072

    # Create namespaces and veth pair
    ip netns add "$NS1"
    ip netns add "$NS2"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS2" ip link set "$VETH2" up
    ip netns exec "$NS1" ip link set lo up
    ip netns exec "$NS2" ip link set lo up

    # Wait for link-local addresses to be assigned
    sleep 2
    local ll1 ll2
    ll1=$(ip netns exec "$NS1" ip -6 addr show dev "$VETH1" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)
    ll2=$(ip netns exec "$NS2" ip -6 addr show dev "$VETH2" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)

    echo "  NS1 link-local: $ll1 on $VETH1"
    echo "  NS2 link-local: $ll2 on $VETH2"

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr [::]:13179
  grpc-listen-addr 127.0.0.1:50071
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service bgp {
  asn 65001
  router-id 2.2.2.2
  listen-addr [::]:13179
  grpc-listen-addr 127.0.0.2:50072
}
CONF

    # Start rogg-bgpd in each namespace
    echo "Starting peer1 in $NS1..."
    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --runtime-dir "$TMPDIR/peer1-run" &
    PEER1_PID=$!

    echo "Starting peer2 in $NS2..."
    ip netns exec "$NS2" "$BGPD" --config "$TMPDIR/peer2.conf" --runtime-dir "$TMPDIR/peer2-run" &
    PEER2_PID=$!

    echo "Waiting for gRPC..."
    poll_until "peer1 gRPC not ready" 10 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary"
    poll_until "peer2 gRPC not ready" 10 \
        "ip netns exec $NS2 $GGSH --bgp-addr $p2_grpc show bgp summary"

    echo "Adding peers with link-local addresses..."
    ggsh_configure "$NS1" "$p1_grpc" "$TMPDIR/peer1.conf" \
        "peer peer2 address $ll2%$VETH1" \
        "peer peer2 remote-as 65001" \
        "peer peer2 port 13179"
    ggsh_configure "$NS2" "$p2_grpc" "$TMPDIR/peer2.conf" \
        "peer peer1 address $ll1%$VETH2" \
        "peer peer1 remote-as 65001" \
        "peer peer1 port 13179"

    echo "Waiting for BGP session to establish..."
    poll_until "Link-local peering failed to establish" 30 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary | grep -q Established"
    echo "  established"

    echo "Announcing route over link-local session..."
    ggsh_configure "$NS1" "$p1_grpc" "$TMPDIR/peer1.conf" \
        "originate 10.99.0.0/24 nexthop 192.168.1.1"
    poll_until "Route did not propagate over link-local" 10 \
        "ip netns exec $NS2 $GGSH --bgp-addr $p2_grpc show bgp routes | grep -q 10.99.0.0/24"
    echo "  propagated"

    cleanup
}

# Peer1 peers fe80::2 on VETH1 (link to NS2). NS3, on another link, has the
# same link-local address and dials peer1 first. Peer1 must refuse it and
# then establish with NS2.
test_link_local_other_link() {
    echo "=== Link-local peer address reused on another link ==="
    local p1_grpc=http://127.0.0.1:50071
    local p2_grpc=http://127.0.0.2:50072
    local p3_grpc=http://127.0.0.3:50073
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip netns add "$NS3"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link add "$VETH3" type veth peer name "$VETH4"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH3" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip link set "$VETH4" netns "$NS3"
    # NS2 and NS3 have only fe80::2.
    ip netns exec "$NS2" ip link set "$VETH2" addrgenmode none
    ip netns exec "$NS3" ip link set "$VETH4" addrgenmode none
    ip netns exec "$NS2" ip -6 addr add fe80::2/64 dev "$VETH2" nodad
    ip netns exec "$NS3" ip -6 addr add fe80::2/64 dev "$VETH4" nodad
    local ns peer_ll iface rid grpc prefix
    for ns in "$NS1" "$NS2" "$NS3"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS1" ip link set "$VETH3" up
    ip netns exec "$NS2" ip link set "$VETH2" up
    ip netns exec "$NS3" ip link set "$VETH4" up

    local ll1 ll3
    poll_until "no link-local address on $VETH1/$VETH3" 10 \
        "ip netns exec $NS1 ip -6 addr show dev $VETH1 scope link | grep -v tentative | grep -q fe80 &&
         ip netns exec $NS1 ip -6 addr show dev $VETH3 scope link | grep -v tentative | grep -q fe80"
    ll1=$(ip netns exec "$NS1" ip -6 addr show dev "$VETH1" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)
    ll3=$(ip netns exec "$NS1" ip -6 addr show dev "$VETH3" scope link | grep -oP 'fe80::\S+' | head -1 | cut -d/ -f1)

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr [::]:13179
  grpc-listen-addr 127.0.0.1:50071
  peer peer2 {
    address fe80::2%$VETH1
    remote-as 65001
    port 13179
  }
}
CONF

    for ns in "$NS2" "$NS3"; do
        if [ "$ns" = "$NS2" ]; then
            peer_ll=$ll1 iface=$VETH2 rid=2.2.2.2 grpc=127.0.0.2:50072 prefix=10.99.2.0/24
        else
            peer_ll=$ll3 iface=$VETH4 rid=3.3.3.3 grpc=127.0.0.3:50073 prefix=10.99.3.0/24
        fi
        cat > "$TMPDIR/$ns.conf" <<CONF
service bgp {
  asn 65001
  router-id $rid
  listen-addr [::]:13179
  grpc-listen-addr $grpc
  originate $prefix nexthop 192.168.1.1
  peer peer1 {
    address $peer_ll%$iface
    remote-as 65001
    port 13179
  }
}
CONF
    done

    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --runtime-dir "$TMPDIR/peer1-run" &
    PEER1_PID=$!
    ip netns exec "$NS3" "$BGPD" --config "$TMPDIR/$NS3.conf" --runtime-dir "$TMPDIR/peer3-run" &
    PEER3_PID=$!
    poll_until "peer1 gRPC not ready" 10 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary"
    poll_until "peer3 gRPC not ready" 10 \
        "ip netns exec $NS3 $GGSH --bgp-addr $p3_grpc show bgp summary"

    echo "Checking that the router on the other link is refused..."
    poll_while "peer1 accepted the router on $VETH3 as fe80::2" 10 \
        "! ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary | grep -q Established"
    echo "  refused"

    ip netns exec "$NS2" "$BGPD" --config "$TMPDIR/$NS2.conf" --runtime-dir "$TMPDIR/peer2-run" &
    PEER2_PID=$!
    poll_until "session with fe80::2 on $VETH1 did not establish" 30 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp routes | grep -q 10.99.2.0/24"
    if ip netns exec "$NS1" "$GGSH" --bgp-addr "$p1_grpc" show bgp routes | grep -q 10.99.3.0/24; then
        echo "Failed: route from the router on $VETH3 installed"
        return 1
    fi
    echo "  established on $VETH1"

    cleanup
}

# Two daemons over a veth link with IPv4 and IPv6 addresses. Peer1 originates
# PREFIX and advertises it with next-hop-self; peer2 must see it via NEXT_HOP.
# A1/A2 are the peer addresses as configured.
test_local_next_hop() {
    local desc=$1 listen=$2 a1=$3 a2=$4 family=$5 prefix=$6 originate_nh=$7 next_hop=$8
    echo "=== Local next hop: $desc ==="
    local p1_grpc=http://127.0.0.1:50071
    local p2_grpc=http://127.0.0.2:50072
    mkdir -p "$TMPDIR"

    ip netns add "$NS1"
    ip netns add "$NS2"
    ip link add "$VETH1" type veth peer name "$VETH2"
    ip link set "$VETH1" netns "$NS1"
    ip link set "$VETH2" netns "$NS2"
    ip netns exec "$NS1" ip addr add 10.200.0.1/24 dev "$VETH1"
    ip netns exec "$NS2" ip addr add 10.200.0.2/24 dev "$VETH2"
    ip netns exec "$NS1" ip -6 addr add 2001:db8:200::1/64 dev "$VETH1" nodad
    ip netns exec "$NS2" ip -6 addr add 2001:db8:200::2/64 dev "$VETH2" nodad
    for ns in "$NS1" "$NS2"; do
        ip netns exec "$ns" ip link set lo up
    done
    ip netns exec "$NS1" ip link set "$VETH1" up
    ip netns exec "$NS2" ip link set "$VETH2" up

    cat > "$TMPDIR/peer1.conf" <<CONF
service bgp {
  asn 65001
  router-id 1.1.1.1
  listen-addr $listen
  grpc-listen-addr 127.0.0.1:50071
  originate $prefix nexthop $originate_nh
  peer peer2 {
    address $a2
    remote-as 65001
    port 13179
    next-hop-self true
    family $family unicast {
    }
  }
}
CONF

    cat > "$TMPDIR/peer2.conf" <<CONF
service bgp {
  asn 65001
  router-id 2.2.2.2
  listen-addr $listen
  grpc-listen-addr 127.0.0.2:50072
  peer peer1 {
    address $a1
    remote-as 65001
    port 13179
    family $family unicast {
    }
  }
}
CONF

    ip netns exec "$NS1" "$BGPD" --config "$TMPDIR/peer1.conf" --runtime-dir "$TMPDIR/peer1-run" &
    PEER1_PID=$!
    ip netns exec "$NS2" "$BGPD" --config "$TMPDIR/peer2.conf" --runtime-dir "$TMPDIR/peer2-run" &
    PEER2_PID=$!

    poll_until "session did not establish" 30 \
        "ip netns exec $NS1 $GGSH --bgp-addr $p1_grpc show bgp summary | grep -q Established"
    poll_until "$prefix not received via $next_hop" 15 \
        "ip netns exec $NS2 $GGSH --bgp-addr $p2_grpc show bgp routes | grep -A1 -F '$prefix' | grep -qF 'via $next_hop '"
    echo "  $prefix via $next_hop"

    cleanup
}

test_link_local_peering
test_link_local_other_link
test_local_next_hop "IPv6 route over IPv4 session" 0.0.0.0:13179 \
    10.200.0.1 10.200.0.2 ipv6 2001:db8:99::/48 2001:db8:ffff::1 2001:db8:200::1
test_local_next_hop "IPv4 route over IPv6 session" "[::]:13179" \
    2001:db8:200::1 2001:db8:200::2 ipv4 10.99.0.0/24 192.168.1.1 10.200.0.1
test_local_next_hop "IPv4 peers on a dual-stack listener" "[::]:13179" \
    ::ffff:10.200.0.1 ::ffff:10.200.0.2 ipv4 10.99.0.0/24 192.168.1.1 10.200.0.1

echo "All Linux system tests passed"
