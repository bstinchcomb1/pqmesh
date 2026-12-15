#!/usr/bin/env bash
# pqmesh three-node lab in Linux network namespaces.
#
#   control, node-a, node-b
#
# DATAPLANE=libipsec (default): every node does ESP in userspace over a TUN
#   device (kernel-libipsec) -- the Docker/Opengear and macOS data path, and
#   the only one that works on kernels without CONFIG_INET_ESP.
# DATAPLANE=mixed: control and node-a use the Linux kernel's XFRM ESP,
#   node-b uses libipsec (proves interop between the two data planes).
# DATAPLANE=kernel: every node uses kernel XFRM (throughput benchmarks).
#
# All three sit on one bridge ("wan" namespace) where the wire is captured for
# pqverify's independent on-the-wire check.
#
#   lab/lab.sh up        build state, start charons + control API, ping the mesh
#   lab/lab.sh verify    run pqverify on every node (+ the wire capture)
#   lab/lab.sh down      tear everything down
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
LAB=${LAB_DIR:-/tmp/pqmesh-lab}
SW=${PQMESH_STRONGSWAN:-/opt/pqmesh/strongswan}
export PQMESH_OPENSSL=${PQMESH_OPENSSL:-/opt/pqmesh/openssl}
BIN=$ROOT/bin
NODES=(control node-a node-b)
declare -A UNDERLAY=([control]=10.99.0.1 [node-a]=10.99.0.2 [node-b]=10.99.0.3)
# node-b simulates an Opengear appliance whose built-in IPsec already owns
# UDP 500/4500: charon moves to 4510/4511 and peers dial 4511 (NAT-T style),
# and anti-spoofing uses a targeted iptables rule instead of global rp_filter.
declare -A IKEPORT=([control]=500 [node-a]=500 [node-b]=4510)
declare -A NATTPORT=([control]=4500 [node-a]=4500 [node-b]=4511)
# kernel-libipsec must be listed BEFORE kernel-netlink: charon uses the first
# IPsec backend that registers; kernel-netlink still handles routes/addresses.
LIBIPSEC="kernel-libipsec kernel-netlink"
case "${DATAPLANE:-libipsec}" in
  libipsec) declare -A KERNEL=([control]=$LIBIPSEC [node-a]=$LIBIPSEC [node-b]=$LIBIPSEC) ;;
  mixed)    declare -A KERNEL=([control]=kernel-netlink [node-a]=kernel-netlink [node-b]=$LIBIPSEC) ;;
  kernel)   declare -A KERNEL=([control]=kernel-netlink [node-a]=kernel-netlink [node-b]=kernel-netlink) ;;
  *) echo "DATAPLANE must be libipsec, mixed or kernel"; exit 2 ;;
esac
VICI=unix:///run/pqmesh/charon.vici

pidof_node() { cat "$LAB/$1/charon.pid"; }
in_node() { local n=$1; shift; nsenter -t "$(pidof_node "$n")" -m -n -- "$@"; }

down() {
  for n in "${NODES[@]}"; do
    [ -f "$LAB/$n/agent.pid" ] && kill "$(cat "$LAB/$n/agent.pid")" 2>/dev/null || true
    [ -f "$LAB/$n/charon.pid" ] && kill "$(cat "$LAB/$n/charon.pid")" 2>/dev/null || true
  done
  [ -x "$ROOT/lab/opengear-sim.sh" ] && "$ROOT/lab/opengear-sim.sh" down >/dev/null 2>&1 || true
  [ -f "$LAB/control.api.pid" ] && kill "$(cat "$LAB/control.api.pid")" 2>/dev/null || true
  pkill -f "pqmesh-control serve --state $LAB/state" 2>/dev/null || true
  [ -f "$LAB/tcpdump.pid" ] && kill "$(cat "$LAB/tcpdump.pid")" 2>/dev/null || true
  sleep 1
  for ns in "${NODES[@]}" wan; do ip netns del "$ns" 2>/dev/null || true; done
}

net() {
  ip netns add wan
  ip -n wan link add br0 type bridge
  ip -n wan link set br0 up
  for n in "${NODES[@]}"; do
    ip netns add "$n"
    ip link add "v-$n" netns wan type veth peer name eth0 netns "$n"
    ip -n wan link set "v-$n" master br0 up
    ip -n "$n" addr add "${UNDERLAY[$n]}/24" dev eth0
    ip -n "$n" link set eth0 up
    ip -n "$n" link set lo up
    # Anti-spoofing for userspace ESP is installed and kept in place by
    # pqmeshd (raw-table rule); pqverify checks it.
  done
  ip netns exec wan tcpdump -i br0 -U -s 0 -w "$LAB/wire.pcap" 'udp or esp or icmp or tcp' \
     >"$LAB/tcpdump.log" 2>&1 &
  echo $! >"$LAB/tcpdump.pid"
}

pki() {
  local st=$LAB/state
  "$BIN/pqmesh-control" init --state "$st" --name control --endpoint "${UNDERLAY[control]}" --cidr 100.96.0.0/12
  mkdir -p "$LAB/control"
  cp "$st/self/node.key" "$LAB/control/node.key"
  for n in node-a node-b; do
    "$BIN/pqmeshd" keygen --dir "$LAB/$n" --name "$n"
    "$BIN/pqmesh-control" sign --state "$st" --csr "$LAB/$n/node.csr" --name "$n" \
        --endpoint "${UNDERLAY[$n]}" --ike-port "${NATTPORT[$n]}" --tag "$([ $n = node-b ] && echo tag:opengear || echo tag:server)"
  done
  # Access is deny-by-default; the lab is a full mesh by rule.
  "$BIN/pqmesh-control" acl --state "$st" --src '*' --dst '*' --rule-name "lab: full mesh" >/dev/null
  for n in "${NODES[@]}"; do
    "$BIN/pqmesh-control" netmap --state "$st" --node "$n" >"$LAB/$n/netmap.json"
  done
}

start_charon() {
  local n=$1 conf=$LAB/$1/strongswan.conf
  sed -e "s|@KERNEL@|${KERNEL[$n]}|" -e "s|@PORT@|${IKEPORT[$n]}|" -e "s|@PORT_NATT@|${NATTPORT[$n]}|" \
      -e "s|@RUNDIR@|/run/pqmesh|" -e "s|@RTABLE@|220|" \
      -e "s|@MTU@|${MTU:-1400}|" -e "s|@MSS@|$((${MTU:-1400} - 40))|" "$ROOT/deploy/strongswan/strongswan.conf.in" >"$conf"
  if [ "${SAVE_KEYS:-1}" = 1 ]; then  # lab only: export IKE keys for the wire check
    mkdir -p "$LAB/$n/keys"
    sed -i "s|^    plugins {|    plugins {\n        save-keys { load = yes\n            ike = yes\n            esp = yes\n            wireshark_keys = $LAB/$n/keys }|" "$conf"
    sed -i "s|^    load = \(.*\) updown|    load = \1 updown save-keys|" "$conf"
  fi
  mkdir -p /run/pqmesh
  ip netns exec "$n" unshare -m --propagation private sh -c \
     "mount -t tmpfs tmpfs /run/pqmesh && exec env STRONGSWAN_CONF=$conf $SW/libexec/ipsec/charon" \
     >"$LAB/$n/charon.log" 2>&1 &
  echo $! >"$LAB/$n/charon.pid"
}

up() {
  down >/dev/null 2>&1 || true
  rm -rf "$LAB"; mkdir -p "$LAB"
  echo "== PKI (ML-DSA-87 via OpenSSL FIPS provider)"; pki
  echo "== network"; net
  echo "== charon"
  for n in "${NODES[@]}"; do start_charon "$n"; done
  for _ in $(seq 50); do
    ok=1; for n in "${NODES[@]}"; do in_node "$n" test -S /run/pqmesh/charon.vici || ok=0; done
    [ $ok = 1 ] && break; sleep 0.2
  done
  echo "== agents apply netmaps"
  for n in "${NODES[@]}"; do in_node "$n" "$BIN/pqmeshd" apply --dir "$LAB/$n" --vici "$VICI"; done
  echo "== control API (overlay only)"
  nsenter -t "$(pidof_node control)" -m -n -- "$BIN/pqmesh-control" serve --state "$LAB/state" \
      >"$LAB/control.api.log" 2>&1 &
  echo $! >"$LAB/control.api.pid"
  sleep 1
  echo "== agents follow the control server (long-poll, period ${INTERVAL:-10m}; changes arrive at once)"
  for n in "${NODES[@]}"; do
    nsenter -t "$(pidof_node "$n")" -m -n -- env PQMESH_OPENSSL="$PQMESH_OPENSSL" "$BIN/pqmeshd" up \
        --dir "$LAB/$n" --vici "$VICI" --interval "${INTERVAL:-10m}" >"$LAB/$n/agent.log" 2>&1 &
    echo $! >"$LAB/$n/agent.pid"
  done
  echo "== traffic (first packets trigger on-demand IKE via trap policies)"
  local A B C
  A=$(jq -r .self.overlay_ip "$LAB/node-a/netmap.json"); B=$(jq -r .self.overlay_ip "$LAB/node-b/netmap.json")
  C=$(jq -r .self.overlay_ip "$LAB/control/netmap.json")
  for pair in "node-a $B" "node-a $C" "node-b $C" "node-b $A"; do
    set -- $pair
    in_node "$1" ping -c 1 -W 5 -I "$(jq -r .self.overlay_ip "$LAB/$1/netmap.json")" "$2" >/dev/null 2>&1 || true
  done
  sleep 2
  for pair in "node-a $B" "node-a $C" "node-b $C" "node-b $A"; do
    set -- $pair
    if in_node "$1" ping -c 3 -W 3 -I "$(jq -r .self.overlay_ip "$LAB/$1/netmap.json")" "$2" >/dev/null; then
      echo "   $1 -> $2 OK"; else echo "   $1 -> $2 FAILED"; fi
  done
  echo "== control API through the tunnel (node-b fetches its netmap)"
  in_node node-b curl -sf --interface "$(jq -r .self.overlay_ip "$LAB/node-b/netmap.json")" \
      "http://$C:8080/v1/netmap" | jq -c '{self: .self.name, version, peers: [.peers[].name]}'
}

verify() {
  local rc=0
  for n in "${NODES[@]}"; do
    echo "################ $n"
    in_node "$n" "$BIN/pqverify" --vici "$VICI" --overlay 100.96.0.0/12 --allow-lab-keylog \
        --json "$LAB/$n/pqverify.json" || rc=1
  done
  sleep 1
  echo "################ wire ($LAB/wire.pcap)"
  cat "$LAB"/*/keys/ikev2_decryption_table >"$LAB/ikev2_keys" 2>/dev/null || true
  "$BIN/pqverify" --no-host --pcap "$LAB/wire.pcap" --ike-keys "$LAB/ikev2_keys" \
      --overlay 100.96.0.0/12 --json "$LAB/wire.pqverify.json" || rc=1
  return $rc
}

# Negative test: prove pqverify catches a downgrade. node-a and node-b load an
# extra rogue-weak connection with classical-only crypto (P-256, no ML-KEM,
# AES-128), bring it up, and pqverify + the wire check must FAIL. A third
# attempt uses X25519, which the FIPS provider must refuse outright.
negative() {
  local A=10.99.0.2 B=10.99.0.3
  ip netns exec wan tcpdump -i br0 -U -s 0 -w "$LAB/negative.pcap" 'udp' >/dev/null 2>&1 &
  local tp=$!; sleep 1
  for n in node-a node-b; do
    local me=${UNDERLAY[$n]} peer=$A other=node-a
    if [ "$n" = node-a ]; then peer=$B other=node-b; fi
    mkdir -p "$LAB/$n/weak"
    cat >"$LAB/$n/weak/swanctl.conf" <<CONF
connections {
  rogue-weak {
    remote_addrs = $peer
    local_port = ${NATTPORT[$n]}
    remote_port = ${NATTPORT[$other]}
    proposals = aes128gcm16-prfsha256-ecp256
    local { auth = pubkey
            certs = $LAB/$n/node.pem
            id = "O=pqmesh, CN=$n" }
    remote { auth = pubkey
             id = "O=pqmesh, CN=$other" }
    children { weak { local_ts = $me/32[udp/9]
                      remote_ts = $peer/32[udp/9]
                      esp_proposals = aes128gcm16 } }
  }
  rogue-x25519 {
    remote_addrs = $peer
    local_port = ${NATTPORT[$n]}
    remote_port = ${NATTPORT[$other]}
    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem1024
    local { auth = pubkey
            certs = $LAB/$n/node.pem
            id = "O=pqmesh, CN=$n" }
    remote { auth = pubkey
             id = "O=pqmesh, CN=$other" }
    children { x { local_ts = $me/32[udp/10]
                   remote_ts = $peer/32[udp/10]
                   esp_proposals = aes256gcm16 } }
  }
}
CONF
    jq -r .self.cert_pem "$LAB/$n/netmap.json" >"$LAB/$n/node.pem"
    in_node $n $SW/sbin/swanctl --uri $VICI --load-conns --file "$LAB/$n/weak/swanctl.conf" >/dev/null
  done
  echo "== initiating classical-only SA (P-256, no ML-KEM, AES-128)"
  in_node node-a $SW/sbin/swanctl --uri $VICI --initiate --child weak --timeout 10 2>&1 | grep -E "IKE_SA|CHILD_SA|selected" | tail -3 || true
  echo "== initiating X25519 SA (must be refused by the FIPS provider)"
  in_node node-a $SW/sbin/swanctl --uri $VICI --initiate --child x --timeout 10 2>&1 | grep -iE "not supported|failed|unable|CURVE_25519" | tail -3 || true
  sleep 1; kill $tp 2>/dev/null || true; sleep 1
  echo "== pqverify on node-a (expected: NOT COMPLIANT)"
  in_node node-a "$BIN/pqverify" --vici "$VICI" --all-conns --allow-lab-keylog | grep -E "FAIL|result:" || true
  echo "== wire check of the downgrade capture (expected: NOT COMPLIANT)"
  cat "$LAB"/*/keys/ikev2_decryption_table >"$LAB/ikev2_keys" 2>/dev/null || true
  "$BIN/pqverify" --no-host --pcap "$LAB/negative.pcap" --ike-keys "$LAB/ikev2_keys" | grep -E "FAIL|result:" || true
  echo "== cleanup (swanctl --load-conns had unloaded the agent connections; pqmeshd up restored them on its next tick)"
  for n in node-a node-b; do
    in_node $n $SW/sbin/swanctl --uri $VICI --terminate --ike rogue-weak --timeout 5 >/dev/null 2>&1 || true
    for c in rogue-weak rogue-x25519; do
      in_node $n $SW/sbin/swanctl --uri $VICI --unload-conn "$c" >/dev/null 2>&1 || true
    done
    in_node $n "$BIN/pqmeshd" apply --dir "$LAB/$n" --vici "$VICI" >/dev/null 2>&1
  done
}

case "${1:-up}" in
  up) up ;;
  verify) verify ;;
  negative) negative ;;
  down) down ;;
  *) echo "usage: $0 up|verify|negative|down"; exit 2 ;;
esac
