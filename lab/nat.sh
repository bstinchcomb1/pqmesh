#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Hole punching lab: devices behind separate NATs connect directly through
# the control node's mediation server (strongSwan's IKEv2 Mediation
# Extension, pqmesh patches 0006-0011), with real agents, netmaps and rules.
#
#   nat-inet   198.51.100.0/24, the "internet":   control 198.51.100.1
#   nat-ra     home router A (MASQUERADE)  198.51.100.10 <- LAN 10.10.0.0/24: dev-a .2
#   nat-rb     home router B (MASQUERADE)  198.51.100.20 <- LAN 10.20.0.0/24: dev-b .2, dev-c .3
# The routers drop anything unsolicited from the internet, also to
# themselves, as home routers do.
#
# Rules: dev-a <-> dev-b, dev-b <-> dev-c. dev-a and dev-c may not talk until a rule
# added later lets them; then both dial dev-a <-> dev-b at once.
#
#   lab/nat.sh run    build, check, print PASS/FAIL (exit 1 on any FAIL)
#   lab/nat.sh down
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
LAB=${NAT_LAB_DIR:-/tmp/pqmesh-nat}
SW=${PQMESH_STRONGSWAN:-/opt/pqmesh/strongswan}
export PQMESH_OPENSSL=${PQMESH_OPENSSL:-/opt/pqmesh/openssl}
BIN=$ROOT/bin
VICI=unix:///run/pqmesh/charon.vici
NODES=(control dev-a dev-b dev-c)
declare -A NS=([control]=nat-ctl [dev-a]=nat-a [dev-b]=nat-b [dev-c]=nat-c)
FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }

pid_of() { cat "$LAB/$1/charon.pid"; }
in_node() { local n=$1; shift; nsenter -t "$(pid_of "$n")" -m -n -- "$@"; }
sw() { local n=$1; shift; in_node "$n" "$SW/sbin/swanctl" --uri "$VICI" "$@"; }
ov() { jq -r .self.overlay_ip "$LAB/$1/netmap.json"; }
wait_for() { local t=$1; shift; for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

down() {
  for n in "${NODES[@]}"; do
    [ -f "$LAB/$n/agent.pid" ] && kill "$(cat "$LAB/$n/agent.pid")" 2>/dev/null
    [ -f "$LAB/$n/charon.pid" ] && kill "$(cat "$LAB/$n/charon.pid")" 2>/dev/null
  done
  pkill -f "pqmesh-control serve --state $LAB/state" 2>/dev/null
  [ -f "$LAB/tcpdump.pid" ] && kill "$(cat "$LAB/tcpdump.pid")" 2>/dev/null
  sleep 1
  for ns in nat-inet nat-ra nat-rb nat-ctl nat-a nat-b nat-c; do ip netns del "$ns" 2>/dev/null; done
  return 0
}

net() {
  for ns in nat-inet nat-ra nat-rb nat-ctl nat-a nat-b nat-c; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
  ip -n nat-inet link add br0 type bridge; ip -n nat-inet link set br0 up
  wan() { # ns address
    ip link add "w-$1" netns nat-inet type veth peer name wan0 netns "$1"
    ip -n nat-inet link set "w-$1" master br0 up
    ip -n "$1" addr add "$2/24" dev wan0; ip -n "$1" link set wan0 up
  }
  wan nat-ctl 198.51.100.1; wan nat-ra 198.51.100.10; wan nat-rb 198.51.100.20
  router() { # ns net
    ip -n "$1" link add br-lan type bridge; ip -n "$1" link set br-lan up
    ip -n "$1" addr add "10.$2.0.1/24" dev br-lan
    ip netns exec "$1" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$1" iptables -t nat -A POSTROUTING -s "10.$2.0.0/24" -o wan0 -j MASQUERADE
    for ch in FORWARD INPUT; do
      ip netns exec "$1" iptables -A "$ch" -i wan0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
      ip netns exec "$1" iptables -A "$ch" -i wan0 -j DROP
    done
  }
  router nat-ra 10; router nat-rb 20
  lan() { # router device-ns address
    ip link add "l-$2" netns "$1" type veth peer name eth0 netns "$2"
    ip -n "$1" link set "l-$2" master br-lan up
    ip -n "$2" addr add "$3/24" dev eth0; ip -n "$2" link set eth0 up
    ip -n "$2" route add default via "${3%.*}.1"
  }
  lan nat-ra nat-a 10.10.0.2; lan nat-rb nat-b 10.20.0.2; lan nat-rb nat-c 10.20.0.3
  ip netns exec nat-inet tcpdump -i br0 -U -n -w "$LAB/inet.pcap" 'udp or esp' >/dev/null 2>&1 &
  echo $! >"$LAB/tcpdump.pid"
}

pki() {
  local st=$LAB/state
  "$BIN/pqmesh-control" init --state "$st" --name control --endpoint 198.51.100.1 --cidr 100.96.0.0/12 >/dev/null
  mkdir -p "$LAB/control"; cp "$st/self/node.key" "$LAB/control/node.key"
  for n in dev-a dev-b dev-c; do
    "$BIN/pqmeshd" keygen --dir "$LAB/$n" --name "$n" >/dev/null
    "$BIN/pqmesh-control" sign --state "$st" --csr "$LAB/$n/node.csr" --name "$n" >/dev/null
  done
  "$BIN/pqmesh-control" acl --state "$st" --src dev-a --dst dev-b --rule-name "a-b" >/dev/null
  "$BIN/pqmesh-control" acl --state "$st" --src dev-b --dst dev-c --rule-name "b-c" >/dev/null
  for n in "${NODES[@]}"; do "$BIN/pqmesh-control" netmap --state "$st" --node "$n" >"$LAB/$n/netmap.json"; done
}

start() {
  local n=$1 conf=$LAB/$1/strongswan.conf
  sed -e "s|@KERNEL@|kernel-libipsec kernel-netlink|" -e "s|@PORT@|500|" -e "s|@PORT_NATT@|4500|" \
      -e "s|@RUNDIR@|/run/pqmesh|" -e "s|@RTABLE@|220|" -e "s|@MTU@|1400|" -e "s|@MSS@|1360|" \
      "$ROOT/deploy/strongswan/strongswan.conf.in" >"$conf"
  mkdir -p /run/pqmesh
  ip netns exec "${NS[$n]}" unshare -m --propagation private sh -c \
     "mount -t tmpfs tmpfs /run/pqmesh && exec env STRONGSWAN_CONF=$conf $SW/libexec/ipsec/charon" \
     >"$LAB/$n/charon.log" 2>&1 &
  echo $! >"$LAB/$n/charon.pid"
}

up() {
  down >/dev/null 2>&1
  rm -rf "$LAB"; mkdir -p "$LAB"
  pki; net
  for n in "${NODES[@]}"; do start "$n"; done
  for n in "${NODES[@]}"; do wait_for 20 in_node "$n" test -S /run/pqmesh/charon.vici; done
  for n in "${NODES[@]}"; do in_node "$n" "$BIN/pqmeshd" apply --dir "$LAB/$n" --vici "$VICI" >/dev/null; done
  nsenter -t "$(pid_of control)" -m -n -- "$BIN/pqmesh-control" serve --state "$LAB/state" >"$LAB/control.api.log" 2>&1 &
  sleep 1
  for n in "${NODES[@]}"; do
    local args=(--mediation)  # opt-in (experimental), on every node and the control node
    [ "$n" != control ] && args+=(--auto-endpoints)
    nsenter -t "$(pid_of "$n")" -m -n -- env PQMESH_OPENSSL="$PQMESH_OPENSSL" "$BIN/pqmeshd" up \
        --dir "$LAB/$n" --vici "$VICI" "${args[@]}" >"$LAB/$n/agent.log" 2>&1 &
    echo $! >"$LAB/$n/agent.pid"
  done
}

reported() { [ "$(jq -r ".nodes[\"$1\"].mediation // false" "$LAB/state/state.json")" = true ]; }
med_up() { sw "$1" --list-sas --ike "pqmesh-mediation.control" 2>/dev/null | grep -q ESTABLISHED; }
ping_from() { in_node "$1" ping -c 1 -W 2 -I "$(ov "$1")" "$2"; }
n_sas() { sw "$1" --list-sas --ike "pqmesh-$2" 2>/dev/null | grep -c ESTABLISHED; }
# one IKE_SA between the two, the same one on both sides
one_sa() {
  [ "$(n_sas "$1" "$2")" = 1 ] && [ "$(n_sas "$2" "$1")" = 1 ] &&
    [ "$(sw "$1" --list-sas --ike "pqmesh-$2" | grep -oE '[0-9a-f]{16}_i' | head -1)" = \
      "$(sw "$2" --list-sas --ike "pqmesh-$1" | grep -oE '[0-9a-f]{16}_i' | head -1)" ]
}

run() {
  up
  local A B C CTL
  A=$(ov dev-a); B=$(ov dev-b); C=$(ov dev-c); CTL=$(ov control)
  if wait_for 40 bash -c "$(declare -f reported); LAB=$LAB; reported dev-a && reported dev-b && reported dev-c && reported control"; then
    pass "every node reported that it can be hole-punched"
  else fail "capability not reported: $(jq -c '[.nodes[] | {name, mediation}]' "$LAB/state/state.json")"; fi
  # the agents pick up the netmaps the reports produced
  if wait_for 40 med_up dev-a && wait_for 40 med_up dev-b && wait_for 40 med_up dev-c; then
    pass "each device keeps a mediation IKE_SA with the control node"
  else fail "mediation IKE_SA missing: $(sw dev-a --list-sas 2>&1 | grep -E '^[a-z].*: #' | tr '\n' ' ')"; fi

  if wait_for 40 ping_from dev-a "$B"; then pass "dev-a reaches dev-b through both NATs"
  else fail "dev-a cannot reach dev-b"; fi
  local direct
  in_node dev-a ping -c 3 -i 0.3 -I "$A" "$B" >/dev/null 2>&1; sleep 2  # let tcpdump write them out
  # any ports: router B also NATs dev-c, so dev-b's mapping may not keep 4500
  direct=$(tcpdump -nr "$LAB/inet.pcap" 2>/dev/null |
    grep -cE "198\.51\.100\.10\.[0-9]+ > 198\.51\.100\.20\.[0-9]+: (UDP-encap: )?ESP|198\.51\.100\.20\.[0-9]+ > 198\.51\.100\.10\.[0-9]+: (UDP-encap: )?ESP")
  if [ "${direct:-0}" -gt 0 ]; then pass "the tunnel runs directly between the two NATs ($direct ESP packets; the control node relays none)"
  else fail "no ESP between the NATs"; fi
  if sw dev-a --list-sas --ike pqmesh-dev-b 2>/dev/null | grep -q "KE1_ML_KEM_1024"; then
    pass "the direct IKE_SA uses ML-KEM-1024"
  else fail "direct IKE_SA: $(sw dev-a --list-sas --ike pqmesh-dev-b 2>&1 | head -3 | tr '\n' ' ')"; fi
  if ping_from dev-a "$CTL" >/dev/null && sw dev-a --list-sas --ike pqmesh-control 2>/dev/null | grep -q ESTABLISHED; then
    pass "dev-a's own tunnel with the control node is still up"
  else fail "dev-a lost its tunnel with the control node"; fi
  if wait_for 40 ping_from dev-b "$C"; then pass "dev-b reaches dev-c on the same LAN (mediated, local addresses)"
  else fail "dev-b cannot reach dev-c"; fi
  if ping_from dev-a "$C" >/dev/null; then fail "dev-a reaches dev-c, which no rule allows"
  else pass "dev-a cannot reach dev-c (no rule)"; fi

  # A device the rules don't allow asks the mediation server for dev-c anyway
  # (a connection added by hand): dev-c must refuse, and reveal nothing.
  cat >"$LAB/dev-a/rogue.conf" <<EOF
connections {
  rogue-c {
    version = 2
    remote_addrs = %any
    proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024
    mediated_by = pqmesh-mediation.control
    mediation_peer = "O=pqmesh, CN=dev-c"
    local {
      auth = pubkey
      id = "O=pqmesh, CN=dev-a"
    }
    remote {
      auth = pubkey
      id = "O=pqmesh, CN=dev-c"
    }
    children {
      r {
        local_ts = $A/32
        remote_ts = $C/32
        esp_proposals = aes256gcm16-mlkem1024
      }
    }
  }
}
EOF
  # swanctl --load-conns replaces every connection; the agent restores its own
  sw dev-a --load-conns --file "$LAB/dev-a/rogue.conf" >/dev/null 2>&1
  wait_for 20 med_up dev-a
  sw dev-a --initiate --child r --ike rogue-c --timeout 20 >/dev/null 2>&1
  if grep -q "no connection mediated with 'O=pqmesh, CN=dev-a', refusing ME_CONNECT" "$LAB/dev-c/charon.log"; then
    pass "dev-c refuses to be mediated with dev-a"
  else fail "dev-c did not refuse dev-a"; fi
  if grep -qE "ME_ENDPOINT (10\.20\.0\.3|198\.51\.100\.20)" "$LAB/dev-a/charon.log" &&
     ! grep -qE "received HOST ME_ENDPOINT 10\.20\.0\.3" "$LAB/dev-a/charon.log"; then
    pass "dev-a learned none of dev-c's addresses"
  elif grep -qE "received HOST ME_ENDPOINT 10\.20\.0\.3" "$LAB/dev-a/charon.log"; then
    fail "dev-a learned dev-c's LAN address"
  else pass "dev-a learned none of dev-c's addresses"; fi
  sw dev-a --unload-conn --name rogue-c >/dev/null 2>&1
  wait_for 30 med_up dev-a

  # Every rule change reloads the connections on every node. The devices'
  # registrations with the mediation server must survive that (pqmesh patch
  # 0010), and the newly allowed pair must connect through both NATs.
  local closed
  closed=$(cat "$LAB"/*/charon.log | grep -c "vici closing IKE_SA 'pqmesh-mediation")
  "$BIN/pqmesh-control" acl --state "$LAB/state" --src dev-a --dst dev-c --rule-name a-c >/dev/null
  if wait_for 30 ping_from dev-a "$C"; then pass "a new rule dev-a <-> dev-c connects them through both NATs"
  else fail "dev-a cannot reach dev-c after a rule allowed it"; fi
  if [ "$(cat "$LAB"/*/charon.log | grep -c "vici closing IKE_SA 'pqmesh-mediation")" = "$closed" ]; then
    pass "the registrations with the mediation server survived the rule change"
  else fail "the rule change closed mediation IKE_SAs"; fi

  # Both sides start the tunnel at the same moment: two IKE_SAs, and the
  # uniqueness policy must settle on one that both sides keep.
  sw dev-a --terminate --ike pqmesh-dev-b --timeout 10 >/dev/null 2>&1
  wait_for 10 bash -c "! nsenter -t $(pid_of dev-b) -m -n -- $SW/sbin/swanctl --uri $VICI --list-sas --ike pqmesh-dev-a | grep -q ESTABLISHED"
  local p1 p2  # not a bare wait: the charons and agents are jobs of this shell too
  ping_from dev-a "$B" >/dev/null 2>&1 & p1=$!
  ping_from dev-b "$A" >/dev/null 2>&1 & p2=$!
  wait "$p1" "$p2"
  if wait_for 40 one_sa dev-a dev-b && ping_from dev-a "$B" >/dev/null && ping_from dev-b "$A" >/dev/null; then
    pass "both sides dialling at once: settled on one IKE_SA, traffic both ways"
  else fail "simultaneous dialling: dev-a has $(n_sas dev-a dev-b), dev-b has $(n_sas dev-b dev-a) IKE_SAs"; fi

  local rc=0
  for n in dev-a dev-b control; do
    in_node "$n" "$BIN/pqverify" --vici "$VICI" --overlay 100.96.0.0/12 >"$LAB/$n/pqverify.txt" 2>&1 || rc=1
  done
  if [ $rc = 0 ]; then pass "pqverify: COMPLIANT on dev-a, dev-b and the control node"
  else fail "pqverify: $(grep -h FAIL "$LAB"/*/pqverify.txt | head -3 | tr '\n' ' ')"; fi
  # the wire between the NATs: mediation, connectivity checks, hole-punched SAs
  if "$BIN/pqverify" --no-host --pcap "$LAB/inet.pcap" --overlay 100.96.0.0/12 >"$LAB/wire.txt" 2>&1; then
    pass "pqverify on the wire: $(grep -m1 result "$LAB/wire.txt")"
  else fail "pqverify on the wire: $(grep -E 'FAIL' "$LAB/wire.txt" | head -3 | tr '\n' ' ')"; fi

  echo "== $FAILS failure(s)"
  [ "$FAILS" = 0 ]
}

case "${1:-run}" in
  run) run; rc=$?; down >/dev/null 2>&1; exit $rc ;;
  up) up ;;
  down) down ;;
  *) echo "usage: $0 run|up|down"; exit 2 ;;
esac
