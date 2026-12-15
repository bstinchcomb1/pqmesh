#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Opengear simulator: fake appliances that reproduce what matters about a real
# OM2200 / CM8100 deployment, without hardware. Runs on top of lab/lab.sh.
#
#   og-om2200  x86_64 appliance (OM1200/OM2200)
#   og-cm8100  ARMv7 appliance (CM8100): real armhf binaries under QEMU user
#              emulation when the ARM stage exists (see below), 256 MB memory
#              cgroup, 2 cores
#
# Each appliance runs the real container entrypoint (deploy/docker/entrypoint.sh)
# in its own network + mount namespace, plus `ogsim` fakes for:
#   * the appliance's built-in IPsec holding UDP 500/4500  -> pqmesh on 4510/4511
#   * firewall config reloads that flush the raw table     -> agent self-heal
#   * a wired WAN (eth0) and a cellular modem (wwan0)      -> failover + MOBIKE
#   * 5G backhaul: carrier-grade NAT with 30 s UDP mappings and no inbound,
#     30 ms +/- 10 ms latency each way, 1% loss each way, a 1428-byte path
#     that drops anything larger and every IP fragment, and a 60 s outage
#     (`ogsim radio`, a userspace radio link: netem is not needed)
#
#   lab/lab.sh up && lab/opengear-sim.sh run     full scenario with PASS/FAIL
#   lab/opengear-sim.sh down
#
# ARMv7: build the stage with
#   CROSS=arm-linux-gnueabihf DESTDIR=/opt/pqmesh-armv7 third_party/build-openssl.sh /opt/pqmesh/openssl
#   CROSS=arm-linux-gnueabihf DESTDIR=/opt/pqmesh-armv7 third_party/build-strongswan.sh /opt/pqmesh/strongswan /opt/pqmesh/openssl
#   GOOS=linux GOARCH=arm GOARM=7 go build -o /opt/pqmesh-armv7/bin/ ./cmd/... ./tools/...
# and register qemu-arm-static with binfmt_misc (flag F).
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
LAB=${LAB_DIR:-/tmp/pqmesh-lab}
BIN=$ROOT/bin
ARM=${OG_ARM_STAGE:-/opt/pqmesh-armv7}
export PQMESH_OPENSSL=${PQMESH_OPENSSL:-/opt/pqmesh/openssl}
VICI=unix:///run/pqmesh/charon.vici
INTERVAL=${INTERVAL:-10m}
declare -A WIRED=([og-om2200]=10.99.0.21 [og-cm8100]=10.99.0.22)
declare -A CELL=([og-om2200]=10.98.0.21 [og-cm8100]=10.98.0.22)
# og-om2200 is configured the way a 5G-backhauled appliance should be:
# cellular MTU, and it dials out to the servers (nobody can dial in through
# carrier-grade NAT). og-cm8100 keeps the defaults.
declare -A NODE_ENV=([og-om2200]="PQMESH_MTU=1280 PQMESH_KEEP_UP=tag:server" [og-cm8100]="")
NEW_CELL_IP=10.98.0.31
RESULTS=()

pass() { RESULTS+=("PASS  $*"); echo "  PASS  $*"; }
fail() { RESULTS+=("FAIL  $*"); echo "  FAIL  $*"; }
pid_of() { cat "$LAB/$1/charon.pid" 2>/dev/null; }
in_node() { local n=$1; shift; nsenter -t "$(pid_of "$n")" -m -n -- "$@"; }
overlay_of() { jq -r .self.overlay_ip "$LAB/$1/netmap.json"; }
arm_ready() { [ -x "$ARM/opt/pqmesh/strongswan/libexec/ipsec/charon" ] && [ -x "$ARM/bin/pqmeshd" ] && [ -e /proc/sys/fs/binfmt_misc/qemu-arm ]; }

down() {
  [ -f "$LAB/radio.pid" ] && kill "$(cat "$LAB/radio.pid")" 2>/dev/null
  ip -n wan link del k-og-om2200 2>/dev/null
  ip netns exec wan sh -c 'iptables -t nat -F POSTROUTING; iptables -F FORWARD' 2>/dev/null
  rm -f "$LAB/radio.pid" "$LAB/radio-outage"
  for n in og-om2200 og-cm8100; do
    [ -f "$LAB/$n/sim.pid" ] && kill -- "-$(cat "$LAB/$n/sim.pid")" 2>/dev/null
    ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null
    ip netns del "$n" 2>/dev/null
    [ -f "$LAB/state/state.json" ] && "$BIN/pqmesh-control" remove --state "$LAB/state" --name "$n" >/dev/null 2>&1
    rm -rf "${LAB:?}/$n"
  done
  [ -f "$LAB/simcap.pid" ] && kill "$(cat "$LAB/simcap.pid")" 2>/dev/null
  rmdir /sys/fs/cgroup/memory/ogsim-cm8100 2>/dev/null
  true
}

carrier() {
  # The "wan" namespace doubles as the carrier: it routes between the wired
  # LAN (br0) and the cellular network (cell0).
  ip netns exec wan sh -c '
    ip link show cell0 >/dev/null 2>&1 || ip link add cell0 type bridge
    ip link set cell0 up
    ip addr replace 10.99.0.254/24 dev br0
    ip addr replace 10.98.0.254/24 dev cell0
    sysctl -qw net.ipv4.ip_forward=1'
  for n in control node-a node-b; do
    ip -n "$n" route replace 10.98.0.0/24 via 10.99.0.254 2>/dev/null
  done
}

appliance() { # name
  local n=$1 dir=$LAB/$1
  mkdir -p "$dir/state"
  ip netns add "$n"
  ip link add "w-$n" netns wan type veth peer name eth0 netns "$n"
  ip link add "c-$n" netns wan type veth peer name wwan0 netns "$n"
  ip -n wan link set "w-$n" master br0 up
  ip -n wan link set "c-$n" master cell0 up
  ip -n "$n" addr add "${WIRED[$n]}/24" dev eth0
  ip -n "$n" addr add "${CELL[$n]}/24" dev wwan0
  for l in lo eth0 wwan0; do ip -n "$n" link set "$l" up; done
  ip -n "$n" route add default via 10.98.0.254 dev wwan0 metric 500

  # Which binaries: real ARMv7 under QEMU for the CM8100 if staged.
  local binds=() envs=() bin=$BIN
  if [ "$n" = og-cm8100 ] && arm_ready; then
    binds=("mount --bind $ARM/opt/pqmesh /opt/pqmesh")
    # QEMU user-mode cannot translate netlink FIB-rule messages (RTM_NEWRULE),
    # so the emulated CM8100 puts peer routes in the main table. Real
    # hardware uses the default (table 220 + rule).
    envs=(QEMU_LD_PREFIX=/usr/arm-linux-gnueabihf PQMESH_ROUTING_TABLE=0)
    bin=$ARM/bin
    echo "  $n: ARMv7 binaries under qemu-arm ($(file -b "$bin/pqmeshd" | cut -d, -f1-2))"
  elif [ "$n" = og-cm8100 ]; then
    echo "  $n: ARMv7 stage not built; simulating the CM8100 with x86 binaries (resource limits still apply)"
  fi

  # Enrol exactly as an operator would: keygen on the appliance, sign on control.
  # (The FIPS provider self-tests first, as the container entrypoint does.)
  nsenter --net=/run/netns/"$n" -- env "${envs[@]}" PQMESH_OPENSSL=/opt/pqmesh/openssl \
      unshare -m sh -c "${binds[*]:-true}
        OPENSSL_CONF=/dev/null /opt/pqmesh/openssl/bin/openssl fipsinstall -module /opt/pqmesh/openssl/lib/ossl-modules/fips.so \
          -out /opt/pqmesh/openssl/ssl/fipsmodule.cnf -self_test_onload >/dev/null 2>&1 || exit 1
        $bin/pqmeshd keygen --dir $dir/state --name $n" >"$dir/keygen.log" 2>&1 \
    || { echo "  $n: keygen failed:"; tail -3 "$dir/keygen.log"; return 1; }
  "$BIN/pqmesh-control" sign --state "$LAB/state" --csr "$dir/state/node.csr" --name "$n" \
      --endpoint "${WIRED[$n]}" --ike-port 4511 --tag tag:opengear >/dev/null
  "$BIN/pqmesh-control" netmap --state "$LAB/state" --node "$n" >"$dir/state/netmap.json"
  cp "$dir/state/netmap.json" "$dir/netmap.json"

  # CM8100: 2 GB total, we give the container 256 MB like compose.opengear.yml.
  # Join the memory cgroup from the host side (`ip netns exec` remounts /sys).
  local cg="true"
  if [ "$n" = og-cm8100 ] && [ -d /sys/fs/cgroup/memory ]; then
    mkdir -p /sys/fs/cgroup/memory/ogsim-cm8100
    echo $((256*1024*1024)) >/sys/fs/cgroup/memory/ogsim-cm8100/memory.limit_in_bytes
    cg='echo $$ > /sys/fs/cgroup/memory/ogsim-cm8100/cgroup.procs'
  fi

  mkdir -p /run/pqmesh /var/lib/pqmesh
  cp "$ROOT/deploy/strongswan/strongswan.conf.in" /opt/pqmesh/strongswan.conf.in
  [ -d "$ARM/opt/pqmesh" ] && cp "$ROOT/deploy/strongswan/strongswan.conf.in" "$ARM/opt/pqmesh/strongswan.conf.in"
  setsid sh -c "$cg; exec ip netns exec $n unshare -m --propagation private sh -c \"\$0\"" "
      mount -t tmpfs tmpfs /run/pqmesh
      mount --bind $dir/state /var/lib/pqmesh
      ${binds[*]:-true}
      export PATH=$bin:/opt/pqmesh/strongswan/sbin:/opt/pqmesh/openssl/bin:\$PATH ${envs[*]}
      export PQMESH_OPENSSL=/opt/pqmesh/openssl OPENSSL_CONF=/opt/pqmesh/openssl/ssl/openssl.cnf
      $bin/ogsim ipsecd --ports 500,4500 >$dir/ogsim-ipsecd.log 2>&1 &
      $bin/ogsim fwreload --every 60s >$dir/ogsim-fwreload.log 2>&1 &
      sleep 0.5
      exec env PQMESH_IKE_PORT=4510 PQMESH_NATT_PORT=4511 PQMESH_AUTO_ENDPOINTS=1 \
               PQMESH_INTERVAL=$INTERVAL ${NODE_ENV[$n]} $ROOT/deploy/docker/entrypoint.sh node" \
      >"$dir/entrypoint.log" 2>&1 &
  echo $! >"$dir/sim.pid"
  for _ in $(seq 150); do
    local cp; cp=$(ip netns pids "$n" 2>/dev/null | while read -r p; do
      [ "$(cat /proc/"$p"/comm 2>/dev/null)" = charon ] && echo "$p"; done | head -1)
    # under QEMU the process name is the emulator; match the command line instead
    [ -z "$cp" ] && cp=$(ip netns pids "$n" 2>/dev/null | while read -r p; do
      tr '\0' ' ' </proc/"$p"/cmdline 2>/dev/null | grep -q "ipsec/charon" && echo "$p"; done | head -1)
    if [ -n "$cp" ] && nsenter -t "$cp" -m -- test -S /run/pqmesh/charon.vici; then
      echo "$cp" >"$dir/charon.pid"; return 0
    fi
    sleep 0.2
  done
  echo "  $n did not start; see $dir/entrypoint.log"; tail -5 "$dir/entrypoint.log"; return 1
}

ping_ok() { # from to [count]
  in_node "$1" ping -c "${3:-3}" -W 3 -I "$(overlay_of "$1")" "$2" >/dev/null 2>&1
}

verify_node() { # node -> 0 if COMPLIANT
  local pq=$BIN/pqverify
  [ "$1" = og-cm8100 ] && arm_ready && pq=$ARM/bin/pqverify
  in_node "$1" env QEMU_LD_PREFIX=/usr/arm-linux-gnueabihf PQMESH_OPENSSL=/opt/pqmesh/openssl \
      "$pq" --vici "$VICI" --overlay 100.96.0.0/12 --json "$LAB/$1/pqverify.json" >"$LAB/$1/pqverify.txt" 2>&1
}

radio_bytes() { # total IP bytes both directions so far
  jq '.uplink.ip_bytes + .downlink.ip_bytes' "$LAB/og-om2200/radio.json" 2>/dev/null || echo 0
}
radio_get() { jq -r "$1" "$LAB/og-om2200/radio.json" 2>/dev/null; }
measure() { # seconds-to-settle command... -> prints IP bytes the command cost on the radio link
  local wait=$1; shift
  sleep 1.5; local b0; b0=$(radio_bytes)
  "$@" >/dev/null 2>&1
  sleep "$wait"; echo $(( $(radio_bytes) - b0 ))
}

# og-om2200 is on its cellular modem since step 5. Put a 5G radio and a
# carrier-grade NAT between it and the world, then make it re-attach (new
# address behind the NAT), as a modem does.
fiveg() {
  local n=og-om2200 dir=$LAB/og-om2200 C OM A
  command -v ethtool >/dev/null || { fail "5G stage needs ethtool (apt install ethtool)"; return 1; }
  C=$(overlay_of control); OM=$(overlay_of og-om2200); A=$(overlay_of node-a)
  ip -n wan link set "c-$n" nomaster
  ip -n wan link add "k-$n" type veth peer name "j-$n"
  ip -n wan link set "k-$n" master cell0 up
  for l in "c-$n" "j-$n"; do
    ip -n wan link set "$l" arp off up
    ip netns exec wan sysctl -qw "net.ipv4.conf.$l.forwarding=0"
  done
  # The radio copies raw frames, so the kernel must not leave checksums or
  # segmentation to "hardware" on the links it reads from.
  for l in "c-$n" "j-$n" "k-$n"; do ip netns exec wan ethtool -K "$l" tx off tso off gso off gro off >/dev/null 2>&1; done
  ip netns exec "$n" ethtool -K wwan0 tx off tso off gso off gro off >/dev/null 2>&1
  ip -n "$n" link set wwan0 mtu 1428
  ip netns exec wan "$BIN/ogsim" radio --a "c-$n" --b "j-$n" --delay 30ms --jitter 10ms --loss 0.01 \
      --mtu 1428 --drop-fragments --outage "$LAB/radio-outage" --stats "$dir/radio.json" >"$dir/radio.log" 2>&1 &
  echo $! >"$LAB/radio.pid"
  ip netns exec wan sh -c '
    sysctl -qw net.netfilter.nf_conntrack_udp_timeout=30 net.netfilter.nf_conntrack_udp_timeout_stream=30
    iptables -t nat -A POSTROUTING -s 10.98.0.0/24 -o br0 -j MASQUERADE --random
    iptables -A FORWARD -i br0 -o cell0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i br0 -o cell0 -j DROP'
  sleep 1
  echo "  radio: $(tail -1 "$dir/radio.log" | sed 's/^[0-9:]* //')"
  echo "  carrier NAT: 10.98.0.0/24 -> 10.99.0.254 (random ports, UDP mappings expire after 30 s idle, no inbound)"
  ip -n "$n" addr del "${CELL[$n]}/24" dev wwan0
  ip -n "$n" addr add "$NEW_CELL_IP/24" dev wwan0
  ip -n "$n" route replace default via 10.98.0.254 dev wwan0 metric 500
  echo "  $n: modem re-attached as $NEW_CELL_IP behind the carrier NAT at $(date +%T)"

  # 8a. MOBIKE moves every SA behind the NAT and NAT-T takes over.
  local sa="" t0=$SECONDS
  for _ in $(seq 60); do
    sa=$(in_node control /opt/pqmesh/strongswan/sbin/swanctl --uri "$VICI" --list-sas --ike "pqmesh-$n" --raw 2>/dev/null)
    grep -q 'remote-host=10.99.0.254' <<<"$sa" && grep -q 'nat-remote=yes' <<<"$sa" && break
    sleep 1
  done
  local rport; rport=$(grep -o 'remote-port=[0-9]*' <<<"$sa" | head -1 | cut -d= -f2)
  if grep -q 'remote-host=10.99.0.254' <<<"$sa" && grep -q 'nat-remote=yes' <<<"$sa"; then
    pass "$n: tunnels followed the re-attach behind CGNAT in $((SECONDS - t0)) s (control sees 10.99.0.254:$rport, NAT detected)"
  else fail "$n: control did not see the appliance behind the carrier NAT"; fi

  # 8b. Admin direction (server -> appliance) and back, over the lossy link.
  local ok=0
  in_node control ping -c 10 -i 0.3 -W 2 -I "$C" "$OM" >"$dir/5g-ping-in.txt" 2>&1 && ok=$((ok + 1))
  in_node node-a ping -c 10 -i 0.3 -W 2 -I "$A" "$OM" >"$dir/5g-ping-a.txt" 2>&1 && ok=$((ok + 1))
  in_node "$n" ping -c 10 -i 0.3 -W 2 -I "$OM" "$C" >"$dir/5g-ping-out.txt" 2>&1 && ok=$((ok + 1))
  local rtt; rtt=$(grep -o 'rtt min/avg/max/mdev = [0-9./]*' "$dir/5g-ping-in.txt" | cut -d= -f2 | cut -d/ -f2)
  if [ $ok = 3 ]; then
    pass "control -> $n, node-a -> $n (dialled out by keep-up) and $n -> control all answer; RTT ${rtt} ms, $(grep -o '[0-9.]*% packet loss' "$dir/5g-ping-in.txt")"
  else fail "reachability over 5G: $ok/3 directions answered"; fi

  # 8c. TCP both ways; nothing may exceed the 1428-byte path or fragment.
  local big0 frag0 up down
  big0=$(( $(radio_get .uplink.too_big) + $(radio_get .downlink.too_big) ))
  frag0=$(( $(radio_get .uplink.fragments_dropped) + $(radio_get .downlink.fragments_dropped) ))
  in_node control iperf3 -s -B "$C" -p 5201 -D -I "$LAB/iperf3.pid" >/dev/null 2>&1; sleep 0.5
  iperf() { # extra-args jq-filter; one retry (a lost packet can break iperf3's own setup)
    local out i
    for i in 1 2; do
      out=$(in_node "$n" timeout 120 iperf3 -c "$C" -B "$OM" -p 5201 -n 4M --connect-timeout 5000 $1 -J 2>/dev/null | jq -er "$2" 2>/dev/null) && { echo "$out"; return; }
      sleep 2
    done
  }
  up=$(iperf "" '"\(.end.sum_sent.bits_per_second/1e6*100|floor/100) Mbit/s, \(.end.sum_sent.retransmits) retransmits"')
  sleep 1
  down=$(iperf "-R" '"\(.end.sum_received.bits_per_second/1e6*100|floor/100) Mbit/s, \(.end.sum_sent.retransmits) retransmits"')
  kill "$(cat "$LAB/iperf3.pid" 2>/dev/null)" 2>/dev/null
  local big frag
  big=$(( $(radio_get .uplink.too_big) + $(radio_get .downlink.too_big) - big0 ))
  frag=$(( $(radio_get .uplink.fragments_dropped) + $(radio_get .downlink.fragments_dropped) - frag0 ))
  if [ -n "$up" ] && [ -n "$down" ] && [ "$up" != null ] && [ "$big" = 0 ] && [ "$frag" = 0 ]; then
    pass "4 MB each way over 5G: up $up; down $down; 0 packets over the 1428-byte path, 0 fragments (MTU 1280)"
  else fail "TCP over 5G: up='$up' down='$down' oversize=$big fragments=$frag"; fi

  # 8d. Data budget on the radio link, from the emulator's IP byte counters.
  local tunnels idle legacy lp rekey reauth child
  tunnels=$(in_node "$n" /opt/pqmesh/strongswan/sbin/swanctl --uri "$VICI" --list-sas 2>/dev/null | grep -c ESTABLISHED)
  sleep 5; local b0; b0=$(radio_bytes); sleep 300; idle=$(( $(radio_bytes) - b0 ))
  local q  # what the agent sends: its version and SHA-384 fingerprints of the PEMs it holds
  q=$(python3 -c 'import json,sys,hashlib; m=json.load(open(sys.argv[1])); h=lambda s: hashlib.sha384(s.encode()).hexdigest()
print("known=%d&wait=1&ca=%s&cert=%s" % (m["version"], h(m["ca_pem"]), h(m["self"]["cert_pem"])))' "$LAB/$n/state/netmap.json")
  legacy=$(measure 3 in_node "$n" curl -s -m 20 --interface "$OM" "http://$C:8080/v1/netmap")
  lp=$(measure 3 in_node "$n" curl -s -m 20 --compressed --interface "$OM" "http://$C:8080/v1/netmap?$q")
  child=$(in_node "$n" /opt/pqmesh/strongswan/sbin/swanctl --uri "$VICI" --list-sas --ike pqmesh-control --raw 2>/dev/null | grep -o 'uniqueid=[0-9]*' | sed -n 2p | cut -d= -f2)
  rekey=$(measure 6 in_node "$n" /opt/pqmesh/strongswan/sbin/swanctl --uri "$VICI" --rekey --child-id "$child")
  reauth=$(measure 20 in_node "$n" /opt/pqmesh/strongswan/sbin/swanctl --uri "$VICI" --rekey --ike pqmesh-control --reauth)
  awk -v idle="$idle" -v t="$tunnels" -v legacy="$legacy" -v lp="$lp" -v rk="$rekey" -v ra="$reauth" 'BEGIN {
    month = 30*24*3600; per_tunnel_idle = idle/t/300*month
    tun = per_tunnel_idle + rk*24*30 + ra*6*30
    printf "5G data budget for one appliance (IP bytes on the radio link, measured)\n"
    printf "  idle tunnel (NAT keepalive 20 s + DPD 30 s), per tunnel   %8.1f MB/month  (%d bytes / 300 s over %d tunnels)\n", per_tunnel_idle/1e6, idle, t
    printf "  CHILD_SA rekey with ML-KEM-1024, hourly                    %8.1f MB/month  (%d bytes each)\n", rk*720/1e6, rk
    printf "  IKE re-authentication (ML-DSA-87 certs), every 4 h         %8.1f MB/month  (%d bytes each)\n", ra*180/1e6, ra
    printf "  = one always-on tunnel                                     %8.1f MB/month\n", tun/1e6
    printf "  control-plane polling, before: full netmap every 30 s       %8.1f MB/month  (%d bytes each)\n", legacy*86400/1e6, legacy
    printf "  control-plane polling, now: long-poll, 10 min, no change    %8.1f MB/month  (%d bytes each, new TCP connection)\n", lp*4320/1e6, lp
    printf "  appliance total with 2 always-on tunnels (control + 1 server), idle: %.0f MB/month (was %.0f MB/month)\n", (2*tun + lp*4320)/1e6, (2*tun + legacy*86400)/1e6
  }' | tee "$LAB/5g-budget.txt" | sed 's/^/  /'
  if [ "$lp" -gt 0 ] && [ "$lp" -lt "$legacy" ]; then pass "long-poll costs $lp bytes per period vs $legacy bytes per legacy poll (see $LAB/5g-budget.txt)"
  else fail "data budget measurement (long-poll $lp, legacy $legacy)"; fi

  # 8e. A 60 s radio outage: longer than the NAT mapping lives, so the
  # appliance comes back on a new external port. Nobody touches anything.
  # The carrier drops inbound packets for the appliance too, before its NAT
  # sees them, so nothing refreshes the mapping and it expires after 30 s.
  touch "$LAB/radio-outage"; ip netns exec wan iptables -t raw -I PREROUTING -i br0 -d 10.99.0.254 -j DROP
  echo "  outage starts $(date +%T)"
  sleep 60
  rm -f "$LAB/radio-outage"; ip netns exec wan iptables -t raw -D PREROUTING -i br0 -d 10.99.0.254 -j DROP
  echo "  outage ends $(date +%T)"
  local t1=$SECONDS rec="" rec2=""
  for _ in $(seq 120); do
    if in_node control ping -c 1 -W 1 -I "$C" "$OM" >/dev/null 2>&1; then rec=$((SECONDS - t1)); break; fi
    sleep 1
  done
  for _ in $(seq 60); do
    if in_node node-a ping -c 1 -W 1 -I "$A" "$OM" >/dev/null 2>&1; then rec2=$((SECONDS - t1)); break; fi
    sleep 1
  done
  local np; np=$(in_node control /opt/pqmesh/strongswan/sbin/swanctl --uri "$VICI" --list-sas --ike "pqmesh-$n" --raw 2>/dev/null | grep -o 'remote-port=[0-9]*' | head -1 | cut -d= -f2)
  if [ -n "$rec" ] && [ -n "$rec2" ]; then
    local how="same NAT port $rport"; [ "${np:-$rport}" != "$rport" ] && how="carrier NAT re-mapped it: port $rport -> $np"
    pass "after the 60 s outage, control reached $n in ${rec} s and node-a in ${rec2} s, no manual action ($how)"
  else fail "no recovery after the outage (control: ${rec:-none}, node-a: ${rec2:-none})"; fi

  # The control plane recovered too: a change reaches the appliance promptly.
  local before; before=$(grep -c "applied netmap" "$dir/entrypoint.log")
  "$BIN/pqmesh-control" acl --state "$LAB/state" --src "$n" --dst control --rule-name "sim: change" >/dev/null
  local seen=""
  for i in $(seq 30); do
    [ "$(grep -c "applied netmap" "$dir/entrypoint.log")" -gt "$before" ] && { seen=$i; break; }
    sleep 1
  done
  "$BIN/pqmesh-control" acl --state "$LAB/state" --remove-rule \
      "$("$BIN/pqmesh-control" acl --state "$LAB/state" --list | grep -c '^[0-9]')" >/dev/null
  if [ -n "$seen" ]; then pass "$n: control-plane change applied ${seen} s after it was made (long-poll survived the outage)"
  else fail "$n: control-plane change not applied within 30 s after the outage"; fi

  if verify_node "$n"; then pass "$n on 5G: $(grep '^result:' "$dir/pqverify.txt")"
  else fail "$n on 5G: $(grep -E 'FAIL' "$dir/pqverify.txt" | tr '\n' ' ')"; fi
  echo "  radio counters: $(jq -c . "$dir/radio.json")"
}

run() {
  [ -f "$LAB/control/charon.pid" ] || { echo "run lab/lab.sh up first"; exit 2; }
  down
  echo "== carrier network (wired LAN 10.99.0.0/24, cellular 10.98.0.0/24)"
  carrier
  ip netns exec wan tcpdump -i any -U -s 0 -w "$LAB/opengear-sim.pcap" 'udp or esp or icmp or tcp' >/dev/null 2>&1 &
  echo $! >"$LAB/simcap.pid"
  echo "== appliances"
  appliance og-om2200 || exit 1
  appliance og-cm8100 || exit 1
  sleep 4   # every agent's long-poll returns as soon as the netmap changes

  echo "== 1. built-in IPsec owns 500/4500, pqmesh runs on 4510/4511"
  for n in og-om2200 og-cm8100; do
    local ports; ports=$(ip netns exec "$n" ss -Hulnp 2>/dev/null)
    if echo "$ports" | grep -q ':500 .*ogsim' && echo "$ports" | grep -q ':4500 .*ogsim' &&
       echo "$ports" | grep -q ':4510 ' && echo "$ports" | grep -q ':4511 '; then
      pass "$n: ogsim holds udp/500+4500, charon listens on udp/4510+4511"
    else fail "$n: unexpected sockets: $(echo "$ports" | awk '{print $4}' | tr '\n' ' ')"; fi
  done

  echo "== 2. mesh connectivity through CNSA 2.0 tunnels"
  local A C OM CM
  A=$(overlay_of node-a); C=$(overlay_of control); OM=$(overlay_of og-om2200); CM=$(overlay_of og-cm8100)
  for pair in "node-a $OM" "node-a $CM" "og-om2200 $C" "og-cm8100 $C" "og-om2200 $CM" "og-cm8100 $A"; do
    set -- $pair
    ping_ok "$1" "$2" 1; sleep 1
    if ping_ok "$1" "$2"; then pass "$1 -> $2"; else fail "$1 -> $2"; fi
  done

  echo "== 3. pqverify on the appliances"
  for n in og-om2200 og-cm8100; do
    if verify_node "$n"; then pass "$n: $(grep '^result:' "$LAB/$n/pqverify.txt")"
    else fail "$n: $(grep -E 'FAIL|result:' "$LAB/$n/pqverify.txt" | tr '\n' ' ')"; fi
  done

  echo "== 4. firewall reload wipes the anti-spoof rule; the agent restores it"
  local seen=0
  for _ in $(seq 90); do
    if grep -q "flushed" "$LAB/og-om2200/ogsim-fwreload.log" 2>/dev/null; then seen=1; break; fi
    sleep 1
  done
  sleep 4
  if [ $seen = 1 ] && grep -q "anti-spoof rule was missing" "$LAB/og-om2200/entrypoint.log" &&
     ip netns exec og-om2200 iptables -t raw -S PREROUTING | grep -q -- "-s 100.96.0.0/12 ! -i ipsec0 -m addrtype ! --src-type LOCAL -j DROP"; then
    pass "og-om2200: rule flushed by the reload and reinstalled by pqmeshd (heal interval 2s)"
  else fail "og-om2200: anti-spoof rule not restored after firewall reload"; fi

  echo "== 5. cellular failover (wired WAN down) with MOBIKE"
  in_node og-om2200 ping -i 0.2 -W 1 -c 150 -I "$OM" "$C" >"$LAB/og-om2200/failover-ping.txt" 2>&1 &
  local pp=$!
  sleep 5
  ip -n og-om2200 link set eth0 down
  echo "  og-om2200: eth0 down at $(date +%T); traffic must move to wwan0 (${CELL[og-om2200]})"
  wait $pp
  local loss; loss=$(grep -o '[0-9.]*% packet loss' "$LAB/og-om2200/failover-ping.txt")
  local rx; rx=$(grep -o '[0-9]* received' "$LAB/og-om2200/failover-ping.txt" | cut -d' ' -f1)
  local peerhost; peerhost=$(in_node control /opt/pqmesh/strongswan/sbin/swanctl --uri "$VICI" --list-sas --ike pqmesh-og-om2200 --raw 2>/dev/null | grep -o 'remote-host=[0-9.]*' | head -1)
  if [ "${rx:-0}" -gt 100 ] && [ "$peerhost" = "remote-host=${CELL[og-om2200]}" ]; then
    pass "og-om2200: tunnel survived failover ($loss over 30 s); control now sees $peerhost"
  else fail "og-om2200: failover ($loss received=${rx:-0}, control sees ${peerhost:-no SA})"; fi
  sleep 6
  if "$BIN/pqmesh-control" nodes --state "$LAB/state" | grep og-om2200 | grep -q "${CELL[og-om2200]}"; then
    pass "og-om2200: agent reported its new endpoint; control updated the netmap"
  else fail "og-om2200: endpoint not updated on control"; fi
  if verify_node og-om2200; then pass "og-om2200 after failover: $(grep '^result:' "$LAB/og-om2200/pqverify.txt")"
  else fail "og-om2200 after failover: $(grep -E 'FAIL' "$LAB/og-om2200/pqverify.txt" | tr '\n' ' ')"; fi

  echo "== 6. wire: both carrier networks, no plaintext, CNSA 2.0 on every IKE SA"
  sleep 1; kill "$(cat "$LAB/simcap.pid")" 2>/dev/null; sleep 1
  if "$BIN/pqverify" --no-host --pcap "$LAB/opengear-sim.pcap" --overlay 100.96.0.0/12 >"$LAB/opengear-sim-wire.txt" 2>&1; then
    pass "wire: $(grep '^result:' "$LAB/opengear-sim-wire.txt")"
  else fail "wire: $(grep -E 'FAIL' "$LAB/opengear-sim-wire.txt" | head -3 | tr '\n' ' ')"; fi

  echo "== 7. spoofing: plaintext packet claiming node-a's overlay address"
  # The carrier ("wan") plays attacker: it sends UDP from node-a's overlay IP
  # straight to og-cm8100's wired interface, bypassing IPsec.
  ip netns exec og-cm8100 python3 -c '
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("0.0.0.0",9999)); s.settimeout(4)
try: s.recvfrom(100); print("RECEIVED")
except socket.timeout: print("DROPPED")' >"$LAB/spoof.txt" 2>&1 &
  local lp=$!
  sleep 0.5
  ip netns exec wan sh -c "ip addr add $A/32 dev lo 2>/dev/null; ip route replace $CM/32 via ${WIRED[og-cm8100]} dev br0
    python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((\"$A\",0)); [s.sendto(b\"spoof\",(\"$CM\",9999)) for _ in range(5)]'
    ip addr del $A/32 dev lo"
  wait $lp
  if grep -q DROPPED "$LAB/spoof.txt"; then pass "og-cm8100: spoofed overlay-source packet dropped by the anti-spoof rule"
  else fail "og-cm8100: spoofed packet was delivered"; fi

  echo "== 8. 5G backhaul: carrier-grade NAT, latency, loss, small path MTU, outage"
  fiveg || true

  echo
  echo "Opengear simulator summary"
  printf '%s\n' "${RESULTS[@]}"
  local f; f=$(printf '%s\n' "${RESULTS[@]}" | grep -c '^FAIL')
  echo "$((${#RESULTS[@]} - f)) passed, $f failed"
  [ "$f" = 0 ]
}

case "${1:-run}" in
  run) run ;;
  down) down ;;
  *) echo "usage: $0 run|down"; exit 2 ;;
esac
