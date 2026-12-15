#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Soak test: many devices, many hours, continuous traffic checks and injected
# failures, with leak tracking. Every device runs the production container
# entrypoint (deploy/docker/entrypoint.sh) in its own network + mount
# namespace, restarted by a supervisor the way Docker's restart policy would.
#
#   sudo lab/soak.sh run        build the network, enrol everything, soak, report
#   sudo lab/soak.sh report     (re)write the report from the collected data
#   sudo lab/soak.sh down       stop and remove everything
#
# Environment (defaults):
#   SERVERS=10      wired servers (2 of them are jump hosts: tag:jump)
#   APPLIANCES=50   Opengear-style appliances on 5G behind carrier-grade NAT:
#                   PQMESH_MTU=1280, PQMESH_KEEP_UP=tag:jump, no endpoint,
#                   ports 4510/4511, a userspace radio link each (30 ms +/- 10 ms,
#                   1% loss each way, 1428-byte path, fragments dropped)
#   HOURS=2         soak duration (after everything is up)
#   ACCEL=24        key rotation runs this many times faster than production
#                   (24: IKE re-authentication every 10 min, CHILD_SA rekey
#                   every 2.5 min), so a few hours covers days of rotations
#   CHAOS_EVERY=90  seconds between injected failures
#   SOAK_DIR=/tmp/pqmesh-soak
#   KEEP=1          leave the devices running after the report (for inspection)
#
# Traffic checks, every few seconds (pass = a reply within 10 s, pinging once a second):
#   admin    jump server -> appliance  (works only because the appliance dials out)
#   og-out   appliance -> any server   (on demand, through the carrier NAT)
#   srv      server -> server          (on demand)
#   ctl      any device -> control node
# A check that touches a device inside an injected failure window is recorded
# but excluded from the pass rate. Appliance <-> appliance across two carrier
# NATs needs a relay (roadmap M2) and is not checked.
#
# Injected failures: radio outages that outlive the NAT mapping, modem
# re-attach with a new address, appliance firewall reloads, charon and agent
# crashes (container restart), devices leaving and new ones enrolling, ACL
# changes (a rule withdrawn and restored), certificate renewals, and a control
# node restart every hour. Access is deny-by-default; the soak's rules are:
# servers <-> servers, jump hosts <-> appliances, appliances <-> servers.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT/bin
S=${SOAK_DIR:-/tmp/pqmesh-soak}
SERVERS=${SERVERS:-10}
APPLIANCES=${APPLIANCES:-50}
HOURS=${HOURS:-2}
DURATION=${DURATION:-$((HOURS * 3600))}   # seconds; overrides HOURS (short smoke runs)
ACCEL=${ACCEL:-24}
CHAOS_EVERY=${CHAOS_EVERY:-90}
export PQMESH_OPENSSL=${PQMESH_OPENSSL:-/opt/pqmesh/openssl}
SW=/opt/pqmesh/strongswan
VICI=unix:///run/pqmesh/charon.vici
REAUTH=$((14400 / ACCEL))s
REKEY=$((3600 / ACCEL))s

log() { echo "$(date +%T) $*" | tee -a "$S/soak.log"; }
now() { date +%s; }
ns() { echo "sk-$1"; }

down() {
  touch "$S/stop" 2>/dev/null
  for f in "$S"/*/supervisor.pid "$S"/*/radio.pid "$S"/loops.pid; do
    [ -f "$f" ] && xargs -r kill <"$f" 2>/dev/null
  done
  for n in $(ip netns list 2>/dev/null | awk '/^sk-/{print $1}'); do
    ip netns pids "$n" 2>/dev/null | xargs -r kill -9 2>/dev/null
  done
  sleep 1
  for n in $(ip netns list 2>/dev/null | awk '/^sk-/{print $1}'); do ip netns del "$n"; done
  pkill -f "ogsim radio --a c-o" 2>/dev/null
  true
}

# ---------------------------------------------------------------- topology
wan() {
  ip netns add sk-wan
  ip netns exec sk-wan sh -c '
    ip link set lo up
    ip link add sk-lan type bridge; ip link set sk-lan up; ip addr add 10.120.0.1/16 dev sk-lan
    ip link add sk-cell type bridge; ip link set sk-cell up; ip addr add 10.121.0.1/16 dev sk-cell
    sysctl -qw net.ipv4.ip_forward=1
    sysctl -qw net.netfilter.nf_conntrack_udp_timeout=30 net.netfilter.nf_conntrack_udp_timeout_stream=30
    iptables -t nat -A POSTROUTING -s 10.121.0.0/16 -o sk-lan -j MASQUERADE --random
    iptables -A FORWARD -i sk-lan -o sk-cell -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -i sk-lan -o sk-cell -j DROP'
}

wired() { # name ip
  local n; n=$(ns "$1")
  ip netns add "$n"
  ip link add "w-$1" netns sk-wan type veth peer name eth0 netns "$n"
  ip -n sk-wan link set "w-$1" master sk-lan up
  ip -n "$n" addr add "$2/16" dev eth0
  ip -n "$n" link set lo up; ip -n "$n" link set eth0 up
  ip -n "$n" route add default via 10.120.0.1
}

cellular() { # name ip
  local n d=$S/$1; n=$(ns "$1")
  ip netns add "$n"
  ip link add "c-$1" netns sk-wan type veth peer name wwan0 netns "$n"
  ip -n sk-wan link add "k-$1" type veth peer name "j-$1"
  ip -n sk-wan link set "k-$1" master sk-cell up
  for l in "c-$1" "j-$1"; do
    ip -n sk-wan link set "$l" arp off up
    ip netns exec sk-wan sysctl -qw "net.ipv4.conf.$l.forwarding=0"
  done
  for l in "c-$1" "j-$1" "k-$1"; do ip netns exec sk-wan ethtool -K "$l" tx off tso off gso off gro off >/dev/null 2>&1; done
  ip netns exec "$n" ethtool -K wwan0 tx off tso off gso off gro off >/dev/null 2>&1
  ip -n "$n" link set wwan0 mtu 1428
  ip -n "$n" addr add "$2/16" dev wwan0
  ip -n "$n" link set lo up; ip -n "$n" link set wwan0 up
  ip -n "$n" route add default via 10.121.0.1
  ip netns exec sk-wan "$BIN/ogsim" radio --a "c-$1" --b "j-$1" --delay 30ms --jitter 10ms --loss 0.01 \
      --mtu 1428 --drop-fragments --outage "$d/outage" --stats "$d/radio.json" >"$d/radio.log" 2>&1 &
  echo $! >"$d/radio.pid"
}

# ---------------------------------------------------------------- devices
# supervise NAME MODE ENV...: run the container entrypoint in the device's
# namespaces; restart it 2 s after it exits (Docker --restart always).
supervise() {
  local name=$1 mode=$2; shift 2
  local d=$S/$name n; n=$(ns "$name")
  # each device has its own OpenSSL config dir, as a container would: the
  # entrypoint rewrites fipsmodule.cnf (FIPS self-test) on every start
  [ -d "$d/ssl" ] || cp -a "$PQMESH_OPENSSL/ssl" "$d/ssl"
  (
    while [ ! -f "$S/stop" ] && [ ! -f "$d/gone" ]; do
      nsenter --net=/run/netns/"$n" -- unshare -m --propagation private sh -c "
        mount -t tmpfs tmpfs /run/pqmesh
        mount --bind $d/state /var/lib/pqmesh
        mount --bind $d/cstate /var/lib/pqmesh-control
        mount --bind $d/ssl $PQMESH_OPENSSL/ssl
        export PATH=$BIN:$SW/sbin:$PQMESH_OPENSSL/bin:\$PATH
        export PQMESH_OPENSSL=$PQMESH_OPENSSL OPENSSL_CONF=$PQMESH_OPENSSL/ssl/openssl.cnf
        exec env $* PQMESH_INTERVAL=10m PQMESH_AUDIT_INTERVAL=15m \
          PQMESH_REAUTH_TIME=$REAUTH PQMESH_REKEY_TIME=$REKEY $ROOT/deploy/docker/entrypoint.sh $mode" \
        >>"$d/entrypoint.log" 2>&1
      echo "$(now) exit $?" >>"$d/restarts"
      sleep 2
    done
  ) &
  echo $! >"$d/supervisor.pid"
}

charon_pid() { # name -> pid of charon in the device's netns
  ip netns pids "$(ns "$1")" 2>/dev/null | while read -r p; do
    [ "$(cat /proc/"$p"/comm 2>/dev/null)" = charon ] && { echo "$p"; break; }
  done
}
in_dev() { local n=$1 p; shift; p=$(charon_pid "$n"); [ -n "$p" ] && nsenter -t "$p" -m -n -- "$@"; }
overlay() { jq -r .self.overlay_ip "$S/$1/state/netmap.json" 2>/dev/null; }

enrol() { # name endpoint-or-empty tags... (prints nothing; writes state/netmap.json)
  local name=$1 ep=$2; shift 2
  local d=$S/$name args=()
  mkdir -p "$d/state" "$d/cstate"
  "$BIN/pqmeshd" keygen --dir "$d/state" --name "$name" >/dev/null 2>&1 || return 1
  [ -n "$ep" ] && args+=(--endpoint "$ep")
  [[ "$name" == o* ]] && args+=(--ike-port 4511)
  for t in "$@"; do args+=(--tag "$t"); done
  "$BIN/pqmesh-control" sign --state "$S/control/cstate" --csr "$d/state/node.csr" --name "$name" "${args[@]}" >/dev/null || return 1
  "$BIN/pqmesh-control" netmap --state "$S/control/cstate" --node "$name" >"$d/state/netmap.json"
}

start_server() { # index
  local name; name=$(printf 's%02d' "$1")
  local ip=10.120.1.$1 tags=(tag:server)
  [ "$1" -le 2 ] && tags+=(tag:jump)
  wired "$name" "$ip"
  enrol "$name" "$ip" "${tags[@]}" || { log "enrol $name failed"; return 1; }
  supervise "$name" node PQMESH_NAME="$name"
}

start_appliance() { # index
  local name; name=$(printf 'o%02d' "$1")
  mkdir -p "$S/$name"
  cellular "$name" "10.121.1.$1"
  enrol "$name" "" tag:opengear || { log "enrol $name failed"; return 1; }
  supervise "$name" node PQMESH_NAME="$name" PQMESH_IKE_PORT=4510 PQMESH_NATT_PORT=4511 \
      PQMESH_MTU=1280 PQMESH_KEEP_UP=tag:jump
}

remove_appliance() { # name
  local name=$1 n; n=$(ns "$1")
  touch "$S/$name/gone"
  xargs -r kill <"$S/$name/supervisor.pid" 2>/dev/null
  ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null
  "$BIN/pqmesh-control" remove --state "$S/control/cstate" --name "$name" >/dev/null 2>&1
  sleep 1
  ip netns pids "$n" 2>/dev/null | xargs -r kill -9 2>/dev/null
  xargs -r kill <"$S/$name/radio.pid" 2>/dev/null
  ip netns del "$n" 2>/dev/null
  ip -n sk-wan link del "k-$name" 2>/dev/null
}

devices() { # live device names of a kind (s|o)
  for d in "$S"/"$1"[0-9]*; do
    [ -d "$d" ] && [ ! -f "$d/gone" ] && basename "$d"
  done
}
pick() { shuf -n 1; }

# exclusion windows: a device under an injected failure until <epoch>
hold() { echo "$(( $(now) + $2 ))" >"$S/hold/$1"; }
held() { local f=$S/hold/$1; [ -f "$f" ] && [ "$(cat "$f")" -gt "$(now)" ]; }

# ---------------------------------------------------------------- traffic
probe() { # src dst category
  local src=$1 dst=$2 cat=$3 so dov ok=0 ex=0
  so=$(overlay "$src"); dov=$(overlay "$dst")
  { [ -z "$so" ] || [ -z "$dov" ]; } && return
  # One ping a second until the first reply, for up to 10 s. A first contact
  # needs the handshake first (~25 packets over a lossy link, first retry
  # after 2 s); packets sent before the tunnel exists are dropped, as with
  # TCP's first SYN, so the check keeps sending like a TCP connect would.
  ip netns exec "$(ns "$src")" ping -c 1 -i 1 -w 10 -I "$so" "$dov" >/dev/null 2>&1 && ok=1
  { held "$src" || held "$dst" || held all || { [ "$cat" = og-out ] && held acl; }; } && ex=1
  echo "$(now),$cat,$src,$dst,$ok,$ex" >>"$S/probes.csv"
}

probe_loop() {
  while [ ! -f "$S/stop" ]; do
    local og srv jump
    og=$(devices o | pick); srv=$(devices s | pick)
    jump=$(printf 's01\ns02\n' | pick)
    probe "$jump" "$og" admin &
    probe "$(devices o | pick)" "$srv" og-out &
    probe "$(devices s | pick)" "$(devices s | pick)" srv &
    probe "$( (devices s; devices o) | pick)" control ctl &
    wait
    sleep 2
  done
}

# ---------------------------------------------------------------- leaks
sample_loop() {
  while [ ! -f "$S/stop" ]; do
    local t; t=$(now)
    for d in control $(devices s) $(devices o); do
      for p in $(ip netns pids "$(ns "$d")" 2>/dev/null); do
        local c; c=$(cat /proc/"$p"/comm 2>/dev/null)
        case "$c" in charon|pqmeshd|pqmesh-control)
          awk -v t="$t" -v d="$d" -v c="$c" -v fds="$(ls /proc/"$p"/fd 2>/dev/null | wc -l)" \
            '/^VmRSS/{r=$2} /^Threads/{th=$2} END{printf "%s,%s,%s,%s,%s,%s\n", t, d, c, r, fds, th}' \
            /proc/"$p"/status >>"$S/resources.csv" 2>/dev/null ;;
        esac
      done
    done
    local sas; sas=$(in_dev control "$SW/sbin/swanctl" --uri "$VICI" --list-sas 2>/dev/null | grep -c ESTABLISHED)
    echo "$t,${sas:-0}" >>"$S/control-sas.csv"
    sleep 60
  done
}

# ---------------------------------------------------------------- chaos
event() { echo "$(now),$1,$2,$3" >>"$S/events.csv"; log "chaos: $1 $2 $3"; }

recover() { # kind target from-node to-node: time until to is reachable from from
  local t0; t0=$(now)
  for _ in $(seq 150); do
    if ip netns exec "$(ns "$3")" ping -c 1 -W 1 -I "$(overlay "$3")" "$(overlay "$4")" >/dev/null 2>&1; then
      echo "$(now),$1,$2,$(( $(now) - t0 ))" >>"$S/recoveries.csv"; return
    fi
    sleep 1
  done
  echo "$(now),$1,$2,-1" >>"$S/recoveries.csv"
}

chaos_one() {
  local r og s n
  og=$(devices o | pick); s=$(devices s | pick)
  r=$((RANDOM % 100))
  if [ $r -lt 22 ]; then # radio outage longer than the NAT mapping lives
    local dur=$((60 + RANDOM % 60))
    hold "$og" $((dur + 200)); event outage "$og" "${dur}s"
    touch "$S/$og/outage"
    ( sleep 35; ip netns exec sk-wan conntrack -D -s "$(ip -n "$(ns "$og")" -4 -o addr show wwan0 | awk '{print $4}' | cut -d/ -f1)" >/dev/null 2>&1
      sleep $((dur - 35)); rm -f "$S/$og/outage"; recover outage "$og" s01 "$og" ) &
  elif [ $r -lt 34 ]; then # modem re-attach: new address behind the carrier NAT
    local i old new; i=$((10#${og#o})); old=$(ip -n "$(ns "$og")" -4 -o addr show wwan0 | awk '{print $4}')
    if [[ "$old" == 10.121.1.* ]]; then new=10.121.2.$i/16; else new=10.121.1.$i/16; fi
    hold "$og" 200; event reattach "$og" "$old->$new"
    ip -n "$(ns "$og")" addr del "$old" dev wwan0; ip -n "$(ns "$og")" addr add "$new" dev wwan0
    ip -n "$(ns "$og")" route replace default via 10.121.0.1
    ( recover reattach "$og" s01 "$og" ) &
  elif [ $r -lt 46 ]; then # firewall reload on the appliance
    event fwreload "$og" "iptables -t raw -F"
    ip netns exec "$(ns "$og")" iptables -t raw -F
    ( local t0; t0=$(now); for _ in $(seq 30); do
        ip netns exec "$(ns "$og")" iptables -t raw -S PREROUTING | grep -q "src-type LOCAL -j DROP" &&
          { echo "$(now),fwreload,$og,$(( $(now) - t0 ))" >>"$S/recoveries.csv"; exit; }
        sleep 1; done; echo "$(now),fwreload,$og,-1" >>"$S/recoveries.csv" ) &
  elif [ $r -lt 58 ]; then # charon crash -> container restart
    n=$( (echo "$og"; echo "$s") | pick ); hold "$n" 200; event crash-charon "$n" "kill -9"
    kill -9 "$(charon_pid "$n")" 2>/dev/null
    ( sleep 3; recover crash-charon "$n" "$n" control ) &
  elif [ $r -lt 66 ]; then # agent crash -> container restart
    n=$( (echo "$og"; echo "$s") | pick ); hold "$n" 200; event crash-agent "$n" "kill -9"
    ip netns pids "$(ns "$n")" | while read -r p; do [ "$(cat /proc/"$p"/comm 2>/dev/null)" = pqmeshd ] && kill -9 "$p"; done
    ( sleep 3; recover crash-agent "$n" "$n" control ) &
  elif [ $r -lt 76 ]; then # churn: one appliance leaves, a new one enrols
    local next; next=$(( $(cat "$S/next-og") ))
    echo $((next + 1)) >"$S/next-og"
    hold "$og" 100000; event churn "$og" "removed; o$(printf %02d "$next") enrols"
    remove_appliance "$og"
    start_appliance "$next" && { hold "$(printf 'o%02d' "$next")" 120;
      ( sleep 5; recover enrol "$(printf 'o%02d' "$next")" s01 "$(printf 'o%02d' "$next")" ) & }
  elif [ $r -lt 86 ]; then # access rule withdrawn for 2 minutes: appliances reach only the jump hosts
    hold acl 150; event acl remove "rule 3 (appliances to servers)"
    "$BIN/pqmesh-control" acl --state "$S/control/cstate" --remove-rule 3 >/dev/null
    ( sleep 120; "$BIN/pqmesh-control" acl --state "$S/control/cstate" --src tag:opengear --dst tag:server \
        --rule-name "appliances to servers" >/dev/null; event acl restore "rule 3" ) &
  else # certificate renewal
    n=$( (echo "$og"; echo "$s") | pick ); event renew "$n" "pqmesh-control renew"
    "$BIN/pqmesh-control" renew --state "$S/control/cstate" --name "$n" >/dev/null
  fi
}

chaos_loop() {
  local last_ctl; last_ctl=$(now)
  sleep 120
  while [ ! -f "$S/stop" ]; do
    if [ $(( $(now) - last_ctl )) -ge 3600 ]; then # control node restart, hourly
      last_ctl=$(now); hold all 240; event control-restart control "kill -9 charon (container restart)"
      kill -9 "$(charon_pid control)" 2>/dev/null
      ( sleep 5; recover control-restart control s01 control ) &
    else
      chaos_one
    fi
    sleep "$CHAOS_EVERY"
  done
}

# ---------------------------------------------------------------- run
run() {
  [ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
  for t in jq ethtool conntrack shuf python3; do command -v $t >/dev/null || { echo "missing $t"; exit 2; }; done
  down >/dev/null 2>&1
  rm -rf "$S"; mkdir -p "$S/hold" /run/pqmesh /var/lib/pqmesh /var/lib/pqmesh-control
  echo "ts,category,src,dst,ok,excluded" >"$S/probes.csv"
  echo "ts,node,proc,rss_kb,fds,threads" >"$S/resources.csv"
  echo "ts,event,target,detail" >"$S/events.csv"
  echo "ts,kind,target,seconds" >"$S/recoveries.csv"
  echo "ts,established_sas" >"$S/control-sas.csv"
  echo "$((APPLIANCES + 1))" >"$S/next-og"
  cp "$ROOT/deploy/strongswan/strongswan.conf.in" /opt/pqmesh/strongswan.conf.in
  OPENSSL_CONF=/dev/null "$PQMESH_OPENSSL/bin/openssl" fipsinstall -module "$PQMESH_OPENSSL/lib/ossl-modules/fips.so" \
      -out "$PQMESH_OPENSSL/ssl/fipsmodule.cnf" -self_test_onload >/dev/null 2>&1 || { echo "FIPS self-test failed"; exit 1; }
  date +%s >"$S/t-start"
  log "soak: $SERVERS servers + $APPLIANCES 5G appliances + control, $((DURATION / 60)) min, key rotation x$ACCEL (reauth $REAUTH, rekey $REKEY)"
  wan
  mkdir -p "$S/control/state" "$S/control/cstate"
  wired control 10.120.0.10
  supervise control control PQMESH_NAME=control PQMESH_CONTROL_ENDPOINT=10.120.0.10 PQMESH_ORG=soak
  for _ in $(seq 120); do [ -f "$S/control/cstate/self/netmap.json" ] && break; sleep 1; done
  cp "$S/control/cstate/self/netmap.json" "$S/control/state/netmap.json"
  # Access is deny-by-default. Rules: servers among themselves, the jump hosts
  # to every appliance (admin path), appliances to any server (last rule: the
  # chaos loop removes and restores it).
  local ctl=("$BIN/pqmesh-control" acl --state "$S/control/cstate")
  "${ctl[@]}" --src tag:server --dst tag:server --rule-name "servers" >/dev/null
  "${ctl[@]}" --src tag:jump --dst tag:opengear --rule-name "admin path" >/dev/null
  "${ctl[@]}" --src tag:opengear --dst tag:server --rule-name "appliances to servers" >/dev/null
  for i in $(seq "$SERVERS"); do start_server "$i"; done
  log "servers up; enrolling appliances"
  for i in $(seq "$APPLIANCES"); do start_appliance "$i"; sleep 0.3; done
  log "all $((SERVERS + APPLIANCES + 1)) devices started; settling 120 s"
  sleep 120
  date +%s >"$S/t-soak"
  probe_loop & echo $! >>"$S/loops.pid"
  sample_loop & echo $! >>"$S/loops.pid"
  chaos_loop & echo $! >>"$S/loops.pid"
  local end=$(( $(now) + DURATION ))
  while [ "$(now)" -lt "$end" ]; do
    local left=$(( end - $(now) )); sleep $(( left < 300 ? left : 300 ))
    log "progress: $(awk -F, 'NR>1 && $6==0 {n++; ok+=$5} END {printf "%d checks, %.3f%% pass", n, (n? 100*ok/n : 0)}' "$S/probes.csv"), $(($(wc -l <"$S/events.csv") - 1)) injected failures"
  done
  touch "$S/stop"; date +%s >"$S/t-end"
  xargs -r kill <"$S/loops.pid" 2>/dev/null
  sleep 5
  collect
  report; local rc=$?
  [ "${KEEP:-0}" = 1 ] || down >/dev/null 2>&1
  return $rc
}

collect() { # last compliance audit of every device, restart counts
  echo "node,compliant,pass,fail,warn" >"$S/compliance.csv"
  for d in control $(devices s) $(devices o); do
    in_dev "$d" env PQMESH_OPENSSL="$PQMESH_OPENSSL" "$BIN/pqverify" --vici "$VICI" --overlay 100.96.0.0/12 \
        --json /run/pqmesh/final.json >"$S/$d/pqverify-final.txt" 2>&1
    in_dev "$d" cat /run/pqmesh/final.json 2>/dev/null | jq -r --arg d "$d" \
      '[$d, .compliant, ([.results[]|select(.status=="PASS")]|length), ([.results[]|select(.status=="FAIL")]|length), ([.results[]|select(.status=="WARN")]|length)] | @csv' \
      >>"$S/compliance.csv" 2>/dev/null || echo "\"$d\",false,0,0,0" >>"$S/compliance.csv"
  done
}

report() {
  python3 - "$S" "$HOURS" <<'EOF'
import csv, sys, os, json, statistics as st, collections as co
S, hours = sys.argv[1], sys.argv[2]
rd = lambda f: list(csv.DictReader(open(os.path.join(S, f)))) if os.path.exists(os.path.join(S, f)) else []
P, R, E, V, C = rd("probes.csv"), rd("resources.csv"), rd("events.csv"), rd("recoveries.csv"), rd("compliance.csv")
t0 = int(open(f"{S}/t-soak").read()); t1 = int(open(f"{S}/t-end").read()) if os.path.exists(f"{S}/t-end") else max(int(p["ts"]) for p in P)
out = []
w = out.append
w(f"# pqmesh soak report\n\n{(t1-t0)/3600:.2f} h of soak after start-up. Devices: control + "
  f"{len([d for d in os.listdir(S) if d.startswith('s') and d[1:].isdigit()])} servers + "
  f"{len([d for d in os.listdir(S) if d.startswith('o') and d[1:].isdigit()])} appliances enrolled over the run "
  f"(5G emulated, carrier NAT). Key rotation accelerated (see soak.log).\n")
# probes
w("## Traffic checks\n\n| Check | Total | Counted | Passed | Pass rate | Excluded (inside a failure window) |\n|---|---|---|---|---|---|")
allc = allok = 0
for cat in ["admin", "og-out", "srv", "ctl"]:
    rows = [p for p in P if p["category"] == cat]
    cnt = [p for p in rows if p["excluded"] == "0"]; ok = sum(int(p["ok"]) for p in cnt)
    allc += len(cnt); allok += ok
    w(f"| {cat} | {len(rows)} | {len(cnt)} | {ok} | {100*ok/max(1,len(cnt)):.2f}% | {len(rows)-len(cnt)} (of which passed: {sum(int(p['ok']) for p in rows if p['excluded']=='1')}) |")
rate = 100*allok/max(1, allc)
w(f"| **all** | {len(P)} | {allc} | {allok} | **{rate:.3f}%** | |\n")
fails = [p for p in P if p["excluded"] == "0" and p["ok"] == "0"]
if fails:
    w("Failed checks outside failure windows (first 20):\n")
    for p in fails[:20]: w(f"- {p['ts']} {p['category']} {p['src']} -> {p['dst']}")
    w("")
# events and recoveries
w("## Injected failures and recovery\n\n| Failure | Count | Recovered | Median s | p95 s | Max s | Not recovered |\n|---|---|---|---|---|---|---|")
ev = co.Counter(e["event"] for e in E)
rec = co.defaultdict(list)
for r in V: rec[r["kind"]].append(int(r["seconds"]))
worst = 0
for k in sorted(set(ev) | set(rec)):
    xs = [x for x in rec.get(k, []) if x >= 0]; bad = len([x for x in rec.get(k, []) if x < 0])
    if xs:
        xs.sort(); p95 = xs[min(len(xs)-1, int(0.95*len(xs)))]; worst = max(worst, xs[-1])
        w(f"| {k} | {ev.get(k, len(rec[k]))} | {len(xs)} | {st.median(xs):.0f} | {p95} | {xs[-1]} | {bad} |")
    else:
        w(f"| {k} | {ev.get(k, 0)} | - | - | - | - | {bad} |")
w("\nRecovery is timed from the end of the failure (outage, re-attach) or from the injection (crashes, enrolment), until a ping through the tunnel answers. Outages last 60-120 s and the carrier NAT mapping is deleted 35 s in, so every outage ends with a NAT re-mapping.\n")
notrec = sum(1 for r in V if int(r["seconds"]) < 0)
# resources
w("## Memory, file handles, threads (leak check)\n")
by = co.defaultdict(list)
for r in R: by[(r["node"], r["proc"])].append((int(r["ts"]), int(r["rss_kb"] or 0), int(r["fds"] or 0), int(r["threads"] or 0)))
mid = t0 + 3600 if t1 - t0 >= 2*3600 else t0 + (t1 - t0)//3
growth = co.defaultdict(list); leaks = []
for (node, proc), xs in by.items():
    early = [x for x in xs if t0 <= x[0] <= mid]; late = [x for x in xs if x[0] >= t1 - 900]
    if len(early) < 3 or len(late) < 3: continue   # restarted or too short to judge
    e = st.median(x[1] for x in early); l = st.median(x[1] for x in late)
    ef = st.median(x[2] for x in early); lf = st.median(x[2] for x in late)
    growth[proc].append((l - e, lf - ef))
    if l - e > 8192 and l > 1.25 * e: leaks.append(f"{node} {proc}: RSS {e/1024:.1f} -> {l/1024:.1f} MB")
    if lf - ef > 20: leaks.append(f"{node} {proc}: fds {ef:.0f} -> {lf:.0f}")
w("| Process | Instances judged | Median RSS change | Max RSS change | Max fd change |\n|---|---|---|---|---|")
for proc, gs in sorted(growth.items()):
    w(f"| {proc} | {len(gs)} | {st.median(g[0] for g in gs)/1024:+.2f} MB | {max(g[0] for g in gs)/1024:+.2f} MB | {max(g[1] for g in gs):+.0f} |")
w(f"\nCompared: median of the first {'hour' if mid == t0 + 3600 else 'third'} against the median of the last 15 minutes, per process that ran the whole time. "
  f"Flagged as a possible leak: RSS up more than 8 MB and 25%, or more than 20 extra file handles.\n")
w("Possible leaks: " + ("; ".join(leaks) if leaks else "none") + "\n")
rs = co.Counter();
for d in os.listdir(S):
    f = os.path.join(S, d, "restarts")
    if os.path.exists(f): rs[d] = len(open(f).read().split("\n")) - 1
injected = sum(ev[k] for k in ("crash-charon", "crash-agent", "control-restart"))
w(f"Container restarts: {sum(rs.values())} (injected crashes: {injected}; devices removed by churn also count once).\n")
sas = rd("control-sas.csv")
if sas: w(f"IKE SAs established on the control node: {min(int(s['established_sas']) for s in sas)}-{max(int(s['established_sas']) for s in sas)} during the run.\n")
# compliance
ok = [c for c in C if c["compliant"] == "true"]
w(f"## Compliance at the end\n\n{len(ok)} of {len(C)} devices COMPLIANT (pqverify)." + ("" if len(ok) == len(C) else " Not compliant: " + ", ".join(c["node"] for c in C if c["compliant"] != "true")) + "\n")
# 5G data
data = []
for d in sorted(os.listdir(S)):
    f = os.path.join(S, d, "radio.json")
    if d.startswith("o") and os.path.exists(f):
        j = json.load(open(f)); data.append(j["uplink"]["ip_bytes"] + j["downlink"]["ip_bytes"])
if data:
    hrs = max(0.1, (t1 - t0) / 3600 + 0.05)
    w(f"## 5G data per appliance\n\nMedian {st.median(data)/1e6/hrs:.1f} MB/hour, max {max(data)/1e6/hrs:.1f} MB/hour, including the checks' own pings and {os.environ.get('ACCEL','24')}x faster key rotation, so this is far above a real idle appliance (see the simulator's measured budget).\n")
verdict = rate >= 99.5 and notrec == 0 and not leaks and len(ok) == len(C)
w(f"## Verdict\n\n**{'PASS' if verdict else 'FAIL'}**: pass rate {rate:.3f}% (needs 99.5%), {notrec} failures not recovered within 150 s, "
  f"{len(leaks)} possible leaks, {len(C)-len(ok)} non-compliant devices.\n")
open(os.path.join(S, "report.md"), "w").write("\n".join(out))
print("\n".join(out))
sys.exit(0 if verdict else 1)
EOF
}

case "${1:-run}" in
  run) run ;;
  report) report ;;
  down) down ;;
  *) echo "usage: $0 run|report|down"; exit 2 ;;
esac
