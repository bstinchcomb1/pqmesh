#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Throughput benchmark on top of lab/lab.sh (needs iperf3):
#   1. crypto ceiling: AES-256-GCM in the OpenSSL FIPS provider, one core
#   2. underlay baseline: plaintext TCP between the nodes' underlay addresses
#   3. pqmesh tunnel: TCP over the overlay (node-a -> node-b), 1 and 4 streams
#
#   lab/lab.sh up && lab/bench.sh [seconds]
#   FROM=node-a TO=control lab/bench.sh     (e.g. kernel<->kernel with DATAPLANE=mixed)
set -euo pipefail

LAB=${LAB_DIR:-/tmp/pqmesh-lab}
OSSL=${PQMESH_OPENSSL:-/opt/pqmesh/openssl}
T=${1:-10}
pid_of() { cat "$LAB/$1/charon.pid"; }
in_node() { local n=$1; shift; nsenter -t "$(pid_of "$n")" -m -n -- "$@"; }
overlay_of() { jq -r .self.overlay_ip "$LAB/$1/netmap.json"; }

gbps() { jq -r '.end.sum_received.bits_per_second / 1e9 | . * 100 | round / 100'; }

FROM=${FROM:-node-a} TO=${TO:-node-b}
tcp() { # label server-ip client-bind streams
  in_node "$TO" iperf3 -s -1 -B "$2" >/dev/null 2>&1 &
  sleep 0.5
  local r; r=$(in_node "$FROM" iperf3 -c "$2" -B "$3" -t "$T" -P "$4" -J 2>/dev/null | gbps)
  wait || true
  printf '| %-44s | %8s Gbit/s |\n' "$1" "$r"
}

# The lab's wire capture (tcpdump on the bridge) costs a lot of CPU on small
# hosts; stop it for the benchmark.
[ -f "$LAB/tcpdump.pid" ] && kill "$(cat "$LAB/tcpdump.pid")" 2>/dev/null && rm -f "$LAB/tcpdump.pid"

dp() { grep -q 'kernel-libipsec' "$LAB/$1/strongswan.conf" && echo "libipsec" || echo "kernel XFRM"; }
echo "pqmesh throughput  $(date -u +%FT%TZ)"
echo "host: $(nproc) vCPU, $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs), kernel $(uname -r)"
echo "path: $FROM ($(dp "$FROM")) -> $TO ($(dp "$TO")); ESP AES-256-GCM-16, tunnel MTU 1400"
echo "note: both tunnel endpoints and iperf3 share this host's $(nproc) vCPUs"
echo
echo "| test                                         |     result      |"
echo "|----------------------------------------------|-----------------|"
speed=$(OPENSSL_CONF=$OSSL/ssl/openssl.cnf "$OSSL/bin/openssl" speed -elapsed -seconds 3 -bytes 1400 \
          -evp aes-256-gcm 2>/dev/null | awk '/^aes-256-gcm|^AES-256-GCM/ {v=$NF} END {print v}')
printf '| %-44s | %8.2f Gbit/s |\n' "AES-256-GCM, FIPS provider, 1 core, 1400 B" "$(echo "${speed%k}" | awk '{print $1*1000*8/1e9}')"
A=$(overlay_of "$FROM"); B=$(overlay_of "$TO")
UA=$(jq -r '.self.endpoints[0]' "$LAB/$FROM/netmap.json"); UB=$(jq -r '.self.endpoints[0]' "$LAB/$TO/netmap.json")
tcp "underlay TCP, plaintext (environment ceiling)" "$UB" "$UA" 1
tcp "pqmesh tunnel TCP, 1 stream" "$B" "$A" 1
tcp "pqmesh tunnel TCP, 4 streams" "$B" "$A" 4
