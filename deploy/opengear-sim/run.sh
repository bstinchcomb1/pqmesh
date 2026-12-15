#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Docker-based Opengear simulator: enrols two fake appliances against a control
# container using the real image, then checks ports, connectivity, compliance and
# firewall-reload self-healing.
#
#   docker build --target sim -f deploy/docker/Dockerfile -t pqmesh:sim .
#   deploy/opengear-sim/run.sh            # amd64 + arm/v7 (needs QEMU binfmt for arm)
#   OG_SKIP_ARM=1 deploy/opengear-sim/run.sh
#   deploy/opengear-sim/run.sh down
set -uo pipefail
cd "$(dirname "$0")" || exit 1
DC=(docker compose -f compose.yml)
APPLIANCES=(og-om2200 og-cm8100)
[ "${OG_SKIP_ARM:-0}" = 1 ] && APPLIANCES=(og-om2200)
RESULTS=()
pass() { RESULTS+=("PASS  $*"); echo "  PASS  $*"; }
fail() { RESULTS+=("FAIL  $*"); echo "  FAIL  $*"; }

if [ "${1:-}" = down ]; then "${DC[@]}" down -v --remove-orphans; exit 0; fi

"${DC[@]}" down -v --remove-orphans >/dev/null 2>&1
echo "== control"
"${DC[@]}" up -d control
for _ in $(seq 60); do
  "${DC[@]}" exec -T control test -f /var/lib/pqmesh-control/state.json 2>/dev/null && break; sleep 1
done

echo "== enrolment (key generated on each appliance; CSR signed on control)"
for og in "${APPLIANCES[@]}"; do
  ip=$("${DC[@]}" config --format json | jq -r ".services[\"$og\"].networks.wan.ipv4_address")
  "${DC[@]}" run --rm -T -e PQMESH_NAME="$og" "$og" keygen >"/tmp/$og.csr" 2>/dev/null
  "${DC[@]}" exec -T control sh -c "cat >/tmp/$og.csr && pqmesh-control sign --state /var/lib/pqmesh-control \
      --csr /tmp/$og.csr --name $og --endpoint $ip --ike-port 4511 --tag tag:opengear" <"/tmp/$og.csr"
  "${DC[@]}" exec -T control pqmesh-control netmap --state /var/lib/pqmesh-control --node "$og" |
    "${DC[@]}" run --rm -T --entrypoint sh "$og" -c 'cat >/var/lib/pqmesh/netmap.json'
done

echo "== appliances up"
for og in "${APPLIANCES[@]}"; do "${DC[@]}" up -d "$og" "$og-os"; done
sleep 20

ctl=$("${DC[@]}" exec -T control sh -c 'pqmesh-control netmap --state /var/lib/pqmesh-control --node control' | jq -r .self.overlay_ip)
for og in "${APPLIANCES[@]}"; do
  echo "== $og"
  ports=$("${DC[@]}" exec -T "$og" ss -Huln | awk '{n=split($4,a,":"); print a[n]}' | sort -un | tr '\n' ' ')
  if [[ " $ports " == *" 500 "* && " $ports " == *" 4500 "* && " $ports " == *" 4510 "* && " $ports " == *" 4511 "* ]]; then
    pass "$og: built-in IPsec holds 500/4500, pqmesh on 4510/4511"
  else fail "$og: UDP ports: $ports"; fi
  ovl=$("${DC[@]}" exec -T control pqmesh-control netmap --state /var/lib/pqmesh-control --node "$og" | jq -r .self.overlay_ip)
  "${DC[@]}" exec -T "$og" ping -c 1 -W 5 -I "$ovl" "$ctl" >/dev/null 2>&1
  if "${DC[@]}" exec -T "$og" ping -c 3 -W 3 -I "$ovl" "$ctl" >/dev/null 2>&1; then pass "$og -> control ($ctl) over CNSA 2.0 tunnel"
  else fail "$og -> control"; fi
  if out=$("${DC[@]}" exec -T "$og" pqmesh-entrypoint verify 2>&1); then pass "$og: $(echo "$out" | grep '^result:')"
  else fail "$og: $(echo "$out" | grep -E 'FAIL|result:' | tr '\n' ' ')"; fi
done

echo "== firewall reload (sidecar flushes the raw table every 60 s)"
sleep 65
for og in "${APPLIANCES[@]}"; do
  healed=0 out=""  # a flush can race the check: allow a few heal intervals (2 s each)
  for _ in 1 2 3 4 5; do
    out=$("${DC[@]}" exec -T "$og" pqmesh-entrypoint verify 2>&1) && { healed=1; break; }
    sleep 3
  done
  flushes=$("${DC[@]}" logs "$og-os" 2>&1 | grep -c flushed)
  if [ "$flushes" -gt 0 ] && [ $healed = 1 ]; then
    pass "$og: rule restored after $flushes firewall reload(s), still COMPLIANT"
  else
    fail "$og: after $flushes firewall reload(s): $(echo "$out" | grep -E 'FAIL|result:' | tr '\n' ' ')"
  fi
done

echo; echo "Docker Opengear simulator summary"; printf '%s\n' "${RESULTS[@]}"
f=$(printf '%s\n' "${RESULTS[@]}" | grep -c '^FAIL'); echo "$((${#RESULTS[@]} - f)) passed, $f failed"
[ "${OG_KEEP:-0}" = 1 ] || "${DC[@]}" down -v --remove-orphans >/dev/null 2>&1
[ "$f" = 0 ]
