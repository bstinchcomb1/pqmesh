#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Deploy a release tarball the way the docs say, onto two machines that run a
# real systemd (privileged containers booting /sbin/init), and check it works:
#
#   sd-control  install.sh --control, pqmesh-control init, systemctl start
#   sd-node     install.sh --mtu 1280, keygen -> sign on control -> netmap,
#               PQMESHD_ARGS=--keep-up '*' in /etc/pqmesh/pqmeshd.env, systemctl start
#
# Then: tunnel up through systemd-managed services, the pqverify timer/service,
# charon restart and agent restart recovery, and a full stop/start.
#
#   lab/systemd-deploy.sh [tarball]     (default: newest dist/ or validation/dist/ amd64)
#   KEEP=1 to leave the containers running
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TGZ=${1:-$(ls -t "$ROOT"/validation/dist/pqmesh-*-linux-amd64.tar.gz "$ROOT"/dist/pqmesh-*-linux-amd64.tar.gz 2>/dev/null | head -1)}
[ -f "$TGZ" ] || { echo "no amd64 release tarball; run scripts/make-dist.sh first"; exit 2; }
IMG=pqmesh-systemd-test:2
NET=pqmesh-sd
RESULTS=()
pass() { RESULTS+=("PASS  $*"); echo "  PASS  $*"; }
fail() { RESULTS+=("FAIL  $*"); echo "  FAIL  $*"; }
on() { local c=$1; shift; docker exec "$c" bash -c "$*"; }
cleanup() { [ "${KEEP:-0}" = 1 ] || { docker rm -f sd-control sd-node sd-join >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }; }
trap cleanup EXIT

echo "== image with systemd ($IMG)"
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  d=$(mktemp -d)
  cat >"$d/Dockerfile" <<'EOF'
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv systemd-resolved dnsmasq-base iproute2 iptables iputils-ping ca-certificates jq curl >/dev/null \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask systemd-networkd-wait-online.service systemd-resolved.service getty@tty1.service \
      systemd-logind.service >/dev/null 2>&1; true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
  docker build -q -t "$IMG" "$d" >/dev/null || { echo "cannot build $IMG"; exit 2; }
  rm -rf "$d"
fi
docker rm -f sd-control sd-node sd-join >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1
docker network create --subnet 172.31.77.0/24 "$NET" >/dev/null
for c in sd-control:172.31.77.10 sd-node:172.31.77.11 sd-join:172.31.77.12; do
  cg=(--cgroupns=private)   # cgroup v2 host; v1 hosts share the host's tree
  [ -f /sys/fs/cgroup/cgroup.controllers ] || cg=(--cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw)
  docker run -d --name "${c%%:*}" --hostname "${c%%:*}" --network "$NET" --ip "${c#*:}" \
      --privileged "${cg[@]}" --tmpfs /run --tmpfs /run/lock \
      -v "$TGZ:/release.tgz:ro" "$IMG" >/dev/null
done
for c in sd-control sd-node sd-join; do
  for _ in $(seq 60); do
    s=$(docker exec "$c" systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 1
  done
  echo "  $c: systemd $(docker exec "$c" systemctl --version | head -1 | cut -d' ' -f2) is $s"
done

echo "== install from the release tarball (scripts/install.sh, real systemctl)"
on sd-control 'mkdir /rel && tar -xzf /release.tgz -C /rel --strip-components=1 && /rel/install.sh --control >/tmp/install.log' \
  && pass "sd-control: install.sh --control" || fail "sd-control install: $(on sd-control 'tail -3 /tmp/install.log')"
on sd-node 'mkdir /rel && tar -xzf /release.tgz -C /rel --strip-components=1 && /rel/install.sh --mtu 1280 >/tmp/install.log' \
  && pass "sd-node: install.sh --mtu 1280" || fail "sd-node install: $(on sd-node 'tail -3 /tmp/install.log')"

echo "== enrol"
on sd-control 'pqmesh-control init --state /var/lib/pqmesh-control --name control --endpoint 172.31.77.10 >/dev/null &&
  cp /var/lib/pqmesh-control/self/node.key /var/lib/pqmesh-control/self/netmap.json /etc/pqmesh/ &&
  systemctl start pqmesh-charon pqmeshd pqmesh-control pqmesh-verify.timer'
on sd-node 'pqmeshd keygen --dir /etc/pqmesh --name sd-node 2>/dev/null'
docker cp sd-node:/etc/pqmesh/node.csr /tmp/sd-node.csr >/dev/null && docker cp /tmp/sd-node.csr sd-control:/tmp/sd-node.csr >/dev/null
on sd-control 'pqmesh-control sign --state /var/lib/pqmesh-control --csr /tmp/sd-node.csr --name sd-node --endpoint 172.31.77.11 --tag tag:server >/dev/null &&
  pqmesh-control netmap --state /var/lib/pqmesh-control --node sd-node >/tmp/sd-node.json'
docker cp sd-control:/tmp/sd-node.json /tmp/sd-node.json >/dev/null && docker cp /tmp/sd-node.json sd-node:/etc/pqmesh/netmap.json >/dev/null
on sd-node "echo \"PQMESHD_ARGS=--keep-up '*'\" >/etc/pqmesh/pqmeshd.env && chmod 600 /etc/pqmesh/netmap.json &&
  systemctl start pqmesh-charon pqmeshd pqmesh-verify.timer"
C=$(jq -r .control_overlay_ip /tmp/sd-node.json); N=$(jq -r .self.overlay_ip /tmp/sd-node.json)
echo "  control overlay $C, node overlay $N"

echo "== services"
for c in sd-control sd-node; do
  units="pqmesh-charon pqmeshd"; [ $c = sd-control ] && units="$units pqmesh-control"
  st=$(on $c "systemctl is-active $units pqmesh-verify.timer" | tr '\n' ' ')
  [[ "$st" != *inactive* && "$st" != *failed* && "$st" != *activating* ]] && pass "$c: $units pqmesh-verify.timer all active" || fail "$c: $st"
done

echo "== tunnel through the systemd-managed services"
ok=""
for _ in $(seq 30); do on sd-node "ping -c 1 -W 1 -I $N $C" >/dev/null 2>&1 && { ok=1; break; }; sleep 1; done
[ -n "$ok" ] && pass "sd-node -> control over CNSA 2.0 (kept up: dialled by the agent, no traffic needed)" || fail "no tunnel to control"
on sd-node "/opt/pqmesh/strongswan/sbin/swanctl --uri unix:///run/pqmesh/charon.vici --list-sas" | grep -E "ESTABLISHED|INSTALLED|AES_GCM" | head -4
if on sd-node "curl -s -m 5 --interface $N http://$C:8080/healthz" | grep -q ok; then pass "control API answers over the tunnel"
else fail "control API not reachable over the tunnel"; fi
if on sd-node 'grep -q "mtu = 1280" /etc/pqmesh/strongswan.conf && ip route show table 220 | grep -q "mtu 1280"'; then pass "sd-node: overlay routes carry MTU 1280 (cellular setting)"
else fail "sd-node: MTU 1280 not applied: $(on sd-node 'ip route show table 220')"; fi

echo "== compliance via the systemd units"
for c in sd-control sd-node; do
  on $c 'systemctl start pqmesh-verify.service' >/dev/null 2>&1
  r=$(on $c 'jq -r .compliant /var/lib/pqmesh-verify/last.json; journalctl -u pqmesh-verify --no-pager -o cat | grep "^result:" | tail -1')
  [[ "$r" == true* ]] && pass "$c: pqmesh-verify.service $(tail -1 <<<"$r")" || fail "$c: pqverify $r"
done

echo "== charon restart (systemctl restart pqmesh-charon)"
on sd-node 'systemctl restart pqmesh-charon'
ok=""; t0=$SECONDS
for _ in $(seq 40); do on sd-node "ping -c 1 -W 1 -I $N $C" >/dev/null 2>&1 && { ok=1; break; }; sleep 1; done
[ -n "$ok" ] && pass "sd-node: tunnel back $((SECONDS - t0)) s after a charon restart" || fail "sd-node: no tunnel after charon restart"

echo "== agent crash (kill -9 pqmeshd; systemd restarts it)"
on sd-node 'systemctl kill -s KILL pqmeshd'; sleep 4
st=$(on sd-node 'systemctl is-active pqmeshd; systemctl show -p NRestarts --value pqmeshd' | tr '\n' ' ')
ok=""; for _ in $(seq 20); do on sd-node "ping -c 1 -W 1 -I $N $C" >/dev/null 2>&1 && { ok=1; break; }; sleep 1; done
[[ "$st" == active* ]] && [ -n "$ok" ] && pass "sd-node: pqmeshd restarted by systemd (state/restarts: $st), tunnel up" || fail "sd-node: after agent kill: $st"

echo "== full stop and start, as on reboot"
on sd-node 'systemctl stop pqmeshd pqmesh-charon; systemctl start pqmesh-charon pqmeshd'
ok=""; for _ in $(seq 40); do on sd-node "ping -c 1 -W 1 -I $N $C" >/dev/null 2>&1 && { ok=1; break; }; sleep 1; done
[ -n "$ok" ] && pass "sd-node: back after stop/start" || fail "sd-node: not back after stop/start"
if [ "$(on sd-node 'systemctl is-enabled pqmesh-charon pqmeshd pqmesh-verify.timer' | sort -u)" = enabled ]; then
  pass "sd-node: services enabled for boot"; else fail "sd-node: services not enabled"; fi

echo "== a desktop-style client: install.sh, then one 'pqmeshd join' (docs/QUICKSTART.md)"
on sd-join 'useradd -m alice && mkdir /rel && tar -xzf /release.tgz -C /rel --strip-components=1 && SUDO_USER=alice /rel/install.sh >/tmp/install.log' \
  && pass "sd-join: install.sh" || fail "sd-join: install.sh"
[ "$(on sd-join 'systemctl is-active pqmesh-charon pqmeshd' | sort -u)" = active ] \
  && pass "sd-join: agent started by install.sh, waiting for enrolment" || fail "sd-join: agent not running before enrolment"
on sd-join "su - alice -c 'pqmeshd status'" 2>&1 | grep -q 'not enrolled' \
  && pass "sd-join: pqmeshd status as a normal user (group pqmesh)" || fail "sd-join: status as a normal user: $(on sd-join "su - alice -c 'pqmeshd status'" 2>&1 | head -2)"
TOK=$(on sd-control 'pqmesh-control authkey --state /var/lib/pqmesh-control --create --tag tag:server --description sd-join' 2>&1 | grep -o 'pqj1\.[A-Za-z0-9_-]*' | head -1)
on sd-join "pqmeshd join $TOK" 2>&1 | grep -q 'connecting' \
  && pass "sd-join: pqmeshd join through the running agent" || fail "sd-join: join: $(on sd-join "pqmeshd join $TOK" 2>&1 | tail -1)"
ok=""; for _ in $(seq 40); do on sd-join "su - alice -c 'pqmeshd status'" 2>/dev/null | grep -q 'control node: tunnel up' && { ok=1; break; }; sleep 1; done
[ -n "$ok" ] && pass "sd-join: connected to the control node, no restart needed" || fail "sd-join: not connected: $(on sd-join "su - alice -c 'pqmeshd status'" 2>&1 | head -3)"
on sd-join "su - alice -c 'pqmeshd disconnect'" >/dev/null 2>&1; sleep 2
on sd-join "su - alice -c 'pqmeshd status'" 2>/dev/null | grep -q DISCONNECTED && on sd-join "su - alice -c 'pqmeshd connect'" >/dev/null 2>&1 \
  && pass "sd-join: disconnect and connect as a normal user" || fail "sd-join: disconnect/connect as a normal user"

echo "== split DNS through systemd-resolved"
on sd-join 'systemctl unmask systemd-resolved >/dev/null 2>&1; systemctl start systemd-resolved'
on sd-node "dnsmasq --listen-address=$N --bind-interfaces --no-resolv --no-hosts --address=/app.corp.test/10.99.0.7 --user=root"
on sd-control "pqmesh-control acl --state /var/lib/pqmesh-control --src tag:server --dst tag:server >/dev/null &&
               pqmesh-control dns --state /var/lib/pqmesh-control --domain corp.test --server $N >/dev/null"
ok=""; for _ in $(seq 40); do on sd-join 'resolvectl domain pqmesh0 2>/dev/null' | grep -q '~corp.test' && { ok=1; break; }; sleep 1; done
[ -n "$ok" ] && pass "sd-join: ~corp.test routed to $N on link pqmesh0" || fail "sd-join: resolved not configured: $(on sd-join 'resolvectl status pqmesh0 2>&1 | head -5')"
ok=""; for _ in $(seq 30); do on sd-join 'resolvectl query app.corp.test 2>/dev/null' | grep -q 10.99.0.7 && { ok=1; break; }; sleep 1; done
[ -n "$ok" ] && pass "sd-join: app.corp.test resolves through the mesh (10.99.0.7)" || fail "sd-join: app.corp.test did not resolve: $(on sd-join 'resolvectl query app.corp.test 2>&1 | tail -1')"
on sd-join "pqmeshd disconnect" >/dev/null 2>&1; sleep 3
on sd-join 'ip link show pqmesh0' >/dev/null 2>&1 && fail "sd-join: DNS link left behind after disconnect" || pass "sd-join: split DNS removed on disconnect"
on sd-join "pqmeshd connect" >/dev/null 2>&1

echo "== hardening as systemd applies it"
for u in pqmesh-charon pqmeshd; do
  ex=$(on sd-node "systemd-analyze security $u --no-pager 2>/dev/null | tail -1")
  echo "  $u: ${ex:-systemd-analyze unavailable}"
done

echo
echo "systemd deployment summary"
printf '%s\n' "${RESULTS[@]}"
f=$(printf '%s\n' "${RESULTS[@]}" | grep -c '^FAIL'); echo "$((${#RESULTS[@]} - f)) passed, $f failed"
[ "$f" = 0 ]
