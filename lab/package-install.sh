#!/usr/bin/env bash
# Install the Linux packages the way users will, in containers that boot
# systemd: the .deb on Ubuntu 24.04, the .rpm on Fedora 41. Checks: services
# running, the FIPS self-tests ran, "pqmeshd status" for a normal user,
# removal stops and removes everything.
#
#   lab/package-install.sh [dist-dir]     ONLY=deb|rpm to run one
set -uo pipefail
DIST=$(cd "${1:-dist}" && pwd)
RESULTS=()
pass() { RESULTS+=("PASS  $*"); echo "  PASS  $*"; }
fail() { RESULTS+=("FAIL  $*"); echo "  FAIL  $*"; }

run_one() { # name image setup install remove pkgfile
  local name=$1 image=$2 setup=$3 install=$4 remove=$5 pkg=$6 c=pkg-$1
  [ -f "$pkg" ] || { fail "$name: no package in $DIST"; return; }
  echo "== $name: $(basename "$pkg") on $image"
  if ! printf 'FROM %s\nRUN %s\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' "$image" "$setup" |
       docker build -q -t "pqmesh-pkgtest-$name" - >/dev/null; then
    fail "$name: cannot build a $image image with systemd"; return
  fi
  docker rm -f "$c" >/dev/null 2>&1
  # systemd in a container: its own cgroup namespace on cgroup v2 hosts,
  # the host's cgroup tree on cgroup v1 hosts
  local cg=(--cgroupns=private)
  [ -f /sys/fs/cgroup/cgroup.controllers ] || cg=(--cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw)
  # one retry: on GitHub's runners the Ubuntu container's init now and then
  # exits at once with no output (1 run in 4); a second start has worked
  local try why
  for try in 1 2; do
    docker run -d --name "$c" --privileged "${cg[@]}" \
        --tmpfs /run --tmpfs /run/lock -v "$DIST:/dist:ro" "pqmesh-pkgtest-$name" >/dev/null
    for _ in $(seq 60); do
      s=$(docker exec "$c" systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 1
    done
    [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] && break
    why="exit $(docker inspect -f '{{.State.ExitCode}} {{.State.Error}}' "$c" 2>/dev/null): $(docker logs "$c" 2>&1 | tail -5 | tr '\n' ' ')"
    echo "   $name: the container's systemd did not stay up (try $try: $why)"
    docker rm -f "$c" >/dev/null
    if [ "$try" = 2 ]; then fail "$name: the container's systemd did not stay up: $why"; return; fi
  done
  on() { docker exec "$c" bash -c "$*"; }
  on "useradd -m bob" >/dev/null 2>&1
  if on "SUDO_USER=bob $install /dist/$(basename "$pkg")" >/tmp/"$c".log 2>&1; then pass "$name: package installs"
  else fail "$name: install: $(tail -3 /tmp/"$c".log | tr '\n' ' ')"; docker rm -f "$c" >/dev/null; return; fi
  ok=""; for _ in $(seq 20); do [ "$(on 'systemctl is-active pqmesh-charon pqmeshd' | sort -u)" = active ] && { ok=1; break; }; sleep 1; done
  [ -n "$ok" ] && pass "$name: pqmesh-charon and pqmeshd running" || fail "$name: services: $(on 'systemctl status pqmesh-charon pqmeshd --no-pager 2>&1 | tail -8' | tr '\n' ' ')"
  on 'test -s /opt/pqmesh/openssl/ssl/fipsmodule.cnf' && pass "$name: FIPS self-tests ran on this host" || fail "$name: no fipsmodule.cnf"
  on "su - bob -c 'pqmeshd status'" 2>&1 | grep -q 'not enrolled' && pass "$name: pqmeshd status as a normal user" \
    || fail "$name: status as bob: $(on "su - bob -c 'pqmeshd status'" 2>&1 | head -2 | tr '\n' ' ')"
  on 'pqverify --no-host >/dev/null 2>&1; pqmeshd version' >/dev/null && pass "$name: programs on PATH" || fail "$name: programs not on PATH"
  # the anti-spoof rule's raw table: the legacy iptables needs kernel modules
  # a container may not be able to load
  on 'command -v iptables-nft' >/dev/null && pass "$name: nftables-backed iptables installed" || fail "$name: no iptables-nft (only $(on 'iptables -V' 2>&1))"
  on "$remove" >/dev/null 2>&1
  if [ "$(on 'systemctl is-active pqmesh-charon pqmeshd' 2>/dev/null | sort -u)" != active ] && ! on 'test -e /usr/bin/pqmeshd'; then
    pass "$name: removal stops the services and removes the programs"; else fail "$name: removal left pqmesh running or installed"; fi
  docker rm -f "$c" >/dev/null
}

if [ "${ONLY:-deb}" = deb ] || [ -z "${ONLY:-}" ]; then
  run_one deb ubuntu:24.04 \
    "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv >/dev/null && systemctl mask systemd-resolved getty@tty1 systemd-logind >/dev/null 2>&1; true" \
    "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq" "apt-get remove -y -qq pqmesh" \
    "$(ls "$DIST"/pqmesh_*_amd64.deb 2>/dev/null | head -1)"
fi
if [ "${ONLY:-rpm}" = rpm ] || [ -z "${ONLY:-}" ]; then
  run_one rpm fedora:41 \
    "dnf -y -q install systemd procps-ng shadow-utils util-linux >/dev/null && systemctl mask systemd-resolved getty@tty1 systemd-logind >/dev/null 2>&1; dnf clean all >/dev/null; true" \
    "dnf -y -q install" "dnf -y -q remove pqmesh" \
    "$(ls "$DIST"/pqmesh-*.x86_64.rpm 2>/dev/null | head -1)"
fi
echo; printf '%s\n' "${RESULTS[@]}"
f=$(printf '%s\n' "${RESULTS[@]}" | grep -c '^FAIL'); echo "$((${#RESULTS[@]} - f)) passed, $f failed"
[ "$f" = 0 ]
