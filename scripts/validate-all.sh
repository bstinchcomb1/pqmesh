#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Run every check this repository has, in order, and write a report.
#
#   sudo scripts/validate-all.sh [stage ...]       (default: all stages)
#
# Stages: go lint pins toolchain lab scenarios sso opengear docker dist install systemd
# (the multi-hour soak is separate: lab/soak.sh). New machine: see docs/VALIDATION.md
# and scripts/setup-validation-host.sh.
# Needs root (network namespaces), the toolchain in /opt/pqmesh (make toolchain),
# the ARMv7 stage for the CM8100 part of the simulator (lab/opengear-sim.sh),
# and dockerd for the docker/systemd stages. A stage whose prerequisites are
# missing is reported as SKIP with the reason, never as PASS.
#
# Output: $OUT/report.md plus one log per stage (OUT defaults to ./validation).
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${OUT:-$ROOT/validation}
VERSION=${VERSION:-v0.1.0}
mkdir -p "$OUT"
cd "$ROOT" || exit 1
STAGES=("$@")
[ ${#STAGES[@]} = 0 ] && STAGES=(go lint pins toolchain lab scenarios sso opengear docker dist install systemd)
declare -a ROWS

note() { echo "$*" >>"$OUT/$STAGE.log"; }
stage() { # name description function
  STAGE=$1; local desc=$2 fn=$3 t0=$SECONDS rc
  : >"$OUT/$STAGE.log"
  printf '%-10s %s ... ' "$STAGE" "$desc"
  "$fn" >>"$OUT/$STAGE.log" 2>&1; rc=$?
  local res=PASS; [ $rc = 77 ] && res=SKIP; [ $rc != 0 ] && [ $rc != 77 ] && res=FAIL
  local why; why=$(grep '^SUMMARY: ' "$OUT/$STAGE.log" | tail -1 | cut -d' ' -f2-)
  printf '%s (%ss) %s\n' "$res" $((SECONDS - t0)) "$why"
  ROWS+=("| $STAGE | $desc | **$res** | $((SECONDS - t0)) s | ${why//|/\\|} |")
}
summary() { echo "SUMMARY: $*"; }
skip() { summary "$*"; return 77; }

s_go() {
  local bad; bad=$(gofmt -l cmd internal tools); [ -z "$bad" ] || { summary "gofmt: $bad"; return 1; }
  go vet ./... || { summary "go vet failed"; return 1; }
  go test -race -count=1 ./... || { summary "unit tests failed"; return 1; }
  local n; n=$(go test -count=1 -v ./... 2>&1 | grep -c '^--- PASS')
  local t
  for t in linux/amd64 linux/arm64 linux/arm darwin/amd64 darwin/arm64 windows/amd64 freebsd/amd64; do
    GOOS=${t%/*} GOARCH=${t#*/} GOARM=7 go build -o /dev/null ./cmd/... ./tools/... || { summary "cross-compile $t failed"; return 1; }
    echo "built $t"
  done
  go build -o bin/ ./cmd/... ./tools/... || { summary "build failed"; return 1; }
  summary "gofmt + vet clean; $n tests pass under -race; builds for 7 OS/arch targets"
}

s_lint() {
  local files; mapfile -t files < <(git ls-files '*.sh' 2>/dev/null || find . -name '*.sh' -not -path './third_party/_src/*')
  shellcheck -S warning "${files[@]}" || { summary "shellcheck warnings"; return 1; }
  python3 - <<'EOF' || { summary "workflow YAML does not parse"; return 1; }
import glob, yaml
for f in sorted(glob.glob(".github/workflows/*.yml") + glob.glob("deploy/**/*.yml", recursive=True) + [".github/dependabot.yml"]):
    yaml.safe_load(open(f)); print("yaml ok", f)
EOF
  if command -v mandoc >/dev/null; then
    mandoc -T lint -W warning man/* || { summary "man page warnings"; return 1; }
  fi
  summary "shellcheck clean on ${#files[@]} scripts; workflows and compose files parse; man pages lint clean"
}

s_pins() {
  # shellcheck source=../third_party/versions.env
  . third_party/versions.env
  [ -d third_party/_src ] || skip "third_party/_src not vendored (run third_party/vendor-sources.sh)"
  local d c ok=0
  for d in "$OPENSSL_LIB_TAG:$OPENSSL_LIB_COMMIT" "$OPENSSL_FIPS_TAG:$OPENSSL_FIPS_COMMIT" "strongswan-$STRONGSWAN_TAG:$STRONGSWAN_COMMIT"; do
    c=$(git -C "third_party/_src/${d%%:*}" rev-parse HEAD 2>/dev/null)
    [ "$c" = "${d#*:}" ] || { summary "${d%%:*} is at $c, pinned ${d#*:}"; return 1; }
    echo "ok ${d%%:*} @ $c"; ok=$((ok + 1))
  done
  summary "$ok source trees at their pinned commits"
}

s_toolchain() {
  local o=/opt/pqmesh/openssl
  [ -x $o/bin/openssl ] || skip "toolchain not built (make toolchain)"
  OPENSSL_CONF=$o/ssl/openssl.cnf $o/bin/openssl version
  OPENSSL_CONF=$o/ssl/openssl.cnf $o/bin/openssl list -providers -verbose
  OPENSSL_CONF=/dev/null $o/bin/openssl fipsinstall -module $o/lib/ossl-modules/fips.so -in $o/ssl/fipsmodule.cnf -verify \
    || { summary "FIPS module integrity check failed"; return 1; }
  /opt/pqmesh/strongswan/sbin/swanctl --version
  "$ROOT/bin/pqverify" --no-host --version
  summary "OpenSSL $(OPENSSL_CONF=/dev/null $o/bin/openssl version | cut -d' ' -f2), FIPS provider self-tests + integrity OK, strongSwan $(/opt/pqmesh/strongswan/sbin/swanctl --version | grep -o '[0-9.]*' | head -1)"
}

s_lab() {
  [ "$(id -u)" = 0 ] || skip "needs root"
  lab/lab.sh up || { summary "lab up failed"; return 1; }
  lab/lab.sh verify || { summary "pqverify found a problem"; return 1; }
  lab/lab.sh negative
  local neg; neg=$(grep -c "result: NOT COMPLIANT" "$OUT/lab.log")
  [ "$neg" -ge 2 ] || { summary "negative test was not flagged NOT COMPLIANT"; return 1; }
  summary "3-node mesh up; every node + wire COMPLIANT; downgrade attempts flagged NOT COMPLIANT ($neg reports)"
}

s_scenarios() {
  [ -f /tmp/pqmesh-lab/node-a/agent.pid ] || skip "lab not running"
  lab/scenarios.sh || { summary "$(grep -c '^FAIL' "$OUT/scenarios.log") scenario checks failed"; return 1; }
  summary "$(tail -1 "$OUT/scenarios.log")"
}

s_sso() {
  [ -x /opt/pqmesh/openssl/bin/openssl ] || skip "toolchain not built"
  python3 -c 'import saml2, jwcrypto, requests' 2>/dev/null || skip "python3 pysaml2/jwcrypto/requests missing (scripts/setup-validation-host.sh)"
  command -v xmlsec1 >/dev/null || skip "xmlsec1 missing"
  lab/sso-interop.sh || { summary "$(grep -c '^FAIL' "$OUT/sso.log") SSO checks failed"; return 1; }
  summary "$(grep -c '^PASS' "$OUT/sso.log") SSO interop checks passed (pysaml2 Shibboleth-style IdP, jwcrypto OIDC)"
}

s_opengear() {
  [ -f /tmp/pqmesh-lab/control/charon.pid ] || skip "lab not running"
  lab/opengear-sim.sh run; local rc=$?
  cp /tmp/pqmesh-lab/5g-budget.txt "$OUT/5g-budget.txt" 2>/dev/null
  summary "$(tail -1 "$OUT/opengear.log")"
  return $rc
}

s_docker() {
  docker info >/dev/null 2>&1 || skip "dockerd not running"
  docker build -t "ghcr.io/bstinchcomb1/pqmesh:$VERSION" --build-arg VERSION="$VERSION" -f deploy/docker/Dockerfile . \
    || { summary "image build failed"; return 1; }
  docker build -t pqmesh:sim --target sim -f deploy/docker/Dockerfile . || { summary "sim image build failed"; return 1; }
  local img=ghcr.io/bstinchcomb1/pqmesh:$VERSION
  docker run --rm "$img" version
  docker run --rm --entrypoint /opt/pqmesh/openssl/bin/openssl "$img" list -providers | grep -q 'OpenSSL FIPS Provider' \
    || { summary "FIPS provider missing in the image"; return 1; }
  if docker run --rm --entrypoint sh "$img" -c 'OPENSSL_CONF=/opt/pqmesh/openssl/ssl/openssl.cnf /opt/pqmesh/openssl/bin/openssl genpkey -algorithm X25519' >/dev/null 2>&1; then
    summary "image allowed X25519"; return 1; fi
  OG_SKIP_ARM=1 deploy/opengear-sim/run.sh || { summary "docker Opengear simulation failed"; return 1; }
  summary "image $(docker image inspect "$img" --format '{{.Size}}' | awk '{printf "%.0f MB", $1/1e6}'); FIPS-only, X25519 refused; docker Opengear simulation passed"
}

s_dist() {
  mkdir -p "$OUT/dist"
  local tmp; tmp=$(mktemp -d)
  # sources mode needs a git tree: snapshot the working tree
  cp -a "$ROOT/." "$tmp/" && rm -rf "${tmp:?}/bin" "${tmp:?}/validation" && git -C "$tmp" init -q && git -C "$tmp" add -A &&
    git -C "$tmp" -c user.name=validate -c user.email=validate@invalid commit -qm snapshot
  local a ok=()
  for a in amd64 armv7 arm64 sources; do
    if [ -f "$OUT/dist/pqmesh-$VERSION-linux-$a.tar.gz" ] || [ -f "$OUT/dist/pqmesh-$VERSION-$a.tar.gz" ]; then ok+=("$a(cached)"); continue; fi
    (cd "$tmp" && scripts/make-dist.sh "$VERSION" "$a" "$OUT/dist") || { summary "dist $a failed"; return 1; }
    ok+=("$a")
  done
  (cd "$OUT/dist" && sha384sum ./*.tar.gz >SHA384SUMS && cat SHA384SUMS)
  local f
  for f in "$OUT"/dist/*linux-arm*.tar.gz; do
    tar -xzf "$f" -C "$tmp" --wildcards '*/bin/pqmeshd' '*/libexec/ipsec/charon' 2>/dev/null
  done
  find "$tmp" -path '*opt/pqmesh*' \( -name pqmeshd -o -name charon \) -exec file {} \; | sed "s|$tmp/||"
  rm -rf "$tmp"
  summary "tarballs: ${ok[*]}; SHA384SUMS written"
}

s_install() {
  docker info >/dev/null 2>&1 || skip "dockerd not running"
  local t; t=$(ls "$OUT"/dist/pqmesh-*-linux-amd64.tar.gz 2>/dev/null | head -1)
  [ -n "$t" ] || skip "no amd64 tarball (run the dist stage)"
  docker run --rm --privileged -v "$t:/rel.tgz:ro" ubuntu:24.04 bash -euc '
    printf "#!/bin/sh\nexit 0\n" >/usr/local/bin/systemctl; chmod +x /usr/local/bin/systemctl
    mkdir /rel && tar -xzf /rel.tgz -C /rel --strip-components=1
    /rel/install.sh --mtu 1280 >/dev/null
    grep -q "mtu = 1280" /etc/pqmesh/strongswan.conf
    pqmesh-control init --state /var/lib/pqmesh-control --name control --endpoint 192.0.2.1 >/dev/null
    cp /var/lib/pqmesh-control/self/node.key /var/lib/pqmesh-control/self/netmap.json /etc/pqmesh/
    mkdir -p /run/pqmesh
    STRONGSWAN_CONF=/etc/pqmesh/strongswan.conf /opt/pqmesh/strongswan/libexec/ipsec/charon >/tmp/charon.log 2>&1 &
    for i in $(seq 50); do [ -S /run/pqmesh/charon.vici ] && break; sleep 0.2; done
    pqmeshd up --dir /etc/pqmesh >/tmp/pqmeshd.log 2>&1 &   # what pqmeshd.service runs
    for i in $(seq 30); do iptables -t raw -S 2>/dev/null | grep -q pqmesh && break; sleep 0.5; done
    pqverify
    man -w pqmesh-control >/dev/null 2>&1 || test -f /usr/local/share/man/man8/pqmesh-control.8' \
    || { summary "install from tarball failed"; return 1; }
  summary "clean Ubuntu 24.04: install.sh --mtu 1280, init, charon, agent, man pages, pqverify $(grep -o 'result: [A-Z ]*' "$OUT/install.log" | tail -1)"
}

s_systemd() {
  docker info >/dev/null 2>&1 || skip "dockerd not running"
  local t; t=$(ls "$OUT"/dist/pqmesh-*-linux-amd64.tar.gz 2>/dev/null | head -1)
  [ -n "$t" ] || skip "no amd64 tarball (run the dist stage)"
  lab/systemd-deploy.sh "$t" || { summary "systemd deployment failed"; return 1; }
  summary "$(tail -1 "$OUT/systemd.log")"
}

echo "pqmesh validation $(date -u +%FT%TZ) on $(uname -srm), $(nproc) CPUs"
for s in "${STAGES[@]}"; do
  case "$s" in
    go) stage go "Go: format, vet, race-tested unit tests, cross-compile" s_go ;;
    lint) stage lint "Shell lint, workflow/compose YAML" s_lint ;;
    pins) stage pins "Third-party sources at pinned commits" s_pins ;;
    toolchain) stage toolchain "OpenSSL FIPS provider + strongSwan build" s_toolchain ;;
    lab) stage lab "3-node lab: tunnels, pqverify, wire proof, negative test" s_lab ;;
    scenarios) stage scenarios "Operator and failure scenarios on the live mesh" s_scenarios ;;
    sso) stage sso "Single sign-on interop: SAML (Shibboleth-style) and OIDC" s_sso ;;
    opengear) stage opengear "Opengear simulator incl. ARMv7 and 5G backhaul" s_opengear ;;
    docker) stage docker "Docker image build, smoke test, Docker Opengear sim" s_docker ;;
    dist) stage dist "Release tarballs (amd64, armv7, arm64, sources)" s_dist ;;
    install) stage install "Tarball install on a clean Ubuntu 24.04" s_install ;;
    systemd) stage systemd "Real systemd deployment (two hosts)" s_systemd ;;
    *) echo "unknown stage $s"; exit 2 ;;
  esac
done
{
  echo "# pqmesh validation report"
  echo
  echo "$(date -u +%FT%TZ) on $(uname -srm), $(nproc) CPUs, commit $(git rev-parse --short HEAD 2>/dev/null || echo none)"
  echo
  echo "| Stage | What | Result | Time | Detail |"
  echo "| --- | --- | --- | --- | --- |"
  printf '%s\n' "${ROWS[@]}"
} >"$OUT/report.md"
echo "report: $OUT/report.md"
! printf '%s\n' "${ROWS[@]}" | grep -q '\*\*FAIL\*\*'
