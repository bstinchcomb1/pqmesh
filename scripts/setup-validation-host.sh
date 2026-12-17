#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Prepare a fresh Ubuntu 24.04 machine (bare metal or VM) to run every pqmesh
# check: scripts/validate-all.sh and lab/soak.sh. Run as root from the repo:
#
#   sudo scripts/setup-validation-host.sh
#   make toolchain LAB=1      # OpenSSL FIPS provider + strongSwan into /opt/pqmesh (~15 min)
#   sudo scripts/validate-all.sh
#   sudo HOURS=8 lab/soak.sh run
#
# Installs: build tools, Go 1.24 (from go.dev if the distro's is older), lab
# tools, ARM cross compilers and QEMU (CM8100 simulation), Docker Engine with
# buildx and QEMU binfmt (multi-arch images), and the ARMv7 stage for the
# simulator. Idempotent: safe to re-run.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
. /etc/os-release
[ "${ID:-}" = ubuntu ] || echo "warning: written for Ubuntu 24.04; this is $PRETTY_NAME"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export DEBIAN_FRONTEND=noninteractive

echo ">>> packages"
apt-get update -q
apt-get install -yq --no-install-recommends \
  build-essential autoconf automake libtool pkg-config gperf flex bison perl git curl ca-certificates \
  iproute2 iptables tcpdump jq iperf3 ethtool conntrack python3 python3-yaml shellcheck mandoc file \
  xmlsec1 libxml2-utils python3-pysaml2 python3-jwcrypto python3-requests \
  gcc-arm-linux-gnueabihf libc6-dev-armhf-cross gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
  qemu-user-static binfmt-support

echo ">>> Go"
need=1.26   # oldest Go release still getting security fixes
have=$(go version 2>/dev/null | grep -o 'go[0-9.]*' | head -1 | tr -d go || true)
if [ -z "$have" ] || [ "$(printf '%s\n%s\n' "$need" "$have" | sort -V | head -1)" != "$need" ]; then
  arch=$(dpkg --print-architecture)
  v=$(curl -fsSL 'https://go.dev/VERSION?m=text' | head -1)
  case "$v" in go1.2[6-9]*|go1.[3-9]*) ;; *) echo "could not find the current Go release (got '$v')" >&2; exit 1 ;; esac
  curl -fsSL "https://go.dev/dl/$v.linux-$arch.tar.gz" | tar -C /usr/local -xz
  ln -sf /usr/local/go/bin/go /usr/local/bin/go
fi
go version

echo ">>> Docker Engine + buildx + multi-arch emulation"
if ! command -v docker >/dev/null; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" \
    >/etc/apt/sources.list.d/docker.list
  apt-get update -q
  apt-get install -yq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker run --privileged --rm tonistiigi/binfmt --install arm,arm64 >/dev/null
docker version --format 'docker {{.Server.Version}}'

echo ">>> kernel features the lab uses"
missing=()
for m in xfrm_user esp4 sch_netem br_netfilter nf_conntrack tun veth; do
  modprobe "$m" 2>/dev/null || missing+=("$m")
done
[ ${#missing[@]} = 0 ] && echo "all present (kernel IPsec data plane can be tested)" \
  || echo "warning: kernel modules unavailable: ${missing[*]} (esp4/xfrm_user are needed for DATAPLANE=kernel)"

echo ">>> ARMv7 stage for the CM8100 simulator ($ROOT -> /opt/pqmesh-armv7)"
cd "$ROOT"
if [ ! -x /opt/pqmesh-armv7/opt/pqmesh/strongswan/libexec/ipsec/charon ]; then
  [ -d third_party/_src ] || third_party/vendor-sources.sh
  CROSS=arm-linux-gnueabihf DESTDIR=/opt/pqmesh-armv7 third_party/build-openssl.sh /opt/pqmesh/openssl /tmp/pqmesh-build-armv7
  CROSS=arm-linux-gnueabihf DESTDIR=/opt/pqmesh-armv7 third_party/build-strongswan.sh /opt/pqmesh/strongswan /opt/pqmesh/openssl /tmp/pqmesh-build-armv7
fi
mkdir -p /opt/pqmesh-armv7/bin
GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -o /opt/pqmesh-armv7/bin/ ./cmd/... ./tools/...

cat <<MSG

Ready. Next:
  make toolchain LAB=1              # x86 OpenSSL FIPS provider + strongSwan (lab build)
  sudo scripts/validate-all.sh      # every stage; report in validation/report.md
  sudo DATAPLANE=kernel lab/lab.sh up && sudo lab/lab.sh verify   # kernel data plane
  sudo HOURS=8 lab/soak.sh run      # 61 devices for 8 hours (8 vCPU / 16 GB recommended)
MSG
