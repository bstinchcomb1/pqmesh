#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Install a pqmesh release tarball on a Linux host (run from the unpacked
# directory as root):
#
#   ./install.sh [--dataplane libipsec|kernel] [--ike-port N --natt-port N]
#                [--mtu 1400|1280] [--control]
#
# --mtu 1280 is for cellular (5G/LTE) backhaul, whose paths are often smaller
# than 1500 bytes. Agent options (e.g. --keep-up) go in /etc/pqmesh/pqmeshd.env.
# Installs to /opt/pqmesh, systemd units, /etc/pqmesh/strongswan.conf, runs the
# FIPS provider self-tests, and enables pqmesh-charon + pqmeshd (+ control).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DATAPLANE=libipsec IKE_PORT=500 NATT_PORT=4500 MTU=1400 CONTROL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dataplane) DATAPLANE=$2; shift ;;
    --ike-port) IKE_PORT=$2; shift ;;
    --natt-port) NATT_PORT=$2; shift ;;
    --mtu) MTU=$2; shift ;;
    --control) CONTROL=1 ;;
    -h|--help) sed -n '5,16p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || { echo "Linux only (see docs/PLATFORMS.md)" >&2; exit 1; }

# Runtime tools the agent calls: ip (overlay address, routes), iptables
# (anti-spoofing rule).
missing=()
command -v ip >/dev/null || missing+=(iproute2)
command -v iptables >/dev/null || missing+=(iptables)
if [ ${#missing[@]} -gt 0 ]; then
  if command -v apt-get >/dev/null; then
    echo ">>> installing ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}" >/dev/null
  elif command -v dnf >/dev/null; then
    echo ">>> installing ${missing[*]}"
    dnf install -y -q "${missing[@]/iproute2/iproute}" >/dev/null
  else
    echo "missing required packages: ${missing[*]}; install them and re-run" >&2; exit 1
  fi
fi

[[ "$MTU" =~ ^[0-9]+$ ]] && [ "$MTU" -ge 1280 ] && [ "$MTU" -le 1440 ] || { echo "--mtu must be 1280-1440" >&2; exit 2; }

case "$DATAPLANE" in
  libipsec) KERNEL="kernel-libipsec kernel-netlink" ;;
  kernel)   KERNEL="kernel-netlink"
            echo "NOTE: kernel data plane: ESP crypto runs in the host kernel; it is only FIPS-compliant" \
                 "if the kernel crypto module is itself validated (docs/COMPLIANCE.md)." ;;
  *) echo "--dataplane must be libipsec or kernel" >&2; exit 2 ;;
esac

echo ">>> installing /opt/pqmesh"
mkdir -p /opt/pqmesh
cp -a "$HERE/opt/pqmesh/." /opt/pqmesh/
for b in pqmeshd pqmesh-control pqverify; do ln -sf "/opt/pqmesh/bin/$b" "/usr/local/bin/$b"; done
ln -sf /opt/pqmesh/strongswan/sbin/swanctl /usr/local/bin/pqmesh-swanctl

echo ">>> FIPS provider self-tests on this host"
OPENSSL_CONF=/dev/null /opt/pqmesh/openssl/bin/openssl fipsinstall -module /opt/pqmesh/openssl/lib/ossl-modules/fips.so \
    -out /opt/pqmesh/openssl/ssl/fipsmodule.cnf -self_test_onload

echo ">>> /etc/pqmesh"
install -d -m 0700 /etc/pqmesh
# report this host's addresses so peers can dial it, as the Windows and
# macOS clients do (edit to add --keep-up etc.; kept on reinstall)
[ -f /etc/pqmesh/pqmeshd.env ] || echo 'PQMESHD_ARGS=--auto-endpoints' > /etc/pqmesh/pqmeshd.env
sed -e "s|@KERNEL@|$KERNEL|" -e "s|@PORT@|$IKE_PORT|" -e "s|@PORT_NATT@|$NATT_PORT|" \
    -e "s|@RUNDIR@|/run/pqmesh|" -e "s|@RTABLE@|220|" -e "s|@MTU@|$MTU|" -e "s|@MSS@|$((MTU - 40))|" \
    /opt/pqmesh/strongswan.conf.in >/etc/pqmesh/strongswan.conf

echo ">>> tray app (starts in desktop sessions; nothing on servers)"
install -d /etc/xdg/autostart /usr/share/applications
install -m 0644 /opt/pqmesh/share/applications/pqmesh-tray.desktop /etc/xdg/autostart/
install -m 0644 /opt/pqmesh/share/applications/pqmesh-tray.desktop /usr/share/applications/

echo ">>> man pages"
for sec in 7 8; do
  install -d "/usr/local/share/man/man$sec"
  install -m 0644 /opt/pqmesh/share/man/man$sec/*.$sec "/usr/local/share/man/man$sec/"
done
command -v mandb >/dev/null && mandb -q 2>/dev/null || true

ADDED=
echo ">>> systemd units"
install -m 0644 "$HERE"/lib/systemd/system/*.service "$HERE"/lib/systemd/system/*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable pqmesh-charon.service pqmeshd.service pqmesh-verify.timer >/dev/null
[ "$CONTROL" = 1 ] && systemctl enable pqmesh-control.service >/dev/null
# members of group pqmesh may run pqmeshd status / connect / disconnect
getent group pqmesh >/dev/null || groupadd --system pqmesh
[ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && usermod -aG pqmesh "$SUDO_USER" && ADDED=$SUDO_USER
if [ "$CONTROL" != 1 ]; then
  # the agent waits for enrolment, so it can run straight away
  systemctl restart pqmesh-charon.service pqmeshd.service
fi

cat <<MSG

pqmesh installed ($(/opt/pqmesh/bin/pqmeshd version)).
Next:
  * node:    sudo pqmeshd join <token>     (a join token from your admin)
         or  pqmeshd login <link>          (a sign-in link: signs in through your browser)
             then: pqmeshd status${ADDED:+   (${ADDED} is now in group pqmesh: sign in again first)}
  * control: pqmesh-control init --state /var/lib/pqmesh-control --name control --endpoint <public IP>
             cp /var/lib/pqmesh-control/self/{node.key,netmap.json} /etc/pqmesh/
             systemctl start pqmeshd pqmesh-control
  * check:   pqverify
  * manuals: man pqmesh   (pqmesh-control(8), pqmeshd(8), pqverify(8))
MSG
