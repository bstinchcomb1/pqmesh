#!/usr/bin/env bash
# Build .deb and .rpm packages of the Linux client from a release tarball
# (scripts/make-dist.sh). Same layout and setup as install.sh with its
# defaults (libipsec data plane, ports 500/4500, MTU 1400): after
# installing, "sudo pqmeshd join <token>" connects.
#
# Usage: scripts/make-packages.sh <pqmesh-vX-linux-ARCH.tar.gz> [out-dir]
# Needs: dpkg-deb, rpmbuild.
set -euo pipefail
TGZ=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
OUT=$(mkdir -p "${2:-dist}" && cd "${2:-dist}" && pwd)
base=$(basename "$TGZ" .tar.gz)                  # pqmesh-v0.1.0-preview.1-linux-amd64
ARCH=${base##*-}
VER=${base#pqmesh-v}; VER=${VER%-linux-*}       # 0.1.0-preview.1
case "$ARCH" in amd64) DEB_ARCH=amd64 RPM_ARCH=x86_64 ;; arm64) DEB_ARCH=arm64 RPM_ARCH=aarch64 ;;
  armv7) DEB_ARCH=armhf RPM_ARCH=armv7hl ;; *) echo "unknown arch $ARCH" >&2; exit 2 ;; esac
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
tar -xzf "$TGZ" -C "$WORK"
SRC=$WORK/$base
R=$WORK/root
mkdir -p "$R/usr/lib/systemd/system" "$R/usr/bin" "$R/usr/share/man/man7" "$R/usr/share/man/man8" "$R/etc/pqmesh" "$R/usr/share/doc/pqmesh" \
         "$R/etc/xdg/autostart" "$R/usr/share/applications"
cp -a "$SRC/opt" "$R/"
install -m 0644 "$SRC"/lib/systemd/system/* "$R/usr/lib/systemd/system/"
install -m 0644 "$R"/opt/pqmesh/share/man/man7/*.7 "$R/usr/share/man/man7/"
install -m 0644 "$R"/opt/pqmesh/share/man/man8/*.8 "$R/usr/share/man/man8/"
for b in pqmeshd pqmesh-control pqverify pqmesh-tray; do ln -s "/opt/pqmesh/bin/$b" "$R/usr/bin/$b"; done
install -m 0644 "$R/opt/pqmesh/share/applications/pqmesh-tray.desktop" "$R/etc/xdg/autostart/"
install -m 0644 "$R/opt/pqmesh/share/applications/pqmesh-tray.desktop" "$R/usr/share/applications/"
ln -s /opt/pqmesh/strongswan/sbin/swanctl "$R/usr/bin/pqmesh-swanctl"
for f in LICENSE NOTICE SOURCE-OFFER.md README.md; do install -m 0644 "$SRC/$f" "$R/usr/share/doc/pqmesh/"; done
sed -e "s|@KERNEL@|kernel-libipsec kernel-netlink|" -e "s|@PORT@|500|" -e "s|@PORT_NATT@|4500|" \
    -e "s|@RUNDIR@|/run/pqmesh|" -e "s|@RTABLE@|220|" -e "s|@MTU@|1400|" -e "s|@MSS@|1360|" \
    "$R/opt/pqmesh/strongswan.conf.in" > "$R/etc/pqmesh/strongswan.conf"
echo 'PQMESHD_ARGS=--auto-endpoints' > "$R/etc/pqmesh/pqmeshd.env"   # as the Windows and macOS clients

POSTINST='getent group pqmesh >/dev/null || groupadd --system pqmesh
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then usermod -aG pqmesh "$SUDO_USER" || true; fi
chmod 0700 /etc/pqmesh
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable pqmesh-charon.service pqmeshd.service pqmesh-verify.timer >/dev/null 2>&1 || true
  # the FIPS self-tests run as charon starts; the agent waits for enrolment
  systemctl restart pqmesh-charon.service pqmeshd.service || true
fi
echo "pqmesh: enrol with \"sudo pqmeshd join <token>\" or \"pqmeshd login <link>\"; then \"pqmeshd status\""'
PRERM='if [ -d /run/systemd/system ]; then
  systemctl disable --now pqmeshd.service pqmesh-charon.service pqmesh-verify.timer >/dev/null 2>&1 || true
fi
ip link del pqmesh0 2>/dev/null || true'

echo ">>> .deb"
D=$WORK/deb; cp -a "$R" "$D"; mkdir -p "$D/DEBIAN"
cat > "$D/DEBIAN/control" <<CTL
Package: pqmesh
Version: ${VER//-/\~}
Architecture: $DEB_ARCH
Maintainer: The pqmesh Authors <https://github.com/bstinchcomb1/pqmesh>
Depends: iproute2, iptables, libc6 (>= 2.39)
Section: net
Priority: optional
Homepage: https://github.com/bstinchcomb1/pqmesh
Description: post-quantum mesh VPN (CNSA 2.0, FIPS 140-3 provider)
 IKEv2 with ML-KEM-1024 and ML-DSA-87 on strongSwan, all cryptography in
 the OpenSSL FIPS provider. This package is the device client: after
 installing, run "sudo pqmeshd join <token>".
CTL
printf '/etc/pqmesh/strongswan.conf\n/etc/pqmesh/pqmeshd.env\n/etc/xdg/autostart/pqmesh-tray.desktop\n' > "$D/DEBIAN/conffiles"
printf '#!/bin/sh\nset -e\n[ "$1" = configure ] || exit 0\n%s\n' "$POSTINST" > "$D/DEBIAN/postinst"
printf '#!/bin/sh\n[ "$1" = remove ] || [ "$1" = purge ] || exit 0\n%s\nexit 0\n' "$PRERM" > "$D/DEBIAN/prerm"
printf '#!/bin/sh\n[ "$1" = purge ] && rm -rf /etc/pqmesh /opt/pqmesh/openssl/ssl/fipsmodule.cnf\nexit 0\n' > "$D/DEBIAN/postrm"
chmod 0755 "$D/DEBIAN/postinst" "$D/DEBIAN/prerm" "$D/DEBIAN/postrm"
chmod 0700 "$D/etc/pqmesh"
dpkg-deb --root-owner-group -Zxz --build "$D" "$OUT/pqmesh_${VER}_${DEB_ARCH}.deb" >/dev/null

echo ">>> .rpm"
T=$WORK/rpm; mkdir -p "$T"/{SPECS,BUILD,RPMS}
RPM_VER=${VER%%-*}; RPM_REL=${VER#"$RPM_VER"}; RPM_REL=${RPM_REL#-}; RPM_REL=${RPM_REL//-/.}
# a release is 1; a pre-release (0.1.0-preview.3) is 0.preview.3, which sorts below it
if [ -n "$RPM_REL" ]; then RPM_REL=0.$RPM_REL; else RPM_REL=1; fi
cat > "$T/SPECS/pqmesh.spec" <<SPEC
Name:           pqmesh
Version:        $RPM_VER
Release:        $RPM_REL
Summary:        Post-quantum mesh VPN (CNSA 2.0, FIPS 140-3 provider)
License:        GPL-2.0-or-later
URL:            https://github.com/bstinchcomb1/pqmesh
# prebuilt; the FIPS provider must stay byte-for-byte as built (its
# integrity check), so nothing is stripped or rewritten
AutoReqProv:    no
Requires:       /usr/sbin/ip, glibc >= 2.39
# the nftables-backed iptables: the legacy one needs kernel modules a
# container can't load (a plain file dependency picks iptables-legacy on Fedora)
Requires:       (iptables-nft or /usr/sbin/iptables)
Recommends:     iptables-nft
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

%description
IKEv2 with ML-KEM-1024 and ML-DSA-87 on strongSwan, all cryptography in the
OpenSSL FIPS provider. This package is the device client: after installing,
run "sudo pqmeshd join <token>".

%install
cp -a $R/. %{buildroot}/

%post
$POSTINST

%preun
if [ \$1 -eq 0 ]; then
$PRERM
fi

%files
/opt/pqmesh
/usr/lib/systemd/system/*
/usr/bin/pqmeshd
/usr/bin/pqmesh-control
/usr/bin/pqverify
/usr/bin/pqmesh-swanctl
/usr/bin/pqmesh-tray
/usr/share/applications/pqmesh-tray.desktop
%config(noreplace) /etc/xdg/autostart/pqmesh-tray.desktop
/usr/share/man/man7/*
/usr/share/man/man8/*
%doc /usr/share/doc/pqmesh
%dir %attr(0700,root,root) /etc/pqmesh
%config(noreplace) /etc/pqmesh/strongswan.conf
%config(noreplace) /etc/pqmesh/pqmeshd.env
SPEC
# --target, not BuildArch: rpmbuild refuses a foreign BuildArch ("No compatible
# architectures found for build") when packaging arm64/armv7 on an x86 runner
rpmbuild -bb --quiet --target "$RPM_ARCH" --define "_topdir $T" "$T/SPECS/pqmesh.spec" >/dev/null
cp "$T"/RPMS/*/*.rpm "$OUT/"
ls -la "$OUT"/pqmesh*"${DEB_ARCH}".deb "$OUT"/pqmesh-*"$RPM_ARCH".rpm
