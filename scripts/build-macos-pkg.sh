#!/usr/bin/env bash
# Build the macOS installer package on a Mac (Apple silicon): the Go
# programs, the menu-bar app (Swift), and the OpenSSL FIPS provider +
# strongSwan already built into /opt/pqmesh (third_party/build-*.sh).
#
# Usage: scripts/build-macos-pkg.sh <version> [out-dir]
# Needs: Xcode command line tools (swiftc, pkgbuild), Go.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=${1:?version}; VERSION=${VERSION#v}
OUT=$(mkdir -p "${2:-$ROOT/dist}" && cd "${2:-$ROOT/dist}" && pwd)
[ -x /opt/pqmesh/strongswan/libexec/ipsec/charon ] && [ -f /opt/pqmesh/openssl/lib/ossl-modules/fips.dylib ] ||
  { echo "build OpenSSL and strongSwan into /opt/pqmesh first (third_party/build-openssl.sh, build-strongswan.sh)" >&2; exit 1; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
R=$WORK/root

echo ">>> files"
mkdir -p "$R/opt/pqmesh/bin" "$R/opt/pqmesh/libexec" "$R/opt/pqmesh/share/doc" \
         "$R/Library/LaunchDaemons" "$R/Library/LaunchAgents" "$R/Applications"
cp -R /opt/pqmesh/openssl /opt/pqmesh/strongswan "$R/opt/pqmesh/"
rm -rf "$R/opt/pqmesh/openssl/include" "$R/opt/pqmesh/openssl/lib/pkgconfig" "$R/opt/pqmesh/openssl/lib/cmake" \
       "$R/opt/pqmesh/strongswan/include" "$R/opt/pqmesh/strongswan/share/man" "$R/opt/pqmesh/openssl/ssl/fipsmodule.cnf"
find "$R/opt/pqmesh/openssl/lib" -maxdepth 1 -name '*.a' -delete
install -m 0644 "$ROOT/deploy/macos/strongswan.conf" "$R/opt/pqmesh/strongswan/etc/strongswan.conf"
install -m 0755 "$ROOT/deploy/macos/charon-launch" "$R/opt/pqmesh/libexec/charon-launch"
install -m 0755 "$ROOT/deploy/macos/uninstall.sh" "$R/opt/pqmesh/bin/pqmesh-uninstall"
install -m 0644 "$ROOT/deploy/macos/launchd/com.pqmesh.charon.plist" "$ROOT/deploy/macos/launchd/com.pqmesh.pqmeshd.plist" "$R/Library/LaunchDaemons/"
install -m 0644 "$ROOT/deploy/macos/launchd/com.pqmesh.menubar.plist" "$R/Library/LaunchAgents/"
for f in LICENSE NOTICE SOURCE-OFFER.md; do install -m 0644 "$ROOT/$f" "$R/opt/pqmesh/share/doc/"; done

echo ">>> Go programs ($VERSION)"
for p in pqmeshd pqverify; do
  CGO_ENABLED=0 go -C "$ROOT" build -trimpath \
    -ldflags "-s -w -X github.com/bstinchcomb1/pqmesh/internal/version.Version=v$VERSION" \
    -o "$R/opt/pqmesh/bin/$p" "./cmd/$p"
done

echo ">>> menu-bar app"
A=$R/Applications/pqmesh.app/Contents
mkdir -p "$A/MacOS"
swiftc -O -target arm64-apple-macos12 -o "$A/MacOS/pqmesh" "$ROOT/deploy/macos/menubar/main.swift"
sed "s/@VERSION@/$VERSION/g" "$ROOT/deploy/macos/menubar/Info.plist" > "$A/Info.plist"
codesign --force --sign - "$R/Applications/pqmesh.app"   # ad hoc: unsigned preview

echo ">>> package"
PKG=$OUT/pqmesh-$VERSION-macos-arm64.pkg
pkgbuild --root "$R" --scripts "$ROOT/deploy/macos/pkg-scripts" --identifier com.pqmesh.pkg \
         --version "$VERSION" --install-location / --ownership recommended "$PKG"
shasum -a 384 "$PKG" > "$PKG.sha384"
ls -la "$PKG"
