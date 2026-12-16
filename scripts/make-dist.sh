#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Build a release tarball:  scripts/make-dist.sh <version> <arch> [outdir]
#   arch: amd64 (native) | armv7 (cross, Opengear CM8100) | arm64 (cross)
# plus, once per release:   scripts/make-dist.sh <version> sources [outdir]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VER=${1:?version}; ARCH=${2:?arch}; OUT=${3:-$ROOT/dist}
mkdir -p "$OUT"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)

if [ "$ARCH" = sources ]; then
  # Complete corresponding source (GPL): the pqmesh tree at HEAD plus the exact
  # third-party git trees (kept with their .git so the build scripts can verify
  # the pinned commits).
  "$ROOT/third_party/vendor-sources.sh" >/dev/null
  NAME=pqmesh-$VER-sources
  TMP=$(mktemp -d)
  git -C "$ROOT" archive --format=tar --prefix="$NAME/" HEAD >"$TMP/src.tar"
  tar -C "$ROOT" -rf "$TMP/src.tar" --transform "s|^|$NAME/|" third_party/_src
  gzip -9 <"$TMP/src.tar" >"$OUT/$NAME.tar.gz"
  rm -rf "$TMP"
  echo "$OUT/$NAME.tar.gz"; exit 0
fi

case "$ARCH" in
  amd64) CROSS="" GOARCH=amd64 GOARM="" ;;
  armv7) CROSS=arm-linux-gnueabihf GOARCH=arm GOARM=7 ;;
  arm64) CROSS=aarch64-linux-gnu GOARCH=arm64 GOARM="" ;;
  *) echo "unknown arch $ARCH" >&2; exit 2 ;;
esac
NAME=pqmesh-$VER-linux-$ARCH
STAGE=$(mktemp -d)/$NAME
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

CROSS=$CROSS DESTDIR=$STAGE "$ROOT/third_party/build-openssl.sh" /opt/pqmesh/openssl "$WORK/openssl"
CROSS=$CROSS DESTDIR=$STAGE "$ROOT/third_party/build-strongswan.sh" /opt/pqmesh/strongswan /opt/pqmesh/openssl "$WORK/strongswan"
# fipsinstall happens on the target (install.sh / systemd ExecStartPre)
rm -f "$STAGE/opt/pqmesh/openssl/ssl/fipsmodule.cnf"
rm -rf "$STAGE/opt/pqmesh/openssl/include" "$STAGE/opt/pqmesh/strongswan/include" \
       "$STAGE/opt/pqmesh/openssl/lib/pkgconfig" "$STAGE/opt/pqmesh/openssl/lib/cmake" \
       "$STAGE"/opt/pqmesh/openssl/lib/*.a "$STAGE/opt/pqmesh/strongswan/share/man"
find "$STAGE" -name '*.la' -delete
# Strip debug info from everything except the FIPS module, which must ship
# exactly as built (its integrity is checked against the build at fipsinstall).
STRIP=${CROSS:+$CROSS-}strip
find "$STAGE/opt/pqmesh" -type f ! -name fips.so | while read -r f; do
  if file -b "$f" | grep -q '^ELF'; then "$STRIP" --strip-unneeded "$f" 2>/dev/null || true; fi
done

( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH GOARM=$GOARM go build -trimpath \
    -ldflags "-s -w -X github.com/bstinchcomb1/pqmesh/internal/version.Version=$VER -X github.com/bstinchcomb1/pqmesh/internal/version.Commit=$COMMIT" \
    -o "$STAGE/opt/pqmesh/bin/" ./cmd/... )
install -m 0644 "$ROOT/deploy/strongswan/strongswan.conf.in" "$STAGE/opt/pqmesh/strongswan.conf.in"
install -d "$STAGE/opt/pqmesh/share/man/man7" "$STAGE/opt/pqmesh/share/man/man8"
install -m 0644 "$ROOT"/man/*.7 "$STAGE/opt/pqmesh/share/man/man7/"
install -m 0644 "$ROOT"/man/*.8 "$STAGE/opt/pqmesh/share/man/man8/"
install -d "$STAGE/lib/systemd/system"
install -m 0644 "$ROOT"/deploy/systemd/* "$STAGE/lib/systemd/system/"
install -m 0755 "$ROOT/scripts/install.sh" "$STAGE/install.sh"
install -d "$STAGE/opt/pqmesh/share/applications"
install -m 0644 "$ROOT/deploy/linux/pqmesh-tray.desktop" "$STAGE/opt/pqmesh/share/applications/"
install -m 0644 "$ROOT/LICENSE" "$ROOT/NOTICE" "$ROOT/SOURCE-OFFER.md" "$ROOT/README.md" "$STAGE/"
tar -C "$(dirname "$STAGE")" --owner=0 --group=0 -czf "$OUT/$NAME.tar.gz" "$NAME"
echo "$OUT/$NAME.tar.gz"
