#!/usr/bin/env bash
# Build the Windows client on Linux: native parts with MinGW-w64
# (third_party/build-windows.sh), the Go programs, then the installer with
# NSIS and a zip of the same tree.
#
# Usage: scripts/build-windows-installer.sh [version] [out-dir]
# Needs: MinGW-w64, autotools, Go, makensis (apt install nsis), zip.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=${1:-$(git -C "$ROOT" describe --tags --always 2>/dev/null || echo 0.0.0-dev)}
VERSION=${VERSION#v}
OUT=$(mkdir -p "${2:-$ROOT/dist}" && cd "${2:-$ROOT/dist}" && pwd)
WORK=${PQMESH_WIN_WORK:-$ROOT/_build/windows}
STAGE=$WORK/pqmesh

if [ ! -x "$STAGE/strongswan/charon-svc.exe" ] || [ ! -f "$STAGE/openssl/lib/ossl-modules/fips.dll" ]; then
  "$ROOT/third_party/build-windows.sh" "$STAGE" "$WORK/work"
fi

echo ">>> Go programs ($VERSION)"
mkdir -p "$STAGE/bin"
LDF="-s -w -X github.com/bstinchcomb1/pqmesh/internal/version.Version=v$VERSION"
for p in pqmeshd pqverify; do
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go -C "$ROOT" build -trimpath -ldflags "$LDF" -o "$STAGE/bin/$p.exe" "./cmd/$p"
done
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go -C "$ROOT" build -trimpath -ldflags "$LDF -H=windowsgui" -o "$STAGE/bin/pqmesh-tray.exe" ./cmd/pqmesh-tray

echo ">>> configuration and documents"
install -m 0644 "$ROOT/deploy/windows/strongswan.conf" "$STAGE/strongswan/strongswan.conf"
install -m 0644 "$ROOT/deploy/windows/openssl.cnf" "$STAGE/openssl/ssl/openssl.cnf"
mkdir -p "$STAGE/doc"
for f in LICENSE NOTICE SOURCE-OFFER.md; do install -m 0644 "$ROOT/$f" "$STAGE/doc/$f"; done
install -m 0644 "$ROOT/docs/WINDOWS.md" "$STAGE/doc/WINDOWS.md"
install -m 0644 "$ROOT/deploy/windows/test.ps1" "$STAGE/test.ps1"
# charon-svc loads libcrypto from its own folder; headers and static
# libraries are not needed on the client
cp "$STAGE/openssl/bin/libcrypto-3-x64.dll" "$STAGE/strongswan/"
rm -rf "$STAGE/openssl/include" "$STAGE/openssl/lib/pkgconfig" "$STAGE/openssl/lib/cmake"
find "$STAGE/openssl/lib" -maxdepth 1 -name '*.a' -delete
# leftovers of the script-based layout
rm -f "$STAGE"/{install.ps1,start.ps1,strongswan.conf,openssl.cnf,README-WINDOWS.md,LICENSE,NOTICE,SOURCE-OFFER.md}

echo ">>> installer"
makensis -V2 -DVERSION="$VERSION" -DSTAGE="$STAGE" -DOUTFILE="$OUT/pqmesh-$VERSION-windows-x64-setup.exe" \
  "$ROOT/deploy/windows/installer.nsi"
( cd "$WORK" && rm -f "$OUT/pqmesh-$VERSION-windows-x64.zip" && zip -qr "$OUT/pqmesh-$VERSION-windows-x64.zip" pqmesh )
( cd "$OUT" && sha384sum "pqmesh-$VERSION-windows-x64-setup.exe" "pqmesh-$VERSION-windows-x64.zip" > "pqmesh-$VERSION-windows-x64.sha384" )
ls -la "$OUT"/pqmesh-"$VERSION"-windows-x64*
