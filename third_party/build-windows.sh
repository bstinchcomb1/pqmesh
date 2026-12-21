#!/usr/bin/env bash
# Cross-build the Windows client's native parts on Linux with MinGW-w64:
#   * OpenSSL (pinned 3.5 LTS) and the validated FIPS provider (fips.dll)
#   * strongSwan's charon-svc (Windows service; IPsec through the Windows
#     Filtering Platform) and swanctl, monolithic and static
# into STAGE (default ./_build/windows/pqmesh), laid out as C:\pqmesh is.
#
# Usage: build-windows.sh [stage-dir] [work-dir]
# Needs: x86_64-w64-mingw32-gcc, autotools, gperf, bison, flex, perl, git.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=versions.env
. "$HERE/versions.env"
STAGE=$(mkdir -p "${1:-$PWD/_build/windows/pqmesh}" && cd "${1:-$PWD/_build/windows/pqmesh}" && pwd)
WORK=$(mkdir -p "${2:-$PWD/_build/windows/work}" && cd "${2:-$PWD/_build/windows/work}" && pwd)
SRC="${PQMESH_SRC:-$HERE/_src}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu)}"
HOST=x86_64-w64-mingw32
# The OpenSSL build has its paths compiled in: Windows installs go to C:\pqmesh.
WINPREFIX=C:/pqmesh

cd "$WORK"
fetch() { # repo tag commit dir
  if [ ! -d "$4" ]; then
    if [ -d "$SRC/$2" ]; then cp -a "$SRC/$2" "$4"
    elif [ -d "$SRC/$4-$2" ]; then cp -a "$SRC/$4-$2" "$4"
    else git clone -q --depth 1 --branch "$2" "$1" "$4"; fi
  fi
  local have; have=$(git -C "$4" rev-parse HEAD)
  [ "$have" = "$3" ] || { echo "!!! $2: commit $have != pinned $3" >&2; exit 1; }
}
fetch https://github.com/openssl/openssl.git "$OPENSSL_LIB_TAG" "$OPENSSL_LIB_COMMIT" ossl-lib
fetch https://github.com/openssl/openssl.git "$OPENSSL_FIPS_TAG" "$OPENSSL_FIPS_COMMIT" ossl-fips
fetch https://github.com/strongswan/strongswan.git "$STRONGSWAN_TAG" "$STRONGSWAN_COMMIT" strongswan

echo ">>> OpenSSL $OPENSSL_LIB_TAG for Windows (mingw64)"
( cd ossl-lib
  ./Configure mingw64 --cross-compile-prefix="$HOST-" --prefix="$WINPREFIX/openssl" --libdir=lib \
      --openssldir="$WINPREFIX/openssl/ssl" enable-fips no-tests no-docs shared >/dev/null
  make -s -j"$JOBS" >/dev/null
  rm -rf "$WORK/dest"
  # the MinGW makefile glues DESTDIR to the C:/ prefix: keep the slash.
  # Libraries and programs only: the ssl directory gets pqmesh's own
  # FIPS-only openssl.cnf (scripts/build-windows-installer.sh)
  make -s install_sw DESTDIR="$WORK/dest/" >/dev/null )
rm -rf "$STAGE/openssl"; mkdir -p "$STAGE"
cp -a "$WORK/dest/$WINPREFIX/openssl" "$STAGE/openssl"
mkdir -p "$STAGE/openssl/ssl"

echo ">>> the validated FIPS provider $OPENSSL_FIPS_TAG (fips.dll)"
( cd ossl-fips
  ./Configure mingw64 --cross-compile-prefix="$HOST-" enable-fips no-tests no-docs shared >/dev/null
  make -s -j"$JOBS" >/dev/null )
mkdir -p "$STAGE/openssl/lib/ossl-modules"
install -m 0755 ossl-fips/providers/fips.dll "$STAGE/openssl/lib/ossl-modules/fips.dll"  # not stripped

echo ">>> strongSwan $STRONGSWAN_TAG: charon-svc (kernel-wfp) and swanctl"
( cd strongswan
  for p in "$HERE"/patches/strongswan/*.patch; do
    [ -e "$p" ] || continue
    git apply --reverse --check "$p" 2>/dev/null || git apply "$p"
  done
  [ -x configure ] || ./autogen.sh >/dev/null
  CPPFLAGS="-I$STAGE/openssl/include" LDFLAGS="-L$STAGE/openssl/lib" \
  ./configure --disable-dependency-tracking --host="$HOST" --prefix="$WINPREFIX/strongswan" \
      --disable-defaults --enable-monolithic --enable-static --disable-shared --enable-svc \
      --enable-ikev2 --disable-ikev1 --enable-swanctl --enable-vici --enable-openssl \
      --enable-nonce --enable-pem --enable-pkcs8 --enable-x509 --enable-constraints \
      --enable-revocation --enable-pubkey --enable-counters --enable-socket-win --enable-kernel-wfp \
      --enable-kernel-iph --enable-mediation \
      --with-swanctldir=swanctl --with-strongswan-conf=strongswan.conf >/dev/null
  make -s -j"$JOBS" >/dev/null )
mkdir -p "$STAGE/strongswan"
install -m 0755 strongswan/src/charon-svc/.libs/charon-svc.exe "$STAGE/strongswan/" 2>/dev/null ||
  install -m 0755 strongswan/src/charon-svc/charon-svc.exe "$STAGE/strongswan/"
install -m 0755 strongswan/src/swanctl/.libs/swanctl.exe "$STAGE/strongswan/" 2>/dev/null ||
  install -m 0755 strongswan/src/swanctl/swanctl.exe "$STAGE/strongswan/"
"$HOST-strip" "$STAGE/strongswan/"*.exe
# charon-svc loads libcrypto from its own folder
cp "$STAGE/openssl/bin/libcrypto-3-x64.dll" "$STAGE/strongswan/"
echo ">>> done: $STAGE"
