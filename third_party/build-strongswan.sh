#!/usr/bin/env bash
# Build strongSwan for pqmesh with a FIPS-only crypto surface:
#   - every cryptographic primitive comes from the `openssl` plugin, which is
#     run with `fips_mode = 1` (OpenSSL FIPS provider + base provider only)
#   - strongSwan's own crypto plugins (aes, sha2, ml, gmp, random, drbg, kdf,
#     hmac, curve25519, ...) are NOT compiled, so they cannot be loaded by
#     accident. `pqverify` checks this again at runtime.
#
# Usage: build-strongswan.sh <prefix> <openssl-prefix> [workdir]
#   LAB=1  additionally builds the save-keys plugin (lab/wire verification only,
#          never load it in production; pqverify fails if it is loaded)
#   DESTDIR=/stage  install under /stage<prefix>; OpenSSL is then taken from
#          /stage<openssl-prefix> (as built by build-openssl.sh with DESTDIR)
#   CROSS=arm-linux-gnueabihf | aarch64-linux-gnu  cross-compile
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=versions.env
. "$HERE/versions.env"
PREFIX="${1:-/opt/pqmesh/strongswan}"
OSSL="${2:-/opt/pqmesh/openssl}"
WORK="${3:-$PWD/_build}"
SRC="${PQMESH_SRC:-$HERE/_src}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu)}"

mkdir -p "$WORK"; cd "$WORK"
if [ ! -d strongswan ]; then
  if [ -d "$SRC/strongswan-$STRONGSWAN_TAG" ]; then cp -a "$SRC/strongswan-$STRONGSWAN_TAG" strongswan
  else git clone -q --depth 1 --branch "$STRONGSWAN_TAG" https://github.com/strongswan/strongswan.git strongswan; fi
fi
cd strongswan
have=$(git rev-parse HEAD)
[ "$have" = "$STRONGSWAN_COMMIT" ] || { echo "!!! strongSwan commit $have != pinned $STRONGSWAN_COMMIT" >&2; exit 1; }

# pqmesh patch queue (kept small; each patch is an upstream candidate).
PATCHES="$HERE/patches/strongswan"
for p in "$PATCHES"/*.patch; do
  [ -e "$p" ] || continue
  if git apply --reverse --check "$p" 2>/dev/null; then
    echo ">>> patch already applied: $(basename "$p")"
  else
    echo ">>> applying $(basename "$p")"; git apply "$p"
  fi
done

[ -x configure ] || ./autogen.sh >/dev/null

EXTRA=()
[ "${LAB:-0}" = 1 ] && EXTRA+=(--enable-save-keys)
PIDDIR=/run/pqmesh
case "$(uname -s)" in
  Linux)  EXTRA+=(--enable-kernel-netlink --enable-kernel-libipsec --enable-socket-default) ;;
  # macOS: userspace ESP (libipsec, crypto in the FIPS provider) on a utun
  # device; routes and addresses through the routing socket
  Darwin) EXTRA+=(--enable-kernel-pfroute --enable-kernel-libipsec --enable-socket-default --disable-kernel-netlink)
          PIDDIR=/var/run/pqmesh ;;
esac

DESTDIR="${DESTDIR:-}"
OSSL_ROOT="$DESTDIR$OSSL"
HOSTARGS=()
[ -n "${CROSS:-}" ] && HOSTARGS=(--host="$CROSS")
# strongSwan's configure finds OpenSSL via the compiler search path, not
# pkg-config, so point CPPFLAGS/LDFLAGS at our build explicitly. (Building
# against a distro OpenSSL 3.0 header set silently drops ML-KEM/ML-DSA.)
PKG_CONFIG_PATH="$OSSL_ROOT/lib/pkgconfig" \
CPPFLAGS="-I$OSSL_ROOT/include" \
CFLAGS="-O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
LDFLAGS="-L$OSSL_ROOT/lib -Wl,-rpath,$OSSL/lib $(if [ "$(uname -s)" = Darwin ]; then :; else echo "-Wl,-rpath-link,$OSSL_ROOT/lib -Wl,-z,relro,-z,now"; fi)" \
./configure ${HOSTARGS[@]+"${HOSTARGS[@]}"} --prefix="$PREFIX" --sysconfdir="$PREFIX/etc" \
    --with-piddir="$PIDDIR" \
    --disable-defaults \
    --enable-charon --enable-swanctl --enable-pki --enable-ikev2 --disable-ikev1 \
    --enable-vici --enable-updown \
    --enable-openssl \
    --enable-nonce --enable-pem --enable-pkcs8 --enable-x509 \
    --enable-constraints --enable-revocation --enable-pubkey \
    --enable-mediation \
    ${EXTRA[@]+"${EXTRA[@]}"} >/dev/null

make -s clean >/dev/null 2>&1 || true
make -s -j"$JOBS" >/dev/null
make -s install DESTDIR="$DESTDIR" >/dev/null

if [ -n "${CROSS:-}" ] || [ -n "$DESTDIR" ]; then
  echo ">>> installed strongSwan $STRONGSWAN_TAG to $DESTDIR$PREFIX (smoke test skipped: staged/cross build)"
  exit 0
fi

# Smoke test: the openssl plugin must provide ML-DSA-87 through the FIPS provider.
SMOKE=$(mktemp -d)
cat >"$SMOKE/strongswan.conf" <<CONF
pki { load = pem pkcs8 x509 openssl }
libstrongswan { plugins { openssl { fips_mode = 1 } } }
CONF
if ! OPENSSL_CONF="$OSSL/ssl/openssl.cnf" STRONGSWAN_CONF="$SMOKE/strongswan.conf" \
     "$PREFIX/bin/pki" --gen --type mldsa87 --outform pem >/dev/null; then
  echo "!!! strongSwan cannot generate ML-DSA-87 keys via the OpenSSL FIPS provider" >&2
  exit 1
fi
rm -rf "$SMOKE"
echo ">>> installed $("$PREFIX/sbin/swanctl" --version 2>/dev/null || true) to $PREFIX"
