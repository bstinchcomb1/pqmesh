#!/usr/bin/env bash
# Build OpenSSL for pqmesh:
#   * libcrypto/libssl + CLI from the pinned 3.5 LTS patch release
#   * the FIPS provider (fips.so) from the exact CMVP-validated source tag
# then run `openssl fipsinstall` (self-tests) and write an openssl.cnf that
# activates ONLY the fips + base providers.
#
# Usage: build-openssl.sh <prefix> [workdir]
# Sources: third_party/_src (from vendor-sources.sh) if present, else git clone.
# The target platform is auto-detected (x86_64, aarch64, armv7 for Opengear CM8100).
#
# Environment:
#   DESTDIR=/stage   install under /stage<prefix> (release tarballs, sysroots)
#   CROSS=arm-linux-gnueabihf | aarch64-linux-gnu   cross-compile (e.g. for the
#                    Opengear CM8100); fipsinstall is then left to the target,
#                    which must run it anyway (pqmesh-entrypoint / install.sh)
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=versions.env
. "$HERE/versions.env"
PREFIX="${1:-/opt/pqmesh/openssl}"
WORK="${2:-$PWD/_build}"
SRC="${PQMESH_SRC:-$HERE/_src}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu)}"
# the FIPS provider module's file name (macOS: fips.dylib)
MOD=fips.so
[ "$(uname -s)" = Darwin ] && MOD=fips.dylib

mkdir -p "$WORK"
cd "$WORK"

fetch() { # tag commit dir
  if [ ! -d "$3" ]; then
    if [ -d "$SRC/$1" ]; then cp -a "$SRC/$1" "$3"
    else git clone -q --depth 1 --branch "$1" https://github.com/openssl/openssl.git "$3"; fi
  fi
  local have; have=$(git -C "$3" rev-parse HEAD)
  [ "$have" = "$2" ] || { echo "!!! $1: commit $have != pinned $2" >&2; exit 1; }
}

fetch "$OPENSSL_LIB_TAG" "$OPENSSL_LIB_COMMIT" lib
fetch "$OPENSSL_FIPS_TAG" "$OPENSSL_FIPS_COMMIT" fips

DESTDIR="${DESTDIR:-}"
TARGET=()
case "${CROSS:-}" in
  "") # A native armhf build (e.g. a Docker arm/v7 image under QEMU, where uname
      # may say armv8l) must not let Configure pick an -march without an FPU.
      if [ "$(dpkg --print-architecture 2>/dev/null)" = armhf ]; then TARGET=(linux-armv4); fi ;;
  arm-linux-gnueabihf) TARGET=(linux-armv4 "--cross-compile-prefix=$CROSS-") ;;  # toolchain default: armv7-a + VFPv3-D16, hard float
  aarch64-linux-gnu)   TARGET=(linux-aarch64 "--cross-compile-prefix=$CROSS-") ;;
  *) echo "unsupported CROSS=$CROSS" >&2; exit 1 ;;
esac
ROOT="$DESTDIR$PREFIX"

echo ">>> building $OPENSSL_LIB_TAG (libcrypto/libssl/apps) -> $ROOT ${CROSS:+(cross: $CROSS)}"
( cd lib
  ./Configure ${TARGET[@]+"${TARGET[@]}"} --prefix="$PREFIX" --libdir=lib --openssldir="$PREFIX/ssl" \
      enable-fips no-tests no-docs shared "-Wl,-rpath,$PREFIX/lib" >/dev/null
  make -s -j"$JOBS" >/dev/null
  make -s install_sw install_ssldirs DESTDIR="$DESTDIR" >/dev/null )

echo ">>> building the validated FIPS provider from $OPENSSL_FIPS_TAG"
( cd fips
  ./Configure ${TARGET[@]+"${TARGET[@]}"} enable-fips no-tests no-docs shared >/dev/null
  make -s -j"$JOBS" >/dev/null )
install -m 0755 "fips/providers/$MOD" "$ROOT/lib/ossl-modules/$MOD"

if [ -z "${CROSS:-}" ] && [ -z "$DESTDIR" ]; then
  echo ">>> fipsinstall (runs the provider's power-up self tests)"
  OPENSSL_CONF=/dev/null "$PREFIX/bin/openssl" fipsinstall \
      -module "$PREFIX/lib/ossl-modules/$MOD" \
      -out "$PREFIX/ssl/fipsmodule.cnf" -self_test_onload
else
  echo ">>> skipping fipsinstall: run it on the target (pqmesh-entrypoint and install.sh do)"
fi

# openssl.cnf: load ONLY fips + base providers (base = encoders/decoders,
# no crypto). The default provider is never activated.
cat > "$ROOT/ssl/openssl.cnf" <<CNF
config_diagnostics = 1
openssl_conf = openssl_init
.include $PREFIX/ssl/fipsmodule.cnf

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect

[provider_sect]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

[algorithm_sect]
default_properties = fips=yes
CNF

echo ">>> done: $OPENSSL_LIB_TAG + FIPS provider $OPENSSL_FIPS_TAG in $ROOT"
