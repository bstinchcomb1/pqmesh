#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# ML-DSA-87 (FIPS 204) signatures on a release's SHA384SUMS, made and checked
# through the OpenSSL FIPS provider of a pqmesh Linux amd64 release tarball.
# The public key is release/signing-key.pub in this repository.
#
#   release-signing.sh new    <tarball> <key out>      a new key pair (once)
#   release-signing.sh sign   <tarball> <SHA384SUMS> <key>   -> SHA384SUMS.sig
#   release-signing.sh verify <tarball> <SHA384SUMS>   against the repo's key
set -euo pipefail

# PQMESH_SIGNING_PUB: another public key, for tests
PUB=${PQMESH_SIGNING_PUB:-$(cd "$(dirname "$0")/.." && pwd)/release/signing-key.pub}
die() { echo "release-signing: $*" >&2; exit 1; }

# fips <tarball>: unpack OpenSSL, run the provider's self-tests, and write a
# config that activates only the FIPS provider (and base, for PEM).
fips() {
  WORK=$(mktemp -d)
  trap 'rm -rf "$WORK"' EXIT
  tar -xzf "$1" -C "$WORK" --wildcards '*/opt/pqmesh/openssl/*'
  OSSL=$(echo "$WORK"/pqmesh-*/opt/pqmesh/openssl)
  [ -x "$OSSL/bin/openssl" ] || die "no OpenSSL in $1"
  CONF=/dev/null ossl fipsinstall \
    -module "$OSSL/lib/ossl-modules/fips.so" -out "$WORK/fipsmodule.cnf" -self_test_onload >/dev/null 2>&1 \
    || die "the FIPS provider's self-tests failed"
  cat >"$WORK/openssl.cnf" <<EOF
config_diagnostics = 1
openssl_conf = openssl_init
.include $WORK/fipsmodule.cnf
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
EOF
  ossl list -providers | grep -q "OpenSSL FIPS Provider" || die "the FIPS provider is not active"
}
# the binary looks for its libraries and the FIPS module under /opt/pqmesh,
# which need not exist here
ossl() {
  LD_LIBRARY_PATH=$OSSL/lib OPENSSL_MODULES=$OSSL/lib/ossl-modules \
    OPENSSL_CONF=${CONF:-$WORK/openssl.cnf} "$OSSL/bin/openssl" "$@"
}
is_mldsa87() {  # no pipe into head: pipefail would see openssl's SIGPIPE
  local t
  t=$(ossl pkey "$@" -noout -text 2>/dev/null) && [[ $t == "ML-DSA-87 "* ]]
}

case "${1:-}" in
  new)
    [ $# = 3 ] || die "usage: new <tarball> <key out>"
    [ ! -e "$3" ] || die "$3 exists; not overwriting a key"
    fips "$2"
    (umask 077 && ossl genpkey -algorithm ML-DSA-87 -out "$3")
    [ ! -e "$PUB" ] || die "$PUB exists; to rotate the key, remove it first"
    mkdir -p "$(dirname "$PUB")"
    ossl pkey -in "$3" -pubout -out "$PUB"
    echo "private key: $3 (keep it out of the repository; it goes in the RELEASE_SIGNING_KEY secret)"
    echo "public key:  $PUB (commit this)"
    ;;
  sign)
    [ $# = 4 ] || die "usage: sign <tarball> <SHA384SUMS> <key>"
    [ -f "$PUB" ] || die "no $PUB: commit the public key first"
    fips "$2"
    is_mldsa87 -in "$4" || die "$4 is not an ML-DSA-87 private key"
    ossl pkeyutl -sign -rawin -inkey "$4" -in "$3" -out "$3.sig"
    # the key must be the one users check against
    ossl pkeyutl -verify -rawin -pubin -inkey "$PUB" -in "$3" -sigfile "$3.sig" >/dev/null \
      || die "the signing key does not match $PUB"
    echo "signed $3 with ML-DSA-87 ($(wc -c <"$3.sig") bytes); it matches $PUB"
    ;;
  verify)
    [ $# = 3 ] || die "usage: verify <tarball> <SHA384SUMS>"
    fips "$2"
    is_mldsa87 -pubin -in "$PUB" || die "$PUB is not an ML-DSA-87 public key"
    ossl pkeyutl -verify -rawin -pubin -inkey "$PUB" -in "$3" -sigfile "$3.sig"
    ;;
  *) die "usage: new | sign | verify (see the top of this script)" ;;
esac
