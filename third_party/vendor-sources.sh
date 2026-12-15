#!/usr/bin/env bash
# Fetch the pinned OpenSSL and strongSwan sources into third_party/_src so that
# the build scripts and the Docker build work offline / air-gapped.
#   third_party/vendor-sources.sh            # into third_party/_src
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=versions.env
. "$HERE/versions.env"
DEST=${1:-$HERE/_src}
mkdir -p "$DEST"
get() { # url tag commit dir
  if [ ! -d "$DEST/$4" ]; then
    git clone -q --depth 1 --branch "$2" "$1" "$DEST/$4"
  fi
  local have; have=$(git -C "$DEST/$4" rev-parse HEAD)
  [ "$have" = "$3" ] || { echo "!!! $4: commit $have != pinned $3" >&2; exit 1; }
  echo "ok  $4 @ $3"
}
get https://github.com/openssl/openssl.git "$OPENSSL_LIB_TAG" "$OPENSSL_LIB_COMMIT" "$OPENSSL_LIB_TAG"
get https://github.com/openssl/openssl.git "$OPENSSL_FIPS_TAG" "$OPENSSL_FIPS_COMMIT" "$OPENSSL_FIPS_TAG"
get https://github.com/strongswan/strongswan.git "$STRONGSWAN_TAG" "$STRONGSWAN_COMMIT" "strongswan-$STRONGSWAN_TAG"
