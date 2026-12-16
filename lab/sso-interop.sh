#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Single sign-on interoperability: the admin web UI of a real
# `pqmesh-control serve`, signing in through independent implementations:
#   SAML 2.0  pysaml2 IdP (signatures by xmlsec1), set up like a Shibboleth
#             IdP's defaults: signed Response, urn:oid attributes, no encryption
#   OIDC      an OpenID provider signing ID tokens with jwcrypto
# The control server runs in its own network namespace with the control
# node's overlay address on the namespace's loopback. Needs root, python3 with
# pysaml2, jwcrypto and requests, and xmlsec1. Prints PASS/FAIL per check.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin}
export PQMESH_OPENSSL=${PQMESH_OPENSSL:-/opt/pqmesh/openssl}
WORK=${SSO_DIR:-/tmp/pqmesh-sso}
NS=pqsso
RESULTS=()
pass() { RESULTS+=("PASS  $*"); echo "  PASS  $*"; }
fail() { RESULTS+=("FAIL  $*"); echo "  FAIL  $*"; }
inns() { ip netns exec "$NS" "$@"; }
# Background servers: 'ip netns exec' itself (not the inns function, which would
# put a subshell in the background) so that $! is the server, and with stdout
# off the caller's pipe, so a 'script | tee' always sees EOF.
bgns() { ip netns exec "$NS" "$@" </dev/null & PIDS+=($!); }
ctl() { "$BIN/pqmesh-control" "$@" --state "$WORK/state"; }
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  # and anything else still running in the namespace
  ip netns pids "$NS" 2>/dev/null | xargs -r kill 2>/dev/null
  wait 2>/dev/null
  ip netns del "$NS" 2>/dev/null
}
trap cleanup EXIT
wait_http() { for _ in $(seq 50); do inns curl -s -o /dev/null --noproxy '*' "$1" && return 0; sleep 0.2; done; return 1; }
browser() { inns env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy python3 -I "$ROOT/lab/sso/browser.py" "$ADMIN"; }
idp_mode() { inns curl -s --noproxy '*' -X POST "$1/ctl" -d "{\"mode\":\"$2\",\"user\":\"$3\"}" >/dev/null; }
field() { jq -r "$1" <<<"$2"; }

rm -rf "$WORK"; mkdir -p "$WORK"
ip netns del "$NS" 2>/dev/null
ip netns add "$NS"
inns ip link set lo up

ctl init --name control --endpoint 192.0.2.10 --org sso-interop >/dev/null || { echo "init failed"; exit 1; }
CIP=$(jq -r .self.overlay_ip "$WORK/state/self/netmap.json")
inns ip addr add "$CIP/32" dev lo
ADMIN="http://$CIP:8080"
ctl group --name group:netops --description "network operations" >/dev/null

start_control() {
  bgns env PQMESH_OPENSSL="$PQMESH_OPENSSL" "$BIN/pqmesh-control" serve --state "$WORK/state" --admin-listen "" >>"$WORK/control.log" 2>&1
  wait_http "$ADMIN/admin/sso/login" || { echo "control server did not start"; tail "$WORK/control.log"; exit 1; }
}
stop_control() { kill "${PIDS[-1]}" 2>/dev/null; wait "${PIDS[-1]}" 2>/dev/null; unset 'PIDS[-1]'; }

echo "== SAML 2.0: pysaml2 IdP configured like Shibboleth"
SAML_IDP=http://127.0.0.1:9443
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 30 -subj "/CN=idp.example.org" \
  -keyout "$WORK/idp.key" -out "$WORK/idp.crt" 2>/dev/null
python3 -I "$ROOT/lab/sso/idp.py" saml "{\"base\":\"$SAML_IDP\",\"key\":\"$WORK/idp.key\",\"cert\":\"$WORK/idp.crt\",\"print_metadata\":true}" >"$WORK/idp-metadata.xml"
if out=$(ctl sso saml --idp-metadata "$WORK/idp-metadata.xml" --public-url "$ADMIN" 2>&1); then
  pass "pqmesh-control sso saml reads the IdP metadata ($(grep -o '1 signing key' <<<"$out"))"
else
  fail "sso saml: $out"
fi
ctl sso map --idp-group "cn=netops,ou=groups,dc=example,dc=org" --group group:admins >/dev/null
ctl sso sp-metadata >"$WORK/sp-metadata.xml"
if xmllint --noout "$WORK/sp-metadata.xml" 2>/dev/null && grep -q 'WantAssertionsSigned="true"' "$WORK/sp-metadata.xml"; then
  pass "SP metadata is well-formed XML for the IdP"
else
  fail "SP metadata"
fi
bgns python3 -I "$ROOT/lab/sso/idp.py" saml "{\"base\":\"$SAML_IDP\",\"key\":\"$WORK/idp.key\",\"cert\":\"$WORK/idp.crt\",\"sp_metadata\":\"$WORK/sp-metadata.xml\"}" >>"$WORK/idp.log" 2>&1
start_control
wait_http "$SAML_IDP/none" || { echo "IdP did not start"; exit 1; }

saml_case() { # mode user expect-login expect-api description
  idp_mode "$SAML_IDP" "$1" "$2"
  local r; r=$(browser 2>>"$WORK/browser.log")
  if [ "$(field .login "$r")" = "$3" ] && [ "$(field .api "$r")" = "$4" ]; then
    pass "SAML $5"
  else
    fail "SAML $5: $r"
  fi
  echo "$r" >>"$WORK/results.jsonl"
  LAST=$r
}
saml_case default alice 200 200 "Shibboleth default (signed Response, unsigned assertion): alice signs in"
if [ "$(field .you "$LAST")" = "sso:alice@example.org" ] && [ "$(field .change "$LAST")" = 200 ] && [ "$(field .after_logout "$LAST")" = 401 ]; then
  pass "SAML session: API change allowed, audit names sso:alice@example.org, sign-out ends the session"
else
  fail "SAML session: $LAST"
fi
saml_case assertion alice 200 200 "signed assertion only"
saml_case both alice 200 200 "Response and assertion both signed"
saml_case default dave 403 401 "dave (no admin group) is refused"
saml_case tamper alice 403 401 "response altered after signing is refused"
saml_case unsigned alice 403 401 "unsigned response is refused"
saml_case sha1 alice 403 401 "RSA-SHA1 signature is refused"
saml_case audience alice 403 401 "assertion for another SP (audience) is refused"
if ctl audit --tail 50 | grep -q 'sso-login .*"via":"saml"' && ctl audit --tail 50 | grep -q 'sso-login-failed'; then
  pass "SAML sign-ins and refusals are in the audit log"
else
  fail "audit log lacks SSO entries"
fi
u=$(ctl user --show --name alice@example.org --json 2>/dev/null)
if jq -e '.user.groups | index("group:admins")' <<<"$u" >/dev/null && [ "$(jq -r .user.email <<<"$u")" = alice@example.org ]; then
  pass "alice@example.org provisioned with group:admins from isMemberOf"
else
  fail "provisioning: $u"
fi
stop_control

echo "== OIDC: jwcrypto-signed ID tokens"
OIDC_IDP=http://127.0.0.1:9444
bgns python3 -I "$ROOT/lab/sso/idp.py" oidc "{\"base\":\"$OIDC_IDP\"}" >>"$WORK/idp.log" 2>&1
wait_http "$OIDC_IDP/jwks" || { echo "OIDC provider did not start"; exit 1; }
printf 's3cret-oidc\n' >"$WORK/oidc-secret"
if ctl sso oidc --issuer "$OIDC_IDP" --client-id pqmesh --client-secret-file "$WORK/oidc-secret" --public-url "$ADMIN" >/dev/null &&
   ctl sso set --group-prefix pqmesh- --sync-groups=true >/dev/null; then
  pass "pqmesh-control sso oidc + group prefix mapping"
else
  fail "sso oidc configuration"
fi
if [ "$(stat -c %a "$WORK/state/sso.json")" = 600 ] && ! ctl sso show --json | grep -q s3cret; then
  pass "sso.json is 0600 and 'sso show' hides the client secret"
else
  fail "secret handling"
fi
start_control
oidc_case() {
  idp_mode "$OIDC_IDP" "$1" "$2"
  local r; r=$(browser 2>>"$WORK/browser.log")
  if [ "$(field .login "$r")" = "$3" ] && [ "$(field .api "$r")" = "$4" ]; then
    pass "OIDC $5"
  else
    fail "OIDC $5: $r"
  fi
  echo "$r" >>"$WORK/results.jsonl"
  LAST=$r
}
oidc_case RS256 alice 200 200 "RS256 (RSA-3072) ID token: alice signs in"
oidc_case PS256 alice 200 200 "PS256 ID token"
oidc_case ES384 alice 200 200 "ES384 (P-384) ID token"
oidc_case RS256 dave 403 401 "dave (pqmesh-staff only) is refused"
oidc_case none alice 403 401 "alg=none token is refused"
oidc_case audience alice 403 401 "token for another client is refused"
oidc_case expired alice 403 401 "expired token is refused"

echo "== device enrolment by browser sign-in (OIDC; the browser returns to the device's loopback)"
# devlogin NAME USER MODE [LINK]: 'pqmeshd login' in the background, a scripted
# browser follows the sign-in URL it prints; echoes pqmeshd's exit code
devlogin() {
  idp_mode "$OIDC_IDP" "$3" "$2"
  rm -rf "${WORK:?}/$1"
  inns env PQMESH_OPENSSL="$PQMESH_OPENSSL" "$BIN/pqmeshd" login "${4:-$LINK}" --name "$1" --dir "$WORK/$1" </dev/null >"$WORK/$1.out" 2>&1 &
  local pid=$! url=""
  for _ in $(seq 50); do
    url=$(grep -o "$OIDC_IDP/auth[^ ]*" "$WORK/$1.out" | head -1); [ -n "$url" ] && break
    kill -0 "$pid" 2>/dev/null || break; sleep 0.2
  done
  [ -n "$url" ] && inns curl -s -L --noproxy '*' --max-time 20 "$url" >"$WORK/$1.page" 2>&1
  wait "$pid"; echo $?
}
LINK=$(ctl login-link --endpoint 127.0.0.1:7444 2>/dev/null)
rc=$(devlogin dev-off alice RS256)
if [ "$rc" != 0 ] && grep -q 'not turned on' "$WORK/dev-off.out"; then pass "device sign-in is refused while it is off"
else fail "device sign-in while off: rc=$rc $(tail -n1 "$WORK/dev-off.out")"; fi
ctl sso device-login --on >/dev/null
rc=$(devlogin dev-alice alice RS256)
if [ "$rc" = 0 ] && [ -f "$WORK/dev-alice/netmap.json" ] && grep -q 'Signed in' "$WORK/dev-alice.page" &&
   [ "$(ctl device --name dev-alice --json | jq -r .owner)" = alice ]; then
  pass "pqmeshd login: alice signed in in the browser; device dev-alice enrolled, owned by alice"
else fail "device sign-in: rc=$rc $(tail -n2 "$WORK/dev-alice.out" | tr '\n' ' ')"; fi
if [ "$(jq -r '.peers | length' "$WORK/dev-alice/netmap.json" 2>/dev/null)" = 1 ]; then
  pass "the issued netmap verified against the CA pinned in the link (first peer: the control node)"
else fail "device netmap after sign-in"; fi
rc=$(devlogin dev-expired alice expired)
if [ "$rc" != 0 ] && [ ! -f "$WORK/dev-expired/netmap.json" ] && ! ctl devices | grep -q '^dev-expired '; then
  pass "an expired ID token enrols nothing"
else fail "expired ID token: rc=$rc"; fi
bad=$(python3 -I -c 'import base64,sys
t=sys.argv[1]; b=bytearray(base64.urlsafe_b64decode(t[6:]+"=="*2)); b[0]^=1
print("pqml1."+base64.urlsafe_b64encode(bytes(b)).decode().rstrip("="))' "$LINK")
rc=$(devlogin dev-badlink alice RS256 "$bad")
if [ "$rc" != 0 ] && grep -q 'not the one in the link' "$WORK/dev-badlink.out" && ! grep -q "$OIDC_IDP/auth" "$WORK/dev-badlink.out"; then
  pass "a link whose CA fingerprint was altered: the device refuses the control node's answer and opens no sign-in page"
else fail "altered link: rc=$rc $(tail -n1 "$WORK/dev-badlink.out")"; fi
stop_control

ctl sso off >/dev/null
start_control
r=$(inns curl -s -o /dev/null -w '%{http_code}' --noproxy '*' "$ADMIN/admin/api/state")
if [ "$r" = 403 ]; then
  pass "sso off: back to device-owner authorisation (unenrolled caller gets 403)"
else
  fail "sso off: $r"
fi
stop_control

echo; echo "SSO interop summary"; printf '%s\n' "${RESULTS[@]}"
! printf '%s\n' "${RESULTS[@]}" | grep -q '^FAIL'
