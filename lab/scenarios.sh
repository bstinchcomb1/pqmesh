#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# Behaviour scenarios on top of a running lab (lab/lab.sh up): what operators
# and failures do to a live mesh, and what must happen. Prints PASS/FAIL.
#
#   1. Default isolation; users, groups and a group rule; admin UI authorisation
#   2. Node removal propagates: peers terminate and unload it; it cannot reconnect
#   3. Operator runs `swanctl --load-conns`: the agent restores its connections
#   4. charon restarts: the agent re-applies, traffic recovers
#   5. Enrolment refuses a classical (ECDSA P-384) key
#   6. Control API refuses callers outside the overlay
#   7. Certificate renewal reaches the node and survives a re-authentication
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
LAB=${LAB_DIR:-/tmp/pqmesh-lab}
BIN=$ROOT/bin
SW=${PQMESH_STRONGSWAN:-/opt/pqmesh/strongswan}
export PQMESH_OPENSSL=${PQMESH_OPENSSL:-/opt/pqmesh/openssl}
VICI=unix:///run/pqmesh/charon.vici
RESULTS=()
pass() { RESULTS+=("PASS  $*"); echo "  PASS  $*"; }
fail() { RESULTS+=("FAIL  $*"); echo "  FAIL  $*"; }
pid_of() { cat "$LAB/$1/charon.pid"; }
in_node() { local n=$1; shift; nsenter -t "$(pid_of "$n")" -m -n -- "$@"; }
ovl() { jq -r .self.overlay_ip "$LAB/$1/netmap.json"; }
ping_ok() { in_node "$1" ping -c 2 -W 2 -I "$(ovl "$1")" "$(ovl "$2")" >/dev/null 2>&1; }
conns() { in_node "$1" "$SW/sbin/swanctl" --uri "$VICI" --list-conns 2>/dev/null | grep -o '^pqmesh-[a-z0-9-]*' | sort | tr '\n' ' '; }
sas() { in_node "$1" "$SW/sbin/swanctl" --uri "$VICI" --list-sas 2>/dev/null | grep -o '^pqmesh-[a-z0-9-]*' | sort -u | tr '\n' ' '; }
ctl() { "$BIN/pqmesh-control" "$@" --state "$LAB/state"; }
has_conn() { [[ " $(conns "$1") " == *" $2 "* ]]; }
lacks_conn() { ! has_conn "$1" "$2"; }
wait_for() { # seconds command...
  local t=$1; shift
  for _ in $(seq "$t"); do "$@" && return 0; sleep 1; done; return 1
}

[ -f "$LAB/node-a/agent.pid" ] || { echo "run lab/lab.sh up first"; exit 2; }
ping_ok node-a node-b; ping_ok node-b node-a

echo "== 1. default isolation, users, groups, access rules and the admin UI"
ctl acl --clear >/dev/null    # no rules at all: deny by default
if wait_for 20 lacks_conn node-a pqmesh-node-b; then
  if [[ "$(sas node-a)" != *pqmesh-node-b* ]] && ! ping_ok node-a node-b; then
    pass "with no rules node-a and node-b are isolated: connection and SA gone, traffic refused"
  else fail "node-a still has an SA or traffic to node-b with no rules"; fi
else fail "node-a still has a connection to node-b with no rules"; fi
if ping_ok node-a control && ping_ok node-b control; then pass "both still reach the control node (always allowed)"
else fail "control channel broken by isolation"; fi
ctl group --name group:netops --description "network operations" >/dev/null
ctl user --name alice --email alice@example.com --group group:netops >/dev/null
ctl device --name node-a --owner alice >/dev/null
ctl acl --src group:netops --dst tag:opengear --rule-name "netops to consoles" >/dev/null
if wait_for 20 has_conn node-a pqmesh-node-b && wait_for 10 ping_ok node-a node-b; then
  pass "rule group:netops <-> tag:opengear: alice's device node-a reaches node-b (tag:opengear)"
else fail "group rule did not open node-a <-> node-b"; fi
C=$(ovl control)
code=$(in_node node-a curl -s -o /dev/null -w '%{http_code}' --interface "$(ovl node-a)" "http://$C:8080/admin/api/state")
[ "$code" = 403 ] && pass "admin API refuses alice's device while she is not in group:admins (HTTP 403)" \
  || fail "admin API answered a non-admin: HTTP $code"
ctl user --name alice --email alice@example.com --group group:netops --group group:admins >/dev/null
you=$(in_node node-a curl -s --interface "$(ovl node-a)" "http://$C:8080/admin/api/state" | jq -r .you)
[ "$you" = alice@node-a ] && pass "admin API answers alice@node-a: identity is the device's tunnel certificate, no password" \
  || fail "admin API over the tunnel: got '$you'"
if in_node control curl -s "http://127.0.0.1:8081/admin/" | grep -q "pqmesh admin"; then
  pass "admin web UI for local users on the control host (127.0.0.1:8081)"
else fail "local admin web UI not served"; fi
ctl acl --clear >/dev/null; ctl acl --src '*' --dst '*' --rule-name "lab: full mesh" >/dev/null
wait_for 20 has_conn node-a pqmesh-node-b >/dev/null

echo "== 2. node removal propagates"
"$BIN/pqmeshd" keygen --dir "$LAB/node-z" --name node-z >/dev/null 2>&1
ctl sign --csr "$LAB/node-z/node.csr" --name node-z --endpoint 10.99.0.9 >/dev/null
if wait_for 20 has_conn node-a pqmesh-node-z; then
  pass "new node-z appears on node-a within seconds (long-poll; no polling delay)"
else fail "node-z never appeared on node-a"; fi
ctl remove --name node-z >/dev/null
if wait_for 20 lacks_conn node-a pqmesh-node-z; then
  pass "removed node-z is unloaded on node-a; it has no connection left to reconnect with"
else fail "node-z still configured on node-a after removal"; fi
if ctl nodes | grep -q "1 removed nodes"; then pass "removal recorded on control"; else fail "removal not recorded"; fi

echo "== 3. operator wipes connections with swanctl --load-conns"
printf 'connections {}\n' >"$LAB/empty-swanctl.conf"
in_node node-a "$SW/sbin/swanctl" --uri "$VICI" --load-conns --file "$LAB/empty-swanctl.conf" >/dev/null 2>&1
before=$(conns node-a)
if wait_for 10 has_conn node-a pqmesh-control && has_conn node-a pqmesh-node-b; then
  pass "agent restored its connections (right after wipe: '${before:-none}')"
else fail "connections not restored after swanctl --load-conns"; fi
if wait_for 10 ping_ok node-a node-b; then pass "traffic flows again"; else fail "no traffic after restore"; fi

echo "== 4. charon crashes and restarts on node-b; the agent keeps running"
P=$(pid_of node-b); AG=$(cat "$LAB/node-b/agent.pid")
kill "$P"; for _ in $(seq 50); do kill -0 "$P" 2>/dev/null || break; sleep 0.1; done
nsenter -t "$AG" -m -n -- env STRONGSWAN_CONF="$LAB/node-b/strongswan.conf" "$SW/libexec/ipsec/charon" \
    >>"$LAB/node-b/charon.log" 2>&1 &
echo $! >"$LAB/node-b/charon.pid"
t0=$SECONDS
if wait_for 30 has_conn node-b pqmesh-node-a && wait_for 20 ping_ok node-b node-a && wait_for 10 ping_ok node-a node-b; then
  pass "new charon got its key, CA and connections back from the running agent; traffic both ways after $((SECONDS - t0)) s"
else fail "node-b did not recover after the charon restart"; fi
grep -q "charon is missing connections" "$LAB/node-b/agent.log" && pass "agent log shows the repair" || fail "no repair logged by the agent"

echo "== 5. CA refuses a classical key"
mkdir -p "$LAB/classical"
OPENSSL_CONF=$PQMESH_OPENSSL/ssl/openssl.cnf "$PQMESH_OPENSSL/bin/openssl" genpkey -algorithm EC \
    -pkeyopt ec_paramgen_curve:P-384 -out "$LAB/classical/ec.key" 2>/dev/null
OPENSSL_CONF=$PQMESH_OPENSSL/ssl/openssl.cnf "$PQMESH_OPENSSL/bin/openssl" req -new \
    -key "$LAB/classical/ec.key" -subj /CN=classic -out "$LAB/classical/ec.csr" 2>/dev/null
if out=$(ctl sign --csr "$LAB/classical/ec.csr" --name classic 2>&1); then fail "ECDSA CSR was signed"
elif grep -q "not ML-DSA-87" <<<"$out"; then pass "ECDSA P-384 CSR refused: ${out#pqmesh-control: }"
else fail "unexpected error: $out"; fi

echo "== 6. control API only answers overlay callers"
C=$(ovl control)
code=$(in_node node-a curl -s -o /dev/null -w '%{http_code}' --interface "$(ovl node-a)" "http://$C:8080/v1/netmap")
[ "$code" = 200 ] && pass "node-a over the tunnel: HTTP 200" || fail "node-a over the tunnel: HTTP $code"
# from the underlay: the API is not even listening there
if in_node node-a curl -s -m 3 -o /dev/null "http://10.99.0.1:8080/v1/netmap"; then fail "API reachable on the underlay"
else pass "API not reachable on the control node's underlay address"; fi

echo "== 7. certificate renewal"
serial() { OPENSSL_CONF=$PQMESH_OPENSSL/ssl/openssl.cnf "$PQMESH_OPENSSL/bin/openssl" x509 -noout -serial; }
before=$(jq -r .self.cert_pem "$LAB/node-b/netmap.json" | serial)
ctl renew --name node-b >/dev/null
issued=$(serial <"$LAB/state/issued/node-b.pem")
if wait_for 15 bash -c "[ \"\$(jq -r .self.cert_pem '$LAB/node-b/netmap.json' | OPENSSL_CONF=$PQMESH_OPENSSL/ssl/openssl.cnf $PQMESH_OPENSSL/bin/openssl x509 -noout -serial)\" = '$issued' ]"; then
  pass "node-b received its renewed certificate within seconds (${before#serial=} -> ${issued#serial=})"
else fail "node-b did not receive the renewed certificate"; fi
# swanctl prints serials as lower-case colon-separated hex
want=$(echo "${issued#serial=}" | tr 'A-F' 'a-f' | sed 's/../&:/g; s/:$//')
if in_node node-b "$SW/sbin/swanctl" --uri "$VICI" --list-certs 2>/dev/null | grep -q "serial: *$want" &&
   grep -q "replaced vici connection: pqmesh-node-a" "$LAB/node-b/charon.log"; then
  pass "node-b's charon reloaded its connections with the renewed certificate (serial $want)"
else fail "renewed certificate not loaded into node-b's charon"; fi
est() { grep -c 'IKE_SA pqmesh-node-a\[[0-9]*\] established' "$LAB/node-b/charon.log"; }
n0=$(est)
in_node node-b "$SW/sbin/swanctl" --uri "$VICI" --rekey --ike pqmesh-node-a --reauth >/dev/null 2>&1
if wait_for 20 bash -c "[ \$(grep -c 'IKE_SA pqmesh-node-a\[[0-9]*\] established' '$LAB/node-b/charon.log') -gt $n0 ]" &&
   wait_for 15 ping_ok node-b node-a; then
  pass "full re-authentication with the renewed certificate succeeded; traffic flows"
else fail "re-authentication with the renewed certificate failed ($(est) vs $n0 establishments)"; fi

echo; echo "Scenario summary"; printf '%s\n' "${RESULTS[@]}"
f=$(printf '%s\n' "${RESULTS[@]}" | grep -c '^FAIL'); echo "$((${#RESULTS[@]} - f)) passed, $f failed"
[ "$f" = 0 ]
