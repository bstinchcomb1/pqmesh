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
#   8-10. Revocation, service rules, CA rollover
#   11. Subnet router + split DNS: an HTTPS app with its own certificate on a
#       LAN behind node-b, reached by name from node-a with full TLS checks
#   12. Enrolment with a join token (pqmeshd join): single use, revocation,
#       and a token whose CA fingerprint was altered
#   13. The local API (CLI, tray apps): status, disconnect, connect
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
local_ui() { in_node control curl -s "http://127.0.0.1:8081/admin/" | grep -q "pqmesh admin"; }
if wait_for 10 local_ui; then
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
if grep -q "^node-z .*cessationOfOperation" <<<"$(ctl revoked)"; then pass "removal revoked node-z's certificate (on the CRL)"; else fail "node-z not on the CRL"; fi
zserial=$(OPENSSL_CONF=$PQMESH_OPENSSL/ssl/openssl.cnf "$PQMESH_OPENSSL/bin/openssl" x509 -noout -serial -in "$LAB/state/issued/node-z.pem" | cut -d= -f2)
crl_has() { in_node "$1" "$SW/sbin/swanctl" --uri "$VICI" --list-certs --type x509crl 2>/dev/null | tr -d ':' | grep -qi "$2"; }
if wait_for 20 crl_has node-a "$zserial"; then pass "node-a's charon loaded the new CRL listing node-z"; else fail "CRL with node-z not loaded on node-a"; fi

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
jq -r .self.cert_pem "$LAB/node-b/netmap.json" >"$LAB/node-b/pre-renewal.pem"
before=$(serial <"$LAB/node-b/pre-renewal.pem")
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

echo "== 8. a revoked certificate is refused during IKE_AUTH"
# node-b's certificate from before the renewal is still within its validity
# period. Present it to node-a (which still accepts node-b's identity): first
# it works, then it is revoked, and node-a's charon must refuse it.
old_pem=$LAB/node-b/pre-renewal.pem
oldser=$(serial <"$old_pem" | cut -d= -f2)
ep_a=$(jq -r '.peers[] | select(.name=="node-a") | .endpoints[0]' "$LAB/node-b/netmap.json")
jq -r .ca_pem "$LAB/node-b/netmap.json" >"$LAB/node-b/ca-test.pem"
"$BIN/pqmeshd" render --dir "$LAB/node-b" | awk '/^  pqmesh-node-a \{/{p=1} p{print} p&&/^  \}/{exit}' |
  sed -e 's/^  pqmesh-node-a {/  oldcert-node-a {/' -e "s|certs = node.pem|certs = $old_pem|" \
      -e "s|remote_addrs = .*|remote_addrs = ${ep_a%%:*}|" -e "s|cacerts = ca.pem|cacerts = $LAB/node-b/ca-test.pem|" -e 's/^    version = 2/    version = 2\n    childless = force/' \
      -e '/^    children {/,/^    }/d' >"$LAB/oldcert.body"
{ echo "connections {"; cat "$LAB/oldcert.body"; echo "}"; } >"$LAB/oldcert.conf"
try_old() {
  in_node node-b "$SW/sbin/swanctl" --uri "$VICI" --load-conns --file "$LAB/oldcert.conf" >/dev/null 2>&1
  local out; out=$(in_node node-b timeout 20 "$SW/sbin/swanctl" --uri "$VICI" --initiate --ike oldcert-node-a --timeout 15 2>&1)
  in_node node-b "$SW/sbin/swanctl" --uri "$VICI" --terminate --ike oldcert-node-a --force >/dev/null 2>&1
  grep -q "completed successfully" <<<"$out"
}
if try_old; then pass "control: node-b's pre-renewal certificate ($oldser) still authenticates while not revoked"
else fail "control experiment: the old certificate did not authenticate"; fi
ctl revoke --serial "$oldser" --reason keyCompromise >/dev/null
if wait_for 20 crl_has node-a "$oldser"; then pass "revoked $oldser; node-a loaded the new CRL within seconds"; else fail "new CRL not on node-a"; fi
if ! try_old && grep -q "certificate was revoked" "$LAB/node-a/charon.log"; then
  pass "node-a refused the revoked certificate during IKE_AUTH (charon: certificate was revoked)"
else fail "node-a accepted a revoked certificate"; fi
# drop the test connection (an empty --load-conns unloads it; the agent puts
# node-b's own connections back) and check traffic
in_node node-b "$SW/sbin/swanctl" --uri "$VICI" --load-conns --file "$LAB/empty-swanctl.conf" >/dev/null 2>&1
no_test_conn() { ! in_node node-b "$SW/sbin/swanctl" --uri "$VICI" --list-conns 2>/dev/null | grep -q '^oldcert-node-a'; }
if wait_for 15 has_conn node-b pqmesh-node-a && no_test_conn && wait_for 20 ping_ok node-b node-a; then
  pass "node-b's current certificate is unaffected; traffic flows"
else fail "node-b broken after the revocation test"; fi

echo "== 9. service-specific rules (ports) are enforced by IPsec"
# node-a may open tcp/8080 on node-b, nothing else, one way.
serve() { in_node "$1" timeout 90 python3 -m http.server 8080 --bind "$(ovl "$1")" >/dev/null 2>&1 & }
tcp_ok() { # from to: an HTTP request from $1's overlay address to $2:8080
  in_node "$1" timeout 8 python3 -c 'import socket,sys
s=socket.create_connection((sys.argv[1],8080),timeout=6,source_address=(sys.argv[2],0))
s.sendall(b"GET / HTTP/1.0\r\n\r\n"); sys.exit(0 if s.recv(12).startswith(b"HTTP/") else 1)' "$(ovl "$2")" "$(ovl "$1")" 2>/dev/null
}
serve node-a; serve node-b; sleep 1
ctl acl --clear >/dev/null
ctl acl --src node-a --dst node-b --port tcp/8080 --rule-name "lab: a to b web only" >/dev/null
children() { in_node "$1" "$SW/sbin/swanctl" --uri "$VICI" --list-conns 2>/dev/null | awk -v c="$2:" '$1==c{p=1;next} p&&/^[a-z]/{exit} p' ; }
port_children() { local c; c=$(children node-a pqmesh-node-b); grep -q 'to-tcp:' <<<"$c" && grep -q 'deny:' <<<"$c"; }
if wait_for 20 port_children; then
  pass "node-a's connection to node-b now has a tcp/8080 CHILD_SA and a drop policy for the rest"
else fail "port children not loaded on node-a: $(children node-a pqmesh-node-b | tr -s ' \n' ' ')"; fi
if wait_for 15 tcp_ok node-a node-b; then pass "node-a -> node-b tcp/8080 works"; else
  fail "node-a -> node-b tcp/8080 blocked"
  # why (kernel and mixed data planes; not reproducible without kernel ESP)
  for n in node-a node-b; do
    echo "   --- $n SAs:"; in_node "$n" "$SW/sbin/swanctl" --uri "$VICI" --list-sas 2>&1 | sed 's/^/   /' | head -30
    echo "   --- $n XFRM policies for 100.96/12:"; in_node "$n" ip xfrm policy 2>&1 | grep -A3 "100.96" | sed 's/^/   /' | head -30
    echo "   --- $n listening on 8080:"; in_node "$n" ss -ltn 2>&1 | grep 8080 | sed 's/^/   /'
  done
fi
if ! ping_ok node-a node-b; then pass "node-a -> node-b ping (icmp) is dropped"; else fail "icmp passed a tcp/8080-only rule"; fi
if ! tcp_ok node-b node-a; then pass "node-b -> node-a tcp/8080 is dropped (the rule is one-way)"; else fail "reverse direction passed"; fi
# back to the lab's full mesh
ctl acl --clear >/dev/null
ctl acl --src '*' --dst '*' --rule-name "lab: full mesh" >/dev/null
if wait_for 20 ping_ok node-a node-b && wait_for 10 ping_ok node-b node-a; then pass "full mesh restored: ping works both ways"
else fail "full mesh not restored"; fi

echo "== 10. CA rollover without re-enrolling anyone"
all_yes() { local out; out=$(ctl ca-rollover --json) || return 1; jq -e "[.devices[] | .$1] | all" <<<"$out" >/dev/null; }
newca_hash() { sha384sum "$LAB/state/ca-next.pem" | cut -d' ' -f1; }
# jq -j: the PEM exactly as stored (it ends in a newline already)
ctl ca-rollover --start >/dev/null
if wait_for 30 all_yes trusts_new_ca; then pass "rollover started: every device holds the new CA as a second trusted CA"
else fail "devices did not pick up the new CA: $(ctl ca-rollover | tail -n +3 | tr -s ' \n' ' ')"; fi
cas() { in_node "$1" "$SW/sbin/swanctl" --uri "$VICI" --list-certs --type x509 --flag ca 2>/dev/null | grep -c 'subject:.*Root CA'; }
if [ "$(cas node-a)" -ge 2 ]; then pass "node-a's charon trusts both CAs"; else fail "node-a's charon has $(cas node-a) CA(s)"; fi
ctl ca-rollover --reissue >/dev/null
if wait_for 30 all_yes new_cert; then pass "every device received its certificate from the new CA (same key)"
else fail "devices did not pick up new certificates: $(ctl ca-rollover | tail -n +3 | tr -s ' \n' ' ')"; fi
if wait_for 15 ping_ok node-a node-b && wait_for 15 ping_ok node-b node-a; then pass "traffic flows mid-rollover (mixed CAs trusted)"; else fail "no traffic mid-rollover"; fi
want_ca=$(newca_hash)
ctl ca-rollover --finish >/dev/null
pinned() { [ "$(jq -j .ca_pem "$LAB/$1/netmap.json" | sha384sum | cut -d' ' -f1)" = "$want_ca" ]; }
if wait_for 30 pinned node-a && wait_for 30 pinned node-b; then pass "finish: node-a and node-b switched their pinned CA to the announced new CA"
else fail "nodes did not switch to the new CA"; fi
# the agents closed their IKE_SAs at the switch; new ones authenticate under the new CA
if wait_for 20 ping_ok node-b node-a; then pass "new IKE_SAs under the new CA only: traffic flows"; else fail "no traffic after the CA switch"; fi
n0=$(grep -c 'IKE_SA pqmesh-node-a\[[0-9]*\] established' "$LAB/node-b/charon.log")
in_node node-b "$SW/sbin/swanctl" --uri "$VICI" --rekey --ike pqmesh-node-a --reauth >/dev/null 2>&1
if wait_for 20 bash -c "[ \$(grep -c 'IKE_SA pqmesh-node-a\[[0-9]*\] established' '$LAB/node-b/charon.log') -gt $n0 ]" &&
   wait_for 15 ping_ok node-b node-a; then
  pass "full re-authentication under the new CA only succeeded; traffic flows"
else fail "re-authentication after the rollover failed"; fi

echo "== 11. subnet router: an HTTPS app with its own certificate on a LAN behind node-b"
# lan42 hangs off node-b and has NO route back to the overlay: replies only
# come back if node-b forwards and masquerades. It serves https://app.corp.test
# with a certificate from its own CA, and DNS for corp.test.
W=$LAB/lan42; rm -rf "$W"; mkdir -p "$W"
ip netns del lan42 2>/dev/null
ip netns add lan42
ip link add v-lan42 netns node-b type veth peer name eth0 netns lan42
ip -n node-b addr add 10.42.0.1/24 dev v-lan42; ip -n node-b link set v-lan42 up
ip -n lan42 link set lo up; ip -n lan42 addr add 10.42.0.10/24 dev eth0
ip -n lan42 addr add 10.42.0.53/24 dev eth0; ip -n lan42 link set eth0 up
o() { env -u OPENSSL_CONF -u OPENSSL_MODULES openssl "$@" >/dev/null 2>&1; }
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/ca.key" -out "$W/ca.pem" -days 2 -subj /CN=lan42-test-ca
o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/app.key" -out "$W/app.csr" -subj /CN=app.corp.test
printf 'subjectAltName=DNS:app.corp.test\nextendedKeyUsage=serverAuth\n' >"$W/ext"
o x509 -req -in "$W/app.csr" -CA "$W/ca.pem" -CAkey "$W/ca.key" -CAcreateserial -days 2 -extfile "$W/ext" -out "$W/app.pem"
ip netns exec lan42 timeout 240 python3 -I -c '
import http.server, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        b = b"internal app via pqmesh\n"
        s.send_response(200); s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
    def log_message(s, *a): pass
srv = http.server.HTTPServer(("10.42.0.10", 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True); srv.serve_forever()' "$W/app.pem" "$W/app.key" </dev/null >/dev/null 2>&1 &
ip netns exec lan42 timeout 240 python3 -I -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.42.0.53", 53))
while True:
    q, a = s.recvfrom(512)
    i, labels = 12, []
    while q[i]:
        labels.append(q[i+1:i+1+q[i]].decode()); i += 1 + q[i]
    question = q[12:i+5]
    if ".".join(labels).lower() == "app.corp.test" and q[i+1:i+3] == b"\x00\x01":
        s.sendto(q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00" + question +
                 b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton("10.42.0.10"), a)
    else:
        s.sendto(q[:2] + b"\x81\x83" + q[4:6] + b"\x00\x00\x00\x00\x00\x00" + question, a)' </dev/null >/dev/null 2>&1 &
sleep 1
# what any application does: no source address chosen, the route decides
resolve() { in_node "$1" timeout 6 python3 -I -c '
import socket, sys
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(x)]) + x.encode() for x in sys.argv[1].split(".")) + b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4); s.sendto(q, (sys.argv[2], 53))
r = s.recv(512); print(socket.inet_ntoa(r[-4:]) if r[3] & 15 == 0 and r[6:8] != b"\0\0" else "NXDOMAIN")' app.corp.test "$2" 2>/dev/null; }
https_ok() { in_node "$1" curl -s --noproxy "*" --max-time 6 --cacert "$W/ca.pem" --resolve "app.corp.test:443:$2" https://app.corp.test/ 2>/dev/null | grep -q 'internal app via pqmesh'; }
ctl acl --clear >/dev/null
ctl device --name node-b --route 10.42.0.0/24 >/dev/null
ctl acl --src node-a --dst 10.42.0.0/24 --rule-name "lab: node-a to the LAN behind node-b" >/dev/null
ctl dns --domain corp.test --server 10.42.0.53 >/dev/null
routes_child() { children node-a pqmesh-node-b | grep -q 'routes-to:'; }
if wait_for 25 routes_child; then pass "node-a's connection to node-b carries a routes-to CHILD_SA for 10.42.0.0/24 only"
else fail "no routes-to child on node-a: $(children node-a pqmesh-node-b | tr -s ' \n' ' ')"; fi
fwd() { in_node node-b iptables -S FORWARD 2>/dev/null | grep -c 'pqmesh-route'; }
if wait_for 15 bash -c "[ \$(nsenter -t $(pid_of node-b) -m -n -- iptables -t nat -S POSTROUTING 2>/dev/null | grep -c pqmesh-route) -ge 1 ]" &&
   [ "$(in_node node-b cat /proc/sys/net/ipv4/ip_forward)" = 1 ] && [ "$(fwd)" -ge 2 ]; then
  pass "node-b (the router) turned on forwarding and added its forward and masquerade rules"
else fail "router rules on node-b: forward=$(in_node node-b cat /proc/sys/net/ipv4/ip_forward) rules=$(fwd)"; fi
if wait_for 15 bash -c "jq -e '.dns[]? | select(.domain==\"corp.test\")' '$LAB/node-a/netmap.json' >/dev/null"; then
  pass "node-a's netmap carries split DNS for corp.test -> 10.42.0.53"
else fail "node-a did not get the corp.test DNS route"; fi
if ! jq -e '.dns[]?' "$LAB/control/netmap.json" >/dev/null 2>&1; then pass "the control node, which may not reach 10.42.0.53, gets no DNS route"
else fail "control got a DNS route it cannot use"; fi
ip=""
for _ in $(seq 15); do ip=$(resolve node-a 10.42.0.53); [ "$ip" = 10.42.0.10 ] && break; sleep 1; done
if [ "$ip" = 10.42.0.10 ]; then
  pass "node-a resolves app.corp.test via the LAN's DNS server through the tunnel: $ip"
else fail "DNS through the tunnel: got '$ip'"; fi
if wait_for 10 https_ok node-a 10.42.0.10; then
  pass "node-a opens https://app.corp.test: the app's own certificate verifies for its real name, no proxy, no port forward"
else fail "https://app.corp.test from node-a failed"; fi
if ! ping_ok node-a node-b; then pass "the rule grants the LAN, not node-b itself: node-a cannot reach node-b's overlay address"
else fail "node-a reached node-b's overlay address with only a network rule"; fi
if ! in_node control curl -s --noproxy "*" --max-time 4 --cacert "$W/ca.pem" --resolve app.corp.test:443:10.42.0.10 https://app.corp.test/ >/dev/null 2>&1; then
  pass "a device without a rule (the control node) cannot reach the LAN"
else fail "the control node reached the LAN without a rule"; fi
# withdraw the route: the rules go, and the LAN is out of reach again
ctl device --name node-b --route - >/dev/null
ctl dns --domain corp.test --remove >/dev/null
if wait_for 20 bash -c "[ \$(nsenter -t $(pid_of node-b) -m -n -- iptables -S FORWARD 2>/dev/null | grep -c pqmesh-route) = 0 ]" &&
   wait_for 10 bash -c "! nsenter -t $(pid_of node-a) -m -n -- curl -s --noproxy '*' --max-time 3 --cacert '$W/ca.pem' --resolve app.corp.test:443:10.42.0.10 https://app.corp.test/ >/dev/null 2>&1"; then
  pass "route withdrawn: node-b removed its forward/masquerade rules and node-a can no longer reach the LAN"
else fail "withdrawing the route left rules or access behind"; fi
ip netns pids lan42 2>/dev/null | xargs -r kill 2>/dev/null
ip -n node-b link del v-lan42 2>/dev/null; ip netns del lan42 2>/dev/null
ctl acl --clear >/dev/null
ctl acl --src '*' --dst '*' --rule-name "lab: full mesh" >/dev/null
if wait_for 20 ping_ok node-a node-b; then pass "full mesh restored"; else fail "full mesh not restored after scenario 11"; fi

echo "== 12. enrolment with a join token"
J=$LAB/joiner; rm -rf "$J" "$J"2 "$J"3
tok=$(ctl authkey --create --tag tag:lab-joined --expires 10m --endpoint "$(jq -r '.self.endpoints[0]' "$LAB/control/netmap.json" | cut -d: -f1):7444" 2>/dev/null)
joinas() { in_node node-a env PQMESH_OPENSSL="$PQMESH_OPENSSL" "$BIN/pqmeshd" join "$1" --name "$2" --dir "$3" 2>&1; }
out=$(joinas "$tok" joiner "$J")
if [ -f "$J/netmap.json" ] && ctl devices | grep -q '^joiner .*tag:lab-joined'; then
  pass "pqmeshd join enrolled 'joiner' with the token's device group: $(tail -n1 <<<"$out" | cut -c1-80)"
else fail "join with a fresh token: $out"; fi
if [ "$(jq -r '.peers | length' "$J/netmap.json")" = 1 ] && [ "$(jq -r '.peers[0].overlay_ip' "$J/netmap.json")" = "$(jq -r .control_overlay_ip "$J/netmap.json")" ]; then
  pass "the first netmap names only the control node (the rest comes through the tunnel)"
else fail "first netmap peers: $(jq -c '[.peers[].name]' "$J/netmap.json")"; fi
out=$(joinas "$tok" joiner2 "$J"2)
if [ ! -f "$J"2/netmap.json ] && grep -q 'refused' <<<"$out"; then pass "the single-use token is refused the second time"
else fail "single-use token reused: $out"; fi
tok3=$(ctl authkey --create --reusable --expires 10m --endpoint "$(jq -r '.self.endpoints[0]' "$LAB/control/netmap.json" | cut -d: -f1):7444" 2>/dev/null)
id3=$(ctl authkey --list --json | jq -r '.[-1].id')
# alter the CA fingerprint inside the token (bytes 40-87 of the payload)
bad=$(python3 -I -c 'import base64,sys
t=sys.argv[1]; b=bytearray(base64.urlsafe_b64decode(t[5:]+"=="*2)); b[40]^=1
print("pqj1."+base64.urlsafe_b64encode(bytes(b)).decode().rstrip("="))' "$tok3")
out=$(joinas "$bad" joiner3 "$J"3)
if [ ! -f "$J"3/netmap.json ] && grep -q 'not the one in the token' <<<"$out"; then
  pass "a token whose CA fingerprint was altered: the device refuses the answer (no planted CA)"
else fail "altered CA fingerprint accepted: $out"; fi
ctl remove --name joiner3 >/dev/null 2>&1
ctl authkey --revoke "$id3" >/dev/null
out=$(joinas "$tok3" joiner4 "$J"3)
if grep -q 'refused' <<<"$out"; then pass "a revoked token is refused"; else fail "revoked token: $out"; fi
ctl remove --name joiner >/dev/null 2>&1

echo "== 13. local API: status, disconnect and connect (what the tray apps use)"
pqd() { in_node node-a env PQMESH_OPENSSL="$PQMESH_OPENSSL" "$BIN/pqmeshd" "$@" 2>&1; }
st=$(pqd status --json)
if [ "$(jq -r .state <<<"$st")" = connected ] && [ "$(jq -r .control_up <<<"$st")" = true ]; then
  pass "pqmeshd status through the local API: connected, control tunnel up, $(jq -r '.peers | length' <<<"$st") peers"
else fail "local API status: $st"; fi
pqd disconnect >/dev/null
if [ "$(jq -r .state <<<"$(pqd status --json)")" = disconnected ] && [ -z "$(conns node-a)" ] && ! ping_ok node-a node-b &&
   [ -f "$LAB/node-a/disconnected" ]; then
  pass "disconnect: every pqmesh connection unloaded, no traffic, and the choice is remembered"
else fail "disconnect: conns='$(conns node-a)' state=$(jq -r .state <<<"$(pqd status --json)")"; fi
sleep 5
if [ -z "$(conns node-a)" ]; then pass "the heal loop leaves a disconnected device alone"; else fail "the agent reconnected by itself: $(conns node-a)"; fi
pqd connect >/dev/null
if wait_for 20 ping_ok node-a node-b && [ ! -f "$LAB/node-a/disconnected" ]; then pass "connect: tunnels and traffic are back"
else fail "connect did not restore traffic"; fi

echo; echo "Scenario summary"; printf '%s\n' "${RESULTS[@]}"
f=$(printf '%s\n' "${RESULTS[@]}" | grep -c '^FAIL'); echo "$((${#RESULTS[@]} - f)) passed, $f failed"
[ "$f" = 0 ]
