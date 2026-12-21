#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# pqmesh container entrypoint.
#
#   node      (default) run charon + the pqmeshd agent
#   control   run charon + agent + the control API (initialises on first start)
#   keygen    generate this node's ML-DSA-87 key and print the CSR
#   verify    run pqverify (extra args are passed through)
#   health    readiness: charon, agent and the last pqverify audit (Docker
#             HEALTHCHECK, Kubernetes readinessProbe)
#   live      liveness: charon and the agent only (Kubernetes livenessProbe)
#   version   print component versions
#   shell     debugging shell
#
# Environment:
#   PQMESH_NAME          node name (keygen; control: control node name)
#   PQMESH_DATAPLANE     libipsec (default: userspace ESP over /dev/net/tun with
#                        crypto in the FIPS provider) | kernel (host kernel XFRM;
#                        the host kernel's crypto is then part of the boundary)
#   PQMESH_IKE_PORT / PQMESH_NATT_PORT   default 500/4500. On an Opengear
#                        appliance whose built-in IPsec is enabled use e.g.
#                        4510/4511 and enrol the node with --ike-port 4511
#   PQMESH_OVERLAY       overlay CIDR (default 100.96.0.0/12)
#   PQMESH_ANTISPOOF     auto (default) | off
#   PQMESH_AUTO_ENDPOINTS  1 = report local addresses to the control server
#   PQMESH_ENDPOINTS     comma-separated endpoints to report (overrides auto)
#   PQMESH_INTERVAL      long-poll period (default 10m). The control server
#                        answers as soon as anything changes; an idle node
#                        sends one ~300-byte request per period
#   PQMESH_KEEP_UP       comma-separated peers to dial out to and keep up
#                        (node name, tag:<t>, *). The control node is always
#                        kept up. Needed behind carrier-grade NAT (5G/LTE)
#   PQMESH_MTU           overlay MTU (default 1400; 1280 for cellular backhaul)
#   PQMESH_DPD_DELAY     dead-peer detection delay (default 30s); longer means
#                        less idle data on a metered link, slower detection
#   PQMESH_AUDIT_INTERVAL  full pqverify audit period (default 15m); the Docker
#                        health check only reads the last result and checks
#                        that charon and the agent are alive
#   PQMESH_ROUTING_TABLE routing table for peer routes (default 220; 0 = main
#                        table, for kernels/emulators without FIB rule support)
#   PQMESH_JOIN_TOKEN    node: enrol on first start with a join token
#                        (pqmesh-control authkey --create), instead of the
#                        CSR/bundle exchange; needs PQMESH_NAME
#   PQMESH_JOIN_LISTEN   control: join listener address (default :7444; off)
#   PQMESH_CONTROL_PORT  TCP port of the control API on the control node's
#                        overlay address (default 8080). Control: where it
#                        listens (recorded in every netmap, so devices follow);
#                        node: fallback for bundles that do not name a port
#   control only: PQMESH_CONTROL_ENDPOINT (public IP[:port]; applied on every
#                 start, so a new load-balancer address is picked up), PQMESH_ORG,
#                 PQMESH_WEB_UI=off to disable the admin web UI (CLI still works:
#                 docker exec <ctr> pqmesh-control user|group|device|acl ...),
#                 PQMESH_ADMIN_PASSWORD or PQMESH_ADMIN_PASSWORD_FILE (local
#                 admin account; at least 12 characters), PQMESH_ADMIN_USER
#                 (default admin), PQMESH_ADMIN_LISTEN (default 127.0.0.1:8081;
#                 another address needs the password)
#   Full reference: docs/CONFIGURATION.md
set -euo pipefail

RUN=/run/pqmesh
SW=/opt/pqmesh/strongswan
OSSL=${PQMESH_OPENSSL:-/opt/pqmesh/openssl}
OVERLAY=${PQMESH_OVERLAY:-100.96.0.0/12}
VICI=unix://$RUN/charon.vici
CONTROL_STATE=/var/lib/pqmesh-control
DATA=/var/lib/pqmesh
mode=${1:-node}; shift || true

log() { echo "pqmesh-entrypoint: $*" >&2; }

fips_install() {
  # Run the module's self-tests and write its config on *this* host, as the
  # security policy requires, instead of trusting a file from the build host.
  OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" fipsinstall -module "$OSSL/lib/ossl-modules/fips.so" \
      -out "$OSSL/ssl/fipsmodule.cnf" -self_test_onload >/dev/null 2>&1 \
    || { log "FIPS provider self-test FAILED; refusing to start"; exit 1; }
}

render_conf() {
  local kernel
  MTU=${PQMESH_MTU:-1400}
  [[ "$MTU" =~ ^[0-9]+$ ]] && [ "$MTU" -ge 1280 ] && [ "$MTU" -le 1440 ] \
    || { log "PQMESH_MTU must be 1280-1440"; exit 1; }
  case "${PQMESH_DATAPLANE:-libipsec}" in
    libipsec)
      [ -c /dev/net/tun ] || { log "/dev/net/tun missing: run with --device /dev/net/tun"; exit 1; }
      kernel="kernel-libipsec kernel-netlink" ;;
    kernel) kernel="kernel-netlink" ;;
    *) log "PQMESH_DATAPLANE must be libipsec or kernel"; exit 1 ;;
  esac
  mkdir -p "$RUN"
  sed -e "s|@KERNEL@|$kernel|" -e "s|@PORT@|${PQMESH_IKE_PORT:-500}|" \
      -e "s|@PORT_NATT@|${PQMESH_NATT_PORT:-4500}|" -e "s|@RUNDIR@|$RUN|" \
      -e "s|@RTABLE@|${PQMESH_ROUTING_TABLE:-220}|" \
      -e "s|@MTU@|$MTU|" -e "s|@MSS@|$((MTU - 40))|" \
      /opt/pqmesh/strongswan.conf.in >"$RUN/strongswan.conf"
}

start_charon() {
  STRONGSWAN_CONF=$RUN/strongswan.conf "$SW/libexec/ipsec/charon" &
  CHARON=$!
  for _ in $(seq 300); do
    [ -S "$RUN/charon.vici" ] && return 0
    kill -0 "$CHARON" 2>/dev/null || { log "charon exited during startup"; exit 1; }
    sleep 0.1
  done
  log "charon did not open its VICI socket"; exit 1
}

control_port() {
  [ -z "${PQMESH_CONTROL_PORT:-}" ] && return 0
  [[ "$PQMESH_CONTROL_PORT" =~ ^[0-9]+$ ]] && [ "$PQMESH_CONTROL_PORT" -ge 1 ] && [ "$PQMESH_CONTROL_PORT" -le 65535 ] \
    || { log "PQMESH_CONTROL_PORT must be 1-65535"; exit 1; }
}

agent_args() {
  AGENT_ARGS=(--dir "$1" --vici "$VICI" --interval "${PQMESH_INTERVAL:-10m}"
              --antispoof "${PQMESH_ANTISPOOF:-auto}" --dpd-delay "${PQMESH_DPD_DELAY:-30s}")
  [ -n "${PQMESH_CONTROL_PORT:-}" ] && AGENT_ARGS+=(--control-port "$PQMESH_CONTROL_PORT")
  # testing only (lab/soak.sh): faster key rotation
  [ -n "${PQMESH_REAUTH_TIME:-}" ] && AGENT_ARGS+=(--reauth-time "$PQMESH_REAUTH_TIME")
  [ -n "${PQMESH_REKEY_TIME:-}" ] && AGENT_ARGS+=(--rekey-time "$PQMESH_REKEY_TIME")
  if [ -n "${PQMESH_KEEP_UP:-}" ]; then
    IFS=, read -r -a keep <<<"$PQMESH_KEEP_UP"
    for k in "${keep[@]}"; do AGENT_ARGS+=(--keep-up "$k"); done
  fi
  [ "${PQMESH_AUTO_ENDPOINTS:-0}" = 1 ] && AGENT_ARGS+=(--auto-endpoints)
  if [ -n "${PQMESH_ENDPOINTS:-}" ]; then
    IFS=, read -r -a eps <<<"$PQMESH_ENDPOINTS"
    for e in "${eps[@]}"; do AGENT_ARGS+=(--endpoint "$e"); done
  fi
}

need_enrolment() {
  if [ ! -f "$DATA/netmap.json" ] && [ -n "${PQMESH_JOIN_TOKEN:-}" ]; then
    fips_install
    pqmeshd join --dir "$DATA" --name "${PQMESH_NAME:?set PQMESH_NAME}" || { log "join failed"; exit 3; }
    return 0
  fi
  if [ ! -f "$DATA/node.key" ]; then
    fips_install
    pqmeshd keygen --dir "$DATA" --name "${PQMESH_NAME:?set PQMESH_NAME}"
    log "send the CSR below to the control admin (pqmesh-control sign ...),"
    log "then place the issued bundle in the volume as $DATA/netmap.json"
    cat "$DATA/node.csr"; exit 3
  fi
  [ -f "$DATA/netmap.json" ] || { log "awaiting enrolment: $DATA/netmap.json missing"; exit 3; }
}

init_control() {
  if [ ! -f "$CONTROL_STATE/state.json" ]; then
    local args=(--state "$CONTROL_STATE" --name "${PQMESH_NAME:-control}" --cidr "$OVERLAY" --org "${PQMESH_ORG:-pqmesh}")
    [ -n "${PQMESH_CONTROL_ENDPOINT:-}" ] && args+=(--endpoint "$PQMESH_CONTROL_ENDPOINT")
    [ -n "${PQMESH_CONTROL_PORT:-}" ] && args+=(--control-port "$PQMESH_CONTROL_PORT")
    [ -n "${PQMESH_NATT_PORT:-}" ] && [ "${PQMESH_NATT_PORT}" != 4500 ] && args+=(--ike-port "$PQMESH_NATT_PORT")
    pqmesh-control init "${args[@]}"
  elif [ -n "${PQMESH_CONTROL_ENDPOINT:-}" ]; then
    # follow a changed address (e.g. a new load-balancer IP); no-op if unchanged
    pqmesh-control device --state "$CONTROL_STATE" --name "${PQMESH_NAME:-control}" \
        --endpoint "$PQMESH_CONTROL_ENDPOINT" >/dev/null \
      || log "could not set the control endpoint to $PQMESH_CONTROL_ENDPOINT"
  fi
}

# The local admin password: keep it out of the environment of every other
# process (charon, the agent, the openssl CLI); only serve reads the file.
admin_password() {
  local pw
  if [ -n "${PQMESH_ADMIN_PASSWORD:-}" ]; then
    mkdir -p "$RUN"
    ( umask 077; printf '%s' "$PQMESH_ADMIN_PASSWORD" > "$RUN/admin-password" )
    unset PQMESH_ADMIN_PASSWORD
    export PQMESH_ADMIN_PASSWORD_FILE=$RUN/admin-password
  fi
  if [ -n "${PQMESH_ADMIN_PASSWORD_FILE:-}" ]; then
    [ -r "$PQMESH_ADMIN_PASSWORD_FILE" ] || { log "PQMESH_ADMIN_PASSWORD_FILE $PQMESH_ADMIN_PASSWORD_FILE is not readable"; exit 1; }
    pw=$(cat "$PQMESH_ADMIN_PASSWORD_FILE")
    [ "${#pw}" -ge 12 ] || { log "the admin password must be at least 12 characters"; exit 1; }
  else
    case "${PQMESH_ADMIN_LISTEN:-127.0.0.1:8081}" in
      127.*|"[::1]:"*|off|"") ;;
      *) log "PQMESH_ADMIN_LISTEN=$PQMESH_ADMIN_LISTEN is not loopback: set PQMESH_ADMIN_PASSWORD or PQMESH_ADMIN_PASSWORD_FILE"; exit 1 ;;
    esac
  fi
}

# Full compliance audit on a slow timer. It is local only (no network
# traffic) but runs the FIPS self-tests, which cost CPU on small appliances,
# so the frequent Docker health check reads this result instead.
AUDIT=$RUN/pqverify.json
audit_loop() {
  sleep 60  # let tunnels come up first
  while :; do
    pqverify --vici "$VICI" --overlay "$OVERLAY" --json "$AUDIT.tmp" >/dev/null 2>&1
    [ -s "$AUDIT.tmp" ] && mv -f "$AUDIT.tmp" "$AUDIT"
    sleep "${PQMESH_AUDIT_INTERVAL:-15m}"
  done
}

# Cheap liveness check for HEALTHCHECK: charon answers on VICI, the agent is
# running, and the last full audit (if any yet) did not find a violation.
health() {
  "$SW/sbin/swanctl" --uri "$VICI" --stats >/dev/null 2>&1 || { echo "charon not answering"; exit 1; }
  grep -qx pqmeshd /proc/[0-9]*/comm 2>/dev/null || { echo "agent not running"; exit 1; }
  if [ -f "$AUDIT" ] && ! grep -q '"compliant": *true' "$AUDIT"; then
    echo "last pqverify audit: NOT COMPLIANT (pqmesh-entrypoint verify for details)"; exit 1
  fi
  echo ok
}

live() {
  "$SW/sbin/swanctl" --uri "$VICI" --stats >/dev/null 2>&1 || { echo "charon not answering"; exit 1; }
  grep -qx pqmeshd /proc/[0-9]*/comm 2>/dev/null || { echo "agent not running"; exit 1; }
  echo ok
}

supervise() {
  trap 'kill "${PIDS[@]}" 2>/dev/null; wait' TERM INT
  set +e
  wait -n "${PIDS[@]}"; rc=$?
  log "a component exited (rc=$rc); stopping the container"
  kill "${PIDS[@]}" 2>/dev/null; wait
  exit "$rc"
}

case "$mode" in
  keygen)
    fips_install
    pqmeshd keygen --dir "$DATA" --name "${PQMESH_NAME:?set PQMESH_NAME}"
    cat "$DATA/node.csr" ;;
  verify)
    exec pqverify --vici "$VICI" --overlay "$OVERLAY" "$@" ;;
  health)
    health ;;
  live)
    live ;;
  version)
    pqmeshd version; pqmesh-control version; pqverify --version
    # the FIPS module's config exists only after fipsinstall (at start)
    OPENSSL_CONF=/dev/null "$OSSL/bin/openssl" version; "$SW/sbin/swanctl" --version 2>/dev/null || true ;;
  shell)
    exec bash ;;
  node)
    control_port; need_enrolment; fips_install; render_conf; start_charon
    agent_args "$DATA"
    pqmeshd up "${AGENT_ARGS[@]}" & AGENT=$!
    audit_loop & AUDITOR=$!
    PIDS=("$CHARON" "$AGENT" "$AUDITOR"); supervise ;;
  control)
    control_port; admin_password; fips_install; init_control; render_conf; start_charon
    agent_args "$CONTROL_STATE/self"
    pqmeshd up "${AGENT_ARGS[@]}" & AGENT=$!
    # The API binds to the overlay address, which the agent assigns: retry.
    serve_args=(--state "$CONTROL_STATE")
    [ -n "${PQMESH_CONTROL_PORT:-}" ] && serve_args+=(--port "$PQMESH_CONTROL_PORT")
    ( until pqmesh-control serve "${serve_args[@]}"; do sleep 2; done ) & API=$!
    audit_loop & AUDITOR=$!
    PIDS=("$CHARON" "$AGENT" "$API" "$AUDITOR"); supervise ;;
  *)
    exec "$mode" "$@" ;;
esac
