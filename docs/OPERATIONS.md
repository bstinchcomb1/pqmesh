# Operating pqmesh

## Day-to-day commands

| Task | Command |
|---|---|
| List nodes | `pqmesh-control nodes --state /var/lib/pqmesh-control` |
| Enrol a node | `pqmesh-control sign --csr X.csr --name X [--endpoint IP[:port]] [--tag tag:t] [--ike-port N]` |
| Remove a node | `pqmesh-control remove --name X` |
| Allow a pair of groups | `pqmesh-control acl --src group:netops --dst tag:opengear` (deny by default; `--clear` isolates everything) |
| Users and groups | `pqmesh-control user / group / device ...`, or the web UI (see below) |
| Inspect a node's view | `pqmesh-control netmap --node X` |
| Tunnel status on a node | `pqmeshd status --dir /etc/pqmesh` |
| Compliance on a node | `pqverify [--json out.json] [--fail-on-warn]` |
| Compliance of a capture | `pqverify --no-host --pcap span.pcap` |

Every change on the control node bumps the netmap version. Agents follow it with a
long-poll: each agent keeps one request open, and the control server answers within
about a second of a change. With no change it answers after `--interval` (default
10 min) with a ~300-byte "not modified". On a change the agent loads new peers, and it
terminates and unloads removed peers. Updates leave out the CA and node certificates
the agent already holds (about 20 KB of ML-DSA-87 PEM), so a typical update is a few
hundred bytes, gzip-compressed.

## Cellular (5G/LTE) backhaul

Console servers on cellular backhaul are a primary use case. The defaults are built
for it, but three settings matter. In Docker they are environment variables; with
systemd they go in `/etc/pqmesh/pqmeshd.env` and `install.sh --mtu`.

| Setting | Why |
|---|---|
| `PQMESH_MTU=1280` (`install.sh --mtu 1280`) | Cellular paths are often 1428-1450 bytes, and carrier NAT tends to drop IP fragments. At 1280 a full tunnel packet is ~1345 bytes. TCP in both directions is clamped through the advertised MSS. If many nodes are cellular, use 1280 mesh-wide, so large UDP/ICMP from wired peers fits too. |
| `PQMESH_KEEP_UP=tag:server` (`PQMESHD_ARGS="--keep-up tag:server"`) | Carrier-grade NAT lets nobody dial in. The appliance dials out to the peers that must reach it and keeps those tunnels up. It redials immediately after a dead-peer timeout or close, and retries through an outage. The tunnel to the control node is always kept up. |
| `PQMESH_DPD_DELAY` (`--dpd-delay`, default 30s) | Dead-peer detection probes a silent tunnel after this long. Each probe is a ~90-byte exchange, and probes are most of an idle tunnel's data use. A longer delay uses less data; a dead path is noticed later. |
| No `--endpoint` when enrolling, and no `PQMESH_AUTO_ENDPOINTS` | The modem's private address is useless to peers. Without an endpoint, peers wait for the appliance to dial them instead of trying an address they cannot reach. Peers accept the appliance from whatever address the carrier NAT gives it; its identity is proven by its certificate. |

What crosses the cellular link while idle, measured on the simulated 5G link
(`lab/opengear-sim.sh`, stage 8; numbers in `docs/evidence/5g-budget.txt`):

* NAT keepalive (20 s) and dead-peer detection (30 s) on each always-on tunnel.
* An ML-KEM-1024 rekey every hour and a full ML-DSA-87 re-authentication every 4 h.
* One long-poll per 10 min to the control node.
* Nothing from the agent's 2 s self-heal checks or from pqverify. Those are local only.

Outages: a dropped radio link needs no action. charon keeps retrying for about
2.5 minutes, with no gap longer than 20 s, so a tunnel resumes within ~20 s of the
link returning. If the outage outlived the carrier's NAT mapping, the appliance
notices the new mapping and moves its tunnels with MOBIKE (strongSwan patch 0003).
After longer outages, always-on tunnels redial until the link is back. In the
simulator, a 60 s outage with a NAT re-mapping recovers in under a minute, typically
about 20 s.

First contact: a tunnel that does not exist yet is built by the first packet. Over a
lossy radio link, the ~25-packet handshake sometimes loses a packet, and the first
retry comes after 2 s. Packets sent while the tunnel is being built are dropped, like
an unanswered first TCP SYN, so a new connection can take a few seconds. Tunnels you
keep up with `PQMESH_KEEP_UP` are ready before anyone needs them.

Networks that block UDP entirely (some hotel or corporate Wi-Fi) cannot carry pqmesh
today. strongSwan does not implement TCP encapsulation (RFC 9329). A TCP/443 relay
fallback is on the roadmap.

## Users, groups and access

Access is **deny by default**. Devices, and the users who own them, are isolated: a
device can reach only the control node until a rule allows a pair. A pair the rules do
not allow has **no IKE connection at all**, so it gets no SA and no route.

A rule can also name **services** with `--port` (repeatable): `tcp/22`, `udp/161`,
`tcp/8000-8100`, `tcp` (every TCP port) or `icmp`. Such a rule is one-way: `--src` may
open those services on `--dst`, replies flow back, and nothing else passes. Each service
gets its own CHILD_SA whose IPsec traffic selectors carry the ports, so both IPsec
stacks enforce it (outbound policies, and inbound checks of every decrypted packet), and
a drop policy covers the rest of the pair. A rule without `--port` between the same pair
allows everything and wins.

```bash
# the jump hosts may SSH and HTTPS into the console servers, and ping them; nothing else
pqmesh-control acl --src tag:jump --dst tag:opengear --port tcp/22 --port tcp/443 --port icmp
```

When a rule changes, agents close the CHILD_SAs it affects at once, so a narrowed rule
takes effect within seconds rather than at the next re-authentication.

| Concept | Selector | Example |
|---|---|---|
| Everything | `*` | `* <-> *` is a full mesh |
| A device | its name | `og-site42` |
| A device group | `tag:<name>` | `tag:opengear-east`, set on devices |
| A user's devices | `user:<name>` | `user:alice` |
| A user group | `group:<name>` | `group:netops`: every device its members own |

Rules work in both directions. Every device can always reach the control node, because
that is the control channel. Changes reach every device within about a second.

### Command line (on the control node)

```bash
pqmesh-control group  --name group:netops --description "network operations"
pqmesh-control user   --name alice --email alice@example.com --group group:netops
pqmesh-control device --name alice-laptop --owner alice          # who owns it
pqmesh-control device --name og-site42 --tag tag:opengear --tag tag:east
pqmesh-control acl    --src group:netops --dst tag:opengear --rule-name "netops to consoles"
pqmesh-control acl    --src tag:server --dst tag:server --rule-name "servers"
pqmesh-control acl    --list                 # numbered rules
pqmesh-control acl    --remove-rule 2
pqmesh-control access --node alice-laptop    # what a device can reach
pqmesh-control user   --list ; pqmesh-control group --list
```

`--state` defaults to `/var/lib/pqmesh-control`. In Docker, run the same commands with
`docker exec <container> pqmesh-control ...`. Every command has `--help`
(`pqmesh-control help user`), and `man pqmesh-control` has them all.

### Assigning users to groups from scripts

Group membership can be changed one user or one group at a time, or in bulk:

```bash
# one at a time (creates the user if needed)
pqmesh-control user  --name carol --add-group group:netops --remove-group group:interns
pqmesh-control group --name group:netops --add-user dave --add-user erin --remove-user bob

# what is in a group, as JSON
pqmesh-control group --name group:netops --show --json

# in bulk: export, change, import (atomic: all or nothing)
pqmesh-control export > directory.json
jq '(.users[] | select(.name=="carol").groups) += ["group:oncall"]' directory.json \
  | pqmesh-control import --file - --dry-run      # validate first
pqmesh-control import --file directory.json
# keep pqmesh in step with an HR or LDAP export: users and groups not in the file go
pqmesh-control import --file from-ldap.json --prune-users --prune-groups
```

The import format is the export format: `groups`, `users` (name, email, groups),
`devices` (owner, tags) and `rules`. An import changes nothing unless every entry is
valid. Rules are added unless `--replace-rules` is given.

From another machine, use the admin API through the mesh, from a device owned by a member
of `group:admins` (an automation host, say), or through `127.0.0.1:8081` on the control
host:

```bash
API=http://100.96.0.1:8080/admin/api
curl -s $API/state | jq '.groups'
curl -s -X POST -H 'X-Pqmesh-Admin: 1' -H 'Content-Type: application/json' \
     -d '{"add":["dave"],"remove":["bob"]}' $API/groups/group:netops/members
curl -s $API/export > directory.json
curl -s -X POST -H 'X-Pqmesh-Admin: 1' --data-binary @directory.json "$API/import?replace_rules=1"
curl -s "$API/audit?tail=20"
```

All endpoints are listed in `man pqmesh-control` (ADMIN API). With SSO on, the API inside
the mesh needs a signed-in browser session; scripts should use the CLI or the loopback
listener on the control host.

### Web UI

`pqmesh-control serve` also serves a small admin UI with users, user groups, device
groups, devices, rules, and a who-can-reach-what grid:

* **Inside the mesh:** `http://<control overlay IP>:8080/admin/`, from a device owned
  by a member of `group:admins`. There are no passwords: the request arrives through
  the device's CNSA 2.0 tunnel, so its source address is its certificate identity.
  With single sign-on, administrators sign in at your SAML or OIDC identity provider
  instead (Shibboleth, Keycloak, Entra ID...): see [SSO.md](SSO.md).
* **On the control host:** `http://127.0.0.1:8081/admin/` (`--admin-listen`; loopback
  only). Use it, or the CLI, to make the first admin:

  ```bash
  pqmesh-control user   --name alice --group group:admins
  pqmesh-control device --name alice-laptop --owner alice
  ```

* **Turning it off:** set `PQMESH_WEB_UI=off` (Docker environment, or
  `/etc/pqmesh/control.env` for systemd), or `serve --web-ui=false`. The admin API goes
  away with the UI; the CLI keeps working.

Changes need an `X-Pqmesh-Admin` header, which a browser cannot add to a cross-site
request without a CORS preflight this server never grants (CSRF protection). Every
change, from the UI, the API or the CLI, and every SSO sign-in, is appended to
`/var/lib/pqmesh-control/audit.log` (`pqmesh-control audit`).

## Removing a node

`pqmesh-control remove --name X` deletes the node from every netmap and **revokes every
unexpired certificate it was issued** (renewals keep the key, so older certificates
would otherwise still authenticate it). Within about a second (when their long-polls
return), peers terminate their SAs with X, unload its connection, and load the new
certificate revocation list (CRL) into charon, whose revocation plugin then refuses X's
certificates during IKE_AUTH.

The CRL is signed with the CA key (ML-DSA-87, in the FIPS provider), travels in every
netmap (left out, like the CA, when the agent already holds it), and is re-issued by
`serve` every 7 days (valid 30). An expired certificate drops off the CRL. Revocation
checking is "relaxed": a revoked certificate always fails, but a device that has been
offline long enough for its CRL to expire can still reconnect and fetch a new one.

```bash
pqmesh-control revoked                       # revoked certificates, CRL number
pqmesh-control revoke --serial 7A3F... --reason keyCompromise   # one older certificate
```

`revoke` is for a single older certificate (for example a backup of a device's files
that leaked from before a renewal). To cut a device off, use `remove`; if its key was
compromised, enrol it again with a new key.

## Certificate renewal

Node certificates last 397 days. `pqmesh-control serve` checks twice a day and
re-issues any certificate that expires within 30 days (`--renew-before`, 0 disables
it). It reuses the node's existing key. The node's agent receives the new certificate
within seconds, checks that it is for the key the node holds, and uses it from the
next re-authentication (at most 4 h). Nothing has to be done on the node. pqverify
warns about any certificate within 14 days of expiry, and fails an expired one.

```bash
pqmesh-control renew --name X          # re-issue now (for example after changing the org)
pqmesh-control renew --due 60d         # everything expiring within 60 days
```

The root CA lasts 10 years. Rolling it over means re-enrolling every node (roadmap M3).

## Protecting the CA key

`/var/lib/pqmesh-control/ca.key` is the root of trust. It is ML-DSA-87, mode 0600, and
the directory is 0700.

* **Encrypt it at rest**, so a backup or a stolen disk is useless without the
  passphrase. The key is re-written as PKCS#8 (AES-256-CBC, PBKDF2-HMAC-SHA-512, 600 000
  iterations) in the FIPS provider:

  ```bash
  head -c 32 /dev/urandom | base64 > /root/ca-pass.txt     # keep a copy offline
  pqmesh-control ca-key --encrypt --pass-file /root/ca-pass.txt
  export PQMESH_CA_PASS_FILE=/root/ca-pass.txt              # for sign, renew, remove, revoke
  ```

  For the systemd service, store the passphrase as an encrypted credential (bound to
  the host's TPM where there is one) rather than a plain file:

  ```bash
  systemd-creds encrypt --name=ca-pass /root/ca-pass.txt /etc/pqmesh/ca-pass.cred
  systemctl edit pqmesh-control      # add:
  #   [Service]
  #   LoadCredentialEncrypted=ca-pass:/etc/pqmesh/ca-pass.cred
  #   Environment=PQMESH_CA_PASS_FILE=%d/ca-pass
  ```

  `pqmesh-control ca-key` shows whether the key is encrypted; `--decrypt` undoes it.
* Back up the whole state directory, encrypted, after every `init`, `sign`, `acl` and
  `remove`.
* The CA key signs certificates (`sign`, `renew`) and CRLs (`remove`, `revoke`, and
  `serve` weekly). A more conservative setup signs on an offline machine and copies
  `state.json`, `crl.pem` and `issued/` back; then run `serve --renew-before 0` and
  re-issue the CRL offline at least every 30 days.
* HSM-backed signing (PKCS#11, ML-DSA-capable HSMs) is roadmap item M3.

## Replacing the CA (rollover)

The root CA is valid for 10 years. To replace it (it is ageing, or its key may have been
exposed) without enrolling every device again:

```bash
pqmesh-control ca-rollover --start     # new ML-DSA-87 CA, trusted alongside the old one
pqmesh-control ca-rollover             # wait: every device "TRUSTS NEW CA yes"
pqmesh-control ca-rollover --reissue   # every certificate re-issued under the new CA
pqmesh-control ca-rollover             # wait: every device "HAS CURRENT CERT yes"
pqmesh-control ca-rollover --finish    # the new CA becomes the only one
```

The control server learns what each device holds from the fingerprints in its
long-polls (`seen.json`), so the status is current within one poll. Agents accept a
change of their pinned CA only to the CA announced at `--start`, received over the tunnel
to the control node. At `--finish` they close their IKE_SAs once so the next ones
authenticate under the new CA (a few seconds of re-establishment). `--finish` refuses
while a device lacks its new certificate, since it could then no longer authenticate;
`--force` overrides, and such devices must be enrolled again. The old CA key and
certificate move to `retired/`: delete the key when you are sure.

If the old CA key was compromised, an attacker could still issue certificates the mesh
trusts until `--finish`: run the three steps back to back, and remove (revoke) devices
you suspect.

## Monitoring

* `pqmesh-verify.timer` runs `pqverify` every 15 minutes and writes
  `/var/lib/pqmesh-verify/last.json`. Alert when `pqverify` exits non-zero, or ship the
  JSON to your SIEM.
* The container image's HEALTHCHECK is `pqverify`, so a non-compliant container shows
  as *unhealthy*.
* `pqmeshd --log-json` produces structured logs. Warnings worth alerting on:
  * `anti-spoof rule was missing`: something keeps flushing the firewall.
  * `charon is missing connections`: someone ran `swanctl --load-conns`, or charon
    restarted.
  * `fetch netmap` failures that last longer than a few minutes.

## Upgrades

1. Read `CHANGELOG.md`, and watch for pin bumps in `third_party/versions.env`.
2. Upgrade nodes first, then the control node. The netmap format is
   backward-compatible within a minor version.
3. Install the new tarball or pull the new image, restart `pqmesh-charon` and
   `pqmeshd`, then run `pqverify`.
4. Tunnels re-establish on demand. IKE SAs reauthenticate every 4 h regardless.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `NO_PROPOSAL_CHOSEN` / `no IKE config found` in the charon log | The peer doesn't have this node in its netmap yet (it should arrive within seconds; check the agent log), or the ports disagree. Check `--ike-port` on enrolment. |
| `AUTHENTICATION_FAILED` | Certificate subject or CA mismatch, an expired certificate, or the peer is not using ML-DSA-87 |
| `pqverify`: `plaintext-bypass` FAIL | The anti-spoof rule is gone and the agent isn't running (it reinstalls it within 2 s) |
| `pqverify`: `overlay-fail-closed` FAIL | The agent isn't running, or something deleted the `unreachable` overlay route |
| `pqverify`: `fips-provider` WARN | The FIPS provider version doesn't match the validated build. Rebuild from `versions.env`. |
| Throughput lower than expected | See [PERFORMANCE.md](PERFORMANCE.md) |
| Opengear: IKE never answers | The appliance's own IPsec holds 500/4500. Use `PQMESH_IKE_PORT=4510`, `PQMESH_NATT_PORT=4511` and `--ike-port 4511` |
