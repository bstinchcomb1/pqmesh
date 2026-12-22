# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [0.1.2] - 2026-12-22

Hole punching (experimental, opt-in), a fix for service-specific rules on Linux with
kernel IPsec, one IKE_SA per pair when both sides dial at once, and release images built
in minutes. Upgrade by installing over 0.1.1; the
known limitations of 0.1.0 still apply, except that devices behind NAT can now reach
each other with hole punching turned on.

### Added
- Hole punching (experimental, opt-in: `PQMESH_MEDIATION=1` or `--mediation` on the
  control node and the devices): two devices that are both behind NAT (most laptops,
  home and office networks) connect directly. Each keeps a mediation IKE_SA with the control node,
  which relays their addresses when one wants the other; the tunnel then runs directly
  between them, and the control node never carries their traffic. It uses strongSwan's
  IKEv2 Mediation Extension, which pqmesh patches to work with ML-KEM-1024 (its
  IKE_INTERMEDIATE exchange), to use SHA-384 for the connectivity checks, to keep a
  device's mediation IKE_SA from replacing its own tunnel with the control node, and to
  answer a relayed request only from a peer the rules allow (nobody else learns a
  device's addresses). A pair with a public side is still dialled directly. It is off by
  default until it has run on Windows and macOS as well as in the Linux labs. Still
  unreachable to each other: two
  devices whose NATs both change the port for every destination (no relay yet).
  `lab/nat.sh` tests it in CI.

- Release downloads can be checked two more ways (INSTALL.md, Verifying downloads):
  GitHub build provenance for every file (`gh attestation verify`), and an ML-DSA-87
  signature on `SHA384SUMS` (`SHA384SUMS.sig`, made through the FIPS provider; the
  public key is `release/signing-key.pub`) once the project's signing key is set up
  (RELEASING.md).

### Changed
- Release container images are built from the cross-compiled release tarballs
  (Dockerfile `TOOLCHAIN=prebuilt`): minutes, where building OpenSSL and strongSwan for
  arm64 and arm/v7 under emulation took 3 to 4.5 hours. The image no longer contains a
  FIPS module configuration from the build machine; the entrypoint already wrote it at
  every start, after running the provider's self-tests.

### Fixed
- Linux with kernel IPsec: a peer reached only through service-specific rules (`acl
  --port`) could not be reached at all. strongSwan installs no route for a policy that
  names a port, so connections met the overlay's unreachable route before the IPsec
  policy. The agent now routes such peers itself; anything the rules do not allow still
  meets the pair's drop policy. (libipsec, macOS and Windows were not affected.)
- Hole punching: a rule change or a new device no longer drops every device's
  registration with the mediation server. strongSwan closed the IKE_SAs of a
  connection without CHILD_SAs, such as a mediation connection, whenever its
  unchanged configuration was loaded again, and pqmesh reloads connections whenever the
  netmap changes (strongSwan patch 0010).
- Hole punching: a peer that once refused, or was offline, could not be reached again
  until charon restarted; later attempts waited forever behind the first one. They now
  give up after 20 seconds and the next attempt starts afresh (strongSwan patch 0011).
- Two devices that dial each other at the same moment no longer keep two IKE_SAs. When
  strongSwan's uniqueness check misses crossed IKE_AUTH exchanges, the device with the
  larger name closes the IKE_SA it started, after 20 seconds, so both sides keep the
  same one. This affects any pair, with hole punching or without; Windows, which
  dials its tunnels instead of using trap policies, met it most.
- CI: lab and scenario failures no longer pass unnoticed behind `| tee`
  (`shell: bash`, with `pipefail`). That is how the kernel IPsec bug above showed up.

## [0.1.1] - 2026-12-17

Windows hardening and a newer Go. Upgrade by installing over 0.1.0: the Windows installer,
`.deb` and `.rpm` keep this device's key and enrolment.

The known limitations of 0.1.0 still apply: no relay (one side of a tunnel must be
reachable), an unsigned Windows installer, and no independent security audit yet.

### Security
- Windows: the PC no longer forwards IP packets between its networks while pqmesh runs.
  strongSwan turned on forwarding for the whole PC (`EnableRouter`) whenever it added a
  route; a new strongSwan option (`kernel-iph.enable_router`, patch 0005) turns that off,
  and pqmeshd sets weak host receive on the connected interfaces instead, which is all the
  tunnel needs. `pqverify` warns about any interface that still forwards.

### Fixed
- Windows: `pqmeshd` and `pqverify` work in any new terminal: the installer adds
  `C:\pqmesh\bin` to the system PATH (and the uninstaller removes it), leaving
  `%SystemRoot%`-style entries untouched.

### Changed
- Built with Go 1.27 (CI, release and the Docker image): Go 1.24 no longer gets security
  fixes, and the vulnerability scan (govulncheck) now needs Go 1.26 or newer. The code
  still builds with Go 1.24.
- GitHub Actions updated (setup-go v7, cache v6, docker build-push v7, metadata v6,
  login v4).
- The container image built from `main` is amd64 only (minutes, not 3 to 4.5 hours under
  emulation); release images stay amd64, arm64 and arm/v7, and a weekly CI run builds all
  three so an ARM-only breakage shows up before a release.

## [0.1.0] - 2026-12-16

First release: Linux (`.deb`, `.rpm` and tarballs for amd64, arm64 and armv7), Windows
10/11 (x64 installer), and the control server as a Docker image or on Kubernetes. The
macOS client is in the source tree and passes CI, but has no download in this release.

### Known limitations
- One side of every tunnel must be reachable: there is no relay yet, so two devices that
  are both behind NAT can't reach each other (each can always reach the control node).
- The Windows installer and programs are not code-signed: SmartScreen asks once ("More
  info", then "Run anyway"). Windows tunnels re-authenticate every 35-45 minutes instead
  of rekeying, because WFP refuses a second SA for the same tunnel.
- No independent security audit yet; the FIPS 140-3 caveats in docs/COMPLIANCE.md need
  review by your lab.

### Added
- Kubernetes deployment of the control server (`deploy/kubernetes/`, docs/KUBERNETES.md):
  single-replica StatefulSet with a persistent volume, a LoadBalancer Service for IKE, NAT-T
  and joins, readiness tied to the pqverify audit (fail closed), separate liveness.
- Local admin account for the admin listener: `PQMESH_ADMIN_PASSWORD` or
  `PQMESH_ADMIN_PASSWORD_FILE` (and `PQMESH_ADMIN_USER`, `PQMESH_ADMIN_LISTEN`, matching
  `serve` flags). With it set, the listener may bind beyond loopback; sessions are
  HttpOnly/SameSite=Strict cookies, sign-ins are rate-limited and audited, and the password
  never reaches a child process's environment.
- `pqmesh-control device --endpoint`; the image re-applies `PQMESH_CONTROL_ENDPOINT` on
  every start. The control state directory is a declared volume.
- docs/CONFIGURATION.md: every environment variable, flag, stored setting and path.
- Linux client: `.deb` and `.rpm` packages (tested on Ubuntu 24.04 and Fedora 41), a tray
  app (StatusNotifierItem over D-Bus, no dependencies), split DNS through systemd-resolved,
  one-step `sudo pqmeshd join`, `pqmeshd status` without sudo for group `pqmesh`.
- macOS client (Apple silicon, build from source in this release): a `.pkg` that asks nothing, launchd services, a menu-bar
  app, pf anti-spoof rules, split DNS through `/etc/resolver`, `pqmesh-uninstall`; built,
  installed and checked in CI.
- Windows client: an installer that asks nothing (`setup.exe`, optional `/JOIN=` token or
  sign-in link, `/S`), `pqmesh` and `pqmesh-charon` services that start at boot and restart
  on failure, `pqmeshd install`/`uninstall`, and a tray app (status light, Connected
  switch, Sign in from the clipboard) that needs no elevation.

### Fixed
- Linux: the anti-spoofing rule was never installed where the default `iptables` is the
  legacy one and its `raw` table can't be loaded (seen on Fedora in a container): pqmeshd
  logged an error every 2 s and pqverify failed `plaintext-bypass`. pqmeshd, the subnet
  router and pqverify now use the first of `iptables`, `iptables-nft`, `iptables-legacy`
  that works, and the `.rpm` prefers `iptables-nft`. A problem the heal loop can't fix is
  logged once, when it changes and when it clears, not every interval.
- Windows: tunnels stopped passing traffic after the first hourly rekey (WFP refuses a
  second SA for the same tunnel); they now re-authenticate every 35-45 minutes instead.
- Windows: a tunnel could come up without its policy reaching Windows (traffic dropped,
  fail closed) when the overlay address was assigned after charon-svc started; strongSwan
  now follows address changes (patch 0004).
- `lab/sso-interop.sh` stops the servers it starts (the libipsec CI job hung for hours
  after every check had passed); CI jobs and long steps have timeouts.
- At boot, `pqmeshd up` waits for charon's VICI socket (up to 5 minutes) and
  `pqmesh-control serve` waits for its overlay address, instead of exiting and being
  restarted by systemd.
- The agent installs the anti-spoofing rule and dials kept-up tunnels as soon as it
  starts, not one heal interval later, so `pqverify` right after start-up no longer
  sees the rule missing.
- `pqmesh-control user --name X --email Y` no longer clears X's groups.
- `pqmesh-control sso map` refuses targets that are not `group:<name>` even while SSO
  is off.

### Added
- Browser sign-in to enrol: with OpenID Connect configured, `pqmesh-control sso
  device-login --on` and `pqmesh-control login-link` give people a link; `pqmeshd login
  <link>` (or the app) opens the browser, the IdP returns to the device's own
  `localhost:41113`, and the device is enrolled as theirs. Requests are signed with the
  device's new key, answers with the control node's key (pinned by the link with the CA).
- A local control API in the agent (loopback HTTP, token file readable by the `pqmesh`
  group) for the CLI and the coming tray and menu-bar apps: status, connect, disconnect,
  join, sign-in. `pqmeshd connect | disconnect` (kept across restarts); `pqmeshd status`
  works without root. The agent starts before enrolment and waits for a join or sign-in.
- Device names default to the computer's host name.
- Join tokens: `pqmesh-control authkey --create` prints a token and `pqmeshd join <token>
  --name N` enrols the device (Docker: `PQMESH_JOIN_TOKEN`; Windows: `setup.exe /JOIN=`).
  The token carries a one-time ML-DSA-87 key that signs the request (the control node
  stores only its public half) and the CA's fingerprint, which the device checks; the
  control node answers on a join listener (TCP 7444, `serve --join-listen`).
- Subnet routers and split DNS: `pqmesh-control device --route NET` makes a node route
  to the network behind it, rules grant networks (`acl --dst 10.20.0.0/24`), and
  `pqmesh-control dns --domain D --server IP` sends internal domains to internal DNS
  servers. Routed traffic gets its own CHILD_SAs on both ends; Linux routers forward and
  masquerade; Windows clients route the networks to the pqmesh adapter and add NRPT
  rules (docs/ROUTES.md). Lab scenario 11 reaches an HTTPS app on a LAN behind a router
  by name, with its own certificate.
- docs/QUICKSTART.md for preview testers.
- Windows (experimental): strongSwan's Windows service (`charon-svc`, IPsec through the
  Windows Filtering Platform) and OpenSSL with the FIPS provider cross-compiled with
  MinGW; `pqmeshd` puts the overlay address on its own loopback adapter
  (`pqmeshd install-adapter`); install/start/test scripts in `deploy/windows`
  (docs/WINDOWS.md). Tested on Windows 10 22H2 against a Docker control node:
  CNSA 2.0 tunnel up, overlay traffic flowing, `pqverify` compliant. strongSwan's
  Windows backend keeps a trap policy's block filter in front of the SA, so on
  Windows the agent uses no trap policies: it keeps a tunnel up to every peer it can
  dial. Nothing answers ARP on a loopback adapter, and Windows routes around a next hop
  whose ARP entry is "Unreachable" (out of the default route, from the wrong address):
  the agent keeps permanent ARP entries for the gateway and every peer and routes the
  overlay range and subnet routes via that gateway, so traffic with no tunnel ends at
  the adapter.
- The control API port is configurable (`pqmesh-control init --control-port`,
  `serve --port`, Docker `PQMESH_CONTROL_PORT`) and travels in every netmap
  (`control_port`), so devices follow it.
- `pqmesh-control ca-rollover --start|--reissue|--finish`: replace the root CA without
  re-enrolling devices, with per-device progress from their long-polls.
- Fuzz tests for the XML parser and canonicaliser, SAML response validation, netmaps
  and port specifications.
- `pqmesh-control ca-key --encrypt`: the CA key encrypted at rest (PKCS#8,
  AES-256-CBC, PBKDF2-HMAC-SHA-512, FIPS provider); signing commands take the
  passphrase file from `PQMESH_CA_PASS_FILE`.
- Certificate revocation: removing a device revokes all its unexpired certificates;
  the CA issues an ML-DSA-87 CRL (FIPS provider) that every netmap carries and every
  charon enforces. `pqmesh-control revoke --serial`, `pqmesh-control revoked`.
- Service-specific access rules: `acl --port tcp/22 --port icmp` makes a rule one-way
  and limited to those services, enforced by IPsec traffic selectors (one CHILD_SA per
  direction and protocol, plus a drop policy). Agents close CHILD_SAs an access change
  makes stale.
- Single sign-on for the admin web UI: SAML 2.0 Web Browser SSO (tested against a
  Shibboleth-style pysaml2 IdP: signed Response, `urn:oid` attributes) and OpenID
  Connect (authorization code + PKCE; RS/PS/ES ID tokens). IdP groups map to pqmesh
  groups (`sso map`, `--group-prefix`), users are created at first sign-in, and
  `--sync-groups` makes the IdP authoritative for the groups it granted. Signatures are
  verified in the OpenSSL FIPS provider. `pqmesh-control sso`, docs/SSO.md,
  `lab/sso-interop.sh`.
- Programmatic group assignment: `user --add-group/--remove-group` (creates the user),
  `group --add-user/--remove-user`, atomic `import`/`export` of the whole directory
  (with `--dry-run`, `--prune-users`, `--prune-groups`), and the same over the admin API
  (`POST /admin/api/groups/{name}/members`, `/admin/api/import`, `/admin/api/export`,
  `/admin/api/audit`).
- Manual pages `pqmesh(7)`, `pqmesh-control(8)`, `pqmeshd(8)`, `pqverify(8)`, installed
  by the tarball installer and in the Docker image; `--help` on every command.
- 61-device, 2-hour soak test with injected failures (`lab/soak.sh`): 100% of 5,824
  checks passed, no leaks.
- Users, user groups and device groups, with deny-by-default access. Devices and users
  are isolated until a rule allows a pair. Selectors are `*`, device, `tag:`, `user:`
  and `group:`. There are new `pqmesh-control user|group|device|access` commands, and
  `acl --list|--remove-rule`.
- Minimal admin web UI (users, groups, devices, rules, who-can-reach-what). Inside
  the mesh it serves devices owned by `group:admins` members, identified by their
  tunnel certificate with no passwords. On the control host it listens on
  127.0.0.1:8081. It has CSRF protection, an audit log (`audit.log`), and
  `PQMESH_WEB_UI=off` to disable it.
- CNSA 2.0 mesh: ECP-384 + ML-KEM-1024 (IKE_INTERMEDIATE), ML-DSA-87 authentication,
  AES-256-GCM ESP with ML-KEM-1024 PFS, HMAC-SHA2-384 PRF.
- OpenSSL FIPS Provider 3.5.9 (CMVP #5586) as the only crypto module; strongSwan 6.2.0
  built with no crypto plugins of its own.
- `pqmesh-control`: ML-DSA-87 CA, out-of-band enrolment, overlay IPAM, tag ACLs, node
  removal, netmap API reachable only through the tunnels.
- `pqmeshd`: applies and follows netmaps, self-heals (lost connections, anti-spoof
  rule, fail-closed overlay route), endpoint reporting, `status`.
- `pqverify`: host, daemon, config, live-SA, certificate, anti-spoofing, fail-closed
  and on-the-wire checks; JSON reports (with a top-level `compliant` flag).
- Docker image (amd64, arm64, arm/v7), Opengear compose file, systemd units,
  release tarballs with an installer.
- netns lab, downgrade negative test, Opengear simulator (OM2200 + CM8100 with real
  ARMv7 binaries), throughput benchmark.
- strongSwan patches: IPv6-less TUN devices; cached AES-GCM contexts in the openssl
  plugin (throughput); NAT mapping baseline from IKE_SA_INIT, so an appliance notices
  that the carrier NAT re-mapped it after an outage and moves its SAs with MOBIKE
  straight away, instead of waiting minutes for dead-peer timeouts.
- The side that keeps a tunnel up re-authenticates it first, so it stays the IKE
  initiator and can keep moving the SA with MOBIKE.
- Throughput tuning: overlay route MTU/MSS 1400/1360, replay window 1024, child SAs
  rekey before ESP sequence wrap; `lab/bench.sh`; docs/PERFORMANCE.md.
- Cellular (5G/LTE) backhaul support: agents long-poll the control server, so changes
  arrive within about a second. An idle node sends one ~300-byte request per 10 min,
  where the old 30 s polling downloaded ~21 KB each time. Netmap updates leave out the
  PEMs the agent already holds, and are gzip-compressed. Always-on tunnels
  (`--keep-up`, `PQMESH_KEEP_UP`; the control node is always kept up) dial out from
  behind carrier-grade NAT and redial after outages. Peers are accepted from any
  source address after their known endpoints. The overlay MTU is configurable
  (`PQMESH_MTU`, `install.sh --mtu`; 1280 for cellular).
- Automatic certificate renewal. `pqmesh-control serve` re-issues node certificates
  30 days before expiry for the same key, and `pqmesh-control renew` does it by hand.
  Agents accept a renewed certificate only if it is for the key the node holds.
  pqverify warns 14 days before expiry.
- Docker HEALTHCHECK is now a cheap liveness check every minute. The full pqverify
  audit runs inside the container every 15 min (`PQMESH_AUDIT_INTERVAL`), and its
  result decides health.
- `ogsim radio` (userspace 5G link emulator) and simulator stage 8: carrier-grade NAT,
  latency, loss, path MTU, outage, measured data budget.
- `lab/scenarios.sh` (ACL propagation, removal, operator wipes, charon restart,
  classical CSR refusal, API exposure), `lab/systemd-deploy.sh` (real systemd, two
  hosts), and `scripts/validate-all.sh`, which runs every check and writes a report.
- Offline/air-gapped builds (`third_party/vendor-sources.sh`) with commit-pinned
  sources; cross builds for armv7/arm64 (`CROSS=`, `DESTDIR=`).

### Security
- The CA only issues certificates for ML-DSA-87 CSRs; classical CSRs are refused.
- Overlay traffic fails closed (unreachable route), so it can no longer leak to the
  default route before a tunnel exists.
- Node names, tags, endpoints and ACL selectors are validated (path traversal in
  `sign`).
