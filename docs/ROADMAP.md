# Roadmap

Each milestone has exit criteria that `pqverify` (or a test) can check.

## M0: Foundations ✅ (this repository)

* Pinned builds: OpenSSL 3.5.10 with the FIPS provider from the validated 3.5.9 tag, and
  strongSwan 6.2.0 with only the `openssl` crypto plugin, plus the patch queue.
* CNSA 2.0 profile module, renderer, dependency-free VICI client.
* Control server: ML-DSA-87 CA, out-of-band enrolment, IPAM, ACLs, and a netmap API
  that is reachable only through the tunnels.
* Agent: apply, follow and self-heal.
* `pqverify`: host, daemon, config, live, certs, anti-spoof and wire layers, including
  decrypted ML-KEM/ML-DSA checks in the lab.
* netns lab with a libipsec mesh, an Opengear-style custom-port node and a negative test.
* Docker image definition, entrypoint, and Opengear compose file.
* v0.1 release engineering:
  * Pinned and commit-verified sources, offline builds, and cross builds (armv7, arm64).
  * Release tarballs, an installer, and hardened systemd units.
  * Multi-arch images.
  * CI: unit tests, a lab on three data planes, the Opengear simulator with real
    ARMv7, CodeQL and govulncheck.
* An Opengear simulator: netns and Docker variants.
* 5G/LTE backhaul: long-poll control plane, always-on dial-out tunnels behind
  carrier-grade NAT, configurable MTU and DPD, NAT re-mapping detection after outages
  (patch 0003), and an emulated 5G link in the simulator.
* Throughput work: AES-GCM context caching (patch 0002), MTU/MSS, replay window,
  sequence-wrap rekeying, and a benchmark.
* Users, user groups and device groups with deny-by-default access; a minimal admin web
  UI and JSON API; SAML 2.0 and OIDC sign-in for administrators with IdP group mapping;
  bulk import/export; man pages; a 61-device multi-hour soak test.

**Exit:** `lab/lab.sh verify` is COMPLIANT, `lab/lab.sh negative` is NOT COMPLIANT,
and `lab/opengear-sim.sh run` passes every check, including the 5G stage ✅

## M1: Hardening the core (≈ 4–6 weeks)

* CI: build both data planes on a kernel with ESP support (`DATAPLANE=mixed`), plus
  `go test`, `govulncheck` and the lab on every PR.
* `docker buildx` for amd64 and arm/v7 in CI. Then a smoke test on a real OM2200 and a
  real CM8100.
* Log the FIPS approved-service indicator. Code review of ephemeral-key zeroization in
  the strongSwan ML-KEM and ECDH paths.
* The agent terminates SAs of removed peers, and the control API uses a locked or
  transactional store (replacing the per-request JSON reload).
* Upstream the `tun_device` IPv6 patch.

**Exit:** green CI with a mixed data plane, and both Opengear models verified COMPLIANT
on hardware.

## M2: NAT traversal and reachability (≈ 6 weeks)

* ~~IKEv2 Mediation Extension with the control node as mediation server, plus endpoint
  discovery (`POST /v1/endpoints`).~~ Done in 0.1.2, experimental and opt-in (docs/ARCHITECTURE.md, NAT
  traversal; `lab/nat.sh`). Hardened after 0.1.2: registrations survive netmap changes,
  refused or failed mediations no longer block a pair, crossed dials settle on one
  IKE_SA. Before it can be on by default it needs a run on Windows and macOS.
* An ESP-in-UDP relay that never decrypts. Treat relay selection like DERP regions.
  Two nodes whose NATs both change the port for each destination ("hard NAT", common
  with carrier-grade NAT) can only reach each other through it. Today they each reach
  the servers they keep tunnels up to.
* A TCP/443 fallback for networks that block UDP entirely. strongSwan has no RFC 9329
  TCP encapsulation, so this would carry the ESP-in-UDP datagrams over a TLS stream
  to the relay. It would be used only when UDP fails, because TCP-in-TCP stalls on
  lossy links.
* IPv6 overlay (fd7a::/48) and underlay. Many 5G carriers are IPv6-first.

**Exit:** two nodes behind separate NATs connect directly, and fall back to the relay
when hole punching fails, with pqverify COMPLIANT on both.

## M2b: Fast userspace data plane (≈ 6–8 weeks)

* Batch I/O (`recvmmsg`/`sendmmsg`), multi-queue TUN with per-queue workers,
  `IFF_VNET_HDR` with GSO/GRO, and per-thread buffers (see PERFORMANCE.md).
* Target: more than 5 Gbit/s per node on 4 cores with crypto still inside the OpenSSL
  FIPS provider.

**Exit:** `lab/bench.sh` shows the target on CI hardware, and the patches are
upstreamed or carried in the patch queue.

## M3: Operations and PKI (≈ 6 weeks)

* HSM/PKCS#11-backed CA key (validated HSM with ML-DSA), and two-person approval for `sign`.
* Short-lived node certs and key rotation on renewal. Revocation (CRLs in the netmap,
  enforced by charon), automatic renewal (same key, 30 days ahead), CA rollover without
  re-enrolment, and an encrypted CA key shipped in 0.1.0.
* Automated enrolment: EST over a CNSA 2.0 TLS 1.3 profile (ML-KEM-1024, ML-DSA-87), or
  a PSK/PPK enrolment responder documented as a profile deviation.
* Lighthouse integration: push the image and bundle to Opengear nodes.
* Compliance status in the admin UI, with pqverify JSON collected centrally (the UI and
  CLI for users, groups, devices and rules shipped in 0.1.0).
* SCIM 2.0 provisioning from the IdP (today users and groups are created at sign-in or by
  import), and SAML single logout.

## M4: macOS client

Built and checked in CI since 0.1.0 (docs/MACOS.md), but not in the downloads yet:
charon with kernel-pfroute and kernel-libipsec (utun) as launchd services, the `pf`
anti-spoof anchor, `/etc/resolver` split DNS, a menu-bar app and a `.pkg`.

* Test on users' Macs, then ship the `.pkg` in a release.
* Sign and notarize the package and the menu-bar app.
* Port pqverify's process check (`vmmap` or `proc_pidinfo`).

## M5: Windows client

Shipped in 0.1.0 (docs/WINDOWS.md): charon-svc with kernel-wfp (native ESP via CNG) as
Windows services, an installer that asks nothing, a tray app, split DNS through NRPT,
and no IP forwarding (weak host receive instead).

* Code-sign the installer and programs.
* Rekey in place: today WFP refuses a second SA for a tunnel, so each tunnel
  re-authenticates every 35 to 45 minutes instead (a sub-second pause). Cause, found in
  strongSwan's kernel-wfp: every SA pair installs its own tunnel policy (provider context,
  filters, routes), keyed by its SPI, so a rekeyed pair adds a second tunnel policy for
  the same traffic and IPsecSaContextSetSpi fails (0x80320035). The fix is to install the
  new SA context in the existing tunnel policy and hand the policy and routes over when
  the old SA goes. Whether WFP takes two SA contexts on one tunnel policy at once (needed
  for make-before-break) can only be tested on Windows.
* An MSI for Intune and Group Policy deployment.
* Evaluate a libipsec + Wintun backend to keep ESP inside the OpenSSL module.

## M6: Assurance

* ~~Sign release artefacts~~: from 0.1.2, the release workflow signs `SHA384SUMS` with
  ML-DSA-87 through the FIPS provider (which CNSA 2.0 approves for signing software) once
  the release key is set up (docs/RELEASING.md), and every file carries GitHub build
  provenance. Still to do: an SBOM for the tarballs and packages (the container image
  has one).
* A CAVP CVL for the IKEv2 KDF, or an assessor-accepted rationale (COMPLIANCE.md caveat 2).
* An external pen test, and preparation for CSfC or Common Criteria if required.
