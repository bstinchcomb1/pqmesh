# pqmesh

[![ci](https://github.com/bstinchcomb1/pqmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/bstinchcomb1/pqmesh/actions/workflows/ci.yml)
[![docker](https://github.com/bstinchcomb1/pqmesh/actions/workflows/docker.yml/badge.svg)](https://github.com/bstinchcomb1/pqmesh/actions/workflows/docker.yml)
[![license: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)

**A Tailscale-style mesh VPN that uses only post-quantum, CNSA 2.0 cryptography, with
every cryptographic operation inside a FIPS 140-3 validated module.**

pqmesh builds on strongSwan (IKEv2/IPsec) and the OpenSSL FIPS Provider. It gives every
node a stable overlay address and brings tunnels up on demand. Access is governed by
central ACLs. You can **verify** compliance on every node, and on the wire, with one
command: `pqverify`.

> **Status: v0.1.2**, for Linux, Docker/Kubernetes and Windows (the
> macOS client builds from source; its download comes later). It works end to end. That includes a simulated
> Opengear fleet with real ARMv7 binaries, and the included CI runs all of it on every
> commit. It has **not**
> had an independent security audit yet, and its FIPS caveats need review by your lab
> (see [COMPLIANCE.md](docs/COMPLIANCE.md)). Please test it, break it, and report what
> you find ([SECURITY.md](SECURITY.md) for vulnerabilities).

## Why

* NSA CNSA 2.0 wants VPNs to support and prefer quantum-resistant algorithms now, and
  to use them exclusively by 2030. From 2027, new National Security System acquisitions
  must support CNSA 2.0.
* Most mesh VPNs still authenticate devices with classical keys (Curve25519/Ed25519),
  with crypto libraries that aren't FIPS-validated. Those adding post-quantum key
  exchange (Tailscale since v1.106, with ML-KEM-768) keep a classical fallback for older
  peers.
* pqmesh offers no classical-only path: there is nothing to downgrade to. Key exchange
  is ML-KEM-1024 (the CNSA 2.0 level), device identity is ML-DSA-87, and everything runs
  in a FIPS 140-3 validated module. See [how it compares](docs/COMPARISON.md) with
  strongSwan and Tailscale.

## Cryptography

| Function | Algorithm |
|---|---|
| Key establishment | ECP-384 in IKE_SA_INIT, then **ML-KEM-1024** in IKE_INTERMEDIATE (RFC 9242/9370), following NSA's CNSA 2.0 IPsec profile. Child rekeys use **ML-KEM-1024**. |
| Authentication | **ML-DSA-87** certificates for every node and the CA (RFC 7427, Identity hash) |
| Encryption / PRF | **AES-256-GCM** (IKE and ESP) / **HMAC-SHA2-384** |
| Module | **OpenSSL FIPS Provider 3.5.9, CMVP #5586** (FIPS 140-3). strongSwan's own crypto plugins aren't even built. |
| Control plane | Only reachable *through* the tunnels, so there is no second crypto stack |

## Features

* **Mesh**: a stable overlay address per node, on-demand SAs, tag-based ACLs, MOBIKE
  roaming (it survives WAN failover), and endpoint reporting.
* **Hole punching** (experimental, opt-in): two devices that are both behind NAT connect
  directly. The control
  node introduces them (strongSwan's IKEv2 Mediation Extension, patched for ML-KEM and
  SHA-384) and never carries their traffic; a device only answers introductions from
  peers the rules allow.
* **Join tokens**: `pqmesh-control authkey --create` prints a token; `pqmeshd join
  <token> --name web-1` enrols a device. The token's one-time ML-DSA-87 key signs the
  request, so even enrolment is post-quantum authenticated, and the device checks the CA
  it receives against the token.
* **Internal networks, no proxy**: a node becomes a **subnet router** for the LAN behind
  it (`device --route 10.20.0.0/24`), rules grant networks (`acl --dst 10.20.0.0/24`),
  and **split DNS** sends internal domains to internal DNS servers. Browsers reach
  `https://app.corp.example.com` with the app's own certificate
  ([ROUTES.md](docs/ROUTES.md)).
* **Fail-safe**: overlay traffic without a tunnel is dropped and never sent in the
  clear. Plaintext packets that spoof an overlay source are dropped. The agent
  self-heals within 2 s after firewall reloads or charon restarts.
* **`pqverify`** checks seven layers:
  * the FIPS provider: version, self-test, and that non-approved algorithms are refused
  * which crypto libraries are mapped into the running daemon
  * strongSwan plugins and algorithm provenance
  * every connection's configuration
  * every live SA
  * every certificate
  * anti-spoofing and fail-closed routing

  It can also check the **wire**: proposals, ML-KEM-1024 key-exchange payloads,
  ML-DSA-87 AUTH payloads, IP fragmentation, and plaintext leaks. It outputs JSON, and
  the container audits itself with it every 15 minutes.
* **Deny-by-default access** with users, user groups (`group:netops`) and device groups
  (`tag:opengear-east`). Manage them from the CLI on the control node, or from a
  minimal web UI that only admins' own devices can reach. Admins need no passwords:
  their identity is their device's tunnel certificate. Or sign them in through your
  identity provider with **SAML 2.0 (e.g. Shibboleth) or OpenID Connect**, with IdP
  groups mapped to pqmesh groups. Set `PQMESH_WEB_UI=off` to turn the UI off. Every
  change is audited.
* **Scriptable**: every command has `--help` and a man page; group membership can be
  changed per user, per group, or in bulk with an atomic JSON import/export, from the CLI
  or the admin API.
* **Built for 5G/LTE backhaul**: works behind carrier-grade NAT (appliances dial out
  and keep tunnels up), survives radio outages and NAT rebinding without intervention,
  and keeps idle control traffic to a long-poll of a few hundred bytes per 10 minutes.
  The Opengear simulator tests this on an emulated 5G link.
* **Runs on** Linux (amd64, arm64, armv7) via tarball + systemd, or as a Docker image
  (amd64, arm64, arm/v7). That includes **Opengear OM1200/OM2200/CM8100** console
  servers, even when the appliance's own IPsec holds UDP 500/4500. Windows 10/11
  (x64) through an installer with a tray app ([WINDOWS.md](docs/WINDOWS.md)). The
  macOS client builds and passes CI but has no download yet ([MACOS.md](docs/MACOS.md)).
* **Supply chain**: the Go code has zero third-party modules. OpenSSL and strongSwan
  are pinned by commit, can be built offline, and carry a small upstreamable patch
  queue. Releases ship SHA-384 checksums, SBOMs and provenance.

## Quick start

**[docs/QUICKSTART.md](docs/QUICKSTART.md)** sets up a control node, joins Linux, Docker
and Windows devices with join tokens, and opens an internal network, in about fifteen
minutes. In short:

```bash
# control node (a host your devices can reach; open UDP 500/4500 and TCP 7444)
docker run -d --name pqmesh-control --network host --cap-add NET_ADMIN --device /dev/net/tun \
    -v pqmesh-control:/var/lib/pqmesh-control -e PQMESH_CONTROL_ENDPOINT=<its address> \
    ghcr.io/bstinchcomb1/pqmesh:0.1.2 control
docker exec pqmesh-control pqmesh-control authkey --create --expires 1h   # prints a token

# any Linux host or appliance
docker run -d --name pqmesh --network host --cap-add NET_ADMIN --device /dev/net/tun \
    -v pqmesh:/var/lib/pqmesh -e PQMESH_NAME=web-1 -e PQMESH_JOIN_TOKEN='<token>' \
    ghcr.io/bstinchcomb1/pqmesh:0.1.2
```

Tarball and systemd installs, and enrolment without tokens: [docs/INSTALL.md](docs/INSTALL.md).

## Try it without any machines (Linux, root)

```bash
third_party/build-openssl.sh /opt/pqmesh/openssl
LAB=1 third_party/build-strongswan.sh /opt/pqmesh/strongswan /opt/pqmesh/openssl
make build
sudo lab/lab.sh up            # 3-node mesh in network namespaces
sudo lab/lab.sh verify        # pqverify on every node + decrypted wire capture
sudo lab/lab.sh negative      # proves a downgrade is detected and X25519 is refused
sudo lab/scenarios.sh         # ACLs, removal, crashes, renewal, classical-CSR refusal
sudo lab/opengear-sim.sh run  # fake OM2200 + CM8100: port clash, fw reload, failover,
                              # spoofing, and a 5G link with carrier NAT and an outage
sudo lab/bench.sh             # throughput
sudo lab/soak.sh run          # 61 devices for hours, with injected failures and leak checks
```

Everything at once, with a report: `sudo scripts/validate-all.sh`. To set up a fresh
machine for it, see [docs/VALIDATION.md](docs/VALIDATION.md).

## Performance

There are two data planes ([docs/PERFORMANCE.md](docs/PERFORMANCE.md)):

* **kernel**: Linux XFRM with AES-NI, for high throughput. It is FIPS-backed on
  distributions with a validated kernel crypto module, such as RHEL 9.
* **libipsec**: userspace, with everything inside the OpenSSL FIPS provider. This is
  the default for Docker and Opengear. It measured under 1 Gbit/s on a shared 2-vCPU
  test VM; crypto is about 1 % of its CPU time, and a faster userspace data plane is on
  the roadmap.

## Documentation

| | |
|---|---|
| [QUICKSTART.md](docs/QUICKSTART.md) | Control node, join tokens, Linux/Docker/Windows devices, access, internal networks |
| [INSTALL.md](docs/INSTALL.md) | Tarball, Docker and source installs; enrolment |
| [CONFIGURATION.md](docs/CONFIGURATION.md) | Every environment variable, flag, stored setting and file path |
| [KUBERNETES.md](docs/KUBERNETES.md) | The control server on Kubernetes (StatefulSet, load balancer, admin password) |
| [ROUTES.md](docs/ROUTES.md) | Subnet routers and split DNS: internal web apps with their own certificates |
| [WINDOWS.md](docs/WINDOWS.md) | The Windows client: installer, tray app, what it changes |
| [MACOS.md](docs/MACOS.md) | The macOS client: package, menu-bar app, what it changes |
| [OPERATIONS.md](docs/OPERATIONS.md) | Users, groups, ACLs, scripting, web UI, removing nodes, CA key, monitoring, upgrades, troubleshooting |
| [SSO.md](docs/SSO.md) | SAML 2.0 (Shibboleth) and OpenID Connect sign-in for administrators |
| [VALIDATION.md](docs/VALIDATION.md) | Running every check, including the multi-hour soak |
| `man pqmesh` | Manual pages: `pqmesh(7)`, `pqmesh-control(8)`, `pqmeshd(8)`, `pqverify(8)` |
| [COMPARISON.md](docs/COMPARISON.md) | How pqmesh differs from plain strongSwan and from Tailscale |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Design, trust model, key schedule, threat model |
| [COMPLIANCE.md](docs/COMPLIANCE.md) | CNSA 2.0 matrix, FIPS 140-3 details and **caveats** |
| [PERFORMANCE.md](docs/PERFORMANCE.md) | Data planes, measurements, tuning |
| [PLATFORMS.md](docs/PLATFORMS.md) | Linux, Docker/Opengear, macOS and Windows plans |
| [OPENGEAR-SIM.md](docs/OPENGEAR-SIM.md) | Testing Opengear deployments without hardware |
| [ROADMAP.md](docs/ROADMAP.md) | What's next |

## Repository layout

```
cmd/pqmesh-control  cmd/pqmeshd  cmd/pqverify      the three binaries
internal/cnsa2      THE crypto profile (renderer and verifier both read it)
internal/vici       dependency-free strongSwan VICI client (+ vicitest fake charon)
internal/...        control state/API, agent, swanctl rendering, pcap/IKE decoder, verifier
third_party/        pinned versions, build scripts, strongSwan patch queue
deploy/             strongswan.conf template, Dockerfile/entrypoint, systemd, Opengear compose + simulator
lab/                netns lab, Opengear simulator, benchmark
scripts/            install.sh, make-dist.sh
tools/ogsim         fake Opengear appliance behaviours (tests only)
```

## License

pqmesh is licensed under **GPL-2.0-or-later** ([LICENSE](LICENSE)). Binary
distributions include strongSwan (GPLv2+) and OpenSSL (Apache-2.0); see [NOTICE](NOTICE)
and [SOURCE-OFFER.md](SOURCE-OFFER.md). Contributions are welcome under the same license
([CONTRIBUTING.md](CONTRIBUTING.md)).
