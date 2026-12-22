# Architecture

## Goals

1. Mesh connectivity like Tailscale: each node gets a stable overlay address, SAs come up
   on demand, central ACLs apply, and nodes run on Linux, Docker/Opengear, macOS and Windows.
2. **CNSA 2.0 only**: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512. No classical-only
   path exists, even as a fallback.
3. **A single FIPS 140-3 crypto boundary**: every cryptographic operation runs in the
   OpenSSL FIPS Provider (CMVP #5586).
4. **Verifiable**: compliance is checked continuously by `pqverify`. It is not assumed.

Non-goals for v0: WireGuard compatibility, a userspace TCP/IP stack, and magic DNS. Single
sign-on exists only for administrators of the web UI (SAML 2.0 / OIDC, docs/SSO.md);
devices always authenticate with their ML-DSA-87 certificates, never with a user login.

## Components

| Component | Language | Does crypto? | Role |
|---|---|---|---|
| `charon` (strongSwan 6.2.0 + patch queue) | C | Yes, **only** via the `openssl` plugin with `fips_mode=1` | IKEv2, ESP (kernel XFRM or userspace libipsec) |
| OpenSSL 3.5.10 libcrypto + **FIPS provider 3.5.9** | C | Yes: the validated module | All primitives |
| `pqmeshd` | Go | **No** | Applies netmaps to charon over VICI, assigns the overlay IP, self-heals |
| `pqmesh-control` | Go | **No** (it signs by invoking the FIPS-only `openssl` CLI) | CA, IPAM, ACLs, netmap API |
| `pqverify` | Go | No (reads lab captures only) | Compliance verification |

"No crypto" in Go means no security function depends on Go's crypto packages. Two
non-security uses exist. Agent and control server compare SHA-384 fingerprints of the
CA and node certificate PEMs, only to avoid resending ~20 KB the agent already holds.
The agent always uses its own pinned copy, so the fingerprint never decides trust.
And `crypto/x509` is used to parse certificates (expiry, and checking that a renewed
certificate carries the node's existing public key). It verifies no signatures;
charon does that through the FIPS provider.

The Go code has **zero third-party modules**. The VICI client is written from scratch
(`internal/vici`), so the supply chain to audit is the Go standard library, OpenSSL and
strongSwan.

### Use strongSwan rather than fork it

strongSwan 6.2.0 already does everything the CNSA 2.0 IPsec profile needs:

* RFC 9242 and RFC 9370 multiple key exchanges, and ML-KEM in the `openssl` plugin with
  OpenSSL ≥ 3.5
* ML-DSA keys and signatures, and RFC 7427 with the Identity hash
* RFC 7383 IKE fragmentation, and the `fips_mode` setting that loads only the FIPS and
  base providers

So pqmesh **builds pinned upstream releases plus a small patch queue**
(`third_party/patches/strongswan/`). Each patch is an upstream candidate. Today there are
two:

* `0001-tun-device-tolerate-missing-IPv6.patch`: kernel-libipsec refused to start without
  an IPv6 socket, and the libipsec workers then crashed during teardown. This affects
  containers and kernels built without IPv6. The upstream code even carries a FIXME for it.
* `0002-openssl-aead-cache-gcm-contexts.patch`: the openssl plugin re-fetched the cipher
  and redid the AES-GCM key schedule for every packet. It now keys one context per SA
  and direction (see PERFORMANCE.md).

Fork for real only if a needed change is rejected upstream.

## Single crypto boundary: the control plane rides the tunnels

The control node is an ordinary mesh member. Its API binds **only** to its overlay
address (`100.96.0.1:8080`). A request can reach it only through an IPsec SA whose
traffic selectors bind the caller's overlay /32 to that caller's ML-DSA-87 certificate.
The server therefore treats the source overlay IP as an authenticated identity, the same
trust model Tailscale uses for tailnet IPs. There is **no TLS stack** to validate or
configure.

That model needs plaintext packets to be unable to spoof an overlay source:

* **Kernel XFRM data plane**: charon installs `in` and `fwd` policies. The kernel drops
  plaintext packets that match them.
* **Userspace (libipsec) data plane**: nothing in the kernel enforces this.
  `pqmeshd` installs, and keeps reinstalling, a raw-table rule:
  `-s <overlay> ! -i ipsec0 -m addrtype ! --src-type LOCAL -j DROP`. The node's own
  traffic over `lo` is exempt; the kernel already drops packets that arrive from
  outside with a local source address. `pqverify` FAILs when neither this rule nor
  strict `rp_filter` is present.

The overlay also **fails closed**. The agent installs `unreachable <overlay CIDR>` in
the main routing table. A packet for an overlay address that has no tunnel (a peer that
isn't in this node's netmap yet, or an SA that is down) is dropped instead of leaking
out of the default route in plaintext. Routes to real peers live in charon's table 220,
which is consulted first. The Opengear simulator found this leak; `pqverify` now checks
for the route.

## Identity, PKI and enrolment

* The root CA and every node key are **ML-DSA-87**. Keys are generated inside the FIPS
  provider and stored as 32-byte seeds (RFC 9881 seed-only PKCS#8). The provider
  re-expands the seed on load, and strongSwan's `openssl` plugin loads only this format.
* Node certificates are issued by `pqmesh-control sign`. The subject is forced to
  `O=<org>, CN=<node>`. SANs are `DNS:<node>.<org>.mesh` and `IP:<overlay>`. The EKU is
  ipsecIKE, and the lifetime is 397 days. `pqmesh-control serve` re-issues each
  certificate 30 days before it expires, for the same key (the node proved possession
  at enrolment). The node's agent receives it through its long-poll and accepts it only
  if its public key matches the key the node holds. No action is needed on the node.
  The root CA lasts 10 years.
* **Enrolment is out-of-band in v0**:
  1. The node creates a key and a CSR.
  2. An admin signs the CSR.
  3. The netmap bundle is returned (copy/paste, Lighthouse file push, USB).

  This keeps every IKE SA ML-DSA-87-authenticated, as the profile requires. Automated
  enrolment is on the roadmap. The options are EST over a CNSA 2.0 TLS 1.3 profile, or a
  separate PSK/PPK enrolment responder flagged as a documented profile deviation.
* Removing a device revokes its certificates. The CA signs a CRL (ML-DSA-87, FIPS
  provider), every netmap carries it, agents load it into charon, and charon's
  revocation plugin checks peers against it during IKE_AUTH. An HSM-backed CA key is on
  the roadmap (M3).
* The CA can be replaced without re-enrolment (`ca-rollover`): the new CA is first
  trusted alongside the old, then every certificate is re-issued under it, then it
  becomes the only CA. Agents switch their pinned CA only to the CA announced at the
  start, received over the authenticated tunnel to the control node.

## Mesh model

* There is one IKE connection per permitted peer (`pqmesh-<peer>`). The CHILD SA covers
  `self-overlay/32 ↔ peer-overlay/32`, plus any routes the peer advertises (subnet routers).
* `start_action = trap`: SAs come up on the first packet, like Tailscale's lazy peers.
  `dpd_action` and `close_action` also trap.
* **ACLs decide which SAs can exist.** Access is deny-by-default: a node gets a connection
  only to the control node and to peers a rule allows. A peer the ACL forbids has no
  connection, so no SA and no route. A rule with services (`--port tcp/22`) gives the
  pair one CHILD_SA per direction and protocol, with the ports in the traffic
  selectors, plus a `mode = drop` policy for the rest of the pair; the IPsec stacks
  enforce the selectors on both ends. Agents close CHILD_SAs an access change makes
  stale (their selectors survive rekeying).
* The agent owns the `pqmesh-*` connection namespace. It loads new peers, and
  terminates and unloads removed ones.
* A separate **heal loop** (every 2 s, independent of the control server) restores what
  local events break: charon connections lost after a restart or a `swanctl
  --load-conns`, the anti-spoof rule wiped by a firewall reload, and the overlay
  address and fail-closed route.
* **Every IKE connection uses the nodes' NAT-T ports on both ends** (4500 by default,
  custom on Opengear appliances), with the non-ESP marker from the first message
  (RFC 7296 §2.23). Both sides therefore agree on the ports, custom ports work in both
  directions, and a node needs only one UDP port open.

## Key schedule

| Event | Exchange | Key establishment |
|---|---|---|
| New IKE SA | IKE_SA_INIT, then IKE_INTERMEDIATE | ECP-384, then **ML-KEM-1024** (ADDKE1). Both are mixed into SKEYSEED per RFC 9370 |
| IKE SA lifetime | **Reauthentication** (make-before-break), not CREATE_CHILD_SA rekey | Fresh IKE_SA_INIT + IKE_INTERMEDIATE, so every IKE SA's keys come from the profile's initial exchange |
| CHILD SA rekey (1 h) | CREATE_CHILD_SA | **ML-KEM-1024** KE (`aes256gcm16-mlkem1024`). The KE is encrypted and fragmentable |

The CNSA IPsec profile wants any KE carried in CREATE_CHILD_SA to be ML-KEM-1024. If the
IKE SA were rekeyed with these proposals, the KE would be ECP-384 followed by
IKE_FOLLOWUP_KE. Reauthenticating avoids that question entirely. Confirm this
interpretation against the final RFC.

## Data planes

| Mode | Where | ESP crypto in | Notes |
|---|---|---|---|
| `kernel` (XFRM) | Linux servers | **The host kernel's crypto API** | Fastest. It is only FIPS-compliant if the host kernel's crypto module is itself validated (e.g. a FIPS-mode RHEL kernel). |
| `libipsec` (TUN) | Docker/Opengear (default), macOS, Linux without FIPS kernels | **OpenSSL FIPS provider** inside charon | Everything stays inside the one validated module. Slower, but plenty for OOB/management traffic. |

In the lab sandbox the kernel has no ESP support (`CONFIG_INET_ESP`), so the lab
defaults to libipsec. `DATAPLANE=mixed lab/lab.sh up` exercises kernel XFRM and libipsec
interop on hosts that support both.

## NAT traversal

* **v0**: direct endpoints with RFC 3948 NAT-T. Peers without public endpoints are
  responder-only (`remote_addrs=%any`). Custom IKE ports are supported (Opengear).
* **Hole punching** (experimental, opt-in: `PQMESH_MEDIATION=1`; strongSwan's IKEv2
  Mediation Extension, RFC 5389-style connectivity checks): two devices that are both
  behind NAT connect directly. Each keeps a mediation
  IKE_SA with the control node (no CHILD_SA, keyed like every other IKE_SA). When one
  wants the other, the control node relays their local and NAT-mapped addresses, both
  send authenticated connectivity checks, and the tunnel runs directly between them; the
  control node never carries their traffic. A pair is mediated when both support it and
  neither has a public endpoint (`swancfg.Mediated`); a pair with a public side keeps
  dialling it directly. pqmesh patches strongSwan for this (0006: the extension with
  ML-KEM's IKE_INTERMEDIATE exchange; 0007: SHA-384 for the checks; 0008: a mediation
  IKE_SA gets the control node's mediation connection, so it does not replace the device's
  own tunnel; 0009: a device answers a relayed request only from a peer it has a mediated
  connection with, which exists only where the rules allow, so nobody else learns its
  addresses; 0010: reloading an unchanged connection keeps its IKE_SAs, so the
  registrations survive every netmap change; 0011: a mediated connection the peer never
  answers gives up after 20 s instead of blocking every later attempt). When both sides
  dial at once and strongSwan keeps both IKE_SAs, the agent with the larger name closes
  the one it started (`agent.DropDuplicates`). It fails when both NATs change the port for each new destination
  ("hard NAT"), which needs the relay below. `lab/nat.sh` tests it.
* **M2**: relay fallback, where a relay forwards ESP-in-UDP without decrypting it (like
  DERP). Hub relaying that re-encrypts is explicitly rejected: it would expose plaintext
  on the relay.

## Threat model (summary)

* **Harvest-now-decrypt-later**: defeated by ML-KEM-1024 in every IKE SA and every child
  rekey.
* **A future CRQC forging authentication**: ML-DSA-87 only. The remote auth constraint is
  `mldsa87-identity`, and the CA is pinned per connection.
* **Downgrade**: only CNSA proposals are configured, and
  `prefer_configured_proposals=yes`. `pqverify` checks the config, the live SAs and the
  wire. `lab negative` demonstrates detection.
* **Compromised control server**: it can add peers and issue certs. It cannot read
  traffic, because private keys never leave nodes. Mitigations are an HSM-backed CA and
  dual control for `sign` (M3).
* **Out of scope for v0**: endpoint compromise, DoS, and traffic analysis.
