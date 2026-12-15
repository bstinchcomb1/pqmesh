# How pqmesh compares

pqmesh is strongSwan underneath, managed the way Tailscale manages WireGuard. This page
says where it differs from each. Facts about Tailscale are from its public documentation
as of December 2026 (links at the end); check them against the version you run.

## Compared with strongSwan

pqmesh uses strongSwan 6.2.0 as its IKEv2/IPsec engine. What pqmesh adds or changes:

| | strongSwan on its own | pqmesh |
|---|---|---|
| Configuration | You write `swanctl.conf` for every connection and run your own PKI | A control server issues certificates, tells each device its peers, and pushes changes in seconds; an agent drives charon over VICI |
| Topology | Usually site-to-site or a remote-access gateway | A full mesh: one direct tunnel per allowed pair, each device with a stable overlay address |
| Algorithms | Dozens, including legacy ones; whatever you configure | Exactly one suite (CNSA 2.0), no fallback; built with only the `openssl` plugin on the OpenSSL FIPS provider |
| Source changes | n/a | Three patches: TUN without IPv6, cached AES-GCM contexts (throughput), NAT re-mapping detection from IKE_SA_INIT (recovery after outages on carrier NAT) |
| Users and access | Per-connection config | Users, user groups, device groups, deny-by-default rules, web UI and API, SAML/OIDC sign-in for admins, audit log |
| Operations | You notice and fix drift | Self-repair every 2 s (unloaded connections, charon restarts, anti-spoof rule, overlay route); `pqverify` audits compliance |
| Packaging | Distribution packages | Pinned builds, Docker image for Opengear (ports beside the appliance's own IPsec), cellular tuning (dial-out tunnels, long-poll control) |

On the wire it is standard IKEv2/IPsec: RFC 9370 multiple key exchanges with
ML-KEM-1024, ML-DSA-87 certificates, AES-256-GCM.

## Compared with Tailscale

Same idea (a coordination server, a mesh of direct tunnels, central access rules, an
admin UI, SSO), different engine and priorities.

| | Tailscale | pqmesh |
|---|---|---|
| Tunnel protocol | WireGuard | IKEv2/IPsec (strongSwan) |
| Key exchange | X25519; since v1.106 also ML-KEM-768 when both peers are new enough, otherwise classical | ECDH P-384 + ML-KEM-1024 always; a peer that offers anything else is refused |
| Device identity | Curve25519 node keys; Tailnet Lock signs with Ed25519 | ML-DSA-87 certificates from your own CA |
| Coordination channel | Noise with X25519 to the coordination server | Inside the CNSA 2.0 tunnels |
| FIPS 140-3 | Not FIPS compliant by Tailscale's own statement (Curve25519, ChaCha20-Poly1305 cannot be) | Every operation in the OpenSSL FIPS provider (CMVP #5586); see COMPLIANCE.md for the caveats |
| Who runs the control server | Tailscale's hosted service (Headscale is a separate, unofficial self-hosted option) | You, on your own host |
| How a device joins | A user signs in on the device | The device makes a key; an admin signs its request. SSO is for admins of the web UI only |
| Default access | A new tailnet's policy allows all traffic until you change it | Every device isolated until a rule allows a pair |
| Rule granularity | Ports and protocols | Device pairs, or services (tcp/udp ports, icmp) enforced by IPsec traffic selectors |
| Hard networks | Relays (DERP) and HTTPS fallback; works between two devices both behind NAT | Needs UDP; no relay yet, so two devices both behind carrier NAT can't reach each other directly |
| Platforms | Linux, macOS, Windows, iOS, Android and more | Linux and Docker (amd64, arm64, armv7); macOS and Windows on the roadmap |
| Extras | MagicDNS, file sharing, SSH, exit nodes, and more | None of these yet |
| Throughput | WireGuard is fast in kernel and userspace | Userspace path about 0.8 Gbit/s on a small test VM; the kernel path is faster but FIPS-backed only on FIPS kernels |

**In short:** pqmesh is for networks that must meet CNSA 2.0 and FIPS 140-3, with no
classical fallback and nothing hosted outside your network. Tailscale works on more
platforms and gets through more networks, and is easier to run.

## Sources

* [Post-quantum key exchange in Tailscale v1.106](https://tailscale.com/blog/pqc-key-exchange) (Tailscale blog, 3 December 2026)
* [Post-quantum cryptography](https://tailscale.com/docs/concepts/post-quantum-cryptography) (Tailscale docs)
* [Tailscale encryption](https://tailscale.com/docs/concepts/tailscale-encryption) (Tailscale docs)
