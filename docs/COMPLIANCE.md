# Compliance: CNSA 2.0 and FIPS 140-3

This document says what pqmesh claims, where each claim is enforced, how it is verified,
and where the gaps are. Read the **caveats** before you put any of this in front of an
assessor.

## Algorithm matrix (CNSA 2.0)

| Function | CNSA 2.0 requirement | pqmesh setting | Enforced by | Verified by |
|---|---|---|---|---|
| Key establishment | ML-KEM-1024 | IKE: `ecp384-ke1_mlkem1024` (ADDKE1 = ML-KEM-1024, IANA 37). Child rekey: `mlkem1024` | `internal/cnsa2` → `swancfg`; only these proposals are configured | `config`, `live` (`ake1=ML_KEM_1024`), `wire` (selected transform 6:37; decrypted KE group 37, 1568 bytes) |
| Classical KE in IKE_SA_INIT | Allowed by the NSA IPsec profile's "deviation" section (P-384 or MODP-3072/4096), because pure ML-KEM-1024 would need IP fragmentation | ECP-384 | same | `live` (`dh-group=ECP_384`), `wire` (KE group 20) |
| Signatures | ML-DSA-87 (pure; HashML-DSA not allowed) | ML-DSA-87 certs, RFC 7427 auth, Identity hash (5); remote constraint `mldsa87-identity` | `swancfg`, PKI (`internal/ossl`) | `certs` (key and signature OID 2.16.840.1.101.3.4.3.19), `wire` (AUTH method 14 + ML-DSA-87 AlgorithmIdentifier, 4627-byte signature, CERT payloads) |
| Symmetric | AES-256 | ENCR_AES_GCM_16, 256-bit, for IKE and ESP; no separate integrity | same | `config`, `live`, `wire` |
| Hash / PRF | SHA-384 (or SHA-512) | PRF_HMAC_SHA2_384 | same | `config`, `live`, `wire` |
| Extensions required by the profile | IKE fragmentation, INTERMEDIATE_EXCHANGE_SUPPORTED, SIGNATURE_HASH_ALGORITHMS | `fragmentation=yes`, strongSwan defaults | strongswan.conf | `wire` (notifies in both directions), no IP fragments |
| Hole punching (Mediation Extension) | Not covered by the profile | Mediation IKE_SAs with the control node use the same IKE proposal and ML-DSA-87 authentication as every tunnel. The connectivity checks carry SHA-384(MID \| ME_CONNECTID \| ME_ENDPOINT \| ME_CONNECTKEY) instead of upstream's SHA-1 (patch 0007). NAT detection (NATD) hashes stay SHA-1, as RFC 7296 fixes them; they protect nothing. | strongSwan patches 0006-0009 | `lab/nat.sh` (pqverify COMPLIANT with mediation) |
| Ephemeral key reuse | Prohibited | strongSwan creates a fresh KE object per exchange | strongSwan | Code review item (M1) |
| Firmware/software signing | LMS/XMSS (CNSA 2.0) | **Not implemented yet** (release artefacts) | — | Roadmap M4 |

Profile sources:

* NSA CNSA 2.0 FAQ: ML-KEM-1024 and ML-DSA-87 at all classification levels, with AES-256
  and SHA-384/512.
* draft-guthrie-cnsa2-ipsec-profile-04 (NSA, July 2026).
* draft-ietf-ipsecme-ikev2-mlkem (in the RFC Editor queue).
* draft-ietf-ipsecme-ikev2-pqc-auth.

These are Internet-Drafts. Re-check the transform rules when they become RFCs:
`internal/cnsa2/profile.go` is the only file that should need to change.

### Transition timeline (why now)

NSA's CNSA 2.0 schedule:

* Traditional networking equipment (VPNs, routers): support and prefer CNSA 2.0 by 2026,
  exclusive use by 2030.
* From 1 January 2027, new NSS acquisitions must support CNSA 2.0.

pqmesh is "exclusive use" from day one. It has no non-CNSA proposal to prefer *over*.

## FIPS 140-3

| Item | Value |
|---|---|
| Module | OpenSSL FIPS Provider, **CMVP certificate #5586**, FIPS 140-3, overall level 1 |
| Validated version | **3.5.9** (security policy, Table 2). `FIPS_TAG` in `third_party/build-openssl.sh` builds exactly this tag |
| Validation | Initial 2026-11-13 (Lightship Security), sunset 2031-11-12 |
| Approved services pqmesh uses | ML-KEM KeyGen/EncapDecap, ML-DSA KeyGen/SigGen/SigVer, AES-GCM, HMAC-SHA2-384, KAS-ECC-SSC (P-384), DRBG, HKDF |
| Tested operating environments (per SP) | Ubuntu 22.04/24.04, Debian 11/12, FreeBSD 13/14, Windows 10 / Server 2025, macOS 15.5 (Apple M4), with and without PAA |
| How pqmesh loads it | `openssl.cnf` activates only `fips` + `base`. strongSwan `openssl.fips_mode=1` refuses to start without it. `fipsinstall -self_test_onload` runs on every container start |
| libcrypto | 3.5.10 (the latest 3.5 LTS patch). The provider is the validated 3.5.9 build, which the OpenSSL FIPS module policy allows |

### Caveats (read these)

1. **pqmesh is not a validated module, and neither is strongSwan.** The accurate claim
   is: *"uses a FIPS 140-3 validated cryptographic module (CMVP #5586) for all
   cryptographic operations."* A product-level validation (for example as part of a CSfC
   or Common Criteria evaluation) is separate work.
2. **The IKEv2 KDF (SP 800-135) runs outside the module.** strongSwan builds SKEYSEED and
   prf+ from the module's HMAC and HKDF primitives. Certificate #5586 lists no
   SP 800-135 IKEv2 KDF. For a formal claim you would need a CAVP CVL for strongSwan's
   IKEv2 KDF implementation, or an assessor's acceptance that the KDF is built from
   approved primitives. The same applies to how RFC 9370 mixes ML-KEM and ECDH shared
   secrets; SP 800-56C allows hybrid key combination.
3. **Operating environment.** Opengear OS, the CM8100's ARMv7 CPU and container runtimes
   are not tested OEs on #5586. Running the unmodified provider there relies on the
   CMVP's vendor-affirmation / porting rules in the Implementation Guidance. Confirm this
   with your lab. The OM1200/OM2200 run x86_64, which is closer to the tested Ubuntu
   24.04 OE: the container image uses Ubuntu 24.04 userland, but the kernel is
   Opengear's.
4. **Kernel XFRM data plane.** In `kernel` mode, ESP is computed by the host kernel's
   crypto API, which is *outside* #5586. Use it only on hosts whose kernel crypto module
   is itself validated (for example RHEL in FIPS mode). Otherwise use `libipsec`, the
   default in Docker.
5. **Registered is not the same as usable.** strongSwan's openssl plugin registers
   non-approved algorithms (MD5, ChaCha20, Camellia…). It never configures them, and the
   FIPS provider refuses them at runtime. `pqverify` proves this with a live negative test
   (X25519 refused), and `lab negative` shows charon's X25519 attempt failing.
6. **FIPS indicator.** OpenSSL 3.5's per-operation approved-service indicator is not yet
   queried by strongSwan. The module runs with its default strict checks. Logging the
   indicator is roadmap item M1.
7. **AES-GCM IV construction (IG C.H).** strongSwan builds each ESP and IKE GCM nonce
   itself: a per-SA salt from the IKE key derivation plus a 64-bit sequential IV
   (RFC 4106). It passes that nonce to the module. OpenSSL can't itself guarantee that
   externally supplied GCM IVs are unique, so the FIPS indicator logic upstream treats
   them as the caller's responsibility. Key/IV uniqueness rests on strongSwan's
   sequential IV generator and on keys that are fresh per SA. Your lab must accept this
   construction under IG C.H (the IPsec/IKEv2 scenario). Patch 0002 only changes *when*
   the module keys its contexts, not the nonce.
8. **Kernel data plane certificates.** The kernel mode (caveat 4) can be FIPS-backed on
   distributions whose kernel crypto API is validated, for example *Red Hat Enterprise
   Linux 9 Kernel Cryptographic API*, CMVP #5034 (FIPS 140-3), or *Rocky Linux 9 Kernel
   Cryptographic API*, #5113. Check that the certificate covers your exact kernel build
   and that the system runs in FIPS mode.
9. **The lab uses the `save-keys` plugin** to decrypt captures. It is lab-only:
   production builds omit it (`LAB=0`), and `pqverify` FAILs if it is loaded unless
   `--allow-lab-keylog` is passed.
10. **Control-plane source-IP authentication** depends on anti-spoofing (see
   ARCHITECTURE.md). `pqverify` checks for it, and Opengear firewall reloads could remove
   the rule. The agent repairs the rule within 2 seconds, and the container's audit loop
   re-runs `pqverify` every 15 minutes (`PQMESH_AUDIT_INTERVAL`); a NOT COMPLIANT result
   turns the container unhealthy.
11. **Single sign-on for administrators** (optional, docs/SSO.md). SAML and OIDC
   signatures are verified in the FIPS provider, and session IDs, nonces and PKCE
   verifiers come from its DRBG. XML canonicalisation and JSON parsing are plain Go code
   (data handling, no cryptography). The OIDC back-channel (discovery, keys, token
   exchange) uses Go's TLS, which is outside #5586: pin the IdP keys (`--jwks-file`) and
   route the token endpoint through a FIPS-validated TLS proxy if your assessor requires
   it, or use SAML, which has no back-channel. Browser traffic to the admin UI runs inside
   the CNSA 2.0 tunnels. SSO only gates the admin UI; device authentication is unchanged.
12. **Enrolment with join tokens** (optional): the device's request is signed with the
   token's one-time ML-DSA-87 key and verified, the issued certificate is checked against
   the CA, all in the FIPS provider. The CA fingerprint in the token and the join key's
   ID are SHA-384 values compared as data. The request and answer travel unencrypted
   on the underlay: they carry a CSR, certificates, the CRL and the control node's
   overlay address, no secrets; the rest of the netmap arrives through the tunnel.
   A token holds a private key: handle it like a password (single-use, short expiry).
13. **Windows (experimental).** IKE (ML-KEM-1024 key exchange, ML-DSA-87 authentication,
   the IKE SA's AES-256-GCM) runs in charon-svc with the OpenSSL FIPS provider (#5586,
   cross-built with MinGW; Windows is not among its tested operational environments).
   ESP is computed by the Windows IPsec driver with Windows' kernel crypto (CNG), as in
   caveat 4: outside #5586, covered by Microsoft's own validation of that module for
   your Windows build. `pqverify` on Windows reports the data plane as such.

## Verification procedure

1. On every node, run `pqverify --json report.json`. Exit code 0 means compliant. Archive
   the JSON.
2. Optionally, take a span-port capture and run `pqverify --no-host --pcap wire.pcap`.
   This checks the offered and selected proposals, notifies, IKE_INTERMEDIATE presence,
   IP fragmentation and plaintext leaks without any keys.
3. In the lab only, `lab/lab.sh verify` adds decryption, which proves ML-KEM-1024 KE
   payloads and ML-DSA-87 AUTH/CERT payloads on the wire.
4. Negative control: `lab/lab.sh negative` must report NOT COMPLIANT.

Evidence from the reference run is in `docs/evidence/`:

* `lab-verify.txt`: 3 nodes and the wire capture, all COMPLIANT.
* `lab-negative.txt`: a classical downgrade detected at the config, live and wire layers,
  and X25519 refused by the FIPS provider.
* `opengear-entrypoint-verify.txt`: the Docker entrypoint in Opengear mode (ports
  4510/4511, libipsec, anti-spoof rule, no lab plugins), from the simulated OM2200.
* `opengear-cm8100-armv7-verify.txt`: the same, from the simulated CM8100 running real
  ARMv7 binaries.
* `opengear-sim.txt`: the Opengear simulator, with an OM2200 and a CM8100 running real
  ARMv7 binaries. Covers port conflicts, firewall reloads, cellular failover and
  spoofing, plus the 5G stage (carrier-grade NAT, a 60 s outage with NAT re-mapping, data budget). 23/23.
* `bench-libipsec.txt`: a throughput run (see PERFORMANCE.md).
* `soak-2h-61-devices.md` (and `.log`): 61 devices (10 servers, 50 appliances on an
  emulated 5G link behind carrier NAT, the control node) for 2 hours with injected
  outages, crashes, firewall reloads, enrolments, removals, renewals and rule changes:
  100% of 5,824 checks passed, every failure recovered, no leaks, 61/61 COMPLIANT at
  the end.
* `sso-interop.txt`: admin sign-in through a Shibboleth-style SAML IdP (pysaml2 with
  xmlsec1) and an OpenID provider (jwcrypto), including the refusals (tampering,
  unsigned, SHA-1, wrong audience, `alg=none`, expired).
