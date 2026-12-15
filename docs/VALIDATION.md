# Validating pqmesh

Everything pqmesh claims is checked by scripts in this repository. This page says
what each check proves, how to run all of them on your own machine, and what still
needs real hardware.

## One machine, every check

You need one Ubuntu 24.04 LTS machine (bare metal or a VM) with root.

| Size | For |
|---|---|
| 4 vCPU, 8 GB RAM, 40 GB disk | `scripts/validate-all.sh` |
| 8 vCPU, 16 GB RAM | `lab/soak.sh` with 60+ devices |

The stock Ubuntu kernel has the IPsec (ESP/XFRM) and network-emulation features the
labs use. Docker needs internet access to Docker Hub for the multi-arch base images.

```bash
git clone https://github.com/bstinchcomb1/pqmesh && cd pqmesh
sudo scripts/setup-validation-host.sh   # packages, Go, Docker + buildx + binfmt, ARMv7 stage
make toolchain LAB=1                    # OpenSSL FIPS provider + strongSwan (LAB=1: session-key
                                        # export for the wire proof; never use it in production)
sudo scripts/validate-all.sh            # every stage below; writes validation/report.md
sudo DATAPLANE=kernel lab/lab.sh up && sudo lab/lab.sh verify && sudo lab/lab.sh down
sudo HOURS=8 lab/soak.sh run            # the long soak; writes /tmp/pqmesh-soak/report.md
```

## What `validate-all.sh` checks

| Stage | Proves |
|---|---|
| `go` | Formatting, `go vet`, every unit test under the race detector, builds for Linux, macOS, Windows and FreeBSD (amd64/arm64/armv7) |
| `lint` | shellcheck on every script; workflow and compose files parse; man pages lint clean (mandoc) |
| `pins` | OpenSSL and strongSwan sources are exactly the pinned commits |
| `toolchain` | The FIPS provider passes its self-tests and integrity check; versions match CMVP #5586 |
| `lab` | Three nodes build CNSA 2.0 tunnels; pqverify is COMPLIANT on every node and on the decrypted wire capture (ML-KEM-1024, ML-DSA-87); a deliberate downgrade (P-256, AES-128, X25519) is detected as NOT COMPLIANT |
| `scenarios` | ACL changes, node removal and enrolment propagate within seconds; the agent repairs an operator's `swanctl --load-conns` and a charon crash; the CA refuses a classical (ECDSA) CSR; the API is not reachable outside the mesh; a renewed certificate reaches the node and is used to re-authenticate |
| `sso` | Admin sign-in through independent implementations: a SAML IdP (pysaml2, signing with xmlsec1) set up like Shibboleth's defaults, and an OpenID provider (jwcrypto): RS256/PS256/ES384 tokens, signed Response or assertion, group mapping and provisioning; tampering, unsigned, SHA-1, wrong audience, `alg=none`, expired and non-admin users are refused |
| `opengear` | Simulated OM2200 (x86) and CM8100 (real ARMv7 binaries under QEMU) appliances: built-in IPsec on 500/4500, firewall reloads, wired-to-cellular failover, spoofing, and a 5G backhaul: carrier-grade NAT, latency, loss, a 1428-byte path, a 60 s outage with NAT re-mapping, and a measured data budget |
| `docker` | The image builds, contains only the FIPS provider, refuses X25519, and passes the Docker-based Opengear simulation |
| `dist` | Release tarballs for amd64, armv7, arm64 and the full source bundle, with SHA-384 sums |
| `install` | `install.sh` from the amd64 tarball on a clean Ubuntu 24.04 container, then a COMPLIANT pqverify |
| `systemd` | Two containers running real systemd: installed from the tarball, enrolled, tunnel up, pqverify timer, charon and agent crash recovery, stop/start |

A stage whose prerequisites are missing reports SKIP and says why; it never reports
PASS.

## The soak (`lab/soak.sh`)

The soak runs 10 wired servers, 50 appliances on emulated 5G behind carrier-grade
NAT, and the control node. Each device runs the production container entrypoint in
its own namespaces, restarted on exit like Docker's restart policy.

* **Traffic checks every few seconds:** jump server to appliance (the admin path),
  appliance to server, server to server, and any device to the control node.
* **A failure every 90 s:** radio outages that outlive the NAT mapping, modem
  re-attach with a new address, firewall reloads, charon and agent crashes, devices
  leaving and enrolling, ACL changes, certificate renewals. The control node restarts
  every hour.
* **Faster key rotation:** 24× by default, so 8 hours covers 8 days of rekeys and
  re-authentications.
* **Resource sampling every minute:** memory, file handles and threads per process,
  to catch leaks.

The report gives pass rates (checks inside an injected failure window are listed
separately), recovery times per failure type, resource growth, compliance at the
end, and 5G data per appliance. It passes when the pass rate is at least 99.5%,
every failure recovers within 150 s, nothing leaks, and every device is COMPLIANT.

Reference run (`docs/evidence/soak-2h-61-devices.md`): 2 hours, 61 devices, 93 injected
failures. 100% of 5,824 counted checks passed; outages recovered in 15 s median and 43 s
at worst after the radio came back, crashes in 0 to 2 s; no process grew; 61/61 COMPLIANT
at the end. Do not edit `lab/soak.sh` while it runs: bash reads the script as it goes.

Options: `SERVERS`, `APPLIANCES`, `HOURS` (or `DURATION` in seconds), `ACCEL`,
`CHAOS_EVERY`, `KEEP=1` to leave the devices running for inspection. The `soak`
GitHub workflow runs it weekly and on demand (GitHub-hosted runners stop a job at 6
hours).

## Only real hardware can tell you

* **Opengear OS:** whether its Docker allows `--device /dev/net/tun` and
  `--cap-add NET_ADMIN`, how its firewall reloads behave, and Lighthouse
  integration. Run the image and `pqmesh-entrypoint verify` on one appliance.
* **Your carrier:** its real NAT timeouts and MTU, and whether it is IPv6-only
  (464XLAT). Check `ip link show wwan0` and watch the first day's data use.
* **CM8100 performance:** QEMU timing means nothing. Run `lab/bench.sh` on the
  device's tunnel.
* **A FIPS-certified kernel:** for the kernel data plane to count as FIPS, run the
  kernel lab on RHEL 9 or Rocky Linux 9 (see COMPLIANCE.md).
* **GitHub Actions:** the workflows run for the first time on the first push.
