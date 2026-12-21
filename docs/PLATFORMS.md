# Platforms

| Platform | IKE daemon | ESP data plane | Overlay IP | Status |
|---|---|---|---|---|
| Linux (servers, desktops) | charon | kernel XFRM *or* libipsec/TUN | `lo` /32 | **Working**: `.deb`, `.rpm`, tarball; systemd; tray app; split DNS through systemd-resolved |
| Docker (any Linux host) | charon in the container | libipsec/TUN (default) | host `lo` /32 (host networking) | **Working**: amd64 image built and run through the Docker Opengear simulator; arm64/arm/v7 images are built by CI |
| Opengear OM1200/OM2200 (x86_64) | Docker `linux/amd64` | libipsec/TUN | as Docker | Ready to try on hardware |
| Opengear CM8100 (ARMv7) | Docker `linux/arm/v7` (native) | libipsec/TUN | as Docker | Ready to try on hardware |
| macOS (Apple silicon) | charon (kernel-pfroute + kernel-libipsec, utun) | libipsec | `lo0` alias | **Source only** (no download yet): `.pkg`, launchd, menu-bar app, pf anti-spoof, `/etc/resolver` split DNS ([MACOS.md](MACOS.md)) |
| Windows 10/11 | charon-svc (kernel-iph + kernel-wfp) | Windows native IPsec (WFP, CNG) | "pqmesh" loopback adapter | **Supported** from 0.1.0: installer, services, tray app, NRPT split DNS ([WINDOWS.md](WINDOWS.md)) |

The OpenSSL FIPS provider's own tested OEs include Ubuntu 24.04, Windows 10 / Server 2025
and macOS 15.5. That makes the macOS and Windows ports a good fit for the FIPS story.

## Linux

Use the build scripts in `third_party/` and the `strongswan.conf.in` template. Pick a data
plane:

* `@KERNEL@ = kernel-netlink`: kernel XFRM. Use it only with a FIPS-validated kernel
  crypto module (see COMPLIANCE.md caveat 4).
* `@KERNEL@ = kernel-libipsec kernel-netlink`: userspace ESP. **The order matters**:
  charon uses the first IPsec backend that registers.

For libipsec, `pqmeshd` installs and maintains the anti-spoof rule
(`iptables -t raw ... -s <overlay> ! -i ipsec0 -m addrtype ! --src-type LOCAL -j DROP`)
and the fail-closed overlay route automatically.

## Docker and Opengear

Opengear's OM1200/OM2200 run standard Docker on x86. The CM8100 runs ARMv7 containers
natively, with 2 cores and 2 GB RAM, and can emulate amd64. **Use the native arm/v7
image on the CM8100.** Emulated crypto is slow, and it moves the module even further from
a tested OE.

### Build (multi-arch)

```bash
docker buildx build --platform linux/amd64,linux/arm/v7 \
    -f deploy/docker/Dockerfile -t registry.example/pqmesh:0.1 --push .
```

The image builds OpenSSL (with the FIPS provider from the validated tag) and strongSwan
natively per platform, cross-compiles the static Go binaries, and ships a minimal Ubuntu
24.04 runtime. For arm64 and arm/v7 that native build runs under emulation and takes hours.
Releases instead take OpenSSL and strongSwan from the cross-compiled release tarballs
(`scripts/make-dist.sh`), which takes minutes:

```bash
mkdir -p deploy/docker/prebuilt
for a in amd64 arm64 armv7; do scripts/make-dist.sh v0.1.2 $a dist; done
cp dist/pqmesh-v0.1.2-linux-*.tar.gz deploy/docker/prebuilt/
docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 --build-arg TOOLCHAIN=prebuilt \
    -f deploy/docker/Dockerfile -t registry.example/pqmesh:0.1.2 --push .
```

Either way the image holds no FIPS module configuration from the build machine: the
entrypoint runs the provider's self-tests and writes it on the host that runs the
container, at every start.

### Run on the appliance

```bash
# 1. key + CSR (the key stays in the volume)
docker run --rm -v pqmesh-state:/var/lib/pqmesh -e PQMESH_NAME=og-site42 \
    registry.example/pqmesh:0.1 keygen > og-site42.csr

# 2. admin side
pqmesh-control sign --state /var/lib/pqmesh-control --csr og-site42.csr --name og-site42 \
    --endpoint <appliance WAN IP> --ike-port 4511 --tag tag:opengear
#    -> copy issued/og-site42.netmap.json into the volume as netmap.json

# 3. run (or: docker compose -f deploy/docker/compose.opengear.yml up -d)
docker run -d --name pqmesh --restart unless-stopped \
    --network host --cap-add NET_ADMIN --device /dev/net/tun \
    -e PQMESH_IKE_PORT=4510 -e PQMESH_NATT_PORT=4511 \
    -v pqmesh-state:/var/lib/pqmesh --memory 256m --cpus 1 \
    registry.example/pqmesh:0.1

# 4. compliance (the container audits itself every 15 min; HEALTHCHECK reads the result)
docker exec pqmesh pqmesh-entrypoint verify
```

Opengear-specific notes:

* **Ports.** The appliance's built-in IPsec tunnels may own UDP 500/4500. Move pqmesh to
  4510/4511 and enrol it with `--ike-port 4511`. Peers then dial 4511 NAT-T style.
  `swancfg` also sends from the local NAT-T port, because charon floats any exchange
  whose local port is 500 to remote port 4500. The lab's node-b runs this exact profile.
* **Host networking** puts the overlay /32 on the appliance's `lo`, and the anti-spoof
  rule in the appliance's raw table. Check that Opengear firewall reloads keep the rule.
  The agent restores it within 2 s, and the next 15-minute audit flags the container
  unhealthy if it is ever missing.
* **`/dev/net/tun`** must exist on the appliance. If it does not, `PQMESH_DATAPLANE=kernel`
  uses the appliance kernel's XFRM. That moves ESP crypto out of the FIPS boundary
  (COMPLIANCE.md caveat 4).
* **5G/LTE backhaul.** Set `PQMESH_MTU=1280` and `PQMESH_KEEP_UP`, and enrol without an
  endpoint when the appliance is behind carrier NAT. See OPERATIONS.md "Cellular
  backhaul" for the reasons and the measured data budget.
* **Health check cost.** HEALTHCHECK runs every minute but only checks that charon
  answers and the agent runs (no network traffic, no self-tests). The full pqverify
  audit, which runs the FIPS self-tests, runs every `PQMESH_AUDIT_INTERVAL` (15 min).
* **Cellular failover.** The anti-spoof rule is scoped to the overlay CIDR, so it does
  not interfere with the asymmetric routing Opengear failover can produce. A global
  strict `rp_filter` could, which is why the entrypoint does not use it.
* **Lighthouse.** Pushing the image and the netmap bundle from Lighthouse (NetOps-module
  style) is roadmap item M3.
* **Resources.** One libipsec node with a few peers uses tens of MB. Cap it at 256 MB on
  the CM8100.

### No hardware? Use the simulator

See [OPENGEAR-SIM.md](OPENGEAR-SIM.md). It covers fake OM2200/CM8100 appliances (the
CM8100 with real ARMv7 binaries), the built-in IPsec holding 500/4500, firewall
reloads, cellular failover and spoofing. It runs as a netns lab, or as a Docker Compose
stack built from the production image.

## macOS

Built and tested in CI on Apple silicon; see [MACOS.md](MACOS.md). charon uses
kernel-pfroute and kernel-libipsec on a `utun` device; the overlay address is a `lo0`
alias; pf drops overlay-sourced packets arriving outside the tunnel. A NetworkExtension
(`NEPacketTunnelProvider`) build, and signing and notarization, are later steps.

## Windows

Option A is built (see [WINDOWS.md](WINDOWS.md)); option B stays on the roadmap.

* **A. charon-svc with kernel-wfp.** IKE runs in charon with the OpenSSL FIPS provider
  (ML-KEM and ML-DSA happen here). ESP runs in Windows' native IPsec via WFP, with
  AES-256-GCM from CNG, which is itself FIPS-validated. strongSwan documents known
  limitations for kernel-iph/kernel-wfp. Expect patches.
* **B. libipsec with Wintun.** This keeps everything in the one module, but libipsec
  needs a Windows TUN backend. That is an upstream-sized patch.

VICI on Windows runs over `tcp://127.0.0.1:4502`, which `internal/vici` already supports.
