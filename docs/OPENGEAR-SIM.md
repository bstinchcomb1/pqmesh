# Opengear simulator

We don't have Opengear hardware in CI. So pqmesh simulates the parts of an Opengear
deployment that actually affect it, and runs the **real** container entrypoint and
agent against them.

| Real appliance behaviour | How it is simulated | What must happen |
|---|---|---|
| OM1200/OM2200: x86_64 | x86 binaries | — |
| CM8100: ARMv7, 2 cores, 2 GB | **Real armhf binaries** (OpenSSL FIPS provider, strongSwan, Go agent) cross-compiled and run under QEMU user-mode; 256 MB memory cgroup | Same results as x86 |
| Built-in IPsec owns UDP 500/4500 | `ogsim ipsecd` binds both ports inside the appliance | pqmesh runs on 4510/4511; peers reach it there in both directions |
| Firewall config reloads wipe third-party rules | `ogsim fwreload` flushes the iptables raw table every 60 s | `pqmeshd` reinstalls the anti-spoof rule within its 2 s heal interval |
| Wired WAN plus cellular modem failover | Two uplinks (`eth0` wired LAN, `wwan0` via a "carrier" router); the test drops `eth0` mid-transfer | The tunnel survives via MOBIKE, the agent reports the new endpoint, and control updates the netmap |
| Untrusted networks | The carrier injects a plaintext packet that claims a peer's overlay address | Dropped |
| 5G backhaul | `ogsim radio` sits between the modem and the carrier: 30 ms ± 10 ms each way, 1% loss each way, a 1428-byte path that drops bigger packets and every IP fragment. The carrier adds carrier-grade NAT (random ports, 30 s UDP mappings, no inbound). The modem re-attaches with a new address. | Tunnels follow the re-attach behind the NAT. Servers reach the appliance because it dials out (`PQMESH_KEEP_UP`). TCP runs both ways with no packet over the path MTU. The idle data budget is measured. |
| Radio outage | The radio passes nothing for 60 s, longer than the NAT mapping lives | Everything recovers with no manual action, including on a new NAT port, and a control-plane change still arrives promptly |

## Two ways to run it

**1. netns simulator (Linux, root, no Docker). Runs in CI on every PR.**

```bash
sudo lab/lab.sh up                 # control + node-a + node-b
sudo lab/opengear-sim.sh run       # adds og-om2200 + og-cm8100, prints PASS/FAIL
sudo lab/lab.sh down
```

For the real-ARM CM8100, build the armhf stage once (CI does this too):

```bash
sudo apt-get install gcc-arm-linux-gnueabihf libc6-dev-armhf-cross qemu-user-static
CROSS=arm-linux-gnueabihf DESTDIR=/opt/pqmesh-armv7 third_party/build-openssl.sh /opt/pqmesh/openssl
CROSS=arm-linux-gnueabihf DESTDIR=/opt/pqmesh-armv7 third_party/build-strongswan.sh /opt/pqmesh/strongswan /opt/pqmesh/openssl
GOOS=linux GOARCH=arm GOARM=7 go build -o /opt/pqmesh-armv7/bin/ ./cmd/... ./tools/...
# qemu-arm must be registered with binfmt_misc (flag F); docker/setup-qemu-action does this
```

Without that stage, the CM8100 runs on x86 binaries, keeping its resource limits, and
the script says so.

Reference run: `docs/evidence/opengear-sim.txt`. All 23 checks pass, including the 5G stage, with real ARMv7
binaries.

One emulation artefact: QEMU user-mode can't translate netlink FIB-rule messages. The
emulated CM8100 therefore uses `PQMESH_ROUTING_TABLE=0`, which puts peer routes in the
main table. Real hardware keeps the default (table 220 plus a rule).

**2. Docker simulator (any Docker host, uses the actual image).**

```bash
docker build --target sim -f deploy/docker/Dockerfile -t pqmesh:sim .
deploy/opengear-sim/run.sh            # og-om2200 (amd64) + og-cm8100 (arm/v7 via QEMU binfmt)
OG_SKIP_ARM=1 deploy/opengear-sim/run.sh
```

Each fake appliance is the production image, plus an `*-os` sidecar that shares its
network namespace and plays the appliance OS (built-in IPsec and firewall reloads). The
`sim` image target only adds the `ogsim` tool. Never deploy it.

## What the simulator can't tell you

* Opengear OS specifics: Docker version, whether `--device /dev/net/tun` and
  `--cap-add NET_ADMIN` are permitted, how its firewall reloads really behave, and
  whether Lighthouse can push the image and the netmap bundle.
* Real CM8100 performance: QEMU timing is meaningless.
* Real carrier behaviour: actual CGNAT timeouts, MTUs and IPv6-only (464XLAT) networks
  vary by carrier and plan. The radio emulator uses deliberately unfriendly values.
  Check `ip link show wwan0` (MTU) on the appliance and watch the first day's data use.
* FIPS operational-environment acceptance for Opengear OS (COMPLIANCE.md caveat 3).

The first time you have an appliance, run:

```bash
docker run --rm ghcr.io/bstinchcomb1/pqmesh:0.1 version
```

Then do the [Docker/Opengear](PLATFORMS.md#docker-and-opengear) steps and finish with
`pqmesh-entrypoint verify`.
