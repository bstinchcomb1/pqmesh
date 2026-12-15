# Performance

pqmesh has two data planes. Pick one per node, based on where it runs and how much
traffic it carries.

| Data plane | ESP crypto runs in | Throughput | FIPS 140-3 boundary | Use it for |
|---|---|---|---|---|
| `kernel` (Linux XFRM) | The host kernel's crypto API (AES-NI/VAES) | Highest: line rate on most links; scales across cores with multiple peers | Only on kernels whose crypto module holds its own certificate (e.g. RHEL 9 Kernel Cryptographic API, CMVP #5034; Rocky Linux 9, #5113) | Servers, gateways, anything bandwidth-heavy |
| `libipsec` (userspace, TUN) | The OpenSSL FIPS Provider inside charon | Below 1 Gbit/s measured on a shared 2-vCPU VM (see below) | Everything stays in CMVP #5586 | Docker/Opengear (OOB management), macOS, hosts without a FIPS kernel |

Nodes on different data planes interoperate (CI runs `DATAPLANE=mixed`).

## Measured (lab sandbox)

From `lab/bench.sh` on a 2-vCPU Intel Xeon VM (2.3 GHz). **Both tunnel endpoints and
iperf3 share those 2 vCPUs**, so this is a pessimistic floor, not a peak. Full output
is in `docs/evidence/bench-libipsec.txt`.

| Test | Result |
|---|---|
| AES-256-GCM in the OpenSSL FIPS provider, 1 core, 1400-byte messages | **38–45 Gbit/s** |
| Underlay TCP, plaintext (veth/bridge ceiling) | 13–14 Gbit/s |
| pqmesh `libipsec`, TCP, 1 stream | **0.73 Gbit/s** |
| pqmesh `libipsec`, TCP, 4 streams | **0.72–0.87 Gbit/s** |

This sandbox's kernel has no ESP support, so the `kernel` data plane can't be measured
here. The CI job `lab (kernel)` and `lab (mixed)` run the same benchmark on GitHub
runners for every pull request and post the numbers in the job summary. Run
`lab/bench.sh` on your own hardware before you size a deployment.

### Where the time goes (libipsec)

We profiled the sending charon with `perf` during a transfer:

| Share | What |
|---|---|
| ~24 % | Scheduler wake-ups and context switches (thread handoffs, futexes) |
| ~13 % | `malloc`/`free`, including cross-thread frees contending on arena locks |
| ~10 % | Syscalls and copies (TUN read/write, UDP send/recv) |
| **~1.3 %** | AES-256-GCM encryption |

**The FIPS crypto is not the bottleneck.** libipsec's per-packet architecture is: one
packet per syscall, allocations per packet, and handoffs between threads.

## What pqmesh already does for throughput

* **strongSwan patch 0002** (`third_party/patches/strongswan/`). The openssl plugin used
  to fetch the cipher from the provider, allocate a context, and run the AES key
  schedule and GHASH setup **for every packet**. Now the cipher is fetched once and each
  SA keeps one keyed context per direction. Measured: +10–15 % single-stream libipsec
  throughput, and less IKE CPU. The bytes on the wire are unchanged, which the wire
  check confirms by decrypting with an independent AES-GCM implementation.
* **MTU/MSS 1400/1360** on overlay routes (kernel-netlink `mtu`/`mss`; the libipsec TUN
  device is 1400). TCP inside the tunnel never needs fragmentation or PMTU discovery.
  This holds even with IPv6 underlays and UDP encapsulation.
* **Replay window 1024** (kernel data plane). This tolerates the reordering that
  multi-queue NICs cause at multi-Gbit/s. With the default of 32, packets that arrive
  out of order get dropped as replays. (libipsec has a fixed 128-packet window.)
* **Rekey before sequence wrap.** Child SAs rekey after 2³¹ packets or 1 h, whichever
  comes first. At 10 Gbit/s, the 32-bit ESP sequence number would otherwise wrap in
  about 80 minutes, and libipsec has no ESN.
* **IKE cost is a one-off.** ML-KEM-1024 and ML-DSA-87 cost milliseconds per handshake.
  SAs last hours: IKE reauthenticates every 4 h, and children rekey hourly with
  ML-KEM-1024.

We also measured a patch that processes packets in the reading thread instead of
queueing them. It gave no gain, so it is not shipped.

## Tuning checklist

**Kernel data plane (servers):**
1. Use a FIPS-mode distribution kernel whose crypto module is validated, if you need a
   FIPS claim. Check that the certificate covers your kernel version.
2. `PQMESH_DATAPLANE=kernel` (Docker) or `install.sh --dataplane kernel`.
3. Each peer pair is one UDP/4500 flow, so a single tunnel is handled by one receive
   queue. Many peers spread across cores via RSS. For a single very-high-rate pair,
   consider multiple overlay subnets, or kernel `pcrypt`.
4. Keep the NIC MTU at 1500 or more. Jumbo frames on the underlay let you raise
   `kernel-netlink.mtu`.

**libipsec (containers, Opengear, macOS):**
1. Give charon dedicated cores. On a shared 2-vCPU host, the endpoints compete with
   each other and with the application.
2. Don't run packet captures on the same host while measuring. A `tcpdump` on the
   bridge cost about 20 % in the lab.
3. On the Opengear CM8100 (ARMv7, 2 cores), expect throughput well below the x86
   numbers. That is plenty for out-of-band management, and the console server's
   uplinks are usually 1 GbE or cellular anyway. Measure on the hardware with
   `lab/bench.sh`, or with iperf3 through the tunnel.

## Roadmap (userspace data plane)

These items keep crypto inside the FIPS provider while approaching kernel speeds:

* Batch I/O: `recvmmsg`/`sendmmsg` on the ESP socket, and multi-packet TUN reads.
* A multi-queue TUN (`IFF_MULTI_QUEUE`) with one worker per queue, plus per-SA worker
  affinity.
* `IFF_VNET_HDR` with GSO/GRO, so 64 KB segments go through the tunnel and ESP is
  segmented after encryption.
* Per-thread packet buffers, to get `malloc` out of the hot path.

Tracked as roadmap item M2b (see ROADMAP.md).
