# pqmesh on Windows (experimental)

Status: **experimental**. The Windows build compiles and packages (OpenSSL with the FIPS
provider, strongSwan's Windows service, the pqmesh agent); the first tests on real
Windows 10 hardware are in progress. Do not rely on it yet.

## How it works

| Part | Linux | Windows |
|---|---|---|
| IKE (ML-KEM-1024, ML-DSA-87) | charon, OpenSSL FIPS provider | `charon-svc.exe`, the same OpenSSL FIPS provider (`fips.dll`) |
| ESP (AES-256-GCM) | libipsec in charon (FIPS provider) or the kernel | the Windows kernel's IPsec, configured through the Windows Filtering Platform (strongSwan's `kernel-wfp`); AES-GCM from Windows CNG, which has its own FIPS 140 validation |
| Overlay address | on `lo` | on a "pqmesh" adapter (Microsoft KM-TEST Loopback Adapter, in-box driver), created by `pqmeshd install-adapter` |
| Overlay route | `unreachable 100.96.0.0/12` | `100.96.0.0/12` to the loopback adapter: anything without an IPsec policy ends there |
| IKE ports | 500/4500 | 500/4500: Windows decapsulates ESP-in-UDP only on 4500, so install.ps1 stops and disables Windows' own IKE service (IKEEXT); Windows' built-in IKEv2/L2TP VPN client does not work meanwhile |
| Agent control socket | Unix socket, root only | `tcp://127.0.0.1:4502` (strongSwan on Windows has no Unix sockets) |

Compliance differences, for COMPLIANCE.md: ESP uses a second FIPS-validated module
(Windows CNG) instead of the OpenSSL provider, and charon's VICI listens on loopback TCP,
which any local user can reach, where on Linux only root can. Both are on the list
to address (option B in PLATFORMS.md moves ESP into OpenSSL; a named pipe would replace
the TCP socket).

## Building

On Linux with MinGW-w64 (`gcc-mingw-w64-x86-64`):

```bash
# OpenSSL 3.5.10 (libcrypto) and the FIPS provider from 3.5.9, for Windows
./Configure mingw64 --cross-compile-prefix=x86_64-w64-mingw32- --prefix=C:/pqmesh/openssl \
    --libdir=lib enable-fips no-tests no-docs shared && make
# strongSwan 6.2.0 + pqmesh patches: one monolithic charon-svc.exe
./configure --host=x86_64-w64-mingw32 --prefix=C:/pqmesh/strongswan --disable-defaults \
    --enable-monolithic --enable-static --disable-shared --enable-svc --enable-ikev2 \
    --disable-ikev1 --enable-swanctl --enable-vici --enable-openssl --enable-nonce \
    --enable-pem --enable-pkcs8 --enable-x509 --enable-constraints --enable-revocation \
    --enable-pubkey --enable-socket-win --enable-kernel-wfp --enable-kernel-iph \
    --with-swanctldir=swanctl --with-strongswan-conf=strongswan.conf \
    --disable-dependency-tracking && make
GOOS=windows GOARCH=amd64 go build ./cmd/pqmeshd ./cmd/pqverify
```

`deploy/windows/` holds the configuration files and the scripts below.

## Installing and testing

1. Unpack the bundle, open PowerShell **as administrator** in it, then
   `Get-ChildItem -Recurse . | Unblock-File` and
   `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Name <device-name>`.
   It installs to `C:\pqmesh`, runs the FIPS self-tests (`fipsinstall`) and checks that
   a non-approved algorithm (X25519) is refused, creates the "pqmesh" adapter, stops
   Windows' IKE service (IKEEXT), opens UDP 500 and 4500 in Windows Firewall for
   `charon-svc.exe`, and creates the device key. Its log is `C:\pqmesh\log\install.log`,
   copied to `.\logs` in the bundle; the certificate request is copied there as
   `<device-name>.csr`.
2. On the control node: `pqmesh-control sign --csr <device-name>.csr --name <device-name>
   --endpoint <PC address>`, then copy the issued
   `<device-name>.netmap.json` to `C:\pqmesh\etc\netmap.json`.
3. `start.ps1` starts charon-svc (in its own window) and the agent; `test.ps1`, in a
   second elevated PowerShell, checks the tunnel and writes `C:\pqmesh\log\test.log`.
   Both are in the bundle and in `C:\pqmesh`; run from the bundle, `test.ps1` also copies
   its log, `charon.log` and `pqmeshd.log` to `.\logs` there, which can be read without
   elevation (`C:\pqmesh` is restricted to Administrators and SYSTEM).

## Joining with a token

`install.ps1 -Name alice-pc -Join '<token>'` installs and enrols in one step (the token
from `pqmesh-control authkey --create`); then run `C:\pqmesh\start.ps1`. Without
`-Join`, enrol by hand as described above.

## How it differs from Linux

* **No trap policies.** strongSwan's Windows backend installs an on-demand (trap)
  policy as a Windows Filtering Platform block filter and leaves it in place once the
  tunnel is up; a block filter in any sublayer beats the tunnel's own filter, so every
  packet would be dropped. On Windows the agent therefore keeps a tunnel up to every
  peer it is allowed to reach and can dial, and waits for peers it cannot dial (behind
  carrier NAT) to dial in. Without a tunnel, overlay traffic still ends at the pqmesh
  loopback adapter and is dropped (`pqverify` checks the route: overlay-fail-closed).
* **ESP runs in the Windows kernel.** IKE (ML-KEM-1024, ML-DSA-87) runs in charon with
  the OpenSSL FIPS provider; the ESP packets themselves are encrypted by Windows'
  IPsec driver (AES-256-GCM, Windows' own validated kernel crypto), as the Linux
  kernel does in kernel mode. See COMPLIANCE.md.
* **Port rules** need no drop policy: traffic outside the allowed services has no SA
  and ends at the loopback adapter.
* **Permanent ARP entries.** Nothing answers ARP on a loopback adapter, and Windows
  routes around a next hop whose ARP entry is "Unreachable": it would send overlay
  traffic out of the default route, from the wrong source address. The agent keeps
  permanent ARP entries (MAC 02-00-00-00-00-01) for the control node, which serves as
  the overlay gateway, and for every peer, and routes the overlay range and subnet
  routes via that gateway. `pqverify` checks this (overlay-fail-closed).
* **Subnet routes and split DNS** (docs/ROUTES.md): routed networks go to the pqmesh
  adapter, except networks the PC is directly on; internal domains get NRPT rules
  (comment `pqmesh`; remove them with
  `Get-DnsClientNrptRule | Where-Object Comment -eq pqmesh | Remove-DnsClientNrptRule -Force`).
* **IP forwarding.** strongSwan's Windows route code calls `EnableRouter`, which turns on
  IP forwarding for the PC while charon runs (it ends when charon stops). Decapsulated
  tunnel traffic currently depends on it. Treat a Windows device as you would a router on
  networks you do not trust; replacing this is on the list before Windows leaves
  experimental.

## Not done yet

* Running both as Windows services at boot (charon-svc already is one; the agent needs
  a service wrapper).
* `pqverify` checks for Windows (most host checks are Linux-specific).
* An installer (MSI) and code signing.
