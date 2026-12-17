# pqmesh on Windows

Status: **supported** from 0.1.0 (x64). Tested on Windows 10 (22H2) and, in CI, on
Windows Server 2022; Windows 11 is expected to work.
The installer is not code-signed yet, so SmartScreen warns before it runs
("More info", then "Run anyway").

## Install

Run `pqmesh-<version>-windows-x64-setup.exe`. It asks no questions: it installs to
`C:\pqmesh`, sets the PC up and puts the pqmesh icon in the notification area.

To connect, copy the join token or sign-in link your administrator sent you, click
the pqmesh icon and choose **Sign in (paste from clipboard)**. A token connects
straight away; a link opens your browser to sign in with your organisation's
account. After that the icon is the whole interface:

| Icon | Meaning |
|---|---|
| green | connected |
| amber | not signed in yet, signing in, or connecting |
| grey | disconnected (you switched it off), or the service is not running |
| red | a problem; hover for the message |

The menu has the **Connected** switch, **Copy my address** and the version.
Quitting the tray app leaves the connection up; the services run without it.

**For administrators**: bake the enrolment into the install, so users do
nothing at all:

```powershell
pqmesh-0.1.1-windows-x64-setup.exe /S /JOIN=pqml1....   # silent, with a sign-in link
pqmesh-0.1.1-windows-x64-setup.exe /JOIN=pqj1....       # a join token
```

or put the token or link in a file `pqmesh-join.txt` next to the installer. A
sign-in link holds no secret and can go to everyone (`pqmesh-control login-link`); a
join token is a secret (`pqmesh-control authkey --create`, single use unless
`--reusable`).

From any terminal opened after the install (the installer puts `C:\pqmesh\bin` on
the PATH; no elevation needed): `pqmeshd status`, `pqmeshd connect`,
`pqmeshd disconnect`, `pqmeshd login <link>`, `pqmeshd join <token>`, and `pqverify`
for the compliance report.
Uninstall from Settings > Apps; the device's key stays in `C:\pqmesh\etc` unless
you delete it.

### What the installer changes

`pqmeshd install` (which the installer runs, and which you can run again after
unpacking the zip to `C:\pqmesh`):

* runs the FIPS provider's self-tests (`fipsinstall`) and checks that a
  non-approved algorithm (X25519) is refused;
* restricts `C:\pqmesh` to Administrators and SYSTEM (users can run the programs
  in `bin`), and `C:\ProgramData\pqmesh` (the local API token) to Administrators,
  SYSTEM and the person signed in at the console, which is what lets the tray app
  work without elevation;
* creates the "pqmesh" network adapter (Microsoft KM-TEST Loopback Adapter, an
  in-box driver);
* stops and disables Windows' own IKE service (IKEEXT), which holds UDP 500/4500;
  Windows' built-in IKEv2/L2TP VPN client does not work while pqmesh is installed;
* allows UDP 500 and 4500 to `charon-svc.exe` in Windows Firewall;
* creates two services that start at boot and restart on failure:
  `pqmesh-charon` (strongSwan) and `pqmesh` (the agent, `pqmeshd service`);
* starts the tray app at every sign-in;
* adds `C:\pqmesh\bin` to the system PATH and sets `PQMESH_HOME=C:\pqmesh`, for
  terminals opened afterwards.

`pqmeshd uninstall` undoes all of it and sets IKEEXT back to manual start.
Logs: `C:\pqmesh\log\pqmeshd.log` and `charon.log`.

## How it works

| Part | Linux | Windows |
|---|---|---|
| IKE (ML-KEM-1024, ML-DSA-87) | charon, OpenSSL FIPS provider | `charon-svc.exe`, the same OpenSSL FIPS provider (`fips.dll`) |
| ESP (AES-256-GCM) | libipsec in charon (FIPS provider) or the kernel | the Windows kernel's IPsec, configured through the Windows Filtering Platform (strongSwan's `kernel-wfp`); AES-GCM from Windows CNG, which has its own FIPS 140 validation |
| Overlay address | on `lo` | on a "pqmesh" adapter (Microsoft KM-TEST Loopback Adapter, in-box driver), created by `pqmeshd install-adapter` |
| Overlay route | `unreachable 100.96.0.0/12` | `100.96.0.0/12` to the loopback adapter: anything without an IPsec policy ends there |
| IKE ports | 500/4500 | 500/4500: Windows decapsulates ESP-in-UDP only on 4500, so the installer stops and disables Windows' own IKE service (IKEEXT); Windows' built-in IKEv2/L2TP VPN client does not work meanwhile |
| Agent control socket | Unix socket, root only | `tcp://127.0.0.1:4502` (strongSwan on Windows has no Unix sockets) |

Compliance differences, for COMPLIANCE.md: ESP uses a second FIPS-validated module
(Windows CNG) instead of the OpenSSL provider, and charon's VICI listens on loopback TCP,
which any local user can reach, where on Linux only root can. Both are on the list
to address (option B in PLATFORMS.md moves ESP into OpenSSL; a named pipe would replace
the TCP socket).

## Building

On Linux with MinGW-w64 (`gcc-mingw-w64-x86-64`), autotools, Go and NSIS
(`apt install nsis`):

```bash
scripts/build-windows-installer.sh 0.1.1 dist
```

It cross-builds OpenSSL (with the FIPS provider) and strongSwan's `charon-svc`
from the pinned sources (`third_party/build-windows.sh`), the Go programs
(`pqmeshd`, `pqverify`, `pqmesh-tray`), then the installer and a zip of the same
`C:\pqmesh` tree.

## Testing

`C:\pqmesh\test.ps1`, in an elevated PowerShell, checks the services, the
adapter, routes and the tunnel, and writes `C:\pqmesh\log\test.log`.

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
* **No IP forwarding.** Unpatched strongSwan turns on IP forwarding for the whole PC
  (`EnableRouter`) whenever it adds a route, so the PC would route between its networks.
  pqmesh turns that off (`kernel-iph.enable_router = no`, patch 0005). Tunnel packets are
  decrypted on the interface they arrived on but are for the overlay address on the
  pqmesh adapter, so pqmeshd turns on *weak host receive* for the connected interfaces
  instead (`Get-NetIPInterface | ft InterfaceAlias, Forwarding, WeakHostReceive`). That
  lets them accept packets for this PC's own addresses without routing anything onward.
  It is set for the current boot only, and pqmeshd sets it again when it starts and when
  you join a new network. `pqverify` warns about any interface that still forwards
  (Hyper-V and WSL virtual switches do, on their own).

## Key renewal

Windows' kernel IPsec cannot hold two SAs for the same tunnel at once, which an
ordinary rekey needs. So on Windows each tunnel re-authenticates instead: every 35 to
45 minutes the old SAs are removed and new ones negotiated (new ML-KEM-1024 keys, a
gap of well under a second).

## Overlay address

The agent assigns the overlay address to the "pqmesh" adapter after charon-svc has
started. Upstream strongSwan only follows interface changes on Windows, so it would not
see that address until a restart, and the tunnel policy would never reach Windows (the
tunnel looks up, but nothing is encrypted and the pqmesh adapter drops the traffic:
fail closed). Patch 0004 makes it follow address changes too.

## Not done yet

* Code signing (the installer and programs are unsigned in 0.1.0).
* `pqverify` checks for Windows (most host checks are Linux-specific).
