# Configuration reference

Every setting pqmesh has, in one place. Settings live in four places:

| Where | What | How you change it |
|---|---|---|
| [Environment variables](#environment-variables) | how a process or container starts | the environment (Docker `-e`, a Kubernetes ConfigMap/Secret, systemd `Environment=`) |
| [Command-line flags](#command-line-flags) | the same, for the programs run directly | flags; `--help` on every command |
| [Control state](#settings-kept-in-the-control-state) | users, groups, rules, routes, DNS, SSO, tokens, ports | `pqmesh-control` commands or the web UI; devices learn changes from their next netmap |
| [Files](#files-and-paths) | keys, certificates, netmaps, charon's configuration | written by the programs; normally not edited by hand |

Secrets (the admin password, the CA passphrase, join tokens) can always come
from a file instead of the environment, which is what you want with Docker or
Kubernetes secrets and systemd credentials.

## Environment variables

### Container image (Docker, Kubernetes, Opengear)

The image's entrypoint (`deploy/docker/entrypoint.sh`) reads these. The first
argument picks the mode: `node` (default), `control`, `keygen`, `verify`,
`health`, `live`, `version` or `shell`.

**Both modes**

| Variable | Default | Meaning |
|---|---|---|
| `PQMESH_NAME` | `control` in control mode | Node name (DNS label). Required for `node` with a join token, and for `keygen`. |
| `PQMESH_DATAPLANE` | `libipsec` | `libipsec`: ESP in userspace over `/dev/net/tun`, all crypto in the FIPS provider. `kernel`: the host kernel's XFRM, whose crypto is then inside the compliance boundary. |
| `PQMESH_IKE_PORT` / `PQMESH_NATT_PORT` | `500` / `4500` | IKE and NAT-T ports. On an Opengear appliance whose built-in IPsec is on, use e.g. `4510`/`4511` and enrol the node with `--ike-port 4511`. |
| `PQMESH_OVERLAY` | `100.96.0.0/12` | Overlay network. Must match the control server's `--cidr`. |
| `PQMESH_CONTROL_PORT` | `8080` | Control API port on the control node's overlay address. Control: where it listens (recorded in every netmap). Node: fallback for bundles that name no port. |
| `PQMESH_MTU` | `1400` | Overlay MTU, 1280–1440. Use 1280 over cellular backhaul. |
| `PQMESH_DPD_DELAY` | `30s` | Dead-peer detection delay. Longer: less idle traffic on metered links, slower failover. |
| `PQMESH_INTERVAL` | `10m` | Netmap long-poll period. Changes arrive at once; an idle node sends one ~300-byte request per period. |
| `PQMESH_MEDIATION` | — | `1`: hole punching (experimental) between devices that are both behind NAT. Set it on the control node and on the devices. |
| `PQMESH_KEEP_UP` | — | Comma-separated peers to dial and keep up: node names, `tag:<t>` or `*`. The control node is always kept up. Needed behind carrier-grade NAT (5G/LTE). |
| `PQMESH_ANTISPOOF` | `auto` | `auto`: drop overlay-sourced packets that did not come through a tunnel. `off`: no rule (only if something else enforces it). |
| `PQMESH_AUTO_ENDPOINTS` | `0` | `1`: report this host's addresses to the control server so peers can dial it. |
| `PQMESH_ENDPOINTS` | — | Comma-separated `IP[:port]` to report instead of the detected ones. |
| `PQMESH_ROUTING_TABLE` | `220` | Routing table for peer routes. `0` = main table (kernels or emulators without policy routing). |
| `PQMESH_AUDIT_INTERVAL` | `15m` | How often the full `pqverify` audit runs. The `health` check (Docker HEALTHCHECK, Kubernetes readiness) reads its last result. |
| `PQMESH_OPENSSL` | `/opt/pqmesh/openssl` | OpenSSL install with the FIPS provider. |

**Node mode**

| Variable | Default | Meaning |
|---|---|---|
| `PQMESH_JOIN_TOKEN` | — | Enrol on first start with a join token (`pqmesh-control authkey --create`) instead of the CSR/bundle exchange. Needs `PQMESH_NAME`. Ignored once enrolled. |

**Control mode**

| Variable | Default | Meaning |
|---|---|---|
| `PQMESH_CONTROL_ENDPOINT` | — | Public address devices dial, `IP[:port]` (an IP, not a DNS name). Used by `init` on first start and **re-applied on every start**, so a new load-balancer address only needs a restart. |
| `PQMESH_ORG` | `pqmesh` | Organisation name in the CA certificate (first start only). |
| `PQMESH_WEB_UI` | `on` | `off` disables the admin web UI and its API; the CLI still does everything. |
| `PQMESH_ADMIN_PASSWORD` | — | Turns on the **local admin account** and sets its password (at least 12 characters). The entrypoint moves it to a 0600 file and removes it from the environment before starting charon, the agent and the API. |
| `PQMESH_ADMIN_PASSWORD_FILE` | — | The same, read from a file (a Docker or Kubernetes secret). Takes precedence over `PQMESH_ADMIN_PASSWORD`. A trailing newline is ignored. |
| `PQMESH_ADMIN_USER` | `admin` | Username of the local admin account. |
| `PQMESH_ADMIN_LISTEN` | `127.0.0.1:8081` | Address of the admin listener. Without a password it must be loopback (open to anyone with a shell in the container). With a password it may be any address, e.g. `0.0.0.0:8081` behind an Ingress. `off` = no listener. |
| `PQMESH_JOIN_LISTEN` | `:7444` | Join listener for devices enrolling with tokens or browser sign-in. `off` = none. |
| `PQMESH_CA_PASS_FILE` | — | Passphrase file for an encrypted CA key (`pqmesh-control help ca-key`). |

**Lab and soak tests only.** Keep the defaults in production.

| Variable | Default | Meaning |
|---|---|---|
| `PQMESH_REAUTH_TIME` | `4h` | IKE re-authentication interval. |
| `PQMESH_REKEY_TIME` | `1h` | CHILD_SA rekey interval. |

### Programs run directly (systemd, Windows, macOS)

| Variable | Read by | Meaning |
|---|---|---|
| `PQMESH_OPENSSL` | all | OpenSSL install prefix. Default `/opt/pqmesh/openssl`; Windows `C:\pqmesh\openssl`. |
| `PQMESH_CA_PASS_FILE` | `pqmesh-control` | Passphrase file of an encrypted CA key (sign, renew, remove, revoke, serve). With systemd use `LoadCredentialEncrypted=` and `Environment=PQMESH_CA_PASS_FILE=%d/ca-pass`. |
| `PQMESH_WEB_UI` | `pqmesh-control serve` | `off` disables the web UI. Same as `--web-ui=false`. |
| `PQMESH_ADMIN_PASSWORD`, `PQMESH_ADMIN_PASSWORD_FILE`, `PQMESH_ADMIN_USER`, `PQMESH_ADMIN_LISTEN` | `pqmesh-control serve` | As in the container table. `serve` clears `PQMESH_ADMIN_PASSWORD` from its own environment after reading it, so the `openssl` processes it starts never see it. |
| `PQMESH_JOIN_LISTEN` | `pqmesh-control serve` | Join listener address. Same as `--join-listen`. |
| `PQMESH_JOIN_TOKEN` | `pqmeshd join` | The join token, when it is not given as an argument or with `--token-file` (keeps it out of the process list). |
| `PQMESH_LOCALAPI_TOKEN` | `pqmeshd`, the tray apps | Path of the local API token file, instead of the platform default (tests, unusual layouts). |

## Command-line flags

Every command has `--help`; the man pages (`man pqmeshd`, `man pqmesh-control`,
`man pqverify`) have the full text. The flags that configure long-running
services:

### `pqmesh-control serve`

| Flag | Default | Meaning |
|---|---|---|
| `--state DIR` | `/var/lib/pqmesh-control` | State directory (every `pqmesh-control` command takes it). |
| `--port N` | from the state (8080) | Control API port; recorded in the state so every netmap names it. |
| `--admin-listen ADDR` | `$PQMESH_ADMIN_LISTEN` or `127.0.0.1:8081` | Admin listener; see `PQMESH_ADMIN_LISTEN`. |
| `--admin-user NAME` | `$PQMESH_ADMIN_USER` or `admin` | Local admin username. |
| `--admin-password-file F` | `$PQMESH_ADMIN_PASSWORD_FILE` | Local admin password file. |
| `--join-listen ADDR` | `$PQMESH_JOIN_LISTEN` or `:7444` | Join listener on the underlay; `off` = none. |
| `--web-ui` | `true` (`$PQMESH_WEB_UI`) | Serve the admin web UI and API. |
| `--renew-before D` | `720h` | Renew device certificates this long before expiry; `0` = never. |

### `pqmeshd up` (the device service)

| Flag | Default | Meaning |
|---|---|---|
| `--dir DIR` | `/etc/pqmesh`; Windows `C:\pqmesh\etc` | Node state: `node.key`, `node.crt`, `netmap.json`. |
| `--vici URI` | `unix:///run/pqmesh/charon.vici`; macOS `unix:///var/run/pqmesh/charon.vici`; Windows `tcp://127.0.0.1:4502` | charon's control socket. |
| `--local-api ADDR` | `127.0.0.1:41112` | Local API for `pqmeshd status/connect/disconnect/login` and the tray apps; `off` = none. |
| `--interval D` | `10m` | Netmap long-poll period. |
| `--heal-interval D` | `2s` | Self-heal check (connections, anti-spoof rule, routes). |
| `--control-port N` | `8080` | Control API port when the netmap names none. |
| `--keep-up SEL` | — | Peers to keep tunnels up to (repeatable): name, `tag:<t>`, `*`. |
| `--endpoint IP[:port]` | — | Endpoint to report (repeatable). |
| `--auto-endpoints` | off | Report local addresses. |
| `--mediation` | off | Hole punching (experimental): connect directly to peers that are, like this device, behind NAT. Also `PQMESH_MEDIATION=1`. The control node needs it too (Docker: `-e PQMESH_MEDIATION=1`). Windows: `setx /M PQMESH_MEDIATION 1`, then `pqmeshd install` again (keeps the enrolment). Linux packages: `PQMESH_MEDIATION=1` in `/etc/pqmesh/pqmeshd.env`. |
| `--antispoof` | `auto` | `auto` or `off`. |
| `--dpd-delay D` | `30s` | Dead-peer detection delay. |
| `--start-action` | `trap` | `trap` or `start`. Windows always dials (`trap` is not usable with kernel-wfp; see docs/WINDOWS.md). |
| `--no-addr` | off | Do not assign the overlay IP (another component does). |
| `--log-json` | off | Log as JSON. |

`pqmeshd join` takes `--dir`, `--name` (default: the host name), `--token-file`
and `--force`. `pqmeshd login` takes `--dir` and `--name`.

### `pqverify`

`--vici URI`, `--overlay CIDR`, `--json FILE` (write the report),
`--pcap FILE` (check a capture), `--all-conns`, `--fail-on-warn`, `--no-host`,
`--pidfile` (default `/run/pqmesh/charon.pid`). Lab only: `--ike-keys`,
`--allow-lab-keylog`.

### Windows installer and `pqmeshd install`

| | Meaning |
|---|---|
| `setup.exe /JOIN=TOKEN-OR-LINK` | Enrol during the install with a join token (`pqj1.…`) or a sign-in link (`pqml1.…`). |
| `pqmesh-join.txt` next to the installer | The same, from a file. |
| `setup.exe /S` | Silent install (for MDM and scripts). |
| `pqmeshd install [--join X] [--name N]` | What the installer runs after copying the files; repeatable. The install folder is always `C:\pqmesh`: the OpenSSL build has that path compiled in. |
| `pqmeshd uninstall [--purge]` | Remove the services, adapter, firewall rule and autostart; `--purge` also removes the key and logs. |

## Settings kept in the control state

These are set once with `pqmesh-control` (or the web UI) and reach every device
through its netmap. Nothing on the devices needs editing.

| Setting | Command |
|---|---|
| Overlay network, organisation, control node name | `pqmesh-control init --cidr --org --name` (first start only) |
| Control API port | `init --control-port N`, or `serve --port N` later |
| Where a device (or the control node) is dialled | `pqmesh-control device --name N --endpoint IP[:port]` (the container re-applies `PQMESH_CONTROL_ENDPOINT` on start) |
| Users, groups, ownership, device groups | `user`, `group`, `device --owner/--tag`, `import`/`export` |
| Access rules (deny by default) | `acl --src … --dst … [--port …]` |
| Subnet routes | `device --name N --route NET` plus a rule whose `--dst` names the network (docs/ROUTES.md) |
| Split DNS | `dns --domain D --server IP` (docs/ROUTES.md) |
| Join tokens | `authkey --create/--list/--revoke` |
| Browser sign-in link and device sign-in | `login-link`, `sso device-login --on/--off` (docs/SSO.md) |
| Single sign-on (OIDC or SAML) | `sso oidc …`, `sso saml …`, `sso map …` (docs/SSO.md) |
| Certificates and revocation | `sign`, `renew`, `revoke`, `remove`, `ca-rollover`, `ca-key` (docs/INSTALL.md) |

## Files and paths

| | Linux | macOS | Windows |
|---|---|---|---|
| Control state | `/var/lib/pqmesh-control` (container: a volume; Kubernetes: a PersistentVolume) | — | — |
| Device state (`--dir`) | `/etc/pqmesh` (container: `/var/lib/pqmesh`) | `/etc/pqmesh` | `C:\pqmesh\etc` |
| charon socket | `/run/pqmesh/charon.vici` | `/var/run/pqmesh/charon.vici` | `tcp://127.0.0.1:4502` |
| Local API token | `/run/pqmesh/localapi.json` (group `pqmesh`) | `/var/run/pqmesh/localapi.json` (group `admin`) | `C:\ProgramData\pqmesh\localapi.json` |
| strongSwan configuration | `/etc/pqmesh/strongswan.conf` (container: rendered at start) | `/opt/pqmesh/strongswan/etc/strongswan.conf` | `C:\pqmesh\strongswan\strongswan.conf` |
| Logs | journald / container stdout | `/var/log/pqmesh/` | `C:\pqmesh\log\` |
| Services | `pqmesh-charon.service`, `pqmeshd.service` (systemd) | `com.pqmesh.charon`, `com.pqmesh.pqmeshd` (launchd) | `pqmesh-charon`, `pqmesh` (Windows services) |
| Tray / menu-bar app | `/opt/pqmesh/bin/pqmesh-tray`, autostart `/etc/xdg/autostart/pqmesh-tray.desktop` | `/Applications/pqmesh.app` (LaunchAgent `com.pqmesh.menubar`) | `C:\pqmesh\bin\pqmesh-tray.exe` (Run key) |
| Split DNS | systemd-resolved, link `pqmesh0` | `/etc/resolver/<domain>` | NRPT rules (comment `pqmesh`) |

In the control state directory: `state.json` (the directory, rules and
netmap version; changed only through `pqmesh-control`), `ca.key` and
`ca.pem` (ML-DSA-87 CA; keep `ca.key` encrypted, see `help ca-key`),
`crl.pem`, `audit.log`, and `self/` (the control node's own device state).
Back up the whole directory; it is all the control server needs.
