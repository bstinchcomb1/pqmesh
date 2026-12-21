# Quick start

This sets up a small pqmesh network: one control node, a few devices, and
access to an internal network behind one of them. It takes about fifteen
minutes. pqmesh is young (v0.1.1): please read the limits at the end, and tell
us what breaks ([issues](https://github.com/bstinchcomb1/pqmesh/issues);
security problems: [SECURITY.md](../SECURITY.md)).

**You need** one Linux host with Docker that your devices can reach: a public
address, or an address on your network. Open these ports to it:

| Port | For |
|---|---|
| UDP 500, UDP 4500 | IKEv2 and ESP-in-UDP (the tunnels) |
| TCP 7444 | enrolment with join tokens |

Every other device needs only outbound access to those ports.

## 1. Start the control node

```bash
docker run -d --name pqmesh-control --restart unless-stopped --network host \
    --cap-add NET_ADMIN --device /dev/net/tun -v pqmesh-control:/var/lib/pqmesh-control \
    -e PQMESH_CONTROL_ENDPOINT=<public or LAN address of this host> \
    ghcr.io/bstinchcomb1/pqmesh:0.1.1 control
docker logs pqmesh-control 2>&1 | grep 'pqmesh-control:'   # "serving on 100.96.0.1:8080"
```

It creates an ML-DSA-87 root CA and the control node, and serves the control API
inside the mesh. (On Kubernetes, see [KUBERNETES.md](KUBERNETES.md); every setting is in
[CONFIGURATION.md](CONFIGURATION.md). Add `-e PQMESH_ADMIN_PASSWORD_FILE=…` to put the
web UI behind the local admin password.) If TCP 8080 is already in use on the host, add
`-e PQMESH_CONTROL_PORT=<port>` the first time you start it.

Below, `ctl` stands for `docker exec pqmesh-control pqmesh-control`.

## 2. Make a join token (or turn on sign-in)

```bash
ctl authkey --create --expires 1h           # one device, valid for an hour
ctl authkey --create --reusable --expires 168h --tag tag:servers   # many devices, a device group
```

The token is printed once. Treat it like a password: whoever has it can enrol
a device until it is used or expires (`ctl authkey --list`, `--revoke ID`).

**Or let people sign in** with your identity provider (OpenID Connect: Entra ID, Okta,
Google, Keycloak, ...): configure it once ([SSO.md](SSO.md)), then hand out one link that
holds no secret:

```bash
ctl sso oidc --issuer https://login.example.com/... --client-id pqmesh --client-secret-file /path
ctl sso device-login --on
ctl login-link                               # pqml1....: put it on your intranet
```

People paste the link into pqmesh (`pqmeshd login <link>`, or the app), sign in, and
their device is theirs, with their groups' access.

## 3. Join devices

**Linux, Docker** (servers, Opengear appliances; see
[PLATFORMS.md](PLATFORMS.md#docker-and-opengear) for appliance specifics):

```bash
docker run -d --name pqmesh --restart unless-stopped --network host \
    --cap-add NET_ADMIN --device /dev/net/tun -v pqmesh:/var/lib/pqmesh \
    -e PQMESH_NAME=web-1 -e PQMESH_JOIN_TOKEN='<token>' \
    ghcr.io/bstinchcomb1/pqmesh:0.1.1
```

**Linux desktops and servers** (Ubuntu 24.04+, Debian 13, Fedora 40+): install the
package from the release, then join. The device is named after the host (`--name` to
choose); desktops get a tray icon (on GNOME, with the AppIndicator extension).

```bash
sudo apt install ./pqmesh_<version>_amd64.deb      # or: sudo dnf install ./pqmesh-<version>.x86_64.rpm
sudo pqmeshd join '<token>'                         # or: pqmeshd login '<sign-in link>'
pqmeshd status
```

Other distributions: the tarball's `sudo ./install.sh` does the same ([INSTALL.md](INSTALL.md)).

**macOS** (Apple silicon): there is no download yet; build the package from
source ([MACOS.md](MACOS.md)). Open `pqmesh-<version>-macos-arm64.pkg`, then copy the
token or link, click the light in the menu bar and choose **Sign in (paste from
clipboard)**. See [MACOS.md](MACOS.md).

**Windows 10/11**: run `pqmesh-<version>-windows-x64-setup.exe` from the
release. Then copy the token (or the sign-in link), click the pqmesh icon in the
notification area and choose **Sign in (paste from clipboard)**. To skip even that:
`pqmesh-…-setup.exe /JOIN=<token or link>`.

See [WINDOWS.md](WINDOWS.md) for what the installer changes on the PC.

`pqmeshd disconnect` and `pqmeshd connect` turn a device off and on the mesh.
Check a device with `ctl devices`, and on the device with `pqmeshd status` and
`pqverify` (Docker: `docker exec pqmesh pqmesh-entrypoint verify`).

## 4. Allow access

Nothing can reach anything until a rule allows it (every device can always
reach the control node):

```bash
ctl acl --src alice-pc --dst web-1                     # a pair, both ways
ctl acl --src tag:admins --dst tag:servers --port tcp/22   # one service, one way
ctl access                                             # what reaches what
```

Users, user groups, single sign-on and the admin web UI:
[OPERATIONS.md](OPERATIONS.md), [SSO.md](SSO.md).

## 5. Reach an internal network

Make a device on that network a subnet router, allow the network, and send its
DNS domain to its DNS server:

```bash
ctl device --name web-1 --route 10.20.0.0/24
ctl acl --src alice-pc --dst 10.20.0.0/24
ctl dns --domain corp.example.com --server 10.20.0.53
```

`https://app.corp.example.com` now opens on alice-pc with the app's own
certificate: no proxy, no port forwarding. Details: [ROUTES.md](ROUTES.md).

## Limits

* **Two devices that are both behind NAT** can reach each other only with hole punching,
  which is experimental and off by default: set `PQMESH_MEDIATION=1` on the control node
  and the devices (docs/CONFIGURATION.md). Even then, two devices whose NATs both change
  the port for every destination ("hard NAT", common on carrier-grade NAT) cannot reach
  each other yet (no relay). Every device can always reach the control node.
* **Platforms:** Linux and Docker (amd64, arm64, armv7) and Windows 10/11 (x64).
  The Windows installer is not code-signed (SmartScreen asks once). macOS builds
  from source; its download comes in a later release.
* **No independent security audit yet.** The FIPS 140-3 claims come with
  caveats your lab must review: [COMPLIANCE.md](COMPLIANCE.md).
