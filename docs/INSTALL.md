# Installing pqmesh

pqmesh has three parts: one **control node**, any number of **nodes**, and (in a lab)
nothing else. Every machine runs `charon` (strongSwan) and `pqmeshd`. The control node
also runs `pqmesh-control`.

Choose an install method:

| Method | Use for |
|---|---|
| [Release tarball + systemd](#release-tarball-linux) | Linux servers (amd64, arm64, armv7) |
| [Container image](#container-image) | Docker hosts, Opengear OM1200/OM2200/CM8100 |
| [From source](#from-source) | Development and air-gapped builds |

## Requirements

* Linux kernel with TUN (`/dev/net/tun`) for the default userspace data plane, or with
  XFRM, ESP and AES-GCM (`CONFIG_INET_ESP`, `CONFIG_CRYPTO_GCM`) for the kernel data
  plane. See [PERFORMANCE.md](PERFORMANCE.md) for which to choose.
* `iproute2` and `iptables`. The nftables-backed one (`iptables-nft`) is preferred, and the
  `.rpm` pulls it in: the anti-spoofing rule lives in the `raw` table, which the legacy
  iptables can only use if its kernel module is loaded (a container can't load it).
  `pqmeshd` uses whichever of `iptables`, `iptables-nft` and `iptables-legacy` works.
* UDP reachability between nodes on their NAT-T port: 4500 by default, or a custom
  port such as 4511 on Opengear appliances whose own IPsec holds 4500.
* Accurate time (NTP), because certificates are validated.

## Release tarball (Linux)

```bash
VER=v0.1.2 ARCH=amd64   # or arm64, armv7
curl -LO https://github.com/bstinchcomb1/pqmesh/releases/download/$VER/pqmesh-$VER-linux-$ARCH.tar.gz
curl -LO https://github.com/bstinchcomb1/pqmesh/releases/download/$VER/SHA384SUMS
sha384sum --ignore-missing -c SHA384SUMS   # then check SHA384SUMS itself: Verifying downloads
tar xzf pqmesh-$VER-linux-$ARCH.tar.gz && cd pqmesh-$VER-linux-$ARCH
sudo ./install.sh                         # node, userspace data plane (default)
sudo ./install.sh --dataplane kernel      # node, kernel XFRM data plane (FIPS kernels only)
sudo ./install.sh --control               # control node (also enables pqmesh-control)
sudo ./install.sh --mtu 1280              # node on 5G/LTE backhaul (see OPERATIONS.md)
```

`install.sh` does the following:

* Installs to `/opt/pqmesh`.
* Runs the FIPS provider self-tests on the host and writes `/etc/pqmesh/strongswan.conf`.
* Installs the systemd units `pqmesh-charon`, `pqmeshd`, `pqmesh-control` and
  `pqmesh-verify.timer`.
* Installs the manual pages: `man pqmesh`, `man pqmesh-control`, `man pqmeshd`,
  `man pqverify`. Every command also has `--help`.

Agent options go in `/etc/pqmesh/pqmeshd.env`, for example on a cellular node:

```bash
PQMESHD_ARGS="--keep-up tag:server --dpd-delay 60s"
```

The tarballs are built on Ubuntu 24.04 (glibc 2.39). For older distributions, build
from source.

### Bootstrap the control node

```bash
sudo pqmesh-control init --state /var/lib/pqmesh-control --name control \
     --endpoint <public IP of this host> [--cidr 100.96.0.0/12] [--org yourorg]
sudo cp /var/lib/pqmesh-control/self/{node.key,netmap.json} /etc/pqmesh/
sudo systemctl start pqmesh-charon pqmeshd pqmesh-control
pqverify
```

Back up `/var/lib/pqmesh-control`, and keep `ca.key` offline if you can (see
[OPERATIONS.md](OPERATIONS.md#protecting-the-ca-key)).

Access is deny-by-default: enrolled devices can reach only the control node until you
add rules. Rules can come from the CLI or from the web UI at
`http://127.0.0.1:8081/admin/` on this host (see
[OPERATIONS.md](OPERATIONS.md#users-groups-and-access)):

```bash
sudo pqmesh-control acl --src tag:server --dst tag:opengear --rule-name "servers to consoles"
```

### Enrol a node

With a join token (`pqmesh-control authkey --create` on the control node) the device
enrols itself, and nothing needs to be copied back and forth:

```bash
sudo pqmeshd join '<token>' --dir /etc/pqmesh --name web-1
sudo systemctl start pqmesh-charon pqmeshd
```

Without a token, sign the device's request on the control node:

```bash
# on the node
sudo pqmeshd keygen --dir /etc/pqmesh --name web-1     # key never leaves the node
# copy /etc/pqmesh/node.csr to the control host, then on the control host:
sudo pqmesh-control sign --state /var/lib/pqmesh-control --csr web-1.csr --name web-1 \
     --endpoint 198.51.100.7 --tag tag:server
# copy /var/lib/pqmesh-control/issued/web-1.netmap.json back to the node:
sudo install -m 0600 web-1.netmap.json /etc/pqmesh/netmap.json
sudo systemctl start pqmesh-charon pqmeshd
pqmeshd status --dir /etc/pqmesh
pqverify
```

Extra agent flags, such as `--auto-endpoints`, go in `/etc/pqmesh/pqmeshd.env` as
`PQMESHD_ARGS="--auto-endpoints"`.

## Verifying downloads

`SHA384SUMS` lists the SHA-384 hash of every file in a release. Check your download
against it, then check `SHA384SUMS` itself, in either or both of two ways:

```bash
sha384sum --ignore-missing -c SHA384SUMS        # Windows: Get-FileHash -Algorithm SHA384 <file>

# 1. The project's ML-DSA-87 (FIPS 204) signature, made through the OpenSSL FIPS
#    provider. Needs OpenSSL 3.5 or newer (or the one in any pqmesh tarball).
curl -LO https://github.com/bstinchcomb1/pqmesh/releases/download/$VER/SHA384SUMS.sig
curl -LO https://raw.githubusercontent.com/bstinchcomb1/pqmesh/main/release/signing-key.pub
openssl pkeyutl -verify -rawin -pubin -inkey signing-key.pub -in SHA384SUMS -sigfile SHA384SUMS.sig

# 2. GitHub's build provenance: the files were built by this repository's release
#    workflow from the tagged commit (Sigstore; needs the GitHub CLI).
gh attestation verify pqmesh-$VER-linux-$ARCH.tar.gz --repo bstinchcomb1/pqmesh
```

Provenance covers releases from 0.1.2 on. A release without `SHA384SUMS.sig` was published
before the project's signing key existed.

## Container image

```bash
docker pull ghcr.io/bstinchcomb1/pqmesh:0.1     # multi-arch: amd64, arm64, arm/v7
docker run --rm -v pqmesh:/var/lib/pqmesh -e PQMESH_NAME=web-1 ghcr.io/bstinchcomb1/pqmesh:0.1 keygen > web-1.csr
# sign it on the control node, then copy the bundle into the volume as netmap.json:
docker run --rm -v pqmesh:/var/lib/pqmesh -v "$PWD":/in alpine cp /in/web-1.netmap.json /var/lib/pqmesh/netmap.json
docker run -d --name pqmesh --restart unless-stopped --network host \
     --cap-add NET_ADMIN --device /dev/net/tun -v pqmesh:/var/lib/pqmesh ghcr.io/bstinchcomb1/pqmesh:0.1
docker exec pqmesh pqmesh-entrypoint verify
```

To run the control node in a container instead:

```bash
docker run -d --name pqmesh-control --network host --cap-add NET_ADMIN --device /dev/net/tun \
     -e PQMESH_CONTROL_ENDPOINT=<public IP> -v pqmesh-control:/var/lib/pqmesh-control \
     ghcr.io/bstinchcomb1/pqmesh:0.1 control
docker exec pqmesh-control pqmesh-control sign --state /var/lib/pqmesh-control ...
```

The control API listens on TCP 8080 on the control node's overlay address. If
something on the host already uses 8080 (with `--network host`, a program bound to
`0.0.0.0:8080` blocks it), pick another port with `-e PQMESH_CONTROL_PORT=<port>`
when the control node is first started: every bundle names the port, so devices
follow it. On a host firewall, allow that port from the overlay range only, for
example `firewall-cmd --add-rich-rule='rule family="ipv4" source
address="100.96.0.0/12" port port="<port>" protocol="tcp" accept'`.

For Opengear appliances, see [PLATFORMS.md](PLATFORMS.md#docker-and-opengear) and
`deploy/docker/compose.opengear.yml`.

## From source

```bash
git clone https://github.com/bstinchcomb1/pqmesh && cd pqmesh
third_party/vendor-sources.sh        # optional; pins are verified either way
sudo mkdir -p /opt/pqmesh && sudo chown "$USER" /opt/pqmesh
third_party/build-openssl.sh /opt/pqmesh/openssl
third_party/build-strongswan.sh /opt/pqmesh/strongswan /opt/pqmesh/openssl
make build                           # Go >= 1.24 (use a supported release; ours are built with 1.27), no third-party modules
scripts/make-dist.sh v0.1.0-local amd64   # optional: build a tarball for install.sh
```

**Air-gapped builds:** run `third_party/vendor-sources.sh` on a connected machine,
copy the tree across, and build there. The Docker build also uses `third_party/_src`
when it is present.

**Cross-compiling (e.g. CM8100 / armv7):** set `CROSS=arm-linux-gnueabihf`, or
`CROSS=aarch64-linux-gnu`, plus `DESTDIR` on both build scripts. `scripts/make-dist.sh`
does this for you.
