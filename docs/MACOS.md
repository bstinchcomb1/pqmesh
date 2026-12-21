# pqmesh on macOS (build from source for now)

Status: **not in the release downloads yet.** The client builds, installs and passes its checks
in CI on Apple silicon (arm64), macOS 12 or later, but it has not been tested on a
user's Mac yet; build the package yourself (below) to try it. The package and the
app are not signed or notarized yet: the first time, right-click the package and choose
**Open**.

## Install

Open `pqmesh-<version>-macos-arm64.pkg`. It asks no questions: it installs to
`/opt/pqmesh`, starts the services, and puts a round status light in the menu bar.

To connect, copy the join token or sign-in link your administrator sent you, click the
light and choose **Sign in (paste from clipboard)**. A token connects straight away; a
link opens your browser to sign in with your organisation's account. After that the
light is the whole interface:

| Light | Meaning |
|---|---|
| green | connected |
| amber | not signed in yet, signing in, or connecting |
| grey | disconnected (you switched it off), or the service is not running |
| red | a problem; the tooltip says what |

The menu has the **Connected** switch, **Copy my address** and the version. Quitting the
app leaves the connection up. Controlling pqmesh needs an administrator account on the
Mac (the agent's local API token is readable by group `admin`).

**For administrators**: put the token or link in a file `pqmesh-join.txt` next to the
package; the installer enrols with a token, or opens the sign-in for a link. For a
silent install: `sudo installer -pkg pqmesh-….pkg -target /`.

From Terminal: `pqmeshd status`, `pqmeshd connect`, `pqmeshd disconnect`,
`pqmeshd login <link>`, `sudo pqmeshd join <token>`. Uninstall:
`sudo pqmesh-uninstall` (add `--purge` to remove the device key too).

## What the installer changes

| | |
|---|---|
| `/opt/pqmesh` | OpenSSL with the FIPS provider, strongSwan's charon, `pqmeshd`, `pqverify` |
| `/Library/LaunchDaemons/com.pqmesh.charon.plist` | charon, started at boot; the FIPS provider's self-tests run before each start |
| `/Library/LaunchDaemons/com.pqmesh.pqmeshd.plist` | the agent (`pqmeshd up --auto-endpoints`) |
| `/Library/LaunchAgents/com.pqmesh.menubar.plist`, `/Applications/pqmesh.app` | the menu-bar app, for everyone who signs in |
| `/etc/pqmesh` | this Mac's ML-DSA-87 key and enrolment (root only) |
| `lo0` alias, a reject route for the overlay | the overlay address; overlay traffic without a tunnel fails closed |
| pf anchor `com.apple/250.pqmesh` | drops overlay-sourced packets that arrive outside the tunnel; pf is enabled if it was off |
| `/etc/resolver/<domain>` | split DNS for the domains the administrator routes into the mesh |
| `/var/log/pqmesh/` | `pqmeshd.log`, `charon.log` |

ESP runs in userspace (strongSwan's libipsec on a `utun` interface), so all
cryptography, IKE and ESP, is in the OpenSSL FIPS provider.

## Building

On a Mac with the Xcode command line tools, Homebrew (`bash autoconf automake libtool
pkgconf gperf bison flex gettext`) and Go:

```bash
third_party/build-openssl.sh /opt/pqmesh/openssl /tmp/build
third_party/build-strongswan.sh /opt/pqmesh/strongswan /opt/pqmesh/openssl /tmp/build
scripts/build-macos-pkg.sh 0.1.2 dist
```

CI (`.github/workflows/macos.yml`) does the same on GitHub's Apple silicon runners, then
installs the package, enrols it, checks the overlay address, split DNS, the pf rules,
connect and disconnect, and `pqverify`, and uninstalls it again.
