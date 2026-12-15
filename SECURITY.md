# Security policy

pqmesh is security software. We take reports seriously and prefer
coordinated disclosure.

## Reporting a vulnerability

* **Do not open a public issue.** Use GitHub's private vulnerability reporting
  ("Security" tab → "Report a vulnerability") on
  https://github.com/bstinchcomb1/pqmesh.
* Include affected version/commit, platform (Linux, Docker, Opengear model),
  data plane (`libipsec` or `kernel`), reproduction steps, and `pqverify --json`
  output if relevant.
* We aim to acknowledge within 3 business days and to agree on a disclosure
  date within 14 days. Fixes for critical issues ship as patch releases.

Vulnerabilities in strongSwan or OpenSSL themselves should also be reported to
those projects (https://strongswan.org/security.html,
https://openssl-library.org/policies/general/security-policy/). We track their
advisories and update the pins in `third_party/versions.env`.

## Supported versions

| Version | Supported |
|---|---|
| latest minor release (0.x) | ✅ security fixes |
| older | ❌ upgrade |

## Scope notes

* "Compliance" bugs are security bugs: anything that lets a non-CNSA 2.0
  algorithm be negotiated, lets crypto run outside the OpenSSL FIPS provider,
  or lets `pqverify` report COMPLIANT for a non-compliant node.
* The control API trusts the source overlay address. Any way to reach it with a
  spoofed overlay source is in scope.
* Lab-only components (`save-keys`, `tools/ogsim`, `lab/`) are out of scope
  unless they affect production builds.
