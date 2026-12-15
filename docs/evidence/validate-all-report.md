# pqmesh validation report

2026-12-15T15:41:47Z on Linux 6.18.44-fc-v1782 x86_64, 2 CPUs, commit none

| Stage | What | Result | Time | Detail |
| --- | --- | --- | --- | --- |
| go | Go: format, vet, race-tested unit tests, cross-compile | **PASS** | 50 s | gofmt + vet clean; 40 tests pass under -race; builds for 7 OS/arch targets |
| lint | Shell lint, workflow/compose YAML | **PASS** | 2 s | shellcheck clean on 16 scripts; workflows and compose files parse; man pages lint clean |
| pins | Third-party sources at pinned commits | **PASS** | 0 s | 3 source trees at their pinned commits |
| toolchain | OpenSSL FIPS provider + strongSwan build | **PASS** | 1 s | OpenSSL 3.5.10, FIPS provider self-tests + integrity OK, strongSwan 6.2.0 |
| lab | 3-node lab: tunnels, pqverify, wire proof, negative test | **PASS** | 25 s | 3-node mesh up; every node + wire COMPLIANT; downgrade attempts flagged NOT COMPLIANT (2 reports) |
| scenarios | Operator and failure scenarios on the live mesh | **PASS** | 29 s | 19 passed, 0 failed |
| sso | Single sign-on interop: SAML (Shibboleth-style) and OIDC | **PASS** | 11 s | 23 SSO interop checks passed (pysaml2 Shibboleth-style IdP, jwcrypto OIDC) |
| opengear | Opengear simulator incl. ARMv7 and 5G backhaul | **PASS** | 564 s | 23 passed, 0 failed |
| docker | Docker image build, smoke test, Docker Opengear sim | **PASS** | 138 s | image 388 MB; FIPS-only, X25519 refused; docker Opengear simulation passed |
| dist | Release tarballs (amd64, armv7, arm64, sources) | **PASS** | 1445 s | tarballs: amd64 armv7 arm64 sources; SHA384SUMS written |
| install | Tarball install on a clean Ubuntu 24.04 | **PASS** | 29 s | clean Ubuntu 24.04: install.sh --mtu 1280, init, charon, agent, man pages, pqverify result: COMPLIANT   |
| systemd | Real systemd deployment (two hosts) | **PASS** | 19 s | 13 passed, 0 failed |
