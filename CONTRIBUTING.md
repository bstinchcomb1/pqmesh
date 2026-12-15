# Contributing to pqmesh

Thanks for helping. A few rules keep pqmesh auditable.

## Ground rules

1. **No cryptography in Go.** All crypto goes through strongSwan's `openssl`
   plugin or the FIPS-only `openssl` CLI (`internal/ossl`). The Go standard
   library's crypto is only allowed in `internal/ikepcap`, for reading lab
   captures, and for the non-security uses listed in docs/ARCHITECTURE.md
   (PEM fingerprints that avoid resending data, and certificate parsing).
2. **No new Go module dependencies** without discussion. The control path is
   standard-library only so that the supply chain stays reviewable.
3. **Algorithms live in one place:** `internal/cnsa2/profile.go`. The renderer and
   the verifier both read it. A change there needs a matching update in
   `docs/COMPLIANCE.md`.
4. **strongSwan changes go in the patch queue** (`third_party/patches/strongswan/`).
   Each patch must have a header saying why it exists and whether it has been
   sent upstream.
5. **Pins are deliberate.** Bump `third_party/versions.env` (tag + commit) in a
   dedicated PR, and update `CHANGELOG.md`.

## Development loop

```bash
third_party/vendor-sources.sh                      # optional: offline sources
third_party/build-openssl.sh /opt/pqmesh/openssl   # once
LAB=1 third_party/build-strongswan.sh /opt/pqmesh/strongswan /opt/pqmesh/openssl
make test build
sudo lab/lab.sh up && sudo lab/lab.sh verify && sudo lab/lab.sh negative
sudo lab/scenarios.sh && sudo lab/opengear-sim.sh run
sudo lab/bench.sh
sudo scripts/validate-all.sh                       # everything, with a report
```

CI runs all of the above on every pull request (see `.github/workflows/ci.yml`),
including a CM8100 simulation with real ARMv7 binaries under QEMU.

## Pull requests

* Keep them focused, and add tests. `internal/vici/vicitest` gives you a fake
  charon for agent tests.
* `gofmt`, `go vet` and `shellcheck -S warning` must be clean.
* Sign off your commits (`git commit -s`, Developer Certificate of Origin).
  Contributions are accepted under GPL-2.0-or-later.
