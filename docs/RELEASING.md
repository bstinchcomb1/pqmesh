# Releasing pqmesh

For maintainers. Users check downloads as [INSTALL.md](INSTALL.md#verifying-downloads)
describes.

## A release

1. Open a pull request that sets the version: the `## [x.y.z] - date` heading in
   `CHANGELOG.md` (its text becomes the release notes), the examples in `README.md` and
   `docs/`, `newTag` in `deploy/kubernetes/kustomization.yaml`, and the next development version
   in `.github/workflows/macos.yml` and `windows.yml`. Merge it once CI passes.
2. Tag the merged commit and push the tag:

   ```bash
   git fetch origin main && git tag vX.Y.Z FETCH_HEAD && git push origin vX.Y.Z
   ```

3. The `release` workflow builds the tarballs (amd64, arm64, armv7, sources), the `.deb`
   and `.rpm` packages and the Windows installer, then writes `SHA384SUMS`, signs it
   (`SHA384SUMS.sig`), attests build provenance for every file, and creates a **draft**
   release. It also pushes the container image for amd64, arm64 and arm/v7, built from
   the same tarballs.
4. Read the draft, then publish it.

## The release signing key (once)

`SHA384SUMS` is signed with ML-DSA-87 through the OpenSSL FIPS provider of the tarball
being released (`scripts/release-signing.sh`). The workflow signs only when the
`RELEASE_SIGNING_KEY` secret exists, and fails if that key does not match
`release/signing-key.pub`. To set it up, on a Linux machine with a checkout of this
repository:

```bash
VER=v0.1.1   # any pqmesh release: its tarball supplies the FIPS provider
curl -LO https://github.com/bstinchcomb1/pqmesh/releases/download/$VER/pqmesh-$VER-linux-amd64.tar.gz
scripts/release-signing.sh new pqmesh-$VER-linux-amd64.tar.gz ~/pqmesh-release.key
```

That writes the private key to `~/pqmesh-release.key` (mode 0600) and the public key to
`release/signing-key.pub`. Then:

1. Add the private key as a repository secret: **Settings → Secrets and variables →
   Actions → New repository secret**, named `RELEASE_SIGNING_KEY`, with the whole
   contents of `~/pqmesh-release.key`. Or: `gh secret set RELEASE_SIGNING_KEY
   < ~/pqmesh-release.key`.
2. Commit `release/signing-key.pub` through a pull request.
3. Keep an offline copy of the private key, then delete `~/pqmesh-release.key`.

If the key is lost or leaks, make a new one the same way: remove
`release/signing-key.pub` first, replace the secret, and say in `CHANGELOG.md` from which
release the new key signs.

CNSA 2.0 approves ML-DSA-87 for digital signatures in any use case, signing software
included (NSA's CNSA 2.0 FAQ); it also approves the stateful hash-based LMS and XMSS
(NIST SP 800-208) for signing software, which OpenSSL can't make.
