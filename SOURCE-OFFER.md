# Corresponding source

pqmesh release tarballs and container images contain strongSwan, which is
licensed under the GNU GPL v2 or later. The complete corresponding source for
each release `vX.Y.Z` is available, at no charge, from:

* `https://github.com/bstinchcomb1/pqmesh/releases/tag/vX.Y.Z`, as the asset
  `pqmesh-vX.Y.Z-sources.tar.gz`. It contains the pqmesh source tree, the
  exact strongSwan and OpenSSL source trees used for the build (commits pinned
  in `third_party/versions.env`), and the strongSwan patch queue
  (`third_party/patches/strongswan/`).
* The git tag `vX.Y.Z` of https://github.com/bstinchcomb1/pqmesh, together with
  `third_party/vendor-sources.sh`, which fetches and verifies the same
  third-party commits.

If you received a binary without access to these locations, write to the
maintainers (see SECURITY.md for contact details). We will provide the source
on request for at least three years after the last distribution of that
release.
