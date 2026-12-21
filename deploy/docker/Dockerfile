# pqmesh node/control image. Multi-arch:
#   linux/amd64   Opengear OM1200 / OM2200 (x86_64), generic servers
#   linux/arm/v7  Opengear CM8100 (native ARMv7; do NOT run the amd64 image under
#                 the CM8100's emulation: slow, and further from a tested FIPS OE)
#   linux/arm64   generic ARM servers
#
#   docker buildx build --platform linux/amd64,linux/arm/v7,linux/arm64 \
#       -f deploy/docker/Dockerfile -t ghcr.io/bstinchcomb1/pqmesh:dev .
#
# Offline / air-gapped: run third_party/vendor-sources.sh first; the build then
# uses third_party/_src instead of cloning (commits are verified either way).
#
# Crypto boundary inside the image: the OpenSSL FIPS provider (fips.so, built
# from the CMVP-validated tag) used by strongSwan's openssl plugin with
# fips_mode=1. The Go binaries do no cryptography.

ARG BASE=ubuntu:24.04
ARG GO_IMAGE=golang:1.27-bookworm
# Where /opt/pqmesh (OpenSSL with its FIPS provider, and strongSwan) comes from:
#   native    built here, for each platform (under emulation for arm64 and
#             arm/v7: hours);
#   prebuilt  taken from the cross-compiled release tarballs that
#             scripts/make-dist.sh makes, put in deploy/docker/prebuilt/
#             (minutes; what releases use).
ARG TOOLCHAIN=native

# ---- Go binaries (cross-compiled, static, no cgo) ---------------------------
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS go
ARG TARGETOS TARGETARCH TARGETVARIANT
ARG VERSION=dev
ARG COMMIT=unknown
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY tools ./tools
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
    go build -trimpath -ldflags="-s -w \
      -X github.com/bstinchcomb1/pqmesh/internal/version.Version=${VERSION} \
      -X github.com/bstinchcomb1/pqmesh/internal/version.Commit=${COMMIT}" \
    -o /out/ ./cmd/... \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
    go build -trimpath -ldflags="-s -w" -o /tools/ ./tools/...

# ---- OpenSSL (FIPS provider) + strongSwan, built natively per platform ------
FROM ${BASE} AS native
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates git perl autoconf automake libtool \
      pkg-config gperf flex bison python3 file \
    && rm -rf /var/lib/apt/lists/*
COPY third_party /src/third_party
RUN /src/third_party/build-openssl.sh /opt/pqmesh/openssl /build/openssl
RUN /src/third_party/build-strongswan.sh /opt/pqmesh/strongswan /opt/pqmesh/openssl /build/strongswan
# Slim down. Never strip or otherwise modify fips.so: it is the validated
# module binary and its integrity MAC is checked at load.
# fipsmodule.cnf too: the entrypoint runs the self-tests and writes it on the
# host that runs the image (fipsinstall), as the security policy requires
RUN rm -rf /build /opt/pqmesh/openssl/include /opt/pqmesh/strongswan/include \
           /opt/pqmesh/openssl/ssl/fipsmodule.cnf \
           /opt/pqmesh/openssl/lib/pkgconfig /opt/pqmesh/openssl/lib/cmake \
           /opt/pqmesh/openssl/lib/*.a /opt/pqmesh/strongswan/share/man \
 && find /opt/pqmesh -name '*.la' -delete \
 && find /opt/pqmesh -type f \( -name '*.so*' -o -perm -u+x \) ! -name fips.so -print0 \
      | xargs -0 -r sh -c 'for f; do if file -b "$f" | grep -q ELF; then strip --strip-unneeded "$f"; fi; done' sh

# ---- runtime ----------------------------------------------------------------
# Release images: /opt/pqmesh from deploy/docker/prebuilt/
# pqmesh-<version>-linux-<arch>.tar.gz, unpacked on the build machine (no
# emulation). The tarball is built and cleaned like the native stage; it has
# no fipsmodule.cnf, which the entrypoint makes at every start (fipsinstall).
FROM --platform=$BUILDPLATFORM ${BASE} AS prebuilt
ARG TARGETARCH TARGETVARIANT
COPY deploy/docker/prebuilt/ /prebuilt/
RUN set -e; arch=$TARGETARCH; [ "$arch" != arm ] || arch=armv7; \
    set -- /prebuilt/pqmesh-*-linux-"$arch".tar.gz; \
    [ $# = 1 ] && [ -f "$1" ] || { echo "need exactly one pqmesh-*-linux-$arch.tar.gz in deploy/docker/prebuilt/" >&2; exit 1; }; \
    mkdir /x && tar -xzf "$1" -C /x && mkdir -p /opt/pqmesh && \
    mv /x/*/opt/pqmesh/openssl /x/*/opt/pqmesh/strongswan /opt/pqmesh/

FROM ${TOOLCHAIN} AS toolchain

FROM ${BASE} AS runtime
ARG VERSION=dev
LABEL org.opencontainers.image.title="pqmesh" \
      org.opencontainers.image.description="Post-quantum (CNSA 2.0) mesh VPN on strongSwan + the OpenSSL FIPS provider" \
      org.opencontainers.image.source="https://github.com/bstinchcomb1/pqmesh" \
      org.opencontainers.image.licenses="GPL-2.0-or-later" \
      org.opencontainers.image.version="${VERSION}"
RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 iptables ca-certificates tini \
    && rm -rf /var/lib/apt/lists/*
COPY --from=toolchain /opt/pqmesh /opt/pqmesh
COPY --from=go /out/ /usr/local/bin/
COPY deploy/strongswan/strongswan.conf.in /opt/pqmesh/strongswan.conf.in
COPY deploy/docker/entrypoint.sh /usr/local/bin/pqmesh-entrypoint
COPY LICENSE NOTICE SOURCE-OFFER.md /usr/share/doc/pqmesh/
COPY man/*.7 /usr/local/share/man/man7/
COPY man/*.8 /usr/local/share/man/man8/
ENV PQMESH_OPENSSL=/opt/pqmesh/openssl \
    OPENSSL_CONF=/opt/pqmesh/openssl/ssl/openssl.cnf \
    PATH=/opt/pqmesh/strongswan/sbin:/opt/pqmesh/openssl/bin:$PATH
VOLUME ["/var/lib/pqmesh", "/var/lib/pqmesh-control"]
# Unhealthy == not compliant: pqverify exits non-zero on any FAIL.
# Cheap liveness check (no network traffic, no self-tests); the full pqverify
# audit runs inside the container every PQMESH_AUDIT_INTERVAL (default 15m)
# and a NOT COMPLIANT result turns the container unhealthy.
HEALTHCHECK --interval=1m --timeout=20s --start-period=90s \
    CMD pqmesh-entrypoint health >/dev/null || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/pqmesh-entrypoint"]
CMD ["node"]

# ---- Opengear simulator image (tests only; never deploy) ---------------------
#   docker build --target sim -f deploy/docker/Dockerfile -t pqmesh:sim .
FROM runtime AS sim
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*
COPY --from=go /tools/ogsim /usr/local/bin/ogsim

# The default target is the production image.
FROM runtime
