# SPDX-License-Identifier: GPL-2.0-or-later
PREFIX_OSSL ?= /opt/pqmesh/openssl
PREFIX_SW   ?= /opt/pqmesh/strongswan
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS     := -X github.com/bstinchcomb1/pqmesh/internal/version.Version=$(VERSION) \
               -X github.com/bstinchcomb1/pqmesh/internal/version.Commit=$(COMMIT)

.PHONY: build test vet lint man toolchain vendor lab verify negative opengear-sim bench down docker docker-sim dist validate soak

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ ./cmd/... ./tools/...

test: vet
	go test -race ./...

vet:
	@test -z "$$(gofmt -l . | tee /dev/stderr)"
	go vet ./...

lint: vet
	shellcheck -S warning third_party/*.sh scripts/*.sh lab/*.sh deploy/docker/entrypoint.sh deploy/opengear-sim/run.sh
	mandoc -T lint -W warning man/*

# Read a manual page from the source tree: make man PAGE=pqmesh-control.8
man:
	mandoc -a man/$(or $(PAGE),pqmesh.7)

vendor:
	third_party/vendor-sources.sh

toolchain:
	third_party/build-openssl.sh $(PREFIX_OSSL)
	LAB=$(LAB) third_party/build-strongswan.sh $(PREFIX_SW) $(PREFIX_OSSL)

lab: build
	sudo lab/lab.sh up
verify:
	sudo lab/lab.sh verify
negative:
	sudo lab/lab.sh negative
opengear-sim:
	sudo lab/opengear-sim.sh run
bench:
	sudo lab/bench.sh
down:
	sudo lab/lab.sh down

docker:
	docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -f deploy/docker/Dockerfile \
	  --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t ghcr.io/bstinchcomb1/pqmesh:$(VERSION) .
docker-sim:
	docker build --target sim -f deploy/docker/Dockerfile -t pqmesh:sim .
	deploy/opengear-sim/run.sh

dist:
	for a in amd64 armv7 arm64 sources; do scripts/make-dist.sh $(VERSION) $$a dist; done

validate: build
	sudo scripts/validate-all.sh

soak: build
	sudo lab/soak.sh run
