BINARY           := concert
VERSION          := $(shell cat VERSION)
BIN_DIR          := bin
DIST_DIR         := dist
TARGET_OSES      ?= linux darwin
TARGET_ARCHES    ?= amd64 arm64
PLATFORMS        := $(foreach a,$(TARGET_ARCHES),linux/$(a))
DARWIN_PLATFORMS := $(foreach a,$(TARGET_ARCHES),darwin/$(a))
ALL_PLATFORMS    := $(foreach o,$(TARGET_OSES),$(foreach a,$(TARGET_ARCHES),$(o)/$(a)))
ALL_DEFINED_PLATFORMS := $(sort $(PLATFORMS) $(DARWIN_PLATFORMS) $(ALL_PLATFORMS))

BINARIES      := concert wpconcert econcert bench-concert concert-client concert-kv concert-cache concert-watchdog
FIPS_BINARIES := concert-fips wpconcert-fips econcert-fips

GO_BUILD_FLAGS := -trimpath -buildvcs=false
GO_LDFLAGS     := -s -w

IMAGE_PREFIX     ?=
DOCKER_PLATFORMS ?= linux/amd64,linux/arm64
DOCKER_PUSH      ?= false

os   = $(word 1,$(subst /, ,$1))
arch = $(word 2,$(subst /, ,$1))
img  = $(if $(IMAGE_PREFIX),$(IMAGE_PREFIX)/$(1),$(1))

.PHONY: all test test-race test-testnet lint clean bench build build-darwin build-all build-fips dist docker docker-buildx sbom vulncheck checksums secret-scan check-selinux-sync packages helm-lint $(ALL_DEFINED_PLATFORMS)

all: lint clean test test-race bench summary build sbom checksums

test:
	go test -count=1 ./internal/... ./cmd/concert ./cmd/bench-concert ./cmd/concert-kv ./cmd/concert-cache ./cmd/concert-watchdog
	go test -count=1 -tags wordpress ./internal/... ./cmd/wpconcert
	go test -count=1 -tags "wordpress,enterprise" ./...

test-race:
	go test -race -count=1 ./internal/... ./cmd/concert ./cmd/bench-concert ./cmd/concert-kv ./cmd/concert-cache ./cmd/concert-watchdog
	go test -race -count=1 -tags wordpress ./internal/... ./cmd/wpconcert
	go test -race -count=1 -tags "wordpress,enterprise" ./...

test-testnet:
	go test -v -count=1 -tags "wordpress,enterprise,livetestnet" -timeout 10m ./internal/server -run TestLiveTestnet

bench:
	go test -bench=. -benchmem -tags "wordpress,enterprise" ./...

lint:
	go vet ./internal/... ./cmd/concert ./cmd/bench-concert ./cmd/concert-kv ./cmd/concert-cache ./cmd/concert-watchdog
	go vet -tags wordpress ./internal/... ./cmd/wpconcert
	go vet -tags "wordpress,enterprise" ./...

vulncheck:
	govulncheck ./cmd/concert ./cmd/bench-concert ./cmd/concert-kv ./cmd/concert-cache ./cmd/concert-watchdog
	govulncheck -tags wordpress ./cmd/wpconcert
	govulncheck -tags "wordpress,enterprise" ./...

sbom:
	@mkdir -p $(BIN_DIR)
	python3 scripts/generate-sbom.py --pkg ./cmd/concert --name concert -o $(BIN_DIR)/concert-sbom.cdx.json
	python3 scripts/generate-sbom.py --pkg ./cmd/wpconcert --tags wordpress --name wpconcert -o $(BIN_DIR)/wpconcert-sbom.cdx.json
	python3 scripts/generate-sbom.py --pkg ./cmd/econcert --tags "wordpress,enterprise" --name econcert -o $(BIN_DIR)/econcert-sbom.cdx.json
	python3 scripts/generate-sbom.py --pkg ./cmd/concert-kv --name concert-kv -o $(BIN_DIR)/concert-kv-sbom.cdx.json
	python3 scripts/generate-sbom.py --pkg ./cmd/concert-cache --name concert-cache -o $(BIN_DIR)/concert-cache-sbom.cdx.json
	python3 scripts/generate-sbom.py --pkg ./cmd/concert-watchdog --name concert-watchdog -o $(BIN_DIR)/concert-watchdog-sbom.cdx.json
	python3 scripts/generate-sbom.py --pkg ./cmd/concert-client --name concert-client -o $(BIN_DIR)/concert-client-sbom.cdx.json
	python3 scripts/generate-sbom.py --pkg ./cmd/bench-concert --name bench-concert -o $(BIN_DIR)/bench-concert-sbom.cdx.json

secret-scan:
	bash scripts/secret-scan.sh

check-selinux-sync:
	bash scripts/check-selinux-sync.sh

packages: build build-fips
	bash scripts/build-packages.sh

helm-lint:
	helm lint --strict deploy/charts/concert

clean:
	go clean ./...
	rm -rf $(BIN_DIR) $(DIST_DIR)

summary:
	summarize -s useExpanded,internal/server/templates/lib,.git,.idea,summaries,lemmings -x useExpanded,png,jpg,LICENSE

build: $(PLATFORMS)

build-darwin: $(DARWIN_PLATFORMS)

build-all: $(ALL_PLATFORMS)

# FIPS 140-3 validated Go cryptographic module builds (Go 1.24+, Linux only).
build-fips:
	@mkdir -p $(BIN_DIR)
	@set -eu; if echo " $(TARGET_OSES) " | grep -q " linux "; then \
		for arch in $(TARGET_ARCHES); do \
			echo "==> Building Linux FIPS 140-3 binaries ($$arch)"; \
			CGO_ENABLED=0 GOFIPS140=v1.0.0 GOOS=linux GOARCH=$$arch \
				go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
				-o $(BIN_DIR)/concert-fips-linux-$$arch ./cmd/concert; \
			CGO_ENABLED=0 GOFIPS140=v1.0.0 GOOS=linux GOARCH=$$arch \
				go build -tags wordpress $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
				-o $(BIN_DIR)/wpconcert-fips-linux-$$arch ./cmd/wpconcert; \
			CGO_ENABLED=0 GOFIPS140=v1.0.0 GOOS=linux GOARCH=$$arch \
				go build -tags "wordpress,enterprise" $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
				-o $(BIN_DIR)/econcert-fips-linux-$$arch ./cmd/econcert; \
		done; \
	else \
		echo "==> Skipping Linux FIPS builds (TARGET_OSES=$(TARGET_OSES))"; \
	fi

checksums:
	@cd $(BIN_DIR) && shasum -a 256 $$(ls -1 concert-* wpconcert-* econcert-* bench-concert-* | sort -u) > SHA256SUMS.txt

# Package Linux + Darwin release tarballs, Linux FIPS tarballs, all 8 CycloneDX 1.5 SBOMs, and SHA256SUMS.txt into dist/.
dist: build-all build-fips sbom
	@rm -rf $(DIST_DIR)
	@mkdir -p $(DIST_DIR)
	@set -eu; for name in $(BINARIES); do \
		for plat in $(ALL_PLATFORMS); do \
			os=$${plat%/*}; \
			arch=$${plat#*/}; \
			stage=$$(mktemp -d); \
			cp $(BIN_DIR)/$$name-$$os-$$arch $$stage/$$name; \
			chmod 0755 $$stage/$$name; \
			cp LICENSE VERSION $$stage/; \
			COPYFILE_DISABLE=1 tar -C $$stage -czf $(DIST_DIR)/$$name-$(VERSION)-$$os-$$arch.tar.gz $$name LICENSE VERSION; \
			rm -rf $$stage; \
		done; \
	done
	@set -eu; if echo " $(TARGET_OSES) " | grep -q " linux "; then \
		for name in $(FIPS_BINARIES); do \
			for arch in $(TARGET_ARCHES); do \
				stage=$$(mktemp -d); \
				cp $(BIN_DIR)/$$name-linux-$$arch $$stage/$$name; \
				chmod 0755 $$stage/$$name; \
				cp LICENSE VERSION $$stage/; \
				COPYFILE_DISABLE=1 tar -C $$stage -czf $(DIST_DIR)/$$name-$(VERSION)-linux-$$arch.tar.gz $$name LICENSE VERSION; \
				rm -rf $$stage; \
			done; \
		done; \
	fi
	@set -eu; for name in $(BINARIES); do \
		cp $(BIN_DIR)/$$name-sbom.cdx.json $(DIST_DIR)/$$name-$(VERSION)-sbom.cdx.json; \
	done
	@cd $(DIST_DIR) && shasum -a 256 *.tar.gz *.cdx.json > SHA256SUMS.txt
	@echo "Packaged $(TARGET_OSES) ($(TARGET_ARCHES)) $(VERSION) release artifacts in $(DIST_DIR)/"

# Build local distroless container images for all 8 editions and companion binaries.
docker:
	docker build -f Dockerfile --build-arg VERSION=$(VERSION) \
		-t $(call img,concert):$(VERSION) -t $(call img,concert):latest .
	docker build -f Dockerfile.wpconcert --build-arg VERSION=$(VERSION) \
		-t $(call img,wpconcert):$(VERSION) -t $(call img,wpconcert):latest .
	docker build -f Dockerfile.econcert --build-arg VERSION=$(VERSION) \
		-t $(call img,econcert):$(VERSION) -t $(call img,econcert):latest .
	docker build -f Dockerfile.kv --build-arg VERSION=$(VERSION) \
		-t $(call img,concert-kv):$(VERSION) -t $(call img,concert-kv):latest .
	docker build -f Dockerfile.cache --build-arg VERSION=$(VERSION) \
		-t $(call img,concert-cache):$(VERSION) -t $(call img,concert-cache):latest .
	docker build -f Dockerfile.watchdog --build-arg VERSION=$(VERSION) \
		-t $(call img,concert-watchdog):$(VERSION) -t $(call img,concert-watchdog):latest .
	docker build -f Dockerfile.client --build-arg VERSION=$(VERSION) \
		-t $(call img,concert-client):$(VERSION) -t $(call img,concert-client):latest .
	docker build -f Dockerfile.bench --build-arg VERSION=$(VERSION) \
		-t $(call img,bench-concert):$(VERSION) -t $(call img,bench-concert):latest .

# Build multi-arch Linux (amd64 + arm64) distroless images via Docker Buildx.
# Pass IMAGE_PREFIX=ghcr.io/andreimerlescu DOCKER_PUSH=true to publish manifests.
docker-buildx:
	docker buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile --build-arg VERSION=$(VERSION) \
		-t $(call img,concert):$(VERSION) -t $(call img,concert):latest \
		$(if $(filter true,$(DOCKER_PUSH)),--push,) .
	docker buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile.wpconcert --build-arg VERSION=$(VERSION) \
		-t $(call img,wpconcert):$(VERSION) -t $(call img,wpconcert):latest \
		$(if $(filter true,$(DOCKER_PUSH)),--push,) .
	docker buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile.econcert --build-arg VERSION=$(VERSION) \
		-t $(call img,econcert):$(VERSION) -t $(call img,econcert):latest \
		$(if $(filter true,$(DOCKER_PUSH)),--push,) .
	docker buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile.kv --build-arg VERSION=$(VERSION) \
		-t $(call img,concert-kv):$(VERSION) -t $(call img,concert-kv):latest \
		$(if $(filter true,$(DOCKER_PUSH)),--push,) .
	docker buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile.cache --build-arg VERSION=$(VERSION) \
		-t $(call img,concert-cache):$(VERSION) -t $(call img,concert-cache):latest \
		$(if $(filter true,$(DOCKER_PUSH)),--push,) .
	docker buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile.watchdog --build-arg VERSION=$(VERSION) \
		-t $(call img,concert-watchdog):$(VERSION) -t $(call img,concert-watchdog):latest \
		$(if $(filter true,$(DOCKER_PUSH)),--push,) .
	docker buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile.client --build-arg VERSION=$(VERSION) \
		-t $(call img,concert-client):$(VERSION) -t $(call img,concert-client):latest \
		$(if $(filter true,$(DOCKER_PUSH)),--push,) .
	docker buildx build --platform $(DOCKER_PLATFORMS) -f Dockerfile.bench --build-arg VERSION=$(VERSION) \
		-t $(call img,bench-concert):$(VERSION) -t $(call img,bench-concert):latest \
		$(if $(filter true,$(DOCKER_PUSH)),--push,) .

$(ALL_DEFINED_PLATFORMS):
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=$(call os,$@) GOARCH=$(call arch,$@) \
		go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
		-o $(BIN_DIR)/concert-$(call os,$@)-$(call arch,$@) ./cmd/concert
	CGO_ENABLED=0 GOOS=$(call os,$@) GOARCH=$(call arch,$@) \
		go build -tags wordpress $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
		-o $(BIN_DIR)/wpconcert-$(call os,$@)-$(call arch,$@) ./cmd/wpconcert
	CGO_ENABLED=0 GOOS=$(call os,$@) GOARCH=$(call arch,$@) \
		go build -tags "wordpress,enterprise" $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
		-o $(BIN_DIR)/econcert-$(call os,$@)-$(call arch,$@) ./cmd/econcert
	CGO_ENABLED=0 GOOS=$(call os,$@) GOARCH=$(call arch,$@) \
		go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
		-o $(BIN_DIR)/bench-concert-$(call os,$@)-$(call arch,$@) ./cmd/bench-concert
	CGO_ENABLED=0 GOOS=$(call os,$@) GOARCH=$(call arch,$@) \
		go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
		-o $(BIN_DIR)/concert-client-$(call os,$@)-$(call arch,$@) ./cmd/concert-client
	CGO_ENABLED=0 GOOS=$(call os,$@) GOARCH=$(call arch,$@) \
		go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
		-o $(BIN_DIR)/concert-kv-$(call os,$@)-$(call arch,$@) ./cmd/concert-kv
	CGO_ENABLED=0 GOOS=$(call os,$@) GOARCH=$(call arch,$@) \
		go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
		-o $(BIN_DIR)/concert-cache-$(call os,$@)-$(call arch,$@) ./cmd/concert-cache
	CGO_ENABLED=0 GOOS=$(call os,$@) GOARCH=$(call arch,$@) \
		go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" \
		-o $(BIN_DIR)/concert-watchdog-$(call os,$@)-$(call arch,$@) ./cmd/concert-watchdog
