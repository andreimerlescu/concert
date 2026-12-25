# Concert Suite Distribution Channels & Release Automation

Concert publishes all **8 binaries** (`concert`, `wpconcert`, `econcert`, `concert-kv`, `concert-cache`, `concert-watchdog`, `concert-client`, `bench-concert`) plus **3 Linux FIPS 140-3 builds** (`concert-fips`, `wpconcert-fips`, `econcert-fips`) through **manual-only** (`workflow_dispatch`) GitHub Actions workflows — neither pipeline auto-runs on push or pull request.

---

## 1. Operator Installation & Cryptographic Verification

### 1.1 Cosign-Signed GHCR Container Images

Multi-arch (`linux/amd64`, `linux/arm64`) non-root (`USER 65532:65532`) distroless images are published for every binary at `ghcr.io/andreimerlescu/<binary>`:

```bash
# Pull standard Core, WordPress, or Enterprise edition
docker pull ghcr.io/andreimerlescu/concert:v1.0.1
docker pull ghcr.io/andreimerlescu/wpconcert:v1.0.1
docker pull ghcr.io/andreimerlescu/econcert:v1.0.1

# Pull FIPS 140-3 Linux variants (GOFIPS140=v1.0.0)
docker pull ghcr.io/andreimerlescu/concert:v1.0.1-fips
docker pull ghcr.io/andreimerlescu/wpconcert:v1.0.1-fips
docker pull ghcr.io/andreimerlescu/econcert:v1.0.1-fips

# Companion daemons & CLIs
docker pull ghcr.io/andreimerlescu/concert-kv:v1.0.1
docker pull ghcr.io/andreimerlescu/concert-cache:v1.0.1
docker pull ghcr.io/andreimerlescu/concert-watchdog:v1.0.1
docker pull ghcr.io/andreimerlescu/concert-client:v1.0.1
docker pull ghcr.io/andreimerlescu/bench-concert:v1.0.1
```

Verify container signatures and CycloneDX 1.5 SBOM attestations with Sigstore Cosign keyless OIDC:

```bash
DIGEST="$(docker inspect --format='{{index .RepoDigests 0}}' ghcr.io/andreimerlescu/concert:v1.0.1)"

cosign verify \
  --certificate-identity-regexp '^https://github\.com/andreimerlescu/concert/\.github/workflows/release\.yml@refs/heads/master$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "$DIGEST"

cosign verify-attestation --type cyclonedx \
  --certificate-identity-regexp '^https://github\.com/andreimerlescu/concert/\.github/workflows/release\.yml@refs/heads/master$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "$DIGEST"
```

### 1.2 Homebrew Tap (macOS `arm64`/`amd64` & Linuxbrew)

```bash
brew tap andreimerlescu/tap

# Workstation CLIs & Core front door
brew install andreimerlescu/tap/concert
brew install andreimerlescu/tap/concert-client
brew install andreimerlescu/tap/bench-concert

# Full suite (wpconcert, econcert, concert-kv, concert-cache, concert-watchdog + core)
brew install andreimerlescu/tap/concert-suite
```

Every formula pins exact GitHub Release URLs and SHA-256 digests from `SHA256SUMS.txt` and verifies `-version` in its `test do` block.

### 1.3 OCI Helm Chart (`oci://ghcr.io/andreimerlescu/charts/concert`)

```bash
# Verify chart signature before installing
cosign verify \
  --certificate-identity-regexp '^https://github\.com/andreimerlescu/concert/\.github/workflows/release\.yml@refs/heads/master$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/andreimerlescu/charts/concert:1.0.1

# Install Core edition (supply secrets strictly via pre-created Kubernetes Secret)
helm upgrade --install concert oci://ghcr.io/andreimerlescu/charts/concert \
  --version 1.0.1 \
  --namespace concert --create-namespace \
  --set edition=concert \
  --set config.upstream=http://origin.default.svc.cluster.local:3000 \
  --set secrets.existingSecret=concert-core-secrets

# Install Enterprise + concert-kv + concert-cache + FIPS + Observability
helm upgrade --install econcert oci://ghcr.io/andreimerlescu/charts/concert \
  --version 1.0.1 \
  --namespace concert --create-namespace \
  --set edition=econcert \
  --set fips=true \
  --set workloadKind=StatefulSet \
  --set config.hardened=true \
  --set config.sharedQueue=true \
  --set secrets.existingSecret=concert-enterprise-secrets \
  --set kv.enabled=true \
  --set kv.existingSecret=concert-kv-secret \
  --set cache.enabled=true \
  --set cache.existingSecret=concert-cache-secret \
  --set observability.serviceMonitor.enabled=true \
  --set observability.prometheusRule.enabled=true
```

Chart source and JSON schema (`values.schema.json`) live under [`deploy/charts/concert/`](../deploy/charts/concert/).

### 1.4 Debian / Ubuntu (`.deb` Signed APT Repository — DEB822)

```bash
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://andreimerlescu.github.io/concert/apt/concert-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/concert-archive-keyring.gpg >/dev/null
curl -fsSL https://andreimerlescu.github.io/concert/apt/concert.sources \
  | sudo tee /etc/apt/sources.list.d/concert.sources >/dev/null

sudo apt-get update
sudo apt-get install -y concert            # or wpconcert, econcert, concert-fips, concert-kv, concert-cache, concert-watchdog, concert-tools
```

- **Side-by-side coexistence:** `concert`, `wpconcert`, and `econcert` share `concert-common` and ship distinct systemd unit names (`concert.service`, `wpconcert.service`, `econcert.service`) so you can migrate editions cleanly.
- **FIPS separation:** `concert-fips`, `wpconcert-fips`, and `econcert-fips` replace only their corresponding non-FIPS package to prevent accidental downgrade.
- **Zero auto-start on fresh install:** Configure `/etc/concert/<edition>.env` and place `0600` secret files under `/etc/concert/secrets/` (referenced via `*_FILE`), then run `sudo systemctl enable --now concert.service`.

### 1.5 Rocky Linux / RHEL / AlmaLinux / Fedora (`.rpm` Signed DNF Repository + SELinux)

```bash
sudo curl -fsSL https://andreimerlescu.github.io/concert/rpm/concert.repo \
  -o /etc/yum.repos.d/concert.repo

sudo dnf install -y concert concert-selinux
```

- Every `.rpm` header and `repodata/repomd.xml` is GPG-signed (`gpgcheck=1`, `repo_gpgcheck=1`).
- `concert-selinux` ships the compiled `concert.pp` SELinux module generated from the exact same policy source (`packaging/selinux/`) used by `installer.sh`, verified in CI by `scripts/check-selinux-sync.sh`.

### 1.6 Static Release Tarballs, CycloneDX 1.5 SBOMs & SLSA Provenance

Download directly from [GitHub Releases](https://github.com/andreimerlescu/concert/releases) and verify checksums + Cosign bundle:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.txt.bundle \
  --certificate-identity-regexp '^https://github\.com/andreimerlescu/concert/\.github/workflows/release\.yml@refs/heads/master$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS.txt

sha256sum -c --ignore-missing SHA256SUMS.txt
```

---

## 2. How Manual Dispatch CI & Release Pipelines Work

Two **manual-only** (`workflow_dispatch`) workflows live under `.github/workflows/`. Neither workflow triggers automatically on `push` or `pull_request`. Both present the same dispatch form:

- **Use workflow from** (GitHub built-in branch/tag picker) + **`ref`** (optional text input for any branch name, tag, or short/full commit SHA; blank uses the branch selected above).
- **`os`** dropdown: `all`, `linux`, `darwin`.
- **`distro`** dropdown: `all`, `debian`, `ubuntu`, `rocky`, `docker`, `homebrew`.
- **`arch`** dropdown: `all`, `amd64`, `arm64` (executes on native Linux `ubuntu-latest` for `amd64` and `ubuntu-24.04-arm` for `arm64`; `darwin` binaries cross-compile on Linux).

1. **[`.github/workflows/ci.yml`](../.github/workflows/ci.yml):** Manual verification pipeline — resolves `ref` to an immutable 40-character commit SHA, validates `(os, distro, arch)` compatibility, and runs 3-matrix `go vet`/`go test`/`-race`, `govulncheck`, `scripts/secret-scan.sh`, `scripts/check-selinux-sync.sh`, filtered `make dist` + SBOMs, Homebrew formula rendering + `ruby -c` (when `os=all` and `arch=all`), `nfpm` + clean-room Debian 12 / Ubuntu 24.04 / Rocky 9 install/upgrade/purge tests, `helm lint --strict` + schema negative checks, and native `linux/amd64` / `linux/arm64` Docker build smoke tests for all 8 Dockerfiles.
2. **[`.github/workflows/release.yml`](../.github/workflows/release.yml):** Manual release & distribution pipeline (adds the `force_release` boolean toggle):
   - Resolves `ref`, checks out that exact commit, and reads `VERSION` (e.g. `v1.0.1`).
   - **If tag `vX.Y.Z` does not exist yet (or `force_release=true`):** Runs the full verification gate on the selected Linux `amd64`/`arm64` runner(s), creates annotated tag `vX.Y.Z` at the resolved commit, publishes GitHub Release tarballs + 8 SBOMs + SLSA provenance + Cosign signature, then fans out to the channels matching the selected `os`/`distro`/`arch` (GHCR containers, OCI Helm chart, `andreimerlescu/homebrew-tap` when `os=all` and `arch=all`, `.deb`/`.rpm` + `concert-selinux` packages, and GPG-signed APT/DNF GitHub Pages deployment).
   - **If tag `vX.Y.Z` already exists and `force_release=false`:** Skips release publishing and updates rolling `edge` / `sha-<short>` GHCR container tags (when `os != darwin` and `distro` is `all` or `docker`) after passing the verification gate.

To cut an official signed release, bump `VERSION` on `master`, then manually dispatch **`Release & Distribute`** from `master` (so GitHub's OIDC certificate identity matches `...@refs/heads/master`) with `os=all`, `distro=all`, `arch=all`.

---

## 3. Maintainer Runbook: One-Time Setup & Key Rotation

### 3.1 One-Time GitHub Repository Configuration

1. **GitHub Pages:** Settings → Pages → Build and deployment → Source: **GitHub Actions**.
2. **Release Environment:** Settings → Environments → create **`release`** (optionally enable **Required reviewers** for human approval before Homebrew/GPG jobs run).
3. **Secrets inside the `release` environment:**
   - `HOMEBREW_TAP_TOKEN`: Fine-grained PAT scoped exclusively to `andreimerlescu/homebrew-tap` with **Contents: Read and write**.
   - `GPG_PRIVATE_KEY`: ASCII-armored dedicated GPG **signing subkey** (keep the primary certifying key offline).
   - `GPG_PASSPHRASE`: Passphrase protecting `GPG_PRIVATE_KEY`.
4. **Actions Permissions:** Settings → Actions → General → Workflow permissions: default read is fine (jobs request least-privilege `permissions:` explicitly).

### 3.2 Generating & Rotating the APT/RPM Signing Subkey

Generate an offline primary key and export only a dedicated 1-year signing subkey for CI:

```bash
# On an offline/trusted workstation:
gpg --full-generate-key   # Ed25519/RSA-4096 certify-only primary key
# Add a dedicated signing subkey with 1y expiration:
gpg --quick-add-key <PRIMARY_FPR> rsa4096 sign 1y
# Export ONLY the signing subkey (never the offline primary secret key):
gpg --armor --export-secret-subkeys <SUBKEY_FPR>! > concert-signing-subkey.asc
```

**Annual rotation procedure (30-day dual-key overlap):**
1. At least 30 days before subkey expiry, add a new 1-year signing subkey on the offline primary key and export the combined public keyring.
2. Update `GPG_PRIVATE_KEY` (and `GPG_PASSPHRASE`) in the GitHub `release` environment.
3. Trigger a release (or `workflow_dispatch` with `force_release=true`) to publish updated `InRelease`, `repomd.xml.asc`, and `concert-archive-keyring.gpg`.
4. Maintain at least two maintainers with documented recovery access to the offline key backup and GitHub repository administration.

### 3.3 Deprecation & Support Window Policy

- **GitHub Releases & GHCR images:** Semver tags (`vX.Y.Z`) are immutable and retained indefinitely; security fixes target the active minor line (`v1.x`).
- **APT & DNF GitHub Pages repositories:** Retain the latest **10** published releases in the live package pool so operators can pin or roll back cleanly; older `.deb`/`.rpm` artifacts remain downloadable from GitHub Releases.
- **Helm Chart OCI versions:** Published versions are immutable; breaking `values.yaml` changes require a chart major version bump with a minimum 90-day deprecation notice in `docs/CHANGES.md`.
