#!/usr/bin/env bash
# Zero-dependency secret hygiene & distribution-channel safety scanner for Concert.
# Checks tracked files, packaging configs, systemd units, Helm charts, Dockerfiles,
# and GitHub Actions workflows for leaked credentials or plaintext secret directives.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

failures=0

fail() {
    echo "SECRET-SCAN FAIL: $*" >&2
    failures=$((failures + 1))
}

echo "==> Scanning repository for private keys and high-confidence tokens"
# Exclude test files with clearly synthetic test vectors and binary assets.
while IFS= read -r file; do
    [[ -f "$file" ]] || continue
    case "$file" in
        *.png|*.jpg|*.jpeg|*.gif|*.ico|*.svg|*.woff*|*.ttf|*.gz|*.tar*|*.deb|*.rpm|*.pp)
            continue
            ;;
        scripts/secret-scan.sh)
            continue
            ;;
    esac

    # 1. PEM private keys anywhere outside Go unit tests generating ephemeral fixtures
    if grep -nE 'BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY' "$file" >/dev/null 2>&1; then
        case "$file" in
            *_test.go|clients/*/src/tests/*|clients/*/src/Tests/*|clients/*/src/test/*) ;;
            *)
                fail "private key header found in $file"
                grep -nE 'BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY' "$file" >&2 || true
                ;;
        esac
    fi

    # 2. Live-looking cloud / VCS / SaaS tokens
    if grep -nE '(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|sk_live_[0-9A-Za-z]{20,})' "$file" >/dev/null 2>&1; then
        fail "live-format token found in $file"
        grep -nE '(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|sk_live_[0-9A-Za-z]{20,})' "$file" >&2 || true
    fi
done < <(git ls-files --cached --others --exclude-standard)

echo "==> Auditing systemd units and packaging env files for plaintext secrets"
if [[ -d packaging ]]; then
    while IFS= read -r unit; do
        # Never allow raw secret env assignments (without _FILE suffix) in systemd units or env skeletons.
        if grep -nE '^[[:space:]]*(Environment=)?CONCERT_[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|PASS|SEED|KEY)=' "$unit" >/dev/null 2>&1; then
            fail "plaintext secret directive found in $unit (must use *_FILE or LoadCredential=)"
            grep -nE '^[[:space:]]*(Environment=)?CONCERT_[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|PASS|SEED|KEY)=' "$unit" >&2 || true
        fi
    done < <(find packaging -type f \( -name '*.service' -o -name '*.env' \))
fi

echo "==> Auditing Helm chart values & templates for plaintext secrets"
if [[ -d deploy/charts/concert ]]; then
    if grep -rnE '^[[:space:]]*CONCERT_[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|PASS|SEED|KEY)[[:space:]]*:' deploy/charts/concert/values.yaml deploy/charts/concert/ci 2>/dev/null; then
        fail "plaintext secret key found in Helm values (must use existingSecret + *_FILE mounts)"
    fi
    # CONCERT_*_TLS_KEY takes a filesystem path to a mounted PEM key file, not a plaintext secret.
    if grep -rnE 'name:[[:space:]]*CONCERT_[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|PASS|SEED|KEY)[[:space:]]*$' deploy/charts/concert/templates 2>/dev/null | grep -vE 'CONCERT_[A-Z0-9_]*TLS_KEY[[:space:]]*$'; then
        fail "plaintext secret env var found in Helm template (must use *_FILE)"
    fi
fi

echo "==> Auditing Dockerfiles for secret build args or env vars"
for df in Dockerfile Dockerfile.*; do
    [[ -f "$df" ]] || continue
    if grep -nE '^[[:space:]]*(ARG|ENV)[[:space:]]+[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|PASS|PRIVATE_KEY)=' "$df" >/dev/null 2>&1; then
        fail "sensitive ARG/ENV found in $df"
        grep -nE '^[[:space:]]*(ARG|ENV)[[:space:]]+[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|PASS|PRIVATE_KEY)=' "$df" >&2 || true
    fi
done

echo "==> Auditing GitHub Actions workflows for secret echoing / unsafe interpolation"
if [[ -d .github/workflows ]]; then
    while IFS= read -r wf; do
        if grep -nE 'echo[[:space:]].*\$\{\{[[:space:]]*secrets\.' "$wf" >/dev/null 2>&1; then
            fail "secret echoed directly in $wf"
            grep -nE 'echo[[:space:]].*\$\{\{[[:space:]]*secrets\.' "$wf" >&2 || true
        fi
        if grep -nE 'set -x' "$wf" >/dev/null 2>&1; then
            fail "set -x found in $wf (risks leaking secrets to CI logs)"
        fi
    done < <(find .github/workflows -type f \( -name '*.yml' -o -name '*.yaml' \))
fi

if [[ "$failures" -gt 0 ]]; then
    echo "SECRET-SCAN: FAILED ($failures finding(s))" >&2
    exit 1
fi

echo "SECRET-SCAN: PASS (0 findings)"
