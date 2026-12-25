#!/usr/bin/env bash
# Build all Concert .deb and .rpm packages using nfpm with reproducible timestamps.
# Expects prebuilt Linux binaries in bin/ (from `make build build-fips`).
# Optional: CONCERT_SELINUX_PP=/path/to/concert.pp to also build concert-selinux noarch RPM.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

command -v nfpm >/dev/null 2>&1 || {
    echo "ERROR: nfpm is required (https://nfpm.goreleaser.com/)" >&2
    exit 1
}

RAW_VERSION="$(cat VERSION | tr -d '[:space:]')"
export CONCERT_PKG_VERSION="${RAW_VERSION#v}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"

OUT_DIR="${OUT_DIR:-dist/packages}"
mkdir -p "$OUT_DIR"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

render_service_scripts() {
    local name="$1"
    local unit="$2"
    local tmpfiles="$3"
    local state_dir="$4"
    local state_owner="$5"

    local d="$WORK_DIR/scripts/$name"
    mkdir -p "$d"

    sed -e "s|@@UNIT@@|$unit|g" \
        -e "s|@@TMPFILES@@|$tmpfiles|g" \
        -e "s|@@STATE_DIR@@|$state_dir|g" \
        -e "s|@@STATE_OWNER@@|$state_owner|g" \
        packaging/scripts/service-postinst.sh.tmpl > "$d/postinst.sh"
    sed -e "s|@@UNIT@@|$unit|g" \
        packaging/scripts/service-prerm.sh.tmpl > "$d/prerm.sh"
    sed -e "s|@@STATE_DIR@@|$state_dir|g" \
        packaging/scripts/service-postrm.sh.tmpl > "$d/postrm.sh"
    chmod 0755 "$d"/*.sh

    export PKG_POSTINST="$d/postinst.sh"
    export PKG_PRERM="$d/prerm.sh"
    export PKG_POSTRM="$d/postrm.sh"
}

echo "==> Building concert-common (deb + rpm, arch=all/noarch)"
nfpm package --config packaging/nfpm/concert-common.yaml --packager deb --target "$OUT_DIR/"
nfpm package --config packaging/nfpm/concert-common.yaml --packager rpm --target "$OUT_DIR/"

build_frontdoor() {
    local base="$1"
    local desc="$2"

    render_service_scripts "$base" "${base}.service" "/usr/lib/tmpfiles.d/concert.conf" "" ""

    local marker="$WORK_DIR/${base}-fips.txt"
    printf "Concert FIPS 140-3 build (%s %s, GOFIPS140=v1.0.0)\n" "$base" "$RAW_VERSION" > "$marker"
    export FIPS_MARKER_FILE="$marker"

    for arch in amd64 arm64; do
        export PKG_NAME="$base"
        export BASE_NAME="$base"
        export PKG_ARCH="$arch"
        export PKG_DESCRIPTION="$desc"

        echo "==> Building ${base} (${arch}, deb + rpm)"
        nfpm package --config packaging/nfpm/frontdoor.yaml.tmpl --packager deb --target "$OUT_DIR/"
        nfpm package --config packaging/nfpm/frontdoor.yaml.tmpl --packager rpm --target "$OUT_DIR/"

        echo "==> Building ${base}-fips (${arch}, deb + rpm)"
        nfpm package --config packaging/nfpm/frontdoor-fips.yaml.tmpl --packager deb --target "$OUT_DIR/"
        nfpm package --config packaging/nfpm/frontdoor-fips.yaml.tmpl --packager rpm --target "$OUT_DIR/"
    done
}

build_frontdoor "concert" "Concert Core Edition FIFO waiting-room reverse proxy and front-door server."
build_frontdoor "wpconcert" "Concert WordPress and PHP-FPM FastCGI multi-host front-door server."
build_frontdoor "econcert" "Concert Enterprise active-active mesh, RBAC/MFA, and x402 Fast-Lane front-door server."

for arch in amd64 arm64; do
    export PKG_ARCH="$arch"

    echo "==> Building concert-kv (${arch}, deb + rpm)"
    render_service_scripts "concert-kv" "concert-kv.service" "/usr/lib/tmpfiles.d/concert-kv.conf" "/var/lib/concert-kv" "concert-kv"
    nfpm package --config packaging/nfpm/concert-kv.yaml --packager deb --target "$OUT_DIR/"
    nfpm package --config packaging/nfpm/concert-kv.yaml --packager rpm --target "$OUT_DIR/"

    echo "==> Building concert-cache (${arch}, deb + rpm)"
    render_service_scripts "concert-cache" "concert-cache.service" "/usr/lib/tmpfiles.d/concert-cache.conf" "" ""
    nfpm package --config packaging/nfpm/concert-cache.yaml --packager deb --target "$OUT_DIR/"
    nfpm package --config packaging/nfpm/concert-cache.yaml --packager rpm --target "$OUT_DIR/"

    echo "==> Building concert-watchdog (${arch}, deb + rpm)"
    render_service_scripts "concert-watchdog" "concert-watchdog.service" "" "" ""
    nfpm package --config packaging/nfpm/concert-watchdog.yaml --packager deb --target "$OUT_DIR/"
    nfpm package --config packaging/nfpm/concert-watchdog.yaml --packager rpm --target "$OUT_DIR/"

    echo "==> Building concert-tools (${arch}, deb + rpm)"
    nfpm package --config packaging/nfpm/concert-tools.yaml --packager deb --target "$OUT_DIR/"
    nfpm package --config packaging/nfpm/concert-tools.yaml --packager rpm --target "$OUT_DIR/"
done

if [[ -n "${CONCERT_SELINUX_PP:-}" && -f "${CONCERT_SELINUX_PP}" ]]; then
    echo "==> Building concert-selinux (noarch rpm)"
    export CONCERT_SELINUX_PP
    nfpm package --config packaging/nfpm/concert-selinux.yaml --packager rpm --target "$OUT_DIR/"
else
    echo "INFO: CONCERT_SELINUX_PP not set; skipping concert-selinux noarch RPM"
fi

(cd "$OUT_DIR" && shasum -a 256 *.deb *.rpm > PACKAGES-SHA256SUMS.txt)
echo "==> Built packages in $OUT_DIR:"
ls -lh "$OUT_DIR"
