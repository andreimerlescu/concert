#!/usr/bin/env bash
# Build static GPG-signed APT (DEB822) and DNF/YUM repositories for GitHub Pages.
#
# Inputs (environment):
#   PKG_DIR          Directory containing .deb and/or .rpm packages (default: dist/packages)
#   SITE_DIR         Output directory for GitHub Pages artifact (default: site)
#   SITE_BASE_URL    Public base URL (default: https://andreimerlescu.github.io/concert)
#   REPO_FORMATS     Required formats ("deb rpm", "deb", or "rpm"; default: "deb rpm")
#   GPG_KEY_ID       Key fingerprint or ID imported in current GNUPGHOME (required)
#   GPG_PASSPHRASE   Optional passphrase for the signing key (passed via fd, never logged)
set -euo pipefail

PKG_DIR="${PKG_DIR:-dist/packages}"
SITE_DIR="${SITE_DIR:-site}"
SITE_BASE_URL="${SITE_BASE_URL:-https://andreimerlescu.github.io/concert}"
REPO_FORMATS="${REPO_FORMATS:-deb rpm}"
GPG_KEY_ID="${GPG_KEY_ID:?GPG_KEY_ID must be set}"

require_deb=false
require_rpm=false
for fmt in $REPO_FORMATS; do
    case "$fmt" in
        deb) require_deb=true ;;
        rpm) require_rpm=true ;;
        *)
            echo "ERROR: unsupported format '$fmt' in REPO_FORMATS (expected deb and/or rpm)" >&2
            exit 1
            ;;
    esac
done

for tool in gpg dpkg-scanpackages apt-ftparchive createrepo_c rpmsign; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "ERROR: required tool '$tool' not found in PATH" >&2
        exit 1
    }
done

rm -rf "$SITE_DIR"
mkdir -p "$SITE_DIR/apt/pool/main" \
         "$SITE_DIR/apt/dists/stable/main/binary-amd64" \
         "$SITE_DIR/apt/dists/stable/main/binary-arm64" \
         "$SITE_DIR/rpm/packages"

gpg_sign() {
    if [[ -n "${GPG_PASSPHRASE:-}" ]]; then
        gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 -u "$GPG_KEY_ID" "$@" 3<<<"$GPG_PASSPHRASE"
    else
        gpg --batch --yes -u "$GPG_KEY_ID" "$@"
    fi
}

echo "==> Exporting public GPG keyring"
gpg --armor --export "$GPG_KEY_ID" > "$SITE_DIR/concert-archive-keyring.asc"
gpg --export "$GPG_KEY_ID" > "$SITE_DIR/concert-archive-keyring.gpg"
cp "$SITE_DIR/concert-archive-keyring.asc" "$SITE_DIR/apt/concert-archive-keyring.asc"
cp "$SITE_DIR/concert-archive-keyring.gpg" "$SITE_DIR/apt/concert-archive-keyring.gpg"
cp "$SITE_DIR/concert-archive-keyring.asc" "$SITE_DIR/rpm/RPM-GPG-KEY-concert"

shopt -s nullglob
debs=("$PKG_DIR"/*.deb)
rpms=("$PKG_DIR"/*.rpm)

if [[ "$require_deb" == "true" && ${#debs[@]} -eq 0 ]]; then
    echo "ERROR: no .deb files found in $PKG_DIR (required by REPO_FORMATS='$REPO_FORMATS')" >&2
    exit 1
fi
if [[ "$require_rpm" == "true" && ${#rpms[@]} -eq 0 ]]; then
    echo "ERROR: no .rpm files found in $PKG_DIR (required by REPO_FORMATS='$REPO_FORMATS')" >&2
    exit 1
fi
if [[ ${#debs[@]} -eq 0 && ${#rpms[@]} -eq 0 ]]; then
    echo "ERROR: neither .deb nor .rpm files found in $PKG_DIR" >&2
    exit 1
fi

if [[ ${#debs[@]} -gt 0 ]]; then
    echo "==> Populating APT pool & generating Packages indices"
    cp "${debs[@]}" "$SITE_DIR/apt/pool/main/"

    (
        cd "$SITE_DIR/apt"
        for arch in amd64 arm64; do
            dpkg-scanpackages --multiversion --arch "$arch" pool/main \
                > "dists/stable/main/binary-${arch}/Packages"
            gzip -9 -k -f "dists/stable/main/binary-${arch}/Packages"
        done

        apt-ftparchive \
            -o APT::FTPArchive::Release::Origin="YAH SOFTWARE LLC" \
            -o APT::FTPArchive::Release::Label="Concert" \
            -o APT::FTPArchive::Release::Suite="stable" \
            -o APT::FTPArchive::Release::Codename="stable" \
            -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
            -o APT::FTPArchive::Release::Components="main" \
            -o APT::FTPArchive::Release::Description="Official Concert Suite APT Repository" \
            release dists/stable > dists/stable/Release

        gpg_sign --digest-algo SHA256 --armor --detach-sign --output dists/stable/Release.gpg dists/stable/Release
        gpg_sign --digest-algo SHA256 --clearsign --output dists/stable/InRelease dists/stable/Release
    )

    cat > "$SITE_DIR/apt/concert.sources" <<EOF
Types: deb
URIs: ${SITE_BASE_URL}/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/concert-archive-keyring.gpg
EOF
else
    echo "INFO: no .deb files present in $PKG_DIR; skipping APT repository generation"
    rm -rf "$SITE_DIR/apt"
fi

if [[ ${#rpms[@]} -gt 0 ]]; then
    echo "==> Signing RPM packages & generating DNF/YUM repodata"
    cp "${rpms[@]}" "$SITE_DIR/rpm/packages/"

    RPM_HOME="$(mktemp -d)"
    cleanup_rpm() {
        rm -rf "$RPM_HOME"
    }
    trap cleanup_rpm EXIT

    if [[ -n "${GPG_PASSPHRASE:-}" ]]; then
        PASSPHRASE_FILE="$RPM_HOME/passphrase"
        chmod 0700 "$RPM_HOME"
        printf '%s' "$GPG_PASSPHRASE" > "$PASSPHRASE_FILE"
        chmod 0600 "$PASSPHRASE_FILE"
        cat > "$RPM_HOME/.rpmmacros" <<EOF
%_signature gpg
%_gpg_name ${GPG_KEY_ID}
%_gpg_digest_algo sha256
%__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor --pinentry-mode loopback --passphrase-file ${PASSPHRASE_FILE} -u "%{_gpg_name}" -sbo %{__signature_filename} %{__plaintext_filename}
EOF
    else
        cat > "$RPM_HOME/.rpmmacros" <<EOF
%_signature gpg
%_gpg_name ${GPG_KEY_ID}
%_gpg_digest_algo sha256
%__gpg_sign_cmd %{__gpg} gpg --batch --no-verbose --no-armor -u "%{_gpg_name}" -sbo %{__signature_filename} %{__plaintext_filename}
EOF
    fi

    for rpm_file in "$SITE_DIR/rpm/packages"/*.rpm; do
        HOME="$RPM_HOME" rpmsign --addsign "$rpm_file"
    done

    createrepo_c --database "$SITE_DIR/rpm"
    gpg_sign --digest-algo SHA256 --armor --detach-sign --output "$SITE_DIR/rpm/repodata/repomd.xml.asc" "$SITE_DIR/rpm/repodata/repomd.xml"

    cat > "$SITE_DIR/rpm/concert.repo" <<EOF
[concert]
name=Concert Suite Official Repository
baseurl=${SITE_BASE_URL}/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${SITE_BASE_URL}/rpm/RPM-GPG-KEY-concert
EOF
else
    echo "INFO: no .rpm files present in $PKG_DIR; skipping DNF/YUM repository generation"
    rm -rf "$SITE_DIR/rpm"
fi

cat > "$SITE_DIR/index.html" <<EOF
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Concert Package Repositories</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; color: #111; }
    pre { background: #f4f4f6; padding: 1rem; border-radius: 6px; overflow-x: auto; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  </style>
</head>
<body>
  <h1>Concert Suite — Official Signed Package Repositories</h1>
  <p>Zero-CGO FIFO Waiting-Room Reverse Proxy Suite — authored and published by <strong>YAH SOFTWARE LLC</strong> (<a href="https://github.com/andreimerlescu/concert">github.com/andreimerlescu/concert</a>).</p>

  <h2>Debian / Ubuntu (APT — DEB822)</h2>
  <pre><code>sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL ${SITE_BASE_URL}/apt/concert-archive-keyring.gpg | sudo tee /usr/share/keyrings/concert-archive-keyring.gpg >/dev/null
curl -fsSL ${SITE_BASE_URL}/apt/concert.sources | sudo tee /etc/apt/sources.list.d/concert.sources >/dev/null
sudo apt-get update
sudo apt-get install -y concert</code></pre>

  <h2>Rocky Linux / RHEL / AlmaLinux / Fedora (DNF/YUM)</h2>
  <pre><code>sudo curl -fsSL ${SITE_BASE_URL}/rpm/concert.repo -o /etc/yum.repos.d/concert.repo
sudo dnf install -y concert concert-selinux</code></pre>

  <h2>Public Signing Key</h2>
  <ul>
    <li><a href="concert-archive-keyring.asc">concert-archive-keyring.asc</a> (ASCII-armored)</li>
    <li><a href="concert-archive-keyring.gpg">concert-archive-keyring.gpg</a> (binary keyring)</li>
  </ul>
</body>
</html>
EOF

touch "$SITE_DIR/.nojekyll"
echo "==> Static APT & DNF repositories ready in $SITE_DIR/"
