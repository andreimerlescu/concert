#!/usr/bin/env python3
"""Render deterministic Homebrew formulae for the Concert Suite from SHA256SUMS.txt.

Generates four formulae under <out>/Formula/:
  - concert.rb         (Core front-door proxy + optional local dev brew service)
  - concert-client.rb  (Operator / AI-agent CLI)
  - bench-concert.rb   (Lemmings load / fairness / soak-100k benchmarker)
  - concert-suite.rb   (Full suite: wpconcert, econcert, concert-kv, concert-cache,
                        concert-watchdog + dependencies on the three base formulae)

Fails closed if any expected OS/arch tarball SHA-256 is missing or malformed.
"""

import argparse
import re
import sys
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SEMVER_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")

PLATFORMS = (
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "arm64"),
    ("linux", "amd64"),
)

SUITE_COMPANIONS = (
    "econcert",
    "concert-kv",
    "concert-cache",
    "concert-watchdog",
)


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            raise ValueError(f"{path}:{lineno}: malformed checksum line: {raw!r}")
        digest, filename = parts[0].lower(), parts[-1].lstrip("*")
        if not SHA256_RE.match(digest):
            raise ValueError(f"{path}:{lineno}: invalid sha256 digest: {digest!r}")
        sums[Path(filename).name] = digest
    return sums


def tarball_name(binary: str, tag: str, os_name: str, arch: str) -> str:
    return f"{binary}-{tag}-{os_name}-{arch}.tar.gz"


def tarball_url(repo: str, tag: str, filename: str) -> str:
    return f"https://github.com/{repo}/releases/download/{tag}/{filename}"


def require_sha(sums: dict[str, str], filename: str) -> str:
    digest = sums.get(filename)
    if not digest:
        raise KeyError(f"missing SHA-256 entry for {filename}")
    return digest


def render_platform_blocks(
    repo: str,
    tag: str,
    sums: dict[str, str],
    primary_binary: str,
    resources: tuple[str, ...] = (),
) -> str:
    lines: list[str] = []
    for os_name, brew_os in (("darwin", "on_macos"), ("linux", "on_linux")):
        lines.append(f"  {brew_os} do")
        for arch, brew_arch in (("arm64", "on_arm"), ("amd64", "on_intel")):
            primary_file = tarball_name(primary_binary, tag, os_name, arch)
            primary_sha = require_sha(sums, primary_file)
            lines.append(f"    {brew_arch} do")
            lines.append(f'      url "{tarball_url(repo, tag, primary_file)}"')
            lines.append(f'      sha256 "{primary_sha}"')
            for res_bin in resources:
                res_file = tarball_name(res_bin, tag, os_name, arch)
                res_sha = require_sha(sums, res_file)
                lines.append("")
                lines.append(f'      resource "{res_bin}" do')
                lines.append(f'        url "{tarball_url(repo, tag, res_file)}"')
                lines.append(f'        sha256 "{res_sha}"')
                lines.append("      end")
            lines.append("    end")
        lines.append("  end")
    return "\n".join(lines)


def render_single_formula(
    class_name: str,
    binary: str,
    desc: str,
    repo: str,
    tag: str,
    brew_version: str,
    sums: dict[str, str],
    include_service: bool = False,
) -> str:
    platform_blocks = render_platform_blocks(repo, tag, sums, binary)
    service_block = ""
    if include_service:
        service_block = """
  service do
    run [opt_bin/"concert", "-listen", "127.0.0.1:8080", "-data-dir", var/"concert"]
    keep_alive true
    working_dir var/"concert"
    log_path var/"log/concert.log"
    error_log_path var/"log/concert.log"
  end
"""

    return f"""# typed: false
# frozen_string_literal: true

class {class_name} < Formula
  desc "{desc}"
  homepage "https://github.com/{repo}"
  version "{brew_version}"
  license "Apache-2.0"

{platform_blocks}

  def install
    bin.install "{binary}"
  end
{service_block}
  test do
    assert_match version.to_s, shell_output("#{{bin}}/{binary} -version")
  end
end
"""


def render_suite_formula(
    repo: str,
    tag: str,
    brew_version: str,
    sums: dict[str, str],
    tap_prefix: str,
) -> str:
    platform_blocks = render_platform_blocks(
        repo, tag, sums, primary_binary="wpconcert", resources=SUITE_COMPANIONS
    )
    install_resources = "\n".join(
        f'    resource("{b}").stage {{ bin.install "{b}" }}' for b in SUITE_COMPANIONS
    )
    test_lines = "\n".join(
        f'    assert_match version.to_s, shell_output("#{{bin}}/{b} -version")'
        for b in ("wpconcert",) + SUITE_COMPANIONS
    )
    return f"""# typed: false
# frozen_string_literal: true

class ConcertSuite < Formula
  desc "Full Concert Suite companion editions and daemons (wpconcert, econcert, kv, cache, watchdog)"
  homepage "https://github.com/{repo}"
  version "{brew_version}"
  license "Apache-2.0"

  depends_on "{tap_prefix}/concert"
  depends_on "{tap_prefix}/concert-client"
  depends_on "{tap_prefix}/bench-concert"

{platform_blocks}

  def install
    bin.install "wpconcert"
{install_resources}
  end

  test do
{test_lines}
  end
end
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Render Concert Homebrew formulae")
    parser.add_argument("--version", required=True, help="Release tag (e.g. v1.0.0)")
    parser.add_argument("--checksums", required=True, help="Path to dist/SHA256SUMS.txt")
    parser.add_argument("--out", required=True, help="Output directory (writes Formula/*.rb)")
    parser.add_argument("--repo", default="andreimerlescu/concert", help="GitHub owner/repo")
    parser.add_argument("--tap-prefix", default="andreimerlescu/tap", help="Homebrew tap prefix")
    args = parser.parse_args()

    m = SEMVER_RE.match(args.version.strip())
    if not m:
        print(f"ERROR: invalid semver version: {args.version!r}", file=sys.stderr)
        return 1
    brew_version = m.group(1)
    tag = args.version.strip()
    if not tag.startswith("v"):
        tag = f"v{tag}"

    sums = parse_checksums(Path(args.checksums))
    formula_dir = Path(args.out) / "Formula"
    formula_dir.mkdir(parents=True, exist_ok=True)

    outputs = {
        "concert.rb": render_single_formula(
            class_name="Concert",
            binary="concert",
            desc="Zero-CGO FIFO waiting-room reverse proxy and front-door server",
            repo=args.repo,
            tag=tag,
            brew_version=brew_version,
            sums=sums,
            include_service=True,
        ),
        "concert-client.rb": render_single_formula(
            class_name="ConcertClient",
            binary="concert-client",
            desc="Operator and AI-agent CLI for Concert waiting rooms and 4-chain Fast-Lane bidding",
            repo=args.repo,
            tag=tag,
            brew_version=brew_version,
            sums=sums,
        ),
        "bench-concert.rb": render_single_formula(
            class_name="BenchConcert",
            binary="bench-concert",
            desc="Lemmings capacity ramp-and-bisect, fairness, and 100k-connection soak load generator",
            repo=args.repo,
            tag=tag,
            brew_version=brew_version,
            sums=sums,
        ),
        "concert-suite.rb": render_suite_formula(
            repo=args.repo,
            tag=tag,
            brew_version=brew_version,
            sums=sums,
            tap_prefix=args.tap_prefix,
        ),
    }

    for filename, content in outputs.items():
        target = formula_dir / filename
        target.write_text(content, encoding="utf-8")
        print(f"Wrote {target}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
