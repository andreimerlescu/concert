#!/usr/bin/env python3
"""Unit tests for scripts/render-homebrew-formulae.py."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "render-homebrew-formulae.py"

ALL_BINARIES = (
    "concert",
    "wpconcert",
    "econcert",
    "concert-kv",
    "concert-cache",
    "concert-watchdog",
    "concert-client",
    "bench-concert",
)

PLATFORMS = (
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "arm64"),
    ("linux", "amd64"),
)


class RenderHomebrewFormulaeTest(unittest.TestCase):
    def _write_sums(self, path: Path, tag: str, omit: set[str] | None = None) -> None:
        omit = omit or set()
        lines = []
        idx = 0
        for b in ALL_BINARIES:
            for os_name, arch in PLATFORMS:
                fname = f"{b}-{tag}-{os_name}-{arch}.tar.gz"
                if fname in omit:
                    continue
                digest = f"{idx:064x}"
                lines.append(f"{digest}  {fname}")
                idx += 1
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_renders_all_four_formulae_and_valid_ruby(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sums_file = tmp_path / "SHA256SUMS.txt"
            out_dir = tmp_path / "tap"
            self._write_sums(sums_file, "v1.2.3")

            res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--version",
                    "v1.2.3",
                    "--checksums",
                    str(sums_file),
                    "--out",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

            expected = [
                "concert.rb",
                "concert-client.rb",
                "bench-concert.rb",
                "concert-suite.rb",
            ]
            for name in expected:
                rb = out_dir / "Formula" / name
                self.assertTrue(rb.is_file(), f"missing {rb}")
                text = rb.read_text(encoding="utf-8")
                self.assertIn('version "1.2.3"', text)
                self.assertIn("/releases/download/v1.2.3/", text)
                self.assertIn("-version", text)
                if shutil.which("ruby"):
                    chk = subprocess.run(
                        ["ruby", "-c", str(rb)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(chk.returncode, 0, f"ruby syntax error in {name}: {chk.stderr}")

            suite_text = (out_dir / "Formula" / "concert-suite.rb").read_text(encoding="utf-8")
            for comp in ("wpconcert", "econcert", "concert-kv", "concert-cache", "concert-watchdog"):
                self.assertIn(comp, suite_text)

    def test_fails_closed_on_missing_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sums_file = tmp_path / "SHA256SUMS.txt"
            out_dir = tmp_path / "tap"
            self._write_sums(sums_file, "v1.0.0", omit={"concert-client-v1.0.0-darwin-arm64.tar.gz"})

            res = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--version",
                    "v1.0.0",
                    "--checksums",
                    str(sums_file),
                    "--out",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
