#!/usr/bin/env bash
# Verify that installer.sh's embedded SELinux policy matches packaging/selinux/ byte-for-byte.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

python3 - "$ROOT_DIR/installer.sh" "$TMP_DIR" <<'PY'
import re
import sys
from pathlib import Path

installer = Path(sys.argv[1]).read_text(encoding="utf-8")
out_dir = Path(sys.argv[2])

for ext in ("te", "fc", "if"):
    pattern = rf"cat > \"\$dir/\$MODULE\.{ext}\" <<'EOF'\n(.*?)\nEOF\n"
    m = re.search(pattern, installer, re.DOTALL)
    if not m:
        print(f"ERROR: could not extract $MODULE.{ext} heredoc from installer.sh", file=sys.stderr)
        sys.exit(1)
    (out_dir / f"concert.{ext}").write_text(m.group(1) + "\n", encoding="utf-8")
PY

for ext in te fc if; do
    if ! diff -u "packaging/selinux/concert.$ext" "$TMP_DIR/concert.$ext"; then
        echo "ERROR: installer.sh and packaging/selinux/concert.$ext have drifted!" >&2
        exit 1
    fi
done

echo "SELINUX-SYNC: PASS (installer.sh matches packaging/selinux/concert.{te,fc,if})"
