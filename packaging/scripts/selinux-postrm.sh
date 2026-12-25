#!/bin/sh
# Post-uninstall script for concert-selinux RPM: removes module on full uninstall ($1 = 0).
set -eu

if [ "${1:-1}" = "0" ] && command -v semodule >/dev/null 2>&1; then
    semodule -r concert >/dev/null 2>&1 || true
fi
