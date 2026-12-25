#!/bin/sh
# Postrm for concert-common: removes state/config directories ONLY on explicit Debian purge.
set -eu

if [ "${1:-}" = "purge" ]; then
    rm -rf /var/lib/concert /etc/concert /run/concert
fi
