#!/bin/sh
# Idempotent postinst for concert-common: creates/secures FHS directories.
set -eu

if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/concert.conf >/dev/null 2>&1 || true
fi

install -d -m 0750 -o root -g concert /etc/concert
install -d -m 0700 -o concert -g concert /etc/concert/secrets
install -d -m 0750 -o concert -g concert /var/lib/concert /var/lib/concert/data /var/lib/concert/acme /var/lib/concert/naddr

if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF /etc/concert /var/lib/concert >/dev/null 2>&1 || true
fi
