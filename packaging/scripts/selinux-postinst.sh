#!/bin/sh
# Post-install script for concert-selinux RPM: installs compiled SELinux module & relabels paths.
set -eu

if command -v semodule >/dev/null 2>&1; then
    semodule -i /usr/share/selinux/packages/concert.pp >/dev/null 2>&1 || true
fi

if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF \
        /usr/bin/concert /usr/bin/wpconcert /usr/bin/econcert \
        /usr/bin/concert-kv /usr/bin/concert-cache /usr/bin/concert-watchdog \
        /etc/concert /var/lib/concert /var/lib/concert-kv \
        /run/concert /run/concert-kv /run/concert-cache \
        >/dev/null 2>&1 || true
fi
