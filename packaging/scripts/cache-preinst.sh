#!/bin/sh
# Idempotent preinst for concert-cache: creates locked system user/group concert-cache.
set -eu

if ! getent group concert-cache >/dev/null 2>&1; then
    groupadd --system concert-cache
fi

if ! getent passwd concert-cache >/dev/null 2>&1; then
    useradd --system \
        --gid concert-cache \
        --home-dir /run/concert-cache \
        --no-create-home \
        --shell /usr/sbin/nologin \
        --comment "Concert page cache daemon" \
        concert-cache
fi
