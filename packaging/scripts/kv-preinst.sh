#!/bin/sh
# Idempotent preinst for concert-kv: creates locked system user/group concert-kv.
set -eu

if ! getent group concert-kv >/dev/null 2>&1; then
    groupadd --system concert-kv
fi

if ! getent passwd concert-kv >/dev/null 2>&1; then
    useradd --system \
        --gid concert-kv \
        --home-dir /var/lib/concert-kv \
        --no-create-home \
        --shell /usr/sbin/nologin \
        --comment "Concert KV state daemon" \
        concert-kv
fi
