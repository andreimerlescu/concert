#!/bin/sh
# Idempotent preinst for concert-common: creates locked system user/group concert.
set -eu

if ! getent group concert >/dev/null 2>&1; then
    groupadd --system concert
fi

if ! getent passwd concert >/dev/null 2>&1; then
    useradd --system \
        --gid concert \
        --home-dir /var/lib/concert \
        --no-create-home \
        --shell /usr/sbin/nologin \
        --comment "Concert waiting-room proxy service account" \
        concert
fi
