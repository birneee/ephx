#!/bin/sh
# Removes what install.sh installed. The policy and the history stay unless --purge is given.
# Usage, as root: uninstall.sh [--purge]
set -e
[ "$(id -u)" = 0 ] || { echo "uninstall.sh must run as root" >&2; exit 1; }

if [ -x /usr/local/bin/ephx ] && [ -e /etc/ephx.toml ]; then
    status=$(/usr/local/bin/ephx status | head -n 1)
    if [ "$status" != "machine free" ]; then
        echo "a session is not rolled back yet, end it or run 'ephx -c true' first:" >&2
        echo "$status" >&2
        exit 1
    fi
fi

rm -f /usr/local/bin/ephx
rm -rf /usr/lib/ephx /run/ephx
[ ! -d /sys/fs/cgroup/ephx ] || rmdir /sys/fs/cgroup/ephx
! getent group ephx >/dev/null || groupdel ephx
if [ "${1:-}" = --purge ]; then
    rm -rf /etc/ephx.toml /var/log/ephx
fi
