#!/bin/sh
# Installs ephx on a host without NixOS: the binary setuid root, which only users the policy
# has rules for may use, the policy, and the group ephx the default policy names.
# Installing again updates both. Without a policy, ephx writes its default policy to
# /etc/ephx.toml if there is none.
# Usage, as root: install.sh EPHX_BINARY [POLICY]
set -e
binary=${1:?usage: install.sh EPHX_BINARY [POLICY]}
policy=${2:-}

[ "$(id -u)" = 0 ] || { echo "install.sh must run as root" >&2; exit 1; }
# the BPF programs that confine a session's CAP_NET_ADMIN to the settings ephx rolls back
grep -qw bpf /sys/kernel/security/lsm 2>/dev/null || {
    echo "the kernel runs without the BPF LSM, which ephx needs; boot it with" >&2
    echo "lsm=$(cat /sys/kernel/security/lsm 2>/dev/null),bpf" >&2
    exit 1
}

groupadd -f ephx
install -D -o root -g root -m 4755 "$binary" /usr/local/bin/ephx
[ -z "$policy" ] || install -o root -g root -m 644 "$policy" /etc/ephx.toml
echo "ephx is installed; let a user run it with: usermod -aG ephx USER, or a [users.USER] section in the policy"
