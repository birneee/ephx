#!/bin/sh
# Installs ephx on a host without NixOS: the binary setuid root for the group ephx, the policy,
# and the shims the policy needs. Installing again updates all three. Without a policy, ephx
# writes its default policy to /etc/ephx.toml if there is none.
# Usage, as root: install.sh EPHX_BINARY [POLICY]
set -e
binary=${1:?usage: install.sh EPHX_BINARY [POLICY]}
policy=${2:-}

[ "$(id -u)" = 0 ] || { echo "install.sh must run as root" >&2; exit 1; }

groupadd -f ephx
install -D -o root -g ephx -m 4750 "$binary" /usr/local/bin/ephx
[ -z "$policy" ] || install -o root -g root -m 644 "$policy" /etc/ephx.toml
rm -rf /usr/lib/ephx/shims
/usr/local/bin/ephx shims /usr/lib/ephx/shims
echo "ephx is installed; let a user run it with: usermod -aG ephx USER"
