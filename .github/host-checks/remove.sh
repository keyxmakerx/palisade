#!/usr/bin/env bash
# host-setup --remove takes everything away.
set -euo pipefail
: "${SERVER_IMAGE:?}"
sudo rm -f /etc/sudoers.d/palisade-host-checks
sudo nft add table inet palisade
sudo nft add table inet palisade_ban
out=$(sudo docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host "$SERVER_IMAGE" host-setup --remove)
echo "$out"
if grep "could not" <<<"$out"; then exit 1; fi
test -z "$(systemctl list-unit-files 'palisade-*' --no-legend --plain)"
test -z "$(systemctl list-units --all 'palisade-*' --no-legend --plain | grep -v not-found)"
test -z "$(sudo find /etc/systemd/system /usr/local/libexec/palisade /etc/polkit-1/rules.d /etc/sysusers.d -name '*palisade*' ! -type d)"
if sudo nft list tables | grep palisade; then echo 'a firewall table stayed' >&2; exit 1; fi
