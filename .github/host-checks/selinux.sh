#!/usr/bin/env bash
# With SELinux labels turned on in Docker (off by default, on in Podman), host-setup needs label=disable.
set -euo pipefail
: "${SERVER_IMAGE:?}"
echo '{"selinux-enabled": true}' | sudo tee /etc/docker/daemon.json >/dev/null
sudo systemctl restart docker
setup() { sudo docker run --rm --user 0 --security-opt apparmor=unconfined "$@"; }
if setup -v /:/host "$SERVER_IMAGE" host-setup 2>&1 | tee refused; then echo 'SELinux let a confined container in' >&2; exit 1; fi
test -z "$(systemctl list-unit-files 'palisade-*' --no-legend --plain)"
grep -q label=disable refused
setup --security-opt label=disable -v /:/host "$SERVER_IMAGE" host-setup >/dev/null
sudo -u palisade systemctl start --no-ask-password palisade-firewall-snapshot.service
setup --security-opt label=disable -v /:/host "$SERVER_IMAGE" host-setup --remove >/dev/null
