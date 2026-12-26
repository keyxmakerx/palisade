#!/usr/bin/env bash
# The checks inside a guest VM, as a new host would get Palisade: Docker first, then host-setup.
set -euo pipefail
cd "$HOME/src"
. /etc/os-release
echo "$PRETTY_NAME, kernel $(uname -r), $(systemctl --version | head -n 1)"
case "$ID" in
  ubuntu)
    # A home server as many are: Docker from its own repository, CrowdSec, a big data disk.
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables polkitd curl >/dev/null
    curl -fsSL https://get.docker.com | sudo sh >/dev/null 2>&1
    curl -fsSL https://install.crowdsec.net | sudo sh >/dev/null
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq crowdsec crowdsec-firewall-bouncer-nftables >/dev/null
    systemctl is-active crowdsec ;;
  debian)
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose nftables polkitd curl >/dev/null ;;
  rocky)
    echo "SELinux: $(getenforce)"
    test "$(getenforce)" = Enforcing
    sudo dnf install -y -q epel-release nftables polkit curl dnf-plugins-core >/dev/null
    sudo dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo >/dev/null
    sudo dnf install -y -q docker-ce >/dev/null
    sudo systemctl enable --now docker ;;
esac
# 300 GB in one file: the baseline would never end if AIDE read it.
sudo sh -c 'mkfs.ext4 -q /dev/vdc 2>/dev/null || mkfs.xfs -q /dev/vdc'
export DATA_MOUNT='/media/big data'
sudo mkdir -p "$DATA_MOUNT"
sudo mount /dev/vdc "$DATA_MOUNT"
sudo truncate -s 300G "$DATA_MOUNT/archive"
sudo docker version --format 'Docker {{.Server.Version}}'
sudo docker load -q -i "$HOME/images.tar"
sudo install -m 0755 "$HOME/palisade-host-test" /usr/local/bin/palisade-host-test
rm -f "$HOME/images.tar" "$HOME/palisade-host-test"

rc=0
part() { echo "==> $1 $(date +%T)"; if ! bash ".github/host-checks/$1.sh" "${@:2}"; then echo "FAILED: $1 on $PRETTY_NAME" >&2; rc=1; fi; }
part units
part visitor
# gVisor and CrowdSec (a5, a6) are covered once, on the runner itself.
part checks --skip a5_ --skip a6_
[ "$rc" = 0 ] || part words
part remove
[ "$ID" != rocky ] || part selinux
exit "$rc"
