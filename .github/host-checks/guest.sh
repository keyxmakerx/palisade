#!/usr/bin/env bash
# Boot a distro's own cloud image as a throwaway VM under KVM and run the checks in it.
# usage: guest.sh debian|rocky|ubuntu PORT; needs the images in $GUEST_FILES/images.tar and palisade-host-test installed.
set -euo pipefail
: "${GUEST_FILES:?}" "${SERVER_IMAGE:?}"
name=$1 port=$2
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
w=$GUEST_FILES/$name
mkdir -p "$w"
case "$name" in
  debian)
    url=https://cloud.debian.org/images/cloud/trixie/latest
    img=debian-13-generic-amd64.qcow2 sums=SHA512SUMS tool=sha512sum ;;
  rocky)
    url=https://dl.rockylinux.org/pub/rocky/9/images/x86_64
    img=Rocky-9-GenericCloud-Base.latest.x86_64.qcow2 sums=$img.CHECKSUM tool=sha256sum ;;
  ubuntu)
    url=https://cloud-images.ubuntu.com/releases/26.04/release
    img=ubuntu-26.04-server-cloudimg-amd64.img sums=SHA256SUMS tool=sha256sum ;;
  *) echo "no guest named $name" >&2; exit 2 ;;
esac
curl -fsSL --retry 3 -o "$w/$img" "$url/$img"
curl -fsSL --retry 3 -o "$w/sums" "$url/$sums"
# "HASH  file" (Debian), "HASH *file" (Ubuntu) or "SHA256 (file) = HASH" (Rocky).
want=$(awk -v f="$img" '$2 == f || $2 == "*"f {print $1} $2 == "("f")" {print $4}' "$w/sums" | head -n 1)
echo "${want:?no checksum for $img}  $w/$img" | "$tool" -c -

ssh-keygen -q -t ed25519 -N '' -f "$w/key"
cat > "$w/user-data" <<EOF
#cloud-config
users:
  - name: hc
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$w/key.pub")"]
EOF
printf 'instance-id: %s\nlocal-hostname: hc-%s\n' "$name" "$name" > "$w/meta-data"
cloud-localds "$w/seed.img" "$w/user-data" "$w/meta-data"
qemu-img resize -q "$w/$img" 20G
# A data disk far larger than this VM's own, which AIDE must not read.
qemu-img create -q -f qcow2 "$w/data.qcow2" 400G
qemu-system-x86_64 -name "$name" -machine q35,accel=kvm -cpu host -smp 2 -m 3072 -display none \
  -serial "file:$w/console" -pidfile "$w/pid" -daemonize \
  -drive "file=$w/$img,if=virtio,cache=unsafe" -drive "file=$w/seed.img,if=virtio,format=raw" \
  -drive "file=$w/data.qcow2,if=virtio,cache=unsafe" \
  -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22"
trap 'kill "$(cat "$w/pid")" 2>/dev/null || true' EXIT

opts=(-i "$w/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=30)
in_guest() { ssh "${opts[@]}" -p "$port" hc@127.0.0.1 "$@"; }
for i in $(seq 60); do
  in_guest true 2>/dev/null && break
  if [ "$i" = 60 ]; then tail -n 40 "$w/console"; echo "$name did not start" >&2; exit 1; fi
  sleep 3
done
in_guest 'sudo cloud-init status --wait >/dev/null; true'
tar -C "$repo" -cf - .github/host-checks examples/host-checks | in_guest 'mkdir -p src && tar -C src -xf -'
scp -q "${opts[@]}" -P "$port" "$GUEST_FILES/images.tar" /usr/local/bin/palisade-host-test hc@127.0.0.1:
in_guest "SERVER_IMAGE='$SERVER_IMAGE' bash src/.github/host-checks/in-guest.sh"
