#!/bin/bash
# Makes real mounts and runs tests/skip_mounts.rs on them. Root only, on a throwaway machine.
# Usage: run.sh TEST_BINARY [WHAT...]; WHAT is any of: ext4 xfs btrfs zfs vfat nfs smb pool clamd (default: all)
set -euo pipefail
bin=$(realpath "$1")
shift
want=" ${*:-ext4 xfs btrfs zfs vfat nfs smb pool clamd} "
has() { [[ $want == *" $1 "* ]]; }
run() { "$bin" --ignored --test-threads=1 --nocapture --exact "$@"; }

w=$(mktemp -d /tmp/palisade-mounts.XXXXXX)
chmod 755 "$w"
clamds=()
cleanup() {
  set +e
  [ "${#clamds[@]}" = 0 ] || kill "${clamds[@]}"
  [ ! -e "$w/smbd.pid" ] || kill "$(cat "$w/smbd.pid")"
  awk -v w="$w/" 'index($2, w) == 1 { print $2 }' /proc/mounts | tac | xargs -r -n 1 umount -l
  ! has zfs || zpool destroy palisade-test
  ! has nfs || exportfs -u "127.0.0.1:$w/export"
  rm -rf --one-file-system "$w"
}
trap cleanup EXIT

disk() { # NAME MKFS...: a file with that file system, mounted at $w/NAME
  local name=$1
  shift
  truncate -s 400M "$w/$name.img"
  "$@" "$w/$name.img" >/dev/null
  mkdir "$w/$name"
  mount -o loop "$w/$name.img" "$w/$name"
}

mounts=""
add() { mounts+=" $1=$2=$3"; }

if has ext4; then disk ext4 mkfs.ext4 -q; add ext4 "" "$w/ext4"; fi
if has xfs; then disk xfs mkfs.xfs -q; add xfs "" "$w/xfs"; fi
if has btrfs; then disk btrfs mkfs.btrfs -q; add btrfs "" "$w/btrfs"; fi
if has vfat; then disk vfat mkfs.vfat; add vfat times "$w/vfat"; fi
if has zfs; then
  modprobe zfs
  truncate -s 400M "$w/zfs.img"
  zpool create -m "$w/zfs" palisade-test "$w/zfs.img"
  add zfs "" "$w/zfs"
fi
mkdir "$w/tmpfs"
mount -t tmpfs none "$w/tmpfs"
add tmpfs times "$w/tmpfs"
net=""
if has nfs; then
  mkdir "$w/export" "$w/nfs"
  # What NFS exports must not be an overlay.
  disk nfsdisk mkfs.ext4 -q
  mount --bind "$w/nfsdisk" "$w/export"
  exportfs -o rw,no_root_squash,insecure,no_subtree_check "127.0.0.1:$w/export"
  mount -t nfs "127.0.0.1:$w/export" "$w/nfs"
  add nfs network "$w/nfs"
  net=nfs
fi
if has smb; then
  mkdir "$w/share" "$w/smb" "$w/samba"
  cat >"$w/smb.conf" <<EOF
[global]
  map to guest = Bad User
  guest account = root
  interfaces = lo
  bind interfaces only = yes
  smb ports = 4455
  private dir = $w/samba
  state directory = $w/samba
  cache directory = $w/samba
  lock directory = $w/samba
  pid directory = $w
  log file = $w/samba/log
[t]
  path = $w/share
  guest ok = yes
  read only = no
EOF
  smbd -D -s "$w/smb.conf"
  sleep 2
  mount -t cifs //127.0.0.1/t "$w/smb" -o port=4455,guest,vers=3.0
  add smb network "$w/smb"
  net=${net:-smb}
fi
if has pool; then
  disk d1 mkfs.btrfs -q
  disk d2 mkfs.xfs -q
  mkdir "$w/pool" "$w/slow"
  mergerfs -o category.create=ff,minfreespace=0 "$w/d1:$w/d2" "$w/pool"
  add mergerfs "" "$w/pool"
  mergerfs -o minfreespace=0 "$w/tmpfs" "$w/slow"
  add mergerfs-over-tmpfs disk "$w/slow"
fi

echo "== $mounts"
MOUNTS=$mounts run every_file_system_is_judged_right
if has pool; then
  POOL="$w/pool" POOL_DISKS="$w/d1 $w/d2" run a_file_that_moves_to_another_disk_of_the_pool_is_scanned_again
  # As in a container that was given the pool but not its disks.
  # shellcheck disable=SC2016
  MOUNTS="mergerfs-disks-hidden=hidden=$w/pool" unshare -m sh -c \
    'mount -t tmpfs none "$1/d1" && mount -t tmpfs none "$1/d2" && exec "$2" --ignored --nocapture --exact every_file_system_is_judged_right' \
    sh "$w" "$bin"
fi
if [ -n "$net" ]; then
  disk mixed mkfs.ext4 -q
  mkdir "$w/mixed/net"
  mount --bind "$w/$net" "$w/mixed/net"
  MIXED="$w/mixed" run a_share_inside_a_folder_is_scanned_and_the_rest_skipped
fi
if has clamd; then
  disk plain mkfs.ext4 -q
  mkdir "$w/db"
  # One signature is enough for clamd to start: the MD5 of nothing in particular.
  echo "00000000000000000000000000000001:68:Palisade.Test" >"$w/db/t.hdb"
  for k in no yes; do
    cat >"$w/clamd-$k.conf" <<EOF
LocalSocket $w/clamd-$k.sock
DatabaseDirectory $w/db
Foreground yes
User root
AlertExceedsMax $k
EOF
    clamd -c "$w/clamd-$k.conf" >"$w/clamd-$k.log" 2>&1 &
    clamds+=($!)
    for _ in $(seq 60); do
      [ ! -S "$w/clamd-$k.sock" ] || break
      sleep 1
    done
  done
  PLAIN="$w/plain" CLAMD_QUIET="unix://$w/clamd-no.sock" CLAMD_LOUD="unix://$w/clamd-yes.sock" \
    run a_real_clamd_shows_whether_it_reports_its_limits
fi
echo "== all passed:$want"
