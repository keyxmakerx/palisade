#!/bin/sh
# Palisade decoy preflight: reads this host's specs and times a test gVisor sandbox.
# Writes JSON to stdout for decoyd to send to Palisade, which gives the verdict
# (Recommended, Allowed with warnings or Not advised) on Traps > Decoy service.
# It reads no secrets and changes nothing on the host; the test containers have no network.
#
#   docker run --rm ghcr.io/keyxmakerx/palisade-decoy:latest preflight-script > decoy-preflight.sh
#   sh decoy-preflight.sh > preflight.json
#
# Options: --image IMAGE (default below), --port PORT (the decoy's host port, default 8081),
# --no-probes (skip the test sandbox; Palisade then cannot measure the overhead).
set -u
IMAGE=ghcr.io/keyxmakerx/palisade-decoy:latest
PORT=8081
PROBES=1
while [ $# -gt 0 ]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --no-probes) PROBES=0; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
case "$PORT" in ''|*[!0-9]*) echo "--port takes a number" >&2; exit 2 ;; esac

say() { echo "preflight: $*" >&2; }
# Keep only characters that are safe inside a JSON string.
clean() { printf '%s' "$1" | tr -cd 'A-Za-z0-9._ :/+=@-' | cut -c1-120; }
str() { if [ -n "$1" ]; then printf '"%s"' "$(clean "$1")"; else printf null; fi; }
num() { case "$1" in ''|*[!0-9.]*) printf null ;; *) printf '%s' "$1" ;; esac; }
bool() { case "$1" in 1|true) printf true ;; 0|false) printf false ;; *) printf null ;; esac; }
have() { command -v "$1" >/dev/null 2>&1; }

cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null)
load15=$(awk '{print $3}' /proc/loadavg 2>/dev/null)
mem=$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null)
arch=$(uname -m)
kernel=$(uname -r)
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  cgroup=v2
  ctl=$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)
  case " $ctl " in *" cpu "*) case " $ctl " in *" memory "*) limits=1 ;; *) limits=0 ;; esac ;; *) limits=0 ;; esac
else
  cgroup=v1
  if [ -d /sys/fs/cgroup/memory ] && { [ -d /sys/fs/cgroup/cpu ] || [ -d /sys/fs/cgroup/cpu,cpuacct ]; }; then limits=1; else limits=0; fi
fi
if grep -q '^Seccomp:' /proc/self/status 2>/dev/null; then seccomp=1; else seccomp=0; fi
if [ -e /dev/kvm ]; then kvm=1; else kvm=0; fi
virt=$(systemd-detect-virt 2>/dev/null || true)
[ -n "$virt" ] || { if grep -qE '(vmx|svm)' /proc/cpuinfo 2>/dev/null; then virt=unknown-hw-virt; else virt=unknown; fi; }

nas=""
[ -f /etc/synoinfo.conf ] && nas="Synology DSM"
[ -f /etc/unraid-version ] && nas="Unraid"
[ -d /etc/pve ] && nas="Proxmox VE"
grep -qi truenas /etc/version 2>/dev/null && nas="TrueNAS"
[ -d /etc/openmediavault ] && nas="OpenMediaVault"
[ -f /etc/config/qpkg.conf ] && nas="QNAP QTS"

runsc="" ; runtime=0 ; directfs=""
containers="" ; disk="" ; rootless=""
if have docker && docker info >/dev/null 2>&1; then
  # Rootless Docker and Podman forward ports through a userspace proxy that hides client addresses.
  rootless=0
  case "$(docker info --format '{{json .SecurityOptions}}' 2>/dev/null)" in *rootless*) rootless=1 ;; esac
  docker version 2>/dev/null | grep -qi podman && rootless=1
  rts=$(docker info --format '{{json .Runtimes}}' 2>/dev/null)
  case "$rts" in *'"runsc"'*) runtime=1 ;; esac
  if [ "$runtime" = 1 ]; then
    case "$rts" in *'--directfs=false'*) directfs=1 ;; *) directfs=0 ;; esac
    rpath=$(printf '%s' "$rts" | sed -n 's/.*"runsc":{[^}]*"path":"\([^"]*\)".*/\1/p')
    [ -n "$rpath" ] || rpath=runsc
    runsc=$("$rpath" --version 2>/dev/null | head -n1)
  fi
  containers=$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')
  root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null)
  [ -n "$root" ] && disk=$(df -Pm "$root" 2>/dev/null | awk 'NR==2 {print $4}')
else
  say "Docker is not reachable (run as root or as a member of the docker group)"
fi
[ -n "$runsc" ] || { have runsc && runsc=$(runsc --version 2>/dev/null | head -n1); }

port_taken=""
if have docker && [ -n "$(docker ps -q --filter name=^palisade-decoy$ 2>/dev/null)" ]; then
  port_taken=""  # the decoy itself holds the port
elif have ss; then
  if [ -n "$(ss -Hltn "sport = :$PORT" 2>/dev/null)" ]; then port_taken=1; else port_taken=0; fi
fi
shared_ip=""
if have ip; then
  n=$(ip -4 -o addr show scope global 2>/dev/null | wc -l | tr -d ' ')
  if [ "$n" = 1 ]; then shared_ip=1; elif [ -n "$n" ] && [ "$n" -gt 1 ]; then shared_ip=0; fi
fi

# CPU time of a container so far, in microseconds, from its cgroup.
cpu_us() {
  for f in "/sys/fs/cgroup/system.slice/docker-$1.scope/cpu.stat" "/sys/fs/cgroup/docker/$1/cpu.stat"; do
    [ -r "$f" ] && { awk '/^usage_usec/ {print $2}' "$f"; return; }
  done
  for f in "/sys/fs/cgroup/cpuacct/docker/$1/cpuacct.usage" "/sys/fs/cgroup/cpu,cpuacct/docker/$1/cpuacct.usage" \
           "/sys/fs/cgroup/cpu,cpuacct/system.slice/docker-$1.scope/cpuacct.usage"; do
    [ -r "$f" ] && { awk '{print int($1/1000)}' "$f"; return; }
  done
  d=$(find /sys/fs/cgroup -maxdepth 5 -type d -name "*$1*" 2>/dev/null | head -n1)
  [ -n "$d" ] && [ -r "$d/cpu.stat" ] && awk '/^usage_usec/ {print $2}' "$d/cpu.stat"
}

# Wait for a line in a container's output; 0 when it came.
wait_for() {
  i=0
  while [ $i -lt 300 ]; do
    docker logs "$1" 2>/dev/null | grep -qx "$2" && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] || return 1
    sleep 0.1 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  return 1
}

# Run one probe under gVisor; prints the CPU microseconds between ready and done.
probe() {
  cid=$(docker run -d --runtime=runsc --network none --read-only --tmpfs /tmp:size=16m \
    --cap-drop ALL --security-opt no-new-privileges --memory 128m --pids-limit 64 \
    "$IMAGE" probe "$1" 2>/dev/null) || return 1
  ok=1
  if wait_for "$cid" ready; then
    a=$(cpu_us "$cid")
    if wait_for "$cid" done; then
      b=$(cpu_us "$cid")
      [ -n "$a" ] && [ -n "$b" ] && echo $((b - a))
      ok=0
    fi
  fi
  docker rm -f "$cid" >/dev/null 2>&1
  return $ok
}

sandbox="" ; idle="" ; req="" ; file=""
if [ "$PROBES" = 1 ] && [ "$runtime" = 1 ]; then
  say "starting a test gVisor sandbox from $IMAGE (about 30 s)"
  docker image inspect "$IMAGE" >/dev/null 2>&1 || docker pull -q "$IMAGE" >/dev/null 2>&1
  if us=$(probe idle); then
    sandbox=1
    [ -n "$us" ] && idle=$(awk -v u="$us" 'BEGIN {printf "%.3f", u / 10000000 * 100}')
    us=$(probe http) && [ -n "$us" ] && req=$(awk -v u="$us" 'BEGIN {printf "%.3f", u / 300 / 1000}')
    us=$(probe file) && [ -n "$us" ] && file=$(awk -v u="$us" 'BEGIN {printf "%.3f", u / 10000}')
    [ -n "$idle" ] || say "the sandbox ran, but its CPU counter was not readable here; run as root to measure"
  else
    sandbox=0
    say "the test sandbox did not start: docker run --runtime=runsc failed"
  fi
elif [ "$runtime" != 1 ]; then
  say "no runsc runtime in Docker: the decoy would run under hardened runc (kernel shared with the host)"
fi

printf '{"ran_at":%s,"script":"1","facts":{' "$(date +%s)"
printf '"cores":%s,"load15":%s,"mem_available_mb":%s,"arch":%s,"kernel":%s,' "$(num "$cores")" "$(num "$load15")" "$(num "$mem")" "$(str "$arch")" "$(str "$kernel")"
printf '"cgroup":%s,"seccomp":%s,"limits":%s,"runsc":%s,"runsc_runtime":%s,"directfs_off":%s,' "$(str "$cgroup")" "$(bool "$seccomp")" "$(bool "$limits")" "$(str "$runsc")" "$(bool "$runtime")" "$(bool "$directfs")"
printf '"sandbox_ok":%s,"idle_pct":%s,"req_ms":%s,"file_us":%s,"kvm":%s,"virt":%s,' "$(bool "$sandbox")" "$(num "$idle")" "$(num "$req")" "$(num "$file")" "$(bool "$kvm")" "$(str "$virt")"
printf '"disk_free_mb":%s,"port_taken":%s,"shared_ip":%s,"containers":%s,"nas":%s,"rootless":%s}}\n' "$(num "$disk")" "$(bool "$port_taken")" "$(bool "$shared_ip")" "$(num "$containers")" "$(str "$nas")" "$(bool "$rootless")"
say "done; put this output in preflight.json next to docker-compose.decoy.yml, then start or restart the decoy"
