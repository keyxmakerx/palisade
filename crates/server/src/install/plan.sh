# What this run will do. Everything up to confirm only reads.
PLAN_ONLY=0 YES=0 IGNORE_MEMORY=0
for a in "$@"; do
  case "$a" in
    --plan) PLAN_ONLY=1 ;;
    --yes) YES=1 ;;
    --ignore-memory) IGNORE_MEMORY=1 ;;
    *) die "unknown option $a; there are --plan (show what it would do and stop), --yes (don't ask) and --ignore-memory" ;;
  esac
done
EXCLUDE=/etc/palisade/aide-exclude
have() { command -v "$1" >/dev/null 2>&1; }
will() { printf '  - %s\n' "$1"; }
list() { local IFS=' '; printf '%s' "$*"; }

# ---- the folders AIDE leaves out ----
SKIP=()  # left out
WATCH=() # the admin wants these checked, though they would be left out by default
WANT=("${AIDE_EXTRA[@]}") # the admin wants these left out
skip_add() { # skip_add PATH: leave it out, unless a folder it is in already is; fails if it can't be left out.
  local p=$1 q kept=()
  while [ "${p%/}" != "$p" ]; do p=${p%/}; done
  case "$p" in /*) ;; *) return 1 ;; esac
  case "$p/" in *//* | */../* | */./* | *$'\n'*) return 1 ;; esac
  for q in "${VITAL[@]}"; do [ "$p" != "$q" ] || return 1; done
  for q in "${WATCH[@]}"; do [ "$p" != "$q" ] || return 0; done
  for q in "${SKIP[@]}"; do case "$p/" in "$q"/*) return 0 ;; esac; done
  for q in "${SKIP[@]}"; do case "$q/" in "$p"/*) ;; *) kept+=("$q") ;; esac; done
  SKIP=("${kept[@]}" "$p")
}
skip_found() { skip_add "$1" || true; } # for a folder this script found by itself
skip_edit() { # skip_edit PATH or -PATH: what the admin typed; fails if it makes no sense.
  local p=${1#-} q kept=()
  while [ "${p%/}" != "$p" ]; do p=${p%/}; done
  if [ "$1" != "${1#-}" ]; then
    for q in "${SKIP[@]}" ""; do [ "$q" != "$p" ] || break; done
    [ -n "$q" ] || return 1
    WATCH+=("$p")
    for q in "${WANT[@]}"; do [ "$q" = "$p" ] || kept+=("$q"); done
    WANT=("${kept[@]}")
  else
    for q in "${WATCH[@]}"; do [ "$q" = "$p" ] || kept+=("$q"); done
    WATCH=("${kept[@]}")
    skip_add "$p" || return 1
    WANT+=("$p")
  fi
  skip_find
}
data_mounts() { # Mounted file systems that don't hold the system itself.
  local t fs
  findmnt -rn -o TARGET,FSTYPE 2>/dev/null | while read -r t fs; do
    case "$t" in *'\x0a'*) continue ;; esac
    t=$(printf '%b' "$t")
    case "$t" in
      / | /proc | /proc/* | /sys | /sys/* | /dev | /dev/* | /run | /run/* | /tmp | /tmp/*) continue ;;
      /boot | /boot/* | /efi | /efi/* | /etc | /etc/* | /usr | /usr/* | /root | /root/* | /opt) continue ;;
      /var | /var/lib | /var/log | /var/log/* | /var/tmp | /var/cache | /var/spool | /var/mail) continue ;;
      /var/*) case "$fs" in zfs | rpc_pipefs) continue ;; esac ;; # Ubuntu on ZFS splits /var into many of its own
    esac
    printf '%s\n' "$t"
  done
}
skip_load() { # What an earlier run on this host settled on.
  local p
  [ -f "$EXCLUDE" ] || return 0
  while IFS= read -r p; do
    case "$p" in
      '# checked: /'*) WATCH+=("${p#\# checked: }") ;;
      /*) WANT+=("$p") ;;
    esac
  done <"$EXCLUDE"
}
skip_find() { # Fill the list for this host.
  local p
  SKIP=()
  for p in "${WANT[@]}"; do skip_found "$p"; done
  for p in "${SCAN_ROOTS[@]}" "${CANARY_DIRS[@]}"; do
    skip_found "$p"
    if [ -L "$p" ]; then skip_found "$(readlink -f -- "$p")"; fi
  done
  skip_found /home
  # Containers, images and virtual machines.
  skip_found /var/lib/docker
  skip_found /var/lib/containerd
  if have docker && p=$(docker info -f '{{.DockerRootDir}}' 2>/dev/null) && [ -n "$p" ]; then skip_found "$p"; fi
  if [ -f /etc/containerd/config.toml ]; then
    p=$(sed -n "s/^root *= *[\"']\(.*\)[\"'].*/\1/p" /etc/containerd/config.toml | head -n 1)
    if [ -n "$p" ]; then skip_found "$p"; fi
  fi
  for p in /var/lib/containers /var/lib/lxc /var/lib/lxd /var/snap/lxd /var/lib/incus /var/lib/libvirt/images \
    /var/lib/kubelet /var/lib/rancher /snap; do
    if [ -d "$p" ]; then skip_found "$p"; fi
  done
  while IFS= read -r p; do skip_found "$p"; done < <(data_mounts)
  skip_found "$DIR/state"
  skip_found "$DIR/quarantine"
}
aide_plan() {
  HAD_AIDE=0 AIDE_BASE=none
  [ "$WITH_AIDE" -eq 1 ] || return 0
  if have aide; then HAD_AIDE=1; fi
  if [ ! -e /var/lib/aide/aide.db ] && [ ! -e /var/lib/aide/aide.db.gz ]; then AIDE_BASE=build
  elif [ "$AIDE_REBUILD" -eq 1 ]; then AIDE_BASE=replace
  else AIDE_BASE=keep
  fi
  skip_load
  skip_find
}
aide_show() {
  [ "$AIDE_BASE" != none ] || return 0
  echo
  if [ "$AIDE_BASE" = keep ]; then
    echo "AIDE has a baseline on this host already, and it stays as it is."
    if [ -f "$EXCLUDE" ]; then echo "A new one would leave out:"
    else echo "It was built without Palisade's list, so every check may read all data. A new one would leave out:"
    fi
  else
    if [ "$AIDE_BASE" = replace ]; then echo "AIDE's baseline is replaced by a new one: whatever changed since the old one counts as fine."; fi
    echo "AIDE reads the whole system except these data folders:"
  fi
  for p in "${SKIP[@]}"; do will "$p"; done
  echo "  AIDE reports no change inside them. The drift check still covers every user's SSH keys."
}
aide_write() { # The list, for Palisade's AIDE units.
  {
    echo "# Folders AIDE leaves out, one per line. After a change here, accept the new state on Palisade's Host Checks page."
    for p in "${WATCH[@]}"; do printf '# checked: %s\n' "$p"; done
    printf '%s\n' "${SKIP[@]}"
  } >"$TMP/aide-exclude"
  install -d -m 0755 /etc/palisade
  install -m 0644 "$TMP/aide-exclude" "$EXCLUDE"
}

# ---- memory ----
CLAMAV_MB=1536 # ClamAV 1.5 with its full signatures holds 1.0 GB; the rest is for scans and growth
memory_check() {
  [ "$SCANNER" = own ] || return 0
  if have docker && [ "$(docker inspect -f '{{.State.Running}}' palisade-clamav 2>/dev/null)" = true ]; then return 0; fi
  local free
  free=$(awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo)
  echo
  echo "ClamAV needs about $CLAMAV_MB MB of memory; $free MB are available."
  [ "$free" -lt "$CLAMAV_MB" ] || return 0
  if [ "$IGNORE_MEMORY" -eq 1 ]; then echo "Going on because of --ignore-memory."; return 0; fi
  die "too little memory for ClamAV on this host. Make the script again with This server's scanner or Host checks only, or run it with --ignore-memory. Nothing was changed"
}

# ---- the plan ----
missing() { # missing CMD PACKAGE...: remembers the packages when CMD is not there.
  if ! have "$1"; then shift; TO_INSTALL+=("$@"); fi
}
show_plan() {
  local p t
  TO_INSTALL=()
  [ "$WITH_AIDE" -eq 0 ] || missing aide aide
  [ "$WITH_RKHUNTER" -eq 0 ] || { missing rkhunter rkhunter; have unhide-linux || missing unhide unhide; }
  [ "$WITH_FIREWALL" -eq 0 ] || missing nft nftables
  [ "$WITH_AUDITD" -eq 0 ] || missing auditctl auditd
  [ "$WITH_FALCO" -eq 0 ] || missing falco "falco (from Falco's repository)"
  [ "$WITH_CROWDSEC" -eq 0 ] || missing cscli "crowdsec and its firewall bouncer (from CrowdSec's repository)"
  echo "Palisade will set up $AGENT on this host ($(uname -n)):"
  if ! have docker; then
    if [ "$WITH_DOCKER" -eq 1 ]; then will "install Docker with its get.docker.com script"
    else die "Docker is missing; tick Install Docker or install it first. Nothing was changed"
    fi
  elif ! docker compose version >/dev/null 2>&1; then
    die "Docker is here, but not its compose plugin. Install it first: docker-compose on Debian 13 and later, docker-compose-plugin with Docker's own packages. Nothing was changed"
  fi
  for p in "${TO_INSTALL[@]}"; do will "install $p"; done
  if [ "$WITH_RKHUNTER" -eq 1 ]; then will "turn on rkhunter's hidden-process check in /etc/rkhunter.conf.local, and its APT_AUTOGEN off"; fi
  if [ "$WITH_AUDITD" -eq 1 ]; then will "start auditd and let the agent (uid 10001) read /var/log/audit"; fi
  if [ "$WITH_FALCO" -eq 1 ]; then will "start Falco, writing alerts to /var/log/falco/events.json"; fi
  if [ "$MANAGED" -eq 1 ]; then will "add Palisade's host units: the user palisade, palisade-* services and timers, one polkit rule"; fi
  if [ "$WITH_AIDE" -eq 1 ] && [ "$(systemctl is-enabled dailyaidecheck.timer 2>/dev/null)" = enabled ]; then
    will "turn off the distribution's own daily AIDE run (dailyaidecheck.timer), as Palisade runs AIDE"
  fi
  if [ "$WITH_TIMERS" -eq 1 ]; then will "turn on Palisade's daily checks"; fi
  for p in "${SCAN_ROOTS[@]}" "${CANARY_DIRS[@]}"; do if [ ! -d "$p" ]; then will "create $p"; fi; done
  for p in "${CANARY_DIRS[@]}"; do will "let the agent (uid 10001) write decoys to $p"; done
  case "$SCANNER" in
    own) t="the agent and ClamAV" ;;
    server) t="the agent; this host's files are sent to the server's scanner over HTTPS" ;;
    existing) t="the agent, using a clamd you already run" ;;
    *) t="the agent, for host checks only; no files are scanned" ;;
  esac
  will "write $DIR and start $t"
  aide_show
  memory_check
}
confirm() {
  local a
  echo
  if [ "$PLAN_ONLY" -eq 1 ]; then echo "Nothing was changed (--plan)."; exit 0; fi
  [ "$YES" -eq 0 ] || return 0
  # The script itself may be on standard input, so the question goes to the terminal.
  if ! (exec 3<>/dev/tty) 2>/dev/null; then echo "No terminal to ask on, so it goes ahead as listed."; return 0; fi
  exec 3<>/dev/tty
  while :; do
    case "$AIDE_BASE" in
      none) printf 'Enter to start, q to stop: ' >&3 ;;
      keep) printf 'Enter to start, r to build a new AIDE baseline with that list, q to stop: ' >&3 ;;
      *) printf 'Enter to start, q to stop. A folder (/srv/data) is left out of AIDE too; with a dash (-/home) it is checked: ' >&3 ;;
    esac
    IFS= read -r a <&3 || a=q
    case "$a" in
      "") break ;;
      q | Q) echo "Stopped; nothing was changed. A one-time link is used up: make a new script to start again."; exit 0 ;;
      r | R) if [ "$AIDE_BASE" = keep ]; then AIDE_BASE=replace; aide_show; echo; fi ;;
      /* | -/*)
        case "$AIDE_BASE" in none | keep) continue ;; esac
        skip_edit "$a" || { echo "Not possible: AIDE is there to watch that folder, it is no plain absolute path, or it is not in the list." >&3; continue; }
        aide_show
        echo ;;
      *) ;;
    esac
  done
  exec 3>&-
}
