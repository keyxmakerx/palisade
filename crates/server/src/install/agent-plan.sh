OWN_OPTION=--ignore-memory IGNORE_MEMORY=0
own_option() { [ "$1" = --ignore-memory ] && IGNORE_MEMORY=1; }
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
show_plan() {
  local p t
  echo "Palisade will set up $AGENT on this host ($(uname -n)):"
  if ! have docker; then
    if [ "$WITH_DOCKER" -eq 1 ]; then will "install Docker with its get.docker.com script"
    else die "Docker is missing; tick Install Docker or install it first. Nothing was changed"
    fi
  elif ! docker compose version >/dev/null 2>&1; then
    die "Docker is here, but not its compose plugin. Install it first: docker-compose on Debian 13 and later, docker-compose-plugin with Docker's own packages. Nothing was changed"
  fi
  plan_tools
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
