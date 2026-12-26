OWN_OPTION=--container=NAME CONTAINER=
own_option() { case "$1" in --container=?*) CONTAINER=${1#*=} ;; *) return 1 ;; esac; }
# Palisade's own container: how it was started, and the compose file that is added to it. This only reads.
MARK="# Written by Palisade's server setup"
MODE=manual   # compose: this script adds a file; manual: the admin adds the lines; none: nothing to add
WHY=          # why the admin has to
PENDING=0     # the compose files hold changes that don't run yet
BASE=() OURS='' TARGET='' ENVS=() PROJECT='' SERVICE=palisade WORKDIR='' ADDED=0
of() { docker inspect -f "$1" "$C"; }
label() { of "{{index .Config.Labels \"com.docker.compose.$1\"}}"; }
healthy() { docker exec "$C" /app/palisade healthcheck >/dev/null 2>&1; }
# Compose for Palisade's own project, whatever folder or environment this script runs in.
dc() { env -u COMPOSE_FILE -u COMPOSE_PROFILES -u COMPOSE_PROJECT_NAME docker compose -p "$PROJECT" --project-directory "$WORKDIR" "${ENVS[@]}" "$@"; }
is_ours() { # is_ours FILE: written by this script, or gone and noted as such.
  local l=''
  if [ -f "$1" ]; then IFS= read -r l <"$1" || true; case "$l" in "$MARK"*) return 0 ;; esac; return 1; fi
  grep -qsxF -- "override $1" "$DIR/installed"
}
container_find() {
  local id found=()
  have docker || die "there is no Docker here. This script is for the machine Palisade's own container runs on; for any other, use Hosts > Agents > Set up a host. Nothing was changed"
  docker info >/dev/null 2>&1 || die "Docker does not answer. Nothing was changed"
  if [ -n "$CONTAINER" ]; then
    C=$(docker inspect --type container -f '{{.Name}}' "$CONTAINER" 2>/dev/null) || die "there is no container $CONTAINER. Nothing was changed"
    C=${C#/}
  else
    while IFS= read -r id; do
      case "$(docker inspect -f '{{.Path}} {{join .Args " "}} {{.Name}}' "$id" 2>/dev/null)" in
        '/app/palisade serve '*) found+=("$(docker inspect -f '{{.Name}}' "$id")") ;;
      esac
    done < <(docker ps -q --no-trunc)
    case "${#found[@]}" in
      0) die "no Palisade server runs in Docker here. This script is for the machine Palisade's own container runs on; for any other, use Hosts > Agents > Set up a host. Nothing was changed" ;;
      1) C=${found[0]#/} ;;
      *) die "more than one Palisade server runs here (${found[*]#/}); name one with --container=NAME. Nothing was changed" ;;
    esac
  fi
  healthy || die "$C does not answer its own health check, so there is nothing safe to go back to. Get it healthy first (docker logs $C). Nothing was changed"
  IMAGE=$(of '{{.Image}}') # host-setup comes from the version that runs, so nothing is updated on the way
  case "$(of '{{.Config.User}}')" in
    10001 | 10001:*) ;;
    *) die "$C does not run as uid 10001, and Palisade's host units answer only that user. Nothing was changed" ;;
  esac
  [ "$MANAGED" -eq 0 ] || [ -S /run/dbus/system_bus_socket ] || die "there is no system D-Bus at /run/dbus/system_bus_socket, which Palisade needs to start its host units. Nothing was changed"
}
data_folders() { # What Palisade scans and keeps on this host, for AIDE to leave out.
  local t s
  while IFS=$'\t' read -r t s; do
    [ "$t" = bind ] && [ -d "$s" ] || continue
    case "$s/" in / | /etc/* | /usr/* | /boot/* | /run/* | /var/log/* | /var/lib/palisade/*) continue ;; esac
    SCAN_ROOTS+=("$s")
  done < <(of '{{range .Mounts}}{{.Type}}{{"\t"}}{{.Source}}{{"\n"}}{{end}}')
}
override_make() { # The lines Palisade's container still lacks, as a compose file in $TMP/override.yml.
  local v at has opts out=()
  has=$'\n'$(of '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}')$'\n'
  for v in "${VOLUMES[@]}"; do
    at=${v#*:} at=${at%% *} at=${at%:ro}
    # There already, and not by this script's own file: the admin added it.
    case "$has" in
      *$'\n'"$at"$'\n'*) if [ -z "$OURS" ] || [ ! -f "$OURS" ] || ! grep -qF -- ":$at" "$OURS"; then continue; fi ;;
    esac
    out+=("      - $v")
  done
  opts=$(of '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}')
  {
    echo "$MARK: this host's reports and units for Palisade. Delete this file and start Palisade again to undo it."
    echo "services:"
    echo "  \"$SERVICE\":"
    if [ "$MANAGED" -eq 1 ]; then
      case " $opts" in
        *' apparmor='*) if [ -n "$OURS" ] && [ -f "$OURS" ] && grep -q 'apparmor=' "$OURS"; then ADDED=1; fi ;;
        *) ADDED=1 ;;
      esac
      if [ "$ADDED" -eq 1 ]; then printf '    security_opt:\n      %s\n' "$APPARMOR"; fi
    fi
    if [ "${#out[@]}" -gt 0 ]; then ADDED=1; echo "    volumes:"; printf '%s\n' "${out[@]}"; fi
  } >"$TMP/override.yml"
}
target_find() { # Where the added file goes: next to the admin's own, where Compose picks it up by itself if it can.
  local f=${BASE[-1]} d b o
  d=$(dirname "$f") b=$(basename "$f")
  TARGET=$d/docker-compose.palisade-host.yml
  if [ "${#BASE[@]}" -eq 1 ] && [ "$d" = "$WORKDIR" ]; then
    case "$b" in
      compose.yaml | compose.yml | docker-compose.yml | docker-compose.yaml)
        for o in compose.override.yml compose.override.yaml docker-compose.override.yml docker-compose.override.yaml; do
          if [ -e "$d/$o" ] && ! is_ours "$d/$o"; then return 0; fi
        done
        TARGET=$d/${b%.*}.override.yml ;;
    esac
  fi
}
compose_find() {
  local f files envs want
  WHY="$C was not started by Docker Compose"
  PROJECT=$(label project) SERVICE=$(label service) WORKDIR=$(label project.working_dir)
  files=$(label project.config_files) envs=$(label project.environment_file)
  if [ -z "$PROJECT" ] || [ -z "$SERVICE" ] || [ -z "$files" ]; then SERVICE=palisade; return 0; fi
  WHY="this host has no docker compose"
  docker compose version >/dev/null 2>&1 || return 0
  IFS=, read -r -a files_listed <<<"$files"
  for f in "${files_listed[@]}"; do
    if is_ours "$f"; then OURS=$f; continue; fi
    WHY="the compose file it was started with, $f, is not on this host; Portainer, Arcane and others keep it to themselves"
    case "$f" in /*) [ -f "$f" ] || return 0 ;; *) return 0 ;; esac
    BASE+=("$f")
  done
  WHY="its compose project folder $WORKDIR is not on this host"
  [ "${#BASE[@]}" -gt 0 ] && [ -d "$WORKDIR" ] || return 0
  if [ -n "$envs" ]; then
    IFS=, read -r -a envs_listed <<<"$envs"
    for f in "${envs_listed[@]}"; do
      WHY="the settings file it was started with, $f, is not on this host"
      [ -f "$f" ] || return 0
      ENVS+=(--env-file "$f")
    done
  fi
  FILES=() # as it runs now
  for f in "${BASE[@]}" ${OURS:+"$OURS"}; do if [ -f "$f" ]; then FILES+=(-f "$f"); fi; done
  WHY="docker compose does not accept ${BASE[*]} as it is now (see: docker compose config -q)"
  want=$(dc "${FILES[@]}" config --hash "$SERVICE" 2>/dev/null) || return 0
  [ "${want##* }" = "$(label config-hash)" ] || PENDING=1
  if [ -n "$OURS" ]; then TARGET=$OURS; else target_find; fi
  WHY="$TARGET is there already and is not from this script"
  if [ -e "$TARGET" ] && ! is_ours "$TARGET"; then return 0; fi
  # Starting it again must not also update Palisade: going back would then not be possible.
  if [ "$(docker image inspect -f '{{.Id}}' "$(of '{{.Config.Image}}')" 2>/dev/null)" != "$IMAGE" ]; then
    die "$C does not run the Palisade image that is on this host now, so starting it again would also update it. Finish that first (docker compose up -d in $WORKDIR), then run this again. Nothing was changed"
  fi
  MODE=compose WHY=
}
server_plan() {
  container_find
  compose_find
  data_folders
  override_make
  if [ "$ADDED" -eq 0 ] && [ -z "$OURS" ]; then MODE=none; return 0; fi
  [ "$MODE" = compose ] || return 0
  # Nothing new to add, and it runs with it: leave it alone.
  if [ -n "$OURS" ] && [ -f "$OURS" ] && [ "$PENDING" -eq 0 ] && cmp -s "$OURS" "$TMP/override.yml"; then MODE=none; return 0; fi
  local f with=()
  for f in "${BASE[@]}"; do with+=(-f "$f"); done
  if [ "$ADDED" -eq 1 ] && ! dc "${with[@]}" -f "$TMP/override.yml" config -q >/dev/null 2>&1; then
    MODE=manual WHY="docker compose does not accept the added lines together with ${BASE[*]}"
  fi
}
show_plan() {
  echo "Palisade will connect its own server, the container $C, to this host ($(uname -n)):"
  plan_tools
  will "write $DIR (notes and uninstall.sh)"
  case "$MODE" in
    compose)
      will "back up Palisade's database and keys, inside its own data folder"
      will "write $TARGET, a small file next to your compose file; yours is not changed:"
      sed -n '2,$s/^/      /p' "$TMP/override.yml"
      will "start $C again with it: offline for a few seconds, and running scans stop"
      will "if it is not healthy within 2 minutes, take that file away and start it as it was" ;;
    manual)
      will "leave Palisade's container alone, because $WHY. It shows you the lines to add at the end" ;;
    none) will "leave Palisade's container alone, as it has every line it needs" ;;
  esac
  if [ "$PENDING" -eq 1 ] && [ "$MODE" = compose ]; then
    echo
    echo "Careful: ${BASE[*]} has changes that $C does not run with yet. They go live too, and going back does not undo them."
    echo "To try them first, stop here, run docker compose up -d in $WORKDIR, and then run this again."
  fi
  aide_show
}
