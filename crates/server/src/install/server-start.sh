write_override() { # write_override FROM: into place as a whole, with the owner of the compose file next to it.
  install -m 0644 "$1" "$TARGET.new" && chown --reference="${BASE[-1]}" "$TARGET.new" && mv -f "$TARGET.new" "$TARGET"
}
wait_healthy() { # Healthy, and still so a moment later.
  for _ in $(seq 1 60); do
    if healthy && sleep 5 && healthy; then return 0; fi
    sleep 2
  done
  return 1
}
SWITCHING=0
go_back() {
  SWITCHING=0
  if [ -f "$TMP/override.before" ]; then write_override "$TMP/override.before"
  else
    rm -f -- "$TARGET"
    sed -i '/^override \|^container /d' "$DIR/installed"
  fi
  dc "${FILES[@]}" up -d --no-deps --pull never "$SERVICE" >>"$DIR/failed-start.log" 2>&1
}
# Cut off half-way (Ctrl-C, a lost connection), Palisade goes back to how it ran.
server_exit() { set +e; trap '' INT TERM HUP PIPE; [ "$SWITCHING" -eq 0 ] || go_back; rm -rf "$TMP"; }
trap server_exit EXIT
trap 'exit 130' INT TERM HUP
if [ "$MANAGED" -eq 1 ]; then
  apparmor_line "$TMP/override.yml"
  # The same as last time after all: it runs with it already.
  if [ "$MODE" = compose ] && [ -n "$OURS" ] && [ -f "$OURS" ] && [ "$PENDING" -eq 0 ] && cmp -s "$OURS" "$TMP/override.yml"; then MODE=none; fi
fi
if [ "$MODE" = compose ]; then
  # Before anything of Palisade's is touched.
  if docker exec "$C" /app/palisade backup >"$TMP/backup" 2>&1; then ok "$(head -n 1 "$TMP/backup")"
  elif grep -q 'copies the SQLite database only' "$TMP/backup"; then note "Palisade's database is on a database server, so it was not backed up here; nothing in it changes"
  else
    (umask 077; cat "$TMP/backup" >"$DIR/failed-backup.log")
    die "the backup failed, so Palisade was left as it is (see $DIR/failed-backup.log). The packages and host units above stay; $DIR/uninstall.sh takes them away"
  fi
  if [ -f "$TARGET" ]; then cp -p "$TARGET" "$TMP/override.before"; fi
  WITH=() # as it should run
  for f in "${BASE[@]}"; do WITH+=(-f "$f"); done
  if [ "$ADDED" -eq 1 ]; then WITH+=(-f "$TARGET"); fi
  # How uninstall.sh starts Palisade without the added file.
  {
    echo "#!/usr/bin/env bash"
    echo "# Starts Palisade with its own compose files only; uninstall.sh runs this."
    echo "unset COMPOSE_FILE COMPOSE_PROFILES COMPOSE_PROJECT_NAME"
    printf 'exec docker compose'
    printf ' %q' -p "$PROJECT" --project-directory "$WORKDIR" "${ENVS[@]}"
    for f in "${BASE[@]}"; do printf ' -f %q' "$f"; done
    printf ' up -d --no-deps --pull never %q\n' "$SERVICE"
  } | put 700 "$DIR/start-without.sh"
  sed -i '/^override \|^container /d' "$DIR/installed" 2>/dev/null || true
  record "container $C"
  if [ "$ADDED" -eq 1 ]; then record "override $TARGET"; fi
  SWITCHING=1
  if [ "$ADDED" -eq 1 ]; then write_override "$TMP/override.yml" || die "could not write $TARGET; Palisade was left as it is"
  else rm -f -- "$TARGET"
  fi
  STARTED=0
  if dc "${WITH[@]}" up -d --no-deps --pull never "$SERVICE" >"$TMP/up" 2>&1; then
    echo "    waiting up to 2 minutes for Palisade to be healthy"
    if wait_healthy; then STARTED=1; fi
  fi
  if [ "$STARTED" -eq 0 ]; then
    (umask 077; { cat "$TMP/up"; docker logs --tail 200 "$C"; } >"$DIR/failed-start.log" 2>&1 || true)
    if go_back && wait_healthy; then
      die "Palisade was not healthy with the added lines. They are gone again and it runs as before; $DIR/failed-start.log says what happened. The packages and host units above stay; $DIR/uninstall.sh takes them away"
    fi
    die "Palisade was not healthy with the added lines. They are gone again, but it is still not healthy: see $DIR/failed-start.log and docker logs $C"
  fi
  SWITCHING=0
  rm -f "$DIR/failed-start.log" "$DIR/failed-backup.log"
  if [ "$ADDED" -eq 1 ]; then ok "Palisade is healthy with $TARGET"; else ok "Palisade is healthy again without $TARGET, which has nothing left to add"; fi
  # Would the admin's usual command keep it? Only if Compose finds the file by itself.
  if [ "$ADDED" -eq 1 ] && ! { [ "$(cd "$WORKDIR" && docker compose config --hash "$SERVICE" 2>/dev/null)" = "$SERVICE $(label config-hash)" ] &&
    [ "$(cd "$WORKDIR" && docker compose ps -q --no-trunc "$SERVICE" 2>/dev/null)" = "$(of '{{.Id}}')" ]; }; then
    KEEP=$(printf ' %q' "${ENVS[@]}" "${WITH[@]}")
    KEEP="cd $(printf '%q' "$WORKDIR") && docker compose -p $PROJECT$KEEP up -d"
  fi
elif [ "$MODE" = manual ]; then ok "left as it is; the lines to add are at the end"
else ok "$C has every line it needs already"
fi
