# Last, so what this script itself installed is in AIDE's baseline.
TIMERS=()
if [ "$UNITS" -eq 1 ] && [ "$WITH_TIMERS" -eq 1 ]; then
  TIMERS=(palisade-drift-check.timer palisade-packages-check.timer)
  if [ "$WITH_AIDE" -eq 1 ]; then TIMERS+=(palisade-aide-check.timer); fi
  if [ "$WITH_RKHUNTER" -eq 1 ] && have rkhunter; then TIMERS+=(palisade-rkhunter-check.timer); fi
  systemctl enable "${TIMERS[@]}" >/dev/null 2>&1 || warn "could not enable Palisade's timers; turn them on from Host Checks"
fi
if [ "$WITH_AIDE" -eq 1 ] && [ "$UNITS" -eq 1 ]; then
  # Debian's and Ubuntu's own run reads the whole disk and knows nothing of the list.
  if [ "$(systemctl is-enabled dailyaidecheck.timer 2>/dev/null)" = enabled ]; then
    if [ "$HAD_AIDE" -eq 1 ]; then record "timer dailyaidecheck.timer"; fi
    if systemctl disable --now dailyaidecheck.timer >/dev/null 2>&1; then ok "turned off dailyaidecheck.timer"
    else warn "could not turn off dailyaidecheck.timer"
    fi
  fi
  systemctl stop dailyaidecheck.service >/dev/null 2>&1 || true
fi
case "$AIDE_BASE" in
  keep) ok "kept AIDE's baseline" ;;
  build | replace)
    if [ "$UNITS" -eq 0 ]; then warn "no AIDE baseline was built, as Palisade's host units are missing (see above); run this again once that is fixed"
    else
      aide_write
      echo "    building AIDE's baseline; this can take several minutes"
      REPLACE=
      if [ "$AIDE_BASE" = replace ]; then REPLACE=--replace; fi
      if /usr/local/libexec/palisade/aide-init ${REPLACE:+"$REPLACE"} >"$TMP/aide-init" 2>&1; then
        ok "$(tail -n 1 "$TMP/aide-init")"
        if [ "$AIDE_BASE" = replace ]; then note "Palisade reports this baseline as replaced outside it, until you accept it on Host Checks"; fi
      else
        warn "$(tail -n 1 "$TMP/aide-init")"
        if [ ! -e /var/lib/aide/aide.db ] && [ ! -e /var/lib/aide/aide.db.gz ]; then
          warn "AIDE has no baseline, so its daily check stays off"
          systemctl disable palisade-aide-check.timer >/dev/null 2>&1 || true
          TIMERS=("${TIMERS[@]/palisade-aide-check.timer/}")
        fi
      fi
    fi ;;
esac
for t in "${TIMERS[@]}"; do
  [ -n "$t" ] || continue
  systemctl start "$t" || warn "could not start $t"
done
if [ "${#TIMERS[@]}" -gt 0 ]; then ok "Palisade's daily checks are on; change their times on Host Checks"; fi
