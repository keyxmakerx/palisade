#!/usr/bin/env bash
# Takes what Palisade's setup script added off this host again. It says what it will do and asks first.
# usage: uninstall.sh [--plan|--yes]   --plan: only show it; --yes: don't ask
main() {
set -euo pipefail
FOR=agent
DIR=/opt/palisade-$FOR
LIBEXEC=/usr/local/libexec/palisade
will() { printf '  - %s\n' "$1"; }
ok() { printf '    ok: %s\n' "$1"; }
warn() { printf '    warning: %s\n' "$1" >&2; WARNINGS=$((WARNINGS + 1)); }
die() { printf 'error: %s\n' "$1" >&2; exit 1; }
WARNINGS=0
[ "$(id -u)" -eq 0 ] || die "run this as root, e.g. with sudo"
case "${1:-}" in "" | --plan | --yes) ;; *) die "unknown option $1; there are --plan and --yes" ;; esac
[ -d "$DIR" ] || die "there is no $DIR on this host"
notes() { [ ! -f "$DIR/installed" ] || sed -n "s/^$1 //p" "$DIR/installed"; }

UNITS=0 OTHERS='' HELD=0
OVERRIDE=$(notes override)
# The container whose access to the host units ends here.
if [ "$FOR" = agent ]; then OWN=palisade-agent
elif [ -n "$OVERRIDE" ] && grep -qs system_bus_socket "$OVERRIDE"; then OWN=$(notes container)
else OWN=
fi
IMAGE=ghcr.io/keyxmakerx/palisade:latest
if [ -n "$OWN" ] && command -v docker >/dev/null; then IMAGE=$(docker inspect -f '{{.Image}}' "$OWN" 2>/dev/null) || IMAGE=ghcr.io/keyxmakerx/palisade:latest; fi
# Another Palisade container on this host that needs the same units and logs: a server next to an agent, or the other way round.
if command -v docker >/dev/null; then
  OTHERS=$(docker ps -a --filter volume=/run/dbus/system_bus_socket --filter volume=/var/log/palisade --filter volume=/var/log/audit \
    --filter volume=/var/log/falco --filter volume=/var/log/rkhunter.log --format '{{.Names}} {{.Image}}' |
    awk -v own="$OWN" '$1 != own && /palisade/ {print $1}' | paste -s -d ' ' -) || die "Docker does not answer, so this can't see what else uses Palisade's units; start it and run this again. Nothing was changed"
fi
if [ -d "$LIBEXEC" ] && [ -z "$OTHERS" ]; then UNITS=1; fi
if [ -d "$DIR/quarantine" ] && [ -n "$(ls -A "$DIR/quarantine")" ]; then HELD=1; fi
mapfile -t PACKAGES < <(notes package)
mapfile -t DISTRO_TIMERS < <(notes timer)
mapfile -t ACLS < <(notes acl)
KEPT=()
if [ -n "$OTHERS" ]; then
  # What this script would take back, but the other container still needs.
  if [ -d "$LIBEXEC" ]; then KEPT+=("Palisade's host units and timers, its polkit rule and /etc/palisade"); fi
  for t in "${DISTRO_TIMERS[@]}"; do KEPT+=("the distribution's own $t, which stays off"); done
  DISTRO_TIMERS=() OURS=()
  for a in "${ACLS[@]}"; do
    if [ "$a" = /var/log/audit ]; then KEPT+=("Palisade's access to $a"); else OURS+=("$a"); fi
  done
  ACLS=("${OURS[@]}")
  if [ -n "$(notes auditd)" ]; then KEPT+=("log_group in /etc/audit/auditd.conf, which stays 10001 (Palisade)"); fi
  if [ -n "$(notes rkhunter)" ]; then KEPT+=("rkhunter's settings"); fi
  if [ -e /etc/falco/config.d/palisade.yaml ]; then KEPT+=("Falco's alert file and its rotation"); fi
fi

if [ "$FOR" = agent ]; then
  echo "This takes Palisade's agent off $(uname -n):"
  will "stop and remove the containers palisade-agent and palisade-clamav, with ClamAV's signatures"
  WHAT="the agent's token and settings"
else
  echo "This takes what the server setup added off $(uname -n); Palisade itself stays:"
  if [ -n "$OVERRIDE" ]; then will "delete $OVERRIDE and start $(notes container) again without it (offline for a few seconds; if a newer image was pulled since, with that one)"; fi
  WHAT="this script's notes"
fi
if [ "$UNITS" -eq 1 ]; then will "remove Palisade's host units, timers and polkit rule, and the firewall rules it added"; fi
for t in "${DISTRO_TIMERS[@]}"; do will "turn the distribution's own $t back on"; done
for a in "${ACLS[@]}"; do will "take Palisade's access to $a away"; done
if [ -z "$OTHERS" ]; then
  if [ -n "$(notes auditd)" ]; then will "give auditd's logs back to root alone (log_group)"; fi
  if [ -n "$(notes rkhunter)" ]; then will "take back Palisade's changes to rkhunter's settings"; fi
  for f in /etc/palisade /etc/falco/config.d/palisade.yaml /etc/logrotate.d/palisade-falco; do
    if [ -e "$f" ]; then will "delete $f"; fi
  done
fi
if [ -n "$OTHERS" ]; then
  if [ "$FOR" = agent ]; then will "delete $WHAT in $DIR"; fi
elif [ "$HELD" -eq 1 ]; then will "delete $DIR ($WHAT), but keep the files in $DIR/quarantine"
else will "delete $DIR ($WHAT)"
fi
echo "It leaves these alone:"
for k in "${KEPT[@]}"; do will "$k, because $OTHERS on this host needs it"; done
if [ -n "$OTHERS" ]; then will "$DIR/uninstall.sh and its notes; run it again once $OTHERS no longer needs them"; fi
will "Docker, the scanned folders and decoys, AIDE's baseline and the reports in /var/log/palisade"
if [ "$FOR" = server ]; then will "lines you added to your compose file by hand"; fi
if [ "${#PACKAGES[@]}" -gt 0 ]; then will "packages the setup installed: $(IFS=' '; echo "${PACKAGES[*]}")"; fi
echo
case "${1:-}" in
  --plan) echo "Nothing was changed (--plan)."; exit 0 ;;
  --yes) ;;
  *)
    (exec 3<>/dev/tty) 2>/dev/null || die "no terminal to ask on; run it with --yes. Nothing was changed"
    exec 3<>/dev/tty
    printf 'Type yes to go on: ' >&3
    IFS= read -r a <&3 || a=
    exec 3>&-
    [ "$a" = yes ] || { echo "Stopped; nothing was changed."; exit 0; } ;;
esac

if command -v docker >/dev/null && [ -f "$DIR/docker-compose.yml" ]; then
  if docker compose -f "$DIR/docker-compose.yml" down -v --remove-orphans; then ok "containers removed"
  else die "could not remove the containers; nothing else was changed"
  fi
fi
if [ -n "$OVERRIDE" ]; then
  if [ -f "$OVERRIDE" ]; then mv -f -- "$OVERRIDE" "$DIR/override.old"; fi
  if bash "$DIR/start-without.sh"; then ok "$(notes container) runs without the added file"
  else
    if [ -f "$DIR/override.old" ]; then mv -f -- "$DIR/override.old" "$OVERRIDE"; fi
    die "could not start $(notes container) without $OVERRIDE, so that file is back and nothing else was changed"
  fi
fi
if [ "$UNITS" -eq 1 ]; then
  if command -v docker >/dev/null && docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host "$IMAGE" host-setup --remove; then
    rm -f /etc/palisade/aide-exclude
    rmdir /etc/palisade 2>/dev/null || true
    ok "host units removed"
  else die "host-setup --remove failed (see above); $DIR stays, so you can run this again"
  fi
fi
for t in "${DISTRO_TIMERS[@]}"; do
  if systemctl enable --now "$t" >/dev/null 2>&1; then ok "$t is on again; it reads the whole disk and does not know which folders Palisade left out"
  else warn "could not turn $t back on"
  fi
done
for a in "${ACLS[@]}"; do
  if [ -d "$a" ] && command -v setfacl >/dev/null; then
    { setfacl -x u:10001 "$a" && setfacl -d -x u:10001 "$a" && find "$a" -maxdepth 1 -type f -exec setfacl -x u:10001 {} +; } 2>/dev/null || true
  fi
done
if [ -z "$OTHERS" ]; then
  if [ -e /etc/falco/config.d/palisade.yaml ]; then
    rm -f /etc/falco/config.d/palisade.yaml
    systemctl try-restart falco-modern-bpf.service >/dev/null 2>&1 || true
  fi
  rm -f /etc/logrotate.d/palisade-falco
  if grep -qsx "auditd log_group" "$DIR/installed" && grep -qs '^log_group = 10001$' /etc/audit/auditd.conf; then
    sed -i 's/^log_group = 10001$/log_group = root/' /etc/audit/auditd.conf
    find /var/log/audit -maxdepth 1 -group 10001 -exec chgrp root {} + -exec chmod g= {} + || true
    pkill -HUP -x auditd || true
  fi
  if grep -qsx "rkhunter hidden_procs" "$DIR/installed" && [ -f /etc/rkhunter.conf.local ]; then
    sed -i '/^# Palisade: hidden-process check on/,+1d' /etc/rkhunter.conf.local
    [ -s /etc/rkhunter.conf.local ] || rm -f /etc/rkhunter.conf.local
  fi
  if grep -qsx "rkhunter autogen" "$DIR/installed" && [ -f /etc/default/rkhunter ]; then
    sed -i 's/^APT_AUTOGEN=.*/APT_AUTOGEN="true"/' /etc/default/rkhunter
  fi
fi
if [ -n "$OTHERS" ]; then
  find "$DIR" -mindepth 1 -maxdepth 1 ! -name quarantine ! -name installed ! -name uninstall.sh -exec rm -rf -- {} +
  sed -i '/^override /d' "$DIR/installed" 2>/dev/null || true
  if [ "$FOR" = agent ]; then ok "deleted $WHAT"; fi
elif [ "$HELD" -eq 1 ]; then
  find "$DIR" -mindepth 1 -maxdepth 1 ! -name quarantine -exec rm -rf -- {} +
  ok "deleted what was in $DIR except quarantine"
else
  rm -rf -- "$DIR"
  ok "deleted $DIR"
fi
echo
echo "Done$([ "$WARNINGS" -eq 0 ] || echo " with $WARNINGS warning(s) above").$([ "$FOR" = server ] || echo " Remove this host on Hosts > Agents in Palisade too.")"
exit 0
}
main "$@"
