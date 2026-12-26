#!/bin/sh
# Install Palisade's host-check units and polkit rule on this host; run as root once.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
uid=${PALISADE_UID:-10001}
# --remove-legacy-firewall: also remove the firewall rules the pre-rename clamv units wrote (kept by default).
remove_fw=; [ "${1:-}" = --remove-legacy-firewall ] && remove_fw=1
# Hosts set up before the rename to Palisade: remove the old clamv units, scripts and rule (only files with an old header line).
ours() { f=$1; shift; [ -f "$f" ] && [ ! -L "$f" ] || return 1; for h in "$@"; do head -n 3 "$f" | grep -qxF -- "$h" && return 0; done; return 1; }
unit() { [ -f "$1" ] && [ ! -L "$1" ] && head -n 1 "$1" | grep -q '^# clamv: '; }
old=/etc/systemd/system lx=/usr/local/libexec/clamv
fw_unit=$old/clamv-firewall-remove.service
fw_ok() { unit "$fw_unit" \
  && ours $lx/firewall-remove "# Remove what clamv wrote to this host's firewall (its nft table, its ufw and firewalld rules), and nothing else." "# Remove clamv's own nftables table, and nothing else." \
  && ours $lx/firewall-lib "# Shared by clamv's firewall units: write a checked plan through nftables, ufw or firewalld."; }
keep_fw=
if unit "$old/clamv-aide-check.timer" || unit "$old/clamv-rkhunter-check.timer"; then
  systemctl stop clamv-aide-check.timer clamv-rkhunter-check.timer 2>/dev/null || :
  systemctl disable clamv-aide-check.timer clamv-rkhunter-check.timer 2>/dev/null || :
fi
if fw_ok; then
  keep_fw=1
  if [ -n "$remove_fw" ]; then
    # The old unit removes exactly what the old scripts wrote: the inet clamv table and its ufw and firewalld rules.
    if systemctl start clamv-firewall-remove.service; then
      keep_fw= && echo "Removed the old inet clamv firewall rules; apply your plan again from the Firewall page if you used one."
    else
      echo "clamv-firewall-remove.service failed, so the old firewall rules may still be in place; it and its scripts were kept (journalctl -u clamv-firewall-remove)" >&2
      exit 1
    fi
  else
    echo "Kept the old firewall rules (nft table inet clamv, ufw rules commented clamv, firewalld rules listed in /var/lib/clamv/firewall) and clamv-firewall-remove.service, so no port opens on upgrade. To remove them: $0 --remove-legacy-firewall"
  fi
elif [ -n "$remove_fw" ]; then
  echo "--remove-legacy-firewall: the old clamv-firewall-remove.service or its scripts are missing; if an old inet clamv table is still loaded, remove it with: nft delete table inet clamv"
fi
for u in clamv-timer-set.service clamv-aide-check.service clamv-aide-check.timer clamv-aide-accept.service \
         clamv-rkhunter-check.service clamv-rkhunter-check.timer clamv-rkhunter-propupd.service \
         clamv-firewall-snapshot.service clamv-firewall-apply.service clamv-firewall-remove.service; do
  [ -n "$keep_fw" ] && [ "$u" = clamv-firewall-remove.service ] && continue
  if unit "$old/$u"; then rm -f "$old/$u" && echo "removed $old/$u"; fi
done
for t in aide rkhunter; do
  if ours "$old/clamv-$t-check.timer.d/clamv-time.conf" '[Timer]'; then rm -f "$old/clamv-$t-check.timer.d/clamv-time.conf"; fi
  rmdir "$old/clamv-$t-check.timer.d" 2>/dev/null || :
done
ours $lx/aide-accept "# Rebuild AIDE's database and make it the baseline; handles plain and gzipped databases." && rm -f $lx/aide-accept
ours $lx/timer-set "# Set when clamv's daily AIDE and rkhunter timers fire, from the times clamv asked for." && rm -f $lx/timer-set
ours $lx/firewall-snapshot "# Write what this host's firewall looks like, for clamv to read; changes nothing." && rm -f $lx/firewall-snapshot
ours $lx/firewall-apply "# Load clamv's checked plan through nftables, ufw or firewalld; refuse anything else; roll back unless clamv confirms." \
  "# Load clamv's own nftables table from plan.nft; refuse anything else; roll back unless clamv confirms." && rm -f $lx/firewall-apply
if [ -z "$keep_fw" ]; then
  ours $lx/firewall-remove "# Remove what clamv wrote to this host's firewall (its nft table, its ufw and firewalld rules), and nothing else." \
    "# Remove clamv's own nftables table, and nothing else." && rm -f $lx/firewall-remove
  ours $lx/firewall-lib "# Shared by clamv's firewall units: write a checked plan through nftables, ufw or firewalld." && rm -f $lx/firewall-lib
fi
rmdir $lx 2>/dev/null || :
if ours /etc/polkit-1/rules.d/50-clamv-host-checks.rules "// clamv may start its own host-check and firewall units and switch their timers, nothing else." \
     "// clamv may start its own host-check units and switch their timers, nothing else."; then
  rm -f /etc/polkit-1/rules.d/50-clamv-host-checks.rules
fi
if ours /etc/sysusers.d/clamv.conf "# clamv-webui's containers run as this uid; its polkit rule names this user."; then rm -f /etc/sysusers.d/clamv.conf; fi
# The old service user becomes palisade with the same uid, so files it owns keep working.
if ! id palisade >/dev/null 2>&1 && [ "$(id -u clamv 2>/dev/null)" = "$uid" ] \
   && [ "$(getent passwd clamv | cut -d: -f7)" = /usr/sbin/nologin ]; then
  if ! usermod -l palisade clamv; then
    echo "could not rename the user clamv to palisade; stop Palisade's containers on this host and run this again" >&2
    exit 1
  fi
  if getent group clamv >/dev/null && ! getent group palisade >/dev/null; then groupmod -n palisade clamv; fi
  echo "Renamed the user clamv (uid $uid) to palisade."
fi
if ! id palisade >/dev/null 2>&1; then
  if getent passwd "$uid" >/dev/null; then
    echo "uid $uid is taken; set PALISADE_UID to the uid Palisade's container runs as" >&2
    exit 1
  fi
  useradd --system --uid "$uid" --no-create-home --shell /usr/sbin/nologin palisade
fi
install -d -m 0755 /usr/local/libexec/palisade /var/log/aide /var/log/palisade
# Group root may write: the units run as root without CAP_DAC_OVERRIDE and answer in these folders.
install -d -m 0770 -o palisade -g root /var/lib/palisade/firewall /var/lib/palisade/timers
install -d -m 0755 /etc/systemd/system/palisade-aide-check.timer.d /etc/systemd/system/palisade-rkhunter-check.timer.d
# Only what differs is written: AIDE would report a file written again as changed.
put() {
  if [ -f "$3" ] && [ ! -L "$3" ] && [ "$(stat -c '%a %u %g' "$3")" = "$1 0 0" ] && cmp -s "$2" "$3" 2>/dev/null; then return 0; fi
  install -m "$1" "$2" "$3"
}
for s in aide-lib aide-init aide-check rkhunter-check packages-check drift-check mirror-facts aide-accept aide-updates aide-accept-updates firewall-snapshot firewall-apply firewall-remove firewall-ban firewall-lib timer-set; do
  put 755 "$here/$s" "/usr/local/libexec/palisade/$s"
done
for u in palisade-aide-check.service palisade-aide-check.timer palisade-aide-accept.service palisade-aide-accept-updates.service \
         palisade-rkhunter-check.service palisade-rkhunter-check.timer palisade-rkhunter-propupd.service \
         palisade-firewall-snapshot.service palisade-firewall-apply.service palisade-firewall-remove.service palisade-firewall-ban.service \
         palisade-timer-set.service palisade-packages-check.service palisade-packages-check.timer \
         palisade-drift-check.service palisade-drift-check.timer palisade-mirror-facts.service; do
  put 644 "$here/$u" "/etc/systemd/system/$u"
done
install -d -m 0755 /etc/polkit-1/rules.d
put 644 "$here/50-palisade-host-checks.rules" /etc/polkit-1/rules.d/50-palisade-host-checks.rules
systemctl daemon-reload
echo "Installed. Mount /var/lib/palisade/firewall read-write into Palisade for the Firewall page."
