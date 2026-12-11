#!/bin/sh
# Install Palisade's host-check units and polkit rule on this host; run as root once.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
uid=${PALISADE_UID:-10001}
# Hosts set up before the rename to Palisade: remove the old clamv units, scripts and rule (only files with the old header).
ours() { [ -f "$1" ] && [ ! -L "$1" ] && head -n 3 "$1" | grep -q "$2"; }
old=/etc/systemd/system
if ours "$old/clamv-firewall-remove.service" '^# clamv:'; then
  systemctl stop clamv-aide-check.timer clamv-rkhunter-check.timer 2>/dev/null || :
  systemctl disable clamv-aide-check.timer clamv-rkhunter-check.timer 2>/dev/null || :
  # The old unit removes exactly what the old scripts wrote: the inet clamv table and its ufw and firewalld rules.
  if ours /usr/local/libexec/clamv/firewall-remove clamv && systemctl start clamv-firewall-remove.service; then
    echo "Removed the old inet clamv firewall rules; apply your plan again from the Firewall page if you used one."
  fi
fi
for u in clamv-timer-set.service clamv-aide-check.service clamv-aide-check.timer clamv-aide-accept.service \
         clamv-rkhunter-check.service clamv-rkhunter-check.timer clamv-rkhunter-propupd.service \
         clamv-firewall-snapshot.service clamv-firewall-apply.service clamv-firewall-remove.service; do
  if ours "$old/$u" '^# clamv:'; then rm -f "$old/$u" && echo "removed $old/$u"; fi
done
for t in aide rkhunter; do
  if ours "$old/clamv-$t-check.timer.d/clamv-time.conf" '^\[Timer\]'; then rm -f "$old/clamv-$t-check.timer.d/clamv-time.conf"; fi
  rmdir "$old/clamv-$t-check.timer.d" 2>/dev/null || :
done
for s in aide-accept firewall-snapshot firewall-apply firewall-remove firewall-lib timer-set; do
  if ours "/usr/local/libexec/clamv/$s" clamv; then rm -f "/usr/local/libexec/clamv/$s"; fi
done
rmdir /usr/local/libexec/clamv 2>/dev/null || :
if ours /etc/polkit-1/rules.d/50-clamv-host-checks.rules '^// clamv'; then rm -f /etc/polkit-1/rules.d/50-clamv-host-checks.rules; fi
if ours /etc/sysusers.d/clamv.conf clamv-webui; then rm -f /etc/sysusers.d/clamv.conf; fi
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
install -d -m 0755 /usr/local/libexec/palisade /var/log/aide
install -d -m 0750 -o palisade -g root /var/lib/palisade/firewall /var/lib/palisade/timers
install -d -m 0755 /etc/systemd/system/palisade-aide-check.timer.d /etc/systemd/system/palisade-rkhunter-check.timer.d
for s in aide-accept firewall-snapshot firewall-apply firewall-remove firewall-lib timer-set; do
  install -m 0755 "$here/$s" "/usr/local/libexec/palisade/$s"
done
for u in palisade-aide-check.service palisade-aide-check.timer palisade-aide-accept.service \
         palisade-rkhunter-check.service palisade-rkhunter-check.timer palisade-rkhunter-propupd.service \
         palisade-firewall-snapshot.service palisade-firewall-apply.service palisade-firewall-remove.service \
         palisade-timer-set.service; do
  install -m 0644 "$here/$u" "/etc/systemd/system/$u"
done
install -d -m 0755 /etc/polkit-1/rules.d
install -m 0644 "$here/50-palisade-host-checks.rules" /etc/polkit-1/rules.d/50-palisade-host-checks.rules
systemctl daemon-reload
echo "Installed. Mount /var/lib/palisade/firewall read-write into Palisade for the Firewall page."
