#!/usr/bin/env bash
# host-setup installs the units, twice in a row; they run, and only those, when palisade asks. Run from the repository.
set -euo pipefail
: "${SERVER_IMAGE:?}"
tmp=$(mktemp -d)
units() { systemctl list-unit-files 'palisade-*' --no-legend --plain | awk '{print $1}' | sort; }
setup() { sudo docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host "$SERVER_IMAGE" host-setup; }
# Inode and change time too: AIDE reports a file written again as changed.
sums() {
  sudo find /etc/systemd/system /usr/local/libexec/palisade /etc/polkit-1/rules.d /etc/sysusers.d \( -name '*palisade*' -o -path '*/palisade/*' \) \
    -type f -exec sha256sum {} + -exec stat -c '%n %i %a %u %g %z' {} + | sort
}

test -z "$(units)"
setup
sums > "$tmp/first"
grep -q '/usr/local/libexec/palisade/aide-check ' "$tmp/first"
setup
sums | diff "$tmp/first" -
ls examples/host-checks | grep -E '^palisade-.*\.(service|timer)$' | sort | diff - <(units)
test "$(id -u palisade)" = 10001
# Palisade's AppArmor profile, on every Ubuntu and wherever else its own service loads profiles.
if [ "$(. /etc/os-release; echo "$ID")" = ubuntu ]; then
  sudo grep '^palisade-container (enforce)' /sys/kernel/security/apparmor/profiles
  test -f /etc/apparmor.d/palisade-container
fi
# aide and rkhunter are not installed yet, so only their missing programs may be named.
sudo systemd-analyze verify /etc/systemd/system/palisade-*.service /etc/systemd/system/palisade-*.timer > "$tmp/verify" 2>&1 || true
cat "$tmp/verify"
if grep palisade- "$tmp/verify" | grep -vE 'Command /usr/bin/(aide|rkhunter) is not executable'; then exit 1; fi
sudo stat -c '%n %a %U:%G' /var/lib/palisade/firewall /var/lib/palisade/timers

as() { sudo -u palisade "$@"; }
run() { as timeout 600 systemctl start --no-ask-password "$1" || { sudo journalctl -u "$1" --no-pager -n 30; return 1; }; echo "ran $1"; }
run palisade-firewall-snapshot.service
sudo test -s /var/lib/palisade/firewall/snapshot.txt
run palisade-drift-check.service
sudo tail -n 1 /var/log/palisade/drift.txt | grep -qx 'Palisade drift check done'
run palisade-mirror-facts.service
sudo tail -n 1 /var/log/palisade/mirror.txt | grep -qx 'Palisade mirror facts done'
echo 03:30 | as tee /var/lib/palisade/timers/aide.want >/dev/null
run palisade-timer-set.service
sudo grep -qx 03:30 /var/lib/palisade/timers/aide.applied
systemctl show palisade-aide-check.timer -p TimersCalendar | grep -q '03:30:00'
run palisade-drift-check.timer
systemctl is-active palisade-drift-check.timer
if as systemctl stop --no-ask-password docker.service; then echo 'palisade stopped docker' >&2; exit 1; fi
systemctl is-active docker.service
