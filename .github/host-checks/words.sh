#!/usr/bin/env bash
# After a failure: what the units, AppArmor, SELinux and D-Bus said.
sudo journalctl -u "palisade-*" --no-pager -n 400 | grep -v firewall-ban | tail -n 100
sudo journalctl -k --no-pager | grep -i apparmor | grep DENIED | tail -n 20
sudo grep -hE 'avc: +denied' /var/log/audit/audit.log 2>/dev/null | tail -n 20
sudo journalctl -t dbus-daemon -t dbus-broker --no-pager | tail -n 20
exit 0
