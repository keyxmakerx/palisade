# What the steps share. Changes start here.
# Notes for uninstall.sh: what this script added or turned off on this host.
record() { grep -qsxF -- "$*" "$DIR/installed" || printf '%s\n' "$*" >>"$DIR/installed"; }
installed() { case "$PM" in apt) [ "$(dpkg-query -W -f '${db:Status-Status}' "$1" 2>/dev/null)" = installed ] ;; *) rpm -q "$1" >/dev/null 2>&1 ;; esac; }
APT_FRESH=0
pkg() {
  local p new=()
  for p in "$@"; do installed "$p" || new+=("$p"); done
  case "$PM" in
    apt)
      if [ "$APT_FRESH" -eq 0 ]; then apt-get -o DPkg::Lock::Timeout=300 update -qq; APT_FRESH=1; fi
      DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq --no-install-recommends "$@" >/dev/null ;;
    dnf | yum) "$PM" install -y -q "$@" >/dev/null ;;
    *) return 1 ;;
  esac || return 1
  for p in "${new[@]}"; do record "package $p"; done
}
put() { # put MODE PATH: writes what it reads there. A file that says so already is left alone, or AIDE would report it.
  cat >"$TMP/put"
  if [ -f "$2" ] && [ ! -L "$2" ] && [ "$(stat -c %a "$2")" = "$1" ] && cmp -s "$TMP/put" "$2" 2>/dev/null; then return 0; fi
  install -m "$1" "$TMP/put" "$2"
}
mkdir_if_missing() { [ -d "$1" ] || { install -d -m 0755 "$1"; ok "created $1"; }; }
# auditd closes each new log, and its folder at each start, to all but root where log_group is root: no ACL survives that.
# Then the group becomes Palisade's, as a number: a name that is gone later would keep auditd from starting.
audit_group() {
  local owner conf=/etc/audit/auditd.conf key='^[[:space:]]*log_group[[:space:]]*='
  [ -f "$conf" ] || return 0
  case "$(sed -n "s/$key//Ip" "$conf" | tail -n 1 | tr -d '[:space:]')" in '' | root | 0) ;; *) return 0 ;; esac
  owner=$(getent group 10001 | cut -d: -f1) || true
  case "$owner" in
    '' | palisade | clamv) ;;
    *) warn "group 10001 is $owner here, so log_group in $conf stays root: Palisade can't read the audit log once auditd restarts or starts a new file"; return 0 ;;
  esac
  if grep -qi "$key" "$conf"; then sed -i "s/$key.*/log_group = 10001/I" "$conf"
  else printf '%s\n' 'log_group = 10001' >>"$conf"
  fi
  record auditd log_group
  chgrp 10001 /var/log/audit && find /var/log/audit -maxdepth 1 -type f -name 'audit.log*' -exec chgrp 10001 {} +
  pkill -HUP -x auditd || true
  ok "auditd keeps its logs readable for group 10001 (Palisade); log_group in $conf was root"
}
acl_read() { # acl_read DIR: lets uid 10001 read DIR and what is written there later.
  command -v setfacl >/dev/null || pkg acl >/dev/null 2>&1 || true
  command -v setfacl >/dev/null || return 1
  record "acl $1"
  setfacl -m u:10001:rx "$1" && setfacl -d -m u:10001:r "$1" && find "$1" -maxdepth 1 -type f -exec setfacl -m u:10001:r,m::r {} +
}
# Docker won't start a container whose profile isn't loaded, so without it the line falls back.
apparmor_line() { # apparmor_line FILE
  grep -qs '^palisade-container ' /sys/kernel/security/apparmor/profiles || sed -i "s|- apparmor=palisade-container .*|$UNCONFINED|" "$1"
}
install -d -m 0750 "$DIR"
