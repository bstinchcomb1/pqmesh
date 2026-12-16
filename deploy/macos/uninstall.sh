#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Remove pqmesh from this Mac: services, menu-bar app, pf rules, split DNS,
# overlay address. The device key and enrolment in /etc/pqmesh stay unless
# --purge is given.  Run as root: sudo pqmesh-uninstall [--purge]
[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0 $*" >&2; exit 1; }
ip=$(plutil -extract self.overlay_ip raw -o - /etc/pqmesh/netmap.json 2>/dev/null)
cidr=$(plutil -extract overlay_cidr raw -o - /etc/pqmesh/netmap.json 2>/dev/null)
for u in $(who | awk '$2=="console"{print $1}' | sort -u); do
  launchctl bootout "gui/$(id -u "$u")/com.pqmesh.menubar" 2>/dev/null
done
pkill -x pqmesh 2>/dev/null
launchctl bootout system/com.pqmesh.pqmeshd 2>/dev/null
launchctl bootout system/com.pqmesh.charon 2>/dev/null
pfctl -q -a com.apple/250.pqmesh -F all 2>/dev/null
for f in /etc/resolver/*; do
  [ -f "$f" ] && head -1 "$f" | grep -q 'written by pqmesh' && rm -f "$f"
done
[ -n "$ip" ] && ifconfig lo0 -alias "$ip" 2>/dev/null
[ -n "$cidr" ] && route -q -n delete -net "$cidr" 2>/dev/null
rm -f /Library/LaunchDaemons/com.pqmesh.charon.plist /Library/LaunchDaemons/com.pqmesh.pqmeshd.plist \
      /Library/LaunchAgents/com.pqmesh.menubar.plist \
      /usr/local/bin/pqmeshd /usr/local/bin/pqverify /usr/local/bin/pqmesh-uninstall
rm -rf /Applications/pqmesh.app /var/run/pqmesh
if [ "${1:-}" = --purge ]; then rm -rf /etc/pqmesh /var/log/pqmesh; else
  echo "kept this Mac's key and enrolment in /etc/pqmesh (sudo pqmesh-uninstall --purge removes them)"; fi
rm -rf /opt/pqmesh
pkgutil --forget com.pqmesh.pkg >/dev/null 2>&1
echo "pqmesh removed"
