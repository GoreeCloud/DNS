#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Puts GoreeCloud DNS in its place on a computer with systemd. It starts nothing, and changes no DNS settings of the computer.
#
#   sudo packaging/systemd/install.sh <gcdns> <gcdns-lists>
#                                                   installs or updates. Unbound has to be in /opt/gcdns already, see build.sh
#   sudo packaging/systemd/install.sh --remove      takes away the programs and services. Settings and the root key stay
set -eu
here=$(cd "$(dirname "$0")" && pwd)
units="gcdns.service gcdns-unbound.service gcdns-lists.service gcdns-lists.timer"
[ "$(id -u)" = 0 ] || { echo "this needs administrator rights" >&2; exit 1; }
[ $# = 2 ] || [ "$*" = --remove ] || { echo "use it as: install.sh <gcdns> <gcdns-lists>, or install.sh --remove" >&2; exit 2; }
if [ "$1" = --remove ]; then
  for u in $units; do systemctl disable --now "$u" 2> /dev/null || true; rm -f "/etc/systemd/system/$u"; done
  rm -f /etc/sysusers.d/gcdns.conf
  systemctl daemon-reload
  rm -rf /opt/gcdns
  echo "removed. /etc/gcdns, /var/lib/gcdns-lists, /var/lib/private/gcdns-unbound and the user gcdns are still there"
  exit 0
fi
[ -x /opt/gcdns/sbin/unbound ] || { echo "Unbound is missing. First: packaging/unbound/build.sh /opt/gcdns" >&2; exit 1; }
install -d -m 755 /opt/gcdns/bin
install -d -m 755 /etc/gcdns
# What is already set stays as it is.
[ -e /etc/gcdns/gcdns.json ] || install -m 600 "$here/gcdns.json" /etc/gcdns/gcdns.json
[ -e /etc/gcdns/unbound.conf ] || install -m 644 "$here/../unbound/unbound.conf" /etc/gcdns/unbound.conf
"$1" check /etc/gcdns/gcdns.json
install -D -m 644 "$here/gcdns.sysusers" /etc/sysusers.d/gcdns.conf
systemd-sysusers /etc/sysusers.d/gcdns.conf
install -d -o gcdns -g gcdns -m 700 /var/lib/gcdns-lists
install -d -o root -g gcdns -m 750 /etc/gcdns/lists
# The programs before these stay, as a way back.
put() {
  [ ! -e "/opt/gcdns/bin/$2" ] || cp -p "/opt/gcdns/bin/$2" "/opt/gcdns/bin/$2.before"
  install -m 755 "$1" "/opt/gcdns/bin/.$2.new"
  mv "/opt/gcdns/bin/.$2.new" "/opt/gcdns/bin/$2"
}
put "$1" gcdns
put "$2" gcdns-lists
for u in $units; do install -m 644 "$here/$u" "/etc/systemd/system/$u"; done
systemctl daemon-reload
echo "installed. Look at /etc/gcdns, then: systemctl enable --now gcdns-unbound gcdns. With lists from websites also: systemctl enable --now gcdns-lists.timer, and once: systemctl start gcdns-lists"
