#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Puts GoreeCloud DNS in its place on a computer with systemd. It starts nothing, and changes no DNS settings of the computer.
#
#   sudo packaging/systemd/install.sh <gcdns>       installs or updates. Unbound has to be in /opt/gcdns already, see build.sh
#   sudo packaging/systemd/install.sh --remove      takes away the programs and services. Settings and the root key stay
set -eu
here=$(cd "$(dirname "$0")" && pwd)
units="gcdns.service gcdns-unbound.service"
[ "$(id -u)" = 0 ] || { echo "this needs administrator rights" >&2; exit 1; }
[ $# = 1 ] || { echo "use it as: install.sh <gcdns>, or install.sh --remove" >&2; exit 2; }
if [ "$1" = --remove ]; then
  for u in $units; do systemctl disable --now "$u" 2> /dev/null || true; rm -f "/etc/systemd/system/$u"; done
  systemctl daemon-reload
  rm -rf /opt/gcdns
  echo "removed. /etc/gcdns and /var/lib/private/gcdns-unbound are still there"
  exit 0
fi
[ -x /opt/gcdns/sbin/unbound ] || { echo "Unbound is missing. First: packaging/unbound/build.sh /opt/gcdns" >&2; exit 1; }
install -d -m 755 /opt/gcdns/bin
install -d -m 755 /etc/gcdns
# What is already set stays as it is.
[ -e /etc/gcdns/gcdns.json ] || install -m 600 "$here/gcdns.json" /etc/gcdns/gcdns.json
[ -e /etc/gcdns/unbound.conf ] || install -m 644 "$here/../unbound/unbound.conf" /etc/gcdns/unbound.conf
"$1" check /etc/gcdns/gcdns.json
# The program before this one stays, as a way back.
[ ! -e /opt/gcdns/bin/gcdns ] || cp -p /opt/gcdns/bin/gcdns /opt/gcdns/bin/gcdns.before
install -m 755 "$1" /opt/gcdns/bin/.gcdns.new
mv /opt/gcdns/bin/.gcdns.new /opt/gcdns/bin/gcdns
for u in $units; do install -m 644 "$here/$u" "/etc/systemd/system/$u"; done
systemctl daemon-reload
echo "installed. Look at /etc/gcdns, then: systemctl enable --now gcdns-unbound gcdns"
