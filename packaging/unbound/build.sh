#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Builds the Unbound that checks DNSSEC for GoreeCloud DNS: exactly this release, without the parts that are not used here.
#
#   build.sh <folder to install to> [downloaded file]
#
# The file was checked on December 26, 2026 with the key of NLnet Labs for releases,
# 2310 1869 0C4D 903E F419 146A A144 323D EAAC DF45. The checksum below stands for that file.
# Before moving to another release, read https://nlnetlabs.nl/projects/unbound/security-advisories/ and check its signature.
set -eu
version=1.26.3
sum=9a5d920d9bfbfda561a9e14fad286f3d76906d037c5a152c75c895539da5df04
to=${1:?use it as: build.sh <folder to install to> [downloaded file]}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
file=${2:-$work/unbound.tar.gz}
[ -n "${2:-}" ] || curl -sSfL --proto '=https' --max-time 300 -o "$file" "https://nlnetlabs.nl/downloads/unbound/unbound-$version.tar.gz"
echo "$sum  $file" | sha256sum -c - > /dev/null || { echo "this is not the file that was checked" >&2; exit 1; }
tar -xzf "$file" -C "$work"
cd "$work/unbound-$version"
# No DNS over QUIC or HTTPS, no DNSCrypt, no Python, no outside caches and no loadable modules. Askers only ever reach gcdns.
CFLAGS="-O2 -g -fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=3" ./configure --quiet \
  --prefix="$to" --sysconfdir="$to/etc" --disable-shared --enable-pie --enable-relro-now --disable-dnscrypt --disable-dnstap --disable-cachedb --disable-ipsecmod \
  --disable-ipset --disable-subnet --without-pythonmodule --without-pyunbound --without-dynlibmodule --without-libnghttp2 --without-libngtcp2 --without-libhiredis --without-libevent
make -s -j"${JOBS:-2}"
make -s install
cp LICENSE "$to/LICENSE.unbound"
"$to/sbin/unbound" -V
