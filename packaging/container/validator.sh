#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Writes the key of the root before the first start, and looks whether it is still right. This may fail without a connection. Unbound
# does not start without a key.
/opt/gcdns/sbin/unbound-anchor -a /var/lib/gcdns-unbound/root.key || true
exec /opt/gcdns/sbin/unbound -d -c /etc/gcdns/unbound.conf
