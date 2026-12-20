#!/bin/bash
# Removes the VMOS program. Your vault (machines, backups) is KEPT unless you pass --purge.   sudo ./deploy/uninstall.sh [--purge]
set -e; [ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
if [ "${1:-}" = --purge ]; then read -rp "This PERMANENTLY DELETES all machines and backups in /var/lib/vmos. Type DELETE to continue: " a; [ "$a" = DELETE ] || exit 1; fi
if [ -d /run/systemd/system ]; then for u in /etc/systemd/system/yado-cloud-*.service; do [ -e "$u" ] && systemctl disable --now "$(basename "$u")" 2>/dev/null; rm -f "$u"; done; systemctl disable --now vmos vmos-directory vmos-fw.path vmos-fw vmos-dns vmos-net vmos-staging vmos-devops.path vmos-storage.path 2>/dev/null || true; systemctl stop 'vmos-dns-filter@*' 2>/dev/null || true; rm -f /etc/systemd/system/vmos.service /etc/systemd/system/vmos-net.service /etc/systemd/system/vmos-fw.service /etc/systemd/system/vmos-fw.path /etc/systemd/system/vmos-dns.service /etc/systemd/system/vmos-dns-filter@.service /etc/systemd/system/vmos-staging.service /etc/systemd/system/vmos-devops.service /etc/systemd/system/vmos-devops.path /etc/tmpfiles.d/vmos-fw.conf; systemctl daemon-reload; fi
nft delete table inet vmos 2>/dev/null || true; nft delete table inet vmosfw 2>/dev/null || true; nft delete table bridge vmosfw 2>/dev/null || true; ip link del vmtap0 2>/dev/null || true
for b in $(ls /sys/class/net 2>/dev/null | grep '^vmz-'); do ip link del "$b" 2>/dev/null || true; done; for t in $(ls /sys/class/net 2>/dev/null | grep '^vt[0-9a-f]\{10\}$'); do ip link del "$t" 2>/dev/null || true; done
rm -rf /opt/vmos /opt/vmos-staging /etc/vmos /usr/local/lib/vmos
[ "${1:-}" = --purge ] && rm -rf --one-file-system /var/lib/vmos /var/lib/vmos-staging /var/lib/vmos-devops /var/lib/vmos-storage && userdel vmos 2>/dev/null && userdel vmos-staging 2>/dev/null || true
echo "VMOS removed.$([ "${1:-}" = --purge ] || echo ' Your vault is still in /var/lib/vmos.')"
