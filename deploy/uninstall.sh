#!/bin/bash
# Removes the VMOS program. Your vault (machines, backups) is KEPT unless you pass --purge.   sudo ./deploy/uninstall.sh [--purge]
set -e; [ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
if [ "${1:-}" = --purge ]; then read -rp "This PERMANENTLY DELETES all machines and backups in /var/lib/vmos. Type DELETE to continue: " a; [ "$a" = DELETE ] || exit 1; fi
if [ -d /run/systemd/system ]; then systemctl disable --now vmos vmos-net 2>/dev/null || true; rm -f /etc/systemd/system/vmos.service /etc/systemd/system/vmos-net.service; systemctl daemon-reload; fi
nft delete table inet vmos 2>/dev/null || true; ip link del vmtap0 2>/dev/null || true
rm -rf /opt/vmos /etc/vmos
[ "${1:-}" = --purge ] && rm -rf /var/lib/vmos && userdel vmos 2>/dev/null || true
echo "VMOS removed.$([ "${1:-}" = --purge ] || echo ' Your vault is still in /var/lib/vmos.')"
