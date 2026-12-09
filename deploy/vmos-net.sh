#!/bin/bash
# Creates the isolated VM network: one tap owned by the vmos user, DHCP via dnsmasq, firewall via nftables.
# The host (Core OS) answers VMs on DHCP/DNS only; everything else is dropped by the ruleset from `vmos gateway-rules`.
set -euo pipefail
. /etc/vmos/vmos.env
TAP=${VMOS_TAP:-vmtap0}; NET=${VMOS_SUBNET:-10.77.0.0/24}; GW=${NET%.*/*}.1; DNS=${VMOS_DNS:-9.9.9.9}
case "${1:-}" in
up)
  ip link show "$TAP" >/dev/null 2>&1 || ip tuntap add dev "$TAP" mode tap user vmos
  ip addr replace "$GW/24" dev "$TAP"; ip link set "$TAP" up
  sysctl -qw net.ipv4.ip_forward=1
  [ -f /run/vmos-dnsmasq.pid ] && kill "$(cat /run/vmos-dnsmasq.pid)" 2>/dev/null || true
  dnsmasq --conf-file=/dev/null --interface="$TAP" --bind-interfaces --except-interface=lo \
    --dhcp-range="${GW%.*}.50,${GW%.*}.150,12h" --dhcp-option=3,"$GW" --dhcp-option=6,"$GW" \
    --no-resolv --server="$DNS" --pid-file=/run/vmos-dnsmasq.pid
  (cd /opt/vmos && /opt/vmos/venv/bin/python -m vmos gateway-rules) | nft -c -f -        # refuse to continue on a syntax error
  (cd /opt/vmos && /opt/vmos/venv/bin/python -m vmos gateway-rules) | nft -f - ;;
down)
  [ -f /run/vmos-dnsmasq.pid ] && kill "$(cat /run/vmos-dnsmasq.pid)" 2>/dev/null || true
  nft delete table inet vmos 2>/dev/null || true; ip link del "$TAP" 2>/dev/null || true ;;
*) echo "usage: $0 up|down"; exit 2 ;;
esac
