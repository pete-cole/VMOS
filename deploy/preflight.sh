#!/bin/bash
# Checks this computer BEFORE installing. Changes nothing. Run:  ./deploy/preflight.sh
if [ -t 1 ]; then G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; B=$'\e[1m'; N=$'\e[0m'; else G=; Y=; R=; B=; N=; fi
bad=0; ok(){ echo "  ${G}✓${N} $*"; }; warn(){ echo "  ${Y}!${N} $*"; }; no(){ echo "  ${R}✗${N} $*"; bad=1; }
echo "${B}VMOS pre-install check${N}"
. /etc/os-release 2>/dev/null
case "${ID:-}" in ubuntu|debian) ok "Operating system: ${PRETTY_NAME}";; *) warn "Operating system: ${PRETTY_NAME:-unknown}. Tested on Ubuntu 24.04 and Debian 12.";; esac
[ "$(uname -m)" = x86_64 ] && ok "Processor type: x86-64" || no "Processor type: $(uname -m). VMOS needs x86-64."
[ "$(id -u)" = 0 ] && ok "Running as root" || warn "Not root. The installer itself must be run with sudo."
if grep -qE ' (vmx|svm)( |$)' /proc/cpuinfo 2>/dev/null; then
  [ -e /dev/kvm ] && ok "Fast virtualization (KVM) is available" || warn "Processor supports virtualization but /dev/kvm is missing. Turn on VT-x/AMD-V in the BIOS, or run: sudo modprobe kvm_intel || sudo modprobe kvm_amd"
else warn "No hardware virtualization. Machines will work but slowly. (On a cloud server, enable nested virtualization; on a PC, enable VT-x/AMD-V in the BIOS.)"; fi
mem=$(awk '/MemTotal/{printf "%d",$2/1048576}' /proc/meminfo); [ "${mem:-0}" -ge 8 ] && ok "Memory: ${mem} GB" || warn "Memory: ${mem} GB. 8 GB or more is comfortable (one machine runs at a time; give it 2-4 GB)."
free_gb=$(df --output=avail -k /var/lib 2>/dev/null | tail -1 | awk '{printf "%d",$1/1048576}'); [ "${free_gb:-0}" -ge 30 ] && ok "Disk space where machines live: ${free_gb} GB free" || warn "Disk space: ${free_gb} GB free. 30 GB or more is recommended."
[ -d /run/systemd/system ] && ok "systemd is running (services will start automatically)" || warn "systemd is not running (common in containers). The installer will finish, but you must start VMOS by hand."
if command -v curl >/dev/null && curl -sI --max-time 6 https://pypi.org >/dev/null 2>&1; then ok "Internet access (needed once, to download components)"; else no "Cannot reach pypi.org. The installer downloads Python packages once."; fi
if (ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -q ':8443 '; then warn "Port 8443 is already in use. Change VMOS_PORT in /etc/vmos/vmos.env after installing."; else ok "Port 8443 is free"; fi
echo; if [ $bad = 0 ]; then echo "${G}${B}Ready to install.${N} Run:  sudo ./deploy/install.sh"; else echo "${R}${B}Fix the ✗ items first.${N}"; exit 1; fi
