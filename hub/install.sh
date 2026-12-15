#!/bin/bash
# VMOS hub installer. Run on the cloud machine (for example the Ubuntu ARM instance in Oracle Cloud) from a checkout of this repository:
#
#     git clone https://github.com/pete-cole/VMOS && cd VMOS
#     sudo ./hub/install.sh --vmos-key "ssh-ed25519 AAAA... vmos-hub"
#
# The key is the one the Firewall page (VPN tab, "Cloud hub") shows you. Run it again at any time: it only changes what is different.
#   --vmos-key KEY      the SSH public key VMOS connects with (required the first time)
#   --ports LO-HI       the UDP ports for phones, two per phone (default 51800-51899, so 50 phones). LO must be even. Open the same ports in Oracle Cloud's network rules.
#   --no-auto-updates   do not turn on automatic security updates (they are on by default)
#   --uninstall         take everything this installer added away again
#
# What it sets up: two system users with no password and no shell access of their own, the relay program and its hardened systemd unit, an SSH key that can run exactly one
# command (the hub's control command) and nothing else, and the firewall rule for the UDP ports. Nothing here ever holds a WireGuard key.
# (every place can be moved by an environment variable: the tests run this against a made-up server; on a real one nothing is set and these are the defaults)
set -euo pipefail

SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
LIB=${HUB_LIB:-/usr/local/lib/vmos-hub}; ETC=${HUB_ETC:-/etc/vmos-hub}; STATE=${HUB_STATE:-/var/lib/vmos-hub}
UNITDIR=${HUB_UNITDIR:-/etc/systemd/system}; SYSD=${HUB_SYSD:-/run/systemd/system}; SSHD_DIR=${HUB_SSHD_DIR:-/etc/ssh/sshd_config.d}; SSHD_MAIN=${HUB_SSHD_MAIN:-/etc/ssh/sshd_config}
HOSTKEY=${HUB_HOSTKEY:-/etc/ssh/ssh_host_ed25519_key}; PYTHON=${HUB_PYTHON:-/usr/bin/python3}
DROPIN=$SSHD_DIR/50-vmos-hub.conf

ERRF=$(mktemp); trap 'rm -f "$ERRF"' EXIT
ok()   { printf '  \033[32mok\033[0m  %s\n' "$*"; }
warn() { printf '  \033[33m!!\033[0m  %s\n' "$*" >&2; }
die()  { printf '  \033[31mno\033[0m  %s\n' "$*" >&2; exit 1; }

KEY=""; PORTS="51800-51899"; AUTO=1; UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --vmos-key) [ $# -ge 2 ] || die "--vmos-key needs the key after it"; KEY=$2; shift 2;;
    --ports) [ $# -ge 2 ] || die "--ports needs a range such as 51800-51899"; PORTS=$2; shift 2;;
    --no-auto-updates) AUTO=0; shift;;
    --uninstall) UNINSTALL=1; shift;;
    -h|--help) sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0;;
    *) die "I do not know the option: $1 (try --help)";;
  esac
done

[ "$(id -u)" = 0 ] || die "Run this with sudo."

# ---- checks on what was typed (nothing typed is ever put into a command or a file before it passes) --------------------------------------------------------
PORT_MIN=""; PORT_MAX=""
check_ports() {
  [[ "$PORTS" =~ ^([0-9]{4,5})-([0-9]{4,5})$ ]] || die "The ports must look like 51800-51899."
  PORT_MIN=$((10#${BASH_REMATCH[1]})); PORT_MAX=$((10#${BASH_REMATCH[2]}))
  [ "$PORT_MIN" -ge 1024 ] && [ "$PORT_MAX" -le 65535 ] && [ "$PORT_MIN" -lt "$PORT_MAX" ] || die "The ports must be between 1024 and 65535, with the first lower than the last."
  [ $((PORT_MIN % 2)) = 0 ] || die "The first port must be an even number, so that every phone gets a pair of ports."
}
check_key() {
  # one line, ed25519 only, no options in front of it (so nothing can be smuggled into the authorized_keys line), a short plain comment at most
  [[ "$KEY" =~ ^ssh-ed25519\ [A-Za-z0-9+/]{68}(\ [A-Za-z0-9._@-]{1,40})?$ ]] || die "That is not an ssh-ed25519 public key in one line. Copy it again from the Cloud hub card in VMOS."
  if command -v ssh-keygen >/dev/null 2>&1; then
    local f; f=$(mktemp); printf '%s\n' "$KEY" >"$f"
    ssh-keygen -l -f "$f" 2>/dev/null | grep -q 'ED25519' || { rm -f "$f"; die "ssh-keygen does not accept that key."; }
    rm -f "$f"
  fi
}

# ---- the firewall of this machine (the Oracle Cloud network rule is a separate thing, in the cloud console, and is only printed as a reminder) ------------------
fw_open() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "${PORT_MIN}:${PORT_MAX}/udp" comment 'VMOS hub' >/dev/null 2>&1 && ok "Firewall (ufw): UDP ${PORT_MIN}-${PORT_MAX} opened" || warn "ufw would not open UDP ${PORT_MIN}-${PORT_MAX}."
  elif command -v iptables >/dev/null 2>&1; then
    # Oracle's Ubuntu images carry a REJECT rule near the end of the INPUT chain: the rule has to go in before it.
    if iptables -C INPUT -p udp -m udp --dport "${PORT_MIN}:${PORT_MAX}" -m comment --comment "VMOS hub" -j ACCEPT 2>/dev/null; then
      ok "Firewall (iptables): UDP ${PORT_MIN}-${PORT_MAX} already open"
    else
      local pos; pos=$(iptables -S INPUT 2>/dev/null | grep '^-A INPUT' | grep -n -m1 -e '-j REJECT' | cut -d: -f1 || true)
      if [ -n "$pos" ]; then iptables -I INPUT "$pos" -p udp -m udp --dport "${PORT_MIN}:${PORT_MAX}" -m comment --comment "VMOS hub" -j ACCEPT
      else iptables -A INPUT -p udp -m udp --dport "${PORT_MIN}:${PORT_MAX}" -m comment --comment "VMOS hub" -j ACCEPT; fi
      ok "Firewall (iptables): UDP ${PORT_MIN}-${PORT_MAX} opened"
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then netfilter-persistent save >/dev/null 2>&1 && ok "Firewall rules saved for the next restart" || warn "The firewall rules could not be saved: they will be gone after a restart."
    else warn "netfilter-persistent is not installed, so the firewall rule will be gone after a restart. Later:  sudo apt-get install iptables-persistent"; fi
  else
    warn "No firewall program found on this machine: nothing to open here."
  fi
}
fw_close() {
  local lo=${1:-} hi=${2:-}; [ -n "$lo" ] && [ -n "$hi" ] || return 0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then ufw delete allow "${lo}:${hi}/udp" >/dev/null 2>&1 || true; fi
  if command -v iptables >/dev/null 2>&1; then
    while iptables -D INPUT -p udp -m udp --dport "${lo}:${hi}" -m comment --comment "VMOS hub" -j ACCEPT 2>/dev/null; do :; done
    command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
  fi
}

reload_sshd() {
  [ -d "$SYSD" ] || return 0
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || warn "Could not reload the SSH service. Run:  sudo systemctl reload ssh"
}

# ---- uninstall --------------------------------------------------------------------------------------------------------------------------------------------
if [ "$UNINSTALL" = 1 ]; then
  old_lo=""; old_hi=""
  if [ -f "$ETC/hub.conf" ]; then
    old_lo=$(sed -n 's/^PORT_MIN=\([0-9]\{4,5\}\)$/\1/p' "$ETC/hub.conf" | head -1); old_hi=$(sed -n 's/^PORT_MAX=\([0-9]\{4,5\}\)$/\1/p' "$ETC/hub.conf" | head -1)
  fi
  if [ -d "$SYSD" ]; then systemctl disable --now vmos-hub-relay >/dev/null 2>&1 || true; fi
  rm -f "$UNITDIR/vmos-hub-relay.service" "$DROPIN"
  [ -d "$SYSD" ] && systemctl daemon-reload || true
  reload_sshd
  fw_close "$old_lo" "$old_hi"
  rm -rf "$LIB" "$ETC" "$STATE"
  id vmoshub >/dev/null 2>&1 && userdel vmoshub >/dev/null 2>&1 || true
  id vmoshub-relay >/dev/null 2>&1 && userdel vmoshub-relay >/dev/null 2>&1 || true
  getent group vmoshub-relay >/dev/null 2>&1 && groupdel vmoshub-relay >/dev/null 2>&1 || true
  ok "The VMOS hub is removed. Also remove the UDP rule from the Oracle Cloud network (Virtual Cloud Network, Security List), and turn the hub off on the VMOS Firewall page."
  exit 0
fi

# ---- install -----------------------------------------------------------------------------------------------------------------------------------------------
check_ports
if [ -z "$KEY" ] && [ -f "$ETC/authorized_keys" ]; then
  KEY=$(sed -n 's/^restrict,command="[^"]*" \(ssh-ed25519 .*\)$/\1/p' "$ETC/authorized_keys" | head -1)          # run again without the key: the one already installed stays
fi
[ -n "$KEY" ] || die "Give the VMOS key:  sudo ./hub/install.sh --vmos-key \"ssh-ed25519 AAAA...\"  (the Cloud hub card on the VMOS Firewall page shows it)"
check_key

for f in hub/vmos_relay.py hub/vmos_hub_ctl.py hub/vmos-hub-relay.service vmos/hubproto.py; do [ -f "$SRC/$f" ] || die "$f is missing from this checkout. Run it from the VMOS folder you cloned."; done
[ -x "$PYTHON" ] || die "Python 3 is not installed at $PYTHON.  sudo apt-get install python3"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || die "Python 3.8 or newer is needed."
SSHD=$(command -v sshd 2>/dev/null || true); [ -n "$SSHD" ] || { [ -x /usr/sbin/sshd ] && SSHD=/usr/sbin/sshd; } || true
[ -n "$SSHD" ] || die "The SSH server is not installed.  sudo apt-get install openssh-server"
[[ "$LIB$ETC$STATE$PYTHON" =~ ^[A-Za-z0-9/._-]+$ ]] || die "A folder name has a character that is not allowed here."

# users: the relay runs as one that can read the lanes and nothing else; the control command runs as another that can write them
getent group vmoshub-relay >/dev/null 2>&1 || groupadd --system vmoshub-relay
id vmoshub-relay >/dev/null 2>&1 || useradd --system --gid vmoshub-relay --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin vmoshub-relay
# (the control command is started by sshd through a shell, so this user needs one; it has no password, its key can run one command, and the sshd settings below give it no terminal)
id vmoshub >/dev/null 2>&1 || useradd --system --gid vmoshub-relay --home-dir "$STATE" --no-create-home --shell /bin/sh vmoshub
usermod -p '*' vmoshub >/dev/null 2>&1 || true
ok "Users: vmoshub (control command), vmoshub-relay (relay)"

install -d -o root -g root -m 0755 "$LIB" "$ETC"
install -d -o vmoshub -g vmoshub-relay -m 2750 "$STATE"
install -m 0644 -o root -g root "$SRC/hub/vmos_relay.py" "$LIB/vmos_relay.py"
install -m 0755 -o root -g root "$SRC/hub/vmos_hub_ctl.py" "$LIB/vmos_hub_ctl.py"
install -m 0644 -o root -g root "$SRC/vmos/hubproto.py" "$LIB/hubproto.py"
ok "Program files in $LIB (owned by root: neither user can change them)"

old_lo=""; old_hi=""
if [ -f "$ETC/hub.conf" ]; then
  old_lo=$(sed -n 's/^PORT_MIN=\([0-9]\{4,5\}\)$/\1/p' "$ETC/hub.conf" | head -1); old_hi=$(sed -n 's/^PORT_MAX=\([0-9]\{4,5\}\)$/\1/p' "$ETC/hub.conf" | head -1)
fi
lane_pps=4000
[ -f "$ETC/hub.conf" ] && p=$(sed -n 's/^LANE_PPS=\([0-9]\{2,6\}\)$/\1/p' "$ETC/hub.conf" | head -1) && [ -n "${p:-}" ] && lane_pps=$p
printf '# Written by hub/install.sh. Run it again with other --ports to change the range.\nPORT_MIN=%s\nPORT_MAX=%s\nLANE_PPS=%s\n' "$PORT_MIN" "$PORT_MAX" "$lane_pps" > "$ETC/hub.conf.new"
chmod 0644 "$ETC/hub.conf.new"; mv "$ETC/hub.conf.new" "$ETC/hub.conf"

# the one key: it can run the control command and nothing else
printf 'restrict,command="%s -I -B %s/vmos_hub_ctl.py" %s\n' "$PYTHON" "$LIB" "$KEY" > "$ETC/authorized_keys.new"
chmod 0644 "$ETC/authorized_keys.new"; mv "$ETC/authorized_keys.new" "$ETC/authorized_keys"
ok "VMOS's key installed (it can run the hub's control command, nothing else)"

# ssh: only this user gets these settings
if [ -f "$SSHD_MAIN" ] && ! { grep -iE '^[[:space:]]*Include[[:space:]]' "$SSHD_MAIN" | grep -qF -e "$SSHD_DIR" -e "$(basename "$SSHD_DIR")/"; }; then
  warn "$SSHD_MAIN does not read the folder $SSHD_DIR, so the hub's SSH settings would not apply. Add this line at the very top of $SSHD_MAIN, then run the installer again:  Include $SSHD_DIR/*.conf"
  die "Stopped before changing SSH."
fi
install -d -m 0755 "$SSHD_DIR"
prev=""; [ -f "$DROPIN" ] && prev=$(cat "$DROPIN")
cat > "$DROPIN.new" <<EOF
# Written by hub/install.sh (VMOS hub). Only the account vmoshub is affected: it may log in with its key, gets no terminal and no forwarding, and runs the control command.
Match User vmoshub
    AuthorizedKeysFile $ETC/authorized_keys
    AuthenticationMethods publickey
    PubkeyAuthentication yes
    PasswordAuthentication no
    PermitEmptyPasswords no
    PermitTTY no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    GatewayPorts no
    PermitUserRC no
    MaxSessions 2
    MaxAuthTries 3
    ForceCommand $PYTHON -I -B $LIB/vmos_hub_ctl.py
EOF
chmod 0644 "$DROPIN.new"
if [ -f "$SSHD_MAIN" ] && ! "$SSHD" -t -f "$SSHD_MAIN" >/dev/null 2>&1; then
  warn "The SSH settings on this machine are not valid even before this change, so I left SSH alone. Check:  sudo sshd -t"
  rm -f "$DROPIN.new"; die "Stopped before changing SSH."
fi
mv "$DROPIN.new" "$DROPIN"
if [ -f "$SSHD_MAIN" ] && ! "$SSHD" -t -f "$SSHD_MAIN" 2>"$ERRF"; then
  if [ -n "$prev" ]; then printf '%s\n' "$prev" > "$DROPIN"; else rm -f "$DROPIN"; fi
  warn "sshd did not accept the hub's settings ($(head -c 200 "$ERRF" | tr '\n' ' ')). SSH is unchanged."; die "Stopped before reloading SSH."
fi
if grep -qiE '^[[:space:]]*(AllowUsers|AllowGroups)[[:space:]]' "$SSHD_MAIN" "$SSHD_DIR"/*.conf 2>/dev/null; then
  warn "This machine limits who may log in over SSH (AllowUsers or AllowGroups). Add vmoshub to that list, or VMOS will not be able to connect."
fi
reload_sshd
ok "SSH: the account vmoshub is limited to the control command ($DROPIN)"

# the relay
sed -e "s|@PYTHON@|$PYTHON|g" -e "s|@LIB@|$LIB|g" "$SRC/hub/vmos-hub-relay.service" > "$UNITDIR/vmos-hub-relay.service.new"
chmod 0644 "$UNITDIR/vmos-hub-relay.service.new"; mv "$UNITDIR/vmos-hub-relay.service.new" "$UNITDIR/vmos-hub-relay.service"
if [ -d "$SYSD" ]; then
  systemctl daemon-reload
  systemctl enable vmos-hub-relay >/dev/null 2>&1 || true
  systemctl restart vmos-hub-relay && ok "Relay started (systemd unit vmos-hub-relay)" || warn "The relay did not start. See:  systemctl status vmos-hub-relay"
else
  ok "Relay installed (systemd is not running here, so it was not started)"
fi

fw_open
if [ -n "$old_lo" ] && [ -n "$old_hi" ] && { [ "$old_lo" != "$PORT_MIN" ] || [ "$old_hi" != "$PORT_MAX" ]; }; then fw_close "$old_lo" "$old_hi"; ok "The old UDP range ${old_lo}-${old_hi} is closed on this machine (close it in the Oracle Cloud rule too)"; fi

if [ "$AUTO" = 1 ] && command -v dpkg >/dev/null 2>&1; then
  if dpkg -s unattended-upgrades >/dev/null 2>&1; then ok "Automatic security updates are on"
  else apt-get install -y unattended-upgrades >/dev/null 2>&1 && ok "Automatic security updates turned on" || warn "Could not turn on automatic security updates. Later:  sudo apt-get install unattended-upgrades"; fi
fi

# what to compare with the fingerprint VMOS shows
[ -f "$HOSTKEY.pub" ] || { command -v ssh-keygen >/dev/null 2>&1 && ssh-keygen -A >/dev/null 2>&1 || true; }
fp=""; [ -f "$HOSTKEY.pub" ] && fp=$(ssh-keygen -lf "$HOSTKEY.pub" -E sha256 2>/dev/null | awk '{print $2}')
echo
echo "  This hub's SSH fingerprint:  ${fp:-(could not read it: ssh-keygen -lf $HOSTKEY.pub)}"
echo "  UDP ports for phones:        ${PORT_MIN}-${PORT_MAX}  ($(( (PORT_MAX - PORT_MIN + 1) / 2 )) phones)"
echo
echo "  Still to do, in the Oracle Cloud console (this script cannot reach it):"
echo "    Networking > Virtual Cloud Networks > your network > Security Lists > Add Ingress Rule:"
echo "    source 0.0.0.0/0, protocol UDP, destination ports ${PORT_MIN}-${PORT_MAX}. (SSH, TCP 22, is open already, because you are using it.)"
echo "  Then, in VMOS: Firewall > VPN > Cloud hub: enter this machine's public IPv4 address, compare the fingerprint above with the one VMOS shows, and press Trust."
