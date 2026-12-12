#!/bin/bash
# VMOS installer for Ubuntu 22.04/24.04 and Debian 12.   sudo ./deploy/install.sh [--local | --lan] [--no-tailscale]
#   --local  only this computer opens the console (use an SSH tunnel to reach it from elsewhere)   [default on a first install when not asked; later runs keep what is set]
#   --lan    other computers on your network, and the VMOS phone app, can open it, over HTTPS with a certificate generated here.
#            It also installs Tailscale and lets VMOS control it, which is all the phone app needs from this computer.
#   --no-tailscale   with --lan: leave Tailscale alone (no phone app)
set -euo pipefail
if [ -t 1 ]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; C=$'\e[36m'; D=$'\e[2m'; N=$'\e[0m'; else B=; G=; Y=; R=; C=; D=; N=; fi
ok(){ echo "  ${G}✓${N} $*"; }; warn(){ echo "  ${Y}!${N} $*"; }; die(){ echo "  ${R}✗ $*${N}" >&2; exit 1; }; step(){ echo; echo "${B}$*${N}"; }
MODE=""; TAILSCALE=1; for a in "$@"; do case "$a" in --lan) MODE=lan;; --local) MODE=local;; --no-tailscale) TAILSCALE=0;; -h|--help) sed -n '2,7p' "$0"; exit 0;; *) die "Unknown option $a";; esac; done
[ "$(id -u)" = 0 ] || die "Please run with sudo:  sudo ./deploy/install.sh"
[ "$(uname -m)" = x86_64 ] || die "VMOS needs an x86-64 computer."
SRC=$(cd "$(dirname "$0")/.." && pwd); ENVF=/etc/vmos/vmos.env; PORT=8443
. "$SRC/deploy/tailscale.sh"
. "$SRC/deploy/staging.sh"
echo "${B}VMOS installer${N}"
# Running it again (an update) keeps the way VMOS is already set up, instead of quietly switching it back to "only this computer".
KEEP=""; if [ -f "$ENVF" ] && grep -qE '^VMOS_HOST=(0\.0\.0\.0|::)' "$ENVF" && grep -qE '^VMOS_TLS_CERT=.' "$ENVF"; then KEEP=lan; fi
if [ -z "$MODE" ]; then
  if [ -n "$KEEP" ]; then MODE=$KEEP; echo "  Keeping the current setup: other computers and the phone app can open VMOS (${B}--lan${N})."
  elif [ -t 0 ]; then
    echo; echo "Who will open VMOS in a web browser?"; echo "  ${B}1)${N} Only this computer ${D}(or from elsewhere through an SSH tunnel)${N}"; echo "  ${B}2)${N} Other computers on my network, and my phone ${D}(secure HTTPS; also sets up Tailscale for the phone app)${N}"
    read -rp "Choose 1 or 2 [1]: " c; [ "${c:-1}" = 2 ] && MODE=lan || MODE=local
  else MODE=local; fi
fi

step "1/7  Installing required programs"
export DEBIAN_FRONTEND=noninteractive
if ! apt-get update -qq >/dev/null; then
  # The usual cause on a virtual machine: its clock is hours behind (after a restored checkpoint, a resume or a paused VM), so apt thinks every repository is "not valid yet".
  skew=$(python3 - 2>/dev/null <<'PY' || true
import time, urllib.request, urllib.error, email.utils
try:
    try: h = urllib.request.urlopen("http://archive.ubuntu.com/ubuntu/", timeout=8).headers
    except urllib.error.HTTPError as e: h = e.headers
    print(int(time.time() - email.utils.parsedate_to_datetime(h["Date"]).timestamp()))
except Exception:
    pass
PY
)
  if [ -n "${skew:-}" ] && [ "${skew#-}" -gt 600 ]; then
    die "This computer's clock is $(( ${skew#-} / 60 )) minutes $([ "$skew" -lt 0 ] && echo behind || echo ahead of) the real time, so apt refuses its package lists. Fix the clock, then run this again:
      sudo timedatectl set-ntp true && sudo systemctl restart systemd-timesyncd && sleep 10 && timedatectl
    (On Hyper-V also check that Time synchronization is ticked under the VM's Integration Services.)"
  fi
  die "apt could not refresh its package lists (the message above says why). Check this computer's internet connection and run this again."
fi
apt-get install -y -qq qemu-system-x86 qemu-utils ovmf python3 python3-venv python3-dev build-essential nftables dnsmasq-base conntrack iproute2 wireguard-tools e2fsprogs openssl curl ca-certificates git openssh-client >/dev/null
ok "QEMU, Python, firewall tools, git"
# Updating and editing a machine that is switched off, from outside, with nothing installed in it (libguestfs). Optional: VMOS runs without it and says what is missing.
if apt-get install -y -qq libguestfs-tools python3-guestfs ntfs-3g >/dev/null 2>&1; then
  ok "Tools for updating and editing switched-off machines (libguestfs)"
else
  warn "Could not install libguestfs. VMOS still works, but updating and editing switched-off machines needs it. Later:  sudo apt-get install libguestfs-tools python3-guestfs ntfs-3g   then run this installer again."
fi

step "2/7  Creating the VMOS user and folders"
id vmos >/dev/null 2>&1 || useradd --system --home /var/lib/vmos --shell /usr/sbin/nologin vmos
getent group kvm >/dev/null && usermod -aG kvm vmos || true
install -d -o vmos -g vmos -m 0700 /var/lib/vmos /var/lib/vmos/vault /var/lib/vmos/backups
install -d -o vmos -g vmos -m 0750 /var/lib/vmos/images
install -d -m 0755 /etc/vmos /opt/vmos
install -d -m 0755 "$DEVOPS"; install -d -o vmos -g vmos -m 0750 "$DEVOPS/request"      # where the Developers page leaves its requests: it must exist before VMOS starts, because the service's sandbox is built from it
ok "User 'vmos', vault in /var/lib/vmos"
# libguestfs opens a disk with a small throw-away Linux. Ubuntu keeps its kernel unreadable to ordinary users, so it is made ONCE here, as root, and VMOS (which is not root) just uses it.
if command -v libguestfs-make-fixed-appliance >/dev/null 2>&1; then
  GFA=/var/lib/vmos/guestfs-appliance
  if [ ! -f "$GFA/kernel" ] || [ ! -f "$GFA/root" ]; then
    rm -rf "$GFA"; install -d -m 0755 "$GFA"
    if libguestfs-make-fixed-appliance "$GFA" >/dev/null 2>&1; then chmod -R a+rX "$GFA"; ok "The small Linux used to open switched-off machines (made once, about 300 MB)"
    else rm -rf "$GFA"; warn "Could not make the small Linux used to open switched-off machines. Later:  sudo libguestfs-make-fixed-appliance /var/lib/vmos/guestfs-appliance && sudo chmod -R a+rX /var/lib/vmos/guestfs-appliance"; fi
  fi
fi

step "3/7  Installing VMOS"
rm -rf /opt/vmos/vmos /opt/vmos/deploy /opt/vmos/agent       # /opt/vmos/agent: the old optional helper, gone now
cp -r "$SRC/vmos" "$SRC/deploy" "$SRC/requirements.txt" /opt/vmos/
find /opt/vmos -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
[ -x /opt/vmos/venv/bin/python ] || python3 -m venv /opt/vmos/venv
/opt/vmos/venv/bin/pip install -q --upgrade pip
/opt/vmos/venv/bin/pip install -q -r /opt/vmos/requirements.txt
SP=$(/opt/vmos/venv/bin/python -c 'import site; print(site.getsitepackages()[0])')
echo /opt/vmos > "$SP/vmos-app.pth"                       # makes "python -m vmos" work from ANY folder (systemd starts it from /)
(cd / && /opt/vmos/venv/bin/python -c "import vmos, pytsk3, argon2, cryptography, websockets, uvicorn, fastapi") || die "Python components failed to install"
ok "Application and its components"

step "4/7  Configuring"
[ -f "$ENVF" ] || install -m 0640 -g vmos /opt/vmos/deploy/vmos.env "$ENVF"
setenv(){ if grep -qE "^#?$1=" "$ENVF"; then sed -i -E "s|^#?$1=.*|$1=$2|" "$ENVF"; else echo "$1=$2" >> "$ENVF"; fi; }
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1); HOST=$(hostname -f 2>/dev/null || hostname)
setenv VMOS_IMAGES /var/lib/vmos/images
if [ "$MODE" = lan ]; then
  install -d -m 0750 -g vmos /etc/vmos/tls
  if [ ! -f /etc/vmos/tls/cert.pem ]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=${HOST}" -addext "subjectAltName=DNS:${HOST},DNS:localhost,IP:${IP:-127.0.0.1},IP:127.0.0.1" -keyout /etc/vmos/tls/key.pem -out /etc/vmos/tls/cert.pem 2>/dev/null
    chgrp vmos /etc/vmos/tls/*.pem; chmod 640 /etc/vmos/tls/*.pem
  fi
  setenv VMOS_HOST 0.0.0.0; setenv VMOS_TLS_CERT /etc/vmos/tls/cert.pem; setenv VMOS_TLS_KEY /etc/vmos/tls/key.pem
  ok "HTTPS certificate created for ${HOST} (${IP:-?})"; SCHEME=https; SHOW="${IP:-$HOST}"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow ${PORT}/tcp >/dev/null && ok "Firewall (ufw): opened port ${PORT}"; fi
  # The phone app: Tailscale on this server, running, and allowed to be controlled by VMOS. (Signing in to Tailscale is done on VMOS's APP page.)
  if [ "$TAILSCALE" = 1 ]; then setup_tailscale; else warn "Tailscale left alone (--no-tailscale): the phone app will not work."; fi
else
  setenv VMOS_HOST 127.0.0.1; sed -i -E '/^VMOS_TLS_(CERT|KEY)=/d' "$ENVF"; SCHEME=http; SHOW=127.0.0.1
  ok "Local only: reachable from this computer (and through an SSH tunnel)"
  [ "$TAILSCALE" = 1 ] && echo "  ${D}The phone app needs  sudo ./deploy/install.sh --lan  (it opens VMOS to your network over HTTPS and sets up Tailscale).${N}"
fi
CODE=""
if [ ! -f /var/lib/vmos/vault/header.json ]; then
  if ! grep -qE '^VMOS_SETUP_CODE=.+' "$ENVF"; then A=ABCDEFGHJKMNPQRSTUVWXYZ23456789; r=""; for _ in 1 2 3 4 5 6 7 8; do r="$r${A:RANDOM%${#A}:1}"; done; setenv VMOS_SETUP_CODE "${r:0:4}-${r:4:4}"; fi
  CODE=$(grep -E '^VMOS_SETUP_CODE=' "$ENVF" | cut -d= -f2)
fi
set -a; . "$ENVF"; set +a
(cd / && /opt/vmos/venv/bin/python -m vmos fw-rules) | nft -c -f - && ok "Firewall rules are valid" || warn "Could not validate firewall rules"
install -m 0644 /opt/vmos/deploy/vmos.service /opt/vmos/deploy/vmos-fw.service /opt/vmos/deploy/vmos-fw.path /opt/vmos/deploy/vmos-dns.service /opt/vmos/deploy/vmos-dns-filter@.service /etc/systemd/system/ 2>/dev/null || true
install -m 0644 /opt/vmos/deploy/vmos-fw.tmpfiles /etc/tmpfiles.d/vmos-fw.conf 2>/dev/null && systemd-tmpfiles --create /etc/tmpfiles.d/vmos-fw.conf 2>/dev/null || true

step "5/7  Starting VMOS"
if [ -d /run/systemd/system ]; then
  if systemctl list-unit-files vmos-net.service >/dev/null 2>&1 && systemctl list-unit-files | grep -q '^vmos-net.service'; then      # replaced by the firewall service (older versions)
    systemctl disable --now vmos-net >/dev/null 2>&1 || true; rm -f /etc/systemd/system/vmos-net.service; nft delete table inet vmos 2>/dev/null || true
  fi
  systemctl daemon-reload; systemctl enable vmos-fw.path vmos-fw vmos >/dev/null 2>&1; systemctl start vmos-fw.path >/dev/null 2>&1 || true
  systemctl restart vmos-fw || warn "The machine network did not start (machines will run without network). See: systemctl status vmos-fw"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active" && grep -qs '^DEFAULT_FORWARD_POLICY="DROP"' /etc/default/ufw; then
    warn "Ubuntu's firewall (ufw) is on and drops forwarded traffic, which also drops your machines' network. VMOS does its own filtering, so allow forwarding with:"
    echo "      sudo sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY=\"ACCEPT\"/' /etc/default/ufw && sudo ufw reload"
  fi
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    warn "VPN: if you switch on remote access (Share & network, VPN), its UDP port must be open here too (the usual one is 51820): sudo ufw allow 51820/udp. VMOS never opens it for you."
  fi
  systemctl restart vmos; ok "Services enabled: VMOS starts automatically at boot"
  for i in $(seq 1 30); do curl -ks --max-time 2 "${SCHEME}://127.0.0.1:${PORT}/api/system/info" >/dev/null 2>&1 && break; sleep 1; done
  curl -ks --max-time 3 "${SCHEME}://127.0.0.1:${PORT}/api/system/info" | grep -q version && ok "VMOS is answering" || warn "VMOS did not answer yet. Check: journalctl -u vmos -n 30"
else
  install -d -o vmos -g vmos -m 0700 /run/vmos
  warn "systemd is not running here, so VMOS was not started. Start it with:"
  echo "      sudo -u vmos env \$(grep -v '^#' $ENVF | xargs) /opt/vmos/venv/bin/python -m vmos serve"
fi

step "6/7  The Developers page and the Hot Staging Zone"
# Optional: if either part cannot be set up, the live site above is already running and is not affected.
setup_devops && setup_staging || warn "The Developers page will not be able to update VMOS until this works. The messages above say why. Everything else is unaffected."

step "7/7  Done"
echo
echo "  ${B}Open this address in your web browser:${N}"
echo
echo "      ${C}${B}${SCHEME}://${SHOW}:${PORT}${N}"
echo
if [ "$MODE" = lan ]; then echo "  ${D}Your browser will warn that the certificate is not from a known authority. That is expected:${N}"; echo "  ${D}the certificate was created on this server. Choose Advanced, then Continue (details in docs/START-HERE.html).${N}"; echo; fi
[ "$MODE" = local ] && echo "  ${D}From another computer, first run:  ssh -L ${PORT}:127.0.0.1:${PORT} you@this-server   then open  http://127.0.0.1:${PORT}${N}" && echo
if [ "$MODE" = lan ] && [ "$TAILSCALE" = 1 ] && command -v tailscale >/dev/null 2>&1; then echo "  ${B}Phone app:${N} sign in, then open ${B}APP${N} at the top of the console (next to Guide). Switch it on, press Sign in to Tailscale and make a QR code."; echo; fi
if [ -n "$CODE" ]; then echo "  ${B}Setup code (the page asks for it once):${N}   ${Y}${B}${CODE}${N}"; echo; fi
echo "  The page guides you through the rest: a check of this computer, two passwords, and a quick test."
echo "  ${D}Everyone signs in at  ${SCHEME}://${SHOW}:${PORT}/portal   (after a restart, unlock once at the address above).${N}"
echo "  ${D}Optional, for a locked-down web-browser-only machine:  sudo ./tools/kiosk/build.sh   (about 15 minutes). Guide: docs/DEPLOY.md${N}"
