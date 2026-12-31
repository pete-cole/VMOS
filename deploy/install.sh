#!/bin/bash
# VMOS installer for Ubuntu 22.04/24.04 and Debian 12.   sudo ./deploy/install.sh [--local | --lan] [--no-tailscale] [--new-cert]
#   --local  only this computer opens the console (use an SSH tunnel to reach it from elsewhere)   [default on a first install when not asked; later runs keep what is set]
#   --lan    other computers on your network, and the VMOS phone app, can open it, over HTTPS with a certificate generated here.
#            It also installs Tailscale and lets VMOS control it, which is all the phone app needs from this computer.
#   --no-tailscale   with --lan: leave Tailscale alone (the older Tailscale phone app will not work; the VMOS VPN app does not need it)
#   --new-cert       with --lan: make a new HTTPS certificate (the old one is kept aside). Phones paired earlier must be paired again.
#                    The certificate names this computer and each of its addresses; more names:  sudo VMOS_CERT_NAMES="vmos.lan 10.0.0.9" ./deploy/install.sh --lan --new-cert
set -euo pipefail
if [ -t 1 ]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; C=$'\e[36m'; D=$'\e[2m'; N=$'\e[0m'; else B=; G=; Y=; R=; C=; D=; N=; fi
ok(){ echo "  ${G}✓${N} $*"; }; warn(){ echo "  ${Y}!${N} $*"; }; die(){ echo "  ${R}✗ $*${N}" >&2; exit 1; }; step(){ echo; echo "${B}$*${N}"; }
MODE=""; TAILSCALE=1; NEWCERT=0; for a in "$@"; do case "$a" in --lan) MODE=lan;; --local) MODE=local;; --no-tailscale) TAILSCALE=0;; --new-cert) NEWCERT=1;; -h|--help) sed -n '2,8p' "$0"; exit 0;; *) die "Unknown option $a";; esac; done
[ "$(id -u)" = 0 ] || die "Please run with sudo:  sudo ./deploy/install.sh"
[ "$(uname -m)" = x86_64 ] || die "VMOS needs an x86-64 computer."
SRC=$(cd "$(dirname "$0")/.." && pwd); ENVF=/etc/vmos/vmos.env; PORT=8443
. "$SRC/deploy/tailscale.sh"
. "$SRC/deploy/staging.sh"
. "$SRC/deploy/storage.sh"
. "$SRC/deploy/images_import.sh"
. "$SRC/deploy/cert.sh"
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

# The Storage page: RAID, partitioning, formats and drive health. Optional too: without these the page still lists the drives and says what to install.
if apt-get install -y -qq mdadm gdisk parted xfsprogs smartmontools >/dev/null 2>&1; then
  ok "Storage tools (RAID, partitions, formats, drive health)"
else
  warn "Could not install the storage tools. The Storage page lists drives but cannot make pools until you run:  sudo apt-get install mdadm gdisk parted xfsprogs smartmontools"
fi

# Connecting a NAS or a cloud service from the Storage page: the client tools only. The servers (Samba, NFS) are NOT installed here: they open network ports, so the Storage page
# installs them the first time you make a share, and only then.
if apt-get install -y -qq cifs-utils nfs-common fuse3 open-iscsi rclone >/dev/null 2>&1; then
  ok "Network and cloud storage tools (SMB, NFS, iSCSI, rclone)"
else
  warn "Could not install every tool for NAS and cloud storage. The Storage page says what is missing and can install it; or:  sudo apt-get install cifs-utils nfs-common fuse3 open-iscsi rclone"
fi

# The Yado apps for Windows and Ubuntu are made by this server (vmos/desktop.py): the Windows installer with NSIS, the Ubuntu package with dpkg-deb (already here). Optional too.
if apt-get install -y -qq nsis >/dev/null 2>&1; then
  ok "NSIS, to make the Windows app"
else
  warn "Could not install NSIS. Everything works, but the Windows app cannot be made until you run:  sudo apt-get install nsis"
fi

step "2/7  Creating the VMOS user and folders"
id vmos >/dev/null 2>&1 || useradd --system --home /var/lib/vmos --shell /usr/sbin/nologin vmos
getent group kvm >/dev/null && usermod -aG kvm vmos || true
# /dev/kvm can be made at start-up with a group number that is not the 'kvm' group, which locks VMOS out and leaves machines in slow software emulation (Windows 11 then crashes). Give it to the
# kvm group now; the VMOS services do the same at every start, so it also holds after the server is restarted.
if [ -e /dev/kvm ]; then chgrp kvm /dev/kvm 2>/dev/null || true; chmod 0660 /dev/kvm 2>/dev/null || true; fi
# Windows 10 and 11 machines can blue-screen (SYSTEM_THREAD_EXCEPTION_NOT_HANDLED) when they read a processor register that KVM does not know. With this switch KVM answers 0, as a processor
# without that register would, instead of raising an error that Windows cannot handle. It is a setting of the server's KVM, remembered across restarts and switched on at once.
if [ -d /etc/modprobe.d ]; then
  printf '# Written by the VMOS installer (deploy/install.sh): lets Windows machines read registers KVM does not know without a blue screen.\noptions kvm ignore_msrs=1 report_ignored_msrs=0\n' > /etc/modprobe.d/vmos-kvm.conf
  [ -w /sys/module/kvm/parameters/ignore_msrs ] && echo 1 > /sys/module/kvm/parameters/ignore_msrs || true
  [ -w /sys/module/kvm/parameters/report_ignored_msrs ] && echo 0 > /sys/module/kvm/parameters/report_ignored_msrs || true
fi
# Cap the systemd journal so logs can never quietly eat the disk (seen 24 Dec 2026: /var/log had grown large alongside a runaway backup cache). 1G total,
# a tenth of any one filesystem at most, kept for 30 days. Applied live too, so it takes effect without waiting for a reboot.
if [ -d /etc/systemd/journald.conf.d ] || mkdir -p /etc/systemd/journald.conf.d 2>/dev/null; then
  printf '# Written by the VMOS installer (deploy/install.sh): keep the journal from filling the disk.\n[Journal]\nSystemMaxUse=1G\nSystemKeepFree=2G\nMaxFileSec=30day\n' > /etc/systemd/journald.conf.d/vmos.conf
  systemctl restart systemd-journald 2>/dev/null || true
  journalctl --vacuum-size=1G >/dev/null 2>&1 || true
fi
install -d -o vmos -g vmos -m 0700 /var/lib/vmos /var/lib/vmos/vault /var/lib/vmos/backups
install -d -o vmos -g vmos -m 0750 /var/lib/vmos/images
install -d -m 0755 /var/lib/vmos/directory /var/lib/vmos/directory/images     # the directory service's system discs: made by root (the update helper), read-only for the web program, so a flaw in the web program can never change what the directory server boots from
install -d -o vmos -g vmos -m 0750 /var/lib/vmos/desktop      # the Windows and Ubuntu apps this server makes (see vmos/desktop.py)
install -d -m 0755 /var/lib/vmos/database /var/lib/vmos/database/images      # the database service's system discs: made by root (the update helper), read-only for the web program, like the directory's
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
rm -rf /opt/vmos/vmos /opt/vmos/deploy /opt/vmos/agent /opt/vmos/dirimage /opt/vmos/dbimage       # /opt/vmos/agent: the old optional helper, gone now
cp -r "$SRC/vmos" "$SRC/deploy" "$SRC/requirements.txt" /opt/vmos/
install -d -m 0755 /opt/vmos/dirimage; cp -r "$SRC/tools/directory/." /opt/vmos/dirimage/      # what the update helper builds the directory server's system disc from (root-owned: nobody else can change it)
chown -R root:root /opt/vmos/dirimage; chmod -R go-w /opt/vmos/dirimage; chmod 0755 /opt/vmos/dirimage/build.sh
install -d -m 0755 /opt/vmos/dbimage; cp -r "$SRC/tools/database/." /opt/vmos/dbimage/      # the same for the database server's system disc
chown -R root:root /opt/vmos/dbimage; chmod -R go-w /opt/vmos/dbimage; chmod 0755 /opt/vmos/dbimage/build.sh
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
  CERTHINT=""
  if [ "$NEWCERT" = 1 ] && [ -f /etc/vmos/tls/cert.pem ]; then      # asked for: keep the old pair aside (root only), then make a new one
    OLDC=/etc/vmos/tls.old-$(date +%Y%m%d-%H%M%S); cp -a /etc/vmos/tls "$OLDC"; chmod -R go-rwx "$OLDC"
    warn "A new certificate is being made. The old one is kept in $OLDC. Phones paired earlier check this certificate's fingerprint, so they must be paired again."
  fi
  if [ "$NEWCERT" = 1 ] || [ ! -f /etc/vmos/tls/cert.pem ]; then
    make_cert /etc/vmos/tls || die "The HTTPS certificate could not be made."
  elif cert_is_old /etc/vmos/tls/cert.pem; then
    CERTHINT=1       # made by an older installer: kept, because phones paired with it would stop working if it changed without being asked
  fi
  setenv VMOS_HOST 0.0.0.0; setenv VMOS_TLS_CERT /etc/vmos/tls/cert.pem; setenv VMOS_TLS_KEY /etc/vmos/tls/key.pem
  if [ -f /etc/vmos/tls/ca.pem ]; then FP=$(cert_fingerprint /etc/vmos/tls/ca.pem); else FP=$(cert_fingerprint /etc/vmos/tls/cert.pem); fi      # what a PC is asked to trust
  ok "HTTPS certificate for ${HOST} (${IP:-?})"; SCHEME=https; SHOW="${IP:-$HOST}"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow ${PORT}/tcp >/dev/null && ok "Firewall (ufw): opened port ${PORT}"; fi
  # The phone app: Tailscale on this server, running, and allowed to be controlled by VMOS. (Signing in to Tailscale is done on VMOS's APP page.)
  if [ "$TAILSCALE" = 1 ]; then setup_tailscale; else warn "Tailscale left alone (--no-tailscale): the older Tailscale phone app will not work. The VMOS VPN app does not need it."; fi
else
  setenv VMOS_HOST 127.0.0.1; sed -i -E '/^VMOS_TLS_(CERT|KEY)=/d' "$ENVF"; SCHEME=http; SHOW=127.0.0.1
  ok "Local only: reachable from this computer (and through an SSH tunnel)"
  [ "$NEWCERT" = 1 ] && warn "--new-cert only applies with --lan (this computer only has no certificate). Ignored."
  [ "$TAILSCALE" = 1 ] && echo "  ${D}The phone app needs  sudo ./deploy/install.sh --lan  (it opens VMOS to your network over HTTPS and sets up Tailscale).${N}"
fi
CODE=""
if [ ! -f /var/lib/vmos/vault/header.json ]; then
  if ! grep -qE '^VMOS_SETUP_CODE=.+' "$ENVF"; then A=ABCDEFGHJKMNPQRSTUVWXYZ23456789; r=""; for _ in 1 2 3 4 5 6 7 8; do r="$r${A:RANDOM%${#A}:1}"; done; setenv VMOS_SETUP_CODE "${r:0:4}-${r:4:4}"; fi
  CODE=$(grep -E '^VMOS_SETUP_CODE=' "$ENVF" | cut -d= -f2)
fi
set -a; . "$ENVF"; set +a
(cd / && /opt/vmos/venv/bin/python -m vmos fw-rules) | nft -c -f - && ok "Firewall rules are valid" || warn "Could not validate firewall rules"
install -m 0644 /opt/vmos/deploy/vmos.service /opt/vmos/deploy/vmos-fw.service /opt/vmos/deploy/vmos-fw.path /opt/vmos/deploy/vmos-directory.service /opt/vmos/deploy/vmos-database.service /opt/vmos/deploy/vmos-dns.service /opt/vmos/deploy/vmos-dns-filter@.service /etc/systemd/system/ 2>/dev/null || true
install -m 0644 /opt/vmos/deploy/vmos-fw.tmpfiles /etc/tmpfiles.d/vmos-fw.conf 2>/dev/null && systemd-tmpfiles --create /etc/tmpfiles.d/vmos-fw.conf 2>/dev/null || true

# Screen encoding (H.264): build a QEMU with the Open H.264 VNC encoding into /opt/qemu-h264 and point VMOS at it.
# This is best-effort and idempotent: the install NEVER fails because of it, and the feature stays OFF until an admin
# turns it on (Developers page -> Screen encoding). A server without this build is completely unaffected (the system
# QEMU is kept and the capability gate adds nothing). Skip the build with VMOS_SKIP_H264=1.
H264_QEMU=/opt/qemu-h264/bin/qemu-system-x86_64
if [ "${VMOS_SKIP_H264:-0}" = 1 ]; then
  warn "Skipping the H.264 screen-encoding QEMU build (VMOS_SKIP_H264=1)."
elif "$H264_QEMU" -vnc help 2>/dev/null | grep -qi h264; then
  ok "H.264-capable QEMU already present"
else
  step "Building the H.264 screen-encoding QEMU (one-time, ~10-30 min; the install continues even if this fails)"
  if bash "$SRC/tools/build-qemu-h264.sh" >/var/log/vmos-qemu-h264-build.log 2>&1; then
    ok "H.264-capable QEMU built at /opt/qemu-h264"
  else
    warn "The H.264 QEMU build did not finish (log: /var/log/vmos-qemu-h264-build.log). VMOS runs normally on the system QEMU; retry later with:  sudo bash tools/build-qemu-h264.sh"
  fi
fi
# Point VMOS at the H.264 QEMU (software x264enc). This sets WHICH qemu to use; the on/off switch is the
# Developers page and stays off by default.
# IMPORTANT: never delete a working pointer. This block runs on every publish (devops.py runs install.sh),
# and the capability probe below can fail transiently in an automated update context (library paths,
# timing) even when /opt/qemu-h264 is perfectly good. The old code's "else: rm" then silently dropped the
# live site back to the system QEMU on each publish. So we remove the drop-in ONLY when the H.264 binary is
# genuinely absent; if it is present but the probe did not confirm it this run, we keep whatever pointer is
# already in place rather than clobbering a known-good setup.
H264_DROPIN=/etc/systemd/system/vmos.service.d/qemu-h264.conf
if "$H264_QEMU" -vnc help 2>/dev/null | grep -qi h264; then
  mkdir -p /etc/systemd/system/vmos.service.d
  printf '[Service]\nEnvironment=VMOS_QEMU=%s\nEnvironment=VMOS_VNC_H264_ENCODERS=x264enc\n' "$H264_QEMU" > "$H264_DROPIN"
  ok "VMOS will use the H.264-capable QEMU (screen encoding is off until you turn it on: Developers page)"
elif [ -x "$H264_QEMU" ] && [ -e "$H264_DROPIN" ]; then
  warn "H.264 QEMU binary is present but the capability probe did not answer this run; keeping the existing pointer (not re-verified) instead of dropping to the system QEMU."
else
  rm -f "$H264_DROPIN" 2>/dev/null || true
fi

step "5/7  Starting VMOS"
if [ -d /run/systemd/system ]; then
  if systemctl list-unit-files vmos-net.service >/dev/null 2>&1 && systemctl list-unit-files | grep -q '^vmos-net.service'; then      # replaced by the firewall service (older versions)
    systemctl disable --now vmos-net >/dev/null 2>&1 || true; rm -f /etc/systemd/system/vmos-net.service; nft delete table inet vmos 2>/dev/null || true
  fi
  systemctl daemon-reload; systemctl enable vmos-fw.path vmos-fw vmos-directory vmos-database vmos >/dev/null 2>&1; systemctl start vmos-fw.path >/dev/null 2>&1 || true
  systemctl restart vmos-fw || warn "The machine network did not start (machines will run without network). See: systemctl status vmos-fw"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active" && grep -qs '^DEFAULT_FORWARD_POLICY="DROP"' /etc/default/ufw; then
    warn "Ubuntu's firewall (ufw) is on and drops forwarded traffic, which also drops your machines' network. VMOS does its own filtering, so allow forwarding with:"
    echo "      sudo sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY=\"ACCEPT\"/' /etc/default/ufw && sudo ufw reload"
  fi
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    warn "VPN: if you switch on remote access (Firewall, VPN), its UDP port must be open here too (the usual one is 51820): sudo ufw allow 51820/udp. VMOS never opens it for you."
  fi
  systemctl start vmos-directory >/dev/null 2>&1 || warn "The directory service did not start (the Directory page needs it). See: systemctl status vmos-directory"      # start, never restart: a running directory server is not interrupted by an update
  systemctl start vmos-database >/dev/null 2>&1 || warn "The database service did not start (the Databases page needs it). See: systemctl status vmos-database"      # the same: never restarted by an update
  systemctl restart vmos; ok "Services enabled: VMOS starts automatically at boot"
  # "restart" waits for the old process to stop before the new one starts. Stopping waits on the directory and
  # database watch threads (up to 30s each; see vmos.service's TimeoutStopSec and cli.py), so the whole restart can
  # legitimately take over a minute before the new process even gets a chance to answer. 30 one-second tries was too
  # impatient and reported a failed update for a site that was about to come up fine; wait up to 150 seconds instead.
  for i in $(seq 1 150); do curl -ks --max-time 2 "${SCHEME}://127.0.0.1:${PORT}/api/system/info" >/dev/null 2>&1 && break; sleep 1; done
  curl -ks --max-time 3 "${SCHEME}://127.0.0.1:${PORT}/api/system/info" | grep -q version && ok "VMOS is answering" || warn "VMOS did not answer yet. Check: journalctl -u vmos -n 30"
else
  install -d -o vmos -g vmos -m 0700 /run/vmos
  warn "systemd is not running here, so VMOS was not started. Start it with:"
  echo "      sudo -u vmos env \$(grep -v '^#' $ENVF | xargs) /opt/vmos/venv/bin/python -m vmos serve"
fi

step "6/7  The Developers page and the Hot Staging Zone"
# Optional: if either part cannot be set up, the live site above is already running and is not affected.
setup_devops && setup_staging || warn "The Developers page will not be able to update VMOS until this works. The messages above say why. Everything else is unaffected."

setup_storage || warn "The Storage page will not be able to change drives until this works. The messages above say why. Everything else is unaffected."
setup_images_import || warn "The Image library's drop folder will not be available. The messages above say why. Uploading through the browser is unaffected."

step "7/7  Done"
echo
echo "  ${B}Open this address in your web browser:${N}"
echo
echo "      ${C}${B}${SCHEME}://${SHOW}:${PORT}${N}"
echo
if [ "$MODE" = lan ]; then
  echo "  ${D}The certificate was made on this server, so a browser warns about it the first time (Advanced, then Continue).${N}"
  echo "  ${D}To stop the warning on a Windows PC, open  ${SCHEME}://${SHOW}:${PORT}/trust  and follow the steps there. Its fingerprint, to compare:${N}"
  echo "      ${FP:-}"
  if [ -n "${CERTHINT:-}" ]; then echo "  ${Y}!${N} ${D}This certificate comes from an older installer and is not meant to be trusted on a PC. For one that is:  sudo ./deploy/install.sh --lan --new-cert  (phones paired earlier must be paired again)${N}"; fi
  echo
fi
[ "$MODE" = local ] && echo "  ${D}From another computer, first run:  ssh -L ${PORT}:127.0.0.1:${PORT} you@this-server   then open  http://127.0.0.1:${PORT}${N}" && echo
if [ "$MODE" = lan ] && [ "$TAILSCALE" = 1 ] && command -v tailscale >/dev/null 2>&1; then echo "  ${B}Tailscale phone app (the older one):${N} sign in, then open ${B}APP${N} at the top of the console (next to Guide). Switch it on, press Sign in to Tailscale and make a QR code."; echo; fi
if [ -n "$CODE" ]; then echo "  ${B}Setup code (the page asks for it once):${N}   ${Y}${B}${CODE}${N}"; echo; fi
if [ -n "$CODE" ]; then
  # A new vault: say what to do next, in order. The same steps, with what to click, are in docs/FIRST-STEPS.md and the guide page "New server: first steps".
  echo "  ${B}First steps, in order${N}   ${D}(the whole walkthrough, with what to click:  ${SRC}/docs/FIRST-STEPS.md)${N}"
  echo "    1. Open the address above and press ${B}Get started${N}: a check of this computer, your two passwords, and a quick test."
  echo "    2. ${B}People${N}, ${B}Add a person${N}: make your own administrator, then sign in at /portal."
  echo "    3. ${B}Firewall${N}, ${B}VPN${N}, ${B}Cloud hub${N}: connect your cloud relay (Oracle)."
  echo "    4. ${B}APP${N} (top right): switch Phone access on and make a ${B}VMOS VPN${N} QR code for your phone."
  echo "    5. ${B}DEV${N} (top right): Make the GitHub key, so VMOS can update itself."
  echo
else
  echo "  The page guides you through the rest: a check of this computer, two passwords, and a quick test."
fi
echo "  ${D}Everyone signs in at  ${SCHEME}://${SHOW}:${PORT}/portal   (after a restart, unlock once at the address above).${N}"
echo "  ${D}Optional, for a locked-down web-browser-only machine:  sudo ./tools/kiosk/build.sh   (about 15 minutes). Guide: docs/DEPLOY.md${N}"
