#!/usr/bin/env bash
# Builds "VMOS Kiosk Browser", a small bootable ISO whose only program is a locked-down full-screen web browser.
#
#   sudo tools/kiosk/build.sh                 -> /var/lib/vmos/images/VMOS-Kiosk-Browser.iso   (the Image library)
#   sudo tools/kiosk/build.sh /some/where.iso
#
# Needs: a Debian/Ubuntu build machine (your VMOS server is fine), root, about 4 GB of free disk and an internet connection to
# archive.ubuntu.com. It takes 10-25 minutes. Nothing is installed on the build machine except the build tools below.
#
# What goes into the image: Ubuntu 24.04 (minimal), the Linux kernel, `cage` (a Wayland compositor that shows ONE program full
# screen and offers no way to switch away), WebKitGTK, and tools/kiosk/overlay/usr/local/bin/vmos-kiosk-browser (the browser).
# Environment: VMOS_KIOSK_WORK (scratch dir, default /var/tmp/vmos-kiosk-build), VMOS_KIOSK_MIRROR, VMOS_KIOSK_SUITE (default noble),
# VMOS_KIOSK_DEBUG=1 (adds a root shell on the serial port: for development only, never use such an image for people).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-${VMOS_IMAGES:-/var/lib/vmos/images}/VMOS-Kiosk-Browser.iso}"
WORK="${VMOS_KIOSK_WORK:-/var/tmp/vmos-kiosk-build}"
SUITE="${VMOS_KIOSK_SUITE:-noble}"
MIRROR="${VMOS_KIOSK_MIRROR:-http://archive.ubuntu.com/ubuntu}"
DEBUG="${VMOS_KIOSK_DEBUG:-0}"
ROOT="$WORK/root"

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run this as root: sudo $0"
need=""
for t in debootstrap mksquashfs xorriso; do command -v "$t" >/dev/null || need="$need $t"; done
for f in /usr/lib/ISOLINUX/isolinux.bin /usr/lib/ISOLINUX/isohdpfx.bin /usr/lib/syslinux/modules/bios/ldlinux.c32; do [ -f "$f" ] || need="$need isolinux"; done
if [ -n "$need" ]; then
  say "Installing build tools"
  apt-get install -y --no-install-recommends debootstrap squashfs-tools xorriso isolinux syslinux-common
fi
avail=$(df -Pk "$(dirname "$WORK")" | awk 'NR==2{print $4}')
[ "${avail:-0}" -gt 4000000 ] || die "Need about 4 GB free in $(dirname "$WORK") (set VMOS_KIOSK_WORK to another folder)."
mkdir -p "$WORK" "$(dirname "$OUT")"

mounted() { mountpoint -q "$ROOT/$1" 2>/dev/null; }
unmount_all() {
  for m in dev/pts dev sys proc; do
    while mounted "$m"; do umount -l "$ROOT/$m" 2>/dev/null || break; done
  done
}
# SAFETY: nothing is deleted while /proc, /sys or /dev are still mounted inside the build folder (a deletion would reach the real ones of this computer).
mounts_left() { grep -q " $ROOT/" /proc/self/mountinfo 2>/dev/null; }
safe_rm() { unmount_all; if mounts_left; then die "Something is still mounted inside $ROOT. Unmount it (or reboot) and run this again. Nothing was deleted."; fi; rm -rf --one-file-system "$@"; }
trap unmount_all EXIT

# ---- 1. base system (cached: delete $WORK to start over) ---------------------------------------------------------------
if [ ! -f "$WORK/.stage-base" ]; then
  say "Downloading the Ubuntu $SUITE base system"
  safe_rm "$ROOT"
  # An older Ubuntu host (22.04) may not know the newer release's name yet; the recipe is the same one, so point at it directly.
  script=""; [ -e "/usr/share/debootstrap/scripts/$SUITE" ] || script=/usr/share/debootstrap/scripts/gutsy
  debootstrap --variant=minbase --arch=amd64 --components=main,universe "$SUITE" "$ROOT" "$MIRROR" $script
  touch "$WORK/.stage-base"
fi

mount -t proc proc "$ROOT/proc"
mount -t sysfs sys "$ROOT/sys"
mount --bind /dev "$ROOT/dev"
mount -t devpts devpts "$ROOT/dev/pts"
cat > "$ROOT/usr/sbin/policy-rc.d" <<'EOF'
#!/bin/sh
exit 101
EOF
chmod +x "$ROOT/usr/sbin/policy-rc.d"
run() { chroot "$ROOT" /usr/bin/env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 "$@"; }

# ---- 2. packages -----------------------------------------------------------------------------------------------------
PKGS="linux-image-virtual initramfs-tools live-boot live-boot-initramfs-tools
      systemd systemd-sysv systemd-resolved dbus udev libpam-systemd util-linux kmod iproute2 ca-certificates
      cage seatd xkb-data
      python3 python3-gi gir1.2-gtk-4.0 gir1.2-webkit-6.0 bubblewrap xdg-dbus-proxy
      fonts-dejavu-core fonts-liberation fonts-noto-core"
if [ "$(cat "$WORK/.stage-packages" 2>/dev/null)" != "$(echo "$SUITE $PKGS" | md5sum)" ]; then
  say "Installing packages (kernel, compositor, WebKit browser engine)"
  cat > "$ROOT/etc/apt/sources.list" <<EOF
deb $MIRROR $SUITE main universe
deb $MIRROR $SUITE-updates main universe
deb $MIRROR $SUITE-security main universe
EOF
  rm -f "$ROOT/etc/apt/sources.list.d/"*.sources 2>/dev/null || true
  mkdir -p "$ROOT/etc/initramfs-tools/conf.d"
  cp "$HERE/overlay/etc/initramfs-tools/conf.d/vmos.conf" "$ROOT/etc/initramfs-tools/conf.d/vmos.conf"
  printf 'APT::Install-Recommends "false";\nAPT::Install-Suggests "false";\n' > "$ROOT/etc/apt/apt.conf.d/90vmos"
  run apt-get update
  # shellcheck disable=SC2086
  run apt-get install -y --no-install-recommends $PKGS
  echo "$SUITE $PKGS" | md5sum > "$WORK/.stage-packages"
fi

# ---- 3. our files and settings ---------------------------------------------------------------------------------------
say "Configuring the kiosk"
cp -a "$HERE/overlay/." "$ROOT/"
chmod 0755 "$ROOT"/usr/local/bin/vmos-kiosk-*
run id kiosk >/dev/null 2>&1 || run useradd --create-home --home-dir /home/kiosk --shell /usr/sbin/nologin --groups video,render,input kiosk
run usermod -aG "$(getent group _seatd >/dev/null 2>&1 && echo _seatd || echo video)" kiosk 2>/dev/null || true
grep -q '^_seatd:' "$ROOT/etc/group" && run usermod -aG _seatd kiosk || true
run passwd -l root >/dev/null
mkdir -p "$ROOT/etc/network"
echo "vmos-kiosk" > "$ROOT/etc/hostname"
: > "$ROOT/etc/machine-id"
printf 'LANG=C.UTF-8\n' > "$ROOT/etc/default/locale"
printf '127.0.0.1 localhost\n127.0.1.1 vmos-kiosk\n' > "$ROOT/etc/hosts"
: > "$ROOT/etc/fstab"
# No login prompts, no consoles, no way to reach a shell from the keyboard
run systemctl mask getty@.service autovt@.service serial-getty@.service console-getty.service container-getty@.service \
    ctrl-alt-del.target debug-shell.service emergency.service rescue.service systemd-ask-password-console.path apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1
run systemctl enable vmos-kiosk-config.service vmos-kiosk.service seatd.service systemd-networkd.service systemd-resolved.service >/dev/null 2>&1
run systemctl set-default multi-user.target >/dev/null 2>&1
ln -sf ../run/systemd/resolve/stub-resolv.conf "$ROOT/etc/resolv.conf"
printf 'VMOS Kiosk Browser\nbuilt %s from Ubuntu %s\n' "$(date -u +%Y-%m-%d)" "$SUITE" > "$ROOT/etc/vmos-kiosk-release"
rm -f "$ROOT/etc/systemd/system/vmos-debug.service" "$ROOT/etc/systemd/system/multi-user.target.wants/vmos-debug.service"
if [ "$DEBUG" = 1 ]; then
  say "DEBUG image: serial-port root shell included. Do not give this image to people."
  cat > "$ROOT/etc/systemd/system/vmos-debug.service" <<'EOF'
[Unit]
Description=DEVELOPMENT ONLY serial root shell
[Service]
ExecStart=/sbin/agetty --autologin root --noclear ttyS0 115200 vt220
Restart=always
[Install]
WantedBy=multi-user.target
EOF
  ln -sf /etc/systemd/system/vmos-debug.service "$ROOT/etc/systemd/system/multi-user.target.wants/vmos-debug.service"
fi
run update-initramfs -u -k all

# ---- 4. make it small ------------------------------------------------------------------------------------------------
say "Trimming"
run apt-get clean
rm -rf "$ROOT"/var/lib/apt/lists/* "$ROOT"/var/cache/apt/* "$ROOT"/var/log/* "$ROOT"/tmp/* "$ROOT"/usr/share/doc/* "$ROOT"/usr/share/man/* "$ROOT"/usr/share/info/* \
       "$ROOT"/usr/share/lintian "$ROOT"/usr/share/bash-completion "$ROOT"/root/.bash_history
find "$ROOT/usr/share/locale" -mindepth 1 -maxdepth 1 ! -name 'en*' ! -name locale.alias -exec rm -rf {} + 2>/dev/null || true
rm -f "$ROOT/usr/sbin/policy-rc.d"

# ---- 5. the disc -----------------------------------------------------------------------------------------------------
say "Building the disc image"
unmount_all
ISO="$WORK/iso"
rm -rf "$ISO"
mkdir -p "$ISO/live" "$ISO/isolinux"
KERNEL="$(ls "$ROOT"/boot/vmlinuz-* | sort -V | tail -1)"
INITRD="$ROOT/boot/initrd.img-${KERNEL##*/vmlinuz-}"
[ -f "$INITRD" ] || die "No initramfs for ${KERNEL##*/}"
cp "$KERNEL" "$ISO/live/vmlinuz"
cp "$INITRD" "$ISO/live/initrd.img"
mksquashfs "$ROOT" "$ISO/live/filesystem.squashfs" -noappend -comp xz -Xbcj x86 -b 1M -e boot -no-progress
cp /usr/lib/ISOLINUX/isolinux.bin /usr/lib/syslinux/modules/bios/ldlinux.c32 "$ISO/isolinux/"
APPEND="initrd=/live/initrd.img boot=live noeject quiet loglevel=3 vt.global_cursor_default=0 consoleblank=0 systemd.show_status=0 fsck.mode=skip net.ifnames=0"
[ "$DEBUG" = 1 ] && APPEND="$APPEND console=ttyS0,115200"
# No boot menu, no prompt, no editing of the command line: the disc starts the kiosk and nothing else.
cat > "$ISO/isolinux/isolinux.cfg" <<EOF
DEFAULT kiosk
PROMPT 0
NOESCAPE 1
ALLOWOPTIONS 0
TIMEOUT 1
LABEL kiosk
  KERNEL /live/vmlinuz
  APPEND $APPEND
EOF
tmp="$OUT.part"
rm -f "$tmp"
xorriso -as mkisofs -quiet -o "$tmp" -V VMOS_KIOSK -J -R \
  -isohybrid-mbr /usr/lib/ISOLINUX/isohdpfx.bin -c isolinux/boot.cat -b isolinux/isolinux.bin \
  -no-emul-boot -boot-load-size 4 -boot-info-table "$ISO"
mv -f "$tmp" "$OUT"
sha256sum "$OUT" | tee "$OUT.sha256" >/dev/null
chmod 0644 "$OUT" "$OUT.sha256" 2>/dev/null || true
if id vmos >/dev/null 2>&1; then chown vmos:vmos "$OUT" "$OUT.sha256" 2>/dev/null || true; fi
say "Done: $OUT ($(du -h "$OUT" | cut -f1))"
echo "It now appears in VMOS under Machines > Image library."
