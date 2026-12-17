#!/usr/bin/env bash
# Builds the VMOS directory server: a small read-only boot disc (Ubuntu + Samba Active Directory + the VMOS agent) that runs as a hidden virtual machine.
#
#   sudo tools/directory/build.sh                        -> /var/lib/vmos/directory/images/vmos-dir-<date>.iso  (+ .json manifest, .sha256)
#   sudo tools/directory/build.sh /some/where.iso
#
# Needs: a Debian/Ubuntu build machine (your VMOS server is fine), root, about 5 GB of free disk and an internet connection to archive.ubuntu.com.
# The first build takes 10-25 minutes; later builds (updates) reuse the downloaded base system and take a few minutes.
#
# What goes into the image: Ubuntu (minimal), the Linux kernel, Samba AD DC, Kerberos tools, chrony (time for Windows), nftables, Python for the agent
# (tools/directory/overlay/usr/local/lib/vmos-dir/agent.py). No ssh, no login prompt, no shell for anyone, no package manager use at run time.
# Environment: VMOS_DIR_WORK (scratch, default /var/tmp/vmos-dir-build), VMOS_DIR_MIRROR (default: the Ubuntu mirror this server's own apt uses, else archive.ubuntu.com;
# the proxy apt uses, if any, is used too), VMOS_DIR_SUITE (default resolute; falls back to noble if the mirror
# does not have it yet), VMOS_DIR_STATE (where images are kept, default /var/lib/vmos/directory).
# The last line printed is "DONE <path to the .iso>" (the root helper reads it).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="${VMOS_DIR_STATE:-/var/lib/vmos/directory}"
WORK="${VMOS_DIR_WORK:-/var/tmp/vmos-dir-build}"
SUITE="${VMOS_DIR_SUITE:-resolute}"
MIRROR="${VMOS_DIR_MIRROR:-}"
ID="vmos-dir-$(date -u +%Y%m%d-%H%M%S)"
OUT="${1:-$STATE/images/$ID.iso}"
ID="$(basename "$OUT" .iso)"
ROOT="$WORK/root"

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run this as root: sudo $0"
need=""
for t in debootstrap mksquashfs xorriso python3; do command -v "$t" >/dev/null || need="$need $t"; done
for f in /usr/lib/ISOLINUX/isolinux.bin /usr/lib/ISOLINUX/isohdpfx.bin /usr/lib/syslinux/modules/bios/ldlinux.c32; do [ -f "$f" ] || need="$need isolinux"; done
if [ -n "$need" ]; then
  say "Installing build tools"
  apt-get install -y --no-install-recommends debootstrap squashfs-tools xorriso isolinux syslinux-common python3
fi
avail=$(df -Pk "$(dirname "$WORK")" | awk 'NR==2{print $4}')
[ "${avail:-0}" -gt 5000000 ] || die "Need about 5 GB free in $(dirname "$WORK") (set VMOS_DIR_WORK to another folder)."
mkdir -p "$WORK" "$(dirname "$OUT")"

# Which Ubuntu archive this server can really reach: the one its own apt is set up for (a country mirror, a company mirror), a web proxy if apt uses one, else archive.ubuntu.com.
# Said plainly here, so that a missing connection does not show up 10 minutes in as a debootstrap error.
PROXY=""
if [ -z "$MIRROR" ]; then
  NET=$(python3 "$HERE/aptnet.py" pick 2>"$WORK/.net-why") || die "This server cannot reach the Ubuntu software archive: $(cat "$WORK/.net-why")"
  MIRROR=$(printf '%s\n' "$NET" | sed -n 1p); PROXY=$(printf '%s\n' "$NET" | sed -n 2p)
  [ -n "$MIRROR" ] || die "No Ubuntu mirror was found."
  say "Using the Ubuntu archive $MIRROR${PROXY:+ through the proxy $PROXY}"
else
  PROXY=$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import aptnet; print(aptnet.proxy())' "$HERE" 2>/dev/null || true)
fi
# debootstrap, the version check below and the packages inside the new system all download through the same proxy
if [ -n "$PROXY" ]; then export http_proxy="$PROXY" https_proxy="$PROXY"; fi

# A release that the mirror does not carry yet falls back to the previous long-term release.
if ! python3 - "$MIRROR/dists/$SUITE/Release" <<'PY' 2>/dev/null
import sys, urllib.request
urllib.request.urlopen(sys.argv[1], timeout=30).read(64)
PY
then
  if [ "$SUITE" != noble ]; then say "The mirror has no $SUITE yet: using noble (Ubuntu 24.04)"; SUITE=noble; fi
fi

# SAFETY: nothing below deletes anything while the build folder still has /proc, /sys or /dev mounted inside it (that would reach the real ones).
[ -n "$WORK" ] && [ "$WORK" != / ] && [ "$ROOT" = "$WORK/root" ] || die "The build folder is not safe to use: $WORK"
mounts_left() { grep -q " $ROOT/" /proc/self/mountinfo 2>/dev/null; }
unmount_all() {
  local m
  for m in dev/pts dev sys proc; do
    while mountpoint -q "$ROOT/$m" 2>/dev/null; do umount -l "$ROOT/$m" 2>/dev/null || break; done
  done
}
safe_rm() { unmount_all; if mounts_left; then die "Something is still mounted inside $ROOT. Unmount it (or reboot) and run this again. Nothing was deleted."; fi; rm -rf --one-file-system "$@"; }
trap unmount_all EXIT
unmount_all
mounts_left && die "Something is still mounted inside $ROOT. Unmount it (or reboot) and run this again. Nothing was deleted."

# ---- 1. base system (cached per release: delete $WORK to start over) ------------------------------------------------------
if [ ! -f "$WORK/.stage-base-$SUITE" ]; then
  say "Downloading the Ubuntu $SUITE base system"
  safe_rm "$ROOT"
  script=""; [ -e "/usr/share/debootstrap/scripts/$SUITE" ] || script=/usr/share/debootstrap/scripts/gutsy
  debootstrap --variant=minbase --arch=amd64 --components=main,universe "$SUITE" "$ROOT" "$MIRROR" $script
  rm -f "$WORK"/.stage-*
  touch "$WORK/.stage-base-$SUITE"
fi

unmount_all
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

# ---- 2. packages: always the newest security fixes ------------------------------------------------------------------------
PKGS="linux-image-virtual initramfs-tools live-boot live-boot-initramfs-tools
      systemd systemd-sysv dbus udev kmod iproute2 util-linux e2fsprogs ca-certificates nftables python3
      samba samba-ad-dc samba-ad-provision krb5-user libsasl2-modules-gssapi-mit ldap-utils smbclient bind9-dnsutils chrony acl attr"
say "Installing packages (kernel, Samba, Kerberos, time service)"
cat > "$ROOT/etc/apt/sources.list" <<EOF
deb $MIRROR $SUITE main universe
deb $MIRROR $SUITE-updates main universe
deb $MIRROR $SUITE-security main universe
EOF
rm -f "$ROOT/etc/apt/sources.list.d/"*.sources 2>/dev/null || true
mkdir -p "$ROOT/etc/initramfs-tools/conf.d"
cp "$HERE/overlay/etc/initramfs-tools/conf.d/vmos.conf" "$ROOT/etc/initramfs-tools/conf.d/vmos.conf"
printf 'APT::Install-Recommends "false";\nAPT::Install-Suggests "false";\n' > "$ROOT/etc/apt/apt.conf.d/90vmos"
[ -z "$PROXY" ] || printf 'Acquire::http::Proxy "%s";\n' "$PROXY" >> "$ROOT/etc/apt/apt.conf.d/90vmos"
run apt-get update
run apt-get -y -o Dpkg::Options::=--force-confold dist-upgrade
# shellcheck disable=SC2086
run apt-get install -y --no-install-recommends $PKGS

# ---- 3. our files and settings --------------------------------------------------------------------------------------------
say "Configuring the directory server"
cp -a "$HERE/overlay/." "$ROOT/"
chmod 0755 "$ROOT/usr/local/lib/vmos-dir/agent.py" "$ROOT/usr/local/lib/vmos-dir/persist.sh"
run passwd -l root >/dev/null
echo "vmos-dir" > "$ROOT/etc/hostname"
: > "$ROOT/etc/machine-id"
printf 'LANG=C.UTF-8\n' > "$ROOT/etc/default/locale"
printf '127.0.0.1 localhost\n' > "$ROOT/etc/hosts"
: > "$ROOT/etc/fstab"
# No login prompts, no consoles, no way to reach a shell from the keyboard or the network
run systemctl mask getty@.service autovt@.service serial-getty@.service console-getty.service container-getty@.service ctrl-alt-del.target debug-shell.service \
    emergency.service rescue.service systemd-ask-password-console.path apt-daily.timer apt-daily-upgrade.timer smbd.service nmbd.service winbind.service \
    samba.service systemd-resolved.service >/dev/null 2>&1 || true
run systemctl disable samba-ad-dc.service chrony.service >/dev/null 2>&1 || true
run systemctl enable vmos-dir-persist.service vmos-dir-agent.service nftables.service systemd-networkd.service >/dev/null 2>&1
run systemctl set-default multi-user.target >/dev/null 2>&1
# Samba and the time service are started by the agent, when it has the stored settings; their units only wait to be asked
rm -f "$ROOT/etc/systemd/system/multi-user.target.wants/samba-ad-dc.service" "$ROOT/etc/systemd/system/multi-user.target.wants/chrony.service"
# nothing may keep the set-user-id or set-group-id bit: no person will ever sign in here
find "$ROOT" -xdev -type f -perm /6000 -exec chmod ug-s {} + 2>/dev/null || true
printf 'VMOS directory server\nimage %s\nbuilt %s from Ubuntu %s\n' "$ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SUITE" > "$ROOT/etc/vmos-dir-release"
# the tools the agent needs must exist, or the image is useless: stop here rather than ship it
for t in samba samba-tool testparm kinit klist kdestroy ldapsearch ldapwhoami smbclient rpcclient dig chronyc nft ss ip mkfs.ext4 blkid python3; do
  run sh -c "command -v $t >/dev/null" || die "The image lacks the program '$t'."
done
run python3 -I -c "import samba.samdb, samba.auth, samba.param, ldb" || die "Samba's Python parts are missing from the image."
run python3 -I -m py_compile /usr/local/lib/vmos-dir/agent.py
rm -rf --one-file-system "$ROOT/usr/local/lib/vmos-dir/__pycache__"
run update-initramfs -u -k all

# ---- 4. the list of what is inside (before the documents are removed), then make it small -------------------------------------
say "Writing the manifest"
python3 "$HERE/manifest.py" --root "$ROOT" --out "$OUT.json" --image "$ID" --suite "$SUITE" --cache "$WORK/cve-cache.json"
say "Trimming"
run apt-get clean
safe_rm "$ROOT"/var/lib/apt/lists/* "$ROOT"/var/cache/apt/* "$ROOT"/var/log/* "$ROOT"/tmp/* "$ROOT"/usr/share/doc/* "$ROOT"/usr/share/man/* "$ROOT"/usr/share/info/* \
       "$ROOT"/usr/share/lintian "$ROOT"/usr/share/bash-completion "$ROOT"/root/.bash_history
find "$ROOT/usr/share/locale" -mindepth 1 -maxdepth 1 ! -name 'en*' ! -name locale.alias -exec rm -rf --one-file-system {} + 2>/dev/null || true
rm -f "$ROOT/usr/sbin/policy-rc.d"
# nothing of a test or earlier run may travel inside the image: no domain, no settings, no keys
rm -rf --one-file-system "$ROOT"/var/lib/samba/* "$ROOT"/var/cache/samba "$ROOT"/persist "$ROOT"/run/samba "$ROOT"/etc/samba/smb.conf "$ROOT"/etc/krb5.conf "$ROOT"/tmp/* "$ROOT"/root/.[a-z]* 2>/dev/null || true
: > "$ROOT/etc/resolv.conf"
mkdir -p "$ROOT/var/log/samba" "$ROOT/var/lib/samba" "$ROOT/persist"

# ---- 5. the disc ----------------------------------------------------------------------------------------------------------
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
APPEND="initrd=/live/initrd.img boot=live noeject quiet loglevel=4 console=ttyS0,115200n8 fsck.mode=skip net.ifnames=0 systemd.show_status=0 ipv6.disable=1 panic=10 slab_nomerge init_on_alloc=1 init_on_free=1 randomize_kstack_offset=on vsyscall=none"
# No boot menu, no prompt, no editing of the command line.
cat > "$ISO/isolinux/isolinux.cfg" <<EOF
DEFAULT dir
PROMPT 0
NOESCAPE 1
ALLOWOPTIONS 0
TIMEOUT 1
LABEL dir
  KERNEL /live/vmlinuz
  APPEND $APPEND
EOF
tmp="$OUT.part"
rm -f "$tmp"
xorriso -as mkisofs -quiet -o "$tmp" -V VMOS_DIR -J -R \
  -isohybrid-mbr /usr/lib/ISOLINUX/isohdpfx.bin -c isolinux/boot.cat -b isolinux/isolinux.bin \
  -no-emul-boot -boot-load-size 4 -boot-info-table "$ISO"
mv -f "$tmp" "$OUT"
python3 "$HERE/manifest.py" --root "$ROOT" --out "$OUT.json" --image "$ID" --suite "$SUITE" --iso "$OUT"
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$OUT.sha256")
chmod 0644 "$OUT" "$OUT.json" "$OUT.sha256" 2>/dev/null || true
if id vmos >/dev/null 2>&1; then chown vmos:vmos "$OUT" "$OUT.json" "$OUT.sha256" 2>/dev/null || true; fi
say "Done: $OUT ($(du -h "$OUT" | cut -f1))"
echo "DONE $OUT"
