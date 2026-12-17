#!/usr/bin/env bash
# Builds the VMOS database server: a small read-only boot disc (Ubuntu + PostgreSQL + MariaDB + Redis + the VMOS agent) that runs as a hidden virtual machine.
#
#   sudo tools/database/build.sh                        -> /var/lib/vmos/database/images/vmos-db-<date>.iso  (+ .json manifest, .sha256)
#   sudo tools/database/build.sh /some/where.iso
#
# Needs: a Debian/Ubuntu build machine (your VMOS server is fine), root, about 5 GB of free disk and an internet connection to archive.ubuntu.com.
# The first build takes 10-25 minutes; later builds (updates) reuse the downloaded base system and take a few minutes.
#
# What goes into the image: Ubuntu (minimal), the Linux kernel, PostgreSQL, MariaDB and Redis from Ubuntu's own signed archive, OpenSSL, nftables, Python for the agent
# (tools/database/overlay/usr/local/lib/vmos-db/agent.py). No ssh, no login prompt, no shell for anyone, no package manager use at run time.
# A build that is cut short (the server rebooted, the power went) leaves a marker in the scratch folder; the next build then starts again from a clean base system instead of trusting
# a half-installed one. VMOS_DB_FRESH=1 asks for the same on purpose.
# Environment: VMOS_DB_WORK (scratch, default /var/tmp/vmos-db-build), VMOS_DB_MIRROR (default: the Ubuntu mirror this server's own apt uses, else archive.ubuntu.com;
# the proxy apt uses, if any, is used too), VMOS_DB_SUITE (default resolute; falls back to noble if the mirror
# does not have it yet), VMOS_DB_STATE (where images are kept, default /var/lib/vmos/database).
# The last line printed is "DONE <path to the .iso>" (the root helper reads it).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="${VMOS_DB_STATE:-/var/lib/vmos/database}"
WORK="${VMOS_DB_WORK:-/var/tmp/vmos-db-build}"
SUITE="${VMOS_DB_SUITE:-resolute}"
MIRROR="${VMOS_DB_MIRROR:-}"
ID="vmos-db-$(date -u +%Y%m%d-%H%M%S)"
OUT="${1:-$STATE/images/$ID.iso}"
ID="$(basename "$OUT" .iso)"
ROOT="$WORK/root"

say() { printf '\n==> %s\n' "$*"; }
ORDERLY=0
die() { printf 'ERROR: %s\n' "$*" >&2; ORDERLY=1; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run this as root: sudo $0"
need=""
for t in debootstrap mksquashfs xorriso python3; do command -v "$t" >/dev/null || need="$need $t"; done
for f in /usr/lib/ISOLINUX/isolinux.bin /usr/lib/ISOLINUX/isohdpfx.bin /usr/lib/syslinux/modules/bios/ldlinux.c32; do [ -f "$f" ] || need="$need isolinux"; done
if [ -n "$need" ]; then
  say "Installing build tools"
  apt-get install -y --no-install-recommends debootstrap squashfs-tools xorriso isolinux syslinux-common python3
fi
avail=$(df -Pk "$(dirname "$WORK")" | awk 'NR==2{print $4}')
[ "${avail:-0}" -gt 5000000 ] || die "Need about 5 GB free in $(dirname "$WORK") (set VMOS_DB_WORK to another folder)."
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
# --- exit handling ---
# The marker says "a build is in the middle of the base system". It is taken away when the build ends in an orderly way (done, or stopped by a check of this script that said why);
# a build that was killed, or cut off by a reboot, leaves it behind.
MARK="$WORK/.building"
on_exit() { local rc=$?; unmount_all; if [ "$rc" -eq 0 ] || [ "$ORDERLY" -eq 1 ]; then rm -f "$MARK"; fi; }
trap on_exit EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP
# --- end exit handling ---
unmount_all
mounts_left && die "Something is still mounted inside $ROOT. Unmount it (or reboot) and run this again. Nothing was deleted."

# ---- 1. base system (cached per release: delete $WORK to start over) ------------------------------------------------------
# --- fresh start ---
if [ -e "$MARK" ]; then
  say "An earlier build was cut short: starting again from a clean base system"
  rm -f "$WORK"/.stage-* "$MARK"
elif [ "${VMOS_DB_FRESH:-}" = 1 ]; then
  say "Starting again from a clean base system, as asked"
  rm -f "$WORK"/.stage-*
fi
# --- end fresh start ---
if [ ! -f "$WORK/.stage-base-$SUITE" ]; then
  say "Downloading the Ubuntu $SUITE base system"
  safe_rm "$ROOT"
  script=""; [ -e "/usr/share/debootstrap/scripts/$SUITE" ] || script=/usr/share/debootstrap/scripts/gutsy
  debootstrap --variant=minbase --arch=amd64 --components=main,universe "$SUITE" "$ROOT" "$MIRROR" $script
  rm -f "$WORK"/.stage-*
  touch "$WORK/.stage-base-$SUITE"
fi
: > "$MARK"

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
      systemd systemd-sysv dbus udev kmod iproute2 util-linux e2fsprogs ca-certificates nftables python3 openssl gzip
      postgresql postgresql-client mariadb-server mariadb-client"
# Redis is in Ubuntu's archive as redis-server, in newer releases as valkey (the same program under a new name): take whichever this release has
REDIS_PKGS=""
say "Installing packages (kernel, PostgreSQL, MariaDB, Redis)"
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
run dpkg --configure -a || true                  # finishes what an earlier, stopped run left half set up (nothing to do in a clean system)
run apt-get update
run apt-get -y -o Dpkg::Options::=--force-confold -f install
run apt-get -y -o Dpkg::Options::=--force-confold dist-upgrade
for cand in "redis-server redis-tools" "valkey-server valkey-tools"; do
  if run apt-cache show ${cand%% *} >/dev/null 2>&1; then REDIS_PKGS="$cand"; break; fi
done
[ -n "$REDIS_PKGS" ] || say "This Ubuntu release has no Redis package: the image will have PostgreSQL and MariaDB only"
# The packages would make a first database and start it: refuse that (the agent does it, on the encrypted disk) and keep their data out of the image
mkdir -p "$ROOT/etc/postgresql-common"
printf 'create_main_cluster = false\n' > "$ROOT/etc/postgresql-common/createcluster.conf"
# shellcheck disable=SC2086
run apt-get install -y --no-install-recommends $PKGS $REDIS_PKGS

# ---- 3. our files and settings --------------------------------------------------------------------------------------------
say "Configuring the database server"
cp -a "$HERE/overlay/." "$ROOT/"
chmod 0755 "$ROOT/usr/local/lib/vmos-db/agent.py" "$ROOT/usr/local/lib/vmos-db/persist.sh"
mkdir -p "$ROOT/usr/lib/vmos-db"
PGDIR="$(ls -d "$ROOT"/usr/lib/postgresql/[0-9]* | sort -V | tail -1)"
[ -n "$PGDIR" ] || die "PostgreSQL is not in the image."
ln -sfn "/usr/lib/postgresql/${PGDIR##*/}" "$ROOT/usr/lib/vmos-db/pg"
for r in redis-server valkey-server; do [ -x "$ROOT/usr/bin/$r" ] && ln -sfn "/usr/bin/$r" "$ROOT/usr/local/bin/vmos-redis-server" && break; done
run passwd -l root >/dev/null
echo "vmos-db" > "$ROOT/etc/hostname"
: > "$ROOT/etc/machine-id"
printf 'LANG=C.UTF-8\n' > "$ROOT/etc/default/locale"
printf '127.0.0.1 localhost\n' > "$ROOT/etc/hosts"
: > "$ROOT/etc/fstab"
# No login prompts, no consoles, no way to reach a shell from the keyboard or the network
run systemctl mask getty@.service autovt@.service serial-getty@.service console-getty.service container-getty@.service ctrl-alt-del.target debug-shell.service \
    emergency.service rescue.service systemd-ask-password-console.path apt-daily.timer apt-daily-upgrade.timer systemd-resolved.service \
    postgresql.service postgresql@.service mariadb.service mysql.service redis-server.service redis-server@.service valkey-server.service >/dev/null 2>&1 || true
run systemctl enable vmos-db-persist.service vmos-db-agent.service nftables.service systemd-networkd.service >/dev/null 2>&1
run systemctl set-default multi-user.target >/dev/null 2>&1
# The database programs are started by the agent, when it has the stored settings; their units (vmos-postgres, vmos-mariadb, vmos-redis) only wait to be asked
# nothing may keep the set-user-id or set-group-id bit: no person will ever sign in here
find "$ROOT" -xdev -type f -perm /6000 -exec chmod ug-s {} + 2>/dev/null || true
printf 'VMOS database server\nimage %s\nbuilt %s from Ubuntu %s\n' "$ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$SUITE" > "$ROOT/etc/vmos-db-release"
# the tools the agent needs must exist, or the image is useless: stop here rather than ship it
for t in psql mariadb mariadb-dump mariadb-check mariadb-install-db mariadbd openssl nft ss ip mkfs.ext4 blkid runuser gzip python3; do
  run sh -c "command -v $t >/dev/null" || die "The image lacks the program '$t'."
done
# --- image checks ---
# /usr/lib/vmos-db/pg is a link to an absolute path that only exists INSIDE the image: looked at from here, it would lead to this machine's own /usr/lib/postgresql (which may be another
# version, or not there at all). So look at the real folder in the image, and go through the link only from inside it, as the agent will.
pg_ok() {
  local d; d="$(ls -d "$1"/usr/lib/postgresql/[0-9]* 2>/dev/null | sort -V | tail -1)"
  [ -n "$d" ] && [ -x "$d/bin/postgres" ] && [ -x "$d/bin/initdb" ] && [ "$(readlink "$1/usr/lib/vmos-db/pg" 2>/dev/null)" = "/usr/lib/postgresql/${d##*/}" ]
}
# --- end image checks ---
pg_ok "$ROOT" || die "PostgreSQL's programs are missing from the image."
run sh -c 'test -x /usr/lib/vmos-db/pg/bin/postgres && test -x /usr/lib/vmos-db/pg/bin/initdb' || die "PostgreSQL's programs cannot be reached through /usr/lib/vmos-db/pg inside the image."
[ -z "$(run dpkg --audit 2>&1)" ] || die "Some software in the image was not set up completely. Run the build again; if it happens again, press Reset on the Databases page to build from scratch."
run python3 -I -m py_compile /usr/local/lib/vmos-db/agent.py
rm -rf --one-file-system "$ROOT/usr/local/lib/vmos-db/__pycache__"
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
# nothing of a test or earlier run may travel inside the image: no data, no settings, no keys
rm -rf --one-file-system "$ROOT"/var/lib/mysql/* "$ROOT"/var/lib/postgresql/* "$ROOT"/etc/postgresql/*/main "$ROOT"/var/lib/redis/* "$ROOT"/var/lib/valkey/* "$ROOT"/persist "$ROOT"/tmp/* "$ROOT"/root/.[a-z]* 2>/dev/null || true
: > "$ROOT/etc/resolv.conf"
mkdir -p "$ROOT/persist"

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
DEFAULT db
PROMPT 0
NOESCAPE 1
ALLOWOPTIONS 0
TIMEOUT 1
LABEL db
  KERNEL /live/vmlinuz
  APPEND $APPEND
EOF
tmp="$OUT.part"
rm -f "$tmp"
xorriso -as mkisofs -quiet -o "$tmp" -V VMOS_DB -J -R \
  -isohybrid-mbr /usr/lib/ISOLINUX/isohdpfx.bin -c isolinux/boot.cat -b isolinux/isolinux.bin \
  -no-emul-boot -boot-load-size 4 -boot-info-table "$ISO"
mv -f "$tmp" "$OUT"
python3 "$HERE/manifest.py" --root "$ROOT" --out "$OUT.json" --image "$ID" --suite "$SUITE" --iso "$OUT"
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$OUT.sha256")
chmod 0644 "$OUT" "$OUT.json" "$OUT.sha256" 2>/dev/null || true
if id vmos >/dev/null 2>&1; then chown vmos:vmos "$OUT" "$OUT.json" "$OUT.sha256" 2>/dev/null || true; fi
say "Done: $OUT ($(du -h "$OUT" | cut -f1))"
echo "DONE $OUT"
