#!/bin/sh
# Mounts the directory server's data disk at /persist and puts the Samba database and logs on it. The system disc itself is read-only.
# A blank disk (all zeros, no filesystem) is formatted ONCE. A disk that holds anything else is never formatted: the server stops here instead.
set -eu
DEV=/dev/disk/by-id/virtio-vmosdir
i=0
while [ ! -b "$DEV" ] && [ "$i" -lt 120 ]; do sleep 0.5; i=$((i + 1)); done
[ -b "$DEV" ] || { echo "[vmos-dir] the data disk never appeared" >&2; exit 1; }
if ! blkid -p "$DEV" >/dev/null 2>&1; then
  if [ "$(head -c 1048576 "$DEV" | tr -d '\000' | wc -c)" != "0" ]; then
    echo "[vmos-dir] the data disk has content that is not a filesystem: refusing to format it" >&2
    exit 1
  fi
  echo "[vmos-dir] first start: preparing the data disk"
  mkfs.ext4 -q -L vmosdir -m 0 -O ^has_journal,extent,huge_file,dir_nlink,metadata_csum -E lazy_itable_init=1,lazy_journal_init=1 "$DEV" 2>/dev/null \
    || mkfs.ext4 -q -L vmosdir -m 0 "$DEV"
fi
mkdir -p /persist
mount -o noatime,nosuid,nodev,noexec "$DEV" /persist
mkdir -p /persist/samba /persist/log /persist/state
chmod 0755 /persist/samba
chmod 0750 /persist/log
chmod 0700 /persist/state
mkdir -p /var/lib/samba /var/log/samba
mount --bind /persist/samba /var/lib/samba
mount --bind /persist/log /var/log/samba
echo "[vmos-dir] data disk ready"
