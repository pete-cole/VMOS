#!/bin/sh
# Mounts the database server's data disk at /persist (the databases, their certificate and their settings live there). The system disc itself is read-only.
# A blank disk (all zeros, no filesystem) is formatted ONCE. A disk that holds anything else is never formatted: the server stops here instead.
set -eu
DEV=/dev/disk/by-id/virtio-vmosdb
i=0
while [ ! -b "$DEV" ] && [ "$i" -lt 120 ]; do sleep 0.5; i=$((i + 1)); done
[ -b "$DEV" ] || { echo "[vmos-db] the data disk never appeared" >&2; exit 1; }
if ! blkid -p "$DEV" >/dev/null 2>&1; then
  if [ "$(head -c 1048576 "$DEV" | tr -d '\000' | wc -c)" != "0" ]; then
    echo "[vmos-db] the data disk has content that is not a filesystem: refusing to format it" >&2
    exit 1
  fi
  echo "[vmos-db] first start: preparing the data disk"
  mkfs.ext4 -q -L vmosdb -m 0 -O extent,huge_file,dir_nlink,metadata_csum -E lazy_itable_init=1,lazy_journal_init=1 "$DEV" 2>/dev/null \
    || mkfs.ext4 -q -L vmosdb -m 0 "$DEV"
fi
mkdir -p /persist
mount -o noatime,nosuid,nodev,noexec "$DEV" /persist
mkdir -p /persist/state /persist/dumps
chmod 0700 /persist/state
chmod 0755 /persist/dumps
echo "[vmos-db] data disk ready"
