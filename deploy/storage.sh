#!/bin/bash
# The Storage page's root helper. Sourced by install.sh, which provides: SRC ENVF MODE PORT, and the functions ok warn.
# - setup_storage: puts the helper (storhelper.py, with the shared storcmds.py and stornet.py beside it) and its two systemd units in place, and the folders it and the web program share.
#                  Everything the Storage page does to real drives (partitioning, RAID, formatting, mounting) goes through that helper.
# (every place can be moved by an environment variable: the tests run this against a made-up server; on a real one nothing is set and these are the defaults)
STOR=${VMOS_STORAGE:-/var/lib/vmos-storage}; POOLDIR=${VMOS_POOLDIR:-/var/lib/vmos/pools}
LIBDIR=${VMOS_LIBDIR:-/usr/local/lib/vmos}; UNITDIR=${VMOS_UNITDIR:-/etc/systemd/system}; SYSD=${VMOS_SYSD:-/run/systemd/system}

setup_storage() {
  install -d -m 0755 "$LIBDIR" "$STOR" "$STOR/status" "$POOLDIR"
  install -d -o vmos -g vmos -m 0750 "$STOR/request"
  install -m 0755 -o root -g root "$SRC/deploy/storhelper.py" "$LIBDIR/storhelper.py"
  install -m 0644 -o root -g root "$SRC/vmos/stor/cmds.py" "$LIBDIR/storcmds.py"
  install -m 0644 -o root -g root "$SRC/vmos/stor/netcmds.py" "$LIBDIR/stornet.py"
  # places for shares, connected NAS and cloud storage (the keys for a cloud account or a NAS login are kept only where root can read them)
  install -d -m 0755 "${VMOS_NETDIR:-/var/lib/vmos/net}" "${VMOS_SHAREDIR:-/srv/yado}" "${VMOS_CACHEDIR:-/var/cache/yado-cloud}"
  install -d -m 0700 -o root -g root "${VMOS_SECRETS:-/etc/vmos-storage/secrets}" "${VMOS_RCLONE:-/etc/vmos-storage/rclone}"
  if [ -d "$SYSD" ]; then
    install -m 0644 "$SRC/deploy/vmos-storage.service" "$SRC/deploy/vmos-storage.path" "$UNITDIR"/
    systemctl daemon-reload
    systemctl enable vmos-storage.path >/dev/null 2>&1; systemctl start vmos-storage.path >/dev/null 2>&1 || true
  fi
  ok "Storage helper (partitions, RAID, formats and mounts drives when you ask on the Storage page)"
}
