#!/bin/bash
# The Image library's drop-folder helper. Sourced by install.sh, which provides: SRC, and the function ok.
# - setup_images_import: puts imageshelper.py in place with its timer and service, and the drop folder itself -- outside /var/lib/vmos (which is
#                         locked to the vmos user alone), so any local account that can reach the server can scp a large ISO or disk image in
#                         without needing sudo, group membership, or the admin password. See imageshelper.py for what makes a file "ready".
# (every place can be moved by an environment variable: the tests run this against a made-up server; on a real one nothing is set and these are the defaults)
IMAGESROOT=${VMOS_IMAGES_ROOT:-/var/lib/vmos-images}; INCOMING=${VMOS_IMAGES_INCOMING:-$IMAGESROOT/incoming}
LIBDIR=${VMOS_LIBDIR:-/usr/local/lib/vmos}; UNITDIR=${VMOS_UNITDIR:-/etc/systemd/system}; SYSD=${VMOS_SYSD:-/run/systemd/system}

setup_images_import() {
  install -d -m 0755 "$IMAGESROOT"
  install -d -m 1733 "$INCOMING"      # sticky, world-writable, not world-readable: anyone can drop a file in or rename their own, nobody can list or read another's
  install -d -m 0755 "$LIBDIR"
  install -m 0755 -o root -g root "$SRC/deploy/imageshelper.py" "$LIBDIR/imageshelper.py"
  if [ -d "$SYSD" ]; then
    install -m 0644 "$SRC/deploy/vmos-images-import.service" "$SRC/deploy/vmos-images-import.timer" "$UNITDIR"/
    systemctl daemon-reload
    systemctl enable --now vmos-images-import.timer >/dev/null 2>&1 || true
  fi
  ok "Image drop folder ($INCOMING): scp a large ISO in and it joins the library on its own"
}
