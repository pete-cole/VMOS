#!/usr/bin/env bash
#
# Build a QEMU that supports the "Open H.264" VNC encoding (GStreamer), into /opt/qemu-h264.
# It does NOT touch your system QEMU. You point Yado One at it afterwards with VMOS_QEMU.
#
# Target: Ubuntu 22.04/24.04 (same host family Yado One installs on). Needs internet for the build.
# Run on the SERVER:   bash build-qemu-h264.sh
#
set -euo pipefail

PREFIX=${PREFIX:-/opt/qemu-h264}
SRC=${SRC:-/usr/local/src/qemu-h264}
# v5 of the upstream "Add VNC Open H.264 Encoding" series (Dietmar Maurer / Proxmox), applied tree on patchew.
# Confirmed fetchable 2026-12-30 (commit 9c6ef8f8). To use v4 instead: 20250428080336.2574852-1-dietmar@proxmox.com
SERIES=${SERIES:-20250430072524.3650582-1-dietmar@proxmox.com}

echo "==> [1/5] build + GStreamer dependencies (sudo apt)"
sudo apt-get update
sudo apt-get install -y \
  git build-essential ninja-build meson pkg-config python3 python3-venv python3-pip python3-tomli flex bison \
  libglib2.0-dev libpixman-1-dev zlib1g-dev libslirp-dev \
  libgcrypt20-dev libgnutls28-dev \
  libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev \
  gstreamer1.0-plugins-base gstreamer1.0-plugins-good \
  gstreamer1.0-plugins-bad gstreamer1.0-plugins-ugly
# Encoders GStreamer can use: x264enc (software, from plugins-ugly) is always available.
# For hardware H.264 on an Intel iGPU, also install the VA-API plugin and runtime:
sudo apt-get install -y gstreamer1.0-vaapi vainfo || true   # optional; harmless if the host has no iGPU

echo "==> [2/5] fetch the QEMU H.264 VNC series (shallow)"
sudo mkdir -p "$SRC" && sudo chown "$(id -u):$(id -g)" "$SRC"
cd "$SRC"
[ -d .git ] || git init -q
git fetch --depth 1 https://github.com/patchew-project/qemu "tags/patchew/$SERIES"
git checkout -q FETCH_HEAD

# Ubuntu 22.04 (jammy) ships GStreamer 1.20.3; the series pins >=1.22.0 conservatively. It builds and
# runs fine on 1.20, so relax the floor. Remove this line on a host that already has GStreamer >=1.22.
sed -i "s/>=1.22.0/>=1.20.0/g" meson.build

# The prototype H.264 encoder (ui/vnc-enc-h264.c) asserts a fixed resolution and ABORTS QEMU on any
# desktop resize (browser-fit resize, or a guest mode-set during boot). Nothing else in the file uses
# client_width/client_height, and the code just below already rebuilds the encoder for a new size and
# flags a keyframe, so dropping the two asserts lets resizing work instead of crashing.
sed -i '/g_assert(width == vs->client_width);/d; /g_assert(height == vs->client_height);/d' ui/vnc-enc-h264.c

# A second fixed-resolution assumption lives in vnc_h264_encoder_init(): it asserts vs->h264 == NULL,
# i.e. that it is only ever called once. But a guest that changes display mode (e.g. Windows switching
# resolution when it goes full screen) makes the VNC client re-negotiate encodings, which calls init
# again while the encoder is still allocated -> the assert ABORTS QEMU and power-kills the guest. The
# resize is already handled elsewhere (create_encoder_context rebuilds the pipeline for the new size
# every frame), so init need only be idempotent: if already initialised, keep the encoder and return
# success instead of asserting (re-allocating would also leak the first encoder).
sed -i 's/.*h264 == NULL.*/    if (vs->h264 != NULL) {\n        return true;\n    }/' ui/vnc-enc-h264.c

echo "==> [3/5] configure (x86_64 only, GStreamer + crypto + KVM on)"
# --enable-gcrypt is required: VNC password auth uses DES, which needs a crypto backend (libgcrypt).
./configure --prefix="$PREFIX" --target-list=x86_64-softmmu --enable-gstreamer --enable-gcrypt --enable-kvm --enable-slirp

echo "==> [4/5] build (this is the long part)"
ninja -C build

echo "==> [5/5] install to $PREFIX"
sudo ninja -C build install

echo
echo "Built: $PREFIX/bin/qemu-system-x86_64"
echo -n "H.264 VNC support: "
if "$PREFIX/bin/qemu-system-x86_64" -vnc help | grep -qi h264; then
  echo "AVAILABLE"
  "$PREFIX/bin/qemu-system-x86_64" -vnc help | grep -i h264
else
  echo "NOT FOUND -- GStreamer was probably not picked up at configure time (re-check the gst dev packages)."
  exit 1
fi

cat <<NEXT

Next, point Yado One at this QEMU and switch the encoding on (TEST instance recommended first):

  # in the vmos service environment (systemd drop-in) or your run script:
  VMOS_QEMU=$PREFIX/bin/qemu-system-x86_64
  VMOS_VNC_H264=1
  # optional, to force a specific encoder:
  #   VMOS_VNC_H264_ENCODERS=x264enc      # software
  #   VMOS_VNC_H264_ENCODERS=vah264enc    # VA-API (newer), or vaapih264enc (older)

Then restart Yado One and open a machine. The machine's qemu.log will show ",h264=on" on the
-vnc line. NOTE: the browser must also run an H.264-aware noVNC, or a capable QEMU just falls
back to the normal encodings -- that client update is the other half.
NEXT
