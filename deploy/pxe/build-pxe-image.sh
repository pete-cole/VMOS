#!/bin/bash
# UNTESTED in the environment this project was written in (no network/root/hypervisor there). Treat as a starting point and
# expect to iterate once on real hardware. Builds a Debian live image that PXE clients download straight into RAM ('toram').
# Run as root on a Debian/Ubuntu build host:  ./build-pxe-image.sh ./pxe-out
set -euo pipefail
OUT=${1:-./pxe-out}; SUITE=${SUITE:-bookworm}; ROOT=$(mktemp -d); SRC=$(cd "$(dirname "$0")/../.." && pwd)
apt-get install -y -qq debootstrap squashfs-tools
debootstrap --variant=minbase --include=linux-image-amd64,live-boot,systemd-sysv,qemu-system-x86,qemu-utils,python3,python3-venv,python3-dev,build-essential,nftables,dnsmasq-base,conntrack,iproute2,e2fsprogs,ca-certificates,openssl,dhcpcd-base \
  "$SUITE" "$ROOT" http://deb.debian.org/debian
mkdir -p "$ROOT/opt/vmos" "$ROOT/etc/vmos" "$ROOT/mnt/vmos-vault"
cp -r "$SRC/vmos" "$SRC/deploy" "$SRC/agent" "$SRC/requirements.txt" "$ROOT/opt/vmos/"
sed 's#^VMOS_VAULT=.*#VMOS_VAULT=/mnt/vmos-vault/vault#; s#^VMOS_BACKUP=.*#VMOS_BACKUP=/mnt/vmos-vault/backups#' "$SRC/deploy/vmos.env" > "$ROOT/etc/vmos/vmos.env"
cp "$SRC/deploy/vmos.service" "$SRC/deploy/vmos-fw.service" "$SRC/deploy/vmos-fw.path" "$SRC/deploy/vmos-dns.service" "$ROOT/etc/systemd/system/"
mkdir -p "$ROOT/etc/tmpfiles.d"; cp "$SRC/deploy/vmos-fw.tmpfiles" "$ROOT/etc/tmpfiles.d/vmos-fw.conf"
# the encrypted vault lives on a local disk or USB stick labelled VMOS_VAULT; the OS image itself holds no secrets
echo 'LABEL=VMOS_VAULT /mnt/vmos-vault ext4 defaults,nofail,x-systemd.device-timeout=30 0 2' >> "$ROOT/etc/fstab"
chroot "$ROOT" bash -euxc '
  useradd --system --home /mnt/vmos-vault --shell /usr/sbin/nologin vmos; usermod -aG kvm vmos || true
  python3 -m venv /opt/vmos/venv && /opt/vmos/venv/bin/pip install -q -r /opt/vmos/requirements.txt
  echo /opt/vmos > $(/opt/vmos/venv/bin/python -c "import site; print(site.getsitepackages()[0])")/vmos-app.pth
  systemctl enable vmos-fw.path vmos-fw vmos systemd-networkd
  printf "[Match]\nName=en*\n[Network]\nDHCP=yes\n" > /etc/systemd/network/20-wan.network
  apt-get clean'
mkdir -p "$OUT"
mksquashfs "$ROOT" "$OUT/filesystem.squashfs" -comp zstd -noappend
cp "$ROOT"/boot/vmlinuz-* "$OUT/vmlinuz"; cp "$ROOT"/boot/initrd.img-* "$OUT/initrd.img"
cp "$SRC/deploy/pxe/boot.ipxe" "$SRC/deploy/pxe/dnsmasq-pxe.conf" "$OUT/"
rm -rf "$ROOT"
echo "Done. Serve $OUT over HTTP and follow README section 'PXE boot'."
