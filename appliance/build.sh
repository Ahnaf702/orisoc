#!/bin/bash
# Builds the OriSOC appliance as an OVA, from this checkout, on an Ubuntu or Debian computer.
#
#   sudo appliance/build.sh [WORK_DIR]          # default /var/tmp/orisoc-appliance
#
# Needs root, about 40 GB of free space, and the internet. It takes 30 minutes with KVM, and some
# hours without it. Steps:
#   1. Download the Ubuntu 24.04 cloud image and check its checksum.
#   2. Install Docker, the installer and the appliance scripts into it, with chroot.
#   3. Build the OriSOC images, and put them into the image with the database images.
#   4. Start the image once in QEMU: it installs OriSOC with the normal installer, removes every
#      password, key, certificate and record of the build, and switches off.
#   5. Convert the disk to a stream-optimized VMDK, and pack it with the OVF and a manifest.
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${1:-/var/tmp/orisoc-appliance}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$SRC/backend/pyproject.toml")
IMAGE_URL=https://cloud-images.ubuntu.com/noble/current
R=$WORK/root
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
mkdir -p "$WORK" "$R"; cd "$WORK"

echo "== 1. Ubuntu cloud image"
apt-get install -y -q qemu-utils qemu-system-x86 cloud-guest-utils fdisk zstd rsync docker.io docker-compose-v2 >/dev/null
curl -fsSO "$IMAGE_URL/SHA256SUMS"
[ -e noble.img ] || curl -fso noble.img "$IMAGE_URL/noble-server-cloudimg-amd64.img"
grep " \*noble-server-cloudimg-amd64.img$" SHA256SUMS | sed 's/\*noble-server-cloudimg-amd64.img/noble.img/' | sha256sum -c -
qemu-img convert -O raw noble.img disk.raw
qemu-img resize -f raw disk.raw 120G
growpart disk.raw 1

attach() {   # partition number -> loop device
    local start size
    read -r start size < <(sfdisk -d disk.raw | awk -v p="disk.raw$1 " 'index($0,p)==1 {
        for (i=1;i<=NF;i++) { if ($i=="start=") s=$(i+1); if ($i=="size=") z=$(i+1) }
        gsub(",","",s); gsub(",","",z); print s, z }')
    losetup -f --show -o $((start * 512)) --sizelimit $((size * 512)) disk.raw
}
ROOT=$(attach 1); BOOT=$(attach 16)
cleanup() {
    for d in run sys proc dev/pts dev boot ""; do umount "$R/$d" 2>/dev/null || true; done
    losetup -d "$ROOT" "$BOOT" 2>/dev/null || true
}
trap cleanup EXIT
e2fsck -fy "$ROOT" >/dev/null || true
resize2fs "$ROOT" >/dev/null
mount "$ROOT" "$R"; mount "$BOOT" "$R/boot"
for d in dev dev/pts proc sys run; do mount --bind "/$d" "$R/$d"; done

echo "== 2. Packages, installer and appliance scripts"
mv "$R/etc/resolv.conf" "$R/etc/resolv.conf.orig"; cp -L /etc/resolv.conf "$R/etc/resolv.conf"
printf '#!/bin/sh\nexit 101\n' > "$R/usr/sbin/policy-rc.d"; chmod +x "$R/usr/sbin/policy-rc.d"
in_root() { chroot "$R" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root DEBIAN_FRONTEND=noninteractive "$@"; }
in_root apt-get update -q
in_root apt-get -y -q dist-upgrade
in_root apt-get install -y -q --no-install-recommends docker.io docker-compose-v2 docker-buildx \
    python3-venv python3-pip git open-vm-tools ca-certificates curl gnupg openssl rsyslog ufw jq unzip zip chrony
in_root apt-get -y -q autoremove --purge
rsync -a --delete --exclude .venv --exclude .env --exclude node_modules --exclude __pycache__ \
    --exclude 'ansible/inventory/group_vars/local.yml' --exclude frontend/dist "$SRC/" "$R/opt/orisoc-source/"
printf 'orisoc_domain: orisoc.localdomain\norisoc_admin_email: ""\n' \
    > "$R/opt/orisoc-source/ansible/inventory/group_vars/local.yml"
in_root sh -c 'cd /opt/orisoc-source/ansible && python3 -m venv .venv && .venv/bin/pip install -q "ansible-core>=2.17,<3"'
cp -a "$SRC/appliance/rootfs/." "$R/"
chmod 600 "$R/etc/netplan/01-orisoc.yaml"; rm -f "$R/etc/netplan/50-cloud-init.yaml"
touch "$R/etc/cloud/cloud-init.disabled"
in_root sh -c 'echo orisoc > /etc/hostname
    useradd -m -s /bin/bash -G sudo,adm socadmin && passwd -l socadmin
    systemctl enable orisoc-appliance-build.service orisoc-appliance-banner.service docker.service
    systemctl mask fwupd-refresh.timer
    ln -sf /usr/share/zoneinfo/Etc/UTC /etc/localtime
    for k in $(ls /boot/vmlinuz-* | sort -V | head -n -1 | sed "s#/boot/vmlinuz-##"); do
        apt-get purge -y -q linux-image-$k linux-modules-$k || true; done'
kernel=$(ls "$R"/boot/vmlinuz-* | sort -V | tail -1 | sed 's#.*/vmlinuz-##')
sed -i -E "s/vmlinuz-[0-9][^ ]*-generic/vmlinuz-$kernel/; s/initrd.img-[0-9][^ ]*-generic/initrd.img-$kernel/" \
    "$R/boot/grub/grub.cfg"
rm -f "$R/usr/sbin/policy-rc.d" "$R/etc/resolv.conf"; mv "$R/etc/resolv.conf.orig" "$R/etc/resolv.conf"

echo "== 3. Images"
release=$(python3 "$SRC/ansible/roles/aisoc/files/pack.py" "$SRC" | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')
(cd "$SRC" && [ -e .env ] || "$SRC/scripts/init-env.sh")
(cd "$SRC" && ORISOC_VERSION=$release docker compose build && docker compose pull -q clickhouse postgres)
docker pull -q prom/prometheus:v3.17.0 && docker pull -q grafana/grafana:13.4.1
mkdir -p "$R/var/lib/orisoc-appliance"
docker save "orisoc-backend:$release" "orisoc-frontend:$release" clickhouse/clickhouse-server:26.8 \
    postgres:18-alpine prom/prometheus:v3.17.0 grafana/grafana:13.4.1 \
    | zstd -T0 -6 -q -o "$R/var/lib/orisoc-appliance/images.tar.zst"
cleanup; trap - EXIT

echo "== 4. Install inside the image, then seal it"
accel=tcg; [ -w /dev/kvm ] && accel=kvm
qemu-system-x86_64 -machine q35,accel=$accel -cpu max -smp 2 -m 6144 -nographic -no-reboot \
    -drive file=disk.raw,format=raw,if=virtio,discard=unmap -serial file:build.log -monitor none \
    -netdev user,id=n0 -device virtio-net-pci,netdev=n0
grep -q ORISOC-BUILD-DONE build.log || { echo "The build in the machine failed. See $WORK/build.log."; exit 1; }

echo "== 5. OVA"
name=orisoc-$VERSION
qemu-img convert -O vmdk -o subformat=streamOptimized,adapter_type=lsilogic,compat6 disk.raw "$name-disk1.vmdk"
populated=$(( $(du -B1 disk.raw | cut -f1) ))
sed -e "s/@DISK_FILE@/$name-disk1.vmdk/" -e "s/@DISK_FILE_SIZE@/$(stat -c %s "$name-disk1.vmdk")/" \
    -e "s/@DISK_CAPACITY_GB@/120/" -e "s/@DISK_POPULATED@/$populated/" \
    -e "s/@VERSION@/$VERSION/g" -e "s/@FULL_VERSION@/$VERSION ($release, $(date -u +%F))/" \
    "$SRC/appliance/orisoc.ovf.in" > "$name.ovf"
{ for f in "$name.ovf" "$name-disk1.vmdk"; do echo "SHA256($f)= $(sha256sum "$f" | cut -d' ' -f1)"; done; } > "$name.mf"
tar --format=ustar -cf "$name.ova" "$name.ovf" "$name.mf" "$name-disk1.vmdk"
sha256sum "$name.ova" > "$name.ova.sha256"
echo "Done: $WORK/$name.ova"
