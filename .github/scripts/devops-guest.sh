#!/usr/bin/env bash
# Build a disk for an isolated Linux guest before disconnecting acceptance.
# Only the kernel, drivers and the fixed tools go into this common image.
set -euo pipefail
umask 077

prepare_kernel() {
  local out=$1 k dir m file
  k="$(uname -r)"
  dir="$out/bootstrap"
  test -c /dev/kvm
  test -r "/boot/vmlinuz-$k"
  mkdir -p "$dir"/{bin,dev,proc,sys,root}
  install -m 600 "/boot/vmlinuz-$k" "$out/kernel"
  cp /bin/busybox "$dir/bin/busybox"
  ln -s busybox "$dir/bin/sh"
  : > "$dir/load"
  # Resolve dependencies against the running guest-compatible kernel.
  for m in virtio_pci virtio_blk virtio_net ext4 overlay veth bridge br_netfilter nf_conntrack nf_nat ip_tables iptable_filter iptable_nat nf_tables nft_compat xt_conntrack xt_addrtype tun unix_diag tcp_diag; do
    modprobe --show-depends "$m" 2>/dev/null || true
  done | awk '$1=="insmod" && !seen[$2]++{print $2}' > "$dir/drivers"
  while read -r file; do
    m="$(basename "$file" | cut -d. -f1).ko"
    case "$file" in
      *.zst) zstd -dc "$file" > "$dir/$m" ;;
      *.xz) xz -dc "$file" > "$dir/$m" ;;
      *.gz) gzip -dc "$file" > "$dir/$m" ;;
      *) cp "$file" "$dir/$m" ;;
    esac
    echo "/bin/busybox insmod /$m" >> "$dir/load"
  done < "$dir/drivers"
  cat > "$dir/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sys /sys
. /load
for i in $(/bin/busybox seq 1 30); do
  [ -b /dev/vda ] && break
  /bin/busybox sleep 1
done
/bin/busybox mount -t ext4 -o rw,noatime /dev/vda /root || exec /bin/busybox poweroff -f
/bin/busybox umount /sys
/bin/busybox umount /proc
/bin/busybox umount /dev
exec /bin/busybox switch_root /root /init
INIT
  chmod 700 "$dir/init"
  (cd "$dir"; find . -print0 | cpio --quiet -o -0 --format=newc | gzip -1 > "$out/initrd")
}

base_disk() {
  local root="$1/tree"
  mkdir -p "$root"/{dev,proc,sys,bin,sbin,etc,run,tmp,root,data,var/lib,var/run,usr/bin}
  cp /bin/busybox "$root/bin/busybox"
  ln -s busybox "$root/bin/sh"
  cat > "$root/init" <<'INIT'
#!/bin/sh
set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm /sys/fs/cgroup
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm
mount -t cgroup2 none /sys/fs/cgroup
mount -t tmpfs tmpfs /run
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
echo "booted $(cat /proc/sys/kernel/random/boot_id)"
INIT
  chmod 700 "$root/init"
}
disk_image() {
  truncate -s 28G "$1/image.raw"
  mkfs.ext4 -F -q -E lazy_itable_init=1,lazy_journal_init=1 -d "$1/tree" "$1/image.raw"
}
if [[ "$1" == probe ]]; then
  out="$2"
  prepare_kernel "$out"
  base_disk "$out"
  echo 'echo GUEST_READY; poweroff -f' >> "$out/tree/init"
  disk_image "$out"
  timeout 70s qemu-system-x86_64 -enable-kvm -cpu host -m 9G -smp 4 -nodefaults -no-reboot -display none -serial stdio \
    -kernel "$out/kernel" -initrd "$out/initrd" -append 'console=ttyS0 quiet net.ifnames=0 panic=1' \
    -drive "file=$out/image.raw,format=raw,if=virtio,snapshot=on" -nic user,model=virtio-net-pci,ipv6=off |tee "$out/serial"
  grep -q GUEST_READY "$out/serial"
fi
