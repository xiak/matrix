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

# Build the isolated acceptance guest from the verified release. Each VM
# receives exactly one read-only seed. Only disposable copy-on-write pages
# contain its Docker store, journal, private working files and build outputs.
guest_image() {
  local out=$1 runtime=$2 release=$3 tree="$1/tree"
  prepare_kernel "$out"
  base_disk "$out"
  # No external route. Only the isolated namespace's host gateway is needed.
  sed -i '/^ip route add default/d' "$tree/init"
  cp "$runtime"/docker/{docker,dockerd,containerd,containerd-shim-runc-v2,runc,docker-proxy} "$tree/usr/bin/"
  cp "$runtime/runsc" "$tree/usr/bin/runsc"
  cp "$release/bin/matrix-devops-runner" "$tree/usr/bin/runner"
  cp "$release/images/go-1.26-offline-v1.tar" "$tree/toolchain.tar"
  echo 'root:x:0:0:root:/root:/bin/sh' > "$tree/etc/passwd"
  echo 'root:x:0:' > "$tree/etc/group"
  echo '127.0.0.1 localhost' > "$tree/etc/hosts"
  touch "$tree/etc/resolv.conf"
  echo '{"features":{"containerd-snapshotter":false},"runtimes":{"runsc":{"path":"/usr/bin/runsc"}}}' > "$tree/etc/engine.json"
  cat >> "$tree/init" <<'INIT'
export PATH=/usr/bin:/bin:/sbin
export HOME=/root
hostname mx-build
export MATRIX_DEVOPS_RUNNER_MACHINE_ID="$(cat /sys/class/dmi/id/product_uuid | tr A-Z a-z)"
echo "instance $MATRIX_DEVOPS_RUNNER_MACHINE_ID"
umask 077
mkdir -p /data/slot /run/credentials
tar xf /dev/vdb -C /run/credentials
cd /run/credentials
chmod 400 ./*
chmod 500 .
export CREDENTIALS_DIRECTORY=/run/credentials
export MATRIX_DEVOPS_RUNNER_CLIENT_IDENTITY="$(cat identity)"
export MATRIX_DEVOPS_RUNNER_NAMESPACE="$(cat namespace)"
export MATRIX_DEVOPS_RUNNER_STORAGE_ROOT=/data/slot MATRIX_DEVOPS_RUNNER_JOURNAL_ROOT=/data/slot/journal MATRIX_DEVOPS_RUNNER_WORKSPACE_ROOT=/data/slot/workspace
export MATRIX_DEVOPS_RUNNER_DOCKER_SOCKET=/run/guest.sock MATRIX_DEVOPS_RUNNER_LISTEN_ADDRESS=127.0.0.1:18081
export MATRIX_DEVOPS_RUNNER_GATEWAY_ORIGIN=https://10.0.2.2:8444 MATRIX_DEVOPS_RUNNER_GATEWAY_SERVER_NAME=devops-executor-gateway
export MATRIX_DEVOPS_RUNNER_POOL_ORIGIN=https://10.0.2.2:18448
export DOCKER_HOST=unix:///run/guest.sock
dockerd --config-file /etc/engine.json --host "$DOCKER_HOST" --bridge=none --iptables=false --ip6tables=false \
  --ip-masq=false --storage-driver overlay2 --exec-root /run/engine --pidfile /run/engine.pid >/run/daemon.log 2>&1 &
for tick in $(seq 1 40); do
  if docker info >/dev/null 2>&1; then break; fi
  if [ "$tick" = 40 ]; then tail -10 /run/daemon.log; poweroff -f; fi
  sleep 1
done
docker load -i /toolchain.tar >/dev/null
docker tag sha256:2e6f40580dfa8312d4aab4f49e5ab214d0daa5999ed51be6eb6fe1f246378e4f matrix.local/matrix-devops/go-1.26-offline-v1:07558d5472e9
echo engine-ready
# Emit only active read-only mount classes and public task IDs to the
# isolated acceptance console. Never send source, commands or credentials.
(
  while :; do
    running="$(docker ps -q --no-trunc | head -1)"
    class=idle
    run=none
    if [ -n "$running" ]; then
      mounts="$(docker inspect --format '{{if .State.Running}}{{range .Mounts}}{{if not .RW}}{{.Source}}{{end}}{{end}}{{end}}' "$running" 2>/dev/null || true)"
      case "$mounts" in
        /data/slot/workspace/*)
          class=workspace
          run="$(sed -n 's/.*"runId":"\(pipeline-run-[a-f0-9]*\)".*/\1/p' /data/slot/journal/*/assignment.json | head -1)" ;;
        /data/slot/builds/*) class=builds ;;
      esac
    fi
    echo "sample $(date +%s) $class $run"
    sleep 2
  done
) &
exec /usr/bin/runner
INIT
  disk_image "$out"
}

if [[ "$1" == probe ]]; then
  out="$2"
  guest_image "$out" "$3" "$4"
  mkdir -p "$out/seed"
  touch "$out"/seed/{namespace,identity}
  tar -C "$out/seed" -cf "$out/seed.raw" .
  timeout 115s qemu-system-x86_64 -enable-kvm -cpu host -m 9G -smp 4 -nodefaults -no-reboot -display none -serial stdio \
    -uuid 1afe1275-ee5d-4643-832f-a622d09eb4ea -kernel "$out/kernel" -initrd "$out/initrd" -append 'console=ttyS0 quiet net.ifnames=0 panic=1' \
    -drive "file=$out/image.raw,format=raw,if=virtio,snapshot=on" -drive "file=$out/seed.raw,format=raw,if=virtio,readonly=on" \
    -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
    -nic user,model=virtio-net-pci,ipv6=off |tee "$out/serial"
  grep -q GUEST_READY "$out/serial"
fi
