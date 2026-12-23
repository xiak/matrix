# Test-only storage host. Build this directory as the sole context.
FROM chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef AS weed
FROM nginx:1.30.6-alpine@sha256:0e52bd054126cdc040b1276c0af347aeb02a41b9cfe305d6094767ac30e97949 AS guest
RUN apk add --no-scripts --no-cache linux-virt=6.18.70-r0 kmod su-exec
COPY --from=weed /usr/bin/weed /guest/weed
COPY --chmod=0555 init /guest/init
RUN set -eu; mkdir -p /guest/bin /guest/dev /guest/lib /guest/proc /guest/sys /guest/tmp /guest/data; \
    cp /bin/busybox /guest/bin/; ln -s busybox /guest/bin/sh; cp /sbin/su-exec /guest/bin/; \
    cp -L /lib/ld-musl-x86_64.so.1 /guest/lib/; ln -s ld-musl-x86_64.so.1 /guest/lib/libc.musl-x86_64.so.1; \
    version=$(ls /lib/modules); depmod -a "$version"; \
    for m in virtio_blk virtio_net ext4; do modprobe -S "$version" -D "$m"; done | \
    awk '$1 == "insmod" && !loaded[$2]++ {print $2}' | while read -r path; do \
      name=$(basename "$path" .gz); gzip -dc "$path" >"/guest/$name"; echo "/$name" >> /guest/modules; done; \
    cd /guest; find . | cpio -o -H newc | gzip -1 > /initrd.gz

FROM nginx:1.30.6-alpine@sha256:0e52bd054126cdc040b1276c0af347aeb02a41b9cfe305d6094767ac30e97949
RUN apk add --no-cache qemu-system-x86_64=11.0.5-r0 e2fsprogs && mkdir /data && chown 1000:1000 /data
COPY --from=guest /boot/vmlinuz-virt /initrd.gz /
COPY --chmod=0555 boot /boot-vm
USER 1000:1000
ENTRYPOINT ["/boot-vm"]
