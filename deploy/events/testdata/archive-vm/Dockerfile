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

FROM nginx:1.30.6-alpine@sha256:0e52bd054126cdc040b1276c0af347aeb02a41b9cfe305d6094767ac30e97949 AS host
RUN apk add --no-cache qemu-system-x86_64=11.0.5-r0 e2fsprogs && mkdir /data && chown 1000:1000 /data
COPY --from=guest /boot/vmlinuz-virt /initrd.gz /
COPY --chmod=0555 boot /boot-vm
USER 1000:1000
ENTRYPOINT ["/boot-vm"]

FROM quay.io/coreos/etcd:v3.5.21@sha256:a3ccd299377af4b9968d8cbaaf9722fe354297f11908f74a846075e1e5f4ee89 AS directory
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS agent
RUN pip install --no-cache-dir --disable-pip-version-check 'patroni[etcd3,psycopg2-binary]==5.0.0' \
    click==8.5.1 dnspython==2.9.2 prettytable==3.19.0 psutil==7.2.2 \
    psycopg2-binary==2.9.13 python-dateutil==4.0.0 python-etcd==0.4.5 \
    PyYAML==6.0.5 tzdata==2026.6 urllib3==2.8.1 wcwidth==0.9.6 ydiff==1.4.2

FROM postgres:18@sha256:3a82e1f56c8f0f5616a11103ac3d47e632c3938698946a7ad26da0df1334744a AS database
COPY --from=agent /usr/local/ /usr/local/
COPY --from=directory /usr/local/bin/etcd /usr/local/bin/etcd
RUN ldconfig && patroni --version && postgres --version && etcd --version

# A read-only OS disk keeps PostgreSQL out of the storage initramfs.
FROM host AS appliance
USER root
COPY --from=database / /system
RUN echo "127.0.0.1 localhost" >/system/etc/hosts && mkdir -p /system/state /system/run/postgresql /system/cluster && \
    truncate -s 1G /system.img && mkfs.ext4 -q -d /system /system.img

FROM host AS authority
COPY --from=appliance /system.img /
COPY --chmod=0555 authority /start-authority

FROM host AS storage
