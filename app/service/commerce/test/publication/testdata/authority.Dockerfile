FROM quay.io/coreos/etcd:v3.5.21@sha256:a3ccd299377af4b9968d8cbaaf9722fe354297f11908f74a846075e1e5f4ee89 AS directory
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS agent
RUN pip install --no-cache-dir --disable-pip-version-check 'patroni[etcd3,psycopg2-binary]==5.0.0' \
    click==8.5.1 dnspython==2.9.2 prettytable==3.19.0 psutil==7.2.2 \
    psycopg2-binary==2.9.13 python-dateutil==4.0.0 python-etcd==0.4.5 \
    PyYAML==6.0.5 tzdata==2026.6 urllib3==2.8.1 wcwidth==0.9.6 ydiff==1.4.2

FROM postgres:16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa
COPY --from=agent /usr/local/ /usr/local/
COPY --from=directory /usr/local/bin/etcd /usr/local/bin/etcd
RUN ldconfig && patroni --version
USER postgres
ENTRYPOINT ["patroni", "/run/authority/config.json"]
