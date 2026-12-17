# Disposable Docker Desktop fixture built from two offline Linux binaries.
FROM busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
COPY --chmod=0555 matrix-business-audit /matrix-business-audit
COPY --chmod=0555 matrix-product-endpoint /matrix-product-endpoint
COPY --chmod=0555 serve.sh /serve
USER 65532:65532
ENTRYPOINT ["/serve"]
