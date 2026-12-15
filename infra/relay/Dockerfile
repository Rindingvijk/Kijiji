# Tier-1 Sovereign Community Relay + Embedded Blossom Container (ADR-0004 Option B, ADR-0005)
# Zero `lopdf` dependencies (SEC-P3-03), zero shell, zero curl/wget, static MUSL binary.
#
# Staging / Production immutable digest pinning (R3.6 <60s rollback):
#   Resolve the exact multi-arch manifest digest before build:
#     docker buildx imagetools inspect rust:1.100.1-alpine
#   Then pass:
#     --build-arg RUST_IMAGE=rust:1.100.1-alpine@sha256:<RESOLVED_MANIFEST_DIGEST>

ARG RUST_IMAGE=rust:1.100.1-alpine

FROM ${RUST_IMAGE} AS builder
ENV SQLX_OFFLINE=true
RUN apk add --no-cache musl-dev gcc
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY services ./services
COPY migrations ./migrations
COPY tests ./tests
RUN HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')" \
    && cargo build --release --locked --target "${HOST_TRIPLE}" \
       --config "target.${HOST_TRIPLE}.rustflags=[\"-C\",\"target-feature=+crt-static\"]" \
       -p relay-server \
    && mkdir -p /out \
    && cp "/src/target/${HOST_TRIPLE}/release/relay-server" /out/relay-server
RUN mkdir -p /rootfs/var/lib/pca /rootfs/tmp \
    && chmod 0755 /rootfs/var /rootfs/var/lib \
    && chown 65534:65534 /rootfs/var/lib/pca \
    && chmod 0750 /rootfs/var/lib/pca \
    && chmod 1777 /rootfs/tmp

FROM scratch
COPY --from=builder /rootfs /
COPY --from=builder /out/relay-server /relay-server
USER 65534:65534
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/relay-server", "--healthcheck"]
ENTRYPOINT ["/relay-server"]
