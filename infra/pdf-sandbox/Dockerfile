# Tier-1 Jailed PDF Sanitizer Worker Container (`ADR-0004` §4.2 #5, `ADR-0005`, `SEC-P3-03`)
# Runtime confinement enforced by orchestrator/compose:
#   --network=none --read-only --cap-drop=ALL --security-opt no-new-privileges:true
#   --security-opt seccomp=infra/seccomp/pdf-worker.json --memory=256m --cpus=0.5 --user 65534:65534
#   30s hard kill timeout + 1-job BYOR concurrency semaphore.
#
# Staging / Production immutable digest pinning (R3.6):
#   Resolve the exact multi-arch manifest digest before build:
#     docker buildx imagetools inspect rust:1.100.1-alpine
#   Then pass:
#     --build-arg RUST_IMAGE=rust:1.100.1-alpine@sha256:<RESOLVED_MANIFEST_DIGEST>

ARG RUST_IMAGE=rust:1.100.1-alpine

FROM ${RUST_IMAGE} AS builder
ENV SQLX_OFFLINE=true
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY services ./services
COPY migrations ./migrations
COPY tests ./tests
RUN HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')" \
    && cargo build --release --locked --target "${HOST_TRIPLE}" \
       --config "target.${HOST_TRIPLE}.rustflags=[\"-C\",\"target-feature=+crt-static\"]" \
       -p pdf-sanitizer-worker \
    && mkdir -p /out \
    && cp "/src/target/${HOST_TRIPLE}/release/pdf-sanitizer-worker" /out/pdf-sanitizer-worker
RUN mkdir -p /rootfs/tmp && chmod 1777 /rootfs/tmp

FROM scratch
COPY --from=builder /rootfs /
COPY --from=builder /out/pdf-sanitizer-worker /pdf-sanitizer-worker
USER 65534:65534
ENTRYPOINT ["/pdf-sanitizer-worker"]
