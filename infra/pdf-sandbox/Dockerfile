# Tier-1 Jailed PDF Sanitizer Worker Container (`ADR-0004` §4.2 #5, `ADR-0005`, `SEC-P3-03`)
# Runtime confinement enforced by orchestrator/compose:
#   --network=none --read-only --cap-drop=ALL --security-opt no-new-privileges:true
#   --security-opt seccomp=infra/seccomp/pdf-worker.json --memory=256m --cpus=0.5 --user 65534:65534
#   30s hard kill timeout + 1-job BYOR concurrency semaphore.

FROM rust:1.85-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY services ./services
COPY tests ./tests
RUN RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked -p pdf-sanitizer-worker

FROM scratch
COPY --from=builder /src/target/release/pdf-sanitizer-worker /pdf-sanitizer-worker
USER 65534:65534
ENTRYPOINT ["/pdf-sanitizer-worker"]
