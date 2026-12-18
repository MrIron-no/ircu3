# syntax=docker/dockerfile:1
# kTLS handover spike. Build context: spikes/ktls-handover (see `just spike`).
# Needs the host kernel's `tls` module (`sudo modprobe tls` on the Docker host).

FROM rust:1-trixie AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && cp target/release/ktls-handover /usr/local/bin/ktls-handover

FROM debian:trixie-slim AS runtime
COPY --from=builder /usr/local/bin/ktls-handover /usr/local/bin/ktls-handover
ENTRYPOINT ["/usr/local/bin/ktls-handover"]
CMD ["run"]
