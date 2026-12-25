# syntax=docker/dockerfile:1
# Multi-stage server image: ircd and ircu3-gateway (the entrypoint runs the one
# whose config file is mounted). Dependencies are cached with cargo-chef so that
# a source-only change rebuilds just the workspace crates.

FROM rust:1-trixie AS chef
RUN cargo install cargo-chef --locked
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
# Extra features of the ircd and ircu3-gateway crates (e.g. test-control).
ARG CARGO_FEATURES=""
# Feature of ircu3-core to enable (e.g. mutation-arrival-order for the mutation check).
ARG CORE_FEATURES=""
COPY --from=planner /src/recipe.json recipe.json
# Empty build args must not produce `--features ""` or a dangling comma, so the
# feature list is assembled with shell conditionals.
RUN set -eu; \
    features="${CARGO_FEATURES}"; \
    if [ -n "${CORE_FEATURES}" ]; then \
        features="${features:+${features},}ircu3-core/${CORE_FEATURES}"; \
    fi; \
    if [ -n "${features}" ]; then \
        cargo chef cook --release -p ircd -p ircu3-gateway --features "${features}" --recipe-path recipe.json; \
    else \
        cargo chef cook --release -p ircd -p ircu3-gateway --recipe-path recipe.json; \
    fi
# The test networks' fake policy service (crates/harness/src/bin/policyd.rs), the SASL backend of every node the
# harness renders.
RUN cargo chef cook --release -p ircu3-harness --bin policyd --recipe-path recipe.json
# The version id the binaries report (the ircu3-version crate reads it at build time). `.dockerignore` keeps `.git`
# out of the context, so the crate cannot ask git here: `docker/version-id.sh` prints the work tree's id for
# `--build-arg IRCU3_VERSION`. Left empty, the binaries report `ircu3-unknown`. Declared after the dependency builds
# so a new revision does not invalidate their cache.
ARG IRCU3_VERSION=""
COPY . .
# Two builds of each program from the same code: `ircd` and `ircu3-gateway`, and `ircd-next` and
# `ircu3-gateway-next` with another build id (`IRCU3_BUILD_ID`, which only the ircu3-host crate reads, so the second
# build recompiles just that crate and the two binaries). The test configs point `[upgrade] binary` at the other one,
# so every hot reload in the Docker upgrade scenarios switches binaries and `GET /upgrade/status` shows the build
# change.
RUN set -eu; \
    features="${CARGO_FEATURES}"; \
    if [ -n "${CORE_FEATURES}" ]; then \
        features="${features:+${features},}ircu3-core/${CORE_FEATURES}"; \
    fi; \
    build() { \
        if [ -n "${features}" ]; then \
            cargo build --release -p ircd -p ircu3-gateway --features "${features}"; \
        else \
            cargo build --release -p ircd -p ircu3-gateway; \
        fi; \
    }; \
    version=$(sed -n 's/^version = "\(.*\)"$/\1/p' crates/ircd/Cargo.toml | head -n 1); \
    mkdir -p /out; \
    build; \
    cp target/release/ircd /out/ircd; \
    cp target/release/ircu3-gateway /out/ircu3-gateway; \
    export IRCU3_BUILD_ID="ircd ${version} (ircd-next)"; \
    build; \
    cp target/release/ircd /out/ircd-next; \
    cp target/release/ircu3-gateway /out/ircu3-gateway-next
RUN cargo build --release -p ircu3-harness --bin policyd && cp target/release/policyd /out/policyd

FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iptables ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*
# The ircu3 user exists for future privilege dropping; the container itself
# runs as root so that tests can drive tc/iptables via `docker exec`.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin ircu3 \
    && mkdir -p /etc/ircu3
COPY --from=builder /out/ircd /out/ircd-next /out/ircu3-gateway /out/ircu3-gateway-next /out/policyd /usr/local/bin/
# The entrypoint stays PID 1 (it does not exec the server): a hot reload replaces the server with a successor that
# outlives the first process; the entrypoint forwards SIGTERM to the pid in the pidfile, reaps, and exits with the
# last server process. It runs ircd with /etc/ircu3/node.toml, or ircu3-gateway with /etc/ircu3/gateway.toml.
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh
# 7000 mesh, 6697 TLS clients, 6667 plaintext clients (test configs only; a gateway listens on
# neither, but on the p10_listen port its gateway.toml names). 8080 is the admin
# API, exposed for the test harness, which publishes it on the host's loopback only. /state
# shows every user's host and every channel key: in production keep admin_listen on
# 127.0.0.1:8080 (or a private network), set admin_token, and do not publish this port.
EXPOSE 7000 8080 6697 6667
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
