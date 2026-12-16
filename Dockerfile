FROM rust:1.100-slim-bookworm AS build

WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake perl \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src/main.rs src/main.rs
RUN cargo fetch --locked
COPY src/ src/
RUN cargo build --locked --release

FROM debian:12-slim AS runtime

LABEL com.azure.containerizationassist.createdby="containerization-assist"
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssh-client openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --no-create-home --uid 10001 appuser
COPY --from=build /app/target/release/pqc-discovery /usr/local/bin/pqc-discovery
USER appuser
ENTRYPOINT ["pqc-discovery"]
