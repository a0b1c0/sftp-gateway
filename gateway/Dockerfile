FROM rust:1-slim-bookworm AS builder
WORKDIR /app
ENV CARGO_BUILD_JOBS=1
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config cmake g++ && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM scratch AS export
COPY --from=builder /app/target/release/sftp-gateway /sftp-gateway

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/sftp-gateway /usr/local/bin/sftp-gateway
COPY config.example.toml /app/config.example.toml
EXPOSE 2222 21 8443 50000-50009
ENTRYPOINT ["/usr/local/bin/sftp-gateway", "/app/config.toml"]
