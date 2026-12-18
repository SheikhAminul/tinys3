# fillstore container image: a storage node by default, or a gateway with
#   docker run ... fillstore gateway --config /etc/fillstore/gateway.toml
# Build: docker build -t fillstore .
FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && strip target/release/fillstore

# distroless/cc has the C library the binary links to, and nothing else: no shell, no package manager.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /src/target/release/fillstore /usr/local/bin/fillstore
# Runs as uid 65532. Mount the config (mode 0600, owned by 65532) at /etc/fillstore and the data folder at
# /data, and set data_dir = "/data" in the config.
VOLUME ["/data"]
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/fillstore"]
CMD ["serve", "--config", "/etc/fillstore/fillstore.toml"]
