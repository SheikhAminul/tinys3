# tinys3 container image: a storage node by default, or a gateway with
#   docker run ... tinys3 gateway --config /etc/tinys3/gateway.toml
# Build: docker build -t tinys3 .
FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && strip target/release/tinys3

# distroless/cc has the C library the binary links to, and nothing else: no shell, no package manager.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /src/target/release/tinys3 /usr/local/bin/tinys3
# Runs as uid 65532. Mount the config (mode 0600, owned by 65532) at /etc/tinys3 and the data folder at
# /data, and set data_dir = "/data" in the config.
VOLUME ["/data"]
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/tinys3"]
CMD ["serve", "--config", "/etc/tinys3/tinys3.toml"]
