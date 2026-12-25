FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --create-home licensecenter \
    && mkdir -p /data /app/web \
    && chown -R 10001:10001 /data /app
WORKDIR /app
COPY --from=builder /build/target/release/license-center-web /usr/local/bin/license-center-web
COPY --chown=10001:10001 web ./web
USER 10001:10001
ENV BIND_ADDRESS=0.0.0.0:8080
ENV LICENSE_CENTER_DB_PATH=/data/licenses.sqlite3
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/license-center-web"]
CMD ["serve"]
