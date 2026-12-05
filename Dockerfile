# syntax=docker/dockerfile:1

# ---- Build ----
FROM rust:1-slim-trixie AS build
WORKDIR /src

# Dependencies first, in their own layer: rebuilding after a code change
# doesn't recompile them.
COPY Cargo.toml Cargo.lock ./
# `cargo clean -p share` forgets the placeholder whatever Cargo's directory
# layout, and `touch` makes sure the real sources are seen as newer.
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && cargo clean --release -p share \
    && rm -rf src

COPY src src
COPY migrations migrations
COPY templates templates
COPY static static
RUN touch src/main.rs && cargo build --release --locked

# ---- Run ----
FROM debian:trixie-slim
LABEL org.opencontainers.image.title="share" \
      org.opencontainers.image.description="Partage de fichiers auto-hébergé en Rust, avec chiffrement de bout en bout" \
      org.opencontainers.image.source="https://github.com/sebus066/share"
RUN useradd --system --uid 10001 --home /data share \
    && mkdir -p /data && chown share:share /data
COPY --from=build /src/target/release/share /usr/local/bin/share
USER share
ENV SHARE_DATA_DIR=/data SHARE_BIND=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=2s --retries=3 CMD ["share", "healthcheck"]
STOPSIGNAL SIGTERM
CMD ["share"]
