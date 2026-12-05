# Build
FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY migrations migrations
COPY templates templates
COPY static static
RUN cargo build --release --locked

# Run
FROM debian:trixie-slim
RUN useradd --system --uid 10001 --home /data share \
    && mkdir -p /data && chown share /data
COPY --from=build /src/target/release/share /usr/local/bin/share
USER share
ENV SHARE_DATA_DIR=/data SHARE_BIND=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
CMD ["share"]
