# Pinned by digest (bump deliberately: docker buildx imagetools inspect <tag>).
FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
WORKDIR /src
COPY . .
COPY --from=web /web/dist web/dist
RUN cargo build --release --locked

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /data relayscout \
 && mkdir /data && chown relayscout /data
COPY --from=build /src/target/release/relayscout /usr/local/bin/relayscout
USER relayscout
WORKDIR /data
ENV RELAYSCOUT_DATA_DIR=/data \
    RELAYSCOUT_BIND=0.0.0.0:8787
EXPOSE 8787
VOLUME /data
ENTRYPOINT ["relayscout"]
CMD ["run"]
