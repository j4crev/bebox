# The official bebox base image: the `bebox` binary and nothing else.
# Projects add any Tier 3 worker runtimes they need (or generate a tailored
# Dockerfile with `bebox build --target image`).
#
#   FROM ghcr.io/j4crev/bebox:latest
#   USER root
#   COPY . /app
#   USER bebox
#
# The base images are pinned by digest, which Dependabot keeps current.
FROM rust:1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS build
WORKDIR /src
COPY . .
RUN cargo build --profile dist --locked -p bebox --bin bebox

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --create-home bebox \
    && install -d -o root -g root -m 755 /app \
    && install -d -o bebox -g bebox -m 750 /data
COPY --from=build /src/target/dist/bebox /usr/local/bin/bebox
WORKDIR /app
VOLUME ["/data"]
USER bebox
ENV BEBOX_CONTAINER=1
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["bebox", "healthcheck"]
ENTRYPOINT ["bebox"]
CMD ["serve"]
