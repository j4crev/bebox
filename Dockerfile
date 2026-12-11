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
FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY . .
RUN cargo build --profile dist --locked -p bebox --bin bebox

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --create-home bebox \
    && install -d -o root -g root -m 755 /app \
    && install -d -o bebox -g bebox -m 755 /data
COPY --from=build /src/target/dist/bebox /usr/local/bin/bebox
WORKDIR /app
USER bebox
ENV BEBOX_CONTAINER=1
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["bebox"]
CMD ["serve"]
