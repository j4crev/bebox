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
FROM rust:1-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS build
WORKDIR /src
COPY . .
RUN cargo build --profile dist --locked -p bebox --bin bebox

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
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
