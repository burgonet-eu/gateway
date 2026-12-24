FROM rust:1-trixie AS build

# For zlib-ng
RUN apt-get update && apt-get install -y --no-install-recommends cmake

WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry cargo build --release --locked

# Before the rest in the image, which is updated more often
FROM rust:1-trixie AS pii

COPY download-pii.sh /
RUN /download-pii.sh /pii

FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3t64 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home burgonet \
    && install -d -o burgonet /data

COPY --from=pii /pii /usr/share/burgonet/pii
COPY --from=build /src/target/release/burgonet-gw /usr/local/bin/
COPY docker/conf.yml /etc/burgonet/

# To stderr only
ENV RUST_LOG=info
USER burgonet
WORKDIR /data
VOLUME /data
# Admin, chat, gateway, Prometheus
EXPOSE 6189 6190 6191 6192
HEALTHCHECK --start-period=30s --start-interval=1s CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/6191"]

ENTRYPOINT ["burgonet-gw"]
CMD ["-c", "/etc/burgonet/conf.yml"]
