# AIPC Node. Build from the repository root:
#   docker build -f deploy/node/Dockerfile -t aipc-node .
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p aipc-node -p aipc-authority \
 && mkdir /out \
 && cp target/release/aipc-node target/release/aipc-authority-keys /out/

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /var/lib/aipc --create-home aipc
COPY --from=build /out/aipc-node /out/aipc-authority-keys /usr/local/bin/
COPY database/postgresql/migrations /opt/aipc/migrations
ENV AIPC_DATA_DIR=/var/lib/aipc \
    AIPC_NODE_BIND=0.0.0.0:48721
USER 10001
WORKDIR /var/lib/aipc
EXPOSE 48721
# Checks the database as well as the process; needs no HTTP client in the image.
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 CMD ["aipc-node", "health-json"]
ENTRYPOINT ["aipc-node"]
CMD ["serve"]
