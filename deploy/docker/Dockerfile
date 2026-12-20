# syntax=docker/dockerfile:1.7
# Multi-stage build: API server binary + WASM dashboard on a minimal runtime.
FROM rust:1.97-bookworm AS build
ARG WASM_BINDGEN_VERSION=0.2.130
RUN rustup target add wasm32-unknown-unknown \
 && cargo install --locked wasm-bindgen-cli --version "${WASM_BINDGEN_VERSION}"
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p invoker-api-server \
 && ./deploy/scripts/build-frontend.sh /out/web \
 && cp target/release/invoker-api /out/invoker-api

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin invoker \
 && install -d -o invoker -g invoker -m 0700 /var/lib/invoker/pki
COPY --from=build /out/invoker-api /usr/local/bin/invoker-api
COPY --from=build /out/web /usr/share/invoker/web
ENV INVOKER_SERVER__BIND=0.0.0.0:8080 \
    INVOKER_SERVER__FRONTEND_DIR=/usr/share/invoker/web \
    INVOKER_LOG__FORMAT=json
USER invoker
EXPOSE 8080 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health/ready || exit 1
ENTRYPOINT ["/usr/local/bin/invoker-api"]
CMD ["serve"]
