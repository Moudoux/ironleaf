# syntax=docker/dockerfile:1.7
#
# Multi-arch image for linux/amd64 and linux/arm64. Every build stage runs
# natively on the build machine ($BUILDPLATFORM): the Rust binary is
# cross-compiled to a static musl executable with tonistiigi/xx, so nothing is
# emulated with QEMU. Don't add RUN steps to the runtime stage.
#
#   docker buildx build --builder rootless --platform linux/arm64 -t ironleaf:dev .

ARG RUST_VERSION=1.100.1
ARG NODE_VERSION=26
ARG XX_VERSION=1.10.0

# ---------- web UI ----------
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS web
WORKDIR /web
# Keep in step with "packageManager" in web/package.json.
RUN npm install -g pnpm@12.29.0
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN --mount=type=cache,id=pnpm-store,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

# ---------- server ----------
FROM --platform=$BUILDPLATFORM tonistiigi/xx:${XX_VERSION} AS xx

FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-alpine AS build
COPY --from=xx / /
# mimalloc for the compilers only (the binary is static and never loads it):
# musl's own allocator makes rustc much slower. The check is there because musl
# skips a missing preload silently.
RUN apk add --no-cache clang lld file mimalloc
ENV LD_PRELOAD=/usr/lib/libmimalloc.so.3
RUN grep -q mimalloc /proc/self/maps
ARG TARGETPLATFORM
# A target C toolchain for aws-lc-rs (AWS-LC, built with cc) and the bundled SQLite.
RUN xx-apk add --no-cache musl-dev gcc
WORKDIR /src
# Dependencies first, in their own layer: it only changes with the manifests or
# Cargo.lock, so CI's layer cache (type=gha) skips recompiling every crate on
# each push. No cache mounts here on purpose: the gha cache doesn't save them.
COPY Cargo.toml Cargo.lock ./
COPY crates/ironleaf-server/Cargo.toml crates/ironleaf-server/
# Since Rust 1.100, cargo keeps each crate's fingerprint and outputs in
# target/<triple>/release/build/<crate>/<hash>/; a leftover stub fingerprint
# makes the real build reuse `fn main() {}` (an image that does nothing, exit 0).
RUN mkdir crates/ironleaf-server/src \
 && echo 'fn main() {}' > crates/ironleaf-server/src/main.rs \
 && xx-cargo build --release --locked -p ironleaf-server \
 && rm -rf crates/*/src \
      target/*/release/build/ironleaf-server \
      target/*/release/deps/ironleaf_server-*
COPY crates ./crates
# The commit the app shows next to its version (build.rs); `.git` isn't in the
# context. Declared here so a new commit doesn't rebuild the dependencies.
ARG IRONLEAF_COMMIT=""
RUN xx-cargo build --release --locked -p ironleaf-server \
 && bin="target/$(xx-cargo --print-target-triple)/release/ironleaf-server" \
 && xx-verify --static "$bin" \
 && cp "$bin" /ironleaf-server \
 && mkdir -p /data

# ---------- runtime ----------
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="Ironleaf" \
      org.opencontainers.image.description="Share secrets that destroy themselves" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /ironleaf-server /app/ironleaf-server
COPY --from=web /web/dist /app/web
COPY --from=build --chown=65532:65532 /data /data
ENV IRONLEAF_LISTEN=0.0.0.0:8080 \
    IRONLEAF_DATA_DIR=/data \
    IRONLEAF_WEB_DIR=/app/web \
    RUST_LOG=info
VOLUME ["/data"]
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/ironleaf-server", "healthcheck"]
ENTRYPOINT ["/app/ironleaf-server"]
CMD ["serve"]
