# Development tasks. `just` lists them.

default:
    @just --list

# Create the development server key, once
dev-key:
    mkdir -p data/dev
    test -f data/dev/master.key || cargo run --quiet -- gen-key data/dev/master.key

# Run the server for development, with a sign-in that needs no provider (UI expected on Vite at :5173)
server: dev-key
    IRONLEAF_DEV=1 IRONLEAF_LISTEN=127.0.0.1:8080 IRONLEAF_DATA_DIR=data/dev IRONLEAF_PUBLIC_URL=http://localhost:5173 IRONLEAF_WEB_DIR=web/dist cargo run

# Run the UI with hot reload on :5173 (open http://localhost:5173, not 127.0.0.1)
web:
    cd web && pnpm install && pnpm dev

# Server (restarted on changes) and UI together
dev: dev-key
    #!/usr/bin/env bash
    set -euo pipefail
    trap 'kill 0' EXIT
    watchexec -w crates -r -- just server &
    (cd web && pnpm install && pnpm dev) &
    wait

# Build the UI into web/dist, which the server serves
web-build:
    cd web && pnpm install --frozen-lockfile && pnpm build

# Formatting, lints, tests and the UI build: what CI runs
check:
    cargo fmt --all --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked
    cd web && pnpm install --frozen-lockfile && pnpm lint && pnpm build

# A link through a full sign-in, files and photos there and back, and the clipboard, in a real browser (needs Chrome)
e2e: web-build
    cargo build --locked
    scripts/e2e/run.sh scripts/e2e/link-sign-in.mjs
    scripts/e2e/run.sh scripts/e2e/files.mjs
    scripts/e2e/run.sh scripts/e2e/camera.mjs
    scripts/e2e/run.sh scripts/e2e/clipboard.mjs

# Rust dependencies against the RustSec advisories
audit:
    cargo audit -D warnings

# Build the multi-arch image locally (not pushed)
image:
    docker buildx build --builder rootless --platform linux/amd64,linux/arm64 -t ironleaf:dev .

# Build and load an arm64 image (the Pi's architecture)
image-arm64:
    docker buildx build --builder rootless --platform linux/arm64 --load -t ironleaf:dev .
