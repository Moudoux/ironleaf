#!/usr/bin/env bash
# Runs a browser script against a fresh server in dev mode, with the built web app:
#   scripts/e2e/run.sh scripts/e2e/link-sign-in.mjs
# Needs Chrome, `just web-build` and `cargo build`. Everything it makes goes to the gitignored
# scratch/. Chrome is started here, as the sandboxed node can't.
set -euo pipefail
cd "$(dirname "$0")/../.."
# In any other locale Chrome can't open a file whose name isn't plain ASCII.
export LC_ALL=C.UTF-8

mkdir -p scratch
dir=$(mktemp -d "$PWD/scratch/e2e.XXXXXX")
# The scripts have the same ones, in cdp.mjs.
APP_URL=http://localhost:8099 PROVIDER_PORT=8098 CHROME_PORT=9343
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  # Chrome's own processes may still be writing for a moment.
  for _ in 1 2 3 4 5; do
    rm -rf "$dir" 2>/dev/null && break
    sleep 0.5
  done
}
trap cleanup EXIT

# The repo's target directory may be configured elsewhere.
server=$(cargo metadata --format-version 1 --no-deps | jq -r .target_directory)/debug/ironleaf-server
"$server" gen-key "$dir/master.key"
IRONLEAF_DEV=1 IRONLEAF_LISTEN=127.0.0.1:8099 IRONLEAF_PUBLIC_URL=$APP_URL IRONLEAF_DATA_DIR=$dir \
  IRONLEAF_WEB_DIR=web/dist IRONLEAF_OIDC_ISSUER=http://localhost:$PROVIDER_PORT \
  IRONLEAF_OIDC_CLIENT_ID=ironleaf IRONLEAF_MAX_SECRET_MB=40 IRONLEAF_MIN_FREE_GB=0 "$server" serve >"$dir/server.log" 2>&1 &
pids+=($!)
# A Chrome that's there already would be driven instead of ours, and its tabs hang in the background.
if curl -s -o /dev/null "http://127.0.0.1:$CHROME_PORT/json/version"; then
  echo "another Chrome already answers on port $CHROME_PORT" >&2
  exit 1
fi
google-chrome-stable --headless=new --remote-debugging-port=$CHROME_PORT --user-data-dir="$dir/chrome" \
  --no-first-run --disable-gpu --use-fake-device-for-media-stream about:blank >"$dir/chrome.log" 2>&1 &
pids+=($!)
for url in "$APP_URL/healthz" "http://127.0.0.1:$CHROME_PORT/json/version"; do
  curl -fsS --retry 40 --retry-delay 0 --retry-max-time 20 --retry-all-errors -o /dev/null "$url" 2>/dev/null ||
    {
      echo "$url doesn't answer" >&2
      tail -n 20 "$dir"/*.log >&2
      exit 1
    }
done

node "$@" || {
  status=$?
  tail -n 20 "$dir/server.log" >&2
  exit "$status"
}
