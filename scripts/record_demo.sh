#!/usr/bin/env bash
#
# record_demo.sh — re-record docs/images/demo.gif from the real console.
#
# Starts a fresh backend (temp DB, bundled Sigma rules, the deterministic
# threat-intel fixtures) and the frontend dev server, replays a scripted SSH
# attack through the API, captures the console with Playwright, and builds an
# optimised GIF with ffmpeg.
#
#   scripts/record_demo.sh                 # writes docs/images/demo.gif
#   DEMO_WIDTH=1100 scripts/record_demo.sh
#
# Needs: .venv with backend deps, frontend/node_modules, a Playwright Chromium
# (npx playwright install chromium) or DEMO_CHROME, and ffmpeg.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

OUTPUT="${DEMO_OUTPUT:-$REPO_ROOT/docs/images/demo.gif}"
WIDTH="${DEMO_WIDTH:-960}"
FRAMES="$(mktemp -d)"
SERVER_LOG="$(mktemp)"
export GREYWATCH_DB="$(mktemp -u /tmp/gw-demo-XXXXXX.db)"

command -v ffmpeg >/dev/null || { echo "ffmpeg is required" >&2; exit 1; }

scripts/e2e_servers.sh >"$SERVER_LOG" 2>&1 &
SERVERS_PID=$!
cleanup() {
    pkill -P "$SERVERS_PID" >/dev/null 2>&1 || true
    kill "$SERVERS_PID" >/dev/null 2>&1 || true
    wait "$SERVERS_PID" >/dev/null 2>&1 || true
    rm -rf "$FRAMES" "$SERVER_LOG"
}
trap cleanup EXIT INT TERM

for _ in $(seq 1 120); do
    curl -fsS http://localhost:5173 >/dev/null 2>&1 && break
    sleep 0.5
done
curl -fsS http://localhost:5173 >/dev/null || { cat "$SERVER_LOG" >&2; exit 1; }

(cd frontend && node scripts/record-demo.mjs "$FRAMES")

# Two-pass palette GIF: one palette for the whole clip, rectangle diffs so
# unchanged pixels between frames cost nothing.
ffmpeg -loglevel error -y -f concat -safe 0 -i "$FRAMES/frames.txt" \
    -vf "fps=10,scale=${WIDTH}:-1:flags=lanczos,palettegen=max_colors=128:stats_mode=diff" \
    "$FRAMES/palette.png"
ffmpeg -loglevel error -y -f concat -safe 0 -i "$FRAMES/frames.txt" -i "$FRAMES/palette.png" \
    -lavfi "fps=10,scale=${WIDTH}:-1:flags=lanczos[v];[v][1:v]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle" \
    -loop 0 "$OUTPUT"

echo "Wrote $OUTPUT ($(du -h "$OUTPUT" | cut -f1))"
