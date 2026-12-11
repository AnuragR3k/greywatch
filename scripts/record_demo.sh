#!/usr/bin/env bash
#
# record_demo.sh — re-record the README demo (docs/images/demo.mp4 + demo.gif).
#
# 1. Capture: starts a fresh backend (temp DB, bundled Sigma rules, the
#    deterministic threat-intel fixtures) and the frontend dev server, opens the
#    console in a real Chrome window and drives a scripted SSH attack through it
#    (frontend/scripts/capture-demo.mjs). ffmpeg records the screen; the script
#    logs every cursor move and click as Recordly cursor telemetry.
# 2. Render: loads the capture and telemetry into Recordly's editor
#    (https://github.com/webadderallorg/Recordly, renderer-only mode), applies
#    its auto zooms from the clicks, its smoothed cursor and a wallpaper frame,
#    and exports with Recordly's own exporter (scripts/demo/recordly-render.spec.ts).
# 3. GIF: a palette GIF of the Recordly MP4 for the README.
#
#   RECORDLY_DIR=~/src/Recordly scripts/record_demo.sh
#
# Needs: Linux with Xvfb (or an X display in DISPLAY), Google Chrome or Chromium
# (DEMO_CHROME), ffmpeg, gifsicle (optional), .venv with backend deps, frontend/node_modules, and a
# Recordly checkout with its dependencies installed:
#   git clone https://github.com/webadderallorg/Recordly && cd Recordly
#   ELECTRON_SKIP_BINARY_DOWNLOAD=1 npm install --ignore-scripts
#
# Knobs: DEMO_WIDTH (GIF width, default 880), GW_WALLPAPER, GW_PADDING,
# GW_RADIUS, GW_RESOLUTION, GW_FPS (Recordly editor/export settings), and
# DEMO_FONTS_DIR (local @fontsource packages when Google Fonts is unreachable).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

: "${RECORDLY_DIR:?set RECORDLY_DIR to a Recordly checkout with npm deps installed}"
RECORDLY_DIR="$(cd "$RECORDLY_DIR" && pwd)"
export DEMO_CHROME="${DEMO_CHROME:-$(command -v google-chrome || command -v chromium || true)}"
[ -n "$DEMO_CHROME" ] || { echo "Chrome or Chromium is required (set DEMO_CHROME)" >&2; exit 1; }
command -v ffmpeg >/dev/null || { echo "ffmpeg is required" >&2; exit 1; }

MP4_OUT="${DEMO_MP4:-$REPO_ROOT/docs/images/demo.mp4}"
GIF_OUT="${DEMO_GIF:-$REPO_ROOT/docs/images/demo.gif}"
WIDTH="${DEMO_WIDTH:-880}"
WORK="$(mktemp -d)"
export GREYWATCH_DB="$WORK/greywatch.db"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]}"; do
        pkill -P "$pid" >/dev/null 2>&1 || true
        kill "$pid" >/dev/null 2>&1 || true
    done
    rm -f "$RECORDLY_DIR/tests/ui/gw-render.spec.ts" "$RECORDLY_DIR/gw.config.ts" \
        "$RECORDLY_DIR/tests/ui/fixtures/greywatch.mp4" \
        "$RECORDLY_DIR/tests/ui/fixtures/greywatch-telemetry.json"
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

if [ -z "${DISPLAY:-}" ]; then
    command -v Xvfb >/dev/null || { echo "No DISPLAY and no Xvfb" >&2; exit 1; }
    export DISPLAY=:99
    Xvfb "$DISPLAY" -screen 0 1800x1120x24 -nolisten tcp >/dev/null 2>&1 &
    PIDS+=($!)
    sleep 1
fi

echo "==> Starting Greywatch"
scripts/e2e_servers.sh >"$WORK/servers.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 120); do
    curl -fsS http://localhost:5173 >/dev/null 2>&1 && break
    sleep 0.5
done
curl -fsS http://localhost:5173 >/dev/null || { cat "$WORK/servers.log" >&2; exit 1; }

echo "==> Capturing the console"
(cd frontend && node scripts/capture-demo.mjs "$WORK/capture")

echo "==> Rendering with Recordly (Recordly's exporter runs in software; this takes a while)"
cp scripts/demo/recordly-render.spec.ts "$RECORDLY_DIR/tests/ui/gw-render.spec.ts"
cp scripts/demo/recordly.config.ts "$RECORDLY_DIR/gw.config.ts"
cp "$WORK/capture/capture.mp4" "$RECORDLY_DIR/tests/ui/fixtures/greywatch.mp4"
cp "$WORK/capture/telemetry.json" "$RECORDLY_DIR/tests/ui/fixtures/greywatch-telemetry.json"
(cd "$RECORDLY_DIR" && GW_FORMAT=MP4 GW_OUT="$WORK/recordly.mp4" \
    npx playwright test -c gw.config.ts gw-render --reporter=line)

echo "==> Encoding"
# Web-friendly MP4 for the full-quality link, then a palette GIF for the README.
ffmpeg -loglevel error -y -i "$WORK/recordly.mp4" \
    -vf "scale=1600:-2:flags=lanczos" -c:v libx264 -preset slow -crf 24 \
    -pix_fmt yuv420p -movflags +faststart -an "$MP4_OUT"
ffmpeg -loglevel error -y -i "$WORK/recordly.mp4" \
    -vf "fps=10,scale=${WIDTH}:-1:flags=lanczos,palettegen=max_colors=128:stats_mode=diff" \
    "$WORK/palette.png"
ffmpeg -loglevel error -y -i "$WORK/recordly.mp4" -i "$WORK/palette.png" \
    -lavfi "fps=10,scale=${WIDTH}:-1:flags=lanczos[v];[v][1:v]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle" \
    -loop 0 "$GIF_OUT"
# Zooms and the wallpaper change most pixels per frame; lossy gifsicle roughly
# halves the file with no visible loss at this size.
if command -v gifsicle >/dev/null; then
    gifsicle -O3 --lossy=60 "$GIF_OUT" -o "$GIF_OUT"
else
    echo "gifsicle not found: the GIF is not size-optimised" >&2
fi

echo "Wrote $MP4_OUT ($(du -h "$MP4_OUT" | cut -f1)) and $GIF_OUT ($(du -h "$GIF_OUT" | cut -f1))"
