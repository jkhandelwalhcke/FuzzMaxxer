#!/usr/bin/env bash

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_ROOT="$(cd "$REPO_ROOT/.." && pwd)"

TARGET_ID="app_data_center"
MANIFEST="$PROJECT_ROOT/Stage-1/output/US_AC15V1.0BR_V15.03.05.18_multi_TD01.bin/manifest.json"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/firmfuzz-target}"
ENGINE="$CARGO_TARGET_DIR/release/firmfuzz-engine"

OUT_DIR="$REPO_ROOT/fuzz_runs/${TARGET_ID}"
CORPUS_DIR="$OUT_DIR/queue"
METRICS_FILE="$OUT_DIR/metrics.ndjson"

if [[ ! -f "$MANIFEST" ]]; then
    echo "error: manifest not found at $MANIFEST" >&2
    exit 1
fi

if [[ ! -x "$ENGINE" ]]; then
    echo "firmfuzz-engine not found at $ENGINE — building it now (this can take a minute)..."
    CFLAGS="-Wno-error" RUSTFLAGS="-C link-arg=-latomic" \
        cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml"
fi

read -r -p "Fuzz duration in seconds: " DURATION_SECS
if ! [[ "$DURATION_SECS" =~ ^[0-9]+$ ]] || [[ "$DURATION_SECS" -le 0 ]]; then
    echo "error: enter a positive whole number of seconds" >&2
    exit 1
fi

mkdir -p "$OUT_DIR" "$CORPUS_DIR"
: > "$METRICS_FILE"

echo "Target:     $TARGET_ID"
echo "Manifest:   $MANIFEST"
echo "Duration:   ${DURATION_SECS}s"
echo "Out dir:    $OUT_DIR"
echo "Metrics:    $METRICS_FILE"
echo "Watch it live in another terminal with:"
echo "  $REPO_ROOT/scripts/watch_fuzz.sh"
echo

exec "$ENGINE" \
    --mode fuzz \
    --manifest "$MANIFEST" \
    --target-id "$TARGET_ID" \
    --out-dir "$OUT_DIR" \
    --corpus-dir "$CORPUS_DIR" \
    --metrics "$METRICS_FILE" \
    --budget "$DURATION_SECS"
