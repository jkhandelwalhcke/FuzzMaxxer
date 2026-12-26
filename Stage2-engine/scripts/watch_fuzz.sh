#!/usr/bin/env bash

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
METRICS_FILE="$REPO_ROOT/fuzz_runs/app_data_center/metrics.ndjson"

mkdir -p "$(dirname "$METRICS_FILE")"
touch "$METRICS_FILE"

echo "Watching: $METRICS_FILE"
echo

if command -v jq >/dev/null 2>&1; then
    tail -n 0 -F "$METRICS_FILE" | jq -c .
else
    echo "(install jq for pretty-printed output; showing raw NDJSON)"
    tail -n 0 -F "$METRICS_FILE"
fi
