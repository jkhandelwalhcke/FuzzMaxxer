#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export LC_ALL=C
export TZ=UTC
export PYTHONDONTWRITEBYTECODE=1
export PYTHONHASHSEED=0
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"

command -v python3 >/dev/null 2>&1 || {
    printf '\033[1;31m[run][error]\033[0m python3 is required\n' >&2
    exit 1
}

exec python3 "$ROOT/src/orchestrator.py" "$@"
