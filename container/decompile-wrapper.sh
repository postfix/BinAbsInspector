#!/usr/bin/env sh
# Minimal best-effort sacrificial OOM wrapper for Ghidra's native decompile binary.
# Sets oom_score_adj=+500 (ignoring write failures in restricted rootless containers)
# without applying prlimit --as, then execs decompile.real in the same directory.
set -eu

SCRIPT_FILE="$0"
if command -v readlink >/dev/null 2>&1; then
    RESOLVED_SCRIPT=$(readlink -f "$SCRIPT_FILE" 2>/dev/null || printf '%s' "$SCRIPT_FILE")
else
    RESOLVED_SCRIPT="$SCRIPT_FILE"
fi
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$RESOLVED_SCRIPT")" && pwd)

{ printf '500' > "${BAI_OOM_SCORE_ADJ_PATH:-/proc/self/oom_score_adj}"; } 2>/dev/null || true

exec "${SCRIPT_DIR}/decompile.real" "$@"
