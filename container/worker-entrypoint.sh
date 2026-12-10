#!/usr/bin/env bash
# Container entrypoint for the BinAbsInspector headless Ghidra worker.
# Computes the non-overcommitting clamped JVM heap / native reserve split,
# prepares writable /run/work subdirectories, and runs Ghidra launch.sh directly.
set -euo pipefail

if [[ -z "${BAI_WORKER_MEMORY_BYTES:-}" ]] || ! [[ "${BAI_WORKER_MEMORY_BYTES}" =~ ^[0-9]+$ ]]; then
    printf 'worker-entrypoint: BAI_WORKER_MEMORY_BYTES must be a positive integer, got: %s\n' \
        "${BAI_WORKER_MEMORY_BYTES:-<unset>}" >&2
    exit 1
fi

worker_memory_mib=$(( BAI_WORKER_MEMORY_BYTES / 1048576 ))
if (( worker_memory_mib < 1536 )); then
    printf 'worker-entrypoint: BAI_WORKER_MEMORY_BYTES (%d MiB) below 1536 MiB floor\n' \
        "${worker_memory_mib}" >&2
    exit 1
fi

# Reserve 256 MiB Metaspace + 128 MiB JVM/OS native + 64 MiB /tmp tmpfs = 448 MiB.
# Guarantee at least 256 MiB native reserve; widen native reserve when Z3 or Decompiler is enabled.
enable_z3="${BAI_ENABLE_Z3:-false}"
enable_decomp="${BAI_ENABLE_DECOMPILER:-false}"
if [[ "${enable_z3,,}" == "true" || "${enable_decomp,,}" == "true" ]]; then
    heap_pct=60
else
    heap_pct=78
fi

avail_mib=$(( worker_memory_mib - 448 ))
scaled_mib=$(( (avail_mib * heap_pct) / 100 ))
if (( scaled_mib < 256 )); then
    scaled_mib=256
fi
upper_mib=$(( avail_mib - 256 ))
if (( scaled_mib > upper_mib )); then
    maxmem_mib="${upper_mib}"
else
    maxmem_mib="${scaled_mib}"
fi

MAXMEM="${maxmem_mib}m"
export BAI_NATIVE_RESERVE_MIB=$(( worker_memory_mib - maxmem_mib - 448 ))

WORK_DIR="${BAI_WORK_DIR:-/run/work}"
INPUT_BIN="${BAI_INPUT_BIN:-/run/input/target.bin}"
SCRIPTS_DIR="${BAI_SCRIPTS_DIR:-/opt/bai/scripts}"
GHIDRA_LAUNCH="${BAI_GHIDRA_LAUNCH:-/opt/ghidra/support/launch.sh}"

export HOME="${WORK_DIR}/home"
export XDG_CONFIG_HOME="${HOME}/.config"
export XDG_CACHE_HOME="${HOME}/.cache"
export TMPDIR="${WORK_DIR}/tmp"
PROJECT_DIR="${WORK_DIR}/project"

mkdir -p "${HOME}" "${XDG_CONFIG_HOME}" "${XDG_CACHE_HOME}" "${TMPDIR}" "${PROJECT_DIR}"

VMARGS="-Duser.home=${HOME} -Djava.io.tmpdir=${TMPDIR} -Djava.library.path=/usr/local/lib:/usr/lib64:/lib64:/usr/lib:/lib -XX:ActiveProcessorCount=2 -XX:MaxMetaspaceSize=256m -XX:ParallelGCThreads=2 -XX:ConcGCThreads=1 -XX:CICompilerCount=2"

CHILD_PID=""
PENDING_SIG=""
SIGNAL_INTERRUPTED=0

forward_signal() {
    local sig="$1"
    SIGNAL_INTERRUPTED=1
    if [[ -n "${CHILD_PID}" ]]; then
        local targets=()
        local stat_file line pid rest _state _ppid pgrp _rest
        # Signal descendant processes (e.g., java/decompile) in launch.sh's process group
        # while keeping launch.sh alive so wait() blocks until JVM shutdown cleanup exits.
        for stat_file in /proc/[0-9]*/stat; do
            [[ -r "${stat_file}" ]] || continue
            read -r line < "${stat_file}" 2>/dev/null || continue
            pid="${line%% *}"
            rest="${line##*) }"
            pgrp=""
            read -r _state _ppid pgrp _rest <<< "${rest}" || continue
            if [[ "${pgrp}" == "${CHILD_PID}" && "${pid}" != "${CHILD_PID}" ]]; then
                targets+=("${pid}")
            fi
        done
        if (( ${#targets[@]} > 0 )); then
            kill "-${sig}" "${targets[@]}" 2>/dev/null || true
        else
            kill "-${sig}" "${CHILD_PID}" 2>/dev/null || true
        fi
    else
        PENDING_SIG="${sig}"
    fi
}

trap 'forward_signal TERM' TERM
trap 'forward_signal INT' INT

set -m
"${GHIDRA_LAUNCH}" fg jdk Ghidra-Headless "${MAXMEM}" "${VMARGS}" \
    ghidra.app.util.headless.AnalyzeHeadless \
    "${PROJECT_DIR}" tmp \
    -import "${INPUT_BIN}" \
    -scriptPath "${SCRIPTS_DIR}" \
    -preScript BinAbsInspectorPreAnalysis.java \
    -postScript BinAbsInspectorWorker.java \
    -deleteProject &
CHILD_PID=$!
set +m

if [[ -n "${PENDING_SIG}" ]]; then
    forward_signal "${PENDING_SIG}"
    PENDING_SIG=""
fi

set +e
while :; do
    SIGNAL_INTERRUPTED=0
    wait "${CHILD_PID}"
    rc=$?
    if [[ "${SIGNAL_INTERRUPTED}" -eq 1 ]] && kill -0 "${CHILD_PID}" 2>/dev/null; then
        continue
    fi
    break
done
set -e

exit "${rc}"
