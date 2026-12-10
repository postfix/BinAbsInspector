#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SRC_DIR:-$SCRIPT_DIR}"
OUT_DIR="${OUT_DIR:-build/fixtures}"

mkdir -p "$OUT_DIR"
ABS_OUT_DIR="$(cd "$OUT_DIR" && pwd)"
ABS_SRC_DIR="$(cd "$SRC_DIR" && pwd)"

COMMON_CFLAGS=(
    -O0
    -fno-omit-frame-pointer
    -fno-stack-protector
    -fno-builtin
    -Wall
    -Wextra
    -Werror
)

CROSS_FIXTURES=(
    arith_independent
    conditional_ctrl
    helper_call_data
    local_overlap_mem
    loop_multi_exit
    model_conformance
    reassign_merge
    separate_contexts
)

WIN_FIXTURES=(
    arith_independent
    conditional_ctrl
    helper_call_data
    local_overlap_mem
    loop_multi_exit
    model_conformance
    reassign_merge
    separate_contexts
    win32_models
)

write_sha256sums() {
    local profile_dir="$1"
    shift
    local files=("$@")
    local sorted_files=()
    mapfile -t sorted_files < <(printf '%s\n' "${files[@]}" | LC_ALL=C sort)
    (
        cd "$profile_dir"
        LC_ALL=C sha256sum "${sorted_files[@]}" > SHA256SUMS
    )
}

build_elf64() {
    local profile_id="linux-x86_64-elf-sysv-v1"
    local profile_dir="${ABS_OUT_DIR}/${profile_id}"
    mkdir -p "$profile_dir"

    local outputs=()
    for name in "${CROSS_FIXTURES[@]}"; do
        local out_name="${name}.elf"
        (
            cd "$ABS_SRC_DIR"
            gcc "${COMMON_CFLAGS[@]}" -no-pie "${name}.c" -o "${profile_dir}/${out_name}"
        )
        outputs+=("$out_name")
    done

    write_sha256sums "$profile_dir" "${outputs[@]}"
}

build_pe() {
    local profile_id="$1"
    local compiler="$2"
    local profile_dir="${ABS_OUT_DIR}/${profile_id}"
    mkdir -p "$profile_dir"

    local outputs=()
    for name in "${WIN_FIXTURES[@]}"; do
        local out_name="${name}.exe"
        (
            cd "$ABS_SRC_DIR"
            "$compiler" "${COMMON_CFLAGS[@]}" -Wl,--no-insert-timestamp "${name}.c" -lkernel32 -o "${profile_dir}/${out_name}"
        )
        outputs+=("$out_name")
    done

    write_sha256sums "$profile_dir" "${outputs[@]}"
}

build_elf64
build_pe "win-x86_64-pe-msx64-v1" "x86_64-w64-mingw32-gcc"
build_pe "win-x86_32-pe-x86-v1" "i686-w64-mingw32-gcc"
