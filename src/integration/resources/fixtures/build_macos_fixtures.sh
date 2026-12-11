#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SRC_DIR:-$SCRIPT_DIR}"
OUT_DIR="${OUT_DIR:-build/fixtures/darwin-arm64-macho-v1}"

mkdir -p "$OUT_DIR"
ABS_OUT_DIR="$(cd "$OUT_DIR" && pwd)"
ABS_SRC_DIR="$(cd "$SRC_DIR" && pwd)"

ZIG_CACHE_ROOT="$(mktemp -d)"
cleanup() {
    rm -rf "$ZIG_CACHE_ROOT"
}
trap cleanup EXIT
export ZIG_GLOBAL_CACHE_DIR="$ZIG_CACHE_ROOT/global"
export ZIG_LOCAL_CACHE_DIR="$ZIG_CACHE_ROOT/local"

COMMON_MACOS_CFLAGS=(
    -target aarch64-macos.12.0
    -O0
    -fno-sanitize=undefined
    -fno-inline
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

OUTPUTS=()

compile_macho() {
    local src_file="$1"
    local out_file="$2"
    shift 2
    (
        cd "$ABS_SRC_DIR"
        zig cc "$@" "$src_file" -o "${ABS_OUT_DIR}/${out_file}"
    )
    OUTPUTS+=("$out_file")
}

# 1. Eight shared C fixtures (thin arm64 MH_EXECUTE)
for name in "${CROSS_FIXTURES[@]}"; do
    compile_macho "${name}.c" "${name}.macho" "${COMMON_MACOS_CFLAGS[@]}"
done

# 2. Stripped zero-import copy for Gate M0 Q2 calling-convention probe
compile_macho "arith_independent.c" "arith_independent_stripped.macho" \
    "${COMMON_MACOS_CFLAGS[@]}" -Wl,-x

# 3. CUJ 1 executable (macOS 12 LC_DYLD_CHAINED_FIXUPS and macOS 11 LC_DYLD_INFO_ONLY)
compile_macho "darwin_vuln_exe.c" "darwin_vuln_exe.macho" \
    "${COMMON_MACOS_CFLAGS[@]}" -Wno-format-security

compile_macho "darwin_vuln_exe.c" "darwin_vuln_exe_macos11.macho" \
    -target aarch64-macos.11.0 \
    -O0 \
    -fno-sanitize=undefined \
    -fno-inline \
    -fno-omit-frame-pointer \
    -fno-stack-protector \
    -fno-builtin \
    -Wall \
    -Wextra \
    -Wno-format-security \
    -Werror

# 4. CUJ 2 dynamic library (MH_DYLIB, -O1, FORTIFY, stack canary, HINT-space PAC)
compile_macho "darwin_dylib.c" "darwin_dylib.dylib" \
    -target aarch64-macos.12.0 \
    -dynamiclib \
    -O1 \
    -fno-sanitize=undefined \
    -D_FORTIFY_SOURCE=2 \
    -fstack-protector-strong \
    -mcpu=generic \
    -mbranch-protection=standard \
    -Wall \
    -Wextra

# 5. Canary + HINT-space PAC + >= 16 KiB stack-probe fixture
compile_macho "darwin_pac_canary.c" "darwin_pac_canary.macho" \
    -target aarch64-macos.12.0 \
    -O0 \
    -fno-sanitize=undefined \
    -fno-inline \
    -fno-omit-frame-pointer \
    -fstack-protector-strong \
    -mcpu=generic \
    -mbranch-protection=standard \
    -Wall \
    -Wextra \
    -Werror

# 6. Stack variadics + tail call + FORTIFY (-O0 and -O1)
compile_macho "darwin_varargs_fortify.c" "darwin_varargs_fortify.macho" \
    -target aarch64-macos.12.0 \
    -O0 \
    -fno-sanitize=undefined \
    -fno-inline \
    -fno-omit-frame-pointer \
    -fno-stack-protector \
    -Wall \
    -Wextra \
    -Wno-format-security \
    -Werror

compile_macho "darwin_varargs_fortify.c" "darwin_varargs_fortify_o1.macho" \
    -target aarch64-macos.12.0 \
    -O1 \
    -fno-sanitize=undefined \
    -D_FORTIFY_SOURCE=2 \
    -fno-inline \
    -fno-omit-frame-pointer \
    -fno-stack-protector \
    -Wall \
    -Wextra \
    -Wno-format-security

# 7. Objective-C dynamic-lookup fail-closed fixture
compile_macho "darwin_objc_failclosed.c" "darwin_objc_failclosed.macho" \
    -target aarch64-macos.12.0 \
    -O0 \
    -fno-sanitize=undefined \
    -fno-inline \
    -fno-omit-frame-pointer \
    -fno-stack-protector \
    -Wall \
    -Wextra \
    -Werror \
    -Wl,-undefined,dynamic_lookup

# 8. Negative x86_64 thin Mach-O fixture
compile_macho "arith_independent.c" "x86_64_thin.macho" \
    -target x86_64-macos.12.0 \
    -O0 \
    -fno-sanitize=undefined \
    -fno-inline \
    -fno-omit-frame-pointer \
    -fno-stack-protector \
    -fno-builtin \
    -Wall \
    -Wextra \
    -Werror

# 9. Synthetic Mach-O fixtures + LC_SYMTAB/HINT verification + entry-offsets.json
python3 - "$ABS_OUT_DIR" <<'PYEOF'
import json
import os
import struct
import sys

out_dir = sys.argv[1]

MH_MAGIC_64 = 0xfeedfacf
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
MH_EXECUTE = 2
MH_DYLIB = 6

FILETYPE_NAMES = {
    MH_EXECUTE: "MH_EXECUTE",
    MH_DYLIB: "MH_DYLIB",
}

def read_cstr(buf, offset):
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")

def parse_macho_64(path):
    with open(path, "rb") as f:
        data = f.read()
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise AssertionError(f"{path}: unexpected magic 0x{magic:08x}")

    text_vmaddr = None
    text_sect = None
    symtab_info = None

    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            _, _, segname_raw, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                "<II16sQQQQIIII", data, off
            )
            segname = segname_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if segname == "__TEXT":
                text_vmaddr = vmaddr
            sec_off = off + 72
            for _s in range(nsects):
                sectname_raw, s_segname_raw, s_addr, s_size, s_offset, *_rest = struct.unpack_from(
                    "<16s16sQQIIIIIIII", data, sec_off
                )
                sectname = sectname_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                s_segname = s_segname_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                if s_segname == "__TEXT" and sectname == "__text":
                    text_sect = (s_addr, s_size, s_offset)
                sec_off += 80
        elif cmd == LC_SYMTAB:
            _, _, symoff, nsyms, stroff, strsize = struct.unpack_from("<IIIIII", data, off)
            symtab_info = (symoff, nsyms, stroff, strsize)
        off += cmdsize

    if text_vmaddr is None:
        raise AssertionError(f"{path}: missing __TEXT LC_SEGMENT_64")
    if symtab_info is None:
        raise AssertionError(f"{path}: missing LC_SYMTAB")

    symoff, nsyms, stroff, strsize = symtab_info
    strtab = data[stroff : stroff + strsize]

    defined_symbols = {}
    imports = set()
    for i in range(nsyms):
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
        if n_type & 0xe0:
            # Skip STAB debug entries
            continue
        name = read_cstr(strtab, n_strx)
        if not name:
            continue
        ntype_masked = n_type & 0x0e
        if ntype_masked == 0x00 and (n_type & 0x01):
            imports.add(name)
        elif ntype_masked == 0x0e and n_sect != 0 and not name.startswith(("ltmp", "l_")):
            defined_symbols[name] = n_value

    return {
        "data": data,
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": FILETYPE_NAMES.get(filetype, f"UNKNOWN_{filetype}"),
        "text_vmaddr": text_vmaddr,
        "text_sect": text_sect,
        "defined_symbols": defined_symbols,
        "imports": imports,
    }

# Generate synthetic fixtures from arith_independent.macho
thin_arm64_path = os.path.join(out_dir, "arith_independent.macho")
with open(thin_arm64_path, "rb") as f:
    thin_bytes = f.read()

# universal_fat.macho: FAT_MAGIC (0xcafebabe), 1 arch (CPU_TYPE_ARM64), slice aligned at 0x4000
slice_offset = 0x4000
fat_header = struct.pack(">II", 0xcafebabe, 1)
fat_arch = struct.pack(">IIIII", 0x0100000c, 0, slice_offset, len(thin_bytes), 14)
padding = b"\x00" * (slice_offset - len(fat_header) - len(fat_arch))
with open(os.path.join(out_dir, "universal_fat.macho"), "wb") as f:
    f.write(fat_header + fat_arch + padding + thin_bytes)

# arm64e_thin.macho: thin Mach-O with cpusubtype == 2
arm64e_bytes = bytearray(thin_bytes)
struct.pack_into("<I", arm64e_bytes, 8, 2)
with open(os.path.join(out_dir, "arm64e_thin.macho"), "wb") as f:
    f.write(arm64e_bytes)

# truncated_header.macho: 16-byte truncated Mach-O header (< 32 bytes)
with open(os.path.join(out_dir, "truncated_header.macho"), "wb") as f:
    f.write(thin_bytes[:16])

# Verify x86_64_thin.macho CPU type
x86_parsed = parse_macho_64(os.path.join(out_dir, "x86_64_thin.macho"))
if x86_parsed["cputype"] != 0x01000007:
    raise AssertionError(f"x86_64_thin.macho unexpected cputype 0x{x86_parsed['cputype']:08x}")

# Inspect all thin arm64 compiled Mach-O fixtures and build entry-offsets.json
thin_arm64_binaries = [
    "arith_independent.macho",
    "arith_independent_stripped.macho",
    "conditional_ctrl.macho",
    "helper_call_data.macho",
    "local_overlap_mem.macho",
    "loop_multi_exit.macho",
    "model_conformance.macho",
    "reassign_merge.macho",
    "separate_contexts.macho",
    "darwin_vuln_exe.macho",
    "darwin_vuln_exe_macos11.macho",
    "darwin_dylib.dylib",
    "darwin_pac_canary.macho",
    "darwin_varargs_fortify.macho",
    "darwin_varargs_fortify_o1.macho",
    "darwin_objc_failclosed.macho",
]

entry_offsets = {}
parsed_by_name = {}
for name in thin_arm64_binaries:
    info = parse_macho_64(os.path.join(out_dir, name))
    parsed_by_name[name] = info
    if info["cputype"] != 0x0100000c:
        raise AssertionError(f"{name}: expected CPU_TYPE_ARM64, got 0x{info['cputype']:08x}")
    entry_offsets[name] = {
        "filetype": info["filetype"],
        "text_vmaddr": f"0x{info['text_vmaddr']:x}",
        "symbols": {
            sym: f"0x{val:x}"
            for sym, val in sorted(info["defined_symbols"].items())
        },
    }

# Assert required imports
required_imports = {
    "darwin_dylib.dylib": ["___memcpy_chk", "___stack_chk_guard"],
    "darwin_pac_canary.macho": ["___stack_chk_guard", "___chkstk_darwin"],
    "darwin_varargs_fortify_o1.macho": ["___snprintf_chk", "___strlcpy_chk"],
    "darwin_objc_failclosed.macho": ["_objc_msgSend"],
}
for fname, expected_syms in required_imports.items():
    imports = parsed_by_name[fname]["imports"]
    for sym in expected_syms:
        if sym not in imports:
            raise AssertionError(
                f"{fname}: missing required import {sym}; found imports: {sorted(imports)}"
            )

# Assert raw 32-bit LE AArch64 HINT opcodes inside _pac_canary_helper of darwin_pac_canary.macho
pac_info = parsed_by_name["darwin_pac_canary.macho"]
text_addr, text_size, text_off = pac_info["text_sect"]
defs = pac_info["defined_symbols"]
if "_pac_canary_helper" not in defs:
    raise AssertionError("darwin_pac_canary.macho: missing _pac_canary_helper symbol")
fn_start = defs["_pac_canary_helper"]
higher_addrs = sorted(
    v for v in defs.values()
    if text_addr <= v <= text_addr + text_size and v > fn_start
)
fn_end = higher_addrs[0] if higher_addrs else (text_addr + text_size)
file_start = text_off + (fn_start - text_addr)
file_end = text_off + (fn_end - text_addr)

PACIASP_LE = 0xd503233f
AUTIASP_LE = 0xd50323bf
insns = [
    struct.unpack_from("<I", pac_info["data"], pos)[0]
    for pos in range(file_start, file_end, 4)
]
if PACIASP_LE not in insns:
    raise AssertionError(
        f"darwin_pac_canary.macho: paciasp (0x{PACIASP_LE:08x}) not found in _pac_canary_helper [0x{fn_start:x}, 0x{fn_end:x})"
    )
if AUTIASP_LE not in insns:
    raise AssertionError(
        f"darwin_pac_canary.macho: autiasp (0x{AUTIASP_LE:08x}) not found in _pac_canary_helper [0x{fn_start:x}, 0x{fn_end:x})"
    )

entry_offsets_path = os.path.join(out_dir, "entry-offsets.json")
with open(entry_offsets_path, "w", encoding="utf-8") as f:
    json.dump(entry_offsets, f, indent=2, sort_keys=True)
    f.write("\n")

print(f"Verified Mach-O fixtures and wrote {entry_offsets_path}")
PYEOF

OUTPUTS+=(
    "universal_fat.macho"
    "arm64e_thin.macho"
    "truncated_header.macho"
    "entry-offsets.json"
)

mapfile -t SORTED_OUTPUTS < <(printf '%s\n' "${OUTPUTS[@]}" | LC_ALL=C sort)
(
    cd "$ABS_OUT_DIR"
    LC_ALL=C sha256sum "${SORTED_OUTPUTS[@]}" > SHA256SUMS
)

echo "Built ${#SORTED_OUTPUTS[@]} artifacts in ${ABS_OUT_DIR}"
