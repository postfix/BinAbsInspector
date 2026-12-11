#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SRC_DIR:-$SCRIPT_DIR}"
OUT_DIR="${OUT_DIR:-/out}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bai-android-fixtures.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$OUT_DIR"
ABS_OUT="$(cd "$OUT_DIR" && pwd)"
ANDROID_JAR="${ANDROID_JAR:-/opt/android-sdk/platforms/android-35/android.jar}"
CLANG_ARM64="${CLANG_ARM64:-aarch64-linux-android28-clang}"
CLANG_ARMV7="${CLANG_ARMV7:-armv7a-linux-androideabi28-clang}"
LLVM_STRIP="${LLVM_STRIP:-llvm-strip}"

COMMON_ARM64_CFLAGS=(
    -O2
    -D_FORTIFY_SOURCE=2
    -shared
    -fPIC
    -fstack-protector-strong
    -mbranch-protection=standard
    -Wall
    -Wextra
    -Werror
    -Wno-format-security
    -Wl,-z,max-page-size=16384
    -Wl,-z,common-page-size=16384
    -Wl,-z,relro,-z,now
    -Wl,--build-id=none
)

pack_deterministic_apk() {
    local base_res_apk="$1"
    local dex_dir="$2"
    local lib_dir="$3"
    local out_apk="$4"
    local unsigned_apk="${WORK_DIR}/unsigned_$(basename "$out_apk")"

    python3 - "$base_res_apk" "$dex_dir" "$lib_dir" "$unsigned_apk" <<'PYEOF'
import os
import sys
import zipfile

base_res_apk, dex_dir, lib_dir, out_path = sys.argv[1:5]

def fixed_zi(name: str, compress_type: int) -> zipfile.ZipInfo:
    zi = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
    zi.compress_type = compress_type
    zi.external_attr = 0o644 << 16
    return zi

entries = []
with zipfile.ZipFile(base_res_apk, "r") as base_zf:
    for info in base_zf.infolist():
        if not info.is_dir():
            entries.append((info.filename, base_zf.read(info.filename), zipfile.ZIP_DEFLATED))

for fn in sorted(os.listdir(dex_dir)):
    if fn.startswith("classes") and fn.endswith(".dex"):
        with open(os.path.join(dex_dir, fn), "rb") as f:
            entries.append((fn, f.read(), zipfile.ZIP_STORED))

if lib_dir and os.path.isdir(lib_dir):
    for root, _, files in os.walk(lib_dir):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = "lib/" + os.path.relpath(full, lib_dir).replace("\\", "/")
            with open(full, "rb") as f:
                entries.append((rel, f.read(), zipfile.ZIP_STORED))

entries.sort(key=lambda item: item[0])
with zipfile.ZipFile(out_path, "w") as out_zf:
    for name, data, method in entries:
        out_zf.writestr(fixed_zi(name, method), data)
PYEOF

    zipalign -f 4 "$unsigned_apk" "$out_apk"
    rm -f "$unsigned_apk"
}

link_manifest_and_res() {
    local manifest="$1"
    local res_dir="$2"
    local out_base_apk="$3"
    local stage="$4"
    mkdir -p "$stage"
    if [[ -n "$res_dir" && -d "$res_dir" ]]; then
        local flat_zip="${stage}/res_flat.zip"
        aapt2 compile --dir "$res_dir" -o "$flat_zip"
        aapt2 link -o "$out_base_apk" --manifest "$manifest" -I "$ANDROID_JAR" "$flat_zip"
    else
        aapt2 link -o "$out_base_apk" --manifest "$manifest" -I "$ANDROID_JAR"
    fi
}

compile_java_to_dex() {
    local src_root="$1"
    local classes_dir="$2"
    local dex_out_dir="$3"
    mkdir -p "$classes_dir" "$dex_out_dir"
    local java_files=()
    mapfile -t java_files < <(find "$src_root" -name '*.java' | LC_ALL=C sort)
    javac --release 17 -encoding UTF-8 -cp "$ANDROID_JAR" -d "$classes_dir" "${java_files[@]}"
    local class_files=()
    mapfile -t class_files < <(find "$classes_dir" -name '*.class' | LC_ALL=C sort)
    d8 --min-api 28 --lib "$ANDROID_JAR" --output "$dex_out_dir" "${class_files[@]}"
}

# 1. Fixture 1: jni_overflow_app.apk
f1_work="${WORK_DIR}/f1"
mkdir -p "${f1_work}/libs/arm64-v8a"
"$CLANG_ARM64" "${COMMON_ARM64_CFLAGS[@]}" \
    "${SRC_DIR}/jni_overflow_app/jni/parser.c" \
    -o "${f1_work}/libs/arm64-v8a/libparser.so"
link_manifest_and_res \
    "${SRC_DIR}/jni_overflow_app/AndroidManifest.xml" "" \
    "${f1_work}/base.apk" "${f1_work}/aapt"
compile_java_to_dex \
    "${SRC_DIR}/jni_overflow_app/src" "${f1_work}/classes" "${f1_work}/dex"
pack_deterministic_apk \
    "${f1_work}/base.apk" "${f1_work}/dex" "${f1_work}/libs" "${ABS_OUT}/jni_overflow_app.apk"

# 2. Fixture 2: pure_dex_vulns_app.apk
f2_work="${WORK_DIR}/f2"
mkdir -p "$f2_work"
link_manifest_and_res \
    "${SRC_DIR}/pure_dex_vulns_app/AndroidManifest.xml" \
    "${SRC_DIR}/pure_dex_vulns_app/res" \
    "${f2_work}/base.apk" "${f2_work}/aapt"
compile_java_to_dex \
    "${SRC_DIR}/pure_dex_vulns_app/src" "${f2_work}/classes" "${f2_work}/dex"
pack_deterministic_apk \
    "${f2_work}/base.apk" "${f2_work}/dex" "" "${ABS_OUT}/pure_dex_vulns_app.apk"

# 3. Fixture 3: register_natives.so & register_natives_stripped.so
"$CLANG_ARM64" "${COMMON_ARM64_CFLAGS[@]}" \
    "${SRC_DIR}/register_natives_so/register_natives.c" \
    -llog -o "${ABS_OUT}/register_natives.so"
cp "${ABS_OUT}/register_natives.so" "${ABS_OUT}/register_natives_stripped.so"
"$LLVM_STRIP" --strip-all "${ABS_OUT}/register_natives_stripped.so"

# 4. Fixture 4: jni_callbacks_and_fields_app.apk + standalone libcallbacks.so
f4_work="${WORK_DIR}/f4"
mkdir -p "${f4_work}/libs/arm64-v8a"
"$CLANG_ARM64" "${COMMON_ARM64_CFLAGS[@]}" \
    "${SRC_DIR}/jni_callbacks_and_fields_app/jni/callbacks.c" \
    -o "${f4_work}/libs/arm64-v8a/libcallbacks.so"
cp "${f4_work}/libs/arm64-v8a/libcallbacks.so" "${ABS_OUT}/libcallbacks.so"
"$CLANG_ARM64" "${COMMON_ARM64_CFLAGS[@]}" \
    "${SRC_DIR}/jni_callbacks_and_fields_app/jni/support_math.c" \
    -o "${f4_work}/libs/arm64-v8a/libsupport_math.so"
link_manifest_and_res \
    "${SRC_DIR}/jni_callbacks_and_fields_app/AndroidManifest.xml" "" \
    "${f4_work}/base.apk" "${f4_work}/aapt"
compile_java_to_dex \
    "${SRC_DIR}/jni_callbacks_and_fields_app/src" "${f4_work}/classes" "${f4_work}/dex"
pack_deterministic_apk \
    "${f4_work}/base.apk" "${f4_work}/dex" "${f4_work}/libs" \
    "${ABS_OUT}/jni_callbacks_and_fields_app.apk"

# 5. Fixture 5: malformed_and_abi_mismatch_apks
f5_abi="${WORK_DIR}/f5_abi"
mkdir -p "${f5_abi}/libs/armeabi-v7a"
"$CLANG_ARMV7" -O2 -shared -fPIC -Wall -Wextra -Werror -Wl,--build-id=none \
    "${SRC_DIR}/malformed_and_abi_mismatch_apks/armeabi_v7a_only/jni/foo.c" \
    -o "${f5_abi}/libs/armeabi-v7a/libfoo.so"
link_manifest_and_res \
    "${SRC_DIR}/malformed_and_abi_mismatch_apks/armeabi_v7a_only/AndroidManifest.xml" "" \
    "${f5_abi}/base.apk" "${f5_abi}/aapt"
compile_java_to_dex \
    "${SRC_DIR}/malformed_and_abi_mismatch_apks/armeabi_v7a_only/src" \
    "${f5_abi}/classes" "${f5_abi}/dex"
pack_deterministic_apk \
    "${f5_abi}/base.apk" "${f5_abi}/dex" "${f5_abi}/libs" \
    "${ABS_OUT}/armeabi_v7a_only.apk"

f5_dcl="${WORK_DIR}/f5_dcl"
mkdir -p "$f5_dcl"
link_manifest_and_res \
    "${SRC_DIR}/malformed_and_abi_mismatch_apks/dex_class_loader/AndroidManifest.xml" "" \
    "${f5_dcl}/base.apk" "${f5_dcl}/aapt"
compile_java_to_dex \
    "${SRC_DIR}/malformed_and_abi_mismatch_apks/dex_class_loader/src" \
    "${f5_dcl}/classes" "${f5_dcl}/dex"
pack_deterministic_apk \
    "${f5_dcl}/base.apk" "${f5_dcl}/dex" "" "${ABS_OUT}/dex_class_loader.apk"

python3 "${SRC_DIR}/malformed_and_abi_mismatch_apks/make_malformed_apks.py" \
    "${ABS_OUT}/pure_dex_vulns_app.apk" "${ABS_OUT}"

# 6a. Fixture 6a: multi_dex_gate_a0_app.apk (non-shadowed classes.dex + classes2.dex)
f6a="${WORK_DIR}/f6a"
mkdir -p "$f6a"
link_manifest_and_res \
    "${SRC_DIR}/multi_dex_gate_a0_app/AndroidManifest.xml" "" \
    "${f6a}/base.apk" "${f6a}/aapt"
mkdir -p "${f6a}/c1" "${f6a}/c2" "${f6a}/d1" "${f6a}/d2" "${f6a}/dex"
javac --release 17 -encoding UTF-8 -cp "$ANDROID_JAR" -d "${f6a}/c2" \
    "${SRC_DIR}/multi_dex_gate_a0_app/dex2/com/bai/fixtures/multidex/Dex2Helper.java"
javac --release 17 -encoding UTF-8 -cp "$ANDROID_JAR:${f6a}/c2" -d "${f6a}/c1" \
    "${SRC_DIR}/multi_dex_gate_a0_app/dex1/com/bai/fixtures/multidex/Dex1Main.java"
d8 --min-api 28 --lib "$ANDROID_JAR" --output "${f6a}/d1" "${f6a}/c1/com/bai/fixtures/multidex/Dex1Main.class"
d8 --min-api 28 --lib "$ANDROID_JAR" --output "${f6a}/d2" "${f6a}/c2/com/bai/fixtures/multidex/Dex2Helper.class"
cp "${f6a}/d1/classes.dex" "${f6a}/dex/classes.dex"
cp "${f6a}/d2/classes.dex" "${f6a}/dex/classes2.dex"
pack_deterministic_apk \
    "${f6a}/base.apk" "${f6a}/dex" "" "${ABS_OUT}/multi_dex_gate_a0_app.apk"

# 6b. Fixture 6b: multi_dex_shadowed_app.apk (duplicate ShadowedTarget in classes.dex & classes2.dex)
f6b="${WORK_DIR}/f6b"
mkdir -p "$f6b"
link_manifest_and_res \
    "${SRC_DIR}/multi_dex_shadowed_app/AndroidManifest.xml" "" \
    "${f6b}/base.apk" "${f6b}/aapt"
compile_java_to_dex \
    "${SRC_DIR}/multi_dex_shadowed_app/dex1" "${f6b}/c1" "${f6b}/d1"
compile_java_to_dex \
    "${SRC_DIR}/multi_dex_shadowed_app/dex2" "${f6b}/c2" "${f6b}/d2"
mkdir -p "${f6b}/dex"
cp "${f6b}/d1/classes.dex" "${f6b}/dex/classes.dex"
cp "${f6b}/d2/classes.dex" "${f6b}/dex/classes2.dex"
pack_deterministic_apk \
    "${f6b}/base.apk" "${f6b}/dex" "" "${ABS_OUT}/multi_dex_shadowed_app.apk"

# 6c. Fixture 6c: stress_multi_dex_e4.apk (~160k methods across multi-DEX)
f6c="${WORK_DIR}/f6c"
mkdir -p "${f6c}/src"
python3 "${SRC_DIR}/stress_multi_dex_e4/generate_stress_e4.py" "${f6c}/src"
link_manifest_and_res \
    "${SRC_DIR}/stress_multi_dex_e4/AndroidManifest.xml" "" \
    "${f6c}/base.apk" "${f6c}/aapt"
compile_java_to_dex \
    "${f6c}/src" "${f6c}/classes" "${f6c}/dex"
pack_deterministic_apk \
    "${f6c}/base.apk" "${f6c}/dex" "" "${ABS_OUT}/stress_multi_dex_e4.apk"

# Deterministic SHA256SUMS manifest
(
    cd "$ABS_OUT"
    rm -f SHA256SUMS
    mapfile -t artifacts < <(find . -maxdepth 1 -type f ! -name 'SHA256SUMS' -printf '%f\n' | LC_ALL=C sort)
    LC_ALL=C sha256sum "${artifacts[@]}" > SHA256SUMS
)
