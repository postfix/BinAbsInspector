#!/usr/bin/env python3
"""Generates deterministic malformed APKs (zip_bomb.apk, truncated.apk, janus.apk)."""
import os
import sys
import zipfile


def fixed_zip_info(name: str, compress_type: int) -> zipfile.ZipInfo:
    zi = zipfile.ZipInfo(filename=name, date_time=(1980, 1, 1, 0, 0, 0))
    zi.compress_type = compress_type
    zi.external_attr = 0o644 << 16
    return zi


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("Usage: make_malformed_apks.py <base_valid_apk> <out_dir>")

    base_apk = sys.argv[1]
    out_dir = sys.argv[2]

    with zipfile.ZipFile(base_apk, "r") as zf:
        manifest_bytes = zf.read("AndroidManifest.xml")
        dex_bytes = zf.read("classes.dex")

    # 1. zip_bomb.apk: 2 MiB compressible zero payload (> 100:1 ratio) in resources.arsc
    bomb_path = os.path.join(out_dir, "zip_bomb.apk")
    with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr(fixed_zip_info("AndroidManifest.xml", zipfile.ZIP_DEFLATED), manifest_bytes)
        zf.writestr(fixed_zip_info("classes.dex", zipfile.ZIP_STORED), dex_bytes)
        zf.writestr(fixed_zip_info("resources.arsc", zipfile.ZIP_DEFLATED), b"\x00" * (2 * 1024 * 1024))

    # 2. truncated.apk: truncated mid-file
    with open(base_apk, "rb") as f:
        raw_base = f.read()
    trunc_path = os.path.join(out_dir, "truncated.apk")
    with open(trunc_path, "wb") as f:
        f.write(raw_base[: max(32, len(raw_base) // 2)])

    # 3. janus.apk: prepended DEX header/payload before PK\x03\x04
    janus_path = os.path.join(out_dir, "janus.apk")
    with open(janus_path, "wb") as f:
        f.write(dex_bytes)
        f.write(raw_base)


if __name__ == "__main__":
    main()
