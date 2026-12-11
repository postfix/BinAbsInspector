#!/usr/bin/env python3
"""Generates synthetic Java sources near MAX_DEX_METHODS (~160k methods) for Checkpoint E4."""
import os
import sys

NUM_CLASSES = 40
METHODS_PER_CLASS = 4000  # 40 * 4000 = 160,000 methods across 3+ DEX files


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: generate_stress_e4.py <src_out_dir>")

    out_dir = sys.argv[1]
    pkg_dir = os.path.join(out_dir, "com", "bai", "fixtures", "stresse4")
    os.makedirs(pkg_dir, exist_ok=True)

    with open(os.path.join(pkg_dir, "StressMainActivity.java"), "w", encoding="utf-8") as f:
        lines = [
            "package com.bai.fixtures.stresse4;",
            "import android.app.Activity;",
            "import android.os.Bundle;",
            "public class StressMainActivity extends Activity {",
            "    @Override",
            "    protected void onCreate(Bundle savedInstanceState) {",
            "        super.onCreate(savedInstanceState);",
            "        int acc = 0;",
        ]
        for c in range(NUM_CLASSES):
            lines.append(f"        acc += StressShard{c:02d}.m0000(acc);")
        lines.extend([
            "        if (acc < 0) { setTitle(\"neg\"); }",
            "    }",
            "}",
        ])
        f.write("\n".join(lines) + "\n")

    for c in range(NUM_CLASSES):
        cls_path = os.path.join(pkg_dir, f"StressShard{c:02d}.java")
        with open(cls_path, "w", encoding="utf-8") as f:
            f.write("package com.bai.fixtures.stresse4;\n")
            f.write(f"public final class StressShard{c:02d} {{\n")
            for m in range(METHODS_PER_CLASS):
                f.write(f"    public static int m{m:04d}(int x) {{ return x + {m}; }}\n")
            f.write("}\n")


if __name__ == "__main__":
    main()
