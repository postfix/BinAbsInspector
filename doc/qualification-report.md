# BinAbsInspector v1 Qualification Report (Gate G4 Sign-Off)

- **Date**: 2026-12-10
- **Qualified Profiles**:
  - `linux-x86_64-elf-sysv-v1` (ELF64, `x86:LE:64:default`, `gcc` / System V AMD64)
  - `win-x86_64-pe-msx64-v1` (PE64, `x86:LE:64:default`, `windows` / Microsoft x64)
  - `win-x86_32-pe-x86-v1` (PE32, `x86:LE:32:default`, `windows` / x86 `cdecl` / `stdcall`)
- **Host Environment**: Linux x86-64, rootless Podman with cgroup v2 (`memory`, `pids`, `memory.peak`, `memory.oom.group=0`), OpenJDK `25.0.5.1+2-LTS`, Ghidra `12.2_PUBLIC_20261016`, Gradle `9.2.0`, Z3 `4.8.15` (JNI).
- **Pinned Production OCI Worker Image**: `localhost/bai-worker@sha256:f69a8fbc686aa757bcbcbb105a807f017ac37339814b9b3b5b31bf09be44e28b`
- **Design & Specification References**: [BinAbsInspector-SPEC.md](./BinAbsInspector-SPEC.md), [binabsinspector-native-analysis-slicing-design.md](./binabsinspector-native-analysis-slicing-design.md), [SBOM-and-licensing.md](./SBOM-and-licensing.md).

---

## 1. Gate G0 -> Gate G4 Verification Summary

| Suite / Artifact | Gate G0a (Ghidra 10.4 / JDK 17) | Gate G0b (Ghidra 12.2 / JDK 25) | Gate G4 (Final v1 Release) |
| --- | --- | --- | --- |
| `:contract:test` (`-ea`) / `:contract:testAssertionsOff` (`-da`) | N/A | N/A | **18 / 18** (`-ea`), **18 / 18** (`-da`) |
| `:supervisor:test` (`-ea`) / `:supervisor:testAssertionsOff` (`-da`) | N/A | N/A | **22 / 22** (`-ea`), **22 / 22** (`-da`) |
| Root `:test` (`-ea`) / `:testAssertionsOff` (`-da`) | 126 / 126 (`-ea`) | 126 / 126 (`-ea`/`-da`) | **344 / 344** (`-ea`), **344 / 344** (`-da`) |
| **Total Unit Tests** | 126 / 126 | 126 / 126 (`-ea`/`-da`) | **384 / 384** (`-ea`), **384 / 384** (`-da`) |
| Legacy + G1 `:integration` (`-ea` / `-da`) | 81 / 81 (`-ea`) | 81 / 81 (`-ea`/`-da`) | **84 / 84** (`-ea`), **84 / 84** (`-da`) |
| Gate G3 `SlicingAcceptanceTest` (`-ea` / `-da`, 24 independent oracles) | N/A | N/A | **3 / 3 profiles** (`24 / 24` oracles, `-ea` & `-da`) |
| Live Rootless Podman `SupervisorE2ETest` (`BAI_E2E_REQUIRE=true`) | N/A | N/A | **4 / 4 PASSED** (`152.4 s`, host rootless Podman) |
| `compileWorkerScripts` / `buildExtension` / `:supervisor:cliDist` | `buildExtension` Pass | Pass | **PASS** (zero stale JARs, `verifyLocalLibChecksums` Pass) |
| `generateSbom` (CycloneDX 3.6.1) / `javadoc` | N/A | Pass | **PASS** (`build/reports/cyclonedx/bom.{json,xml}`) |
| `gradle/verification-metadata.xml` SHA-256 Verification | N/A | N/A | **PASS** (verified on fresh online `podman build` & offline runs) |
| `bai version` & `bai doctor` (against pinned OCI digest) | N/A | N/A | **EXIT 0** (`ok: true`, all 3 profile images verified) |

---

## 2. JaCoCo Code Coverage (Gate G4 >= 85% Branch Target)

Measured via `./gradlew :contract:jacocoTestReport :supervisor:jacocoTestReport :jacocoTestReport`:

| Module / Package / Class | Branch Coverage | Line Coverage | Gate G4 Target (`>= 85%` branch) |
| --- | --- | --- | --- |
| `:contract` (entire module) | **95.03%** (`497 / 523`) | **98.10%** (`1083 / 1104`) | PASS |
| `:supervisor` (entire module) | **85.23%** (`600 / 704`) | **88.57%** (`1371 / 1548`) | PASS |
| `com.bai.worker` (entire package) | **88.72%** (`299 / 337`) | **98.08%** (`715 / 729`) | PASS |
| `com.bai.dep` (entire package) | **85.21%** (`1873 / 2198`) | **96.59%** (`2917 / 3020`) | PASS |
| `com.bai.checkers.CheckerExecutionResult` | **100.00%** (`26 / 26`) | — | PASS |
| `com.bai.checkers.CheckerDescriptor` | **100.00%** (`24 / 24`) | — | PASS |
| `com.bai.checkers.CheckerContext` | **97.12%** (`101 / 104`) | — | PASS |
| `com.bai.checkers.BenignArithmeticPropertyChecker` | **91.38%** (`106 / 116`) | — | PASS |
| `com.bai.checkers.CheckerRunner` | **87.86%** (`246 / 280`) | — | PASS |
| Root Ghidra extension (including legacy untouched code) | 59.60% (`8882 / 14903`) | 77.34% (`16051 / 20753`) | Baseline recorded |

---

## 3. Live Rootless Podman CLI Verification on Real Vulnerable Binaries

Executed end-to-end via `./supervisor/build/cliDist/bin/bai analyze` against the pinned OCI worker image `localhost/bai-worker@sha256:f69a8fbc686aa757bcbcbb105a807f017ac37339814b9b3b5b31bf09be44e28b` with rootless Podman containment (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--userns=keep-id`, private disk-backed staging):

| Profile | Binary / Entry | Checker(s) | Exit Code | Assessment | Wall Time (`ms`) | Peak Memory (`MiB`) | Workspace (`KiB`) | Key Observations & Diagnostics |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `linux-x86_64-elf-sysv-v1` | `cwe_134_x64_gcc.out` (`main` @ `0x10064a`, `C_MAIN`) | `cwe134` | `0` | `COMPLETE` | `12,587` | `375.8` | `1,348.4` | **`CWE-134`** at `0x100681:2` (`argv` -> `snprintf()` format string); `0` diagnostics |
| `linux-x86_64-elf-sysv-v1` | `cwe_787_x64_gcc.out` (`main` @ `0x100624`, `C_MAIN`) | `memory_corruption` | `0` | `COMPLETE` | `12,487` | `387.7` | `1,320.5` | **`CWE-787`** Stack OOB Write in `set_idx` (`0x10061f:1`, `cs=['0x100667']`) & `main` (`0x10064f:2`); `0` diagnostics |
| `linux-x86_64-elf-sysv-v1` | `cwe_416_x64_gcc.out` (`main` @ `0x1006da`, `C_MAIN`) | `memory_corruption` | `4` | `INCOMPLETE` | `12,375` | `383.6` | `1,369.3` | **`CWE-416`** UAF Write (`0x100737:1`) & UAF Read (`0x10073e:0`) + `INDETERMINATE` **`CWE-476`** (`MAY_BE_NULL` on unchecked `malloc`) |
| `win-x86_64-pe-msx64-v1` | `vuln_pe64.exe` (`vuln_oob` @ `0x14000147b`, `GENERIC`) | `memory_corruption` | `0` | `COMPLETE` | `17,186` | `470.3` | `2,488.5` | **`CWE-787`** Stack OOB Write in `set_idx` (`0x140001450`, `cs=['0x1400014bf']`) & `vuln_oob`; `0` diagnostics |
| `win-x86_64-pe-msx64-v1` | `vuln_pe64.exe` (`vuln_uaf` @ `0x1400014cd`, `GENERIC`) | `memory_corruption` | `4` | `INCOMPLETE` | `20,195` | `415.4` | `2,491.8` | **`CWE-416`** UAF Write (`0x140001524:1`) & UAF Read (`0x14000152b:0`) + `INDETERMINATE` **`CWE-476`** (`MAY_BE_NULL`) |
| `win-x86_64-pe-msx64-v1` | `cwe_416_pe64.exe` (`main` @ `0x140001450`, `C_MAIN`) | `memory_corruption` | `4` | `INCOMPLETE` | `93,065` | `532.3` | `2,912.8` | Detected both **`CWE-416`** UAFs (`0x1400014b3`, `0x1400014ba`) + `CWE-476`; MinGW `__main()` CRT hit `_onexit` + `solver_total_ms` cap (`INCOMPLETE`) |
| `win-x86_32-pe-x86-v1` | `vuln_pe32.exe` (`vuln_oob` @ `0x40150a`, `GENERIC`) | `memory_corruption` | `0` | `COMPLETE` | `21,583` | `427.4` | `2,263.9` | **`CWE-787`** Stack OOB Write in `set_idx` (`0x401505:1`, `cs=['0x401550']`) & `vuln_oob` (`0x401533:2`); `0` diagnostics |
| `win-x86_32-pe-x86-v1` | `vuln_pe32.exe` (`vuln_uaf` @ `0x40155a`, `GENERIC`) | `memory_corruption` | `0` | `COMPLETE` | `23,845` | `489.7` | `2,263.2` | Completed with `0` diagnostics; see §4 note on MinGW PE32 `_malloc`/`_free` IAT stub heap tracking |

### Live Containment & CLI Contract Verification (`SupervisorE2ETest`, `4/4 PASSED`)
- `testAnalyzeEmptyCheckersAndSlicesExitZeroWithZ3JniAndCleanStaging`: Verified live Z3 JNI inside OCI container, exit `0`, canonical report, and zero stale staging directories.
- `testAnalyzeLiveBenignCheckerAndExplicitSliceExitZeroInPhase4`: Verified live Phase 4 `benign_arithmetic_property` checker + explicit `NATIVE_OP_SEED` backward slice request, exit `0`, `COMPLETE`, zero stale staging directories.
- `testConcurrentIndependentWorkersLeaveZeroStaleStagingDirs`: Verified two concurrent rootless Podman workers running simultaneously without staging or container-name interference and leaving zero stale directories.
- `testExitTwoAndExitThreeFailureModesAndCleanStaging`: Verified corrupt input returns exit `2` (`INVALID_INPUT`, terminal `NOT_ASSESSED` report) and profile mismatch returns exit `3` (`PROFILE_MISMATCH`, terminal `NOT_ASSESSED` report), both with clean staging teardown.

---

## 4. Documented Limitations & Post-v1 Backlog

Tracked in [BACKLOG.md](./BACKLOG.md):
1. **MinGW CRT `__main()` / `_onexit` & PE32 `_malloc` IAT heap-tracking refinement**: Entering `main` in MinGW-compiled PE64/PE32 executables invokes MinGW's injected `__main()` CRT hook (`_onexit`), which is intentionally unmodeled and degrades `MODELS`/`SOLVER` to `INCOMPLETE` (exit `4`) rather than silently dropping effects; additionally, MinGW PE32 `cdecl` `_malloc`/`_free` IAT stub heap tracking on `vuln_uaf` is tracked for refinement in [BACKLOG.md](./BACKLOG.md).
2. **Intra-frame stack sub-object bounds**: `MemoryCorruption` checks `Local.frameExtent` (reporting `INDETERMINATE` with `UNKNOWN_SUBOBJECT_EXTENT` for indexed intra-frame sub-objects rather than assuming source-level struct/array boundaries).
3. **Loop numeric ranges & linear relations**: Raw P-code + `KSet`/region widening (`K = 50` default) widens unbounded loop induction variables to `TOP`; range/relational domain extensions are tracked for a future version.
4. **Additional target platforms**: macOS Mach-O (`darwin-arm64-macho-v1`, `darwin-x86_64-macho-v1`, Universal/Fat Mach-O), Android APK/DEX + `arm64-v8a` JNI (design under review in [binabsinspector-android-analysis-platform-design.md](./binabsinspector-android-analysis-platform-design.md)), and additional Linux ELF architectures (`x86-32`, `ARMv7`, `AArch64`) are tracked in [BACKLOG.md](./BACKLOG.md).

---

## 5. Gate G4 Sign-Off Verdict

**PASS.** All Gate G0–G4 build, `-ea`/`-da` test, 24-oracle multi-profile slicing, JaCoCo `>= 85%` branch coverage, CycloneDX SBOM, Gradle dependency SHA-256 verification, and live rootless Podman E2E acceptance criteria are satisfied across `linux-x86_64-elf-sysv-v1`, `win-x86_64-pe-msx64-v1`, and `win-x86_32-pe-x86-v1`.
