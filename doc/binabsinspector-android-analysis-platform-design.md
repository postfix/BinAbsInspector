# BinAbsInspector Android Analysis Platform (Native arm64-v8a + DEX)

*   **Author:** OKF Workspace
*   **Status:** Draft
*   **Date:** 2026-12-10

--------------------------------------------------------------------------------

## Overview

This design extends BinAbsInspector's local, deterministic, container-isolated static analysis platform to analyze Android applications (`.apk`) and Android native shared libraries (`arm64-v8a` `.so`). It uses a hybrid two-engine, two-worker architecture governed by one versioned `:contract` schema and one `:supervisor` host CLI:

1.  **Containerized APK Intake (Google APK Analyzer):** Untrusted `.apk` files are never parsed on the host. Inside a lightweight, read-only, network-isolated rootless Podman worker (`:dex-worker`), Google's official Android APK Analyzer (`com.android.tools.apkparser:apkanalyzer` and `binary-resources`, Apache 2.0) produces a bounded APK file inventory, decodes binary `AndroidManifest.xml` (components, intent filters, permissions, SDK versions), decodes `resources.arsc` (`@string`, `@xml` security configs), and indexes DEX classes/methods.
2.  **Pure-DEX Static Analysis Engine (SootUp):** Inside the same `:dex-worker` container, SootUp (`Jimple` + `StaticSingleAssignmentFormer`, `ViewTypeHierarchy`, CHA/RTA call graphs, backed by open-source AOSP framework stubs and gated by a DEX frontend qualification check) consumes `classes*.dex` and APK Analyzer's decoded manifest/resource facts to model Android component lifecycles (`Activity`, `Service`, `BroadcastReceiver`, `ContentProvider`, `Intent`/URI/Binder flows), run compiled Java pure-DEX vulnerability checkers, and answer typed DEX slice queries under a dedicated `DEX_STMT`/`DEX_METHOD`/`ANDROID_COMPONENT` identity namespace.
3.  **Qualified Android `arm64-v8a` Native Engine:** In a separate rootless Podman container reusing BinAbsInspector's existing Ghidra `12.2` + Raw P-code + `KSet`/region + Z3 worker image, an `android-aarch64-elf-aapcs64-v1` profile adds multi-entry JNI discovery (`Java_*` exports and `JNI_OnLoad`/`RegisterNatives`), a synthetic `JNIEnv*` vtable region model with explicit separation between Java callbacks and managed-state accesses, and Android Bionic/FORTIFY libc models (`__memcpy_chk`, `__strcpy_chk`, `__sprintf_chk`, `__android_log_print`, `dlopen`/`dlsym`, `mmap`).
4.  **One-Way Cross-Language JNI Bridge:** `:supervisor` validates bounded `jni-seeds.json` handoff summaries and SHA-256-verified extracted `lib/arm64-v8a/*.so` files from `:dex-worker`, stages them read-only into the native worker, and merges DEX, native, and stitched `JNI_CALL_ARG` / `JNI_CALL_RETURN` edges into one atomic `AnalysisReport` (`schema_version: 2`).

## The Problem

Modern Android applications combine Java/Kotlin bytecode (`classes*.dex`) with C/C++ shared libraries (`lib/arm64-v8a/*.so`) loaded via `System.loadLibrary` and invoked through JNI. Security defects occur in three places:

1.  **Pure-DEX Android surfaces:** Exported `Activity`/`Service`/`BroadcastReceiver`/`ContentProvider` components without permission checks, `Intent` and deep-link redirection, unsafe `WebView` JavaScript bridges or `file://` access, `ContentProvider` path traversal and SQL injection, weak cryptography/TLS configuration, and hardcoded secrets.
2.  **Native `arm64-v8a` JNI libraries:** Stack/heap buffer overflows (`CWE-119`, `CWE-125`, `CWE-787`), use-after-free and double-free (`CWE-415`, `CWE-416`), null-pointer dereference (`CWE-476`), and integer overflow/underflow (`CWE-190`, `CWE-191`) in C/C++ code processing untrusted input.
3.  **Cross-boundary Java/JNI -> Native flows:** Untrusted data entering through an exported Android component (`Intent` extra, URI, WebView message) passes into a `native` method, crosses JNI via `(*env)->GetStringUTFChars` or `GetByteArrayElements`, and triggers memory corruption in native code.

BinAbsInspector v1 analyzes standalone Linux ELF64 and Windows PE64/PE32 executables from a single configured entry point. It cannot unpack APKs, decode binary Android manifests or resources, analyze DEX bytecode, discover JNI entry points, or model `JNIEnv*` vtable dispatch.

Running DEX bytecode through Ghidra's Dalvik Sleigh lifter into BinAbsInspector's existing Raw P-code + `KSet` engine does not solve this problem. Dalvik is a managed, typed, object-oriented virtual machine whose core operations (`invoke-virtual`, `invoke-interface`, `new-instance`, `iget-object`/`iput-object`, `check-cast`, exception dispatch) lower in Ghidra to `CALLOTHER` and `CPOOLREF` P-code operations. In BinAbsInspector's byte-addressable abstract domain, those operations trigger `UNSUPPORTED_PCODE_OP` and `clobberWritable`, erasing precision while losing class hierarchies, virtual dispatch, and Android component lifecycles. Conversely, pure-DEX tools treat `native` methods as opaque sinks, and standalone native analyzers treat every `(*env)->...` call as an unresolved indirect call (`CALLIND`), causing `clobberWritable` across every JNI function.

## Goals

1.  **Contained APK Intake via Google APK Analyzer:** Unpack and inspect untrusted `.apk` artifacts strictly inside the read-only, network-isolated rootless Podman `:dex-worker` container (zero host ZIP/AXML/DEX parsing). Reuse Google's official APK Analyzer (`com.android.tools.apkparser:apkanalyzer` + `binary-resources`, Apache 2.0) to produce bounded file inventories, decoded `AndroidManifest.xml` metadata (components, exported flags, intent filters, permissions, `minSdk`/`targetSdk`, `debuggable`, `allowBackup`, `networkSecurityConfig`), decoded `resources.arsc` values, and DEX class/method inventories, enforcing strict zip-bomb, entry-count, decompressed-size, and `workspace_bytes` caps.
2.  **Pure-DEX Static Analysis, Lifecycle Modeling, and Slicing via SootUp:** Analyze multi-DEX bytecode (`classes*.dex`) using SootUp (`Jimple` + `StaticSingleAssignmentFormer`, `ViewTypeHierarchy`, CHA/RTA call graphs, open-source AOSP framework stubs) subject to an explicit DEX frontend qualification gate (`A0`/`A2`). Model Android component lifecycle entrypoints (`Activity`, `Service`, `BroadcastReceiver`, `ContentProvider`) and compiled Java checkers covering:
    *   Exported component access control and unprotected `Intent`/deep-link handling,
    *   `WebView` security (`addJavascriptInterface`, `setAllowFileAccessFromFileURLs`, mixed content, custom `WebViewClient` SSL bypass),
    *   `ContentProvider` path traversal (`openFile`) and SQL injection (`query`),
    *   Insecure cryptography/TLS (ECB mode, static IV/key, weak hashes, trust-all `X509TrustManager`, cleartext traffic in `network_security_config`),
    *   Hardcoded secrets/credentials in DEX constants and decoded string resources.
    Expose typed forward/backward DEX dependency slicing under a dedicated `DEX_STMT`/`DEX_METHOD`/`ANDROID_COMPONENT` identity namespace.
3.  **Qualified Android `arm64-v8a` Native JNI Profile (`android-aarch64-elf-aapcs64-v1`):** Qualify AArch64 Android ELF shared libraries (`ET_DYN`) on BinAbsInspector's Ghidra `12.2` + Raw P-code + `KSet` + Z3 engine by adding:
    *   A synthetic `JNIEnv*` vtable region model resolving buffer/string/array JNI functions (`GetStringUTFChars`, `ReleaseStringUTFChars`, `GetStringUTFLength`, `GetByteArrayElements`, `ReleaseByteArrayElements`, `GetArrayLength`, `NewStringUTF`, `NewByteArray`, `GetByteArrayRegion`, `SetByteArrayRegion`), reflective lookup metadata (`FindClass`, `GetMethodID`, `GetFieldID`), `RegisterNatives`, and explicitly categorized conservative barriers separating Java method invocations (`Call*Method`, `CallStatic*Method`, `CallNonvirtual*Method`, `NewObject`) from managed heap/static mutations (`Set*Field`, `SetStatic*Field`) and reads (`Get*Field`, `GetStatic*Field`),
    *   Multi-entry JNI discovery across exported `Java_*` symbols and `JNI_OnLoad` -> `RegisterNatives(env, clazz, JNINativeMethod*, n)` tables,
    *   Android Bionic and FORTIFY libc models (`__memcpy_chk`, `__memmove_chk`, `__memset_chk`, `__strcpy_chk`, `__strncpy_chk`, `__sprintf_chk`, `__snprintf_chk`, `__android_log_print`, `dlopen`, `dlsym`, `mmap`).
4.  **One-Way Cross-Language JNI Bridge & Versioned Contract:** Match DEX `native` method declarations and `System.loadLibrary(...)` calls to `arm64-v8a` `Java_*` and `RegisterNatives` targets via a validated intermediate `jni-seeds.json` contract. Propagate typed argument/taint summaries from DEX callers into native `RunSession` entry assumptions, stitch `JNI_CALL_ARG` / `JNI_CALL_RETURN` edges in a backward-compatible `:contract` v2 report schema (`schema_version: 2`), and enforce fail-closed `COMPLETE` / `INCOMPLETE` / `NOT_EVALUATED` / `ERROR` rollups where unmodeled JNI boundaries are never represented as safety proof.
5.  **Decoupled Qualification Gates & GPLv3 SBOM Hygiene:** Gate delivery independently across five testable milestones — `A0` (SootUp APK frontend + AOSP stub qualification gate), `A1` (`arm64-v8a` standalone `.so` + `JNIEnv*`/Bionic), `A2` (containerized APK Analyzer intake + pure-DEX SootUp analysis/slicing), `A3` (one-way DEX -> Native JNI bridge), and `A4` (full two-worker containerized APK E2E) — verified against independently labeled Android NDK/APK fixtures with CycloneDX SBOM and GPLv3 license compatibility checks covering all new dependencies.

## Non-Goals

*   **No dynamic analysis or device execution:** Target APKs and `.so` libraries are never installed, executed, emulated (no Android Emulator/ADB), or instrumented (no Frida).
*   **No 32-bit ARM (`armeabi-v7a`), Android x86, or Android x86-64 native `.so` qualification in this phase:** Only `arm64-v8a` (AArch64) native libraries are qualified initially; APKs containing only non-`arm64-v8a` `.so` libraries report an explicit native `NOT_EVALUATED` / `UNSUPPORTED_ABI_ONLY` diagnostic while still completing pure-DEX analysis when requested.
*   **No Dalvik analysis via Ghidra Raw P-code:** Ghidra's Dalvik Sleigh processor is not used for DEX dataflow or vulnerability checking.
*   **No native-to-Java re-entrant DEX pass in MVP:** Native calls to `Call*Method`, `Set*Field`, and `Get*Field` are modeled as distinct conservative barriers emitting explicit `INCOMPLETE` diagnostics rather than launching a second re-entrant DEX pass (deferred pending controlled benchmark evaluation).
*   **No APK version comparison CLI (`bai diff`) in this release:** CLI stays scoped to `version`, `doctor`, and `analyze`; `bai diff` (reusing APK Analyzer's comparison API) is deferred to a post-Gate-A4 release.
*   **No unpacking of encrypted/packed apps or dynamic code loading:** Commercial DEX packers, encrypted runtime payloads, network-fetched `DexClassLoader` code, and obfuscated native packers are out of scope and fail closed with explicit `INCOMPLETE` diagnostics (`DYNAMIC_CODE_LOADING_UNRESOLVED`).
*   **No proprietary Android SDK binary redistribution:** Framework type stubs required by SootUp are built strictly from Apache-2.0 AOSP public API stubs, never copied from proprietary Android SDK `android.jar` packages.
*   **No host-side APK inspection:** The host `:supervisor` never opens or decompresses `.apk` ZIP entries; all archive parsing runs inside the rootless Podman `:dex-worker` container under memory, PID, workspace, and wall-time limits.

## Open Questions

None. All four architectural questions (two-worker container topology, SootUp DEX IR with Gate `A0` qualification + `smali-dexlib2` fallback, one-way JNI bridge with distinct callback vs. managed-state barriers, and deferring `bai diff` post-Gate-A4) have been resolved by the author and locked into the Technical Plan below.

## Critical User Journeys (CUJs)

### CUJ 1: Cross-Boundary Java/JNI -> Native `arm64-v8a` Buffer Overflow Audit

*   **Given**: A host with rootless Podman, cgroup v2 delegation, pinned `bai` CLI distribution (pinning both `:dex-worker` and native Ghidra/Z3 worker digests), and a local target `sample-jni.apk` containing an exported `MainActivity` that reads `getIntent().getStringExtra("payload")`, passes it to `native void parseNative(String data)`, and bundles `lib/arm64-v8a/libparser.so` implementing `Java_com_example_MainActivity_parseNative` (`GetStringUTFChars` -> `strcpy` into a fixed stack buffer).
*   **When**: The analyst runs `bai analyze --input ./sample-jni.apk --config ./android-apk-config.json --output ./report.json` with `profile_id: "android-apk-arm64-v1"` and both DEX and native checkers enabled (plus an optional backward slice request from the `strcpy` call site).
*   **Then**:
    1.  The host `:supervisor` validates config/limits without opening the APK, stages `sample-jni.apk` read-only into Container 1 (`:dex-worker`), and enforces `--network=none`, `--read-only`, `--memory`, `--pids-limit`, and wall-time caps.
    2.  Inside Container 1, Google APK Analyzer decodes `AndroidManifest.xml` (identifying `MainActivity` as exported), inventories `classes.dex` and `lib/arm64-v8a/libparser.so`, and extracts `libparser.so` into bounded `/run/work/extracted-native/` with SHA-256 hashes.
    3.  SootUp lifts `classes.dex` into Jimple SSA, traces the tainted `Intent` extra from `MainActivity.onCreate` to `parseNative(String)`, resolves `System.loadLibrary("parser")` -> `libparser.so`, and emits `dex-candidate.json` plus `jni-seeds.json`.
    4.  `:supervisor` validates `dex-candidate.json`, `jni-seeds.json`, and `libparser.so`'s SHA-256, then stages `libparser.so` + `jni-seeds.json` read-only into Container 2 (Ghidra `12.2` + Z3 native worker).
    5.  Container 2 resolves `Java_com_example_MainActivity_parseNative`, seeds `jstring` taint provenance, runs Ghidra `12.2` + `KSet` + `JNIEnv*` modeling, and emits `native-candidate.json`.
    6.  `:supervisor` merges both validated candidates, stitches `JNI_CALL_ARG` edges, cleans up all staging directories in `finally`, and atomically commits `./report.json` (`schema_version: 2`, exit `0` when all obligations are `COMPLETE`, or exit `4` if any unmodeled JNI barrier marks an obligation `INCOMPLETE`).

### CUJ 2: Pure-DEX Android Vulnerability Audit (No Native Libraries)

*   **Given**: A local `pure-dex-app.apk` with no `lib/arm64-v8a/*.so` files, containing an exported `ContentProvider` with path traversal in `openFile`, a `WebView` with `addJavascriptInterface` + `setAllowFileAccessFromFileURLs(true)`, and an AES/ECB cipher call.
*   **When**: The analyst runs `bai analyze --input ./pure-dex-app.apk --config ./android-dex-config.json --output ./report.json`.
*   **Then**:
    1.  Container 1 (`:dex-worker`) decodes `AndroidManifest.xml`, `resources.arsc`, and DEX inventory via Google APK Analyzer and finds zero `arm64-v8a` `.so` targets.
    2.  `:supervisor` skips Container 2 completely (no Ghidra/Z3 container launch or memory allocation; native section reports `NOT_EVALUATED` with diagnostic `NO_QUALIFIED_NATIVE_LIBS` without degrading a pure-DEX-only config).
    3.  SootUp + pure-DEX checkers publish deduplicated, canonically ordered observations (`DEX_STMT`/`ANDROID_COMPONENT` locations) and deterministic DEX slice results, committing a schema-valid `./report.json` with exit `0`.

### CUJ 3: Standalone Android `arm64-v8a` `.so` Library Analysis

*   **Given**: A standalone AArch64 Android NDK shared library `libcrypto_jni.so` exporting `JNI_OnLoad` (registering two native functions via `(*env)->RegisterNatives`) and calling Bionic `__memcpy_chk` and `GetByteArrayElements`.
*   **When**: The analyst runs `bai analyze --input ./libcrypto_jni.so --config ./android-arm64-so-config.json --output ./report.json` with `profile_id: "android-aarch64-elf-aapcs64-v1"`.
*   **Then**:
    1.  `:supervisor` bypasses Container 1 and stages `libcrypto_jni.so` directly into Container 2 (native worker).
    2.  Container 2 validates ELF64 AArch64 `ET_DYN`, analyzes `JNI_OnLoad` to extract `JNINativeMethod` table entries passed to `RegisterNatives`, and runs per-entry native analysis under `JNIEnv*` vtable and Bionic/FORTIFY models.
    3.  Native memory corruption findings, obligations, and slices are committed to `./report.json` with exit `0` (complete) or `4` (incomplete).

### CUJ 4: Fail-Closed Handling of Malformed APKs, Zip Bombs, Missing ABIs, and Unmodeled JNI Boundaries

*   **Given**: Either (a) a truncated or zip-bomb `.apk` exceeding decompressed-byte, compression-ratio, or entry-count caps, (b) an APK bundling only `lib/armeabi-v7a/libfoo.so` (no `arm64-v8a`), (c) an APK calling `DexClassLoader` or dynamically computing `RegisterNatives` targets, or (d) a native `.so` calling `(*env)->CallVoidMethod` or `(*env)->SetIntField`.
*   **When**: The analyst runs `bai analyze` against each artifact.
*   **Then**:
    1.  For (a), Container 1's bounded APK unpacker aborts without touching host files; `:supervisor` cleans up staging and exits with `2` (`INVALID_INPUT`) or `5` (`WORKSPACE_LIMIT_EXCEEDED`), publishing zero partial reports.
    2.  For (b), Container 1 records `UNSUPPORTED_ABI_ONLY` and skips native extraction; `:supervisor` marks native `NOT_EVALUATED` (exit `4` if native analysis was required by config, or exit `0` for a pure-DEX-only config).
    3.  For (c), `:dex-worker` / native worker emit `DYNAMIC_CODE_LOADING_UNRESOLVED` / `UNRESOLVED_JNI_REGISTRATION` without fabricating targets, downgrading affected obligations to `INCOMPLETE` (exit `4`).
    4.  For (d), the native `JNIEnv*` model emits `JNI_CALLBACK_UNMODELED` (for `CallVoidMethod`) and `JNI_MANAGED_STATE_MUTATION_UNMODELED` (for `SetIntField`) as distinct diagnostics, marks affected cross-boundary obligations `INCOMPLETE`, and exits `4` (never presenting the unmodeled boundary as proof of safety).

## Technical Plan (Architecture)

### 1. Module & Dependency DAG

Implementation preserves v1's strict one-way Gradle dependency DAG and adds one new pure-Java subproject (`:dex-worker`) with zero Ghidra or Z3 dependencies:

```text
  :supervisor  ───────────────────────►  :contract  (pure Java 21, zero Ghidra/Z3/SootUp)
                                            ▲
  :dex-worker  ─────────────────────────────┤  (pure Java 21/25: Google APK Analyzer + SootUp + AOSP stubs)
                                            │
  root (Ghidra 12.2 + Z3 native engine) ────┘  (adds com.bai.android.* JNI/Bionic extensions)
```

*   **`:contract`** gains additive `schema_version: 2` Android/DEX/JNI DTOs, identities, schemas, and two new profile manifests (`android-apk-arm64-v1.json`, `android-aarch64-elf-aapcs64-v1.json`) while preserving full backward compatibility with all three v1 binary profiles (`linux-x86_64-elf-sysv-v1`, `win-x86_64-pe-msx64-v1`, `win-x86_32-pe-x86-v1`).
*   **`:dex-worker`** runs inside its own lightweight OCI image (`Dockerfile.dex-worker`), isolating Android APK parsing and SootUp heap usage completely from Ghidra `12.2` and Z3.
*   **Root native engine** keeps `InterSolver.run()` pure (zero `com.bai.checkers` imports) and adds `com.bai.env.region.JniEnvRegion`, `com.bai.env.funcs.android.*` (`JniModels`, `BionicFortifyModels`), and `com.bai.worker.JniEntryCoordinator` for `android-aarch64-elf-aapcs64-v1`.
*   **`:supervisor`** orchestrates single-stage runs (v1 ELF/PE binaries, standalone `arm64-v8a` `.so`, pure-DEX APKs) and two-stage pipelines (`APK -> :dex-worker -> native worker`) with independent cgroup v2 memory/PID/wall-time enforcement per container.

### 2. Two-Worker Execution Architecture & Data Flow

```text
Host (untrusted APK bytes NEVER parsed here)
┌────────────────────────────────────────────────────────────────────────────┐
│  bin/bai -> :supervisor (AnalyzeCommand / AndroidPipelineCoordinator)      │
│   1. Validate config, profile manifest, limits, and runtime-pins.json      │
│   2. Stage input read-only into private disk-backed staging directory      │
└──────────────────┬──────────────────────────────────────┬──────────────────┘
                   │ (APK profile)                        │ (standalone .so or
                   ▼                                      │  extracted arm64 .so)
┌─────────────────────────────────────────┐               │
│ Container 1: localhost/bai-dex-worker   │               │
│ Rootless Podman: --network=none         │               │
│ --read-only --memory --pids-limit       │               │
│                                         │               │
│  [BoundedApkUnpacker] (zip-bomb caps)   │               │
│         │                               │               │
│         ▼                               │               │
│  [Google APK Analyzer] (Apache 2.0)     │               │
│   - file inventory + SHA-256            │               │
│   - AndroidManifest.xml decode          │               │
│   - resources.arsc (@string/@xml)       │               │
│   - DEX class/method index              │               │
│         │                               │               │
│         ▼                               │               │
│  [SootUp DexIrProvider] (Jimple SSA)    │               │
│   + AOSP open stubs + CHA/RTA CG        │               │
│   - AndroidLifecycleHarness             │               │
│   - DexDependencyExtractor & Slicer     │               │
│   - DexCheckerRunner (6 pure-DEX rules) │               │
│   - JniSeedExtractor                    │               │
│         │                               │               │
│  Outputs (bounded in /run/work):        │               │
│   • dex-candidate.json                  │               │
│   • jni-seeds.json                      │               │
│   • extracted-native/lib*.so (arm64)    │               │
└──────────────────┬──────────────────────┘               │
                   │                                      │
                   ▼ :supervisor validates                │
                     dex-candidate.json, jni-seeds.json,  │
                     & extracted .so SHA-256 digests      │
                   │                                      │
                   │ (if arm64-v8a .so present & enabled) │
                   └──────────────────────────────────────▼
                                  ┌──────────────────────────────────────────┐
                                  │ Container 2: localhost/bai-worker        │
                                  │ (Existing Ghidra 12.2 + Z3 image)        │
                                  │ Rootless Podman: --network=none          │
                                  │ --read-only --memory --pids-limit        │
                                  │                                          │
                                  │  Mounts RO: target.so + jni-seeds.json   │
                                  │  [BinAbsInspectorPreAnalysis]            │
                                  │   - Validate ELF64 AArch64 ET_DYN        │
                                  │  [JniEntryCoordinator + WorkerRunner]    │
                                  │   - Analyze JNI_OnLoad -> RegisterNatives│
                                  │   - Resolve Java_* exports + seed inputs │
                                  │   - InterSolver + JniEnvRegion +         │
                                  │     BionicFortifyModels + Z3             │
                                  │   - SliceService + CheckerRunner         │
                                  │  Output (bounded in /run/work):          │
                                  │   • candidate.json (per .so library)     │
                                  └────────────────────┬─────────────────────┘
                                                       ▼
Host :supervisor (ReportPublisher / AndroidReportMerger)
  1. Read & validate all native candidates against strict JSON Schema
  2. Stitch JNI_CALL_ARG / JNI_CALL_RETURN edges across namespaces
  3. Roll up DEX + Native + JNI_BRIDGE obligations -> COMPLETE/INCOMPLETE/NOT_ASSESSED
  4. Clean up all staging directories in finally
  5. Atomically publish AnalysisReport (schema_version: 2) to --output
```

**Containment and failure-isolation invariants across the two containers:**

*   Each container runs under its own cgroup v2 memory cap, PID limit, workspace quota, and wall-time deadline carved from the run's global `limits` (`limits.wall_time_ms` is tracked monotonically by `:supervisor`; Container 2 receives the remaining wall-time budget minus termination grace).
*   If Container 2 OOMs or crashes on one `.so` library, `:supervisor` records a `WORKER_CRASHED` / `MEMORY_LIMIT_EXCEEDED` failure for that library without losing already-validated `dex-candidate.json` diagnostics; per v1 rules, any worker crash or unbudgeted limit breach fails the run cleanly (exit `5`) unless explicitly configured for per-library soft isolation (default: fail closed, exit `5`).
*   When an APK has zero `lib/arm64-v8a/*.so` files (CUJ 2), `:supervisor` never starts Container 2.
*   When `--input` is a standalone `.so` under `android-aarch64-elf-aapcs64-v1` (CUJ 3), `:supervisor` never starts Container 1.

### 3. Contract & Schema Extensions (`:contract` v2)

All v1 schemas (`schema_version: 1`) remain valid and unchanged for `linux-x86_64-elf-sysv-v1`, `win-x86_64-pe-msx64-v1`, and `win-x86_32-pe-x86-v1`. Android profiles use `schema_version: 2` (additive sections, `additionalProperties: false`):

1.  **New Profile Manifests (`contract/src/main/resources/profiles/`):**
    *   `android-apk-arm64-v1.json`: Declares APK intake limits (`max_apk_entries: 16384`, `max_uncompressed_bytes: 536870912`, `max_compression_ratio: 100`, `max_native_libraries: 16`, `max_jni_entries_per_library: 64`), DEX limits (`max_dex_methods: 200000`, `max_dex_callgraph_edges: 500000`, `dex_memory_bytes`), native `arm64-v8a` limits, and `registered_checker_ids[]` covering both the 6 pure-DEX checkers and the 11 native checkers.
    *   `android-aarch64-elf-aapcs64-v1.json`: Standalone AArch64 Android ELF64 `ET_DYN` profile (`processor: "AARCH64"`, `endian: "little"`, `pointer_bits: 64`, `compiler_spec: "default"`, `elf_type: "ET_DYN"`, `max_jni_entries_per_library: 64`, registered native checkers).
2.  **`RuntimePins` Extension:**
    *   Adds optional `dex_oci_image_ref` and `dex_oci_image_digest` (required by `bai doctor` and `bai analyze` whenever an Android APK profile is selected; optional for v1 binary-only installations).
3.  **Strict Namespace Separation in `Identities`:**
    *   Extends sealed `LocationId` and `SliceMemberId` with:
        *   `DexStmtId` (`kind: "DEX_STMT"`): `(dex_name, method_signature, stmt_ordinal, bytecode_offset_hex?)`
        *   `DexMethodId` (`kind: "DEX_METHOD"`): `(dex_name, method_signature)`
        *   `AndroidComponentId` (`kind: "ANDROID_COMPONENT"`): `(component_type, class_name)`
    *   Extends `ScopeId` with `DEX_METHOD` and `ANDROID_APK` scopes.
    *   Extends `StatusEnums.DependencyKind` with `DEX_SSA`, `DEX_CONTROL`, `DEX_FIELD_FLOW`, `DEX_IPC_INTENT`, `JNI_CALL_ARG`, and `JNI_CALL_RETURN`.
    *   Extends `StatusEnums.FactOrigin` with `APK_ANALYZER_MANIFEST`, `DEX_SOOTUP_SSA`, and `JNI_BRIDGE`.
    *   Native `NativeOpId`, Decompiler `HighPcodeOpId`, and DEX `DexStmtId` never share identity namespaces and are joined only through explicit, typed `JNI_CALL_ARG` / `JNI_CALL_RETURN` bridge edges.
4.  **Intermediate Handoff Contracts & Strict Schemas:**
    *   `dex-worker-candidate-v1.schema.json` (`DexWorkerCandidate`): APK inventory (file list, `classes*.dex` SHA-256s, `lib/arm64-v8a/*.so` SHA-256s, non-arm64 ABIs found), decoded manifest summary (package name, `minSdk`/`targetSdk`, permissions, exported components, `debuggable`, `allowBackup`, `networkSecurityConfig`), DEX obligations (`APK_INTAKE`, `MANIFEST_MODEL`, `DEX_IR_LIFT`, `DEX_CALLGRAPH`, `DEX_TAINT_SLICING`), DEX capability statuses, DEX slice results, pure-DEX checker results, and diagnostics.
    *   `jni-seed-manifest-v1.schema.json` (`JniSeedManifest`): Bounded, canonically sorted list of `JniSeedEntry` records:
        *   `seed_id`, `library_soname` (e.g., `libparser.so`, or `null` if `System.loadLibrary` target is unresolved), `library_sha256`,
        *   `java_class_name`, `java_method_name`, `jni_signature`, `is_static`, `mangled_java_symbol` (exact JNI short + long mangled symbol names),
        *   `call_sites[]`: caller `DexStmtId`, reachable `AndroidComponentId`s, per-parameter `ArgSeed` (`param_index`, `jni_type`, `tainted`, `taint_sources[]`, `constant_string?`, `known_length_min?`, `known_length_max?`, `provenance_complete`).
    *   `analysis-report-v2.schema.json`: Extends v1 `AnalysisReport` with nullable `android_apk` (inventory + manifest summary), `dex` (DEX obligations + assessment), `native_libraries[]` (one native section per analyzed `arm64-v8a` `.so`, keyed by `soname` + `sha256`), and `jni_bridge` (matched/unmatched native methods, `JNI_CALL_ARG` / `JNI_CALL_RETURN` edges, callback/managed-state barrier summaries, and `JNI_BRIDGE` obligation status).
5.  **Explicit Diagnostic & Uncertainty Taxonomy (`StatusEnums.DiagnosticCode`):**
    *   APK/DEX codes: `APK_ZIP_LIMIT_EXCEEDED`, `APK_MANIFEST_DECODE_FAILED`, `DEX_FRONTEND_LIFT_FAILED`, `DEX_TYPE_INFERENCE_FAILED`, `DYNAMIC_CODE_LOADING_UNRESOLVED`, `REFLECTION_TARGET_UNRESOLVED`, `UNSUPPORTED_ABI_ONLY`, `NO_QUALIFIED_NATIVE_LIBS`.
    *   JNI codes (Decision 3):
        *   `UNRESOLVED_JNI_LIBRARY_LOAD` (non-constant `System.loadLibrary`/`System.load`),
        *   `UNRESOLVED_JNI_REGISTRATION` (non-constant `RegisterNatives` table/function pointer),
        *   `JNI_CALLBACK_UNMODELED` (`Call*Method`, `CallStatic*Method`, `CallNonvirtual*Method`, `NewObject` — unknown callback execution state, pending exception state, and side effects),
        *   `JNI_MANAGED_STATE_MUTATION_UNMODELED` (`Set*Field`, `SetStatic*Field` — unknown managed heap/static mutation),
        *   `JNI_MANAGED_STATE_READ_UNMODELED` (`Get*Field`, `GetStatic*Field` — unknown managed heap/static read),
        *   `JNI_OBJECT_IDENTITY_UNTRACKED` (explicit marker that `jobject`/`jstring`/`jarray` handles are not unique stable object identities across runtimes).

### 4. Container 1: APK Intake & Pure-DEX Engine (`:dex-worker`)

#### 4.1 Bounded APK Unpacking & Google APK Analyzer Integration
1.  **`BoundedApkUnpacker`:** Opens `/run/input/target.apk` strictly inside Container 1 using `ZipInputStream` / `ZipFile` with pre-extraction guards: rejects path traversal (`..`, absolute paths, symlinks), enforces `max_apk_entries`, `max_uncompressed_bytes`, per-entry `max_compression_ratio`, and total `/run/work` disk headroom. Breaches abort with `APK_ZIP_LIMIT_EXCEEDED` (exit `2` for malformed/zip-bomb input, exit `5` if workspace quota is hit).
2.  **`ApkAnalyzerIntake`:** Invokes Google's `com.android.tools.apkparser:apkanalyzer` (`BinaryXmlParser`, `ManifestData`, `ResourcesArsc`, `DexFileStats`, `ApkSizeCalculator` / archive inventory) to extract:
    *   Normalized file list with SHA-256 digests, locating `classes*.dex` and `lib/arm64-v8a/*.so` (and recording any non-`arm64-v8a` ABIs present so `UNSUPPORTED_ABI_ONLY` is accurately reported).
    *   Decoded `AndroidManifest.xml` structured model: package name, `minSdk`/`targetSdk`, `uses-permission` / custom `<permission>`, `android:debuggable`, `android:allowBackup`, `android:usesCleartextTraffic`, `@xml/network_security_config` (resolved through `resources.arsc` + decoded XML), `FileProvider` `<meta-data>` `@xml/file_paths`, and every `<activity>`, `<activity-alias>`, `<service>`, `<receiver>`, and `<provider>` with Android 12+ exported-flag semantics (explicit `android:exported` or implicit export when `<intent-filter>` is present for `targetSdk < 31`, plus `android:permission` / `readPermission` / `writePermission`).
    *   Decoded string resources (`resources.arsc` -> `resId -> value`) for secret/URL/authority resolution.
    *   Authoritative DEX class/method inventory (`dexlib2` view inside APK Analyzer) used to cross-check SootUp's loaded class set so silently skipped classes/methods are caught and reported as `DEX_FRONTEND_LIFT_FAILED`.

#### 4.2 SootUp DEX IR Pipeline & Qualification Gate (`A0`/`A2`)
*   **`DexIrProvider` interface** decouples all downstream DEX slicing, lifecycle, checker, and JNI seed modules from the underlying IR library:
    *   Primary implementation: **`SootUpDexIrProvider`** using `ApkAnalysisInputLocation` + `JavaClassPathAnalysisInputLocation(aospStubsJar)` -> `JavaView`, applying `StaticSingleAssignmentFormer` to build SSA Jimple bodies, `ViewTypeHierarchy` for class hierarchy, and `ClassHierarchyAnalysisAlgorithm` (CHA, with optional RTA mode configured by profile) for interprocedural call graphs.
    *   **Open-source AOSP Stubs (`android-stubs-aosp.jar`):** Built deterministically in the `:dex-worker` container build stage from pinned Apache-2.0 AOSP framework public API stubs (covering `android.*`, `androidx.*`, `dalvik.*`, `java.*`, `javax.*` signatures for API 35), preventing SootUp `ResolveException` without redistributing proprietary Android SDK binaries.
    *   **Per-method lift isolation & cross-check:** Every method listed in APK Analyzer's DEX inventory is verified against `JavaView`. Any method that fails `Dex2Jimple` lifting or SSA conversion is caught individually, logged with `DEX_FRONTEND_LIFT_FAILED`, and marks `DEX_IR_LIFT` `INCOMPLETE` rather than aborting the run.
    *   **Gate `A0` Qualification & Fallback Trigger:** Before Gate `A2` implementation begins, Gate `A0` tests `SootUpDexIrProvider` against the Android qualification fixture corpus (multi-DEX Java + Kotlin lambdas + `try`/`catch` + JNI declarations + Android components). If SootUp fails to lift `>= 95%` of fixture methods cleanly or exhibits blocking bugs on D8/R8 DEX formats, the fallback implementation (`Dexlib2CompactSsaProvider` reusing APK Analyzer's `com.android.tools.smali:smali-dexlib2`) is activated behind `DexIrProvider` without modifying `:contract`, `:supervisor`, checkers, or the JNI bridge.

#### 4.3 Android Lifecycle Harness, Pure-DEX Slicing & Checkers
*   **`AndroidLifecycleHarness`:** Uses decoded manifest components to seed CHA/RTA call-graph entrypoints:
    *   Exported `Activity` / `activity-alias`: `<init>`, `onCreate`, `onNewIntent`, `onStart`, `onResume`, `onActivityResult` (taint sources: `getIntent()`, `Intent.get*Extra`, `Intent.getData`, `Uri.getQueryParameter`).
    *   Exported `Service`: `onCreate`, `onStartCommand`, `onBind` (and returned `Binder`/`Stub` interface methods).
    *   Exported `BroadcastReceiver`: `onReceive(Context, Intent)` (plus static scan for `registerReceiver(...)` dynamic registrations; unresolved dynamic intent filters emit `MANIFEST_MODEL` warning).
    *   Exported `ContentProvider`: `onCreate`, `query`, `insert`, `update`, `delete`, `openFile`, `openAssetFile`, `call`.
*   **`DexDependencyExtractor` & `DexSliceService`:** Computes intraprocedural SSA def-use (`DEX_SSA`), post-dominance CFG control dependence (`DEX_CONTROL`), interprocedural call-graph argument/return edges (`CHA`/`RTA` bounded by `max_dex_callgraph_edges`), intra-component field flow (`DEX_FIELD_FLOW`), and explicit `Intent` component dispatch (`DEX_IPC_INTENT`). Supports typed forward/backward slice queries seeded by `DexStmtId` or `DexMethodId` with deterministic canonical sorting and finite work budgets.
*   **`DexCheckerRunner` & 6 Pure-DEX Compiled Java Checkers:** Mirrors v1's `CheckerRunner` isolation (read-only `DexCheckerContext`, exception isolation -> `ERROR`, prerequisite gating -> `NOT_EVALUATED`, canonical `observation_id` deduplication):
    1.  `android_exported_component`: Unprotected exported components, dangerous `grantUriPermissions`, `debuggable=true`, `allowBackup=true` without exclusion rules.
    2.  `android_intent_redirection`: Tainted `Intent` / nested `Parcelable` `Intent` flowing into `startActivity` / `startService` / `sendBroadcast` / `PendingIntent` with mutable flags.
    3.  `android_webview_security`: `addJavascriptInterface` reachable from untrusted URLs, `setAllowFileAccessFromFileURLs(true)` / `setAllowUniversalAccessFromFileURLs(true)`, `WebViewClient.onReceivedSslError` calling `handler.proceed()`, tainted `loadUrl`.
    4.  `android_content_provider_traversal_sqli`: Tainted `Uri` path segments flowing into `new File(...)` / `ParcelFileDescriptor.open` without canonical-prefix check, or raw string concatenation into `SQLiteDatabase.rawQuery`/`query` selection clauses.
    5.  `android_crypto_tls`: `Cipher.getInstance("AES")` / `AES/ECB`, static `IvParameterSpec`/`SecretKeySpec` byte arrays, `MD5`/`SHA-1` in security contexts, custom `X509TrustManager` with empty `checkServerTrusted`, `HostnameVerifier` returning `true`, cleartext traffic enabled in `network_security_config`.
    6.  `android_hardcoded_secrets`: High-entropy or pattern-matched API tokens, private key PEM headers, and hardcoded credentials in DEX string constants and decoded `resources.arsc` strings.
*   **`JniSeedExtractor`:** Locates every `native`-modifier method in `JavaView`, resolves `System.loadLibrary("foo")` -> `libfoo.so` (flagging non-constant library names with `UNRESOLVED_JNI_LIBRARY_LOAD`), traces reachable tainted/constant arguments from `AndroidLifecycleHarness` entrypoints to each `native` call site, computes both short and long JNI mangled symbol names (`Java_<pkg>_<cls>_<method>` and `Java_<pkg>_<cls>_<method>__<sig>`), extracts referenced `lib/arm64-v8a/*.so` files (up to `max_native_libraries`) into `/run/work/extracted-native/`, and writes `jni-seeds.json`.

### 5. Container 2: Android `arm64-v8a` Native JNI Engine (`android-aarch64-elf-aapcs64-v1`)

#### 5.1 Profile Validation & Multi-Entry JNI Discovery
*   **`BinAbsInspectorPreAnalysis`** is extended for `android-aarch64-elf-aapcs64-v1` to validate ELF64 little-endian AArch64 (`AARCH64:LE:64:v8A:default`) `ET_DYN` shared libraries (rejecting ELF32/x86/PE with `PROFILE_MISMATCH`, exit `3`).
*   **`JniEntryCoordinator`:**
    1.  Reads optional `/run/input/jni-seeds.json` (present in APK runs, absent in standalone `.so` runs).
    2.  If `JNI_OnLoad` is exported, runs a bounded `InterSolver` pass on `JNI_OnLoad(x0 = JavaVMRegion@0, x1 = TOP)` where `JavaVM->GetEnv` populates `*envPtr = JniEnvRegion@0` and `(*env)->RegisterNatives(env, clazz, methodsPtr, count)` extracts static `JNINativeMethod` structs `(const char *name, const char *signature, void *fnPtr)` from read-only/initialized memory. Any non-constant `methodsPtr`, `count`, `name`, or `fnPtr` emits `UNRESOLVED_JNI_REGISTRATION` and marks `JNI_BRIDGE` `INCOMPLETE`.
    3.  Collects the union of (a) `RegisterNatives`-resolved native function addresses, (b) exported `Java_*` symbols in `.dynsym`, and (c) any explicit `effective_config.entry` override, sorted canonically and capped at `max_jni_entries_per_library` (exceeding the cap emits `JNI_ENTRY_LIMIT_EXCEEDED` -> `INCOMPLETE`).
    4.  For each JNI entry function, constructs a fresh `RunSession` / `InterSolver` run with AAPCS64 entry assumptions:
        *   `x0 = <JniEnvRegion, 0>` (`JNIEnv*`),
        *   `x1 = TOP` tagged with `JNI_OBJECT_IDENTITY_UNTRACKED` (`jobject` or `jclass`),
        *   `x2..x7` (and stack spill slots for `>8` args): seeded from matching `JniSeedEntry` when present (injecting DEX taint provenance, known length ranges, or constant strings into synthetic read-only buffer regions), or `TOP` with `JNI_UNSEEDED_ARG` provenance in standalone `.so` mode.
        *   `sp = Local(entry)@0` (16-byte aligned), `x29` initialized, AArch64 `PAC`/`BTI` hint instructions (`PACIASP`, `AUTIASP`, `BTI`) treated as side-effect-free metadata/nop ops so modern NDK binaries do not trigger false `UNSUPPORTED_PCODE_OP` clobbers.

#### 5.2 Synthetic `JNIEnv*` Vtable Region (`JniEnvRegion`) & JNI Semantic Model (`JniModels`)
Mirroring v1's `External` PE IAT region design:
*   `JniEnvRegion` is a dedicated singleton `RegionBase` representing `JNIEnv*` (`offset 0` = pointer to `JniNativeInterfaceTable`).
*   In `PurePcodeTransfer.transferLoad`, loading 8 bytes from `<JniEnvRegion, 0>` yields `<JniNativeInterfaceRegion, 0>`. Loading 8 bytes from `<JniNativeInterfaceRegion, slotOffset>` resolves via the canonical 64-bit Android NDK `JNINativeInterface` vtable offset table (`jni.h`, 8-byte pointers starting at slot 4 = `0x20`) to `<External("jni::<FnName>"), 0>`.
*   When `CALLIND` / `BRANCHIND` dispatches to `<External("jni::<FnName>"), 0>`, `PcodeVisitor` routes cleanly to **`JniModels`**, partitioned strictly into five semantic categories (Decision 3):

| Category | JNI Functions | Native Transfer Semantics | Uncertainty / Obligation Effect |
| --- | --- | --- | --- |
| **1. String / Array Buffer Accessors** | `GetStringUTFChars`, `GetStringChars`, `GetStringUTFLength`, `GetStringLength`, `GetByteArrayElements`, `GetIntArrayElements`, `GetArrayLength`, `GetByteArrayRegion`, `SetByteArrayRegion`, `NewStringUTF`, `NewByteArray`, `ReleaseStringUTFChars`, `ReleaseByteArrayElements` | Allocates tracked `Heap` region in `HeapStateMap` carrying caller argument's taint provenance and known/symbolic length; `Release*` transitions `HeapDescriptor` to `FREED` (enabling `CWE-415`/`416` detection); `*Region` performs bounds-checked read/write against target native buffer (enabling `CWE-119`/`125`/`787` detection). | `SATISFIED` when lengths/pointers are concrete or tracked; `UNCERTAIN_MEMORY_ALIAS` if target buffer is `TOP`. |
| **2. Registration & Reflective Metadata** | `RegisterNatives`, `UnregisterNatives`, `FindClass`, `GetObjectClass`, `GetMethodID`, `GetStaticMethodID`, `GetFieldID`, `GetStaticFieldID` | Extracts constant C-string class/method/field descriptors into symbolic handle metadata; `RegisterNatives` populates `JniEntryCoordinator`'s table. | `UNRESOLVED_JNI_REGISTRATION` if `RegisterNatives` inputs are non-constant; handle lookups return tracked opaque handle (never forged as valid memory pointer). |
| **3. Java Method Invocation Callbacks** | `Call*Method`, `Call*MethodV`, `Call*MethodA`, `CallStatic*Method*`, `CallNonvirtual*Method*`, `NewObject*` | Conservative barrier: preserves native stack frame (`Local(callee)` not blindly wiped unless escaped pointer passed), invalidates escaped/writable native memory reachable via passed arguments, records resolved `(class, method)` if known, returns `TOP` tagged with `JNI_CALLBACK_UNMODELED`, and explicitly models unknown execution state and pending Java exception state (`ExceptionCheck`/`ExceptionOccurred` return `{0, 1}`). | Emits `JNI_CALLBACK_UNMODELED` (WARNING); marks `JNI_BRIDGE` and affected native/cross-boundary obligations `INCOMPLETE` (never interpreted as safety proof). |
| **4. Managed Heap / Static State Mutations** | `Set*Field`, `SetStatic*Field`, `SetObjectArrayElement` | Distinct managed-state barrier: does not treat the op as a Java method callback; records mutated field metadata if resolved; preserves native memory. | Emits `JNI_MANAGED_STATE_MUTATION_UNMODELED` (WARNING); marks `JNI_BRIDGE` / affected cross-boundary obligations `INCOMPLETE`. |
| **5. Managed Heap / Static State Reads** | `Get*Field`, `GetStatic*Field`, `GetObjectArrayElement` | Distinct managed-state read barrier: returns `TOP` tagged with `JNI_MANAGED_STATE_READ_UNMODELED` (and `JNI_OBJECT_IDENTITY_UNTRACKED` for object refs). | Emits `JNI_MANAGED_STATE_READ_UNMODELED` (INFO/WARNING); marks affected obligations `INCOMPLETE`. |

*   **JNI Object Reference Rule:** `jobject`, `jclass`, `jstring`, `jarray` values are never assigned concrete `Global` equality or assumed unique; comparisons against `0` (`NULL`) are tracked accurately, while non-null reference identity carries `JNI_OBJECT_IDENTITY_UNTRACKED`.

#### 5.3 Android Bionic & FORTIFY libc Models (`BionicFortifyModels`)
Extends `FunctionModelManager` with read-only `ExternalFunctionBase` models matching Android NDK/Bionic symbols:
*   FORTIFY memory/string checks: `__memcpy_chk(dst, src, len, dstlen)`, `__memmove_chk`, `__memset_chk`, `__strcpy_chk(dst, src, dstlen)`, `__strncpy_chk`, `__strcat_chk`, `__sprintf_chk`, `__snprintf_chk`, `__vsnprintf_chk`, `__strlen_chk` — reuse v1's raw byte-span `MemcpyFunction`/`StrcpyFunction`/`MemsetFunction` transfer semantics while checking both `len <= dstlen` and underlying `HeapStateMap` / `Local` frame extents.
*   Android logging & dynamic loading: `__android_log_print` / `__android_log_vprint` / `__android_log_write` (read-only format-string sink visible to `CWE-134` checker, zero memory clobber), `dlopen` / `dlsym` (emits `UNMODELED_EXTERNAL_CALL` / dynamic-symbol diagnostic when symbol/library is non-constant), `mmap` (tracked `Heap`-like allocation with `{ptr, MAP_FAILED(-1)}` failure branch).

### 6. Cross-Language JNI Bridge & Supervisor Merge (`:supervisor`)

1.  **`AndroidPipelineCoordinator`** (inside `:supervisor`) dispatches by `profile_id`:
    *   `linux-x86_64-elf-sysv-v1`, `win-x86_64-pe-msx64-v1`, `win-x86_32-pe-x86-v1`: unchanged v1 single-container flow (`schema_version: 1`).
    *   `android-aarch64-elf-aapcs64-v1`: single-container Container 2 flow (`schema_version: 2`, `dex = null`).
    *   `android-apk-arm64-v1`: Container 1 (`:dex-worker`) -> validate `dex-candidate.json` & `jni-seeds.json` -> verify every extracted `lib/arm64-v8a/*.so` SHA-256 against `dex-candidate.json`'s APK inventory -> for each `.so` (canonically sorted by `soname`, up to `max_native_libraries`), launch Container 2 with read-only mounts for that `.so` and its filtered `jni-seeds.json` -> merge into one `AnalysisReport` (`schema_version: 2`).
2.  **`AndroidReportMerger`:**
    *   Stitches `JNI_CALL_ARG` edges `(DexStmtId -> NativeOpId of JNI entry)` and `JNI_CALL_RETURN` edges `(NativeOpId of RETURN -> DexStmtId)` for every matched `native` method.
    *   Marks any DEX `native` method whose target library is missing (`UNSUPPORTED_ABI_ONLY`) or whose symbol was neither exported (`Java_*`) nor registered (`RegisterNatives`) as an explicit `UNMATCHED_JNI_METHOD` diagnostic, downgrading `JNI_BRIDGE` to `INCOMPLETE`.
    *   Computes aggregate host-observed `resources` (`wall_time_ms` = end-to-end wall time, `peak_memory_bytes` = `max(container1_peak, max_i(container2_i_peak))`, `workspace_bytes` = peak staging footprint).
    *   Computes root `assessment` strictly: `COMPLETE` only if `dex.assessment == COMPLETE`, every required `native_libraries[].assessment == COMPLETE`, and `jni_bridge.assessment == COMPLETE`; otherwise `INCOMPLETE` (exit `4`) or `NOT_ASSESSED` (exit `4`).
    *   Cleans up all Container 1 and Container 2 staging directories in `finally` before atomic report publication.

## Alternatives Considered

### Alternative A: Analyze Dalvik Bytecode via Ghidra's Dalvik Sleigh P-code Lifter

*   **Pros**: Uses a single Ghidra toolchain and single worker container; reuses `WorkerRunner` and `NativeDependencyExtractor` without introducing a second static-analysis engine.
*   **Cons**: Ghidra's Dalvik lifter lowers core managed object-oriented operations (`invoke-virtual`, `invoke-interface`, `new-instance`, `iget-object`/`iput-object`, `check-cast`, exception dispatch) to `CALLOTHER` and `CPOOLREF` operations. In BinAbsInspector's byte-addressable `KSet`/region domain, those operations trigger `UNSUPPORTED_PCODE_OP` and `clobberWritable`, collapsing precision while losing Java class hierarchies, virtual dispatch, and Android component lifecycles.
*   **Reason for Rejection**: Rejected by author: Dalvik is a managed, typed, object-oriented VM whose semantics do not map onto byte-level Raw P-code and `KSet` memory offsets.

### Alternative B: Single Combined OCI Worker Image (APK Analyzer + SootUp + Ghidra `12.2` + Z3)

*   **Pros**: Pins a single OCI digest in `runtime-pins.json`; reuses v1's single-container supervisor orchestration; avoids spawning a second container when both DEX and native `.so` libraries are analyzed.
*   **Cons**: Produces a large combined image bundling Android tooling with Ghidra and Z3; shares one `--memory` cgroup cap so SootUp heap peaks and Ghidra/Z3/decompiler RSS compete (a native OOM kills the container and discards completed pure-DEX results); exposes Ghidra/Z3 dependencies during pure-DEX APK runs.
*   **Reason for Rejection**: Rejected by author: Two specialized rootless Podman worker images isolate memory budgets per stage, skip Ghidra/Z3 completely on pure-DEX APKs, and keep pure-DEX and native blast radii separate.

### Alternative C: Custom Compact Dalvik SSA Lifter on `smali-dexlib2` as Primary DEX Backend

*   **Pros**: Reuses the exact `com.android.tools.smali:smali-dexlib2` parser already bundled with Google APK Analyzer (zero parser differential); smallest container footprint and lowest heap overhead; does not require AOSP `android.jar` framework stubs; preserves exact 1:1 Dalvik instruction offsets.
*   **Cons**: Requires building, verifying, and maintaining Dalvik register-to-SSA conversion, register type inference (`const/4 0` integer-vs-`null` ambiguity, `invoke-custom` lambdas), exception-edge CFGs, and CHA/RTA call graphs in-house, diverting engineering effort into Dalvik compiler infrastructure.
*   **Reason for Rejection**: Rejected by author as the primary backend (retained as the Gate `A0` fallback behind `DexIrProvider`): SootUp already provides `StaticSingleAssignmentFormer`, `ViewTypeHierarchy`, and CHA/RTA call graphs.

### Alternative D: JADX-core as Primary Static-Analysis DEX IR

*   **Pros**: Actively maintained and resilient on obfuscated production APKs and Kotlin bytecode; provides `SSAVar` def-use chains and type inference without requiring `android.jar`; Apache 2.0 license.
*   **Cons**: Engineered as a decompiler rather than a static-analysis framework; its passes rewrite, inline, and fold CFG/exception structure for human readability and omit a built-in interprocedural CHA/RTA call-graph API.
*   **Reason for Rejection**: Rejected by author as primary static-analysis IR (retained only as an optional future source-reconstruction tool): Decompiler simplification passes conflict with sound static-analysis completeness guarantees.

### Alternative E: Bounded 1-Hop Re-entrant DEX Callback Pass (`DEX -> Native -> DEX`) in MVP

*   **Pros**: Recovers flows where native `arm64-v8a` code invokes a sensitive Java sink through `(*env)->Call*Method`.
*   **Cons**: A 1-hop depth bound guarantees termination but does not guarantee cross-runtime semantic consistency. Android JNI object references (`jobject`) are not stable unique identifiers across runtimes, and managed heap state, virtual dispatch targets, pending Java exceptions, and thread-local JNI state cannot be faithfully correlated between separate DEX passes without a full cross-runtime heap model.
*   **Reason for Rejection**: Rejected by author for MVP (deferred to Future Improvements pending controlled benchmark evaluation): Conservative one-way barriers with distinct diagnostics for method callbacks (`JNI_CALLBACK_UNMODELED`) versus managed-state mutations (`JNI_MANAGED_STATE_MUTATION_UNMODELED`) avoid false assurance.

### Alternative F: Custom Binary APK / `AndroidManifest.xml` / `resources.arsc` Parsers

*   **Pros**: Eliminates external Android SDK Maven dependencies in `:dex-worker`.
*   **Cons**: Reimplements complex binary AXML/ARSC chunk formats and Android manifest resolution rules, risking parser differentials against Android's own toolchain.
*   **Reason for Rejection**: Rejected by author: Google's official Apache-2.0 APK Analyzer (`com.android.tools.apkparser:apkanalyzer` and `binary-resources`) already handles APK inventory, manifest decoding, permissions/SDK metadata, resource decoding, and DEX metadata.

### Alternative G: Include `bai diff` (`apk-diff-report-v1`) in This Release

*   **Pros**: Exposes Google APK Analyzer's version-comparison feature immediately as a CLI workflow.
*   **Cons**: Adds dual-APK staging in `:supervisor`, a new `:contract` diff schema, and extra Gate `A4` testing surface before core `bai analyze` Android gates (`A0`–`A4`) are qualified.
*   **Reason for Rejection**: Rejected by author for this release (deferred to Future Improvements): Keeps initial qualification focused on `bai analyze`.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Containment**:
    *   Untrusted `.apk` and `.so` bytes are never parsed, unzipped, or loaded on the host. Both `:dex-worker` and native worker containers run via rootless Podman with `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--userns=keep-id`, private disk-backed `/run/work` (never `/tmp` RAM tmpfs), and finite `--memory`, `--memory-swap`, `--pids-limit`, and `--ulimit fsize` caps.
    *   `BoundedApkUnpacker` rejects ZIP path traversal (`..`, absolute paths, symlinks), caps entry count (`max_apk_entries`), uncompressed size (`max_uncompressed_bytes`), and compression ratio (`max_compression_ratio`) prior to handing data to APK Analyzer or SootUp.
    *   `:supervisor` treats `dex-candidate.json`, `jni-seeds.json`, and native `candidate.json` as untrusted bounded inputs validated against Draft 2020-12 JSON Schemas before staging Container 2 or publishing `--output`. Extracted `.so` files are verified against SHA-256 hashes recorded in `dex-candidate.json` before being mounted read-only into Container 2.
*   **Performance & Resource Budgets**:
    *   Pure-DEX APKs skip Container 2 completely, keeping memory usage and latency bounded to the lightweight `:dex-worker` JVM.
    *   Global `limits.wall_time_ms` is enforced monotonically across Container 1 and all Container 2 invocations; `max_native_libraries` (default `16`) and `max_jni_entries_per_library` (default `64`) bound worst-case fan-out deterministically.
    *   All candidate outputs, inventories, JNI seeds, slices, observations, and diagnostics are canonically sorted so repeated runs without timeouts produce identical normalized reports (excluding `run_id` and measured `resources.*`).
    *   All production correctness checks behave identically under `-ea` and `-da`.
*   **Licensing & SBOM Compliance**:
    *   BinAbsInspector is GPLv3. Every new `:dex-worker` dependency must be GPLv3-compatible and recorded in `doc/SBOM-and-licensing.md` plus CycloneDX BOM output (`generateSbom`): Google APK Analyzer / `binary-resources` (Apache 2.0), `smali-dexlib2` (BSD-3-Clause), SootUp (LGPL-2.1+), and open-source AOSP API stubs (Apache 2.0). Proprietary Android SDK binary `android.jar` packages must never be bundled.
*   **Backward Compatibility & Rollback**:
    *   v1 profiles (`linux-x86_64-elf-sysv-v1`, `win-x86_64-pe-msx64-v1`, `win-x86_32-pe-x86-v1`) continue emitting `schema_version: 1` reports with zero breaking schema, CLI, or exit-code changes.
    *   Android support is strictly additive via new profiles (`android-apk-arm64-v1`, `android-aarch64-elf-aapcs64-v1`), a separate `:dex-worker` Gradle subproject and OCI image, and optional `dex_oci_image_*` fields in `runtime-pins.json`. Disabling or rolling back Android profiles requires only omitting them from `runtime-pins.json` / config without affecting v1 binary analysis.

--------------------------------------------------------------------------------

### Additional Resources

*   [BinAbsInspector-SPEC.md](./BinAbsInspector-SPEC.md) — Core static-analysis and slicing specification.
*   [binabsinspector-native-analysis-slicing-design.md](./binabsinspector-native-analysis-slicing-design.md) — Converged v1 architecture for `:contract`, `:supervisor`, Ghidra `12.2` + Raw P-code + `KSet` + Z3 native engine, `com.bai.dep`, `com.bai.checkers`, and `com.bai.worker`.
*   [SBOM-and-licensing.md](./SBOM-and-licensing.md) — Pinned v1 toolchain digests and GPLv3 licensing baseline.
*   Oracle JNI Specification (`JNINativeInterface` function table and semantic distinction between method invocation callbacks, field accessors, and object reference lifetime).
*   Android Developers JNI Tips (local/global reference lifetime and non-uniqueness of JNI references).
*   Google Android APK Analyzer (`com.android.tools.apkparser:apkanalyzer`, `binary-resources`) and SootUp (`sootup.apk.frontend`, `sootup.core`, `sootup.callgraph`).

### Future Improvements

*   **`bai diff` APK Version Comparison (`apk-diff-report-v1`):** Expose Google APK Analyzer's built-in APK comparison capability as `bai diff --base old.apk --target new.apk --output diff-report.json` to report added permissions, newly exported components, changed DEX classes/methods, changed `arm64-v8a` `.so` SHA-256 digests, and finding deltas across releases.
*   **Bounded 1-Hop Re-entrant JNI Callback Analysis (Option B):** Evaluate a controlled benchmark corpus of apps invoking sensitive Java APIs via `(*env)->Call*Method`; if justified by measured precision and explicit managed-heap soundness bounds, qualify a separately gated `DEX -> Native -> DEX` pass.
*   **Additional Android Native ABIs:** Qualify `android-armv7-elf-aapcs32-v1` (`armeabi-v7a`, including Thumb-2 interworking) and `android-x86_64-elf-sysv-v1` profiles once `arm64-v8a` passes Gate `A4`.
*   **Android App Bundle (`.aab`) Intake:** Extend `BoundedApkUnpacker` and `ApkAnalyzerIntake` to accept `.aab` bundles via Google APK Analyzer's AAB support.
*   **Optional Source Reconstruction Aid (`jadx-core`):** Expose optional non-authoritative source snippets for human triage reports strictly outside the static-analysis IR and soundness boundary.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Phased Execution Roadmap & Qualification Gates

| Phase | Gate | Target Items | Buildable / Testable Checkpoint |
| --- | --- | --- | --- |
| Phase A0 | Gate `A0` (SootUp & AOSP Stub Qualification) | Items 1 (`dex-worker/build.gradle`, `container/Dockerfile.android-fixtures`, AOSP stub jar build), 3 (`BoundedApkUnpacker`, `ApkAnalyzerIntake`, `DexIrProvider`, `SootUpDexIrProvider`), 6 (`SootUpQualificationTest` + Android fixture corpus) | `./gradlew :dex-worker:test --tests '*SootUpQualificationTest'` verifies `>= 95%` clean Jimple SSA lift across multi-DEX Java/Kotlin/JNI fixtures with zero proprietary Android SDK binaries; triggers `Dexlib2CompactSsaProvider` fallback if SootUp fails Gate `A0` |
| Phase A1 | Gate `A1` (`arm64-v8a` Native JNI Engine) | Items 2 (`android-aarch64-elf-aapcs64-v1.json`, v2 JNI diagnostics), 4 (`JniEnvRegion`, `JniModels`, `BionicFortifyModels`, `JniEntryCoordinator`, `PurePcodeTransfer`/`PcodeVisitor`/`WorkerRunner` updates), 6 (`JniEnvRegionAndModelsTest`, `BionicFortifyModelsTest`, `AndroidNativeArm64QualificationTest`) | `./gradlew :test :testAssertionsOff :integration --tests '*AndroidNativeArm64QualificationTest'` passes on standalone `arm64-v8a` `.so` fixtures (`Java_*`, `JNI_OnLoad`/`RegisterNatives`, Bionic FORTIFY, distinct callback vs. managed-state barriers) |
| Phase A2 | Gate `A2` (Containerized APK Intake & Pure-DEX) | Items 1 (`Dockerfile.dex-worker`, `dex-worker-entrypoint.sh`), 2 (`android-apk-arm64-v1.json`, `dex-worker-candidate-v1`, `analysis-report-v2`), 3 (`AndroidLifecycleHarness`, `DexDependencyExtractor`, `DexSliceService`, `DexCheckerRunner`, 6 pure-DEX checkers), 6 (`BoundedApkUnpackerTest`, `ApkAnalyzerIntakeTest`, `DexSlicingTest`, `DexCheckersTest`, `AndroidDexQualificationTest`) | `./gradlew :contract:test :dex-worker:test :dex-worker:testAssertionsOff` + `podman build -f container/Dockerfile.dex-worker` passes on `pure_dex_vulns_app.apk` and malformed/zip-bomb APKs with zero Ghidra/Z3 startup |
| Phase A3 | Gate `A3` (One-Way Cross-Language JNI Bridge) | Items 2 (`jni-seed-manifest-v1`), 3 (`JniMangler`, `JniSeedExtractor`), 4 (`JniEntryCoordinator` seed import), 5 (`AndroidPipelineCoordinator`, `AndroidReportMerger`, `:supervisor` updates), 6 (`JniSeedExtractorTest`, `AndroidPipelineFailureInjectionTest`) | `./gradlew :supervisor:test :supervisor:testAssertionsOff` verifies validated two-worker handoff, SHA-256 `.so` check, `JNI_CALL_ARG`/`JNI_CALL_RETURN` stitching, monotonic wall-time cap, and failure injection |
| Phase A4 | Gate `A4` (Integrated Two-Worker APK E2E & Docs) | Items 1 (`gradle/verification-metadata.xml`, `generateSbom`), 6 (`AndroidApkE2ETest` across CUJs 1–4), 7 (all docs & READMEs) | Full `-ea`/`-da` test suite + `javadoc` + JaCoCo `>= 85%` branch coverage + `bai doctor` verifying both pinned OCI digests + `AndroidApkE2ETest` passing end-to-end |

### Target Files to Create/Modify

#### 1. `settings.gradle`, `dex-worker/build.gradle`, `contract/build.gradle`, `supervisor/build.gradle`, `gradle/verification-metadata.xml` (Create / Modify)

*   **Type / Scope**: Multi-project Gradle build configuration & supply-chain verification.
*   **Proposed Changes**:
    *   `settings.gradle` (Modify): Include `:dex-worker` alongside `:contract` and `:supervisor`.
    *   `dex-worker/build.gradle` (Create): Pure Java 21/25 subproject depending only on `project(':contract')`, pinned Google Maven `com.android.tools.apkparser:apkanalyzer` + `binary-resources`, pinned SootUp (`sootup.apk.frontend`, `sootup.core`, `sootup.java.core`, `sootup.callgraph`), and JUnit 4 + JaCoCo (`test`, `testAssertionsOff`, `dexWorkerDist` shadow/installDist task). Zero Ghidra or Z3 classpath entries; runs cleanly with `GHIDRA_INSTALL_DIR` unset.
    *   `supervisor/build.gradle` (Modify): Extend `generateRuntimePins` to accept optional `-PdexOciImageRef=...` and stamp `dex_oci_image_ref` / `dex_oci_image_digest` into `runtime-pins.json`.
    *   `contract/build.gradle` (Modify): Ensure `test` validates all new v2 JSON schemas and Android profile manifests.
    *   `gradle/verification-metadata.xml` (Modify): Add SHA-256 checksums for all new `:dex-worker` dependencies.

#### 2. `container/Dockerfile.dex-worker`, `container/dex-worker-entrypoint.sh`, `container/Dockerfile.android-fixtures` (Create)

*   **Type / Scope**: OCI container definitions and deterministic Android fixture builder.
*   **Proposed Changes**:
    *   `container/Dockerfile.dex-worker` (Create): Multi-stage OCI image pinned to the same OpenJDK 25 Temurin base digest as v1. Stage 1 builds `:dex-worker:dexWorkerDist` and generates `android-stubs-aosp.jar` from pinned Apache-2.0 AOSP public API stubs (verified by SHA-256). Stage 2 copies only the `:dex-worker` runtime distribution, `android-stubs-aosp.jar`, and `dex-worker-entrypoint.sh`, runs as non-root `USER baiworker`, sets OCI labels for embedded Android profile `manifest_sha256` digests, and contains zero compilers, Gradle, Ghidra, or Z3.
    *   `container/dex-worker-entrypoint.sh` (Create): Applies clamped JVM heap sizing from `BAI_CONTAINER_MEMORY_BYTES`, launches `com.bai.dex.DexWorkerMain`, and forwards `SIGTERM`/`SIGINT` cleanly.
    *   `container/Dockerfile.android-fixtures` (Create): Digest-pinned Android NDK (`aarch64-linux-android` clang) + OpenJDK + `d8`/`aapt2` fixture builder compiling all Android qualification APKs and `arm64-v8a` `.so` fixtures deterministically into `build/android-fixtures/` with `SHA256SUMS`.

#### 3. `contract/src/main/resources/profiles/android-apk-arm64-v1.json`, `android-aarch64-elf-aapcs64-v1.json` & `contract/src/main/resources/schemas/{dex-worker-candidate-v1,jni-seed-manifest-v1,analysis-report-v2}.schema.json` (Create)

*   **Type / Scope**: Strict Draft 2020-12 JSON Schemas (`additionalProperties: false`) and embedded profile manifests.
*   **Proposed Changes**:
    *   `android-apk-arm64-v1.json`: Defines APK/DEX/native limits (`max_apk_entries`, `max_uncompressed_bytes`, `max_compression_ratio`, `max_native_libraries`, `max_jni_entries_per_library`, `max_dex_methods`, `max_dex_callgraph_edges`, `dex_memory_bytes`, native budgets) and all 17 registered checker IDs (6 pure-DEX + 11 native).
    *   `android-aarch64-elf-aapcs64-v1.json`: Defines standalone AArch64 Android ELF64 `ET_DYN` parameters (`AARCH64`, little-endian, 64-bit, AAPCS64 `default`, `max_jni_entries_per_library`) and the 11 registered native checker IDs.
    *   `dex-worker-candidate-v1.schema.json`, `jni-seed-manifest-v1.schema.json`, `analysis-report-v2.schema.json`: Enforce required fields, canonical hex/SHA-256 formats, strict namespace tags (`DEX_STMT`, `DEX_METHOD`, `ANDROID_COMPONENT`), and bounded array limits.

#### 4. `contract/src/main/java/com/bai/contract/{DexWorkerCandidate,JniSeedManifest,AndroidReportSections}.java` (Create) & `{Identities,StatusEnums,ProfileManifest,RuntimePins,AnalysisConfig,AnalysisReport,ContractValidator}.java` (Modify)

*   **Type / Scope**: Shared pure-Java `:contract` data types and validator.
*   **Proposed Changes**:
    *   `Identities.java` (Modify): Add sealed `DexStmtId`, `DexMethodId`, `AndroidComponentId` implementing `LocationId` / `SliceMemberId` (where applicable), plus `ScopeId.dexMethod(...)` and `ScopeId.androidApk(...)`.
    *   `StatusEnums.java` (Modify): Add `DexObligationId` (`APK_INTAKE`, `MANIFEST_MODEL`, `DEX_IR_LIFT`, `DEX_CALLGRAPH`, `DEX_TAINT_SLICING`, `JNI_BRIDGE`), new `DependencyKind`s (`DEX_SSA`, `DEX_CONTROL`, `DEX_FIELD_FLOW`, `DEX_IPC_INTENT`, `JNI_CALL_ARG`, `JNI_CALL_RETURN`), new `FactOrigin`s, and the Android/JNI `DiagnosticCode` taxonomy from Technical Plan §3.
    *   `RuntimePins.java` (Modify): Add optional `dexOciImageRef` and `dexOciImageDigest` fields (backward-compatible with v1 `runtime-pins.json`).
    *   `ProfileManifest.java` & `AnalysisConfig.java` (Modify): Support optional Android/APK limit sections and multi-entry `.so`/APK config modes (where `entry` is optional for APK and JNI auto-discovery profiles).
    *   `DexWorkerCandidate.java`, `JniSeedManifest.java`, `AndroidReportSections.java` (Create): Immutable records for intermediate Container 1 outputs and `schema_version: 2` report sections (`android_apk`, `dex`, `native_libraries`, `jni_bridge`).
    *   `AnalysisReport.java` & `ContractValidator.java` (Modify): Accept `schema_version` `1` or `2`; add cross-field validation for `DexWorkerCandidate`, `JniSeedManifest`, and `schema_version: 2` rollups while keeping all v1 assertions intact.

#### 5. `dex-worker/src/main/java/com/bai/dex/intake/{BoundedApkUnpacker,ApkAnalyzerIntake,AndroidManifestModel}.java` (Create)

*   **Type / Scope**: Containerized APK extraction and Google APK Analyzer wrapper.
*   **Proposed Changes**:
    *   `BoundedApkUnpacker`: Streams `/run/input/target.apk` enforcing entry count, compression ratio, uncompressed size, and path-traversal rejection; writes `classes*.dex` and `lib/arm64-v8a/*.so` into `/run/work/` with SHA-256 digests.
    *   `ApkAnalyzerIntake`: Calls Google's `com.android.tools.apkparser:apkanalyzer` and `binary-resources` to decode `AndroidManifest.xml`, `resources.arsc`, `@xml/network_security_config`, `@xml/file_paths`, file inventory, and authoritative DEX class/method counts/signatures.
    *   `AndroidManifestModel`: Immutable model of package name, SDK versions, permissions, security flags, resolved string/XML resources, and exported component classification (Android 12+ rules).

#### 6. `dex-worker/src/main/java/com/bai/dex/ir/{DexIrProvider,SootUpDexIrProvider,AndroidLifecycleHarness}.java` (Create)

*   **Type / Scope**: DEX SSA IR abstraction, SootUp backend, and Android component lifecycle entrypoints.
*   **Proposed Changes**:
    *   `DexIrProvider`: Clean read-only interface exposing lifted SSA methods, CFGs, type hierarchy, and CHA/RTA call graph, allowing `Dexlib2CompactSsaProvider` to substitute cleanly if Gate `A0` rejects SootUp.
    *   `SootUpDexIrProvider`: Configures `ApkAnalysisInputLocation` + `JavaClassPathAnalysisInputLocation(aospStubsJar)`, builds `JavaView`, runs `StaticSingleAssignmentFormer`, constructs `ViewTypeHierarchy` + `ClassHierarchyAnalysisAlgorithm`, cross-checks lifted methods against `ApkAnalyzerIntake`'s DEX inventory, and isolates per-method lift errors into `DEX_FRONTEND_LIFT_FAILED`.
    *   `AndroidLifecycleHarness`: Maps exported components from `AndroidManifestModel` to SootUp entry `MethodSignature`s and defines Android IPC taint sources (`Intent.get*Extra`, `Intent.getData`, `Uri`, `ContentProvider` parameters, `WebView` JS bridge arguments).

#### 7. `dex-worker/src/main/java/com/bai/dex/dep/{DexDependencyGraph,DexDependencyExtractor,DexSliceService}.java` (Create)

*   **Type / Scope**: Pure-DEX dependency extraction and forward/backward slicing.
*   **Proposed Changes**:
    *   `DexDependencyGraph`: Immutable graph over `DexStmtId` nodes and typed `DEX_SSA`, `DEX_CONTROL`, `DEX_FIELD_FLOW`, `DEX_IPC_INTENT` edges.
    *   `DexDependencyExtractor`: Computes intraprocedural SSA def-use, CFG post-dominance control dependence, and bounded CHA/RTA interprocedural argument/return flow.
    *   `DexSliceService`: Executes bounded, canonically ordered forward/backward DEX slice queries (`AnalysisReport.SliceResultEntry`) with explicit `COMPLETE`/`INCOMPLETE`/`NOT_EVALUATED` assessment.

#### 8. `dex-worker/src/main/java/com/bai/dex/checkers/{DexCheckerBase,DexCheckerContext,DexCheckerRunner,ExportedComponentChecker,IntentRedirectionChecker,WebViewSecurityChecker,ContentProviderChecker,CryptoTlsChecker,HardcodedSecretsChecker}.java` (Create)

*   **Type / Scope**: Isolated pure-DEX compiled Java checker framework and 6 Android vulnerability checkers.
*   **Proposed Changes**:
    *   `DexCheckerBase`, `DexCheckerContext`, `DexCheckerRunner`: Read-only checker execution mirroring v1 `CheckerRunner` (prerequisite gating, exception isolation -> `ERROR`, canonical `observation_id` deduplication).
    *   Six compiled checkers implementing the pure-DEX detections specified in Technical Plan §4.3.

#### 9. `dex-worker/src/main/java/com/bai/dex/jni/{JniMangler,JniSeedExtractor}.java` & `dex-worker/src/main/java/com/bai/dex/DexWorkerMain.java` (Create)

*   **Type / Scope**: JNI seed extraction and Container 1 headless entrypoint.
*   **Proposed Changes**:
    *   `JniMangler`: Implements JNI specification short and overloaded long symbol mangling (`_1`, `_2`, `_3`, `_0xxxx`).
    *   `JniSeedExtractor`: Resolves `System.loadLibrary` / `System.load` calls, collects `native` method declarations and reachable call sites, summarizes argument taint/constants/lengths, verifies extracted `lib/arm64-v8a/*.so` files, and emits `jni-seeds.json`.
    *   `DexWorkerMain`: Orchestrates Container 1 lifecycle (`VALIDATING -> UNPACKING -> ANALYZING_DEX -> EXTRACTING_JNI_SEEDS -> FINALIZING -> TERMINAL`), writes bounded `dex-candidate.json` and `jni-seeds.json` via `BoundedOutputStream` semantics, and handles `SIGTERM` cooperatively.

#### 10. `src/main/java/com/bai/env/region/JniEnvRegion.java`, `src/main/java/com/bai/env/funcs/android/{JniModels,BionicFortifyModels}.java`, & Engine Hooks (`FunctionModelManager.java`, `GlobalState.java`, `GhidraAbiAdapter.java`, `PurePcodeTransfer.java`, `PcodeVisitor.java`) (Create / Modify)

*   **Type / Scope**: Android `arm64-v8a` JNI region, models, and Bionic/FORTIFY libc support in the native engine.
*   **Proposed Changes**:
    *   `JniEnvRegion.java` (Create): Defines singleton `JniEnvRegion`, `JniNativeInterfaceRegion`, `JavaVMRegion`, and the 64-bit `JNINativeInterface` vtable offset-to-symbol lookup map (`resetPool()` hooked into `GlobalState.resetAll()`).
    *   `JniModels.java` (Create): Implements the 5-category JNI function models from Technical Plan §5.2, explicitly separating buffer/string/array heap-tracked accessors, `RegisterNatives`/lookup metadata, Java method invocation callbacks (`JNI_CALLBACK_UNMODELED`), managed heap/static mutations (`JNI_MANAGED_STATE_MUTATION_UNMODELED`), and managed heap/static reads (`JNI_MANAGED_STATE_READ_UNMODELED`), enforcing `JNI_OBJECT_IDENTITY_UNTRACKED`.
    *   `BionicFortifyModels.java` (Create): Implements Bionic/FORTIFY models (`__memcpy_chk`, `__memmove_chk`, `__memset_chk`, `__strcpy_chk`, `__strncpy_chk`, `__strcat_chk`, `__sprintf_chk`, `__snprintf_chk`, `__vsnprintf_chk`, `__strlen_chk`, `__android_log_print`, `dlopen`, `dlsym`, `mmap`).
    *   `FunctionModelManager.java` (Modify): Registers `JniModels` and `BionicFortifyModels`.
    *   `GhidraAbiAdapter.java` (Modify): Qualifies `android-aarch64-elf-aapcs64-v1` (AArch64 ELF64 `ET_DYN` AAPCS64 calling convention).
    *   `PurePcodeTransfer.java` & `PcodeVisitor.java` (Modify): Resolves `LOAD` through `JniEnvRegion` -> `JniNativeInterfaceRegion` -> `External("jni::<Fn>")`, treats AArch64 `PAC`/`BTI` metadata hints as side-effect-free ops, and dispatches `jni::*` calls through `JniModels`.

#### 11. `src/main/java/com/bai/worker/JniEntryCoordinator.java` (Create) & `WorkerRunner.java`, `worker_scripts/BinAbsInspectorPreAnalysis.java` (Modify)

*   **Type / Scope**: Multi-entry JNI discovery and Container 2 Android profile orchestration.
*   **Proposed Changes**:
    *   `BinAbsInspectorPreAnalysis.java` (Modify): Validates `android-aarch64-elf-aapcs64-v1` ELF64 little-endian AArch64 `ET_DYN` binaries.
    *   `JniEntryCoordinator.java` (Create): Loads optional `/run/input/jni-seeds.json`, analyzes `JNI_OnLoad` -> `RegisterNatives` tables, enumerates exported `Java_*` symbols, seeds AAPCS64 `x0`/`x1`/`x2..x7` entry environments, runs bounded per-entry `InterSolver` + `SliceService` + `CheckerRunner`, and enforces `max_jni_entries_per_library`.
    *   `WorkerRunner.java` (Modify): Routes `android-aarch64-elf-aapcs64-v1` runs through `JniEntryCoordinator` while keeping v1 single-entry flows unchanged.

#### 12. `supervisor/src/main/java/com/bai/supervisor/{AndroidPipelineCoordinator,AndroidReportMerger}.java` (Create) & `{AnalyzeCommand,DoctorCommand,VersionCommand,RunStagingManager,PodmanContainerRunner}.java` (Modify)

*   **Type / Scope**: Host `:supervisor` two-worker pipeline orchestration and report merging.
*   **Proposed Changes**:
    *   `AndroidPipelineCoordinator.java` (Create): Executes Container 1 (`:dex-worker`), validates `dex-candidate.json` and `jni-seeds.json`, checks extracted `.so` SHA-256 digests against APK inventory, iterates up to `max_native_libraries` invoking Container 2 with monotonic remaining wall-time caps, and cleans up all staging directories in `finally`.
    *   `AndroidReportMerger.java` (Create): Stitches `JNI_CALL_ARG` / `JNI_CALL_RETURN` edges, records unmatched native methods (`UNMATCHED_JNI_METHOD`), rolls up obligations into `schema_version: 2` `AnalysisReport`, and delegates atomic publication to `ReportPublisher`.
    *   `AnalyzeCommand.java`, `DoctorCommand.java`, `VersionCommand.java`, `RunStagingManager.java`, `PodmanContainerRunner.java` (Modify): Support optional `dex_oci_image_ref`/`dex_oci_image_digest` verification in `bai doctor`/`bai version`, route Android profiles to `AndroidPipelineCoordinator`, and mount optional read-only `jni-seeds.json` into Container 2.

#### 13. Test Suites & Independently Labeled Android Fixtures (`contract/src/test/`, `dex-worker/src/test/`, `src/test/`, `supervisor/src/test/`, `src/integration/`) (Create)

*   **Type / Scope**: Unit tests, failure-injection tests, independently labeled Android fixtures, and E2E integration suites.
*   **Proposed Changes**:
    *   `contract/src/test/java/com/bai/contract/AndroidContractValidatorTest.java`: Validates `android-apk-arm64-v1`, `android-aarch64-elf-aapcs64-v1`, `dex-worker-candidate-v1`, `jni-seed-manifest-v1`, `analysis-report-v2`, namespace separation, and v1 backward compatibility.
    *   `dex-worker/src/test/java/com/bai/dex/{BoundedApkUnpackerTest,ApkAnalyzerIntakeTest,SootUpQualificationTest,DexSlicingTest,DexCheckersTest,JniSeedExtractorTest}.java`: Tests zip-bomb/traversal rejection, APK Analyzer manifest/resource decoding, SootUp Gate `A0` lift rate and per-method fault isolation, DEX forward/backward slicing, all 6 pure-DEX checkers (positive + benign negative controls), and JNI mangling/seed extraction.
    *   `src/test/java/com/bai/env/funcs/android/{JniEnvRegionAndModelsTest,BionicFortifyModelsTest}.java`: Tests `JNIEnv*` vtable offset resolution, `GetStringUTFChars`/`ReleaseStringUTFChars` heap lifecycle (`CWE-415`/`416`/`787`), distinct `JNI_CALLBACK_UNMODELED` vs. `JNI_MANAGED_STATE_MUTATION_UNMODELED` vs. `JNI_MANAGED_STATE_READ_UNMODELED` diagnostics, `JNI_OBJECT_IDENTITY_UNTRACKED`, and all Bionic/FORTIFY models.
    *   `supervisor/src/test/java/com/bai/supervisor/AndroidPipelineFailureInjectionTest.java`: Tests Container 1 crash/OOM, malformed `dex-candidate.json`/`jni-seeds.json`, extracted `.so` SHA-256 tampering rejection, Container 2 OOM/deadline exhaustion mid-loop, pure-DEX short-circuit (zero Container 2 calls), and cleanup verification.
    *   `src/integration/resources/android-fixtures/`: Deterministic fixture builder + 5 fixtures (`jni_overflow_app`, `pure_dex_vulns_app`, `register_natives_so`, `jni_callbacks_and_fields_app`, `malformed_and_abi_mismatch_apks`) with checked-in independent expected JSON oracles.
    *   `src/integration/java/{AndroidNativeArm64QualificationTest,AndroidDexQualificationTest,AndroidApkE2ETest}.java`: Runs Gates `A1`, `A2`, `A3`, and `A4` end-to-end against pinned rootless Podman images.

#### 14. Documentation & Blueprints (`dex-worker/README.md`, `src/main/java/com/bai/env/funcs/android/README.md`, `doc/android-qualification-report.md`, `doc/SBOM-and-licensing.md`, `doc/BinAbsInspector-SPEC.md`, `README.md`, `contract/README.md`, `supervisor/README.md`) (Create / Modify)

*   **Type / Scope**: Architecture blueprints, SBOM licensing record, and Gate `A4` qualification metrics.
*   **Proposed Changes**: Document `:dex-worker` and Android JNI/Bionic module contracts, record all pinned Android Maven/AOSP digests and GPLv3 compatibility in `doc/SBOM-and-licensing.md`, amend `doc/BinAbsInspector-SPEC.md` with Android profile scope, and publish Gate `A0`–`A4` wall-time, RSS, lift-rate, coverage, and remaining limitation measurements in `doc/android-qualification-report.md`.

### Verification Plan

*   **Compilation/Build**:
    *   `./gradlew :contract:test :supervisor:test :dex-worker:test :dex-worker:dexWorkerDist :supervisor:cliDist` runs cleanly with `GHIDRA_INSTALL_DIR` unset.
    *   Full build inside Ghidra `12.2` / OpenJDK `25` container: `./gradlew compileJava compileTestJava compileIntegrationJava compileWorkerScripts buildExtension generateSbom javadoc --warning-mode all` with zero warnings on new/modified code.
    *   Build both OCI images (`Dockerfile` and `container/Dockerfile.dex-worker`), stamp both immutable digests via `./gradlew :supervisor:generateRuntimePins -PociImageRef=... -PdexOciImageRef=... :supervisor:cliDist`, and verify `bai version` and `bai doctor` exit `0`.
*   **Unit Tests (`-ea` and `-da`)**:
    *   `./gradlew :contract:test :contract:testAssertionsOff :supervisor:test :supervisor:testAssertionsOff :dex-worker:test :dex-worker:testAssertionsOff :test :testAssertionsOff` with zero Java `assert` keywords in tests (`org.junit.Assert.*` only).
    *   Verify every requirement: zip-bomb/path-traversal guards, APK Analyzer manifest/resource decoding, SootUp Gate `A0` lift rate and per-method isolation, all 6 pure-DEX checkers (positive + benign counterparts), DEX slicing determinism, `JniEnvRegion` vtable slot lookup, distinct callback vs. managed-state JNI barriers, `JNI_OBJECT_IDENTITY_UNTRACKED`, Bionic/FORTIFY bounds, and `:supervisor` two-worker failure injection.
*   **Static Analysis & Linting**:
    *   `ErrorProne` + `javac -Xlint:unchecked -Xlint:deprecation` (zero warnings on new/modified files), `./gradlew javadoc` (zero broken links), Draft 2020-12 schema self-validation for all v1 and v2 schemas/manifests, and CycloneDX GPLv3 license audit (confirming zero proprietary Android SDK binaries).
*   **Test Coverage Requirement**:
    *   `JaCoCo` (`./gradlew jacocoTestReport`): minimum `85%` branch coverage on `:dex-worker`, new Android classes in `:contract` and `:supervisor`, `com.bai.env.region.JniEnvRegion`, `com.bai.env.funcs.android.*`, and `com.bai.worker.JniEntryCoordinator`.
*   **E2E/Integration & Gate Sign-Off (`A0`–`A4`)**:
    *   **Gate `A0`**: `SootUpQualificationTest` verifies `>= 95%` clean Jimple SSA lift on multi-DEX Java/Kotlin/JNI fixtures with AOSP open stubs (or activates `Dexlib2CompactSsaProvider` fallback).
    *   **Gate `A1`**: `AndroidNativeArm64QualificationTest` passes on standalone `arm64-v8a` `.so` fixtures (`Java_*`, `JNI_OnLoad`/`RegisterNatives`, `GetStringUTFChars` -> `strcpy` `CWE-787`, `Release*` UAF `CWE-416`, FORTIFY `__memcpy_chk`, and distinct `JNI_CALLBACK_UNMODELED` / `JNI_MANAGED_STATE_MUTATION_UNMODELED` diagnostics).
    *   **Gate `A2`**: `AndroidDexQualificationTest` passes on `pure_dex_vulns_app.apk` (all 6 pure-DEX checkers + independent DEX slice oracles) and skips Container 2 completely.
    *   **Gate `A3` & `A4`**: `AndroidApkE2ETest` runs rootless Podman two-worker pipelines covering CUJs 1–4 (`jni_overflow_app.apk` stitched DEX -> `JNI_CALL_ARG` -> `CWE-787`, `pure_dex_vulns_app.apk`, standalone `register_natives_so`, `jni_callbacks_and_fields_app.apk` exit `4` with distinct barriers, zip-bomb/corrupt APK exit `2`/`5`, `armeabi-v7a`-only APK `UNSUPPORTED_ABI_ONLY`, zero stale staging directories, and zero regressions on v1 ELF64/PE64/PE32 tests).

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
