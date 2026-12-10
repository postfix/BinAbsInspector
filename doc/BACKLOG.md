# BinAbsInspector Backlog

Tracked post-v1 platform, target-format, and analysis-engine backlog items. Each target profile requires an explicit profile manifest in `:contract`, ABI/calling-convention and external-model qualification, independent acceptance fixtures/oracles, and end-to-end containerized CLI verification before graduation.

## Priority Backlog

### 1. macOS Mach-O Binary Coverage (New Target Profiles)
- **Target formats & architectures**:
  - `darwin-arm64-macho-v1` (Apple Silicon AArch64 Mach-O, `arm64` / `arm64e` pointer-auth handling).
  - `darwin-x86_64-macho-v1` (Intel x86-64 Mach-O, System V AMD64 Darwin ABI).
  - Universal / Fat Mach-O containers (`MH_FAT` / `FAT_MAGIC`): safe in-worker slice enumeration and per-architecture profile selection inside the rootless Podman worker (never parsing untrusted Mach-O/fat headers on the host).
- **Loader, ABI, and runtime modeling**:
  - Qualify Ghidra Mach-O loader (`Mach-O`), `AARCH64:LE:64:AppleSilicon` / `x86:LE:64:default` (`gcc` / Darwin cspecs), and `__stubs` / `__auth_stubs` / `dyld` chained-fixup thunks so stub jumps dispatch cleanly to modeled external functions (analogous to PE IAT jump-stub resolution).
  - Model macOS `libSystem.B.dylib` / BSD libc entry symbols (including leading-underscore symbol normalization such as `_malloc`, `_free`, `_memcpy`, `_snprintf`, `_strlcpy`, `_os_log`, and `_objc_msgSend` boundary handling).
  - Document Objective-C / Swift dynamic dispatch and PAC (`arm64e`) sound over-approximation boundaries (`INCOMPLETE` diagnostics rather than silent drops).
- **Qualification & verification**:
  - Cross-compiled or reproducible Mach-O fixture suite covering all 8 slicing acceptance classes + memory-corruption (`CWE-787`, `CWE-125`, `CWE-416`, `CWE-476`) and format-string (`CWE-134`) end-to-end live OCI CLI verification.

### 2. Android APK / DEX / Native JNI Platform (v2 — Spec in Review)
- Design document under active EGM review: [binabsinspector-android-analysis-platform-design.md](./binabsinspector-android-analysis-platform-design.md) (Rounds 1–2 resolved; awaiting Round 3).
- Hybrid two-worker OCI architecture (`:dex-worker` with SootUp + Apache-2.0 APK Analyzer, plus Ghidra/Z3 native worker for `android-aarch64-elf-jni-v1`), one-way DEX-to-native handoff with conservative JNI barriers, and unified `:contract` / `:supervisor` orchestration.

### 3. Numeric Range & Linear-Relation Abstract Domain Extension
- Extend the repaired Raw P-code + `KSet`/region core engine in a future version to track numeric intervals/ranges and linear relations (such as `0 <= i < n`) across loops without hitting `K` and collapsing to `TOP`.
- Evaluate finer-grained Z3 state-guard memoization if Gate G4 / real-world measurements show exact-`AbsEnv` LRU hit rates are insufficient.

### 4. Additional Linux ELF Target Profiles
- Qualify `linux-x86_32-elf-sysv-v1`, `linux-arm32-elf-eabi-v1`, and `linux-aarch64-elf-sysv-v1` profiles with per-ISA calling conventions, external models, and independent slicing + CWE acceptance fixtures.

### 5. Expanded Windows PE / C++ / CLI Capabilities
- Qualify UTF-16 Win32 `*W` API models, C++ STL `stdfuncs`, C++ exception/unwind edges, and floating-point/vector P-code operations.
- Investigate MinGW PE32 `cdecl` `_malloc`/`_free` IAT stub + heap-tracking behavior on `vuln_uaf` and MinGW `__main()` CRT `_onexit` modeling to eliminate `INCOMPLETE` noise when entering PE `main`.
- Add `bai diff` version-comparison workflow and optional `DEX_CONTROL` slicing post-Gate-A4.
- Add optional alternative host containment backends (`systemd-run --user` + `bwrap` or native Windows host sandboxing) as separately qualified host profiles if non-Podman environments become required.
