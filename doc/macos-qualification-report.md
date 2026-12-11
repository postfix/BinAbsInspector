# BinAbsInspector macOS Apple Silicon (`arm64`) Thin Mach-O Qualification Report

- **Date**: 2026-12-11
- **Target Profile**: `darwin-arm64-macho-v1` (`MACHO64`, `Mac OS X Mach-O`, `AARCH64:LE:64:AppleSilicon`, `default`, 8-byte pointers)
- **Embedded Manifest SHA-256 (`contract/src/main/resources/profiles/darwin-arm64-macho-v1.json`)**: `263b28ce5e154c7985e7e4ad005bbc508a90a5f5af97bc9bf982767799b10908`
- **Host / Worker Environment**: Linux x86-64, rootless Podman, Ghidra `12.2_PUBLIC_20261016`, OpenJDK 25, Z3 `4.8.15` (JNI), Zig `0.14.0` (`localhost/bai-macos-fixtures:v1`)
- **Design Reference**: [binabsinspector-macos-arm64-macho-design.md](./binabsinspector-macos-arm64-macho-design.md)

---

## 1. Gate `M0` Empirical Discovery (`Q1`–`Q10`)

All Gate `M0` headless Ghidra `12.2` probes (`GateM0PreProbe.java`, `GateM0PostProbe.java`, `GateM0LaunchableProbe.java`) and cross-compiled Mach-O fixture builds (`container/Dockerfile.macos-fixtures`, `src/integration/resources/fixtures/build_macos_fixtures.sh`) completed on the host.

| ID | Empirical Pin | Observed Gate `M0` Result & Phase `M1` Impact |
| --- | --- | --- |
| `Q1` | `MachoLoader.MACH_O_NAME` | `"Mac OS X Mach-O"` (exact). Pinned in `darwin-arm64-macho-v1.json` (`ghidra_loader`). |
| `Q2` | `Program.ANALYSIS_PROPERTIES` top-level booleans & stripped calling convention | Verified all 30 top-level boolean keys on `darwin_vuln_exe.macho`, `arith_independent.macho`, and `darwin_dylib.dylib`: `AARCH64 ELF PLT Thunks`, `ASCII Strings`, `Aggressive Instruction Finder`, `Apply Data Archives`, `Basic Constant Reference Analyzer`, `Call Convention ID`, `Call-Fixup Installer`, `Condense Filler Bytes`, `Create Address Tables`, `Data Reference`, `Decompiler Parameter ID`, `Decompiler Switch Analysis`, `Demangler GNU`, `Disassemble Entry Points`, `Embedded Media`, `External Entry References`, `Function ID`, `Function Start Search`, `Function Start Search After Code`, `Function Start Search After Data`, `Mach-O Function Starts`, `Non-Returning Functions - Discovered`, `Non-Returning Functions - Known`, `Reference`, `Scalar Operand References`, `Shared Return Calls`, `Source Language Support`, `Stack`, `Subroutine References`, `Variadic Function Signature Override`. Pinned deterministic core subset (14 keys) in `darwin-arm64-macho-v1.json` `analyzers_enabled[]` with `"analyzers_disabled": []`. On `arith_independent_stripped.macho`, both functions (`_compute_dependent`, `entry`) have `callingConvention: "unknown"`, matching `{default, __cdecl, unknown}`. |
| `Q3` | `MH_DYLIB` `ImageBase` & rebasing | Ghidra `12.2` loads `darwin_dylib.dylib` at `ImageBase = 0x00000000` (`__TEXT 0x0..0x5f7`, `__text 0x5f8..0x78f`). `MachoLoader` exposes no `-loader-imagebase` CLI option (`WARN Skipping unsupported -loader-imagebase argument`). Pre-analysis `currentProgram.setImageBase(0x100000000L, true)` cleanly moves all blocks (`__TEXT: 100000000..1000005f7`, `__got: 100004000..10000400f`, `__const: 100008020..10000802f`, `EXTERNAL: 100010000..1000101ff`) and symbols (`_g_dylib_handler_table@100008020`) and auto-analysis succeeds; raw unrebased pointer words (`0x5f8`, `0x604`) remain in `__DATA_CONST,__const` (recorded for Phase `M1` post-load rebase handling). |
| `Q4` | `__DATA_CONST`, `__got`, `__stubs` across macOS 12, macOS 11, `MH_DYLIB`, `-undefined,dynamic_lookup` | Ghidra `12.2` maps `__got` (`__DATA_CONST`) with `write = true` (confirming `SG_READ_ONLY` normalization is required in Phase `M1`), while `__const` (`_g_dylib_handler_table`) maps with `write = false`. `__stubs` SLEIGH P-code is identical across `darwin_vuln_exe.macho`, `darwin_vuln_exe_macos11.macho`, `darwin_dylib.dylib`, and `darwin_objc_failclosed.macho`: 3 instructions `adrp x16, ...` (`COPY`), `ldr x16, [x16, #off]` (`COPY`/`INT_ADD`, `LOAD`, `READ` ref to `PTR_<sym>_<addr>`), `br x16` (`COPY`, `BRANCHIND`, `COMPUTED_JUMP` ref to stub entry). |
| `Q5` | `AARCH64:LE:64:AppleSilicon` `PrototypeModel` | Exposes `__cdecl` and `__thiscall` (`stackShift = 0`, `extraPop = 0`). |
| `Q6` | HINT-space PAC/BTI `CALLOTHER` ops | Under `-mcpu=generic -mbranch-protection=standard`, Ghidra `12.2` `AARCH64:LE:64:AppleSilicon` lifts HINT-space `paciasp` (`0xd503233f`) and `autiasp` (`0xd50323bf`) to empty P-code (`[]` no-ops; zero `CALLOTHER` ops emitted on `darwin_pac_canary.macho`). Non-HINT ARMv8.3 PAC userops (`AuthIA`, `AuthIB`, `AuthDA`, `AuthDB`, etc.) exist in `userDefinedOps`. |
| `Q7` | Canary epilogue Raw P-code | `subs x8, x8, x9` lifts to `COPY`, `INT_LESSEQUAL`, `INT_SBORROW`, `INT_SUB`, `INT_EQUAL` followed by `b.eq` `CBRANCH (ram, ok), zr`, directly foldable by `StackCanaryPolicy.foldReflexiveIdentity`. |
| `Q8` | `AutoImporter`, `GhidraLaunchable` single-JVM smoke check & `PROGRAM_INFO` | `AutoImporter` silently loaded a slice of `universal_fat.macho` as `Mac OS X Mach-O` (proving `WorkerLaunchWrapper` + `MachoHeaderPreflight` pre-import rejection is mandatory); `arm64e_thin.macho` and `x86_64_thin.macho` loaded as `Mac OS X Mach-O`; `truncated_header.macho` failed in `ProgramLoader` (`ERROR The ProgramLoader could not successfully load ...`). `GhidraLauncher` loaded `com.bai.probe.GateM0LaunchableProbe` from `/opt/ghidra/Ghidra/Extensions/BinAbsInspector/lib/gate-m0-probe.jar`, invoked `:contract`'s `StrictJsonCodec` and `ProfileManifest.embeddedManifestSha256("linux-x86_64-elf-sysv-v1")` (`12570bcda28982c2d03de852d56a3f35f148b33470bed6db30bc5cd75bc5e483`), and delegated to `AnalyzeHeadless` in one JVM (exit `0`; bootstrap-JAR contingency not needed). `PROGRAM_INFO` exposes `"Executable Format": "Mac OS X Mach-O"`, `"Mach-O File Type": "EXECUTE" \| "DYLIB"`, `"Required Library [    0]": "/usr/lib/libSystem.B.dylib"`; `ExternalManager` exposes `["<EXTERNAL>", "/usr/lib/libSystem.B.dylib"]`. |
| `Q9` | Pinned Debian & Zig `0.14.0` coordinates | Base image `docker.io/library/debian@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` + `https://ziglang.org/download/0.14.0/zig-linux-x86_64-0.14.0.tar.xz` (SHA-256 `473ec26806133cf4d1918caf1a410f8403a13d979726a9045b421b685031a982`), verified `/opt/zig.tar.xz: OK`. |
| `Q10` | Zig `0.14.0` Darwin compilation & `___*_chk` / probe emission | Zig `0.14.0` requires explicit minor version in triples (`aarch64-macos.12.0`, `aarch64-macos.11.0`, `x86_64-macos.12.0`), `-fno-sanitize=undefined` on `-O0` C fixtures, and `-mcpu=generic` alongside `-mbranch-protection=standard` to emit HINT-space `paciasp`/`autiasp` + `ret` instead of ARMv8.3 `retaa`. `__builtin___memcpy_chk`, `(__snprintf_chk)`, and `(__strlcpy_chk)` emit exact imports `___memcpy_chk`, `___snprintf_chk`, and `___strlcpy_chk`. Upstream LLVM in Zig `0.14.0` omits Apple Clang's `probe-stack="___chkstk_darwin"`, so `darwin_pac_canary.c` emits `mov x9, #0x4000; bl ___chkstk_darwin`, linking cleanly against Zig's bundled `libSystem.tbd`. |

---

## 2. Gate `M0` Fixture Artifact Checksums (`build/fixtures/darwin-arm64-macho-v1/SHA256SUMS`)

Verified on host via `sha256sum -c SHA256SUMS` (**21 / 21 OK**):

| Artifact | SHA-256 |
| --- | --- |
| `arith_independent.macho` | `697acd6940af57fc57fcee1245bb0450b28a6151b2d6f725f923a4bf386bd30a` |
| `arith_independent_stripped.macho` | `9e9b7f0d0b7720914254271773833cc8cf746360b87677a70dcf81c48519dc04` |
| `arm64e_thin.macho` | `4c3a9a3e273299848950132999e12944c1ef2afd9e0bfee1cb7fdd5d4d15f689` |
| `conditional_ctrl.macho` | `dae4d9782e179fa4ee9219ebabe568e72accb866923f3657aa151d16d7859ab4` |
| `darwin_dylib.dylib` | `79225fce7adac50dc68f818e040c4394ac6c27c05ebbd956b82564171a697ade` |
| `darwin_objc_failclosed.macho` | `44b4be02172697ddb84aa70f97093a530d823de40feff38d15f57979b16ea880` |
| `darwin_pac_canary.macho` | `570a85425022b46b1da58905cd33cd1b31818916738f74043dd999d5a532c891` |
| `darwin_varargs_fortify.macho` | `5b6bcb75af3274cd4bd52f200f9c2eae8dd0cf8f3086459a9fb71c399912cf8c` |
| `darwin_varargs_fortify_o1.macho` | `15630b768d14262514b7845fcf703a932e015a02bcd457b1806e2b0b1f93dd63` |
| `darwin_vuln_exe.macho` | `4f442f3366860187a1250f6fe855f715aec86ab9694bdf878d9abbba2d63ec01` |
| `darwin_vuln_exe_macos11.macho` | `a2a99a9f0b1e6e135fbf3a5b70d2e9b65af417fd8aed11374ab836f270328c88` |
| `entry-offsets.json` | `a4a9cffcf99714fac2afd36cf4d8432cc3c3821c3031454938b9e4cb9f7d8c12` |
| `helper_call_data.macho` | `3a5ceaa32019dcf43d3e87d69c2b36e154f46900500cd80ee30afcacf95ad1c3` |
| `local_overlap_mem.macho` | `5e8bdcd77697597b41474123027bfab53b5b8423823c46e185d1134c0a48af7e` |
| `loop_multi_exit.macho` | `b184c0a75ba0c689dba3cd1f7f66bd266b0887c3be7f79d84e7c51116ac755a8` |
| `model_conformance.macho` | `d1a7e687336d281ad9c3bd9630198885cb49088d6b6214a019002ea865f77201` |
| `reassign_merge.macho` | `34cc9b601dd635a4c9d356c87a86e8415107eb7aa85ff8c6e3ad2581545b257c` |
| `separate_contexts.macho` | `01de078da2f4932016a46b0ed8024fab5818568d07ed2e46ddba9330678e8b35` |
| `truncated_header.macho` | `ec4e6562d7cd82c440248efd28ebe56718974bc2fd50d4fbcdaa6f620ad5d879` |
| `universal_fat.macho` | `8649418f995777f8233fc1f53dcbad382487b558294850cb737a929cfb769f87` |
| `x86_64_thin.macho` | `7850da3aefd3c59d09bbe6a30d15ff8ac905165994efffefce4fee4d71faa6d9` |

---

## 3. Gate `M0` Step 4 & Subsequent Gate Status

- **Gate `M0` (Completed)**: Embedded `darwin-arm64-macho-v1.json` manifest, `ProfileManifest` registry (`4` embedded profiles), `supervisor/build.gradle` optional `runtime-pins.json` wiring, `.gitignore` fixture-script allowlists, and `:contract`/`:supervisor` 4-profile test updates prepared.
- **Gate `M0.5`–`M3`**: Pending execution in subsequent phases.
