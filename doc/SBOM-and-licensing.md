# BinAbsInspector Gate G0 (G0a -> G0b) Toolchain Pins, SBOM, and GPLv3 License Review

- **Date**: 2026-12-09
- **Baseline Commit**: `658b41389b2fc16c2fcd4bfc5610f6c26d31ca6f` + pre-Phase-0 baseline commit `848e65a` (14 locally modified tracked files, 5 added unit test files, `doc/BinAbsInspector-SPEC.md`, `doc/binabsinspector-native-analysis-slicing-design.md`, and 14 `README.md` blueprints)
- **Target Scope**: Linux x86-64 host targeting `linux-x86_64-elf-sysv-v1`, `win-x86_64-pe-msx64-v1`, and `win-x86_32-pe-x86-v1`

---

## 1. Gate G0a -> G0b Conformance & Regression Parity

All existing Java `assert` statements across 34 test files (`17` unit test files / `272` assertions, `17` integration test files / `160` assertions; `432` total) were migrated to JUnit 4 `org.junit.Assert.*` so `-ea` and `-da` runs execute identical assertions.

| Gate | Toolchain | `test` (`-ea`) | `testAssertionsOff` (`-da`) | `integrationTest` (`-ea`) | `integrationTestAssertionsOff` (`-da`) | `buildExtension` | `javadoc` / `generateSbom` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **G0a** | OpenJDK `17.0.1`, Ghidra `10.4_PUBLIC_20230928`, Gradle `7.3.1`, Z3 `4.8.15` | 25 suites, 126/126 passed (0 fail) | N/A (pre-migration) | 22 suites, 81/81 passed (0 fail) | N/A (pre-migration) | Pass | N/A |
| **G0b** | OpenJDK `25.0.5.1+2-LTS`, Ghidra `12.2_PUBLIC_20261016`, Gradle `9.2.0`, Z3 `4.8.15` | 25 suites, 126/126 passed (0 fail) | 25 suites, 126/126 passed (0 fail) | 22 suites, 81/81 passed (0 fail) | 22 suites, 81/81 passed (0 fail) | Pass (zero stale JARs) | Pass (`build/reports/cyclonedx/bom.{json,xml}`) |

### Minimal Ghidra 10.4 -> 12.2 / JDK 25 / ErrorProne 2.53.0 Compatibility Ports
1. **Gradle test JVM flags (`build.gradle`)**: Added `-Djdk.serialFilterFactory=ghidra.framework.remote.GhidraSerialFilterFactory` (preventing Gradle's test worker from freezing `ObjectInputFilter$Config$BuiltinFilterFactory` prior to Ghidra 12.2 `HeadlessGhidraApplicationConfiguration` initialization), plus Ghidra 12.2 `launch.properties` JDK 25 flags (`--enable-native-access=ALL-UNNAMED`, `--sun-misc-unsafe-memory-access=allow`, `-Xshare:off`, and `-javaagent:mockito-core-5.20.0.jar`).
2. **ErrorProne `2.53.0` (`GraphBase.Node.equals`)**: Added `equals(Object)` matching `GraphBase.Node.hashCode()` to satisfy `[EqualsHashCode]`.
3. **Ghidra 12.2 thunk parameter lookup (`CheckerBase`, `ExternalFunctionBase`)**: In Ghidra 12.2, `Function.getParameter(ordinal)` returns `null` on PLT thunk functions even when `getParameterCount() > 0`. Added fallback unwrapping `function.getThunkedFunction(true)` when `getParameter(ordinal)` or `getReturn()` returns `null` on a thunk.
4. **Ghidra 12.2 ARM32 `PrototypeModel.getArgLocation` fix (`InputVarArgsFunctionBase`)**: Ghidra 12.2 fixed ARM32 AAPCS `getArgLocation(2, null, LongLongDataType)` from `Stack[0x0]:8` to register pair `r3:4,r2:4`, exposing that `InputVarArgsFunctionBase` passed non-pointer scalar types to `getArgLocation` and only tainted 4 bytes of `*bufPtr` instead of `paramType.getLength()` (8 bytes for `%lld`). Updated `InputVarArgsFunctionBase` to resolve variadic argument locations as pointers and taint the target scalar's full byte width.

---

## 2. Frozen Gate G0b Toolchain & Checksum Pins

| Component | Pinned Version / Ref | SHA-256 Digest |
| --- | --- | --- |
| Base JDK OCI Image | `docker.io/library/eclipse-temurin:25-jdk-noble` (`Temurin-25.0.5.1+2-LTS`) | `sha256:acc4d8b32758e9f7d0b00de5ac67a44d84681a4e771f2e7b4519f6d35446614d` |
| Fixture Builder Base Image | `docker.io/library/debian:bookworm-slim` (`gcc 12.2.0`, `x86_64-w64-mingw32-gcc 12-win32`, `i686-w64-mingw32-gcc 12-win32`) | `sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` |
| Ghidra (G0a baseline) | `ghidra_10.4_PUBLIC_20230928.zip` (`Ghidra_10.4_build`) | `6911d674798f145f8ea723fdd3eb67a8fae8c7be92e117bca081e6ef66acac19` |
| Ghidra (G0b production) | `ghidra_12.2_PUBLIC_20261016.zip` (`Ghidra_12.2_build`, rev `8ca9077040cc43cd790babcfccf19475622a3e9a`) | `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67` |
| Gradle Wrapper | `gradle-9.2.0-bin.zip` (satisfies Ghidra 12.2 `application.gradle.min=9.1`) | `df67a32e86e3276d011735facb1535f64d0d88df84fa87521e90becc2d735444` |
| Z3 Source Archive | `z3-4.8.15.tar.gz` (JNI built cleanly against OpenJDK 25 headers) | `2abe7f5ecb7c8023b712ffba959c55b4515f4978522a6882391de289310795ac` |
| Tracked `lib/javimmutable-collections-2.4.1.jar` | `2.4.1` | `6ca68d7b3250cb9f89111e34f54c759947de29f4803b73f3f02c374e289bfde0` |
| Tracked `lib/forms_rt.jar` | IntelliJ Forms Runtime | `0baf99811cd94704293e6cb8cb152a933ce55f836cfa2fff04b4e761a2c9bdcc` |
| Tracked `lib/com.microsoft.z3.jar` | `4.8.15` (overridden by `-PZ3_JAVA_JAR` in container builds) | `d2ebff9e2f07aed8e782e36bb1bdb16b28ac64f03820813660c7787e67a87639` |

---

## 3. Frozen Ghidra 12.2 Runtime & Headless Findings

- **Native decompiler binary path**: `/opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile` (confirmed).
- **Jackson packaging decision**: Ghidra `12.2_PUBLIC_20261016` ships **no Jackson JARs** under `/opt/ghidra`. Therefore `buildExtension` bundles `:contract`'s single pinned Jackson `2.22.1` (`jackson-databind:2.22.1`, `jackson-core:2.22.1`, `jackson-annotations:2.22`) into `<extension>/lib/`.
- **Log4j2 alignment**: Ghidra `12.2_PUBLIC_20261016` bundles `log4j-api-2.26.1.jar` and `log4j-core-2.26.1.jar`; `log4j-layout-template-json` (backing `src/main/resources/log4j2_json.xml`) is aligned to `2.26.1` with transitive `log4j-api`/`log4j-core` excluded so Ghidra's copies are never duplicated.
- **MinGW PE64/PE32 cspec & `ProgramLoader` behavior**:
  - `tiny_elf64`: `Executable and Linking Format (ELF)`, `x86:LE:64:default`, `cspec=gcc`.
  - `tiny_pe64.exe` (MinGW-w64): `Portable Executable (PE)`, `x86:LE:64:default`, `cspec=windows`.
  - `tiny_pe32.exe` (MinGW-w64): `Portable Executable (PE)`, `x86:LE:32:default`, `cspec=windows`.
  - `corrupt.bin` (raw invalid bytes): Ghidra 12.2 `ProgramLoader` fails import before `-preScript` runs (`No load spec found for import file` / `ERROR REPORT: Import failed for file:`).
- **Ghidra 12.2 analyzer names**: Verified per format (`ELF Scalar Operand References` on ELF64; `Scalar Operand References`, `WindowsResourceReference`, `MinGW Relocations` on PE64/PE32; `X86 Function Callee Purge` on PE32; `x86 Constant Reference Analyzer` on all three; `Decompiler Parameter ID`, `Decompiler Switch Analysis`, `Demangler GNU`, `Demangler Microsoft`, `PDB Universal`, `PDB MSDIA`, `ASCII Strings`, `GCC Exception Handlers`, `Aggressive Instruction Finder`, `Embedded Media`, `Variadic Function Signature Override` disabled on qualified profiles).

---

## 4. CycloneDX SBOM & GPLv3 License Compatibility Review

Run `./gradlew generateSbom` (backed by `org.cyclonedx.bom:3.6.1`) to emit machine-readable CycloneDX SBOM artifacts at `build/reports/cyclonedx/bom.json` and `build/reports/cyclonedx/bom.xml`.

| Component | Version | License | Scope | GPLv3 Compatibility |
| --- | --- | --- | --- | --- |
| BinAbsInspector | `1.0.0-SNAPSHOT` | GPL-3.0-only | Primary project | Base license (GPLv3) |
| Ghidra | `12.2_PUBLIC_20261016` | Apache-2.0 | Runtime host framework | Compatible (Apache-2.0 -> GPLv3) |
| Z3 (`libz3.so`, `libz3java.so`, `com.microsoft.z3.jar`) | `4.8.15` | MIT | Runtime JNI + Java binding | Compatible (MIT -> GPLv3) |
| `javimmutable-collections` | `2.4.1` | Apache-2.0 | Extension runtime (`lib/`) | Compatible |
| `forms_rt` | Bundled | Apache-2.0 | Legacy GUI `ConfigDialog` (`lib/`) | Compatible |
| `jackson-databind`, `jackson-core`, `jackson-annotations` | `2.22.1` / `2.22` | Apache-2.0 | `:contract`, `:supervisor`, extension runtime | Compatible |
| `log4j-layout-template-json` | `2.26.1` | Apache-2.0 | Extension runtime (legacy `-json` log4j2 layout) | Compatible |
| `error_prone_annotations` / `error_prone_core` | `2.53.0` | Apache-2.0 | Compile-time / annotation processor | Compatible |
| `com.networknt:json-schema-validator` | `2.0.8` | Apache-2.0 | `:supervisor` runtime, `:contract` test-only | Compatible |
| └ `com.ethlo.time:itu` | `1.14.0` | Apache-2.0 | Transitive of `json-schema-validator` | Compatible |
| └ `jackson-dataformat-yaml` | `2.22.1` | Apache-2.0 | Transitive of `json-schema-validator` | Compatible |
| └ `org.yaml:snakeyaml` | `2.5` | Apache-2.0 | Transitive of `json-schema-validator` | Compatible |
| └ `org.slf4j:slf4j-api` | `2.0.17` | MIT | Transitive of `json-schema-validator` | Compatible |
| `junit:junit` / `org.hamcrest:hamcrest-core` | `4.13.2` / `1.3` | EPL-1.0 / BSD-3-Clause | Test-only (never shipped) | Test-only (not distributed) |
| `org.mockito:mockito-core` (+ Byte Buddy) | `5.20.0` | MIT / Apache-2.0 | Test-only (never shipped) | Test-only (not distributed) |
| `org.jacoco` | `0.8.14` | EPL-2.0 | Build/test coverage tool only | Build-only (not distributed) |

**License Gate Verdict**: **PASS**. Zero `org.json` ("Good, not Evil" JSON License) or GPLv3-incompatible dependencies exist anywhere in the direct or transitive runtime dependency trees of root, `:contract`, or `:supervisor`.
