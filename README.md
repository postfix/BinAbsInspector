# BinAbsInspector Blueprint

## System Overview

BinAbsInspector (Binary Abstract Inspector) is a static analyzer for automated reverse engineering and scanning vulnerabilities in binaries, which is a long-term research project incubated at [Keenlab](https://keenlab.tencent.com/). It is based on abstract interpretation with the support from Ghidra. It works on Ghidra's Pcode instead of assembly. Currently it supports binaries on x86, x64, armv7 and aarch64.

At runtime, the Ghidra entry script (`BinAbsInspector`) initializes shared analysis state (`GlobalState`, `Architecture`, `Logging`, `FunctionModelManager`), drives call-string-sensitive interprocedural P-code abstract interpretation (`InterSolver` -> `Context` -> `PcodeVisitor`, optionally backed by `ConstraintSolver` with Z3 for loop branch bounds), invokes online detectors (`MemoryCorruption`, `IntegerOverflowUnderflow`) during P-code transfer, and runs offline post-analysis checkers via `CheckerManager`.

## Subdirectories & System Boundaries

- **ghidra_scripts**: [./ghidra_scripts/README.md](./ghidra_scripts/README.md) - Ghidra script entry point (`BinAbsInspector`) and Swing configuration dialog (`ConfigDialog`, `ConfigDialog.form`) orchestrating headless/GUI configuration, `GlobalState` setup, `InterSolver` execution, `CheckerManager` runs, and Ghidra listing annotation.
- **src**: [./src/README.md](./src/README.md) - Production source root housing the `com.bai` Java analyzer packages:
  - [./src/main/java/com/bai/checkers/README.md](./src/main/java/com/bai/checkers/README.md) - Offline (`CheckerBase`, `CheckerManager`, `CWE78`, `CWE134`, `CWE190`, `CWE367`, `CWE426`, `CWE467`, `CWE676`, `CWE732`) and online (`IntegerOverflowUnderflow`, `MemoryCorruption`) CWE detectors.
  - [./src/main/java/com/bai/env/README.md](./src/main/java/com/bai/env/README.md) - Abstract domains (`ALoc`, `AbsEnv`, `AbsVal`, `KSet`, `Interval`), taint tracking (`TaintMap`), call-string-sensitive `Context` and `ContextTransitionTable`, memory regions (`region`), and C/C++ external and STL function models (`funcs`).
  - [./src/main/java/com/bai/solver/README.md](./src/main/java/com/bai/solver/README.md) - Directed graph primitives (`GraphBase`), WTO-ordered `CFG` and `CallGraph`, `Worklist`, `InterSolver`, `PcodeVisitor`, and Z3-backed `ConstraintSolver`.
  - [./src/main/java/com/bai/util/README.md](./src/main/java/com/bai/util/README.md) - Shared `GlobalState`, `Architecture`, `Config` / `HeadlessParser`, `CWEReport`, `Logging`, `StringUtils`, and `Utils`.

Additional repository documentation: [./doc/developer_guide.md](./doc/developer_guide.md), [./doc/technical_details.md](./doc/technical_details.md).

## Global Invariants

- **Single-Run Static State & Lifecycle**: Analysis subsystems share unsynchronized static state in `[GlobalState.java:GlobalState]` (`currentProgram`, `flatAPI`, `config`, `ghidraScript`, `arch`, `eEntryFunction`) plus static pools across `ALoc`, `Context`, `Heap`, `Local`, `CFG`, `CallGraph`, `TaintMap`, `Logging`, `FunctionModelManager`, and `ContextTransitionTable`. `[BinAbsInspector.java:run]` initializes `Logging.init()` and `FunctionModelManager.initAll()` before executing `InterSolver` and `CheckerManager`, and calls `[GlobalState.java:reset]` only on full completion (early failure paths return without resetting).
- **Supported Architectures & Pointer Widths**: `[Architecture.java:Architecture(Program)]` only accepts Ghidra processor strings `"ARM"`, `"AARCH64"`, and `"x86"` (with `defaultPointerSize` 4 or 8); unsupported processors or pointer sizes terminate the JVM via `System.exit(-1)`.
- **Abstract Domain & Environment Precision Bounds**: `[KSet.java:join]` and `[KSet.java:insert]` widen sets reaching `>= GlobalState.config.getK()` to Top (note `[KSet.java:piece]` and `[KSet.java:subPiece]` do not widen on cardinality); `[Context.java:callstring]` bounds call-string depth by `GlobalState.config.getCallStringK()`; `[TaintMap.java:MAX_TAINT_CNT]` tracks at most 64 distinct taint source bits (wrapping modulo 64 on overflow); `[AbsEnv.java:set]` never stores Bot `KSet` values and asserts `newALoc.len * 8 == newKSet.getBits()` for non-Top entries.
- **Overlap-Aware Location Ordering**: `[ALoc.java:compareTo]` intentionally returns `0` for overlapping `[begin, begin + len)` intervals within the same `RegionBase` (inconsistent with `equals`) so `AbsEnv`'s `JImmutableTreeMap` supports overlap lookups.
- **Dispatch & Constraint Order**: `[PcodeVisitor.java:visit(Address)]` checks Heap UAF and Heap/Local OOB before local-pointer adjustment, dispatches call targets in order (mapped/external models -> C++ STL models -> internal `Context`), and invokes `[ConstraintSolver.java:solveBounds]` only when `GlobalState.config.isEnableZ3()` and `CFG.isInLoop(address)` both hold.
- **Checker Registration vs. Online Execution**: `[CheckerManager.java:CheckerManager.CHECKER_MAP]` registers exactly 7 offline checkers (`CWE134`, `CWE190`, `CWE367`, `CWE426`, `CWE467`, `CWE676`, `CWE78`); `CWE732` is not registered in `CHECKER_MAP`. `MemoryCorruption` (`CWE119`, `CWE125`, `CWE415`, `CWE416`, `CWE476`, `CWE787`) and `IntegerOverflowUnderflow` (`CWE190`, `CWE191`) run online exclusively from `PcodeVisitor` (which passes `isOverflow = true` on all `IntegerOverflowUnderflow.checkTaint` calls, so `CWE191` is never triggered from `PcodeVisitor`).
- **Report Deduplication**: `[Logging.java:report]` deduplicates `CWEReport` entries by `(cwe, address, context)` per `[CWEReport.java:equals]`.

## Global Side Effects

- **Ghidra Program Database Mutations**: `[Utils.java:registerExternalFunctionsConfig]`, `[Utils.java:defineMainFunctionSignature]`, `[ExternalFunctionBase.java:defineDefaultSignature]`, `[VarArgsFunctionBase.java:processVarArgsSignature]`, `[CppStdModelBase.java:defineDefaultSignature]`, and `[CWE78.java:CWE78.defineExecSignature]` open and commit Ghidra transactions on `GlobalState.currentProgram` to create/rename functions, apply signatures, or add call-site override `DataTypeSymbol` entries (`PcodeVisitor` triggers signature mutations only by delegating to these model methods). In GUI mode, `[BinAbsInspector.java:guiProcessResult]` highlights reported addresses in red and writes EOL comments to the active listing.
- **Global Static Pools & Registries**: Executing analysis mutates static pools/registries in `GlobalState`, `ALoc`, `Context`, `ContextTransitionTable`, `Heap`, `Local`, `RegionBase.accumulator`, `CFG`, `CallGraph`, `TaintMap`, `KSet` caches, `FunctionModelManager`, `PcodeVisitor` constraint caches, `MemoryCorruption.nullPointerDeferenceCallWhiteListMap`, and `Logging.cweReportMap`. `[GlobalState.java:reset]` clears most subsystem pools (not `GlobalState` fields, `CallGraph.pool`, `RegionBase.accumulator`, `KSet` caches, `PcodeVisitor` constraint caches, `MemoryCorruption.nullPointerDeferenceCallWhiteListMap`, or `FunctionModelManager.symbol2ExternalFunctionMap`/`symbol2StdModelMap`) and invokes `System.gc()`.
- **Native Z3 & Logging Resources**: `[Utils.java:checkZ3Installation]` and `[ConstraintSolver.java:ConstraintSolver()]` allocate native `com.microsoft.z3.Context`/`Optimize` instances (`ConstraintSolver` does not close its native `z3Ctx`). `[Logging.java:init]` reconfigures the global Log4j2 `LoggerContext` from `/log4j2_default.xml`, `/log4j2_debug.xml`, or `/log4j2_json.xml` in non-GUI mode.
- **Filesystem, Console, GUI, & Process Exit**: `[Utils.java:registerExternalFunctionsConfig]` reads external symbol map JSON files from disk; `[Config.java:HeadlessParser.parseConfig]` and `[Architecture.java:Architecture(Program)]` can terminate the JVM via `System.exit(-1)` on invalid arguments or unsupported architectures; `[ConfigDialog.java:showDialog]` and `[BinAbsInspector.java:guiProcessResult]` display Swing dialogs / Ghidra popups in GUI mode; `[Context.java:mainLoopTimeout]` spawns and shuts down an `ExecutorService`.

## System Verification

Requires `GHIDRA_INSTALL_DIR` to be set (via environment variable or `-PGHIDRA_INSTALL_DIR=<path>` per `build.gradle`):

- Unit tests: `./gradlew test`
- Integration tests: `./gradlew integrationTest`
- Build Ghidra extension: `./gradlew buildExtension`
- Generate Javadoc: `./gradlew javadoc`

---

## Installation

+ Install Ghidra according to [Ghidra's documentation](https://github.com/NationalSecurityAgency/ghidra#install)
+ Install [Z3](https://github.com/Z3Prover/z3) (tested version: 4.8.15)
+ Note that generally there are two parts for Z3 library: one is Java package, the other one is native library. The Java package is already included in "/lib" directory, but we suggest that you replace it with your own Java package for version compatibility.
  + For Windows, download a pre-built package from [here](https://github.com/Z3Prover/z3/releases), extract the zip file and add a PATH environment variable pointing to `z3-${version}-win/bin`
  + For Linux, install with package manager is NOT recommended, there are two options:
    1. You can download suitable pre-build package from [here](https://github.com/Z3Prover/z3/releases), extract the zip file and copy `z3-${version}-glibc-${version}/bin/*.so` to `/usr/local/lib/`
    2. or you can build and install z3 according to [Building Z3 using make and GCC/Clang](https://github.com/Z3Prover/z3#building-z3-using-make-and-gccclang)
  + For MacOS, it is similar to Linux.
+ Download the extension zip file from [release page](https://github.com/KeenSecurityLab/BinAbsInspector/releases)
+ Install the extension according to [Ghidra Extension Notes](https://ghidra-sre.org/InstallationGuide.html#GhidraExtensionNotes)

## Building

Build the extension by yourself; if you want to develop a new feature, please refer to [development guide](https://github.com/KeenSecurityLab/BinAbsInspector/wiki/Developer-Guide) (or local [./doc/developer_guide.md](./doc/developer_guide.md)).

+ Install Ghidra and Z3
+ Install [Gradle 7.x](https://gradle.org/releases/) (tested version: 7.4)
+ Pull the repository
+ Run `gradle buildExtension` under repository root
+ The extension will be generated at `dist/${GhidraVersion}_${date}_BinAbsInspector.zip`

## Usage

You can run BinAbsInspector in headless mode, GUI mode, or with docker.

+ With Ghidra headless mode.
```shell
$GHIDRA_INSTALL_DIR/support/analyzeHeadless <projectPath> <projectName> -import <file> -postScript BinAbsInspector "@@<scriptParams>"
```
`<projectPath>`   --   Ghidra project path.  
`<projectName>`   --   Ghidra project name.  
`<scriptParams>`  --   The argument for our analyzer, provides following options:

| Parameter                                 | Description                           |
| ----------------------------------------- | --------------------------------------|
| `[-K <kElement>]`                         | KSet size limit [K](https://github.com/KeenSecurityLab/BinAbsInspector/wiki/Technical-Details#kset)             |
| `[-callStringK <callStringMaxLen>]`       | Call string maximum length [K](https://github.com/KeenSecurityLab/BinAbsInspector/wiki/Technical-Details#context)|
| `[-Z3Timeout <timeout>]`                  | Z3 timeout                            |
| `[-timeout <timeout>]`                    | Analysis timeout                      |
| `[-entry <address>]`                      | Entry address                         |
| `[-externalMap <file>]`                   | External function model config        |
| `[-json]`                                 | Output in json format                 |
| `[-disableZ3]`                            | Disable Z3                            |
| `[-all]`                                  | Enable all checkers                   |
| `[-debug]`                                | Enable debugging log output           |
| `[-preserveCalleeSavedReg]`               | Preserve ARM/AArch64 callee-saved registers across calls |
| `[-check <cweNo1> [<cweNo2>...]]`         | Enable specific checkers (`HeadlessParser.usage()` prints `[-check "<cweNo1>[;<cweNo2>...]"]`, but `HeadlessParser.parseConfig` splits on single space and passes non-`-`-prefixed tokens directly to `CheckerManager.hasChecker` without `;` splitting or quote stripping) |

+ With Ghidra GUI
  1. Run Ghidra and import the target binary into a project
  2. Analyze the binary with default settings
  3. When the analysis is done, open `Window -> Script Manager` and find `BinAbsInspector.java`
  4. Double-click on `BinAbsInspector.java` entry, set the parameters in configuration window and click OK
  5. When the analysis is done, you can see the CWE reports in console window, double-click the addresses from the report can jump to corresponding address

+ With Docker

```shell
git clone git@github.com:KeenSecurityLab/BinAbsInspector.git
cd BinAbsInspector
docker build . -t bai
docker run -v $(pwd):/data/workspace bai "@@<script parameters>" -import <file>
```

## Implemented Checkers

So far BinAbsInspector supports following checkers:

+ [CWE78](https://cwe.mitre.org/data/definitions/78.html) (OS Command Injection)
+ [CWE119](https://cwe.mitre.org/data/definitions/119.html) (Buffer Overflow (generic case))
+ [CWE125](https://cwe.mitre.org/data/definitions/125.html) (Buffer Overflow (Out-of-bounds Read))
+ [CWE134](https://cwe.mitre.org/data/definitions/134.html) (Use of Externally-Controlled Format string)
+ [CWE190](https://cwe.mitre.org/data/definitions/190.html) (Integer overflow or wraparound)
+ [CWE367](https://cwe.mitre.org/data/definitions/367.html) (Time-of-check Time-of-use (TOCTOU))
+ [CWE415](https://cwe.mitre.org/data/definitions/415.html) (Double free)
+ [CWE416](https://cwe.mitre.org/data/definitions/416.html) (Use After Free)
+ [CWE426](https://cwe.mitre.org/data/definitions/426.html) (Untrusted Search Path)
+ [CWE467](https://cwe.mitre.org/data/definitions/467.html) (Use of sizeof() on a pointer type)
+ [CWE476](https://cwe.mitre.org/data/definitions/476.html) (NULL Pointer Dereference)
+ [CWE676](https://cwe.mitre.org/data/definitions/676.html) (Use of Potentially Dangerous Function)
+ [CWE787](https://cwe.mitre.org/data/definitions/787.html) (Buffer Overflow (Out-of-bounds Write))

## Project Structure

The structure of this project is as follows, please refer to [technical details](https://github.com/KeenSecurityLab/BinAbsInspector/wiki/Technical-Details) (or local [./doc/technical_details.md](./doc/technical_details.md)) or the [Chinese version article](https://keenlab.tencent.com/zh/2022/04/20/2022-BinAbsInspector-public-release/) for more details.

```text
├── ghidra_scripts                         Ghidra entry script and GUI config dialog
└── src
    ├── main
    │   ├── java
    │   │   └── com
    │   │       └── bai
    │   │           ├── checkers           checker implementation
    │   │           ├── env
    │   │           │   ├── funcs          function modeling
    │   │           │   │   ├── externalfuncs  external function modeling
    │   │           │   │   └── stdfuncs       cpp std modeling
    │   │           │   └── region         memory modeling
    │   │           ├── solver             analysis core and graph module
    │   │           └── util               utilities
    │   └── resources
    ├── test
    └── integration
```

You can also build the javadoc with `gradle javadoc`, the API documentation will be generated in `./build/docs/javadoc`.

## Acknowledgement

We employ [Ghidra](https://ghidra-sre.org/) as our foundation and frequently leverage [JImmutable Collections](http://brianburton.github.io/java-immutable-collections/) for better performance.  
Here we would like to thank them for their great help!
