# com.bai.util

Target architecture/ABI descriptors, per-run session state, diagnostic/obligation tracking, configuration, CWE reporting containers, and logging isolation.

## Overview

`com.bai.util` supplies cross-cutting runtime infrastructure shared across `worker`, `dep`, `solver`, `env`, and `checkers`, ensuring explicit failure handling (exceptions rather than `System.exit`), deterministic per-run resets, and structured diagnostic/obligation accounting.

## Interface

| Class | Role |
| :--- | :--- |
| [Architecture.java](Architecture.java) / [UnsupportedArchitectureException.java](UnsupportedArchitectureException.java) | Extracts endianness, word bits, stack/base pointers, and instruction-set identity from Ghidra `Program`; throws `UnsupportedArchitectureException` instead of calling `System.exit`. |
| [GhidraAbiAdapter.java](GhidraAbiAdapter.java) | Read-only adapter resolving calling conventions (`resolveCallingConvention`), `getKilledByCallList`, `getUnaffectedRegisters`, parameter/return storage, and `unwrapThunk` without mutating `Program`. |
| [Config.java](Config.java) | Run configuration (`EntryPoint`, timeouts, K-set limit, Z3/decompiler/checker options, symbol overrides) and `HeadlessParser` throwing structured configuration exceptions. |
| [RunSession.java](RunSession.java) / [GlobalState.java](GlobalState.java) | Per-run `RunSession` state container plus static `GlobalState` bridge with `reset()` and `resetAll()` clearing pools, Z3 contexts, `RegionBase` allocators, and model caches. |
| [DiagnosticCollector.java](DiagnosticCollector.java) / [ObligationTracker.java](ObligationTracker.java) | Capped (`DEFAULT_MAX_DIAGNOSTICS = 4096`) `Diagnostic` recorder and `NativeObligation` status tracker feeding `AnalysisReport`. |
| [CWEReport.java](CWEReport.java) | Immutable/comparable CWE finding container (`getVersion`, `getDetails`, address/CWE/message identity) used across strict and legacy checkers. |
| [Logging.java](Logging.java) | Dedicated Log4j2 `LoggerContext` wrapper selecting `log4j2_{default,debug,json}.xml` cleanly without hijacking Ghidra's root logger. |
| [Utils.java](Utils.java) / [StringUtils.java](StringUtils.java) | Safe address conversion, varnode/program memory readers, and string formatting helpers. |

## Invariants

- **Fail-Closed Library Errors**: `Architecture` and `Config.HeadlessParser` throw checked/runtime exceptions instead of terminating the JVM with `System.exit`.
- **Per-Run State Isolation**: `GlobalState.resetAll()` resets `RunSession`, `DiagnosticCollector`, `ObligationTracker`, `ConstraintSolver.resetRunStates()`, `External.resetPool()`, `RegionBase.resetAccumulator()`, and `FunctionModelManager.resetStdContainers()`.
- **Bounded Diagnostics**: `DiagnosticCollector` caps stored diagnostics at `DEFAULT_MAX_DIAGNOSTICS` (`4096`) to prevent unbounded memory growth under pathological inputs.

## Side Effects

- `Logging` initializes a dedicated Log4j2 `LoggerContext` and writes console/log output.
- `GlobalState` holds static active-run references (`currentProgram`, `flatAPI`, `arch`, `config`, `runSession`) cleared on `resetAll()`.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test --tests 'com.bai.util.*'` — Verifies architecture validation, `GhidraAbiAdapter`, `DiagnosticCollector` caps, `ObligationTracker`, and `GlobalState.resetAll()`.
