# com.bai

Root package for the BinAbsInspector static analysis engine, worker lifecycle, native/decompiler slicing, abstract domains, vulnerability checkers, and shared utilities.

## Overview

`com.bai` partitions the Ghidra-hosted analyzer into six cohesive subpackages:

| Subpackage | Responsibility | Blueprint |
| :--- | :--- | :--- |
| `com.bai.worker` | In-container Ghidra headless execution lifecycle, O(1) scope replay, and bounded atomic candidate output. | [worker/README.md](worker/README.md) |
| `com.bai.dep` | Native raw P-code backward/forward dependency slicing and bounded `DECOMPILER_LOCAL` High P-code slicing. | [dep/README.md](dep/README.md) |
| `com.bai.solver` | Interprocedural fixpoint solver, frozen P-code snapshots, pure P-code transfer, CFG/CallGraph/Worklist, and Z3 constraint solver. | [solver/README.md](solver/README.md) |
| `com.bai.env` | Abstract environments (`AbsEnv`), K-Set / Provenance / Heap / Clobber / FlagGuard domains, memory regions, and external/C++ std models. | [env/README.md](env/README.md) |
| `com.bai.checkers` | Post-convergence strict checkers (`CheckerRunner`, `CheckerBase`, `CheckerManager`) and legacy CWE checkers. | [checkers/README.md](checkers/README.md) |
| `com.bai.util` | Architecture/ABI adapters, per-run session/diagnostic/obligation tracking, configuration, CWE report containers, and logging. | [util/README.md](util/README.md) |

## Interface

- **Headless Worker Entry**: [worker_scripts/BinAbsInspectorWorker.java](../../../../../worker_scripts/BinAbsInspectorWorker.java) delegates directly to `WorkerRunner.runFromHeadless(...)` in `com.bai.worker`.
- **Interactive / Legacy Script Entry**: [ghidra_scripts/BinAbsInspector.java](../../../../../ghidra_scripts/BinAbsInspector.java) initializes `GlobalState` / `RunSession` (`com.bai.util`), invokes `com.bai.solver`, and dispatches `com.bai.checkers`.
- **Shared DTO Boundary**: Consumes [com.bai.contract](../../../../../contract/README.md) types for v1 requests, identities, obligations, slices, diagnostics, and candidate reports.

## Invariants

- **Strict Layering**: `util` and `env` provide core representations without depending on `worker` or `dep`; `solver` consumes `env` and `util` and freezes immutable `FrozenNativeFacts` snapshots for `dep`, `checkers`, and `worker`.
- **Deterministic Per-Run Reset**: `GlobalState.resetAll()` and `ConstraintSolver.resetRunStates()` clear all static pools, Z3 contexts, region allocators, and run-scoped diagnostics cleanly between runs.
- **No Unhandled `Program` Mutation During Read-Only Phases**: `FrozenNativeFacts` / `ReadOnlyRunContext` isolate post-convergence slicing and checking from Ghidra `Program` transactions.

## Side Effects

- Interacts with Ghidra's loaded `Program`, native Z3 (`libz3` / `libz3java`) via `ConstraintSolver`, and `decompile` subprocesses via `DecompilerSliceAdapter` during active runs.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test integrationTest`
- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar testAssertionsOff integrationTestAssertionsOff` (runs with `-da`, verifying no production semantics depend on `assert`).
- Root `JavaCompile` applies `-Xlint:unchecked -Xlint:deprecation` and `net.ltgt.errorprone` (`error_prone_core:2.53.0`).
