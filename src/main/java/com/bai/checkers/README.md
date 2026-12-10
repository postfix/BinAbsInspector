# com.bai.checkers

Post-convergence strict vulnerability checkers, CWE detectors, capability accounting, and legacy script compatibility checkers.

## Overview

`com.bai.checkers` inspects converged abstract interpretation states, O(1) streamed `FinalizedOpFact` records, and dependency slices (`com.bai.dep`) to emit bounded, reproducible CWE observations and capability reports without mutating Ghidra `Program` state during strict worker runs:

- **Strict Checker Registry (`CheckerManager.STRICT_CHECKER_MAP`)**: 11 registered checker IDs (`memory_corruption`, `integer_overflow_underflow`, `cwe190_alloc_pattern`, `cwe134`, `cwe467`, `cwe676`, `cwe78`, `cwe367`, `cwe426`, `cwe732`, `benign_arithmetic_property`).
- **Legacy Registry (`CheckerManager.LEGACY_CHECKER_MAP`)**: 7 preserved uppercase legacy CWE checkers (`CWE134`, `CWE190`, `CWE367`, `CWE426`, `CWE467`, `CWE676`, `CWE78`) for interactive/legacy `ConfigDialog` & `ghidra_scripts/BinAbsInspector.java` runs.

## Interface

| Component | Role |
| :--- | :--- |
| [CheckerManager.java](CheckerManager.java) | Maintains `STRICT_CHECKER_MAP` and `LEGACY_CHECKER_MAP`, provides `createStrictChecker`, `getStrictCheckerIds`, `runLegacyPostConvergenceCheckers`, and `runAllCheckers`. |
| [CheckerRunner.java](CheckerRunner.java) | Orchestrates strict worker checking: collects required slice requests (`collectSliceRequests`), handles zero-trigger scope summaries (`ZERO_TRIGGER_SCOPE_SUMMARY`, `applyZeroTriggerCapabilities`), streams all contexts once via `ScopeReplayCoordinator` (`streamReplayAllContexts`), and runs `evaluate(CheckerContext)`. |
| [CheckerDescriptor.java](CheckerDescriptor.java) / [CheckerContext.java](CheckerContext.java) / [CheckerExecutionResult.java](CheckerExecutionResult.java) | Checker capability/slice-requirement metadata, read-only execution context (`FrozenNativeFacts`, `ReadOnlyRunContext`, slice results), and structured result container (observations, capability statuses, diagnostics). |
| [CheckerBase.java](CheckerBase.java) | Abstract base offering strict `descriptor()`/`evaluate(CheckerContext)` contracts plus read-only symbol normalization, `NativeOpId` resolution, `GhidraAbiAdapter`-backed `getParamALocs`/`getParamKSet`, and legacy `check()` bridge. |
| [MemoryCorruption.java](MemoryCorruption.java) | `memory_corruption` — Detects CWE-119, CWE-125, CWE-415, CWE-416, CWE-476, and CWE-787 via strict `evaluateOpFact` / `evaluatePointerAccess` / `evaluateAccessExtent` streaming and legacy hooks (`SCOPE_NOTE` documents exact scope). |
| [IntegerOverflowUnderflow.java](IntegerOverflowUnderflow.java) | `integer_overflow_underflow` — Detects CWE-190 / CWE-191 integer overflow and underflow from qualified tainted input sources (`isQualifiedInputSource`, `evaluateOpFact`, `checkTaint`). |
| [CWE78.java](CWE78.java), [CWE134.java](CWE134.java), [CWE190.java](CWE190.java), [CWE367.java](CWE367.java), [CWE426.java](CWE426.java), [CWE467.java](CWE467.java), [CWE676.java](CWE676.java), [CWE732.java](CWE732.java) | Targeted CWE detectors for OS command injection (`cwe78`), format strings (`cwe134`), alloc-size multiplication patterns (`cwe190_alloc_pattern`), TOCTOU races (`cwe367`), untrusted search paths (`cwe426`), `sizeof(ptr)` (`cwe467`), dangerous functions (`cwe676`), and insecure permissions (`cwe732`). |
| [BenignArithmeticPropertyChecker.java](BenignArithmeticPropertyChecker.java) | `benign_arithmetic_property` — Verifies arithmetic safety invariants and prevents false-positive overflow reports on benign bounded arithmetic. |

## Invariants

- **Post-Convergence Isolation**: Strict checkers execute strictly after fixpoint convergence over `FrozenNativeFacts`, streamed `FinalizedOpFact` records, and `SliceService` outputs—never mid-fixpoint inside `PcodeVisitor` and never mutating `Program`.
- **Single-Pass Streaming Replay**: `CheckerRunner.streamReplayAllContexts` replays all converged contexts once to feed streaming checkers (`MemoryCorruption`, `IntegerOverflowUnderflow`) in O(1) memory per scope.
- **Explicit Capability & Zero-Trigger Accounting**: Disabled, errored, or zero-trigger checkers record explicit `CapabilityStatus` and diagnostic reasons rather than pretending full coverage.

## Side Effects

- Appends `Observation` / `CWEReport`, `Diagnostic`, and `CapabilityStatus` records into `CheckerExecutionResult` / `GlobalState` reporting structures; emits no Ghidra `Program` writes.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test --tests 'com.bai.checkers.*'`
- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar integrationTest --tests 'com.bai.checkers.*'`
