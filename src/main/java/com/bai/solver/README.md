# com.bai.solver

Interprocedural context-sensitive fixpoint engine, frozen P-code snapshot builders, pure P-code transfer semantics, CFG/CallGraph/WTO worklist, and bounded Z3 path-constraint solver.

## Overview

`com.bai.solver` executes abstract interpretation over Ghidra Raw P-code and produces an immutable `FrozenNativeFacts` / `ReadOnlyRunContext` snapshot consumed by `com.bai.dep`, `com.bai.checkers`, and `com.bai.worker`. Its architecture separates fixpoint iteration (`InterSolver`, `Worklist`, `PcodeVisitor`) from shared pure P-code semantics (`PurePcodeTransfer`) and native Z3 constraint solving (`ConstraintSolver`).

## Interface

| Class | Role |
| :--- | :--- |
| [InterSolver.java](InterSolver.java) | Context-sensitive interprocedural fixpoint driver (`EngineRunState`), x86 `DF=0` entry seeding, bounded `max_worklist_steps`, and `freezeFacts()` builder. |
| [PcodeVisitor.java](PcodeVisitor.java) / [PurePcodeTransfer.java](PurePcodeTransfer.java) | Shared pure Raw P-code transfer engine (`PurePcodeTransfer.forReplay(...)`) used both during fixpoint convergence and O(1) read-only post-convergence replay. |
| [FrozenPcodeView.java](FrozenPcodeView.java) / [PcodeSupportInventory.java](PcodeSupportInventory.java) | Immutable P-code instruction/op snapshots plus explicit P-code support classification (42 visitor exact, 35 solver exact, 27 common unsupported, 7 solver-only unsupported, 5 High P-code N/A). |
| [FrozenNativeFacts.java](FrozenNativeFacts.java) / [ReadOnlyRunContext.java](ReadOnlyRunContext.java) / [FinalizedOpFact.java](FinalizedOpFact.java) / [ResolvedCallSiteIndex.java](ResolvedCallSiteIndex.java) | Frozen post-convergence per-context states, resolved call targets, and replay facts decoupled from live Ghidra `Program` mutation. |
| [OpFactObserver.java](OpFactObserver.java) / [UnresolvedControlFlowLedger.java](UnresolvedControlFlowLedger.java) | Streaming op-fact observer hook and ledger tracking unresolved indirect jumps/calls and fallback targets for obligation degradation. |
| [GraphBase.java](GraphBase.java) / [CFG.java](CFG.java) / [CallGraph.java](CallGraph.java) / [Worklist.java](Worklist.java) | Deterministic directed graph base (generation counters, explicit node retention, non-mutating accessors), intraprocedural CFG with cached unmodifiable Weak Topological Order (`wtoGeneration`), native transition call graph (`fromNativeTransitions`), and WTO-ordered worklist. |
| [ConstraintSolver.java](ConstraintSolver.java) / [SolverResult.java](SolverResult.java) | `AutoCloseable` Z3 `4.8.15` solver with `Cleaner` reclamation, `DEFAULT_Z3_MEMORY_MIB = 512`, `DEFAULT_CACHE_CAPACITY = 1024`, `CIRCUIT_BREAKER_THRESHOLD = 3`, seven `SolverOutcome` classifications, `interrupt()`, and `resetRunStates()`. |

## Invariants

- **Deterministic Graph & WTO State**: `GraphBase` tracks structural `generation`, preserves explicit nodes across `deleteEdge`, never mutates graphs inside `getSuccs`/`getPreds`, and `CFG` exposes unmodifiable `getWTOMap()` synchronized via `wtoGeneration`.
- **Bounded Z3 Resource Usage & Safe Lifecycle**: Native Z3 handles are owned through `AutoCloseable` + `Cleaner`, bounded by `DEFAULT_Z3_MEMORY_MIB` (`512`) and an LRU feasibility cache (`1024`), fail open cleanly after `CIRCUIT_BREAKER_THRESHOLD` (`3`) consecutive failures, and support cooperative cancellation via `interrupt()`.
- **Pure Shared Transfer**: `PurePcodeTransfer` contains no Ghidra `Program` writes or checker callbacks, guaranteeing convergence transfer and `ScopeReplayCoordinator` replay compute identical `FinalizedOpFact`s.
- **Explicit Unsoundness & Unknown Accounting**: Unmodeled opcodes (`PcodeSupportInventory`) and unresolved control flow (`UnresolvedControlFlowLedger`) widen affected abstract values conservatively and record obligations rather than dropping edges silently.

## Side Effects

- Allocates and closes native Z3 `Context` / `Solver` instances via JNI (`libz3` / `libz3java`) unless disabled or stubbed.
- Emits diagnostics and obligation status updates into `DiagnosticCollector` and `ObligationTracker`.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test --tests 'com.bai.solver.*'` — Verifies graph/WTO invariants, `PcodeSupportInventory` classification, `PurePcodeTransfer` semantics, Z3 solver cleanup/circuit-breaker/interruption, and worklist convergence.
- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar integrationTest --tests 'com.bai.solver.*'`
