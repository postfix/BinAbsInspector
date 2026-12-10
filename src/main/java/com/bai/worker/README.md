# com.bai.worker

In-container Ghidra headless execution lifecycle connecting [BinAbsInspectorWorker.java](../../../../../../worker_scripts/BinAbsInspectorWorker.java) to abstract interpretation, native dependency slicing, strict checkers, and bounded candidate JSON emission.

## Overview

`com.bai.worker` drives a single deterministic, fail-closed analysis run inside the containerized Ghidra headless process. After [BinAbsInspectorPreAnalysis.java](../../../../../../worker_scripts/BinAbsInspectorPreAnalysis.java) validates `request.json`, `ProfileManifest` SHA-256 pins, architecture/CSpec compatibility, and analyzer allowlists, `WorkerRunner` executes the analysis pipeline (`VALIDATING -> IMPORTING -> ANALYZING -> DEPENDENCIES -> CHECKING -> FINALIZING -> TERMINAL`), coordinates O(1) memory op-fact replay for streaming checkers, and atomically emits a size-bounded `WorkerCandidate` JSON file.

## Interface

| Class | Role |
| :--- | :--- |
| [WorkerRunner.java](WorkerRunner.java) | State-machine coordinator (`WorkerState`, `SolverDriver`, `DependencyAdapter`, `CheckerAdapter`, `WorkerOutcome`). Resolves exact declared entry points (`address` or `symbol`, zero implicit `main`/`e_entry` fallback), invokes solver/dependency/checker adapters, enforces shutdown-hook and cancellation cleanup (`GlobalState.resetAll()`, `ConstraintSolver.resetRunStates()`), and publishes bounded `WorkerCandidate` output via `BoundedOutputStream`. |
| [BoundedOutputStream.java](BoundedOutputStream.java) | `OutputStream` decorator enforcing `maxBytes` via `ReportLimitExceededException`, paired with `writeCandidateAtomically` (temp file + `fsync` + `ATOMIC_MOVE`) and `createOverflowFallbackCandidate` when serialized output exceeds configured report limits. |
| [ScopeReplayCoordinator.java](ScopeReplayCoordinator.java) | Read-only post-convergence replay engine (`replayScope(FrozenNativeFacts, ReadOnlyRunContext, ScopeKind, Consumer<FinalizedOpFact>)`) streaming `FinalizedOpFact` records through `PurePcodeTransfer.forReplay` in O(1) memory per context (`RUN`, `FUNCTION`, `CONTEXT`; `DECOMPILER_LOCAL -> 0`). |

## Invariants

- **Strict State Cleanup**: Every exit path (`TERMINAL` or exception) runs `GlobalState.resetAll()` and `ConstraintSolver.resetRunStates()`, freeing per-run Ghidra/Z3/pool state and removing the `bai-worker-shutdown-bridge` hook safely.
- **No Implicit Entry Fallback**: Missing or ambiguous entry symbols/addresses fail explicitly rather than guessing `main` or ELF/PE entry headers.
- **Bounded Memory & Output**: Replay streams facts per context without retaining full P-code traces across contexts, and candidate output exceeding `LimitsSettings` (`max_report_bytes`) degrades deterministically to an atomic overflow fallback candidate.

## Side Effects

- Reads `request.json` from the staged workspace (`BAI_REQUEST_PATH` / worker workdir) and invokes Ghidra analysis, Z3 via `ConstraintSolver`, `SliceService`, and strict `CheckerRunner`.
- Atomically writes candidate JSON (`worker-candidate.json` or configured output path) via `BoundedOutputStream.writeCandidateAtomically`.
- Registers and removes a temporary JVM shutdown hook (`bai-worker-shutdown-bridge`) that invokes `ConstraintSolver.interrupt()` on active solver instances upon `SIGTERM`.

## Verification

- `./gradlew test --tests 'com.bai.worker.*'` — Unit tests covering `WorkerRunner` state transitions, shutdown hook cleanup, entry-resolution failures, `ScopeReplayCoordinator` bounded replay, and `BoundedOutputStream` atomic write + overflow fallback.
- `./gradlew integrationTest --tests SupervisorE2ETest` (with container image) — End-to-end containerized worker execution and candidate emission.
