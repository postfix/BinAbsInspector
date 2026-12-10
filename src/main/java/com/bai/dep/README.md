# com.bai.dep

Qualified native raw P-code backward/forward slicing, decompiler-local High P-code dependency slicing, and dependency/slice budget reporting.

## Overview

`com.bai.dep` implements both native raw P-code dependency extraction (used for all native slice scopes `RUN`, `FUNCTION`, `CONTEXT` and checker obligation validation) and bounded Ghidra Decompiler `DECOMPILER_LOCAL` slicing on explicit user/checker requests. Every slice tracks exact `DependenciesSection`, `CapabilityStatus`, `NativeObligation`, and `Diagnostic` records without mutating Ghidra `Program` state.

## Interface

| Class | Role |
| :--- | :--- |
| [DependencyEdge.java](DependencyEdge.java) | Immutable typed dependency edge (`DATA`, `CONTROL`, `MEMORY`, `CALL`, `RETURN`) linking canonical `Identities` / `LocationId` / `NativeOpId` nodes with provenance metadata. |
| [DependencyGraph.java](DependencyGraph.java) | Directed dependency graph container plus structural summaries (`MemorySpan`, `BoundaryLoadTarget`, `BoundaryStoreTarget`, `ContextBoundarySummary`, `EdgeMetadata`, `LocalContextDependencyGraph`). |
| [NativeDependencyExtractor.java](NativeDependencyExtractor.java) | Context-sensitive (`extractContext`) and function-scoped (`extractFunction`) native P-code backward/forward extractor over `FrozenNativeFacts` and `AbsEnv` (using `ByteDefMap`/`DefState` byte-precise stack/register/global/heap reaching definitions and `ChkPostDominanceAlgorithm` post-dominance control dependencies). |
| [DecompilerSliceAdapter.java](DecompilerSliceAdapter.java) | Bounded on-demand High P-code decompiler adapter (`DEFAULT_MAX_PAYLOAD_MBYTES = 16`, `DEFAULT_TIMEOUT_SECONDS = 15`) with synthetic High opcode handling (`isSyntheticHighOpcode`), `operandSpacesMatch`, `resolveHighOpId`, `resolveHighVarnodeId`, `buildDependencyGraph`, and bounded `DECOMPILER_LOCAL` slicing (`DecompileOutcome`). |
| [SliceService.java](SliceService.java) | Facade orchestrating ordered slice requests (`DEFAULT_DEPENDENCY_WORK_BUDGET = 100_000`, `CANONICAL_CHECKER_REQUEST_ORDER`, `CLI_REQUEST_ORDER`), executing `executeAll`, tracking checker capability evaluation (`markCheckerCapabilitiesEvaluated`, `capabilityStatuses`), and synthesizing `dependenciesSection`. |

## Invariants

- **Bounded Work & Decompiler Payloads**: Native dependency extraction enforces `DEFAULT_DEPENDENCY_WORK_BUDGET` (`100_000` work units) or manifest `BudgetBundle` limits; `DecompilerSliceAdapter` enforces a per-function decompile timeout (`15s` default) and XML payload limit (`16 MiB` default) without spawning unbounded threads.
- **Explicit Incomplete/Truncated Reporting**: Any unresolved indirect jump/call, clobbered unknown-external memory boundary, budget exhaustion, or unsupported P-code op degrades slice completeness and corresponding `CapabilityStatus` rather than silently omitting dependencies.
- **Read-Only Program Access**: Extraction and slicing operate solely on `FrozenNativeFacts`, `ReadOnlyRunContext`, and transient `DecompileResults`; no `Program` annotations or database writes occur.

## Side Effects

- Invokes Ghidra `DecompInterface` inside `DecompilerSliceAdapter` only when decompiler slicing is enabled and a `DECOMPILER_LOCAL` slice is requested, spawning the native `decompile` subprocess wrapped by [container/decompile-wrapper.sh](../../../../../../container/decompile-wrapper.sh).
- Records solver/dependency diagnostics and truncation flags into `DiagnosticCollector` / `DependenciesSection`.

## Verification

- `./gradlew test --tests 'com.bai.dep.*'` — Unit tests covering byte-granularity def/use chains (`ByteDefMap`), post-dominance control edges, work-budget truncation, and `SliceService` capability accounting.
- `./gradlew integrationTest --tests 'com.bai.dep.*'` — Integration tests against real ELF64, PE64, and PE32 Ghidra `Program` fixtures covering native and `DECOMPILER_LOCAL` slicing.
