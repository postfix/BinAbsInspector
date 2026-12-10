# BinAbsInspector — Native Analysis and Slicing Specification

**Status:** Engineering requirements; implementation and qualification pending.  
**Upstream:** [KeenSecurityLab/BinAbsInspector](https://github.com/KeenSecurityLab/BinAbsInspector), commit `658b41389b2fc16c2fcd4bfc5610f6c26d31ca6f`.

## 1. Objective and scope

Extend BinAbsInspector into a reliable native binary-analysis tool for authorized local software review and regression analysis. Correct existing semantic and operational defects, improve coverage of machine behavior, and add native dependency analysis and program slicing for compiled Java checkers and human inspection.

Retain Java, Ghidra Raw P-code, the existing abstract interpreter, memory domains, interprocedural solver, graph infrastructure, function models and checker framework. Reuse Ghidra's existing graph and decompiler APIs. Do not add a CPG platform, external graph database, second interpreter, DSL, rule engine, plugin runtime or separate analysis product. The shipped tool never executes analyzed binaries, retrieves remote targets or performs external actions.

All requirements below are mandatory for the declared supported profile unless explicitly deferred. A diagnostic that exposes missing coverage does not constitute an improvement in coverage. A release with a known violation of a mandatory correctness contract is rejected.

## 2. Architecture

```text
Local binary + configuration
             |
Supervisor -> contained headless JVM
             |
Ghidra import / shared Raw P-code
             |
BinAbsInspector
  CFG / CallGraph / WTO / Context / InterSolver
  ALoc / AbsVal / KSet / AbsEnv / region model
  ConstraintSolver / Java function models
             |
Finalized native states and program facts
             |
Native dependency and slicing module
  + Ghidra graph algorithms
  + qualified High P-code local slice support
             |
Existing Java checkers / local slice requests
             |
Supervisor validates and publishes JSON
```

Raw P-code and the qualified native abstract state are authoritative for machine semantics. High P-code supplies supplementary decompiler-derived facts; it never silently replaces Raw P-code or narrows native states. The dependency module is read-only with respect to native analysis. It does not run another abstract interpreter. Use the existing graph infrastructure; introduce a typed dependency-edge container only because `GraphBase<T>` represents untyped adjacency.

| Component | Decision |
|---|---|
| `GraphBase`, `CFG`, `CallGraph`, `Worklist` | Retain; repair graph identity, mutation and ordering invariants |
| `Context`, `ContextTransitionTable`, `InterSolver` | Retain; qualify context boundaries and convergence |
| `ALoc`, `AbsVal`, `KSet`, `AbsEnv`, regions | Retain; correct domain and memory semantics |
| `PcodeVisitor`, `ConstraintSolver`, Z3 | Retain; unify extraction and validate semantics |
| `FunctionModelManager`, existing Java models | Extend reviewed behavior within the supported ABI |
| `CheckerBase`, `CheckerManager`, existing inline checkers | Retain; explicit selection and typed results |
| Native dependency module | Add; use existing graph and analysis facts |
| `DecompilerUtils`, `GraphAlgorithms` | Reuse only qualified APIs in pinned Ghidra |

## 3. Foundation and compatibility

Reproduce the upstream build and tests before modifying the engine. Record failures, not just successful tests. Pin a tested JDK, Ghidra, Gradle and matching Z3 Java/native combination, including dependency hashes and build instructions. Produce an SBOM and review GPLv3 distribution obligations. Modernize dependencies only with regression evidence. No automatic downloads during analysis.

Qualified v1 support covers three static analysis profiles executed on Linux x86-64 hosts inside rootless Podman with pinned Ghidra `12.2_PUBLIC_20261016`, Temurin OpenJDK `25` (`25.0.5.1+2-LTS`), Gradle `9.2.0` and Z3 `4.8.15`:

- `linux-x86_64-elf-sysv-v1` — Linux x86-64 little-endian ELF (`x86:LE:64:default`, `gcc` / System V AMD64 ABI)
- `win-x86_64-pe-msx64-v1` — Windows x86-64 little-endian PE (`x86:LE:64:default`, `windows` / Microsoft x64 ABI)
- `win-x86_32-pe-x86-v1` — Windows x86-32 little-endian PE (`x86:LE:32:default`, `windows` / `cdecl`, `stdcall`, `fastcall`, `thiscall`)

Upstream x86, ARMv7 and AArch64 engine tests are retained in the repository inventory; additional host/format/ISA/ABI tuples become supported only after independent qualification. Each profile manifest records exact Ghidra language/compiler specifications, import/analyzer settings, resource budgets and SHA-256 manifest pins verified at container startup.

Every run analyzes one immutable staged artifact and one explicit entry under declared entry-state assumptions. An unspecified initial value is not implicitly zero or known-clean. Imported structure is distinct from assessed reachable behavior. Missing or invalid entry is rejected. No whole-binary or all-execution coverage claim follows from one entry.

Before feature development, approve reproducible baseline, compatibility, initial independent conformance results, resource baseline, license posture and remediation effort. Stop or explicitly revise the support profile if the foundation is unsuitable. Approval cannot waive mandatory correctness.

## 4. Native correctness and coverage requirements

The following source-based risks must be reproduced or independently qualified. A source observation alone is not a measured failure rate.

| ID | Requirement | Primary ownership |
|---|---|---|
| N01 | Consistent P-code extraction and instruction-local control flow | `PcodeVisitor`, `CFG`, `ConstraintSolver` |
| N02 | Correct abstract memory, alias uncertainty and overlapping storage | `AbsEnv`, `ALoc`, regions |
| N03 | Full memory-access extent and lifetime facts | Existing memory model and Java checkers |
| N04 | Consistent direct/indirect control-flow and call assessment | `CFG`, `CallGraph`, contexts |
| N05 | Shared ABI interpretation and unknown-effect accounting | `Architecture`, visitor, models |
| N06 | Qualified Java library models | `FunctionModelManager` |
| N07 | Context, summary and graph consistency | `Context`, `InterSolver`, graph classes |
| N08 | Collision-free provenance and explicit uncertainty | `TaintMap`, `KSet` |
| N09 | Domain, solver and finite-value precision correctness | `KSet`, `AbsEnv`, `ConstraintSolver` |
| N10 | Consistent temporal facts and result publication for Java checkers | Existing checker framework |

### 4.1 P-code and control-flow integrity

The interpreter and constraint solver consume one frozen per-run Raw P-code view, with the same recorded flow-override policy. The current discrepancy between `getPcode(true)` and `getPcode()` must be removed. Operation identity is `(artifact, import snapshot, address space, instruction address, operation ordinal)`. Unique temporaries are scoped to the relevant instruction. Distinguish instruction boundaries from individual P-code operation boundaries.

Maintain a support inventory for interpreter and solver independently: exact supported, conservative supported, unsupported, unknown, not applicable; qualification is a separate flag. Validate widths, operand shape, address spaces, endian behavior and control-flow semantics in production. Unsupported operations may not become silent no-ops. Unresolved control flow is not an impossible edge. Test local P-code flow, ordinary branches and loop behavior against independent benign reference cases.

### 4.2 Abstract domain, memory and arithmetic

Document concretization and ordering for abstract values and environments, including finite values, TOP, value bottom, unreachable state and uninitialized storage. Join must preserve all represented possibilities; test semantic inclusion as well as algebraic laws. A no-change return from an existing join API is not bottom. Correctness checks cannot depend on Java assertions being enabled.

Qualify region and location identity, byte widths, address-space distinctions, partial writes, overlapping registers/storage and endian conversion. An uncertain memory effect must not be represented as a definite unchanged value, or restore stale initial-image bytes. Retain uncertainty for incomplete alias information. Access facts distinguish starting offset, full access width, known object extent, frame extent and lifetime. Frame bounds alone do not establish subobject bounds.

Preserve useful finite-value precision: repeated insertion, self-join and overlapping union within the distinct-value bound must not force unnecessary TOP. Distinguish justified abstraction from resource abandonment. Do not replace the existing numeric domain without measured need and separate qualification.

### 4.3 Calls, function models and contexts

Use one qualified ABI interpretation for native transfer, Java models and Java checker observations. Distinguish register, stack and split storage, entry/exit boundaries and ordinary versus tail calls. Do not infer argument facts from an unqualified prototype. Assess the known control-flow alternatives within the supported scope; unresolved alternatives remain explicit and cannot be silently discarded.

Retain the existing compiled Java function-model mechanism. Audit models for allocation and reallocation, copying, initialization, length operations and input behavior. Record model identity/version, ABI, applicability, assumptions, effect scope and validation. Cover normal, failure, partial-result and uncertain-size behavior with benign API conformance fixtures. Unknown or unmatched effects require conservative treatment or an incomplete assessment, not invented semantics. A model name or signature does not establish correctness.

Context-dependent summaries and cached constraint facts must be applicable to the actual analysis context and state generation. Validate invalidation, caller/callee consistency, recursion and convergence. A bounded context merge cannot justify exclusion of allowed behavior. No model-owned mutable state may leak between independent analyses or incompatible alternatives.

### 4.4 Solver and provenance

Solver outcomes are `SAT`, `UNSAT`, `UNKNOWN`, `TIMEOUT`, `UNSUPPORTED`, `ERROR`, `DISABLED`. A response is a fact about its encoding. Only qualified encoding assumptions justify restriction of native states; UNKNOWN or timeout cannot prove infeasibility. Validate both encoding correctness and response handling, including asymmetric outcomes. Close native solver resources on every path.

Remove `TaintMap`'s recycling of 64 source IDs. Origin identities are run-local and collision-free, with immutable origin records and value semantics for origin sets. Distinguish a known empty set, a known nonempty set and incomplete origin information. If a bound is exceeded, retain explicitly identified uncertainty; never truncate silently, recycle an ID or treat missing origin information as known absence. Document union and membership behavior for incomplete sets and apply it consistently at all existing engine/model boundaries. Provenance identifies origins; it is not a complete dependency history or execution trace.

### 4.5 Existing graph integrity

`GraphBase<T>` queries must not accidentally create nodes. Edge additions/removals must keep predecessor and successor sets, ID maps and modification state consistent. Repeated no-op mutations must not erase a pending modification. Preserve explicitly registered isolated nodes. Specify reachability for zero-length paths, missing nodes and cycles. WTO/loop metadata must correspond to the current CFG generation; stale or unreachable entries cannot be interpreted as current ordering. Qualify worklist ordering and graph traversal under deterministic iteration. Review the native call graph's completeness separately from Ghidra's recovered function references.

These requirements address the existing solver graph; do not replace it with an external graph engine.

## 5. Native dependency analysis and slicing

### 5.1 Required capabilities

Provide forward and backward static slicing of local program computations. Distinguish data dependencies (value contribution) from control dependencies (execution governed by a condition). Combine them only when the caller requests a combined slice. A graph dependency is a possible relationship under stated assumptions, not a feasible execution witness.

| ID | Capability | Release requirement |
|---|---|---|
| S01 | Intraprocedural data slice | Forward and backward; reuse qualified Ghidra SSA facilities |
| S02 | Control dependence | Derive from qualified native CFG using existing Ghidra graph algorithms |
| S03 | Native dependency representation | Typed, inspectable relationships associated with stable native locations |
| S04 | Memory-aware dependencies | Use qualified native memory facts; distinguish known and unresolved relations |
| S05 | Procedure/context scope | Expose qualified cross-procedure/context relationships where available; no context-free claim of interprocedural completeness |
| S06 | Java access and local output | Typed seed, direction, dependency kind, scope, result and diagnostics |

S01–S06 must be demonstrated on benign, independently labeled computation fixtures. For S04 and S05, merely reporting an unknown does not satisfy the required positive cases. Full recovery for arbitrary binaries is not required or claimed. Exact production coverage is bounded by the qualified profile and fixture-supported capability inventory.

### 5.2 Reuse and representation

Use Ghidra `DecompilerUtils.getForwardSlice`, `getBackwardSlice` and their `ToPCodeOps` variants, subject to compatibility and semantic tests. These are High P-code local slices; they must not be advertised as complete interprocedural or memory-aware analysis. Reuse `VarnodeAST.getDef()` and `getDescendants()` for local SSA relationships where applicable. Use `ghidra.graph.GraphAlgorithms` for dominance/post-dominance and other available graph algorithms rather than implementing them again. Qualify their behavior on multiple exits, nonterminating regions and incomplete CFGs before making a control-dependence claim.

A dependency view uses typed location identities, relation kind, origin of the fact (native or decompiler), applicable scope/context, and qualification/uncertainty. Native operation IDs and High P-code IDs are distinct namespaces. A decompiler operation may map to zero, one or multiple native locations; never guess a mapping from display text or address alone. Preserve unmapped facts in their own namespace and mark missing correspondence. Do not join incompatible representations merely because their address matches.

Reuse native CFG, call graph and context information. Keep dependency relationships separate from control-flow successors. Do not treat CFG reachability as data dependence or an abstract state snapshot as a complete definition-use chain. The dependency representation must retain the information needed for its declared relations, or explicitly mark that relation incomplete. No whole-program persistent graph is required.

### 5.3 Slice semantics and API

The Java API takes an explicit local seed (typed operation/value identity), direction (`FORWARD`/`BACKWARD`), relation selection (`DATA`/`CONTROL`/`BOTH`) and scope (function or qualified context). Context-sensitive and context-merged results are distinguishable. A local decompiler slice uses the decompiler namespace. Native assessment scope and decompiler structural scope are reported independently. A seed outside the requested/available scope produces `NOT_EVALUATED`, never an empty successful result.

Return the seed, selected dependency kinds, applicable scope, a deterministic set of member identities and supporting relations, assessment (`COMPLETE`, `INCOMPLETE`, `NOT_EVALUATED`, `ERROR`) and diagnostics. Zero additional members is valid only when the applicable dependency assessment has completed. Include the seed in a successful slice. Cycle handling and duplicate elimination must terminate; budget exhaustion is incomplete, not an empty answer. `COMPLETE` is relative to qualified relation coverage, not universal precision.

The initial API is a compiled Java library interface, callable from existing checkers and an explicit local inspection request. No new query language or automatic candidate selection. It reads finalized facts, does not execute the artifact, change native states, launch a second analysis or publish final reports. A checker that requires unavailable relations cannot report a complete assessment. An optional decompiler failure does not invalidate independent native facts.

### 5.4 Slicing acceptance

| Fixture | Required result |
|---|---|
| Arithmetic with independent computation | Backward slice includes contributing definitions; forward slice includes actual qualified uses; excludes independent operations |
| Reassignment and branch merge | Independently expected local dependency set, with no unsupported claim from an unknown mapping |
| Conditional computation | Control relation present under qualified CFG; data-only slice excludes control-only relations |
| Loop, multiple exits | Deterministic result, correct scope and explicit limitations for unresolved control dependence |
| Local storage and overlapping reads | Expected dependency for ordinary qualified memory cases; unknown alias information remains incomplete |
| Simple helper call on local data | Qualified procedure-boundary relationship available; unresolved or unqualified call scope cannot appear complete |
| Separate contexts | Distinguish qualified context-specific facts from context-merged information |
| Invalid seed, unmapped operation, bound exhaustion | Explicit non-complete assessment; no fabricated native mapping |

Use independent expected sets, not agreement with a second traversal of the same graph. Positive tests, unrelated-computation counterparts and uncertainty cases are required. Run repeated queries against the same finalized facts and compare normalized results. Measure dependency/slice overhead separately from native analysis.

## 6. Java checker and model interface

Add detections by writing ordinary Java classes and registering them through the existing checker mechanism. No DSL, plugin discovery or runtime code evaluation. Keep existing Java function models. Expose read-only native and qualified slice facts without making internal mutable solver objects public.

Checkers declare ID/version, supported profile, required facts and applicable observation boundary. Distinguish instruction entry/exit, operation entry/exit and qualified call boundaries. A legacy Boolean `check()` is not a completeness signal. Existing inline and post-analysis producers obey the same selection and reporting contract. Checker execution cannot change native states or suppress mandatory diagnostics.

Only finalized observations are published. Re-evaluated observations must not leave stale results from earlier state generations. Deduplicate by stable checker/location/context/evidence identity, not just address or CWE. Checker failure discards its unreliable observations and becomes `ERROR`; it does not silently invalidate unrelated engine facts. Missing prerequisite is `NOT_EVALUATED`; missing required coverage after evaluation starts is `INCOMPLETE`. A completed checker must satisfy its declared prerequisites. A result with no observations is not proof of safety.

Acceptance: adapt existing inline/offline producers and add a small Java checker for a benign arithmetic property. Verify selection, temporal identity, immutability, missing prerequisite, failure and stale-observation behavior. Verify that enabling it does not change normalized native results.

## 7. Lifecycle, isolation and resource limits

Use one contained worker JVM and one staged local artifact per run. Preserve the existing static pools initially inside that boundary; do not rely on resetting them for concurrent in-process analyses. New mutable state is run-scoped. The supervisor controls the complete process tree, finite deadline, peak memory, task count, workspace and output budgets. A JVM heap cap is not a process memory cap.

Enforce least privilege, private writable workspace, read-only staged input and dependency access, and no network access. No host credentials or unrelated user files are available to the worker. Reject a profile when mandatory containment/limit enforcement is unavailable. GUI/in-process execution is not qualified by the headless lifecycle contract.

Lifecycle: `VALIDATING -> IMPORTING -> ANALYZING -> DEPENDENCIES -> CHECKING -> FINALIZING -> TERMINAL`. Any active phase can abort or fail. Native facts and dependency results must be frozen before final checker publication; legacy inline observations remain provisional until their supporting facts are finalized.

The supervisor alone decides terminal status and publishes the report. Worker output is a private bounded candidate, never a final report. On cancellation or deadline, reject later success candidates, request cooperative cancellation, then forcibly terminate the process tree after the bounded grace period. Verify termination and cleanup. Native solver/Ghidra resources must be closed on orderly paths. No accepted worker observations on aborted or failed runs. Only the supervisor can atomically commit a validated final report; publication failure is a nonzero invocation failure, not a completed report. Concurrent cancellation/completion, malformed candidate, worker crash and output errors require failure-injection tests.

## 8. CLI, configuration and reporting

One launcher and one canonical JSON report. Commands:

```text
bai doctor
bai version
bai analyze --input ./fixture.elf --config ./analysis.json --output ./report.json
```

`doctor` checks the pinned toolchain and containment capabilities; `version` reports engine and schema identity. `analyze` accepts one local regular file, strict JSON configuration and a local report destination. Reject invalid input, unknown/duplicate keys, unsupported profiles and checker IDs. The configuration has `profile_id`, typed `entry` (`space`, canonical hex `offset`), `checker_ids`, optional explicit `slice_requests`, and `analysis`/`limits` objects. Analysis settings include finite-value, call-string and provenance bounds and solver enablement. Limits include artifact size, wall time, per-solver-query time, dependency work, total worker memory/tasks, workspace, report bytes and termination grace. All limits finite and validated against the profile; sub-budgets cannot exceed their applicable global budget. Freeze exact defaults in the qualified profile; no unreported adjustments.

Exit codes: `0` committed complete assessment; `2` invalid input/config/entry; `3` unsupported profile or mandatory enforcement unavailable; `4` incomplete/unassessed or aborted run; `5` internal/containment/report failure. Findings do not change the success code. stdout carries one bounded invocation-status object; stderr carries diagnostics.

### 8.1 Report contract

Every object below has required fields unless stated nullable/optional. Use versioned, strict JSON Schema plus cross-field validation in the implementation. This table is the public contract; no external design document is needed.

| Field | Required contents |
|---|---|
| `schema_version`, `run_id` | Schema integer and invocation ID |
| `artifact_sha256`, `engine_revision`, `manifest_sha256` | Staged artifact and exact build/profile identities; digests nullable only when unavailable before failure |
| `effective_config`, `config_sha256` | Actual normalized configuration and its digest; nullable together before established |
| `execution` | Outcome `SUCCESS`/`ABORTED`/`FAILED` and reason code |
| `assessment` | Overall `COMPLETE`/`INCOMPLETE`/`NOT_ASSESSED` |
| `scope` | Requested/resolved entry, profile, assumptions and selected checkers; nullable before resolution |
| `native` | Native obligation records and assessment; nullable without accepted candidate |
| `dependencies` | Capability records S01–S06, coverage/scope, assessment and diagnostic references; nullable without accepted candidate |
| `slices` | One result per explicit request on accepted candidate, including seed, direction, relation kinds, scope, members, supporting relations, assessment, diagnostics |
| `checkers` | One result per selected checker on accepted candidate: ID/version, assessment, diagnostics, observations |
| `diagnostics` | Unique ID, stable code, severity, message, affected scope/location where known |
| `resources` | Measured wall time, peak worker-tree memory, workspace footprint; unknown measurements null |

Locations are tagged native operation/instruction/function or decompiler identities with applicable context. Addresses use lossless canonical hex strings; file offsets are nullable. Relation and observation IDs use stable identities with collision-safe equality. Evidence records distinguish `OBSERVATION` from `INDETERMINATE`; retain original checker/CWE metadata when present and supporting diagnostic references. No proof status based solely on a graph path.

Native obligations are `SCOPE`, `SEMANTICS`, `DOMAIN`, `CONVERGENCE`, `MODELS`, `SOLVER`, `PROVENANCE`. Each occurs exactly once with `SATISFIED`, `UNSATISFIED` or `NOT_EVALUATED`; nonsatisfied obligations reference diagnostics. All satisfied implies native COMPLETE; all not evaluated implies NOT_ASSESSED; otherwise INCOMPLETE. A dependency capability record likewise states its qualification, scope and assessment. Mandatory capabilities must be qualified and assessed for the applicable scope, not merely registered.

SUCCESS may coexist with incomplete assessment. Overall COMPLETE requires native COMPLETE, dependency COMPLETE and all requested slices/checkers COMPLETE. Overall NOT_ASSESSED requires neither native nor dependency assessment to have started and no accepted assessed checker/slice; other normal outcomes are INCOMPLETE. ABORTED/FAILED always has overall NOT_ASSESSED, empty observations/slices/checker arrays and no accepted native/dependency candidate. Missing work cannot disappear from a successful candidate. NOT_EVALUATED and ERROR checker results have no observations; incomplete results may retain qualified local observations and explicitly indeterminate evidence. Complete results cannot contain indeterminate evidence for a required fact. Validate all references, cardinality, statuses and consistency before publication.

Count unique encountered operations separately from evaluated semantic support, unresolved behavior, requested scope and dependency coverage. An unknown denominator stays unknown; zero unsupported operations is not proof of completeness. Normalize output ordering and semantic identities; omit run IDs, measured timings and transient worklist generations from deterministic comparisons. Record exact input, configuration and build/profile identity. A deadline-limited run need not produce identical partial coverage.

## 9. Verification and implementation gates

Use existing upstream tests plus independently reviewed benign arithmetic, storage, control-flow and API fixtures. Expected results must be specified before implementation. Preserve baseline failures and compare equivalent profiles/toolchains. Ghidra emulation of developer-owned fixtures is useful but shares lifting assumptions; include independent concrete reference cases. Run with assertions enabled and disabled.

| Gate | Required evidence |
|---|---|
| G0 — foundation | Reproduced baseline, pins, compatibility, independent initial conformance, resource and license review |
| G1 — native semantics | N01–N09: shared extraction, correct reference outcomes for supported operations, domain inclusion/invariants, unknown handling, graph mutation/WTO tests, solver outcome matrix, model conformance, provenance tests beyond 64 origins |
| G2 — operations | Containment and finite limits, concurrent independent workers, timeout/crash/cancel/report-race tests, no stale publication, strict schema and semantic validation |
| G3 — native slicing and Java | S01–S06 positive/counterpart/unresolved cases, N10 checker tests, unchanged native semantics when slicing/checker views are enabled, deterministic results |
| G4 — release | Integrated tests on exact final pinned build/profile; reviewed baseline/revised results, no unexplained regressions, qualified resource envelope and published limitations |

Implementation order: baseline -> shared identities and status contracts -> native semantics and graph repairs -> dependency/slicing integration -> Java checker integration -> final qualification. Supervisor work may proceed in parallel after identity/status contracts are agreed. Dependencies must be stable before parallel changes touch shared classes. Each mandatory slice has a failing baseline test (or documented new capability), independent oracle, minimal implementation, regression results and review. Reopen dependent gates after a shared semantic change.

Report improvements as correctness fixed, coverage added, precision improved, limitation exposed or still open. Require expected state/relationship results for positive coverage tests; logging an unknown alone cannot close a requirement. Measure completed and incomplete runs, wall time, peak RSS, workspace, coverage and correctness together. Do not drop failures from benchmarks or impose an arbitrary performance target before reproducing the baseline. Finite tests provide qualified evidence, not universal soundness or accuracy.

## 10. Boundaries and qualification profiles

Qualified v1 profiles (static analysis on Linux x86-64 host in rootless Podman with Ghidra `12.2_PUBLIC_20261016` / OpenJDK `25` / Z3 `4.8.15`):

- `linux-x86_64-elf-sysv-v1` — Linux x86-64 ELF, System V AMD64 ABI (`x86:LE:64:default` / `gcc`)
- `win-x86_64-pe-msx64-v1` — Windows x86-64 PE, Microsoft x64 ABI (`x86:LE:64:default` / `windows`)
- `win-x86_32-pe-x86-v1` — Windows x86-32 PE, x86 `cdecl`/`stdcall`/`fastcall`/`thiscall` (`x86:LE:32:default` / `windows`)

Deferred unless separately qualified: additional host/ISA/ABI/format combinations (including ELF x86-32, ARMv7 and AArch64 beyond upstream test inventory), packed/self-modifying code, arbitrary dynamic loading, unresolved callbacks, exceptions/unwind, threads/signals, unqualified FP/vector/user operations, exact unrecovered stack subobjects, unrestricted whole-program slicing, persistence, alternative abstract domains and GUI redesign. Retain upstream support where tested. Never advertise unsupported behavior as covered.

Source evidence (inspect pinned revision when implementing): [solver graph classes](https://github.com/KeenSecurityLab/BinAbsInspector/tree/658b41389b2fc16c2fcd4bfc5610f6c26d31ca6f/src/main/java/com/bai/solver), [abstract state and context classes](https://github.com/KeenSecurityLab/BinAbsInspector/tree/658b41389b2fc16c2fcd4bfc5610f6c26d31ca6f/src/main/java/com/bai/env), [Java checker classes](https://github.com/KeenSecurityLab/BinAbsInspector/tree/658b41389b2fc16c2fcd4bfc5610f6c26d31ca6f/src/main/java/com/bai/checkers), [Ghidra Raw P-code reference](https://ghidra.re/ghidra_docs/languages/html/pcoderef.html), [GraphAlgorithms](https://ghidra.re/ghidra_docs/api/ghidra/graph/GraphAlgorithms.html), [DecompilerUtils](https://ghidra.re/ghidra_docs/api/ghidra/app/decompiler/component/DecompilerUtils.html).

This specification covers the implemented v1 CLI/container/engine architecture (`contract/`, `supervisor/`, `com.bai.worker`, `com.bai.dep`, strict checkers, and SBOM/licensing posture in [SBOM-and-licensing.md](SBOM-and-licensing.md)); final Gate G4 qualification measurements belong in the qualification report once recorded.
