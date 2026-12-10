# contract (`com.bai.contract`)

Pure-Java contract DTO, JSON serialization, JSON Schema validation, and qualified profile manifest module shared by the host supervisor (`:supervisor`) and the containerized Ghidra worker (`com.bai.worker` / `com.bai.dep`).

## Overview

`:contract` is compiled as an independent Gradle subproject (`--release 21`) with zero dependencies on Ghidra, Z3, Podman, or analysis internals. It defines the typed boundary between [bin/bai](../bin/bai) (`:supervisor`), [BinAbsInspectorPreAnalysis.java](../worker_scripts/BinAbsInspectorPreAnalysis.java), and [WorkerRunner.java](../src/main/java/com/bai/worker/WorkerRunner.java):

- **DTOs & Reports**: `AnalysisConfig`, `WorkerRequest`, `WorkerCandidate`, `AnalysisReport`, `DoctorReport`, `VersionReport`, `RuntimePins`, `StdoutInvocationStatus`
- **Canonical Identities & Selectors**: `Identities`, `SliceSeedSelector`, `StatusEnums`
- **Qualified Profile Manifests**: `ProfileManifest` loaded from [profiles](src/main/resources/profiles/)
- **Validation & Strict Codec**: `StrictJsonCodec`, `ContractValidator` backed by JSON Schemas in [schemas](src/main/resources/schemas/)

## Interface

| Component | Role |
| :--- | :--- |
| [AnalysisConfig.java](src/main/java/com/bai/contract/AnalysisConfig.java) | Run configuration (`EntryPoint`, `SliceRequestSpec`, analyzer overrides, Z3/decompiler flags, resource budgets). |
| [WorkerRequest.java](src/main/java/com/bai/contract/WorkerRequest.java) / [WorkerCandidate.java](src/main/java/com/bai/contract/WorkerCandidate.java) | Container `request.json` input (staged artifact metadata + embedded `ProfileManifest`) and pre-validation worker candidate output. |
| [AnalysisReport.java](src/main/java/com/bai/contract/AnalysisReport.java) | Final published report (`ExecutionSummary`, `Resources`, `ScopeSection`, `ResolvedEntry`, `EntryAssumptions`, `NativeSection`, `NativeObligation`, `DependenciesSection`, `CapabilityStatus`, `SliceResultEntry`, `SliceEdge`, `CheckerResultEntry`, `Observation`, `Diagnostic`). |
| [ProfileManifest.java](src/main/java/com/bai/contract/ProfileManifest.java) | Profile specification (`BudgetBundle`, `AnalysisSettings`, `LimitsSettings`) for `linux-x86_64-elf-sysv-v1`, `win-x86_64-pe-msx64-v1`, and `win-x86_32-pe-x86-v1`. |
| [Identities.java](src/main/java/com/bai/contract/Identities.java) / [SliceSeedSelector.java](src/main/java/com/bai/contract/SliceSeedSelector.java) | Typed canonical IDs (`LocationId`, `SliceMemberId`, `NativeOpId`, `NativeInstrId`, `FunctionId`, `ContextId`, `HighPcodeOpId`, `HighVarnodeId`, `ScopeId`) and seed selectors (`NativeOpSeed`, `DecompilerOpSeed`, `DecompilerVarnodeSeed`). |
| [StatusEnums.java](src/main/java/com/bai/contract/StatusEnums.java) | Closed status, severity, capability, obligation, and `DiagnosticCode` enums. |
| [DoctorReport.java](src/main/java/com/bai/contract/DoctorReport.java) / [VersionReport.java](src/main/java/com/bai/contract/VersionReport.java) / [RuntimePins.java](src/main/java/com/bai/contract/RuntimePins.java) / [StdoutInvocationStatus.java](src/main/java/com/bai/contract/StdoutInvocationStatus.java) | Structured CLI diagnostics, version output, pinned toolchain/image digests, and stdout invocation records. |
| [StrictJsonCodec.java](src/main/java/com/bai/contract/StrictJsonCodec.java) / [ContractValidator.java](src/main/java/com/bai/contract/ContractValidator.java) | Fail-closed Jackson serialization and schema validation against [analysis-config-v1.schema.json](src/main/resources/schemas/analysis-config-v1.schema.json), [worker-candidate-v1.schema.json](src/main/resources/schemas/worker-candidate-v1.schema.json), [analysis-report-v1.schema.json](src/main/resources/schemas/analysis-report-v1.schema.json), and [profile-manifest-v1.schema.json](src/main/resources/schemas/profile-manifest-v1.schema.json). |

## Invariants

- **Pure Contract Boundary**: [contract/build.gradle](build.gradle) forbids Ghidra, Z3, or solver implementation dependencies; only Jackson (`2.22.1`) is required at runtime (`json-schema-validator:2.0.8` in tests).
- **Fail-Closed Unknown Fields**: Both `StrictJsonCodec` and JSON Schemas reject unknown properties (`additionalProperties: false`).
- **SHA-256 Pinned Profiles**: [linux-x86_64-elf-sysv-v1.json](src/main/resources/profiles/linux-x86_64-elf-sysv-v1.json), [win-x86_64-pe-msx64-v1.json](src/main/resources/profiles/win-x86_64-pe-msx64-v1.json), and [win-x86_32-pe-x86-v1.json](src/main/resources/profiles/win-x86_32-pe-x86-v1.json) are SHA-256 verified during builder image construction in [Dockerfile](../Dockerfile) and re-checked inside the worker by `BinAbsInspectorPreAnalysis.java`.

## Side Effects

- Reads only classpath JSON schema and profile resources; performs no network I/O, process execution, or filesystem mutation.

## Verification

- `./gradlew :contract:test` — Verifies schema validity, strict DTO round-trips, rejection of unknown fields, and all three qualified profile manifests.
- `git diff` on [contract/src/main/resources/profiles/](src/main/resources/profiles/) requires matching digest updates in [Dockerfile](../Dockerfile).
