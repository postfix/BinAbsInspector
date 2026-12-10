# BinAbsInspector

BinAbsInspector is a static binary abstract-interpretation, dependency-slicing, and vulnerability-checking platform built on Ghidra P-code and Z3, packaged with a rootless Podman CLI supervisor and Ghidra extension.

## Overview

- **Specification & Architecture**: [BinAbsInspector-SPEC.md](doc/BinAbsInspector-SPEC.md), [binabsinspector-native-analysis-slicing-design.md](doc/binabsinspector-native-analysis-slicing-design.md), [SBOM-and-licensing.md](doc/SBOM-and-licensing.md), [technical_details.md](doc/technical_details.md), [developer_guide.md](doc/developer_guide.md).
- **Pinned Toolchain (v1)**:
  - OpenJDK: Temurin `25` (`25.0.5.1+2-LTS`; `:contract` and `:supervisor` target `--release 21`)
  - Ghidra: `12.2_PUBLIC_20261016`
  - Gradle: `9.2.0`
  - Z3: `4.8.15` (`com.microsoft.z3.jar` + native `libz3` / `libz3java`)
- **Qualified Static Analysis Profiles (Linux x86-64 Host, Rootless Podman)**:
  - `linux-x86_64-elf-sysv-v1` — Linux x86-64 little-endian ELF (`x86:LE:64:default`, `gcc` / System V AMD64 ABI)
  - `win-x86_64-pe-msx64-v1` — Windows x86-64 little-endian PE (`x86:LE:64:default`, `windows` / Microsoft x64 ABI)
  - `win-x86_32-pe-x86-v1` — Windows x86-32 little-endian PE (`x86:LE:32:default`, `windows` / `cdecl`, `stdcall`, `fastcall`, `thiscall`)
  - Upstream x86, ARMv7, and AArch64 tests remain in the repository test inventory.

## CLI & Container Workflow

The host launcher [bin/bai](bin/bai) runs `:supervisor` (`com.bai.supervisor.BaiCli`), never loading untrusted target binaries in the host JVM:

- `bin/bai version` — Emits JSON toolchain pins, SHA-256 profile digests, and worker image identity.
- `bin/bai doctor` — Verifies rootless `podman`, cgroup v2 telemetry, and the pinned worker OCI image.
- `bin/bai analyze ...` — Stages an immutable target copy, executes the worker container with `--network=none --cap-drop=ALL --read-only` via [Dockerfile](Dockerfile) and [container/worker-entrypoint.sh](container/worker-entrypoint.sh), runs [worker_scripts/BinAbsInspectorPreAnalysis.java](worker_scripts/BinAbsInspectorPreAnalysis.java) and [worker_scripts/BinAbsInspectorWorker.java](worker_scripts/BinAbsInspectorWorker.java), validates the worker candidate against JSON Schema, and atomically writes `AnalysisReport` JSON.

## Architecture & Blueprints

| Module / Package | Blueprint |
| :--- | :--- |
| Contract DTOs, schemas & profile manifests (`:contract`) | [contract/README.md](contract/README.md) |
| Host CLI & rootless Podman supervisor (`:supervisor`) | [supervisor/README.md](supervisor/README.md) |
| Ghidra plugin entrypoints (legacy CLI & GUI) | [ghidra_scripts/README.md](ghidra_scripts/README.md) |
| Extension & worker source root | [src/main/README.md](src/main/README.md) |
| Top-level `com.bai` architecture | [src/main/java/com/bai/README.md](src/main/java/com/bai/README.md) |
| Container worker lifecycle (`com.bai.worker`) | [src/main/java/com/bai/worker/README.md](src/main/java/com/bai/worker/README.md) |
| Native & decompiler dependency slicing (`com.bai.dep`) | [src/main/java/com/bai/dep/README.md](src/main/java/com/bai/dep/README.md) |
| Interprocedural abstract interpretation & Z3 (`com.bai.solver`) | [src/main/java/com/bai/solver/README.md](src/main/java/com/bai/solver/README.md) |
| Abstract environment, K-Set & provenance domains (`com.bai.env`) | [src/main/java/com/bai/env/README.md](src/main/java/com/bai/env/README.md) |
| Vulnerability checkers (`com.bai.checkers`) | [src/main/java/com/bai/checkers/README.md](src/main/java/com/bai/checkers/README.md) |
| Architecture, ABI, session & reporting utilities (`com.bai.util`) | [src/main/java/com/bai/util/README.md](src/main/java/com/bai/util/README.md) |

## Build & Verification

- **Pure-Java Contract & Supervisor Tests** (no Ghidra install required):
  ```bash
  ./gradlew :contract:test :supervisor:test
  ```
- **Host CLI Distribution**:
  ```bash
  ./gradlew :supervisor:cliDist
  ```
- **Ghidra Extension, Worker Scripts & Full Engine Suites** (requires Ghidra `12.2` and Z3 `4.8.15` JAR/native libs):
  ```bash
  GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar buildExtension compileWorkerScripts
  GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test integrationTest
  ```
- **Rootless Worker OCI Image**:
  ```bash
  podman build -t binabsinspector-worker:v1 -f Dockerfile .
  ```
