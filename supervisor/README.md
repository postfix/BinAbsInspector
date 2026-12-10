# supervisor (`com.bai.supervisor`)

Host-side CLI supervisor orchestrating `bai version`, `bai doctor`, and rootless Podman `bai analyze` runs over staged artifacts and schema-validated worker candidates.

## Overview

`:supervisor` is compiled as a pure-Java Gradle subproject (`--release 21`) depending on [:contract](../contract/README.md) and `json-schema-validator:2.0.8` ([build.gradle](build.gradle)). Invoked through [bin/bai](../bin/bai), it never parses untrusted target binaries directly on the host: instead, it stages read-only copies into an isolated run workspace, runs the pinned OCI worker container via rootless Podman with strict network/capability/cgroup containment, collects cgroup resource usage, and publishes final reports atomically after strict schema validation.

## Interface

| Component | Role |
| :--- | :--- |
| [BaiCli.java](src/main/java/com/bai/supervisor/BaiCli.java) | Top-level CLI entry point routing `version`, `doctor`, and `analyze` subcommands and enforcing deterministic exit codes. |
| [VersionCommand.java](src/main/java/com/bai/supervisor/VersionCommand.java) | Emits `VersionReport` JSON combining bundled `RuntimePins` (JDK, Ghidra, Z3, profile digests, worker image reference) and embedded qualified profiles. |
| [DoctorCommand.java](src/main/java/com/bai/supervisor/DoctorCommand.java) | Checks host Podman availability, rootless runtime posture, cgroup v2 telemetry availability, and worker image presence/digest match (`DoctorReport`). |
| [AnalyzeCommand.java](src/main/java/com/bai/supervisor/AnalyzeCommand.java) | Parses CLI arguments and config files, builds `WorkerRequest`, drives `RunStagingManager` -> `PodmanContainerRunner` -> `ReportPublisher`, and enforces stdout/file output discipline. |
| [RunStagingManager.java](src/main/java/com/bai/supervisor/RunStagingManager.java) | Stages an immutable copy of the input artifact, `request.json`, output directory, and scratch workspace per run with controlled permissions (`chmod`/owner cleanup). |
| [PodmanContainerRunner.java](src/main/java/com/bai/supervisor/PodmanContainerRunner.java) | Invokes rootless `podman run` (`--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, `--pids-limit`, `--memory`, `--memory-swap`, `--cpus`), enforces outer wall-time timeout, and extracts container state/logs. |
| [CgroupMetricsReader.java](src/main/java/com/bai/supervisor/CgroupMetricsReader.java) | Reads host/container cgroup v2 `memory.peak`, `cpu.stat`, and OOM kill counters into `AnalysisReport.Resources`. |
| [ReportPublisher.java](src/main/java/com/bai/supervisor/ReportPublisher.java) | Validates `WorkerCandidate` via `ContractValidator`, merges supervisor timing/cgroup metrics and failure fallback diagnostics (e.g., pre-analysis error or worker OOM/timeout), and writes final `AnalysisReport` JSON atomically. |

## Invariants

- **Untrusted Artifact Isolation**: The host supervisor never loads target binaries into Ghidra or native parsers; all binary parsing runs inside an unprivileged, networkless rootless Podman container (`USER baiworker`, UID/GID `10001`).
- **Fail-Closed Publication**: Invalid/malformed worker candidates are rejected by `ContractValidator` rather than silently published; worker timeouts, pre-analysis failures (`.preanalysis-error.json`), and OOM kills produce structured failure `AnalysisReport` records.
- **No Unbounded Wall Time**: Container invocations carry hard memory, CPU, PID, and wall-time caps derived from `ProfileManifest` and CLI overrides.

## Side Effects

- Stages temporary run workspaces under configured/temp run directories and removes staged workspace files on completion unless `--keep-workdir` is requested.
- Spawns `podman` subprocesses (`podman version`, `podman image inspect`, `podman run`, `podman rm -f`).
- Writes final `AnalysisReport` atomically (temp file + rename) to `--out` / report path and structured status JSON to stdout.

## Verification

- `./gradlew :supervisor:test` — Unit and failure-injection tests (`SupervisorFailureInjectionTest`) covering CLI argument validation, staging permissions, OOM/timeout/malformed-candidate failure synthesis, and cgroup parsing.
- `./gradlew integrationTest` (`SupervisorE2ETest` when a built worker OCI image and Podman are present).
