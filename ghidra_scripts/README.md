# ghidra_scripts

Ghidra script entrypoints (`BinAbsInspector.java`) and Swing configuration UI (`ConfigDialog.java`) for interactive GUI runs and legacy headless invocation. Containerized v1 CLI runs use the separate worker scripts under [worker_scripts/](../worker_scripts/).

## Overview

This directory exposes BinAbsInspector inside Ghidra's Script Manager:

- **`BinAbsInspector.java`**: Extends `GhidraScript` to configure logging, parse CLI or GUI parameters into `Config`, register `RunSession`, verify Z3 JNI availability, validate target architecture via `Architecture`, invoke `Context.mainLoop(...)` / `InterSolver`, run `CheckerManager`, and report CWE findings.
- **`ConfigDialog.java` / `ConfigDialog.form`**: Swing modal configuration dialog (`keenlogo.gif`) letting GUI users toggle checkers, timeout/K-set budgets, and Z3/GUI output options.
- **Container Worker Counterparts**: Headless container runs dispatched by `bin/bai analyze` execute [BinAbsInspectorPreAnalysis.java](../worker_scripts/BinAbsInspectorPreAnalysis.java) and [BinAbsInspectorWorker.java](../worker_scripts/BinAbsInspectorWorker.java) instead of `ghidra_scripts/BinAbsInspector.java`.

## Interface

| File | Role |
| :--- | :--- |
| [BinAbsInspector.java](BinAbsInspector.java) | Interactive GUI / legacy headless `GhidraScript` runner orchestrating `Config`, `Architecture`, `GlobalState`, `InterSolver` / `Context`, and `CheckerManager`. |
| [ConfigDialog.java](ConfigDialog.java) / [ConfigDialog.form](ConfigDialog.form) | Interactive Swing UI dialog generating `Config` settings from user form inputs (`keenlogo.gif` banner). |

## Invariants

- **Clean Per-Run Lifecycle**: `GlobalState.resetAll()` and `ConstraintSolver.resetRunStates()` bound run-scoped caches, Z3 contexts, and region pools across repeated invocations in the same Ghidra JVM.
- **No Uncaught `System.exit` in Engine Utilities**: Architecture or configuration errors throw `UnsupportedArchitectureException` / checked exceptions handled by the caller script or `Config.HeadlessParser`.
- **Single-Entry Invocation**: Analysis begins from an initialized `Program` and valid target `Architecture`; invalid ISAs fail explicitly.

## Side Effects

- Interactive runs may launch Swing dialogs (`ConfigDialog`) when not running headless, print messages to Ghidra console, and reset/populate `GlobalState` static holders during execution.
- Legacy external-symbol signature overrides may create Ghidra `Program` transactions when explicitly requested via config.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar buildExtension` — Compiles the Ghidra extension packaging `ghidra_scripts/` alongside `com.bai.*` and lib dependencies.
- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar integrationTest` — Verifies end-to-end headless script and engine execution on test binaries.
