# src/main

Production source tree (`java/`) and bundled runtime configuration resources (`resources/`) for the BinAbsInspector Ghidra extension and containerized worker.

## Overview

`src/main` organizes the analyzer extension code and static resources packaged by [build.gradle](../../build.gradle) into the Ghidra extension bundle (`buildExtension`), while excluding host-only subprojects (`contract/` and `supervisor/` use `:contract` as a dependency JAR).

- **Java Source Root**: [java/com/README.md](java/com/README.md) -> [java/com/bai/README.md](java/com/bai/README.md)
- **Bundled Resources (`resources/`)**:
  - [log4j2_default.xml](resources/log4j2_default.xml), [log4j2_debug.xml](resources/log4j2_debug.xml), [log4j2_json.xml](resources/log4j2_json.xml) — Dedicated Log4j2 configuration presets loaded by `com.bai.util.Logging`.
  - [report_template.json](resources/report_template.json) — Legacy CWE JSON output schema template used by legacy SARIF/CWE reporting utilities.

## Interface

| Path | Role |
| :--- | :--- |
| [java/com/bai/](java/com/bai/README.md) | Core engine, worker lifecycle, slicing, abstract interpretation, environment, checkers, and utilities. |
| [resources/](resources/) | Log4j2 XML configs (`default`, `debug`, `json`) and legacy JSON report template packaged onto the extension classpath. |

## Invariants

- **Clean Packaging Separation**: [build.gradle](../../build.gradle) includes `src/main` resources and compiled `com.bai.*` classes into the Ghidra extension ZIP while relying on `:contract` (`project(':contract')`) for v1 DTOs and JSON schemas.
- **No Unbounded Classpath Pollution**: Dedicated `LoggerContext` loading in `com.bai.util.Logging` isolates BinAbsInspector log appenders from Ghidra's root logging configuration.

## Side Effects

- Classpath resources are read-only at runtime; Log4j2 XML configurations govern log formatting and file/console targets when initialized by `Logging`.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar compileJava processResources` — Compiles Java 25 extension sources and validates resource packaging.
