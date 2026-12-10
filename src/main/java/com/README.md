# src/main/java/com

Namespace root directory containing the `com.bai` analysis engine package hierarchy.

## Overview

All production extension and worker Java sources in the root Gradle project live under [bai/README.md](bai/README.md). Contract DTOs and host supervisor classes live in their own sibling Gradle subprojects ([contract/](../../../../contract/README.md) and [supervisor/](../../../../supervisor/README.md)).

## Interface

- [bai/](bai/README.md) — Root `com.bai` package housing `worker`, `dep`, `solver`, `env`, `checkers`, and `util`.

## Invariants

- Contains no direct `.java` source files; acts solely as the JVM reverse-domain directory prefix for `com.bai.*`.

## Side Effects

- None.

## Verification

- Compile checks executed via `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test`.
