# com.bai.env

Abstract interpretation lattice (`AbsEnv`, `KSet`, `AbsVal`, `ALoc`), taint/provenance tracking, heap/clobber/flag state domains, and context-sensitive execution tables.

## Overview

`com.bai.env` implements the core memory and value domains for BinAbsInspector over persistent `javimmutable-collections` maps and sets:

- **Memory Locations & Regions**: `ALoc` pairs a [RegionBase](region/RegionBase.java) (`Global`, `Local`, `Reg`, `Heap`, `Unique`, `External`) with a signed byte offset and positive byte length (`len > 0`).
- **K-Set Value & Provenance**: `KSet` represents bounded disjunctions of `AbsVal` (region pointer + offset or constant), paired with `ProvenanceSet` (`TaintMap` monotonic origin IDs beyond 64 bits and three-valued `Membership`) plus `mayUninit` state.
- **Abstract Environment & Side-State**: `AbsEnv` combines immutable `JImmutableTreeMap<ALoc, KSet>` bindings with `ClobberState`, `HeapStateMap`, `FlagGuardMap`, and atomic `Snapshot` / `JoinResult`.

## Interface

| Component | Role |
| :--- | :--- |
| [ALoc.java](ALoc.java) | Abstract location interned pool (`REGION_COMPARATOR` total order, overlap queries, `isGlobalReadable` null-safe API access). |
| [AbsVal.java](AbsVal.java) / [KSet.java](KSet.java) | Abstract value `(RegionBase, long/BigInteger)` and K-bounded value lattice implementing Raw P-code arithmetic, shifts, extensions, bitwise ops, signed/unsigned comparisons, and taint/provenance propagation. |
| [TaintMap.java](TaintMap.java) / [ProvenanceSet.java](ProvenanceSet.java) | Monotonic collision-free taint origin registry supporting >64 origins with configurable `max_origins` cap and three-valued `Membership` (`DEFINITE`, `MAYBE`, `NONE`). |
| [AbsEnv.java](AbsEnv.java) / [AccessExtent.java](AccessExtent.java) | Immutable-backed environment store with `JoinResult`, `Snapshot`, strong/weak updates (`set`), `clobberWritable`, `adoptCallerLocals`, `pruneByFlagGuard`, and bounded `AccessExtent` descriptors. |
| [ClobberState.java](ClobberState.java) / [HeapStateMap.java](HeapStateMap.java) / [FlagGuardMap.java](FlagGuardMap.java) | Auxiliary abstract domains tracking clobbered memory spans, heap chunk validity/free/alloc size metadata, and branch flag guards. |
| [Context.java](Context.java) / [ContextTransitionTable.java](ContextTransitionTable.java) | k-limited call-string contexts (`willTruncateOnCall`, `isCallStringTruncated`, recursion detection, worklists, fixpoint loop) and bounded call transition table. |
| [region/](region/README.md) | Region classes (`Global`, `Local`, `Reg`, `Heap`, `Unique`, `External`, `RegionBase`). |
| [funcs/](funcs/README.md) | External C/Win32 library models, unknown-call fallback, signature registry, and C++ STL models. |

## Invariants

- **Positive Location Lengths**: `ALoc` rejects `len <= 0` with `IllegalArgumentException` and sorts deterministically via `REGION_COMPARATOR` (never `hashCode()`).
- **Sound Join & Clobber Semantics**: `AbsEnv.joinWithChange` joins environments monotonically alongside `ClobberState`, `HeapStateMap`, and `FlagGuardMap`; `clobberWritable` soundly widens writable memory on unknown stores/calls.
- **No Silent 64-Origin Aliasing**: `TaintMap` / `ProvenanceSet` assigns unique monotonic origin IDs instead of wrapping modulo 64.

## Side Effects

- Maintains static per-run interning/context pools (`ALoc`, `Context`, `TaintMap`, `RegionBase`, `Heap`, `Local`, `External`) cleared via `GlobalState.resetAll()`.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test --tests 'com.bai.env.*'` — Covers `ALoc`, `KSet` bit-exact arithmetic, `ProvenanceSet` >64-origin saturation, `AbsEnv` clobber/flag-pruning, and `HeapStateMap`.
