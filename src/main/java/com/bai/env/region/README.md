# com.bai.env.region

Memory region classes partitioning BinAbsInspector's Value-Set Analysis address space.

## Overview

Every [AbsVal](../AbsVal.java) and [ALoc](../ALoc.java) belongs to a concrete `RegionBase` subclass distinguishing global static data, function stack frames, CPU registers, context-sensitive heap allocations, Ghidra `unique` temporaries, and PE IAT/imported external symbols.

## Interface

| Class | Kind | Role |
| :--- | :--- | :--- |
| [RegionBase.java](RegionBase.java) | Base | Defines `TYPE_GLOBAL`, `TYPE_LOCAL`, `TYPE_REG`, `TYPE_HEAP`, `TYPE_UNIQUE`, `TYPE_EXTERNAL`, monotonic per-run `instanceId`, masked bump bases, and `resetAccumulator()`. |
| [Global.java](Global.java) | `TYPE_GLOBAL` | Singleton modeling global/static program address space. |
| [Reg.java](Reg.java) | `TYPE_REG` | Singleton modeling architectural CPU register file offsets. |
| [Unique.java](Unique.java) | `TYPE_UNIQUE` | Singleton modeling Ghidra Raw P-code `unique` intra-instruction temporaries. |
| [Local.java](Local.java) | `TYPE_LOCAL` | Per-`Function` local stack frame region with synthetic base address and frame size. |
| [Heap.java](Heap.java) | `TYPE_HEAP` | Context-sensitive heap chunk allocated at `(Address, Context)` tracking valid vs freed identity. |
| [External.java](External.java) | `TYPE_EXTERNAL` | Interned symbolic region for PE IAT slots and imported external symbols (`getExternal(symbolName)`, `resetPool()`). |

## Invariants

- **Immutable Singletons**: `Global`, `Reg`, `Unique`, and `External` throw `UnsupportedOperationException` on `setSize(long)`.
- **Word-Width Masked Bases**: `RegionBase.getBase(long)` masks synthetic `Local`/`Heap` base addresses against `Architecture.getWordBits()`, supporting both 32-bit (`win-x86_32-pe-x86-v1`) and 64-bit profiles without overflow corruption.
- **Deterministic Run Cleanup**: `RegionBase.resetAccumulator()`, `Local.resetPool()` (when invoked via run reset), `Heap.resetPool()`, and `External.resetPool()` reset synthetic region IDs/allocators cleanly between analysis runs.

## Side Effects

- Maintains static bump accumulators and per-run region interning maps (`Local`, `Heap`, `External`) cleared via `GlobalState.resetAll()`.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test --tests 'com.bai.env.region.*' --tests 'com.bai.env.ALocTest'`
