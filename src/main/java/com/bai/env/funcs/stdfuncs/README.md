# com.bai.env.funcs.stdfuncs

Abstract C++ Standard Template Library container models (`std::list`, `std::map`, `std::vector`) dispatched by namespace matching in [FunctionModelManager](../FunctionModelManager.java).

## Overview

`com.bai.env.funcs.stdfuncs` provides lightweight abstract state abstractions for common C++ STL container operations (`push_back`, `operator[]`, `find`, `begin`, etc.), retaining upstream tested support while ensuring safe fallbacks (`TOP` instead of `BOT`) when container elements or indices are statically indeterminate.

## Interface

| Class | Role |
| :--- | :--- |
| [CppStdModelBase.java](CppStdModelBase.java) | Parameterized base maintaining per-container abstract backing stores keyed by `this` `AbsVal`, signature definitions, and transactional `Program` signature setup (`try / finally endTransaction`). |
| [ListModel.java](ListModel.java) | Models `std::list` insertion/access using an abstract `LinkedList<KSet>`, defaulting unknown element retrievals to `KSet.getTop()`. |
| [MapModel.java](MapModel.java) | Models `std::map` key lookup/allocation over `HashMap<AbsVal, AbsVal>`, lazily allocating valid `Heap` chunks at `(Address, Context)` and returning `TOP` if empty. |
| [VectorModel.java](VectorModel.java) | Models `std::vector` indexed access (`ArrayList<KSet>`) with negative/out-of-bounds index guards (`idx < 0 || idx > size - 1`) and `KSet.getTop()` fallback. |

## Invariants

- **Safe Unknown-Index / Empty-Container Widening**: Out-of-bounds, negative, or unpopulated accesses widen return registers to `KSet.getTop()` rather than leaving `BOT`.
- **Transaction Safety**: Signature assignment in `CppStdModelBase` rolls back safely via `finally { GlobalState.currentProgram.endTransaction(tid, commit); }` if an exception occurs.
- **Per-Run Pool Isolation**: `FunctionModelManager.resetStdContainers()` clears each model's container pool via `resetPool()` between analysis runs.

## Side Effects

- Mutates per-model in-memory container state pools during active fixpoint transfer and may create `Program` transactions when defining missing method signatures on `GlobalState.currentProgram`.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test --tests 'com.bai.env.funcs.stdfuncs.*'`
- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar integrationTest --tests '*Cpp*'`
