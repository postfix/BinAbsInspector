# C++ Standard Library Models (`com.bai.env.funcs.stdfuncs`)

## Overview
This package provides abstract models for C++ standard library containers (`std::list`, `std::map`, and `std::vector`) so BinAbsInspector can track container contents and element flow without analyzing STL template implementations directly. All models inherit from `CppStdModelBase<T>`, which maintains a per-model pool mapping abstract pointer locations (`ALoc`) to abstract container states and supports applying fallback Ghidra function signatures when decompiler parameter counts disagree.

## Interface
- `[CppStdModelBase.java:CppStdModelBase]` — Abstract generic base class `<T>` with protected constructor `CppStdModelBase(Set<String>)`, protected `symbols` field, per-model `ALoc`-to-container `pool`, default Ghidra signature registry (`signatureHashMap`), protected abstract factory methods `getNewContainer()` / `getNewContainer(T)` (overridden by `ListModel`, `MapModel`, and `VectorModel`), and protected helpers `getContainer(ALoc)`, `invokeConstructor`, `invokeCopyConstructor`, and `invokeDestructor`.
- `[CppStdModelBase.java:invoke]` — Abstract entry point dispatching modeled C++ container calls with `(PcodeOp, AbsEnv inOutEnv, AbsEnv tmpEnv, Context, Function calleeFunc)`.
- `[CppStdModelBase.java:resetPool]` — Clears the model's `ALoc`-to-container `pool`.
- `[CppStdModelBase.java:getSymbols]` — Returns the `Set<String>` of container symbol names handled by the model.
- `[CppStdModelBase.java:addDefaultSignature]` / `[CppStdModelBase.java:defineDefaultSignature]` — Registers a fallback parameter/return signature by function name and applies it to a Ghidra `Function` when parameter counts differ.
- `[CppStdModelBase.java:getParamKSet]` / `[CppStdModelBase.java:getReturnALoc]` — Static helpers delegating parameter `KSet` lookup and return `ALoc` resolution to `ExternalFunctionBase`.
- `[ListModel.java:ListModel]` / `[ListModel.java:invoke]` — Models `std::list` (symbol `"list"`) backed by `LinkedList<KSet>`, handling `"list"` (1-arg constructor, 2-arg copy constructor), `"push_back"`, `"back"`, and `"~list"`.
- `[MapModel.java:MapModel]` / `[MapModel.java:invoke]` — Models `std::map` (symbol `"map"`) backed by `HashMap<AbsVal, AbsVal>`, handling `"map"` (1-arg constructor, 2-arg copy constructor), `"operator[]"`, and `"~map"`.
- `[VectorModel.java:VectorModel]` / `[VectorModel.java:invoke]` — Models `std::vector` (symbol `"vector"`) backed by `ArrayList<KSet>`, registering a default signature for `"end"` and handling `"vector"` (1-arg constructor, 2-arg copy constructor), `"end"`, `"insert"`, `"operator[]"`, and `"~vector"`.

## Invariants
- `[CppStdModelBase.java:invokeConstructor]` / `[CppStdModelBase.java:invokeDestructor]` — Require `calleeFunc.getParameterCount() == 1` and `param 0` `KSet.isNormal()`; constructor skips `AbsVal` entries where `isBigVal()` is true.
- `[CppStdModelBase.java:invokeCopyConstructor]` — Requires `calleeFunc.getParameterCount() == 2` and both `param 0` (`otherKSet`) and `param 1` (`thisKSet`) satisfying `isNormal()`.
- `[CppStdModelBase.java:defineDefaultSignature]` — Applies the registered default signature only when `signatureHashMap` contains `callee.getName()` and `signature.defaultParameters.size() != callee.getParameterCount()`.
- `[ListModel.java:invoke]` / `[MapModel.java:invoke]` / `[VectorModel.java:invoke]` — Dispatch constructor symbols only for parameter counts `1` (constructor) or `2` (copy constructor); unrecognized method names are no-ops.
- `[ListModel.java:pushBack]` / `[ListModel.java:back]` — Enforce parameter counts (`2` for `push_back`, `1` for `back`), `thisKSet.isNormal()`, and non-null `retALoc` for `back`; `back` joins `peekLast()` only from non-empty containers and does not guard `res == null` when every container in `thisKSet` is empty (passing `null` to `inOutEnv.set(retALoc, res, true)`).
- `[MapModel.java:subscript]` — Enforces `callFunc.getParameterCount() == 2`, non-null `retALoc`, `thisKSet.isNormal()`, and `nodeKSet.isNormal()`; dereferences only the first element (`nodeKSet.iterator().next()`) when `nodeKSet` is non-singleton, and returns `KSet.getTop(keyKSet.getTaints())` immediately when the dereferenced `keyKSet.isTop()`.
- `[VectorModel.java:end]` — Enforces `callFunc.getParameterCount() == 1` and non-null `retALoc`; models iterators field-insensitively by always returning `KSet.getTop()`.
- `[VectorModel.java:insert]` — Enforces `callFunc.getParameterCount() == 4`, `iteratorKSet.isTop()`, and `thisKSet.isNormal()`; ignores `isBigVal()` entries when computing the max insertion count (defaulting to `0` if `countKSet` is not normal).
- `[VectorModel.java:subscript]` — Enforces `callFunc.getParameterCount() == 2`, non-null `retALoc`, and `thisKSet.isNormal()`; skips index `AbsVal`s that are `isBigVal()` or out of bounds (`idx > thisContainer.size() - 1`), and falls back to joining all container elements if `resKSet.isBot()`.

## Side Effects
- `[CppStdModelBase.java:resetPool]` — Clears the instance `pool` map.
- `[CppStdModelBase.java:getContainer]` / `[CppStdModelBase.java:invokeConstructor]` / `[CppStdModelBase.java:invokeCopyConstructor]` / `[CppStdModelBase.java:invokeDestructor]` — Mutate the instance `pool` map (lazily allocating containers, storing cloned containers, or removing entries) and emit debug logs via `Logging.debug`.
- `[CppStdModelBase.java:addDefaultSignature]` / `[VectorModel.java:VectorModel]` — Mutate the instance `signatureHashMap`.
- `[CppStdModelBase.java:defineDefaultSignature]` — Starts and commits a Ghidra program transaction on `GlobalState.currentProgram`, applying `ApplyFunctionSignatureCmd` with `SourceType.USER_DEFINED` at `callee.getEntryPoint()`; logs warnings via `Logging.warn` and prints stack traces on exception.
- `[ListModel.java:pushBack]` / `[ListModel.java:back]` — Lazily allocate containers in `pool`, append to `LinkedList<KSet>` via `offer()`, and strongly update `inOutEnv` at `retALoc` (`back`).
- `[MapModel.java:subscript]` — Lazily allocates containers in `pool`, creates/retrieves `Heap` regions via `Heap.getHeap(Utils.getAddress(pcode), context, true)` for unseen keys, inserts `(key, AbsVal.getPtr(chunk))` into the container `HashMap`, and strongly updates `inOutEnv` at `retALoc`.
- `[VectorModel.java:end]` / `[VectorModel.java:insert]` / `[VectorModel.java:subscript]` — Lazily allocate/mutate `ArrayList<KSet>` containers in `pool` (`insert` adds or joins elements in place) and strongly update `inOutEnv` at `retALoc` (`end`, `subscript`).
- `[CppStdModelBase.java:invokeConstructor]` / `[ListModel.java:invoke]` / `[MapModel.java:invoke]` / `[VectorModel.java:invoke]` — Populate `ALoc.pool` via `ALoc.getALoc(...)` across container operations and emit diagnostic logs (`Logging.error` on parameter-count mismatches, `Logging.warn` in `MapModel`/`VectorModel`, and `Logging.debug` in `invoke`).

## Verification
- Run: `./gradlew test` (requires `GHIDRA_INSTALL_DIR` set per `build.gradle`; run `./gradlew integrationTest` for integration tests)
