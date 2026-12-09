# Function Model Manager (`com.bai.env.funcs`)

## Overview
This package coordinates registration, lookup, and lifecycle management for BinAbsInspector's modeled library functions. `FunctionModelManager` bridges external C/C++ function models (`externalfuncs`), C++ standard library container models (`stdfuncs`), and user-configured address-to-symbol overrides so the abstract interpreter can dispatch calls by symbol name, STL namespace, or mapped function address.

## Interface
- `[FunctionModelManager.java:FunctionModelManager]` — Static registry and lookup manager for `ExternalFunctionBase` models, `CppStdModelBase` container models, and address-to-symbol configuration mappings.
- `[FunctionModelManager.java:initAll]` — Populates `symbol2ExternalFunctionMap` from `EXTERNAL_FUNCTION_LIST` (30 models) and `symbol2StdModelMap` from `STD_MODEL_LIST` (`ListModel`, `MapModel`, `VectorModel`).
- `[FunctionModelManager.java:getExternalFunction]` — Looks up the registered `ExternalFunctionBase` for a symbol name, returning `null` if unregistered.
- `[FunctionModelManager.java:isStd]` — Checks whether a Ghidra `Function`'s parent namespace full name starts with `"std"`.
- `[FunctionModelManager.java:getStdModel]` — Matches a namespace string against `STL_MODEL_NAME_PATTERN` (`"(\\w+)<.*allocator.*>"`) and returns the registered `CppStdModelBase` for capture group 1, or `null`.
- `[FunctionModelManager.java:resetStdContainers]` — Invokes `resetPool()` on every registered `CppStdModelBase` instance.
- `[FunctionModelManager.java:mapAddress2Symbol]` / `[FunctionModelManager.java:isFunctionAddressMapped]` / `[FunctionModelManager.java:resetConfig]` — Registers, queries, and clears address-to-symbol overrides in `address2SymbolConfigMap`.
- Subdirectory [External Function Models](./externalfuncs/README.md) — `ExternalFunctionBase` hierarchy and 30 concrete C/C++ external function models.
- Subdirectory [C++ Standard Library Models](./stdfuncs/README.md) — `CppStdModelBase<T>` and concrete `ListModel`, `MapModel`, and `VectorModel` container models.

## Invariants
- `[FunctionModelManager.java:initAll]` — `symbol2ExternalFunctionMap` and `symbol2StdModelMap` start as empty `HashMap`s, so `getExternalFunction` and `getStdModel` return `null` until `initAll()` is called.
- `[FunctionModelManager.java:isStd]` — Returns `false` when `function.getParentNamespace()` or `namespace.getName(true)` is `null`, and only matches namespaces starting with `"std"`.
- `[FunctionModelManager.java:getStdModel]` — Requires `nameSpaceString` to match `"(\\w+)<.*allocator.*>"` (`STL_MODEL_NAME_PATTERN`) with a non-null group 1 matching a registered model key.
- `[FunctionModelManager.java:initSymbol2ExternalFunctionMap]` / `[FunctionModelManager.java:initSymbol2StdModelMap]` — Expect distinct symbol keys across registered models; duplicate symbol keys are overwritten by later list entries with a debug warning, and `initSymbol2StdModelMap` performs an unchecked `(String)` cast on symbol elements.

## Side Effects
- `[FunctionModelManager.java:EXTERNAL_FUNCTION_LIST]` / `[FunctionModelManager.java:STD_MODEL_LIST]` — Class initialization eagerly instantiates all 30 `ExternalFunctionBase` model instances and 3 `CppStdModelBase` (`ListModel`, `MapModel`, `VectorModel`) instances into static immutable lists.
- `[FunctionModelManager.java:initAll]` — Populates static `symbol2ExternalFunctionMap` and `symbol2StdModelMap` and emits `Logging.debug` warnings on key collisions.
- `[FunctionModelManager.java:mapAddress2Symbol]` / `[FunctionModelManager.java:resetConfig]` — Mutate or clear static `address2SymbolConfigMap`.
- `[FunctionModelManager.java:getStdModel]` — Emits a `Logging.debug` message whenever `nameSpaceString` matches `STL_MODEL_NAME_PATTERN`.
- `[FunctionModelManager.java:resetStdContainers]` — Calls `resetPool()` on every registered `CppStdModelBase`, clearing all per-model abstract container pools.

## Verification
- Run: `./gradlew test` (requires `GHIDRA_INSTALL_DIR` set per `build.gradle`; run `./gradlew integrationTest` for integration tests)
