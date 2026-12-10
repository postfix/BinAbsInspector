# com.bai.env.funcs

External C/Win32 library summaries, unknown-call fallback transfer, session-scoped signature registry, and C++ STL container models.

## Overview

`com.bai.env.funcs` resolves imported and standard-library calls during Raw P-code analysis (`PcodeVisitor`) without requiring whole-library disassembly:

- **Unified Registry & Symbol Normalization**: [FunctionModelManager.java](FunctionModelManager.java) normalizes ELF and PE symbol variations and maps functions to external C/Win32 models (`externalfuncs`) or C++ STL models (`stdfuncs`).
- **Conservative Fallback**: [ConservativeUnknownCallModel.java](ConservativeUnknownCallModel.java) handles unmodeled, unresolved, or non-profile-qualified external calls soundly by clobbering caller-saved registers and writable memory and degrading the `MODELS` obligation.
- **Read-Only Signatures & Effect Contracts**: [FunctionSignatureRegistry.java](FunctionSignatureRegistry.java), [ModelMetadata.java](ModelMetadata.java), and [ModelTransferResult.java](ModelTransferResult.java) eliminate live Ghidra `Program` mutation during normal transfer evaluation.

## Interface

| Component | Role |
| :--- | :--- |
| [FunctionModelManager.java](FunctionModelManager.java) | Normalizes ELF/PE symbol names (DLL prefixes, `__imp_`/`_imp_`, `@@GLIBC*`, `@PLT`, `@N` stdcall ordinals, `__*_chk` fortifications, COFF underscores while preserving `__chkstk`/`__libc_start_main`/`__isoc99_*`), resolves models without `Program` mutation, and tracks address-to-symbol overrides (`mapAddress2Symbol`, `resetConfig`). |
| [ModelMetadata.java](ModelMetadata.java) | Immutable per-model profile eligibility (`ALL_QUALIFIED_PROFILES`, `PE_PROFILES`), canonical name, aliases, calling convention, `MemoryEffectClass`, and buffer-API flags. |
| [ModelTransferResult.java](ModelTransferResult.java) | Pure transfer output capturing `outEnv`, `readALocs`, `writtenALocs`, `readExtents`, `writeExtents`, `clobberedSpans`, `diagnostics`, and `clobberedWritable`. |
| [FunctionSignatureRegistry.java](FunctionSignatureRegistry.java) | Thread-safe session-scoped (`forSession`, `forContext`) parameter/return signature and varargs format override store (`resetSessions`). |
| [ConservativeUnknownCallModel.java](ConservativeUnknownCallModel.java) | Fallback model (`INSTANCE`) that kills ABI caller-saved registers (`GhidraAbiAdapter.getKilledByCallList`), preserves SP/PC/unaffected registers, sets return value to `TOP`, calls `AbsEnv.clobberWritable`, emits `UNMODELED_EXTERNAL_CALL`, and degrades `MODELS`. |
| [externalfuncs/](externalfuncs/README.md) | Concrete C runtime and Win32 external function models (`ExternalFunctionBase`, `Win32MemoryModels`, etc.). |
| [stdfuncs/](stdfuncs/README.md) | C++ `std::list`, `std::map`, and `std::vector` container abstractions (`CppStdModelBase`). |

## Invariants

- **Read-Only Symbol & Signature Lookup**: `FunctionModelManager.getExternalFunction(Function)` unwraps thunks read-only via `GhidraAbiAdapter.unwrapThunk` and consults `FunctionSignatureRegistry` instead of opening `Program` transactions during fixpoint analysis.
- **No Unsound Unknown-Call No-Ops**: Any external call lacking a profile-qualified model routes through `ConservativeUnknownCallModel`, preventing false negatives from silent call skipping.
- **Clean Session Reset**: `FunctionModelManager.resetConfig()` clears address mappings, `FunctionSignatureRegistry.resetSessions()`, and varargs overrides; `resetStdContainers()` resets C++ STL pools.

## Side Effects

- Registry lookup/initialization populates static lookup tables once (`initAll()`) and session signature maps cleared between runs.
- `ConservativeUnknownCallModel` records `UNMODELED_EXTERNAL_CALL` diagnostics and `MODELS` obligation degradation when a `RunSession` is active.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test --tests 'com.bai.env.funcs.*'`
