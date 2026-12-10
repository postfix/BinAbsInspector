# com.bai.env.funcs.externalfuncs

Abstract summary base ([ExternalFunctionBase](ExternalFunctionBase.java)) and concrete C, POSIX, and Win32/PE external function models.

## Overview

`com.bai.env.funcs.externalfuncs` models heap allocators, memory/string routines, taint sources, varargs/formatted I/O, stack probes, and Win32 memory APIs across System V AMD64 (`linux-x86_64-elf-sysv-v1`), Microsoft x64 (`win-x86_64-pe-msx64-v1`), and x86 PE (`win-x86_32-pe-x86-v1`) calling conventions.

## Interface

| Group | Models |
| :--- | :--- |
| Base & VarArgs Helpers | [ExternalFunctionBase.java](ExternalFunctionBase.java) (`evaluate` -> `ModelTransferResult`, `applyTransferResult`, `ModelMetadata`, `GhidraAbiAdapter`-backed `getParamALocs` / `getParamKSet` / `getReturnALoc`), [VarArgsFunctionBase.java](VarArgsFunctionBase.java), [InputFunctionBase.java](InputFunctionBase.java), [InputVarArgsFunctionBase.java](InputVarArgsFunctionBase.java) |
| Runtime & Stack Probes | [LibcStartMainFunction.java](LibcStartMainFunction.java), [TopResultFunction.java](TopResultFunction.java), [ChkstkFunction.java](ChkstkFunction.java) (`__chkstk`, `___chkstk_ms`, `_chkstk`, `_alloca_probe`) |
| Heap & Allocation | [MallocFunction.java](MallocFunction.java), [CallocFunction.java](CallocFunction.java), [ReallocFunction.java](ReallocFunction.java), [FreeFunction.java](FreeFunction.java), [MallocUsableSizeFunction.java](MallocUsableSizeFunction.java) |
| Memory & String Operations | [MemcpyFunction.java](MemcpyFunction.java), [MemcpySFunction.java](MemcpySFunction.java), [MemmoveFunction.java](MemmoveFunction.java), [MemsetFunction.java](MemsetFunction.java), [StrcatFunction.java](StrcatFunction.java) (`strcat` / `strncat`), [StrlenFunction.java](StrlenFunction.java), [StrcpyFunction.java](StrcpyFunction.java), [StrncpyFunction.java](StrncpyFunction.java), [StrcpySFunction.java](StrcpySFunction.java), [StrdupFunction.java](StrdupFunction.java), [StrchrFunction.java](StrchrFunction.java) |
| Taint Sources & Formatted I/O | [GetcFunction.java](GetcFunction.java), [FgetcFunction.java](FgetcFunction.java), [GetsFunction.java](GetsFunction.java), [FgetsFunction.java](FgetsFunction.java), [ReadFunction.java](ReadFunction.java), [RecvFunction.java](RecvFunction.java), [GetenvFunction.java](GetenvFunction.java), [RandFunction.java](RandFunction.java), [ScanfFunction.java](ScanfFunction.java), [SscanfFunction.java](SscanfFunction.java), [FscanfFunction.java](FscanfFunction.java), [PrintfFunction.java](PrintfFunction.java), [SnprintfFunction.java](SnprintfFunction.java), [FprintfFunction.java](FprintfFunction.java), [SprintfFunction.java](SprintfFunction.java), [AtoiFunction.java](AtoiFunction.java), [PutsFunction.java](PutsFunction.java) |
| Win32 / PE Models | [Win32MemoryModels.java](Win32MemoryModels.java) (`HeapAlloc`, `HeapReAlloc`, `HeapFree`, `HeapSize`, `VirtualAlloc`, `VirtualFree`, `GlobalAlloc`, `GlobalFree`, `LocalAlloc`, `LocalFree`, `GetProcessHeap`, `lstrcpyA`, `lstrcpynA`, `lstrlenA`, `lstrcatA`, `GetEnvironmentVariableA`, `CopyMemory`/`RtlCopyMemory`, `ZeroMemory`/`RtlZeroMemory`, `MoveMemory`/`RtlMoveMemory`) |

## Invariants

- **ABI-Neutral Parameter & Return Access**: `ExternalFunctionBase` delegates calling-convention parameter/return lookup through `GhidraAbiAdapter` (`ReadOnlyRunContext`) when available, supporting ELF SysV, MS x64, and x86 `__cdecl`/`__stdcall`/`__fastcall`/`__thiscall`.
- **Effect & Access-Extent Recording**: Models return explicit `ModelTransferResult` records (`readExtents`, `writeExtents`, `clobberedSpans`, `diagnostics`) enabling downstream strict memory-corruption checkers without live re-execution side effects.
- **No Unchecked 32-bit/64-bit Frame Corruption**: Stack probes (`ChkstkFunction`) preserve stack integrity across large Win32/MinGW frame allocations.

## Side Effects

- `evaluate(...)` updates only the copy-on-write `AbsEnv` returned in `ModelTransferResult` plus session-scoped signature registrations (`FunctionSignatureRegistry` for varargs overrides).
- Legacy `defineDefaultSignature(Function)` only mutates `Program` when explicitly triggered outside read-only replay.

## Verification

- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar test --tests 'com.bai.env.funcs.externalfuncs.*' --tests 'com.bai.env.funcs.*'`
- `GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew -PZ3_JAVA_JAR=/opt/z3/build/com.microsoft.z3.jar integrationTest --tests '*Win32*'`
