# Checkers (`com.bai.checkers`)

## Overview

The `com.bai.checkers` package implements static vulnerability detectors for BinAbsInspector over Ghidra program representations and abstract interpretation results (`AbsEnv`, `KSet`, `AbsVal`, `TaintMap`, `Context`, and `CallGraph`). It comprises two groups of checkers:

- **Offline `CheckerBase` subclasses** orchestrated by `CheckerManager` (`CWE134`, `CWE190`, `CWE367`, `CWE426`, `CWE467`, `CWE676`, `CWE78`) plus `CWE732` (defined in this package, not registered in `CheckerManager.CHECKER_MAP`).
- **Online static detectors** (`IntegerOverflowUnderflow` and `MemoryCorruption`) that do not extend `CheckerBase` and expose static check entry points for integer overflow/underflow (`CWE190`, `CWE191`) and memory corruption (`CWE119`, `CWE125`, `CWE415`, `CWE416`, `CWE476`, `CWE787`).

## Interface

### Base & Orchestration

- `[CheckerBase.java:CheckerBase]` `public abstract class CheckerBase` — Base class for offline CWE checkers.
- `[CheckerBase.java:CheckerBase.cwe]` `protected String cwe` — CWE identifier string.
- `[CheckerBase.java:CheckerBase.version]` `protected String version` — Checker version string.
- `[CheckerBase.java:CheckerBase.description]` `protected String description` — Human-readable CWE description.
- `[CheckerBase.java:CheckerBase.<init>]` `public CheckerBase(String cwe, String version)` — Initializes `cwe` and `version`.
- `[CheckerBase.java:CheckerBase.getParamALocs]` `public static List<ALoc> getParamALocs(Function function, int paramIdx, AbsEnv absEnv)` — Resolves parameter storage `ALoc`s for offline checkers, adjusting stack offsets on x86.
- `[CheckerBase.java:CheckerBase.getParamKSet]` `public static KSet getParamKSet(Function function, int paramIdx, AbsEnv absEnv)` — Joins `KSet` values across a parameter's `ALoc`s from `absEnv`.
- `[CheckerBase.java:CheckerBase.check]` `public abstract boolean check()` — Runs the checker and returns `true` if any warning was generated.
- `[CheckerBase.java:CheckerBase.getNewReport]` `public CWEReport getNewReport(String details)` — Builds a `CWEReport` initialized with `cwe`, `version`, and `details`.
- `[CheckerBase.java:CheckerBase.getCwe]` `public String getCwe()` — Returns `cwe`.
- `[CheckerManager.java:CheckerManager]` `public class CheckerManager` — Static registry and runner for offline checkers.
- `[CheckerManager.java:CheckerManager.loadAllCheckers]` `public static void loadAllCheckers(Config config)` — Adds all registered checker names from `CHECKER_MAP` to `config`.
- `[CheckerManager.java:CheckerManager.runCheckers]` `public static void runCheckers(Config config)` — Runs all registered checkers enabled in `config`.
- `[CheckerManager.java:CheckerManager.getCheckerNames]` `public static String[] getCheckerNames()` — Returns an array of all registered checker names.
- `[CheckerManager.java:CheckerManager.hasChecker]` `public static boolean hasChecker(String name)` — Returns whether `name` is registered in `CHECKER_MAP`.

### Offline CWE Checkers

- `[CWE134.java:CWE134]` `public class CWE134 extends CheckerBase` — Checker for CWE-134 (Use of Externally-Controlled Format String).
- `[CWE134.java:CWE134.<init>]` `public CWE134()` — Initializes as `"CWE134"`, version `"0.1"`, with description.
- `[CWE134.java:CWE134.check]` `public boolean check()` — Checks format-string parameter taint and writeability at calls to tracked formatting functions.
- `[CWE190.java:CWE190]` `public class CWE190 extends CheckerBase` — Checker for CWE-190 (Integer Overflow or Wraparound).
- `[CWE190.java:CWE190.<init>]` `public CWE190()` — Initializes as `"CWE190"`, version `"0.1"`, with description.
- `[CWE190.java:CWE190.check]` `public boolean check()` — Scans basic blocks calling allocation functions for preceding `INT_LEFT` or `INT_MULT` p-code operations.
- `[CWE367.java:CWE367]` `public class CWE367 extends CheckerBase` — Checker for CWE-367 (Time-of-check Time-of-use Race Condition).
- `[CWE367.java:CWE367.<init>]` `public CWE367()` — Initializes as `"CWE367"`, version `"0.1"`, with description.
- `[CWE367.java:CWE367.check]` `public boolean check()` — Checks call-graph reachability from callers of `access`/`stat` to `open`.
- `[CWE426.java:CWE426]` `public class CWE426 extends CheckerBase` — Checker for CWE-426 (Untrusted Search Path).
- `[CWE426.java:CWE426.<init>]` `public CWE426()` — Initializes as `"CWE426"`, version `"0.1"`, with description.
- `[CWE426.java:CWE426.check]` `public boolean check()` — Checks call-graph reachability from privilege-changing callers to `system`/`popen` and inspects parameter 0 for non-absolute paths.
- `[CWE467.java:CWE467]` `public class CWE467 extends CheckerBase` — Checker for CWE-467 (Use of `sizeof()` on a Pointer Type).
- `[CWE467.java:CWE467.<init>]` `public CWE467()` — Initializes as `"CWE467"`, version `"0.1"`, with description.
- `[CWE467.java:CWE467.check]` `public boolean check()` — Scans calls to tracked allocation/copy/compare functions for size arguments equal to `GlobalState.currentProgram.getDefaultPointerSize()`.
- `[CWE676.java:CWE676]` `public class CWE676 extends CheckerBase` — Checker for CWE-676 (Use of Potentially Dangerous Function).
- `[CWE676.java:CWE676.<init>]` `public CWE676()` — Initializes as `"CWE676"`, version `"0.1"`, with description.
- `[CWE676.java:CWE676.check]` `public boolean check()` — Reports calls to `gets`, `strcpy`, and unguarded `std::cin >>` (`operator>>`).
- `[CWE732.java:CWE732]` `public class CWE732 extends CheckerBase` — Checker for CWE-732 (Incorrect Permission Assignment for Critical Resource).
- `[CWE732.java:CWE732.<init>]` `public CWE732()` — Initializes as `"CWE732"`, version `"0.1"`, with description.
- `[CWE732.java:CWE732.check]` `public boolean check()` — Scans calls to `umask` for a singleton global zero mode argument.
- `[CWE78.java:CWE78]` `public class CWE78 extends CheckerBase` — Checker for CWE-78 (OS Command Injection).
- `[CWE78.java:CWE78.<init>]` `public CWE78()` — Initializes as `"CWE78"`, version `"0.1"`, with description.
- `[CWE78.java:CWE78.check]` `public boolean check()` — Scans calls to `system`, `popen`, `execl`, and `execlp` for tainted command or argument strings.

### Online Static Detectors

- `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow]` `public class IntegerOverflowUnderflow` — Static taint-based detector for CWE-190 and CWE-191 (implicit public no-arg constructor).
- `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.CWE190]` `public static final String CWE190 = "CWE190"` — Integer overflow CWE identifier.
- `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.CWE191]` `public static final String CWE191 = "CWE191"` — Integer underflow CWE identifier.
- `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.VERSION]` `public static final String VERSION = "0.1"` — Checker version string.
- `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.checkTaint]` `public static boolean checkTaint(KSet op1, KSet op2, PcodeOp pcode, boolean isOverflow)` — Checks whether Top and tainted operands originate from whitelisted taint-source functions and reports `CWE190` or `CWE191`.
- `[MemoryCorruption.java:MemoryCorruption]` `public class MemoryCorruption` — Static detector for CWE-119, CWE-125, CWE-415, CWE-416, CWE-476, and CWE-787 (implicit public no-arg constructor).
- `[MemoryCorruption.java:MemoryCorruption.TYPE_READ]` `public static final int TYPE_READ = 0` — Access type constant for memory reads.
- `[MemoryCorruption.java:MemoryCorruption.TYPE_WRITE]` `public static final int TYPE_WRITE = 1` — Access type constant for memory writes.
- `[MemoryCorruption.java:MemoryCorruption.TYPE_ARGS]` `public static final int TYPE_ARGS = 2` — Access type constant for function call arguments.
- `[MemoryCorruption.java:MemoryCorruption.CWE119]` `public static final String CWE119 = "CWE119"` — CWE identifier for heap out-of-bounds call arguments.
- `[MemoryCorruption.java:MemoryCorruption.CWE125]` `public static final String CWE125 = "CWE125"` — CWE identifier for heap out-of-bounds reads.
- `[MemoryCorruption.java:MemoryCorruption.CWE415]` `public static final String CWE415 = "CWE415"` — CWE identifier for double free.
- `[MemoryCorruption.java:MemoryCorruption.CWE416]` `public static final String CWE416 = "CWE416"` — CWE identifier for use after free.
- `[MemoryCorruption.java:MemoryCorruption.CWE476]` `public static final String CWE476 = "CWE476"` — CWE identifier for NULL pointer dereference.
- `[MemoryCorruption.java:MemoryCorruption.CWE787]` `public static final String CWE787 = "CWE787"` — CWE identifier for heap or stack out-of-bounds writes.
- `[MemoryCorruption.java:MemoryCorruption.VERSION]` `public static final String VERSION = "0.1"` — Checker version string.
- `[MemoryCorruption.java:MemoryCorruption.checkNullPointerDereference]` `public static boolean checkNullPointerDereference(KSet kSet, Address address, Context context, Function callee, int type, int argIndex)` — Reports `CWE476` and returns `false` if `kSet` is a normal singleton global zero pointer; otherwise returns `true`.
- `[MemoryCorruption.java:MemoryCorruption.checkUseAfterFree]` `public static boolean checkUseAfterFree(AbsVal ptr, Address address, Context context, Function callee, int type)` — Reports `CWE416` and returns `false` if the heap chunk is invalid (suppressing reporting for `TYPE_ARGS` on free functions); otherwise returns `true`.
- `[MemoryCorruption.java:MemoryCorruption.checkDoubleFree]` `public static boolean checkDoubleFree(AbsVal ptr, Address address, Context context)` — Reports `CWE415` and returns `false` if the heap chunk is invalid; otherwise returns `true`.
- `[MemoryCorruption.java:MemoryCorruption.checkOutOfBound]` `public static boolean checkOutOfBound(AbsVal ptr, Address address, Context context, Function callee, int type)` — Dispatches heap (when chunk is valid) or stack out-of-bounds checks; returns `true` if within bounds, `false` if out-of-bounds or invalid heap chunk.
- `[MemoryCorruption.java:MemoryCorruption.checkExternalCallParameters]` `public static boolean checkExternalCallParameters(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc)` — Runs double-free (for free functions), whitelisted null-pointer dereference, use-after-free, and out-of-bounds checks across external call arguments (`tmpEnv` is unused; only `inOutEnv` is read).

## Invariants

- `[CheckerBase.java:CheckerBase.getParamALocs]` Returns an empty list if `function.getParameter(paramIdx) == null` or `parameter.getLastStorageVarnode() == null`; when the varnode is stack-addressed and `GlobalState.arch.isX86()` is `true`, subtracts `GlobalState.arch.getDefaultPointerSize()` from each stack `ALoc` begin offset to skip the return address (requires `GlobalState.arch != null`).
- `[CheckerBase.java:CheckerBase.getParamKSet]` Joins non-null `absEnv.get(aLoc)` results across `getParamALocs` (skipping `null` lookups and retaining `res` when `KSet.join` returns `null` on a no-change join); falls back to `KSet.getBot(GlobalState.arch.getDefaultPointerSize() * 8)` when no non-null `KSet` is found (requires `GlobalState.arch != null`).
- `[CheckerManager.java:CheckerManager.CHECKER_MAP]` Immutable registry maps exactly 7 checker names (`"CWE134"`, `"CWE190"`, `"CWE367"`, `"CWE426"`, `"CWE467"`, `"CWE676"`, `"CWE78"`) to singleton `CheckerBase` instances (`CWE732` is not registered).
- `[CheckerManager.java:CheckerManager.runCheckers]` Skips any checker name in `config.getCheckers()` absent from `CHECKER_MAP` (`checker != null`) and ignores the boolean return value of `checker.check()`.
- `[CWE134.java:CWE134.interestingSymbols]` Maps 10 format functions to 0-based format string parameter indices: `printf(0)`, `sprintf(1)`, `snprintf(2)`, `fprintf(1)`, `scanf(0)`, `__iso99_scanf(0)`, `sscanf(1)`, `__iso99_sscanf(1)`, `vprintf(0)`, `vfprintf(1)`.
- `[CWE134.java:CWE134.checkFunctionParameters]` Returns `false` if `callee.getParameterCount() < paramIndex`; if `argKSet.isTaint()` and any taint source satisfies `source.getFunction().equals(GlobalState.eEntryFunction)`, reports and returns `true` immediately; otherwise requires `argKSet.isNormal()` and checks `[CWE134.java:CWE134.isAbsValWriteable]` (writeable iff `region.isLocal() || region.isHeap()`, or `region.isGlobal() && !ptr.isBigVal()` with a non-null `MemoryBlock` whose `isWrite()` is `true`).
- `[CWE134.java:CWE134.check]` Requires `GlobalState.currentProgram` (via `Utils.getReferences`), `GlobalState.flatAPI`, and `GlobalState.eEntryFunction` (for taint checks); skips references where `callee == null || caller == null` or contexts with `context.getAbsEnvIn().get(fromAddress) == null`; catches all `Exception` and returns accumulated `hasWarning`.
- `[CWE190.java:CWE190.interestingSymbols]` Restricts inspection to `"malloc"`, `"xmalloc"`, `"calloc"`, and `"realloc"`.
- `[CWE190.java:CWE190.checkCodeBlock]` Scans basic-block addresses in forward order (`getAddresses(true)`), skipping null instructions; flags a warning and returns `true` on the first `PcodeOp.CALL` whose `input(0)` address equals `ref.getToAddress()` after a preceding `PcodeOp.INT_LEFT` or `PcodeOp.INT_MULT` in the same `CodeBlock`. Requires `GlobalState.currentProgram` and `GlobalState.flatAPI` (`[CWE190.java:CWE190.check]`).
- `[CWE367.java:CWE367.accessName]` Pairs `"access"` and `"stat"` with `[CWE367.java:CWE367.openName]` `"open"`; `[CWE367.java:CWE367.check]` requires `GlobalState.currentProgram`, `GlobalState.config`, and `GlobalState.flatAPI`, returns `false` if `symbolTable == null` or the `"main"` fallback finds no functions (when `config.getEntryAddress() != null` resolves to `null`, `CallGraph.getCallGraph(null)` throws a `NullPointerException` caught by `catch (Exception)` that prints a stack trace before returning `false`), ignores thunk symbols (`RefType.THUNK` via `[CWE367.java:CWE367.isSymbolThunk]`) and symbols without references, and skips null callers; `[CWE367.java:CWE367.hasPathToSymbols]` skips null functions, stops scanning references on `RefType.THUNK`, and matches only when `callGraph.hasPath(function, function2)` and `ref.getToAddress().equals(function2.getEntryPoint())`.
- `[CWE426.java:CWE426.privilegeFunctions]` Monitors `"setuid"`, `"setreuid"`, `"setresuid"`, `"setresgid"`, `"seteuid"`, `"setegid"` paired with `[CWE426.java:CWE426.execFunctions]` `"system"`, `"popen"`; `[CWE426.java:CWE426.check]` enforces the same `GlobalState`, entry-function (including the unguarded `entryAddress -> null` `NullPointerException` path), and non-thunk/call-graph invariants as `CWE367` (`[CWE426.java:CWE426.isSymbolThunk]`, `[CWE426.java:CWE426.hasPathToSymbols]`), while `[CWE426.java:CWE426.checkFunctionParameters]` requires `callee.getParameterCount() >= 1`, `argKSet.isNormal()`, non-null `StringUtils.getString(ptrAbsVal, absEnv)`, and reports strings where `str.indexOf('/') != 0`.
- `[CWE467.java:CWE467.interestingSymbols]` Maps 10 functions to 0-based size parameter indices: `strncpy(2)`, `strncmp(2)`, `strncat(2)`, `memcpy(2)`, `malloc(0)`, `alloca(0)`, `_alloca(0)`, `wcsncpy(2)`, `memmove(2)`, `wmemmove(2)`.
- `[CWE467.java:CWE467.checkFunctionParameters]` Skips calls when `paramIndex >= callee.getParameterCount()`, `!argKSet.isNormal()`, `argAbsVal.isBigVal()`, or `!argAbsVal.getRegion().isGlobal()`; reports only when `argAbsVal.getValue() == GlobalState.currentProgram.getDefaultPointerSize()`. Requires `GlobalState.flatAPI` and `GlobalState.currentProgram` (`[CWE467.java:CWE467.check]`).
- `[CWE676.java:CWE676.dangerousFunctions]` Hardcodes `"gets"`, `"strcpy"`, and `"operator>>"`. `[CWE676.java:CWE676.check]` reports `"gets"` and `"strcpy"` directly on references without inspecting `AbsEnv`, requires `GlobalState.currentProgram`, `GlobalState.config`, and `GlobalState.flatAPI`, returns `false` if `symbolTable == null` or the `"main"` fallback finds no functions (when `config.getEntryAddress() != null` resolves to `null`, `CallGraph.getCallGraph(null)` throws a `NullPointerException` caught by `catch (Exception)` that prints a stack trace before returning `false`), and skips `"operator>>"` if `stdCins == null`.
- `[CWE676.java:CWE676.handleStdCin]` Requires `callee.getName().equals("operator>>")`, `callee.getParameterCount() >= 1`, `argKSet.isNormal()`, and a non-big global `AbsVal` matching a `"cin"` symbol's unsigned address offset; suppresses reporting if any `"width"` symbol with parent namespace `"ios_base"` is reachable via `[CWE676.java:CWE676.hasPathToSymbol]` (which requires non-null function, `callGraph.hasPath`, non-`RefType.THUNK`, and `ref.getToAddress().equals(function2.getEntryPoint())`).
- `[CWE732.java:CWE732.umaskName]` Checks only references to `"umask"` (declared `fileSymbols` `"fopen"`, `"open"` is unused); `[CWE732.java:CWE732.checkFunctionParameters]` requires `callee.getParameterCount() >= 1`, `argKSet.isNormal()`, `argKSet.isSingleton()`, `!argAbsVal.isBigVal()`, `argAbsVal.getRegion().isGlobal()`, and `mode == 0` (`isUnintendedPermission`). Requires `GlobalState.currentProgram` (via `Utils.getReferences`) and `GlobalState.flatAPI` (`[CWE732.java:CWE732.check]`).
- `[CWE78.java:CWE78.taintDstSymbols]` Maps sink symbols to 0-based parameter indices: `"system"->{0}`, `"popen"->{0}`, `"execl"->{1,2,3,4,5}`, `"execlp"->{1,2,3,4,5}`.
- `[CWE78.java:CWE78.checkFunctionParameters]` Rewrites callee signature via `defineExecSignature` if `callee.getParameters().length != max(paramIndexes) + 1`; if `ptrKSet.isTop()`, immediately returns `reportTaints(...)` when tainted or `false` otherwise; `[CWE78.java:CWE78.getStrTaints]` scans byte offsets in `[0, StringUtils.strlen(ptr, absEnv))` and returns `null` on first missing overlap entry or the first tainted entry's bits; `[CWE78.java:CWE78.reportTaints]` reports only the first `TaintMap.Source` and returns `true`. Requires `GlobalState.flatAPI` and `GlobalState.currentProgram` (`[CWE78.java:CWE78.check]`).
- `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.taintSourceFunctionNames]` Restricts reportable taint sources to the union of static symbols from `ScanfFunction`, `SscanfFunction`, `FscanfFunction`, `FgetsFunction`, `FgetcFunction`, `RandFunction`, and `RecvFunction`.
- `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.checkTaint]` Requires `(op1.isTop() || op2.isTop())`, `(op1.isTaint() || op2.isTaint())`, and `GlobalState.flatAPI.getFunctionContaining(Utils.getAddress(pcode)) != null`; short-circuits `op2` if `op1` reports; `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.reportTaints]` reports only the first matching `TaintMap.Source` and returns `true`.
- `[MemoryCorruption.java:MemoryCorruption.checkNullPointerDereference]` Triggers only when `kSet.isNormal() && kSet.isSingleton()` and `ptr.getRegion().isGlobal() && ptr.isZero()`; assumes `callee != null` when `type == TYPE_ARGS`.
- `[MemoryCorruption.java:MemoryCorruption.checkUseAfterFree]` Asserts `ptr.getRegion().isHeap()`; when `!chunk.isValid() && type == TYPE_ARGS`, assumes `callee != null` and suppresses reporting (returns `false`) if `FreeFunction.getStaticSymbols().contains(callee.getName(false))`.
- `[MemoryCorruption.java:MemoryCorruption.checkDoubleFree]` Asserts `ptr.getRegion().isHeap()`; reports `CWE415` iff `!chunk.isValid()`.
- `[MemoryCorruption.java:MemoryCorruption.checkOutOfBound]` Asserts `ptr.getRegion().isHeap() || ptr.getRegion().isLocal()`; checks heap bounds only when `chunk.isValid()` (otherwise returns `false`).
- `[MemoryCorruption.java:MemoryCorruption.checkHeapOutOfBound]` Flags OOB when `ptr.getOffset() < 0 || ptr.getOffset() >= ptr.getRegion().getSize()`; maps `TYPE_READ -> CWE125`, `TYPE_WRITE -> CWE787`, `TYPE_ARGS -> CWE119` (assumes `callee != null` for `TYPE_ARGS`).
- `[MemoryCorruption.java:MemoryCorruption.checkStackOutOfBound]` Suppresses checks (returns `true`) when `Utils.isLeafFunction(context.getFunction()) && offset < 0` or `offset >= 0 && type != TYPE_WRITE`; flags `CWE787` when `Math.abs(offset) > ptr.getRegion().getSize() + ((long) getSafeUnitCnt() * GlobalState.arch.getDefaultPointerSize())`, where `getSafeUnitCnt()` is `1` if `GlobalState.arch.isX86()` else `0`.
- `[MemoryCorruption.java:MemoryCorruption.checkExternalCallParameters]` Ignores `tmpEnv` (only `inOutEnv` is read); for free functions (`FreeFunction.getStaticSymbols()`), returns `false` immediately if argument 0 `KSet` is not normal; uses `VarArgsFunctionBase.getVarArgsSignature(callSite)` if non-null else casts `calleeFunc.getSignature()` to `FunctionDefinition`; initializes `isCheckPasss = true` and updates it with `&=` (returning `false` immediately upon double-free or out-of-bounds detection, and returning `false` overall if any null-pointer dereference or UAF check fails); skips non-normal argument `KSet`s and skips OOB checks when `hasUAF` or `argAbsVal.getRegion().isGlobal()`.

## Side Effects

- `[CheckerManager.java:CheckerManager.CHECKER_MAP]` Static initialization instantiates `CWE134`, `CWE190`, `CWE367`, `CWE426`, `CWE467`, `CWE676`, and `CWE78`.
- `[CheckerManager.java:CheckerManager.loadAllCheckers]` Mutates the passed `Config` by calling `config.addChecker` for every key in `CHECKER_MAP`.
- `[CheckerManager.java:CheckerManager.runCheckers]` Writes info logs via `Logging.info` and invokes `checker.check()` for each registered enabled checker.
- `[CWE134.java:CWE134.checkFunctionParameters]`, `[CWE190.java:CWE190.checkCodeBlock]`, `[CWE367.java:CWE367.check]`, `[CWE426.java:CWE426.check]`, `[CWE426.java:CWE426.checkFunctionParameters]`, `[CWE467.java:CWE467.checkFunctionParameters]`, `[CWE676.java:CWE676.check]`, `[CWE676.java:CWE676.handleStdCin]`, `[CWE732.java:CWE732.checkFunctionParameters]`, `[CWE78.java:CWE78.reportTaints]`, `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.reportTaints]`, `[MemoryCorruption.java:MemoryCorruption.checkNullPointerDereference]`, `[MemoryCorruption.java:MemoryCorruption.checkUseAfterFree]`, `[MemoryCorruption.java:MemoryCorruption.checkDoubleFree]`, `[MemoryCorruption.java:MemoryCorruption.checkHeapOutOfBound]`, `[MemoryCorruption.java:MemoryCorruption.checkStackOutOfBound]` Register `CWEReport` findings via `Logging.report`.
- `[CWE134.java:CWE134.check]`, `[CWE134.java:CWE134.checkFunctionParameters]`, `[CWE190.java:CWE190.check]`, `[CWE367.java:CWE367.check]`, `[CWE426.java:CWE426.check]`, `[CWE426.java:CWE426.checkFunctionParameters]`, `[CWE467.java:CWE467.check]`, `[CWE467.java:CWE467.checkFunctionParameters]`, `[CWE676.java:CWE676.check]`, `[CWE676.java:CWE676.handleStdCin]`, `[CWE732.java:CWE732.check]`, `[CWE732.java:CWE732.checkFunctionParameters]`, `[CWE78.java:CWE78.check]`, `[MemoryCorruption.java:MemoryCorruption.checkHeapOutOfBound]`, `[MemoryCorruption.java:MemoryCorruption.checkStackOutOfBound]` Emit debug logs via `Logging.debug`; `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.checkTaint]` emits error logs via `Logging.error`.
- `[CWE134.java:CWE134.check]`, `[CWE190.java:CWE190.check]`, `[CWE367.java:CWE367.check]`, `[CWE426.java:CWE426.check]`, `[CWE467.java:CWE467.check]`, `[CWE676.java:CWE676.check]`, `[CWE78.java:CWE78.check]` Catch `Exception` and print stack traces to stderr via `exception.printStackTrace()`.
- `[CWE367.java:CWE367.check]`, `[CWE426.java:CWE426.check]`, `[CWE676.java:CWE676.check]` Construct or retrieve a call graph via `CallGraph.getCallGraph(entryFunction)`; `[CWE676.java:CWE676.handleStdCin]` consumes `SymbolIterator` instances (`stdCins`, `stdioWidths`).
- `[CWE78.java:CWE78.defineExecSignature]` Package-private helper that mutates `GlobalState.currentProgram` inside a Ghidra transaction (`startTransaction("define signature")` / `endTransaction(tid, commit)` in `finally`) by applying a `USER_DEFINED` `FunctionDefinitionDataType` via `ApplyFunctionSignatureCmd`, logging failures via `Logging.warn` and rolling back (`commit = false`) on exception.
- `[IntegerOverflowUnderflow.java:IntegerOverflowUnderflow.taintSourceFunctionNames]` Static initializer allocates and populates the static `taintSourceFunctionNames` `HashSet`.
- `[MemoryCorruption.java:MemoryCorruption.shouldCheckNullPointerArg]` Mutates the static cache `nullPointerDeferenceCallWhiteListMap` by inserting pointer parameter index lists per `functionName`.

## Verification

- Run: `./gradlew test` (requires `GHIDRA_INSTALL_DIR` set per `build.gradle`; integration tests via `./gradlew integrationTest`)
