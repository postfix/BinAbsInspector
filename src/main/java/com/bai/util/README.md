# com.bai.util

## Overview

Core utility package providing shared global analysis state (`GlobalState`), target architecture metadata (`Architecture`), CLI/headless configuration parsing (`Config`), structured CWE finding representation (`CWEReport`), dual GUI/Log4j2 logging and report deduplication (`Logging`), abstract-domain string and format-signature helpers (`StringUtils`), and Ghidra program/taint/Z3 helper operations (`Utils`).

## Interface

- **Architecture (`Architecture.java`)**
  - `[Architecture.java:Architecture]` `public class Architecture`
  - `[Architecture.java:Architecture(Program)]` `public Architecture(Program program)`
  - `[Architecture.java:isLittleEndian]` `public boolean isLittleEndian()`
  - `[Architecture.java:getWordBits]` `public int getWordBits()`
  - `[Architecture.java:getDefaultPointerSize]` `public int getDefaultPointerSize()`
  - `[Architecture.java:getSpIndex]` `public int getSpIndex()`
  - `[Architecture.java:getPcIndex]` `public int getPcIndex()`
  - `[Architecture.java:getFlagIndexes]` `public int[] getFlagIndexes()`
  - `[Architecture.java:isX86]` `public boolean isX86()`
  - `[Architecture.java:isArm32]` `public boolean isArm32()`
  - `[Architecture.java:isAArch64]` `public boolean isAArch64()`
  - `[Architecture.java:getPcKSet]` `public KSet getPcKSet(Address currentAddress)`
  - `[Architecture.java:isCalleeSavedRegister]` `public boolean isCalleeSavedRegister(ALoc aLoc)`
  - `[Architecture.java:isArm32SavedRegister]` `public static boolean isArm32SavedRegister(ALoc aLoc)`
  - `[Architecture.java:isAArch64SavedRegister]` `public static boolean isAArch64SavedRegister(ALoc aLoc)`
- **Config (`Config.java`)**
  - `[Config.java:Config]` `public class Config`
  - `[Config.java:Config()]` `public Config()`
  - `[Config.java:HeadlessParser]` `public static class HeadlessParser`
  - `[Config.java:HeadlessParser.parseConfig]` `public static Config parseConfig(String fullArgs)` (parses flags `-K`, `-callStringK`, `-Z3Timeout`, `-timeout`, `-entry`, `-externalMap`, `-json`, `-disableZ3`, `-all`, `-debug`, `-preserveCalleeSavedReg`, `-check`)
  - `[Config.java:getZ3TimeOut]` / `[Config.java:setZ3TimeOut]` `public int getZ3TimeOut()` / `public void setZ3TimeOut(int z3TimeOut)`
  - `[Config.java:getZ3Tactics]` `public List<String> getZ3Tactics()`
  - `[Config.java:isDebug]` / `[Config.java:setDebug]` `public boolean isDebug()` / `public void setDebug(boolean debug)`
  - `[Config.java:isOutputJson]` / `[Config.java:setOutputJson]` `public boolean isOutputJson()` / `public void setOutputJson(boolean isOutputJson)`
  - `[Config.java:getK]` / `[Config.java:setK]` `public int getK()` / `public void setK(int k)`
  - `[Config.java:getCallStringK]` / `[Config.java:setCallStringK]` `public int getCallStringK()` / `public void setCallStringK(int callStringK)`
  - `[Config.java:getCheckers]` / `[Config.java:addChecker]` / `[Config.java:clearCheckers]` `public List<String> getCheckers()`, `public void addChecker(String name)`, `public void clearCheckers()`
  - `[Config.java:getTimeout]` / `[Config.java:setTimeout]` `public int getTimeout()` / `public void setTimeout(int timeout)`
  - `[Config.java:getEntryAddress]` / `[Config.java:setEntryAddress]` `public String getEntryAddress()` / `public void setEntryAddress(String entryAddress)`
  - `[Config.java:isEnableZ3]` / `[Config.java:setEnableZ3]` `public boolean isEnableZ3()` / `public void setEnableZ3(boolean enableZ3)`
  - `[Config.java:getExternalMapPath]` / `[Config.java:setExternalMapPath]` `public String getExternalMapPath()` / `public void setExternalMapPath(String externalMapPath)`
  - `[Config.java:isGUI]` / `[Config.java:setGUI]` `public boolean isGUI()` / `public void setGUI(boolean isGUI)`
  - `[Config.java:getPreserveCalleeSavedReg]` / `[Config.java:setPreserveCalleeSavedReg]` `public boolean getPreserveCalleeSavedReg()` / `public void setPreserveCalleeSavedReg(boolean preserveCalleeSavedReg)`
  - `[Config.java:toString]` `public String toString()`
- **CWEReport (`CWEReport.java`)**
  - `[CWEReport.java:CWEReport]` `public class CWEReport implements org.apache.logging.log4j.message.Message`
  - `[CWEReport.java:CWEReport(String,String,String)]` `public CWEReport(String cwe, String version, String details)`
  - `[CWEReport.java:getAddress]` / `[CWEReport.java:setAddress]` `public Address getAddress()` / `@CheckReturnValue public CWEReport setAddress(Address address)`
  - `[CWEReport.java:getCwe]` `public String getCwe()`
  - `[CWEReport.java:getContext]` / `[CWEReport.java:setContext]` `public Context getContext()` / `@CheckReturnValue public CWEReport setContext(Context context)`
  - `[CWEReport.java:toString]` `public String toString()`
  - `[CWEReport.java:getFormattedMessage]` `public String getFormattedMessage()`
  - `[CWEReport.java:getFormat]` `public String getFormat()`
  - `[CWEReport.java:getParameters]` `public Object[] getParameters()`
  - `[CWEReport.java:getThrowable]` `public Throwable getThrowable()`
  - `[CWEReport.java:equals]` / `[CWEReport.java:hashCode]` `public boolean equals(Object o)` / `public int hashCode()`
- **GlobalState (`GlobalState.java`)**
  - `[GlobalState.java:GlobalState]` `public class GlobalState`
  - `[GlobalState.java:currentProgram]` `public static Program currentProgram`
  - `[GlobalState.java:flatAPI]` `public static FlatProgramAPI flatAPI`
  - `[GlobalState.java:config]` `public static Config config`
  - `[GlobalState.java:ghidraScript]` `public static GhidraScript ghidraScript`
  - `[GlobalState.java:arch]` `public static Architecture arch`
  - `[GlobalState.java:eEntryFunction]` `public static Function eEntryFunction`
  - `[GlobalState.java:reset]` `public static void reset()`
- **Logging (`Logging.java`)**
  - `[Logging.java:Logging]` `public class Logging`
  - `[Logging.java:init]` `public static boolean init()`
  - `[Logging.java:getCWEReports]` `public static Map<CWEReport, CWEReport> getCWEReports()`
  - `[Logging.java:resetReports]` `public static void resetReports()`
  - `[Logging.java:error]` `public static void error(String msg)`
  - `[Logging.java:warn]` `public static void warn(String msg)`
  - `[Logging.java:info]` `public static void info(String msg)`
  - `[Logging.java:debug]` `public static void debug(String msg)`
  - `[Logging.java:report]` `public static void report(CWEReport cweReport)`
- **StringUtils (`StringUtils.java`)**
  - `[StringUtils.java:StringUtils]` `public class StringUtils`
  - `[StringUtils.java:MAX_LEN]` `public static final int MAX_LEN = 0x100`
  - `[StringUtils.java:getStringFromProgramData]` `public static String getStringFromProgramData(Address address)`
  - `[StringUtils.java:getByteArray]` `public static byte[] getByteArray(AbsVal strAbsVal, int bits)`
  - `[StringUtils.java:strlen]` `public static int strlen(AbsVal ptrAbsVal, AbsEnv absEnv)`
  - `[StringUtils.java:indexOf]` `public static int indexOf(AbsVal ptrAbsVal, char c, AbsEnv absEnv)`
  - `[StringUtils.java:getString]` `public static String getString(AbsVal ptrAbsVal, AbsEnv absEnv)`
  - `[StringUtils.java:copyString]` `public static boolean copyString(AbsVal dstAbsVal, AbsVal srcAbsVal, AbsEnv absEnv, int size)`
  - `[StringUtils.java:getFunctionSignature]` `public static FunctionDefinition getFunctionSignature(String format, Function function)`
- **Utils (`Utils.java`)**
  - `[Utils.java:Utils]` `public class Utils`
  - `[Utils.java:registerExternalFunctionsConfig]` `public static boolean registerExternalFunctionsConfig(Program program, Config config)`
  - `[Utils.java:loadCustomExternalFunctionFromLabelHistory]` `public static void loadCustomExternalFunctionFromLabelHistory(Program program)`
  - `[Utils.java:defineMainFunctionSignature]` `public static boolean defineMainFunctionSignature(Function mainFunction)`
  - `[Utils.java:adjustLocalAbsVal]` `public static List<AbsVal> adjustLocalAbsVal(AbsVal absVal, Context context, int bits)`
  - `[Utils.java:getAddress]` `public static Address getAddress(PcodeOp pcode)`
  - `[Utils.java:getOrdinal]` `public static String getOrdinal(int i)`
  - `[Utils.java:computePtrTaints]` `public static long computePtrTaints(KSet ptrKSet, AbsEnv absEnv)`
  - `[Utils.java:taintBuf]` `public static void taintBuf(AbsEnv absEnv, AbsVal ptr, long newTaints, boolean keptOldTaints)`
  - `[Utils.java:taintBufWithTop]` `public static void taintBufWithTop(AbsEnv absEnv, AbsVal ptr, long taints)`
  - `[Utils.java:isLeafFunction]` `public static boolean isLeafFunction(Function function)`
  - `[Utils.java:checkZ3Installation]` `public static boolean checkZ3Installation()`
  - `[Utils.java:getReferences]` `public static List<Reference> getReferences(List<String> symbolNames)`
  - `[Utils.java:getEntryFunction]` `public static Function getEntryFunction()`

## Invariants

- `[Architecture.java:Architecture(Program)]` Only supports Ghidra processor strings `"ARM"`, `"AARCH64"`, and `"x86"`; `"ARM"` and `"AARCH64"` are accepted without validating `defaultPointerSize`, while `"x86"` requires `defaultPointerSize == 4` or `8` (any other processor or x86 pointer size logs an error and terminates the JVM).
- `[Architecture.java:getFlagIndexes]` Returns a direct reference to the internal static `int[]` array (`ARMV7_FLAG_INDEXES`, `ARMV8_FLAG_INDEXES`, or `X86_FLAG_INDEXES`), exposing shared mutable static state.
- `[Architecture.java:getPcKSet]` Requires `GlobalState.currentProgram` to be initialized for `"ARM"` (reads `TMode` register context) and `GlobalState.flatAPI` to be initialized for `"x86"` (calls `getInstructionAfter`); returns a `KSet` of width `defaultPointerSize * 8` (empty for unsupported processors).
- `[Architecture.java:getPcKSet]` Computes ARM Thumb PC as `(currentAddress.getOffset() & 0xFFFFFFFCL) + 4`, ARM non-Thumb PC as `currentAddress.getOffset() + 8`, AARCH64 PC as `currentAddress.getOffset()`, and x86 PC as the next instruction address offset.
- `[Architecture.java:isArm32SavedRegister]` Returns `true` only when `aLoc.getRegion().isReg()` is true, `[start, start + len]` is within `[0x30, 0x50]`, and the register is not `r9` (`start == 0x44 && end == 0x48`).
- `[Architecture.java:isAArch64SavedRegister]` Returns `true` only when `aLoc.getRegion().isReg()` is true and `[start, start + len]` is within `[0x4098, 0x40F0]`.
- `[Architecture.java:isCalleeSavedRegister]` Always returns `false` for `"x86"` and any processor other than `"ARM"` or `"AARCH64"`.
- `[CWEReport.java:getFormattedMessage]` Asserts `context.getCallString().length == context.getFuncs().length` when `context != null` and requires `GlobalState.flatAPI` to be non-null to resolve call-string offsets via `toAddr()`.
- `[CWEReport.java:equals]` Equality and `[CWEReport.java:hashCode]` depend only on `cwe`, `address`, and `context` (`version` and `details` are excluded).
- `[Config.java:Config()]` Initializes defaults: `callStringK=3`, `K=50`, `z3TimeOut=1000` ms, `timeout=-1` s, `isDebug=false`, `isOutputJson=false`, `entryAddress=null`, `isEnableZ3=true`, `externalMapPath=null`, `preserveCalleeSavedReg=false`, `isGUI=false`, and empty `checkers` and `z3Tactics` lists.
- `[Config.java:HeadlessParser.parseConfig]` Non-empty `fullArgs` must contain `'@'` in at least one of its first two bytes (`bytes[0] != '@' && bytes[1] != '@'`, requiring length >= 2), strips the first 2 characters via `substring(2)`, splits tokens on single space `" "`, matches all flags case-insensitively, silently ignores unrecognized tokens, parses integer flags via `Integer.parseInt`, and filters `-check` sub-arguments (non-`'-'`-prefixed tokens collected via `getSubArguments`) through `CheckerManager.hasChecker`.
- `[Config.java:HeadlessParser.checkArgument]` Performs case-insensitive matching for value-taking flags (`-K`, `-callStringK`, `-Z3Timeout`, `-timeout`, `-entry`, `-externalMap`, `-check`) and throws `InvalidInputException` when no following token exists (`argi + 1 == args.length`).
- `[Config.java:getCheckers]` and `[Config.java:getZ3Tactics]` expose direct references to internal mutable `ArrayList` instances.
- `[GlobalState.java:GlobalState]` Stores unsynchronized mutable static fields; `[GlobalState.java:reset]` resets external pools/tables without clearing `GlobalState`'s own static fields (`currentProgram`, `flatAPI`, `config`, `ghidraScript`, `arch`, `eEntryFunction`).
- `[Logging.java:init]` Requires `GlobalState.config` to be non-null; returns `true` immediately without configuring Log4j2 when `isGUI()` is true. In non-GUI mode, `isOutputJson()` (`/log4j2_json.xml`) takes precedence over `isDebug()` (`/log4j2_debug.xml`), which overrides `/log4j2_default.xml`.
- `[Logging.java:error]`, `[Logging.java:warn]`, `[Logging.java:info]`, `[Logging.java:debug]`, and `[Logging.java:report]` require `GlobalState.config` to be non-null, `GlobalState.ghidraScript` to be non-null in GUI mode, and `Logging.init()` to have initialized `defaultLogger`/`cweLogger` in non-GUI mode.
- `[Logging.java:report]` Deduplicates emitted reports in static `cweReportMap` using `CWEReport.equals`/`hashCode`; duplicate reports are only logged at debug level rather than re-emitted as warnings.
- `[Logging.java:getCWEReports]` Exposes a direct reference to the mutable static `cweReportMap`.
- `[StringUtils.java:getStringFromProgramData]` Searches program memory in range `[address, address.add(MAX_LEN)]` via `GlobalState.flatAPI.findStrings(addressSet, 2, 1, true, false)` and `GlobalState.currentProgram.getMemory()`; returns `null` if no strings are found.
- `[StringUtils.java:getByteArray]` Sets bit at index `bits` on `strAbsVal.toBigInteger(bits, false)` and strips the leading byte to preserve leading zeros; reverses byte order when `GlobalState.arch.isLittleEndian()` is true.
- `[StringUtils.java:strlen]` Returns `DEFAULT_LEN` (`0x10`) if `ptrAbsVal.isBigVal()`; checks `ptrALoc.isGlobalReadable()` *before* traversing `absEnv` and immediately returns `str == null ? 0 : str.length()` from `getStringFromProgramData` (making the trailing `isGlobalReadable()` check unreachable); otherwise returns `DEFAULT_LEN` if any traversed `AbsEnv` `KSet` is non-normal or non-singleton.
- `[StringUtils.java:getString]` Returns `null` if `ptrAbsVal.isBigVal()`; stops traversal on missing entry, non-normal `KSet`, non-singleton `KSet`, or `0` byte; reads from program data when `ptrALoc.isGlobalReadable()`.
- `[StringUtils.java:copyString]` Only copies normal, non-empty, singleton `KSet` chunks from `absEnv`, stopping at the first `0` byte or when `offset + nowStrLen > size` and null-terminating the final written chunk; encodes chunks > 8 bytes as `BigInteger` `AbsVal` and <= 8 bytes as `long` `AbsVal`; falls back to program data if `ptrALoc.isGlobalReadable()`, copying `Math.min(str.length(), size)` bytes plus a null terminator.
- `[StringUtils.java:getFunctionSignature]` Extracts format specifiers matching `FORMAT_PATTERN` (`%\.?\d*([lLh]{0,2}[cdieEfgGosuxXpn])`), filters out unknown specifiers (where `toDataType` returns `null`), appends parsed parameters after `function.getSignature().getArguments()`, sets return type to `IntegerDataType.dataType`, and sets `varArgs` to `true`.
- `[Utils.java:registerExternalFunctionsConfig]` Checks `config.getExternalMapPath() != null` before opening `GlobalState.config.getExternalMapPath()` as a JSON map of address-string to function-name; always closes the Ghidra transaction in `finally`; returns `false` on `FileNotFoundException` or `IOException`.
- `[Utils.java:loadCustomExternalFunctionFromLabelHistory]` Considers only `LabelHistory.RENAME` entries sorted by modification date descending, filtering to non-null functions and deduplicating via `distinct()`.
- `[Utils.java:defineMainFunctionSignature]` Always applies signature `main(int argc, void* argv, void* envp)` with `SourceType.USER_DEFINED` inside a `GlobalState.currentProgram` transaction.
- `[Utils.java:adjustLocalAbsVal]` Ignores its `bits` parameter completely; returns an empty list if `context == null`, `context.getOldSpKSet() == null`, or `context.getOldSpKSet().isTop()`; only adjusts `absVal` when `absVal.getRegion().isLocal() && absVal.getOffset() >= 0 && !absVal.isBigVal()`.
- `[Utils.java:getOrdinal]` Returns `i + "th"` for `i % 100` in `{11, 12, 13}`, otherwise indexes `suffixes[i % 10]`.
- `[Utils.java:computePtrTaints]` Returns `0` if `ptrKSet.isBot()`, returns `ptrKSet.getTaints()` if `ptrKSet.isTop()`, otherwise bitwise-ORs taints of overlapping `AbsEnv` entries for each `AbsVal` in `ptrKSet`.
- `[Utils.java:taintBuf]` No-op when `ptr.isBigVal()`; writes `KSet.getTop(newTaints)` if no overlapping entry exists, otherwise updates the overlapping entry's taints (bitwise-OR with existing taints if `keptOldTaints` is true).
- `[Utils.java:taintBufWithTop]` No-op when `ptr.isBigVal()`.
- `[Utils.java:isLeafFunction]` Returns `true` iff `function.getCalledFunctions(TaskMonitor.DUMMY).size() == 0`.
- `[Utils.java:getReferences]` Returns an empty list if `GlobalState.currentProgram.getSymbolTable()` or its iterator is `null`; skips symbols that have any reference with `RefType.THUNK`.
- `[Utils.java:getEntryFunction]` Supports only `ElfLoader.ELF_NAME` and `PeLoader.PE_NAME` formats (returns `null` on unsupported formats or exceptions); adjusts ELF `entryAddress` by `imageBase` offset if `entryAddress.subtract(imageBase) < 0`, and always adds `imageBase` offset for PE.

## Side Effects

- `[Architecture.java:Architecture(Program)]` Calls `Logging.error("Unsupported architecture.")` and terminates the JVM via `System.exit(-1)` for unsupported processors or invalid x86 `defaultPointerSize`.
- `[Architecture.java:getPcKSet]` Logs an error via `Logging.error("getPCKSet(): unsupported architecture")` if processor is not `"ARM"`, `"AARCH64"`, or `"x86"`.
- `[Config.java:HeadlessParser.parseConfig]` Prints usage, error messages, and loaded config to `System.out`; terminates the JVM via `System.exit(-1)` on invalid prefix, `InvalidInputException`, or `IllegalArgumentException`; calls `CheckerManager.loadAllCheckers(config)` when `-all` is specified.
- `[GlobalState.java:reset]` Resets global static pools/state across subsystems via `ALoc.resetPool()`, `Context.resetPool()`, `Heap.resetPool()`, `Local.resetPool()`, `CFG.resetPool()`, `TaintMap.reset()`, `Logging.resetReports()`, `FunctionModelManager.resetConfig()`, `FunctionModelManager.resetStdContainers()`, and `ContextTransitionTable.reset()`, then calls `System.gc()`.
- `[Logging.java:init]` Reads classpath XML resource (`/log4j2_default.xml`, `/log4j2_debug.xml`, or `/log4j2_json.xml`), stops and restarts the global Log4j2 `LoggerContext` (`LogManager.getContext(true)`) with a new `XmlConfiguration`, reassigns static `defaultLogger` and `cweLogger`, and prints to `System.out` on `IOException`.
- `[Logging.java:resetReports]` Clears the static `cweReportMap`.
- `[Logging.java:error]`, `[Logging.java:warn]`, `[Logging.java:info]`, and `[Logging.java:debug]` emit output to `GlobalState.ghidraScript` (`printerr`/`println`) in GUI mode or to Log4j2 `defaultLogger` in non-GUI mode.
- `[Logging.java:report]` Mutates static `cweReportMap` by inserting unseen `CWEReport` entries and emits output to `GlobalState.ghidraScript.println` (GUI mode) or Log4j2 `cweLogger` (non-GUI mode).
- `[StringUtils.java:copyString]` Mutates `absEnv` by writing destination `ALoc`s via `absEnv.set(dstALoc, ..., true)`.
- `[StringUtils.java:toDataType]` Logs unknown format specifiers via `Logging.debug` (invoked by `StringUtils.getFunctionSignature`).
- `[Utils.java:registerExternalFunctionsConfig]` Reads external map JSON file from disk via `FileInputStream(GlobalState.config.getExternalMapPath())`, starts and commits a Ghidra program transaction, mutates Ghidra program functions/names via `setFunctionName` (`GlobalState.flatAPI.createFunction` or `function.setName(..., SourceType.USER_DEFINED)`), mutates global `FunctionModelManager` mapping via `FunctionModelManager.mapAddress2Symbol`, and logs via `Logging.debug` and `Logging.error`.
- `[Utils.java:loadCustomExternalFunctionFromLabelHistory]` Mutates global `FunctionModelManager` mapping via `FunctionModelManager.mapAddress2Symbol` and logs via `Logging.debug`.
- `[Utils.java:defineMainFunctionSignature]` Starts and commits a transaction on `GlobalState.currentProgram`, modifies `mainFunction`'s signature in the Ghidra program via `ApplyFunctionSignatureCmd.applyTo`, and logs via `Logging.debug`.
- `[Utils.java:taintBuf]` Mutates `absEnv` via `absEnv.set(..., true)`.
- `[Utils.java:taintBufWithTop]` Mutates `absEnv` via `absEnv.set(..., topKSet, true)`.
- `[Utils.java:checkZ3Installation]` Instantiates and closes a native `com.microsoft.z3.Context` and logs via `Logging.error` on `UnsatisfiedLinkError`.
- `[Utils.java:getReferences]` Logs via `Logging.error` when the symbol table or iterator is `null`.
- `[Utils.java:getEntryFunction]` Logs via `Logging.error` on caught exceptions.

## Verification

- Run: `./gradlew test` (requires `GHIDRA_INSTALL_DIR` set per `build.gradle`; integration tests via `./gradlew integrationTest`)
