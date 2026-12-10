package com.bai.env.funcs;

import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.RunSession;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionSignature;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.WeakHashMap;

/**
 * Read-only, {@link RunSession}-scoped function signature registry mapping canonical symbol names
 * to parameter/return {@link DataType} specifications using {@link GhidraAbiAdapter} pointer-width
 * {@code size_t}/{@code ssize_t} and {@code void*} types without mutating Ghidra {@code Program}.
 */
public final class FunctionSignatureRegistry {

    /**
     * Target-width-aware C/Win32 parameter or return type classification.
     */
    public enum ParamTypeKind {
        POINTER,
        SIZE_T,
        SSIZE_T,
        INT,
        UINT,
        VOID
    }

    /**
     * Named parameter specification with its {@link ParamTypeKind}.
     */
    public record ParameterSpec(String name, ParamTypeKind typeKind) {

        public ParameterSpec {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(typeKind, "typeKind");
        }
    }

    /**
     * Immutable canonical signature specification for a modeled function.
     */
    public record SignatureSpec(
            String canonicalName,
            List<ParameterSpec> parameters,
            ParamTypeKind returnTypeKind,
            String callingConvention,
            boolean varArgs) {

        public SignatureSpec {
            Objects.requireNonNull(canonicalName, "canonicalName");
            parameters = parameters == null ? List.of() : List.copyOf(parameters);
            Objects.requireNonNull(returnTypeKind, "returnTypeKind");
        }
    }

    private static final Map<RunSession, FunctionSignatureRegistry> SESSION_REGISTRIES =
            Collections.synchronizedMap(new WeakHashMap<>());

    private static final Map<String, SignatureSpec> BUILTIN_SPECS = buildDefaultSpecs();

    private final GhidraAbiAdapter abiAdapter;
    private final Map<String, SignatureSpec> customSpecs = new LinkedHashMap<>();
    private final Map<Address, FunctionDefinition> varArgsOverrides = new LinkedHashMap<>();

    /**
     * Creates a read-only {@link FunctionSignatureRegistry} bound to {@code abiAdapter}.
     */
    public FunctionSignatureRegistry(GhidraAbiAdapter abiAdapter) {
        this.abiAdapter = Objects.requireNonNull(abiAdapter, "abiAdapter");
    }

    /**
     * Returns or creates the {@link FunctionSignatureRegistry} scoped to {@code session}.
     */
    public static FunctionSignatureRegistry forSession(RunSession session, GhidraAbiAdapter abiAdapter) {
        Objects.requireNonNull(session, "session");
        GhidraAbiAdapter effectiveAbi = abiAdapter != null ? abiAdapter : session.getAbiAdapter();
        Objects.requireNonNull(effectiveAbi, "abiAdapter");
        synchronized (SESSION_REGISTRIES) {
            FunctionSignatureRegistry existing = SESSION_REGISTRIES.get(session);
            if (existing != null) {
                return existing;
            }
            FunctionSignatureRegistry created = new FunctionSignatureRegistry(effectiveAbi);
            SESSION_REGISTRIES.put(session, created);
            return created;
        }
    }

    /**
     * Resolves a {@link FunctionSignatureRegistry} for {@code runCtx}, or {@code null} if unavailable.
     */
    public static FunctionSignatureRegistry forContext(ReadOnlyRunContext runCtx) {
        if (runCtx == null) {
            return null;
        }
        if (runCtx.runSession() != null && runCtx.abiAdapter() != null) {
            return forSession(runCtx.runSession(), runCtx.abiAdapter());
        }
        if (runCtx.abiAdapter() != null) {
            return new FunctionSignatureRegistry(runCtx.abiAdapter());
        }
        return null;
    }

    /**
     * Clears all session-scoped signature registries (invoked on run reset).
     */
    public static void resetSessions() {
        SESSION_REGISTRIES.clear();
    }

    public GhidraAbiAdapter getAbiAdapter() {
        return abiAdapter;
    }

    /**
     * Registers or overrides a {@link SignatureSpec} in this registry instance.
     */
    public synchronized void registerSpec(SignatureSpec spec) {
        Objects.requireNonNull(spec, "spec");
        customSpecs.put(FunctionModelManager.normalizeSymbolName(spec.canonicalName()), spec);
    }

    /**
     * Records a call-site varargs override in memory without mutating Ghidra {@code Program}.
     */
    public synchronized void registerVarArgsOverride(Address callSite, FunctionDefinition definition) {
        if (callSite != null && definition != null) {
            varArgsOverrides.put(callSite, definition);
        }
    }

    /**
     * Returns any in-memory call-site varargs override at {@code callSite}, or {@code null}.
     */
    public synchronized FunctionDefinition getVarArgsOverride(Address callSite) {
        return callSite == null ? null : varArgsOverrides.get(callSite);
    }

    /**
     * Looks up a {@link SignatureSpec} by raw or normalized symbol name.
     */
    public synchronized Optional<SignatureSpec> lookupSpec(String symbolName) {
        if (symbolName == null || symbolName.isBlank()) {
            return Optional.empty();
        }
        String normalized = FunctionModelManager.normalizeSymbolName(symbolName);
        SignatureSpec spec = customSpecs.get(normalized);
        if (spec != null) {
            return Optional.of(spec);
        }
        spec = BUILTIN_SPECS.get(normalized);
        if (spec != null) {
            return Optional.of(spec);
        }
        spec = BUILTIN_SPECS.get(symbolName.trim());
        return Optional.ofNullable(spec);
    }

    /**
     * Resolves a {@link ParamTypeKind} to a Ghidra {@link DataType} matching target pointer width.
     */
    public DataType resolveDataType(ParamTypeKind kind) {
        Objects.requireNonNull(kind, "kind");
        DataTypeManager dtm = abiAdapter.getProgram().getDataTypeManager();
        return switch (kind) {
            case POINTER -> abiAdapter.getPointerDataType();
            case SIZE_T -> abiAdapter.getSizeTDataType();
            case SSIZE_T -> abiAdapter.getSignedSizeTDataType();
            case INT -> AbstractIntegerDataType.getSignedDataType(4, dtm);
            case UINT -> AbstractIntegerDataType.getUnsignedDataType(4, dtm);
            case VOID -> VoidDataType.dataType;
        };
    }

    /**
     * Resolves parameter {@link DataType} array for {@code symbolName} using target pointer width.
     */
    public DataType[] resolveParameterTypes(String symbolName) {
        Optional<SignatureSpec> maybeSpec = lookupSpec(symbolName);
        if (maybeSpec.isEmpty()) {
            return new DataType[0];
        }
        List<ParameterSpec> params = maybeSpec.get().parameters();
        DataType[] types = new DataType[params.size()];
        for (int i = 0; i < params.size(); i++) {
            types[i] = resolveDataType(params.get(i).typeKind());
        }
        return types;
    }

    /**
     * Resolves return {@link DataType} for {@code symbolName} using target pointer width.
     */
    public DataType resolveReturnType(String symbolName) {
        Optional<SignatureSpec> maybeSpec = lookupSpec(symbolName);
        if (maybeSpec.isEmpty()) {
            return resolveDataType(ParamTypeKind.SIZE_T);
        }
        return resolveDataType(maybeSpec.get().returnTypeKind());
    }

    /**
     * Returns zero-based parameter indexes that carry pointer arguments for {@code symbolName}.
     */
    public List<Integer> getPointerParameterIndexes(String symbolName) {
        Optional<SignatureSpec> maybeSpec = lookupSpec(symbolName);
        if (maybeSpec.isEmpty()) {
            return List.of();
        }
        List<ParameterSpec> params = maybeSpec.get().parameters();
        List<Integer> indexes = new ArrayList<>();
        for (int i = 0; i < params.size(); i++) {
            if (params.get(i).typeKind() == ParamTypeKind.POINTER) {
                indexes.add(i);
            }
        }
        return Collections.unmodifiableList(indexes);
    }

    /**
     * Resolves the effective {@link FunctionSignature} in strict priority order (§6.3):
     * (1) call-site varargs override, (2) matched model or registry spec with pointer-width
     * {@code size_t}/{@code ssize_t}, (3) Ghidra {@code Function.getSignature()} (thunk-unwrapped).
     */
    public FunctionSignature resolveSignature(
            Address callSite, Function callee, ExternalFunctionBase model) {
        FunctionDefinition override = getVarArgsOverride(callSite);
        if (override != null) {
            return override;
        }
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(callee);
        String name = unwrapped != null
                ? unwrapped.getName()
                : (callee != null ? callee.getName() : null);
        if (model != null) {
            FunctionSignature modelSig = buildFromModel(name, model);
            if (modelSig != null) {
                return modelSig;
            }
        }
        if (name != null) {
            Optional<SignatureSpec> maybeSpec = lookupSpec(name);
            if (maybeSpec.isPresent()) {
                return buildFromSpec(maybeSpec.get());
            }
        }
        if (unwrapped != null) {
            return unwrapped.getSignature();
        }
        return callee != null ? callee.getSignature() : null;
    }

    private FunctionDefinitionDataType buildFromModel(String fnName, ExternalFunctionBase model) {
        List<ParamTypeKind> kinds = model.getDefaultParamKinds();
        var params = model.getDefaultParameters();
        if (params.isEmpty() && model.getReturnType() == null && model.getReturnTypeKind() == null) {
            return null;
        }
        String effectiveName = (fnName != null && !fnName.isBlank())
                ? fnName
                : model.getMetadata().canonicalName();
        FunctionDefinitionDataType def = new FunctionDefinitionDataType(effectiveName);
        ParameterDefinitionImpl[] argDefs = new ParameterDefinitionImpl[params.size()];
        for (int i = 0; i < params.size(); i++) {
            ParamTypeKind kind = i < kinds.size() ? kinds.get(i) : null;
            DataType dt = kind != null ? resolveDataType(kind) : params.get(i).getDataType();
            argDefs[i] = new ParameterDefinitionImpl(params.get(i).getName(), dt, params.get(i).getComment());
        }
        def.setArguments(argDefs);
        ParamTypeKind retKind = model.getReturnTypeKind();
        DataType retDt = retKind != null ? resolveDataType(retKind) : model.getReturnType();
        if (retDt != null) {
            def.setReturnType(retDt);
        }
        return def;
    }

    private FunctionDefinitionDataType buildFromSpec(SignatureSpec spec) {
        FunctionDefinitionDataType def = new FunctionDefinitionDataType(spec.canonicalName());
        List<ParameterSpec> params = spec.parameters();
        ParameterDefinitionImpl[] argDefs = new ParameterDefinitionImpl[params.size()];
        for (int i = 0; i < params.size(); i++) {
            ParameterSpec ps = params.get(i);
            argDefs[i] = new ParameterDefinitionImpl(ps.name(), resolveDataType(ps.typeKind()), ps.name());
        }
        def.setArguments(argDefs);
        def.setReturnType(resolveDataType(spec.returnTypeKind()));
        def.setVarArgs(spec.varArgs());
        return def;
    }

    private static void putSpec(
            Map<String, SignatureSpec> map,
            String canonical,
            ParamTypeKind retKind,
            String cc,
            boolean varArgs,
            List<ParameterSpec> params,
            String... aliases) {
        SignatureSpec spec = new SignatureSpec(canonical, params, retKind, cc, varArgs);
        map.put(canonical, spec);
        if (aliases != null) {
            for (String alias : aliases) {
                map.put(alias, spec);
            }
        }
    }

    private static ParameterSpec p(String name, ParamTypeKind kind) {
        return new ParameterSpec(name, kind);
    }

    private static Map<String, SignatureSpec> buildDefaultSpecs() {
        Map<String, SignatureSpec> map = new LinkedHashMap<>();

        // Heap / allocation C models
        putSpec(map, "malloc", ParamTypeKind.POINTER, null, false,
                List.of(p("size", ParamTypeKind.SIZE_T)),
                "operator.new", "operator.new[]", "xmalloc");
        putSpec(map, "calloc", ParamTypeKind.POINTER, null, false,
                List.of(p("nitems", ParamTypeKind.SIZE_T), p("size", ParamTypeKind.SIZE_T)));
        putSpec(map, "realloc", ParamTypeKind.POINTER, null, false,
                List.of(p("ptr", ParamTypeKind.POINTER), p("size", ParamTypeKind.SIZE_T)));
        putSpec(map, "free", ParamTypeKind.VOID, null, false,
                List.of(p("ptr", ParamTypeKind.POINTER)),
                "operator.delete", "operator.delete[]");
        putSpec(map, "malloc_usable_size", ParamTypeKind.SIZE_T, null, false,
                List.of(p("ptr", ParamTypeKind.POINTER)),
                "_msize");
        putSpec(map, "strdup", ParamTypeKind.POINTER, null, false,
                List.of(p("s", ParamTypeKind.POINTER)),
                "_strdup");

        // Memory / string C models
        putSpec(map, "memcpy", ParamTypeKind.POINTER, null, false,
                List.of(p("dest", ParamTypeKind.POINTER), p("src", ParamTypeKind.POINTER),
                        p("n", ParamTypeKind.SIZE_T)));
        putSpec(map, "memmove", ParamTypeKind.POINTER, null, false,
                List.of(p("dest", ParamTypeKind.POINTER), p("src", ParamTypeKind.POINTER),
                        p("n", ParamTypeKind.SIZE_T)));
        putSpec(map, "memset", ParamTypeKind.POINTER, null, false,
                List.of(p("s", ParamTypeKind.POINTER), p("c", ParamTypeKind.INT),
                        p("n", ParamTypeKind.SIZE_T)));
        putSpec(map, "strcpy", ParamTypeKind.POINTER, null, false,
                List.of(p("dst", ParamTypeKind.POINTER), p("src", ParamTypeKind.POINTER)));
        putSpec(map, "strncpy", ParamTypeKind.POINTER, null, false,
                List.of(p("dst", ParamTypeKind.POINTER), p("src", ParamTypeKind.POINTER),
                        p("n", ParamTypeKind.SIZE_T)));
        putSpec(map, "strcpy_s", ParamTypeKind.INT, null, false,
                List.of(p("dest", ParamTypeKind.POINTER), p("destsz", ParamTypeKind.SIZE_T),
                        p("src", ParamTypeKind.POINTER)));
        putSpec(map, "memcpy_s", ParamTypeKind.INT, null, false,
                List.of(p("dest", ParamTypeKind.POINTER), p("destsz", ParamTypeKind.SIZE_T),
                        p("src", ParamTypeKind.POINTER), p("count", ParamTypeKind.SIZE_T)));
        putSpec(map, "strcat", ParamTypeKind.POINTER, null, false,
                List.of(p("dest", ParamTypeKind.POINTER), p("src", ParamTypeKind.POINTER)));
        putSpec(map, "strncat", ParamTypeKind.POINTER, null, false,
                List.of(p("dest", ParamTypeKind.POINTER), p("src", ParamTypeKind.POINTER),
                        p("n", ParamTypeKind.SIZE_T)));
        putSpec(map, "strchr", ParamTypeKind.POINTER, null, false,
                List.of(p("str", ParamTypeKind.POINTER), p("c", ParamTypeKind.INT)));
        putSpec(map, "strlen", ParamTypeKind.SIZE_T, null, false,
                List.of(p("str", ParamTypeKind.POINTER)));
        putSpec(map, "atoi", ParamTypeKind.INT, null, false,
                List.of(p("nptr", ParamTypeKind.POINTER)),
                "atol", "atoll", "atoq");
        putSpec(map, "puts", ParamTypeKind.INT, null, false,
                List.of(p("s", ParamTypeKind.POINTER)));
        putSpec(map, "strcmp", ParamTypeKind.INT, null, false,
                List.of(p("s1", ParamTypeKind.POINTER), p("s2", ParamTypeKind.POINTER)),
                "strcasecmp");
        putSpec(map, "strncmp", ParamTypeKind.INT, null, false,
                List.of(p("s1", ParamTypeKind.POINTER), p("s2", ParamTypeKind.POINTER),
                        p("n", ParamTypeKind.SIZE_T)));
        putSpec(map, "setitimer", ParamTypeKind.INT, null, false,
                List.of(p("which", ParamTypeKind.INT), p("new_value", ParamTypeKind.POINTER),
                        p("old_value", ParamTypeKind.POINTER)));

        // Input / taint source models
        putSpec(map, "fgetc", ParamTypeKind.INT, null, false,
                List.of(p("stream", ParamTypeKind.POINTER)), "getc");
        putSpec(map, "fgets", ParamTypeKind.POINTER, null, false,
                List.of(p("s", ParamTypeKind.POINTER), p("size", ParamTypeKind.INT),
                        p("stream", ParamTypeKind.POINTER)));
        putSpec(map, "gets", ParamTypeKind.POINTER, null, false,
                List.of(p("s", ParamTypeKind.POINTER)));
        putSpec(map, "read", ParamTypeKind.SSIZE_T, null, false,
                List.of(p("fd", ParamTypeKind.INT), p("buf", ParamTypeKind.POINTER),
                        p("count", ParamTypeKind.SIZE_T)),
                "_read");
        putSpec(map, "recv", ParamTypeKind.SSIZE_T, null, false,
                List.of(p("sockfd", ParamTypeKind.INT), p("buf", ParamTypeKind.POINTER),
                        p("len", ParamTypeKind.SIZE_T), p("flags", ParamTypeKind.INT)));
        putSpec(map, "getenv", ParamTypeKind.POINTER, null, false,
                List.of(p("name", ParamTypeKind.POINTER)));
        putSpec(map, "rand", ParamTypeKind.INT, null, false, List.of());

        // Varargs models
        putSpec(map, "printf", ParamTypeKind.INT, null, true,
                List.of(p("format", ParamTypeKind.POINTER)));
        putSpec(map, "fprintf", ParamTypeKind.INT, null, true,
                List.of(p("stream", ParamTypeKind.POINTER), p("format", ParamTypeKind.POINTER)));
        putSpec(map, "sprintf", ParamTypeKind.INT, null, true,
                List.of(p("str", ParamTypeKind.POINTER), p("format", ParamTypeKind.POINTER)));
        putSpec(map, "snprintf", ParamTypeKind.INT, null, true,
                List.of(p("str", ParamTypeKind.POINTER), p("size", ParamTypeKind.SIZE_T),
                        p("format", ParamTypeKind.POINTER)));
        putSpec(map, "scanf", ParamTypeKind.INT, null, true,
                List.of(p("format", ParamTypeKind.POINTER)),
                "__isoc99_scanf");
        putSpec(map, "fscanf", ParamTypeKind.INT, null, true,
                List.of(p("stream", ParamTypeKind.POINTER), p("format", ParamTypeKind.POINTER)),
                "__isoc99_fscanf");
        putSpec(map, "sscanf", ParamTypeKind.INT, null, true,
                List.of(p("s", ParamTypeKind.POINTER), p("format", ParamTypeKind.POINTER)),
                "__isoc99_sscanf");

        // Startup & stack probes
        putSpec(map, "__libc_start_main", ParamTypeKind.INT, null, false,
                List.of(p("main", ParamTypeKind.POINTER), p("argc", ParamTypeKind.INT),
                        p("argv", ParamTypeKind.POINTER)));
        putSpec(map, "__chkstk", ParamTypeKind.VOID, null, false,
                List.of(),
                "___chkstk_ms", "_chkstk", "_alloca_probe");

        // Win32 memory / string / heap models (PE64 MS-x64 / PE32 stdcall)
        putSpec(map, "HeapAlloc", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("hHeap", ParamTypeKind.POINTER), p("dwFlags", ParamTypeKind.UINT),
                        p("dwBytes", ParamTypeKind.SIZE_T)));
        putSpec(map, "HeapReAlloc", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("hHeap", ParamTypeKind.POINTER), p("dwFlags", ParamTypeKind.UINT),
                        p("lpMem", ParamTypeKind.POINTER), p("dwBytes", ParamTypeKind.SIZE_T)));
        putSpec(map, "HeapFree", ParamTypeKind.INT, "__stdcall", false,
                List.of(p("hHeap", ParamTypeKind.POINTER), p("dwFlags", ParamTypeKind.UINT),
                        p("lpMem", ParamTypeKind.POINTER)));
        putSpec(map, "HeapSize", ParamTypeKind.SIZE_T, "__stdcall", false,
                List.of(p("hHeap", ParamTypeKind.POINTER), p("dwFlags", ParamTypeKind.UINT),
                        p("lpMem", ParamTypeKind.POINTER)));
        putSpec(map, "VirtualAlloc", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("lpAddress", ParamTypeKind.POINTER), p("dwSize", ParamTypeKind.SIZE_T),
                        p("flAllocationType", ParamTypeKind.UINT), p("flProtect", ParamTypeKind.UINT)));
        putSpec(map, "VirtualFree", ParamTypeKind.INT, "__stdcall", false,
                List.of(p("lpAddress", ParamTypeKind.POINTER), p("dwSize", ParamTypeKind.SIZE_T),
                        p("dwFreeType", ParamTypeKind.UINT)));
        putSpec(map, "GlobalAlloc", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("uFlags", ParamTypeKind.UINT), p("dwBytes", ParamTypeKind.SIZE_T)));
        putSpec(map, "GlobalFree", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("hMem", ParamTypeKind.POINTER)));
        putSpec(map, "LocalAlloc", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("uFlags", ParamTypeKind.UINT), p("uBytes", ParamTypeKind.SIZE_T)));
        putSpec(map, "LocalFree", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("hMem", ParamTypeKind.POINTER)));
        putSpec(map, "GetProcessHeap", ParamTypeKind.POINTER, "__stdcall", false, List.of());
        putSpec(map, "lstrcpyA", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("lpString1", ParamTypeKind.POINTER), p("lpString2", ParamTypeKind.POINTER)));
        putSpec(map, "lstrcpynA", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("lpString1", ParamTypeKind.POINTER), p("lpString2", ParamTypeKind.POINTER),
                        p("iMaxLength", ParamTypeKind.INT)));
        putSpec(map, "lstrlenA", ParamTypeKind.INT, "__stdcall", false,
                List.of(p("lpString", ParamTypeKind.POINTER)));
        putSpec(map, "lstrcatA", ParamTypeKind.POINTER, "__stdcall", false,
                List.of(p("lpString1", ParamTypeKind.POINTER), p("lpString2", ParamTypeKind.POINTER)));
        putSpec(map, "GetEnvironmentVariableA", ParamTypeKind.UINT, "__stdcall", false,
                List.of(p("lpName", ParamTypeKind.POINTER), p("lpBuffer", ParamTypeKind.POINTER),
                        p("nSize", ParamTypeKind.UINT)));
        putSpec(map, "CopyMemory", ParamTypeKind.VOID, "__stdcall", false,
                List.of(p("Destination", ParamTypeKind.POINTER), p("Source", ParamTypeKind.POINTER),
                        p("Length", ParamTypeKind.SIZE_T)),
                "RtlCopyMemory");
        putSpec(map, "ZeroMemory", ParamTypeKind.VOID, "__stdcall", false,
                List.of(p("Destination", ParamTypeKind.POINTER), p("Length", ParamTypeKind.SIZE_T)),
                "RtlZeroMemory");
        putSpec(map, "MoveMemory", ParamTypeKind.VOID, "__stdcall", false,
                List.of(p("Destination", ParamTypeKind.POINTER), p("Source", ParamTypeKind.POINTER),
                        p("Length", ParamTypeKind.SIZE_T)),
                "RtlMoveMemory");

        return Collections.unmodifiableMap(map);
    }
}
