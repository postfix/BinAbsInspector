package com.bai.env.funcs.externalfuncs;

import com.bai.contract.Identities;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.AccessExtent;
import com.bai.env.AccessExtent.LocalAccessKind;
import com.bai.env.Context;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.funcs.FunctionSignatureRegistry;
import com.bai.env.funcs.FunctionSignatureRegistry.ParamTypeKind;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.RegionBase;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.RunSession;
import com.bai.util.StringUtils;
import com.bai.util.Utils;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.javimmutable.collections.JImmutableMap.Entry;

/**
 * Abstract base class for external C/Win32 library function models providing pure
 * {@link #evaluate(PcodeOp, AbsEnv, AbsEnv, Context, Function, ReadOnlyRunContext)} semantics
 * and a legacy {@link #invoke(PcodeOp, AbsEnv, AbsEnv, Context, Function)} compatibility bridge.
 */
public abstract class ExternalFunctionBase {

    protected Set<String> symbols;

    protected ArrayList<ParameterDefinitionImpl> defaultParameters = new ArrayList<>();

    protected final List<ParamTypeKind> defaultParamKinds = new ArrayList<>();

    protected DataType returnType;

    protected ParamTypeKind returnTypeKind;

    private ModelMetadata metadata;

    protected ExternalFunctionBase(Set<String> symbols) {
        this.symbols = symbols == null ? Collections.emptySet() : Set.copyOf(symbols);
        String canonical = this.symbols.isEmpty()
                ? getClass().getSimpleName()
                : this.symbols.stream().sorted().findFirst().orElse(getClass().getSimpleName());
        this.metadata = ModelMetadata.builder(canonical)
                .aliases(this.symbols)
                .build();
    }

    /**
     * Evaluates this modeled call purely against {@code preEnv}, returning an immutable
     * {@link ModelTransferResult} without mutating {@code preEnv} or Ghidra's {@link Program}.
     *
     * @param pcode call P-code op
     * @param preEnv pre-call abstract environment (must not be mutated)
     * @param tmpEnv instruction-local unique environment
     * @param context calling analysis context
     * @param calleeFunc resolved callee function (may be a thunk or null for unknown calls)
     * @param runCtx read-only run context (may be null in legacy callers)
     * @return immutable transfer result
     */
    public abstract ModelTransferResult evaluate(
            PcodeOp pcode,
            AbsEnv preEnv,
            AbsEnv tmpEnv,
            Context context,
            Function calleeFunc,
            ReadOnlyRunContext runCtx);

    /**
     * Legacy in-place invocation entry point delegating to {@link #evaluate}.
     *
     * @param pcode the call P-code op
     * @param inOutEnv the in/out abstract environment updated in place
     * @param tmpEnv the unique-space temporary abstract environment
     * @param context the calling analysis context
     * @param calleeFunc the callee Ghidra function
     */
    public void invoke(
            PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, calleeFunc);
    }

    /**
     * Legacy helper that invokes {@link #evaluate} with a {@link ReadOnlyRunContext} derived from
     * {@link GlobalState} and writes the resulting state back onto {@code inOutEnv}.
     */
    protected final void invokeViaEvaluate(
            PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
        ReadOnlyRunContext legacyCtx = buildLegacyRunContext();
        ModelTransferResult result = evaluate(pcode, inOutEnv, tmpEnv, context, calleeFunc, legacyCtx);
        applyTransferResult(inOutEnv, result);
    }

    /**
     * Applies the resulting {@link AbsEnv} in {@code result} onto {@code targetEnv}.
     */
    public static void applyTransferResult(AbsEnv targetEnv, ModelTransferResult result) {
        Objects.requireNonNull(targetEnv, "targetEnv");
        Objects.requireNonNull(result, "result");
        AbsEnv outEnv = result.outEnv();
        List<ALoc> toRemove = new ArrayList<>();
        for (Entry<ALoc, KSet> existing : targetEnv.getEnvMap()) {
            if (outEnv.getEnvMap().find(existing.getKey()).isEmpty()) {
                toRemove.add(existing.getKey());
            }
        }
        for (ALoc key : toRemove) {
            targetEnv.remove(key);
        }
        for (Entry<ALoc, KSet> updated : outEnv.getEnvMap()) {
            targetEnv.set(updated.getKey(), updated.getValue(), true);
        }
        targetEnv.setClobberState(outEnv.getClobberState());
        targetEnv.setHeapStateMap(outEnv.getHeapStateMap());
        targetEnv.setFlagGuardMap(outEnv.getFlagGuardMap());
    }

    /**
     * Constructs a best-effort read-only context from {@link GlobalState} for legacy {@code invoke} callers.
     */
    protected static ReadOnlyRunContext buildLegacyRunContext() {
        if (GlobalState.arch == null) {
            return null;
        }
        RunSession session = GlobalState.runSession;
        GhidraAbiAdapter abi = session != null ? session.getAbiAdapter() : null;
        if (abi == null && GlobalState.currentProgram != null) {
            try {
                abi = GhidraAbiAdapter.createLegacy(GlobalState.currentProgram);
            } catch (RuntimeException ignored) {
                abi = null;
            }
        }
        int k = GlobalState.config != null ? GlobalState.config.getK() : 50;
        int callK = GlobalState.config != null ? GlobalState.config.getCallStringK() : 3;
        boolean z3 = session != null && session.isZ3Enabled();
        boolean imgBytes = session == null || session.isWritableGlobalsImageBytes();
        return new ReadOnlyRunContext(
                GlobalState.currentProgram,
                GlobalState.flatAPI,
                GlobalState.arch,
                abi,
                null,
                session,
                k,
                callK,
                z3,
                imgBytes);
    }

    /**
     * Returns immutable {@link ModelMetadata} for this model.
     */
    public ModelMetadata getMetadata() {
        return metadata;
    }

    /**
     * Replaces this model's {@link ModelMetadata} (typically called in subclass constructors).
     */
    protected void setMetadata(ModelMetadata metadata) {
        this.metadata = Objects.requireNonNull(metadata, "metadata");
    }

    /**
     * Returns {@code true} if strict run mode is active.
     */
    protected static boolean isStrictMode(ReadOnlyRunContext runCtx) {
        if (runCtx != null) {
            return runCtx.strictMode();
        }
        return GlobalState.runSession != null && GlobalState.runSession.isStrictMode();
    }

    /**
     * Returns target pointer byte width (4 or 8) from {@code runCtx} or {@link GlobalState}.
     */
    protected static int getPointerSize(ReadOnlyRunContext runCtx) {
        if (runCtx != null) {
            if (runCtx.abiAdapter() != null) {
                return runCtx.abiAdapter().getPointerBytes();
            }
            if (runCtx.architecture() != null) {
                return runCtx.architecture().getDefaultPointerSize();
            }
            if (runCtx.program() != null) {
                return runCtx.program().getDefaultPointerSize();
            }
        }
        if (GlobalState.arch != null) {
            return GlobalState.arch.getDefaultPointerSize();
        }
        if (GlobalState.currentProgram != null) {
            return GlobalState.currentProgram.getDefaultPointerSize();
        }
        return 4;
    }

    /**
     * Resolves {@link GhidraAbiAdapter} from {@code runCtx} or {@link GlobalState} without mutating {@link Program}.
     */
    protected static GhidraAbiAdapter resolveAbiAdapter(ReadOnlyRunContext runCtx, Function calleeFunc) {
        if (runCtx != null && runCtx.abiAdapter() != null) {
            return runCtx.abiAdapter();
        }
        if (GlobalState.runSession != null && GlobalState.runSession.getAbiAdapter() != null) {
            return GlobalState.runSession.getAbiAdapter();
        }
        Program program = runCtx != null && runCtx.program() != null
                ? runCtx.program()
                : (calleeFunc != null ? calleeFunc.getProgram() : GlobalState.currentProgram);
        if (program == null) {
            return null;
        }
        try {
            return GhidraAbiAdapter.createLegacy(program);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    /**
     * Applies configured default parameters and return type to {@code calleeFunc} in legacy mode
     * (never mutates {@link Program} when {@link GlobalState#runSession} is in strict mode).
     */
    public void defineDefaultSignature(Function calleeFunc) {
        if (calleeFunc == null) {
            return;
        }
        if (GlobalState.runSession != null && GlobalState.runSession.isStrictMode()) {
            return;
        }
        Program program = calleeFunc.getProgram() != null
                ? calleeFunc.getProgram()
                : GlobalState.currentProgram;
        if (program == null) {
            return;
        }
        if (calleeFunc.getParameters().length == defaultParameters.size()) {
            return;
        }
        final int tid = program.startTransaction("define signature");
        boolean commit = false;
        try {
            FunctionDefinitionDataType funcSignature = new FunctionDefinitionDataType(calleeFunc.getName());
            List<ParameterDefinitionImpl> resolvedParams = resolveDefaultParametersForProgram(program);
            funcSignature.setArguments(resolvedParams.toArray(new ParameterDefinition[0]));
            funcSignature.setReturnType(resolveReturnTypeForProgram(program));
            ApplyFunctionSignatureCmd cmd = new ApplyFunctionSignatureCmd(
                    calleeFunc.getEntryPoint(),
                    funcSignature,
                    SourceType.USER_DEFINED
            );
            cmd.applyTo(program, TaskMonitor.DUMMY);
            commit = true;
        } catch (Exception e) {
            Logging.warn("Fail to define signature for " + calleeFunc + ": " + e.getMessage());
        } finally {
            program.endTransaction(tid, commit);
        }
    }

    /**
     * Resolves pointer-width {@code defaultParameters} for {@code program} without mutating it.
     */
    protected List<ParameterDefinitionImpl> resolveDefaultParametersForProgram(Program program) {
        if (program == null || defaultParamKinds.size() != defaultParameters.size()) {
            return Collections.unmodifiableList(defaultParameters);
        }
        List<ParameterDefinitionImpl> resolved = new ArrayList<>(defaultParameters.size());
        for (int i = 0; i < defaultParameters.size(); i++) {
            ParameterDefinitionImpl base = defaultParameters.get(i);
            ParamTypeKind kind = defaultParamKinds.get(i);
            DataType dt = resolveKindDataType(kind, base.getDataType(), program);
            resolved.add(new ParameterDefinitionImpl(base.getName(), dt, base.getComment()));
        }
        return Collections.unmodifiableList(resolved);
    }

    /**
     * Resolves pointer-width return {@link DataType} for {@code program} without mutating it.
     */
    protected DataType resolveReturnTypeForProgram(Program program) {
        if (program == null || returnTypeKind == null) {
            return returnType;
        }
        return resolveKindDataType(returnTypeKind, returnType, program);
    }

    private static DataType resolveKindDataType(ParamTypeKind kind, DataType fallback, Program program) {
        if (kind == null || program == null) {
            return fallback;
        }
        DataTypeManager dtm = program.getDataTypeManager();
        int ptrSize = program.getDefaultPointerSize();
        return switch (kind) {
            case POINTER -> dtm != null ? dtm.getPointer(VoidDataType.dataType) : PointerDataType.dataType;
            case SIZE_T -> AbstractIntegerDataType.getUnsignedDataType(ptrSize, dtm);
            case SSIZE_T -> AbstractIntegerDataType.getSignedDataType(ptrSize, dtm);
            case INT -> AbstractIntegerDataType.getSignedDataType(4, dtm);
            case UINT -> AbstractIntegerDataType.getUnsignedDataType(4, dtm);
            case VOID -> VoidDataType.dataType;
        };
    }

    /**
     * Get default parameters (resolving pointer-width {@code size_t}/{@code ssize_t} when
     * {@link GlobalState#currentProgram} is bound).
     */
    public List<ParameterDefinitionImpl> getDefaultParameters() {
        if (GlobalState.currentProgram != null) {
            return resolveDefaultParametersForProgram(GlobalState.currentProgram);
        }
        return Collections.unmodifiableList(defaultParameters);
    }

    /**
     * Get parameter {@link ParamTypeKind} descriptors in positional order.
     */
    public List<ParamTypeKind> getDefaultParamKinds() {
        return Collections.unmodifiableList(defaultParamKinds);
    }

    /**
     * Get the configured return {@link DataType} (resolving pointer-width types when active).
     */
    public DataType getReturnType() {
        if (GlobalState.currentProgram != null) {
            return resolveReturnTypeForProgram(GlobalState.currentProgram);
        }
        return returnType;
    }

    /**
     * Get the configured return {@link ParamTypeKind}, or {@code null} if unset.
     */
    public ParamTypeKind getReturnTypeKind() {
        return returnTypeKind;
    }

    /**
     * Get a list of default parameter indexes whose type is a pointer (used for CWE-476 checks).
     *
     * @return a list of zero-based pointer parameter indexes
     */
    public List<Integer> getPointerParameterIndexes() {
        List<Integer> res = new ArrayList<>();
        for (int i = 0; i < defaultParameters.size(); i++) {
            ParamTypeKind kind = i < defaultParamKinds.size() ? defaultParamKinds.get(i) : null;
            if (kind == ParamTypeKind.POINTER || isPointerDataType(defaultParameters.get(i).getDataType())) {
                res.add(i);
            }
        }
        return Collections.unmodifiableList(res);
    }

    protected static boolean isPointerDataType(DataType dt) {
        return dt instanceof Pointer || PointerDataType.dataType.equals(dt);
    }

    protected static boolean isIntegerDataType(DataType dt) {
        return dt instanceof AbstractIntegerDataType;
    }

    /**
     * Add a default parameter for the function model.
     */
    protected void addDefaultParam(String name, DataType type) {
        ParamTypeKind kind = inferKind(type);
        addDefaultParam(name, type, kind);
    }

    protected void addDefaultParam(String name, DataType type, ParamTypeKind kind) {
        ParameterDefinitionImpl param = new ParameterDefinitionImpl(name, type, name);
        defaultParameters.add(param);
        defaultParamKinds.add(kind);
    }

    protected void addDefaultPointerParam(String name) {
        addDefaultParam(name, PointerDataType.dataType, ParamTypeKind.POINTER);
    }

    protected void addDefaultSizeTParam(String name) {
        addDefaultParam(name, ghidra.program.model.data.UnsignedLongDataType.dataType, ParamTypeKind.SIZE_T);
    }

    protected void addDefaultSignedSizeTParam(String name) {
        addDefaultParam(name, ghidra.program.model.data.LongDataType.dataType, ParamTypeKind.SSIZE_T);
    }

    protected void addDefaultIntParam(String name) {
        addDefaultParam(name, ghidra.program.model.data.IntegerDataType.dataType, ParamTypeKind.INT);
    }

    protected void addDefaultUIntParam(String name) {
        addDefaultParam(name, ghidra.program.model.data.UnsignedIntegerDataType.dataType, ParamTypeKind.UINT);
    }

    /**
     * Set the return type for the function model.
     */
    protected void setReturnType(DataType returnType) {
        this.returnType = returnType;
        this.returnTypeKind = inferKind(returnType);
    }

    protected void setReturnType(DataType returnType, ParamTypeKind kind) {
        this.returnType = returnType;
        this.returnTypeKind = kind;
    }

    protected void setReturnPointer() {
        setReturnType(PointerDataType.dataType, ParamTypeKind.POINTER);
    }

    protected void setReturnSizeT() {
        setReturnType(ghidra.program.model.data.UnsignedLongDataType.dataType, ParamTypeKind.SIZE_T);
    }

    protected void setReturnSignedSizeT() {
        setReturnType(ghidra.program.model.data.LongDataType.dataType, ParamTypeKind.SSIZE_T);
    }

    protected void setReturnInt() {
        setReturnType(ghidra.program.model.data.IntegerDataType.dataType, ParamTypeKind.INT);
    }

    protected void setReturnUInt() {
        setReturnType(ghidra.program.model.data.UnsignedIntegerDataType.dataType, ParamTypeKind.UINT);
    }

    protected void setReturnVoid() {
        setReturnType(VoidDataType.dataType, ParamTypeKind.VOID);
    }

    private static ParamTypeKind inferKind(DataType dt) {
        if (dt == null) {
            return null;
        }
        if (dt instanceof VoidDataType) {
            return ParamTypeKind.VOID;
        }
        if (isPointerDataType(dt)) {
            return ParamTypeKind.POINTER;
        }
        if (dt instanceof AbstractIntegerDataType intDt) {
            return intDt.isSigned() ? ParamTypeKind.INT : ParamTypeKind.UINT;
        }
        return ParamTypeKind.INT;
    }

    /**
     * Get symbols of the function model.
     */
    public Set<String> getSymbols() {
        return symbols;
    }

    /**
     * Get ALocs of the function parameter (legacy overload).
     */
    public static List<ALoc> getParamALocs(Function function, int paramIdx, AbsEnv absEnv) {
        return getParamALocs(function, paramIdx, absEnv, null);
    }

    /**
     * Get ALocs of the function parameter using thunk unwrapping and {@link GhidraAbiAdapter} fallback.
     */
    public static List<ALoc> getParamALocs(
            Function function, int paramIdx, AbsEnv absEnv, ReadOnlyRunContext runCtx) {
        List<ALoc> res = new ArrayList<>();
        if (function == null || absEnv == null || paramIdx < 0) {
            return res;
        }
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(function);
        Parameter parameter = function.getParameter(paramIdx);
        if (parameter == null && unwrapped != null && unwrapped != function) {
            parameter = unwrapped.getParameter(paramIdx);
        }
        Varnode varnode = parameter != null ? parameter.getLastStorageVarnode() : null;
        if (varnode == null) {
            GhidraAbiAdapter abi = resolveAbiAdapter(runCtx, unwrapped != null ? unwrapped : function);
            if (abi != null) {
                VariableStorage storage = abi.getParameterStorage(
                        unwrapped != null ? unwrapped : function, paramIdx, CallStage.AT_CALL_OP);
                if (storage != null && !storage.isUnassignedStorage() && !storage.isBadStorage()) {
                    varnode = storage.getLastVarnode();
                }
            }
        }
        if (varnode == null) {
            return res;
        }
        if (varnode.getAddress().isStackAddress()) {
            return resolveStackALocs(varnode, absEnv);
        }
        ALoc regOrMemALoc = ALoc.getALoc(varnode);
        if (regOrMemALoc != null) {
            res.add(regOrMemALoc);
        }
        return res;
    }

    /**
     * Resolves parameter {@link ALoc}s using this model's configured {@link ParamTypeKind} and
     * calling-convention metadata when Ghidra lacks explicit parameter storage on the callee.
     */
    protected List<ALoc> getModelParamALocs(
            Function function, int paramIdx, AbsEnv absEnv, ReadOnlyRunContext runCtx) {
        List<ALoc> res = new ArrayList<>();
        if (function == null || absEnv == null || paramIdx < 0) {
            return res;
        }
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(function);
        Parameter parameter = function.getParameter(paramIdx);
        if (parameter == null && unwrapped != null && unwrapped != function) {
            parameter = unwrapped.getParameter(paramIdx);
        }
        Varnode varnode = parameter != null ? parameter.getLastStorageVarnode() : null;
        if (varnode == null) {
            Function target = unwrapped != null ? unwrapped : function;
            GhidraAbiAdapter abi = resolveAbiAdapter(runCtx, target);
            if (abi != null) {
                PrototypeModel proto = abi.resolveCallingConvention(
                        function, getMetadata().effectiveCallingConvention(abi)).prototypeModel();
                DataType dt = resolveDefaultParamDataType(paramIdx, abi.getProgram());
                if (dt == null) {
                    dt = abi.getSizeTDataType();
                }
                VariableStorage storage = abi.getParameterStorage(
                        proto, paramIdx, dt, CallStage.AT_CALL_OP);
                if (storage != null && !storage.isUnassignedStorage() && !storage.isBadStorage()) {
                    varnode = storage.getLastVarnode();
                }
            }
        }
        if (varnode == null) {
            return res;
        }
        if (varnode.getAddress().isStackAddress()) {
            return resolveStackALocs(varnode, absEnv);
        }
        ALoc regOrMemALoc = ALoc.getALoc(varnode);
        if (regOrMemALoc != null) {
            res.add(regOrMemALoc);
        }
        return res;
    }

    private DataType resolveDefaultParamDataType(int paramIdx, Program program) {
        if (paramIdx < 0 || paramIdx >= defaultParameters.size()) {
            return null;
        }
        ParamTypeKind kind = paramIdx < defaultParamKinds.size() ? defaultParamKinds.get(paramIdx) : null;
        return resolveKindDataType(kind, defaultParameters.get(paramIdx).getDataType(), program);
    }

    /**
     * Resolves stack-relative {@link ALoc}s for a stack {@link Varnode} without calling deprecated APIs.
     */
    protected static List<ALoc> resolveStackALocs(Varnode varnode, AbsEnv absEnv) {
        List<ALoc> res = new ArrayList<>();
        if (varnode == null || absEnv == null) {
            return res;
        }
        ALoc spALoc = ALoc.getSPALoc();
        KSet spKSet = absEnv.get(spALoc);
        if (!spKSet.isNormal()) {
            return res;
        }
        for (AbsVal spAbsVal : spKSet) {
            if (spAbsVal.isBigVal()) {
                continue;
            }
            res.add(ALoc.getALoc(
                    spAbsVal.getRegion(),
                    spAbsVal.getValue() + varnode.getOffset(),
                    varnode.getSize()));
        }
        return res;
    }

    /**
     * Get KSet of corresponding parameter (legacy overload).
     */
    public static KSet getParamKSet(Function function, int paramIdx, AbsEnv absEnv) {
        return getParamKSet(function, paramIdx, absEnv, null);
    }

    /**
     * Get KSet of corresponding parameter.
     */
    public static KSet getParamKSet(
            Function function, int paramIdx, AbsEnv absEnv, ReadOnlyRunContext runCtx) {
        KSet res = null;
        for (ALoc aLoc : getParamALocs(function, paramIdx, absEnv, runCtx)) {
            KSet tmp = absEnv.get(aLoc);
            if (res == null) {
                res = tmp;
            } else {
                KSet union = res.join(tmp);
                res = (union == null) ? res : union;
            }
        }
        return res == null ? KSet.getBot(getPointerSize(runCtx) * 8) : res;
    }

    /**
     * Get ALocs of a VarArg parameter (legacy overload).
     */
    public static List<ALoc> getVarArgsParamALoc(
            Function function, FunctionDefinition signature, int paramIdx, AbsEnv absEnv) {
        return getVarArgsParamALoc(function, signature, paramIdx, absEnv, null);
    }

    /**
     * Get ALocs of a VarArg parameter without mutating {@link Program}.
     */
    public static List<ALoc> getVarArgsParamALoc(
            Function function,
            FunctionDefinition signature,
            int paramIdx,
            AbsEnv absEnv,
            ReadOnlyRunContext runCtx) {
        List<ALoc> res = new ArrayList<>();
        if (function == null || signature == null || absEnv == null || paramIdx < 0) {
            return res;
        }
        if (paramIdx >= signature.getArguments().length) {
            Logging.error("Fail to get ALoc for " + function + " at " + Utils.getOrdinal(paramIdx) + " argument.");
            return res;
        }
        ParameterDefinition parameterDefinition = signature.getArguments()[paramIdx];
        GhidraAbiAdapter abi = resolveAbiAdapter(runCtx, function);
        VariableStorage variableStorage = null;
        if (abi != null) {
            PrototypeModel model = abi.resolveCallingConvention(function).prototypeModel();
            variableStorage = abi.getParameterStorage(
                    model, paramIdx, parameterDefinition.getDataType(), CallStage.AT_CALL_OP);
        } else if (GlobalState.currentProgram != null) {
            PrototypeModel callingConvention = function.getCallingConvention();
            if (callingConvention == null) {
                callingConvention = GlobalState.currentProgram.getFunctionManager().getDefaultCallingConvention();
            }
            variableStorage = callingConvention.getArgLocation(
                    paramIdx, null, parameterDefinition.getDataType(), GlobalState.currentProgram);
        }
        if (variableStorage == null || variableStorage.isUnassignedStorage() || variableStorage.isBadStorage()) {
            return res;
        }
        Varnode varnode = variableStorage.getLastVarnode();
        if (varnode == null) {
            return res;
        }
        if (varnode.getAddress().isStackAddress()) {
            return resolveStackALocs(varnode, absEnv);
        }
        ALoc aLoc = ALoc.getALoc(varnode);
        if (aLoc != null) {
            res.add(aLoc);
        }
        return res;
    }

    /**
     * Get KSet of a VarArg parameter.
     */
    public static KSet getVarArgsParamKSet(
            Function function, FunctionDefinition signature, int paramIdx, AbsEnv absEnv) {
        KSet res = null;
        for (ALoc aLoc : getVarArgsParamALoc(function, signature, paramIdx, absEnv)) {
            KSet tmp = absEnv.get(aLoc);
            if (res == null) {
                res = tmp;
            } else {
                KSet union = res.join(tmp);
                res = (union == null) ? res : union;
            }
        }
        return res == null ? KSet.getBot(getPointerSize(null) * 8) : res;
    }

    /**
     * Get ALoc of a function return register (legacy overload).
     */
    public static ALoc getReturnALoc(Function function, boolean useDefaultPointerSize) {
        return getReturnALoc(function, useDefaultPointerSize, null);
    }

    /**
     * Get ALoc of a function return register with {@link Optional#ofNullable}, thunk unwrapping,
     * and {@link GhidraAbiAdapter} fallback when Ghidra omits return parameter storage.
     */
    public static ALoc getReturnALoc(
            Function function, boolean useDefaultPointerSize, ReadOnlyRunContext runCtx) {
        int pointerSize = getPointerSize(runCtx);
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(function);
        Parameter returnParam = function != null ? function.getReturn() : null;
        if (returnParam == null && unwrapped != null && unwrapped != function) {
            returnParam = unwrapped.getReturn();
        }
        Optional<Parameter> parameterOptional = Optional.ofNullable(returnParam);
        ALoc aLoc = null;
        if (useDefaultPointerSize) {
            aLoc = parameterOptional.map(Parameter::getRegister)
                    .map(Register::getOffset)
                    .map(offset -> ALoc.getALoc(Reg.getInstance(), offset, pointerSize))
                    .orElse(null);
            if (aLoc == null) {
                aLoc = parameterOptional.map(Parameter::getFirstStorageVarnode)
                        .filter(Varnode::isRegister)
                        .map(vn -> ALoc.getALoc(Reg.getInstance(), vn.getOffset(), pointerSize))
                        .orElse(null);
            }
        } else {
            aLoc = parameterOptional.map(Parameter::getFirstStorageVarnode)
                    .map(ALoc::getALoc)
                    .orElse(null);
        }
        if (aLoc == null) {
            GhidraAbiAdapter abi = resolveAbiAdapter(runCtx, unwrapped != null ? unwrapped : function);
            if (abi != null) {
                VariableStorage retStorage = unwrapped != null
                        ? abi.getReturnStorage(unwrapped)
                        : abi.getReturnStorage((PrototypeModel) null, abi.getSizeTDataType());
                if (retStorage != null && !retStorage.isVoidStorage()
                        && !retStorage.isUnassignedStorage() && !retStorage.isBadStorage()) {
                    Varnode retVn = retStorage.getFirstVarnode();
                    if (retVn != null) {
                        aLoc = useDefaultPointerSize && retVn.isRegister()
                                ? ALoc.getALoc(Reg.getInstance(), retVn.getOffset(), pointerSize)
                                : ALoc.getALoc(retVn);
                    }
                }
            }
        }
        if (aLoc == null) {
            Logging.error("Failed to get ALoc for return of " + function);
        }
        return aLoc;
    }

    /**
     * Resolves the return {@link ALoc} for this modeled function, falling back to {@link GhidraAbiAdapter}
     * using this model's configured return {@link DataType} when Ghidra leaves an unprototyped external
     * function with {@code VOID_STORAGE}.
     */
    protected ALoc getModelReturnALoc(
            Function function, boolean useDefaultPointerSize, ReadOnlyRunContext runCtx) {
        if (returnTypeKind == ParamTypeKind.VOID) {
            return null;
        }
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(function);
        Function target = unwrapped != null ? unwrapped : function;
        if (target != null && !SourceType.DEFAULT.equals(target.getSignatureSource())) {
            Parameter retParam = target.getReturn();
            if (retParam != null && retParam.getVariableStorage() != null
                    && !retParam.getVariableStorage().isVoidStorage()
                    && !retParam.getVariableStorage().isUnassignedStorage()
                    && !retParam.getVariableStorage().isBadStorage()) {
                return getReturnALoc(function, useDefaultPointerSize, runCtx);
            }
        }
        GhidraAbiAdapter abi = resolveAbiAdapter(runCtx, target);
        if (abi != null) {
            PrototypeModel proto = abi.resolveCallingConvention(
                    function, getMetadata().effectiveCallingConvention(abi)).prototypeModel();
            DataType dt = resolveReturnTypeForProgram(abi.getProgram());
            if (dt == null || dt instanceof VoidDataType) {
                dt = abi.getSizeTDataType();
            }
            VariableStorage retStorage = abi.getReturnStorage(proto, dt);
            if (retStorage != null && !retStorage.isVoidStorage()
                    && !retStorage.isUnassignedStorage() && !retStorage.isBadStorage()) {
                Varnode retVn = retStorage.getFirstVarnode();
                if (retVn != null) {
                    int pointerSize = getPointerSize(runCtx);
                    return useDefaultPointerSize && retVn.isRegister()
                            ? ALoc.getALoc(Reg.getInstance(), retVn.getOffset(), pointerSize)
                            : ALoc.getALoc(retVn);
                }
            }
        }
        return getReturnALoc(function, useDefaultPointerSize, runCtx);
    }

    /**
     * Records an {@link AccessExtent} for {@code ptr} with {@code widthBytes} into {@code builder}.
     */
    protected void recordPointerAccessExtent(
            ModelTransferResult.Builder builder,
            AbsEnv env,
            AbsVal ptr,
            int widthBytes,
            boolean isWrite,
            boolean multiTarget) {
        if (builder == null || env == null || ptr == null || ptr.isBigVal()) {
            return;
        }
        int safeWidth = Math.max(1, widthBytes);
        RegionBase region = ptr.getRegion();
        long offset = ptr.getValue();
        AccessExtent extent;
        if (region instanceof Local local) {
            LocalAccessKind kind = getMetadata().isModeledBufferApi()
                    ? LocalAccessKind.MODELED_BUFFER_API
                    : (multiTarget ? LocalAccessKind.INDEXED_OR_MULTI_LOCAL : LocalAccessKind.FIXED_SCALAR_SLOT);
            extent = AccessExtent.forLocal(local, offset, safeWidth, kind);
        } else if (region instanceof Heap heap) {
            HeapDescriptor desc = env.getHeapStateMap().get(heap);
            extent = AccessExtent.forHeap(heap, offset, safeWidth, desc);
        } else {
            extent = AccessExtent.forRegion(region, offset, safeWidth);
        }
        if (isWrite) {
            builder.addWriteExtent(extent);
        } else {
            builder.addReadExtent(extent);
        }
    }

    /**
     * Records {@link AccessExtent} entries for all concrete pointer targets in {@code ptrKSet}.
     */
    protected void recordPointerKSetAccessExtents(
            ModelTransferResult.Builder builder,
            AbsEnv env,
            KSet ptrKSet,
            int widthBytes,
            boolean isWrite) {
        if (builder == null || ptrKSet == null || !ptrKSet.isNormal()) {
            return;
        }
        boolean multi = !ptrKSet.isSingleton();
        for (AbsVal ptr : ptrKSet) {
            recordPointerAccessExtent(builder, env, ptr, widthBytes, isWrite, multi);
        }
    }

    /**
     * Builds a canonical {@link Identities.LocationId} from a call {@link PcodeOp}, or {@code null}.
     */
    protected static Identities.LocationId resolveLocationId(PcodeOp pcode) {
        if (pcode == null || pcode.getSeqnum() == null || pcode.getSeqnum().getTarget() == null) {
            return null;
        }
        Address addr = pcode.getSeqnum().getTarget();
        if (addr.getAddressSpace() == null) {
            return null;
        }
        String space = addr.getAddressSpace().getName();
        if (space == null || space.isBlank()) {
            return null;
        }
        String offsetHex = "0x" + Long.toHexString(addr.getOffset());
        int time = pcode.getSeqnum().getTime();
        if (time >= 0) {
            return new Identities.NativeOpId(space, offsetHex, time);
        }
        return new Identities.NativeInstrId(space, offsetHex);
    }

    /**
     * Builds a canonical {@link Identities.ScopeId} from {@code context}.
     */
    protected static Identities.ScopeId resolveScopeId(Context context) {
        if (context == null || context.getFunction() == null) {
            return Identities.ScopeId.run();
        }
        Address entry = context.getFunction().getEntryPoint();
        if (entry == null || entry.getAddressSpace() == null) {
            return Identities.ScopeId.run();
        }
        String space = entry.getAddressSpace().getName();
        if (space == null || space.isBlank()) {
            return Identities.ScopeId.run();
        }
        Identities.FunctionId fnId = new Identities.FunctionId(
                space, "0x" + Long.toHexString(entry.getOffset()));
        long[] cs = context.getCallString();
        List<String> hexList = new ArrayList<>();
        if (cs != null) {
            for (long addr : cs) {
                if (addr != 0L) {
                    hexList.add("0x" + Long.toHexString(addr));
                }
            }
        }
        return Identities.ScopeId.context(new Identities.ContextId(fnId, hexList));
    }

    /**
     * Resolves an integer byte-size argument from {@code sizeKSet}, returning {@code -1L} if uncertain.
     */
    protected static long resolveMaxConcreteSize(KSet sizeKSet, long cap) {
        if (sizeKSet == null || !sizeKSet.isNormal()) {
            return -1L;
        }
        long max = -1L;
        for (AbsVal absVal : sizeKSet) {
            if (!absVal.getRegion().isGlobal() || absVal.isBigVal()) {
                continue;
            }
            long val = absVal.getValue();
            if (val < 0L) {
                continue;
            }
            long clamped = cap > 0L ? Math.min(val, cap) : val;
            if (clamped > max) {
                max = clamped;
            }
        }
        return max;
    }

    /**
     * Resolves parameter {@link ALoc}s and records them as read in {@code builder}.
     */
    protected KSet readParam(
            Function calleeFunc,
            int paramIdx,
            AbsEnv env,
            ReadOnlyRunContext runCtx,
            ModelTransferResult.Builder builder) {
        return readParamFromALocs(getModelParamALocs(calleeFunc, paramIdx, env, runCtx), env, runCtx, builder);
    }

    private static KSet readParamFromALocs(
            List<ALoc> aLocs,
            AbsEnv env,
            ReadOnlyRunContext runCtx,
            ModelTransferResult.Builder builder) {
        KSet res = null;
        for (ALoc aLoc : aLocs) {
            if (builder != null) {
                builder.addReadALoc(aLoc);
            }
            KSet tmp = env.get(aLoc);
            if (res == null) {
                res = tmp;
            } else {
                KSet union = res.join(tmp);
                res = (union == null) ? res : union;
            }
        }
        return res == null ? KSet.getBot(getPointerSize(runCtx) * 8) : res;
    }

    /**
     * Writes {@code value} to {@code targetALoc} in {@code outEnv} and records it in {@code builder}.
     */
    protected static void writeALoc(
            AbsEnv outEnv,
            ALoc targetALoc,
            KSet value,
            boolean isStrong,
            ModelTransferResult.Builder builder) {
        if (outEnv == null || targetALoc == null || value == null || value.isBot()) {
            return;
        }
        outEnv.set(targetALoc, value, isStrong);
        if (builder != null) {
            builder.addWrittenALoc(targetALoc);
        }
    }

    /**
     * One raw copied slice relative to the source pointer.
     */
    protected record CopiedSegment(int offset, int len, KSet value) {}

    /**
     * Snapshot of copied raw memory bytes/segments before mutating destination memory.
     */
    protected record RawSnapshot(
            List<CopiedSegment> segments,
            ProvenanceSet provenance,
            long taints,
            boolean allConcrete) {}

    /**
     * Bounded snapshot of a NUL-terminated string in memory.
     */
    protected record StringSnapshot(
            List<KSet> bytesWithoutNul,
            boolean nullFound,
            int bytesWithNul,
            ProvenanceSet provenance,
            long taints,
            boolean allConcrete) {}

    protected static boolean isLittleEndian(ReadOnlyRunContext runCtx) {
        if (runCtx != null && runCtx.architecture() != null) {
            return runCtx.architecture().isLittleEndian();
        }
        return GlobalState.arch == null || GlobalState.arch.isLittleEndian();
    }

    protected static Collection<MemoryBlock> getMemoryBlocks(ReadOnlyRunContext runCtx) {
        if (runCtx != null && runCtx.program() != null && runCtx.program().getMemory() != null) {
            return List.of(runCtx.program().getMemory().getBlocks());
        }
        if (GlobalState.currentProgram != null && GlobalState.currentProgram.getMemory() != null) {
            return List.of(GlobalState.currentProgram.getMemory().getBlocks());
        }
        return Collections.emptyList();
    }

    private static boolean containsNonGlobalTarget(KSet kSet) {
        for (AbsVal val : kSet) {
            if (!val.isBigVal() && !val.getRegion().isGlobal()) {
                return true;
            }
        }
        return false;
    }

    protected static KSet readMemoryByte(
            AbsEnv env, RegionBase region, long offset, ReadOnlyRunContext runCtx) {
        ALoc byteLoc = ALoc.getALoc(region, offset, 1);
        KSet kSet = env.get(byteLoc);
        if (region.isGlobal() && env.getOverlapEntry(byteLoc) == null
                && !kSet.isNormal() && runCtx != null && runCtx.flatApi() != null) {
            FlatProgramAPI api = runCtx.flatApi();
            Address addr = api.toAddr(offset);
            MemoryBlock block = addr != null && runCtx.program() != null && runCtx.program().getMemory() != null
                    ? runCtx.program().getMemory().getBlock(addr)
                    : null;
            if (block != null && block.isRead() && block.isInitialized()
                    && (!block.isWrite() || runCtx.writableGlobalsImageBytes())) {
                try {
                    int b = api.getByte(addr) & 0xFF;
                    return new KSet(8).insert(AbsVal.of(b));
                } catch (Exception ignored) {
                    // Fall through to KSet resolved by AbsEnv.
                }
            }
        }
        return kSet;
    }

    /**
     * Snapshots {@code count} raw bytes from {@code srcPtr} before any destination write.
     */
    protected static RawSnapshot snapshotRawMemory(
            AbsEnv env,
            AbsVal srcPtr,
            int count,
            ReadOnlyRunContext runCtx,
            ModelTransferResult.Builder builder) {
        if (env == null || srcPtr == null || srcPtr.isBigVal() || count <= 0) {
            return new RawSnapshot(List.of(), ProvenanceSet.empty(), 0L, true);
        }
        int safeCount = Math.min(count, StringUtils.MAX_LEN);
        List<CopiedSegment> segments = new ArrayList<>();
        ProvenanceSet prov = ProvenanceSet.empty();
        long taints = 0L;
        boolean allConcrete = true;
        int i = 0;
        while (i < safeCount) {
            long curAddr = srcPtr.getValue() + i;
            ALoc probeLoc = ALoc.getALoc(srcPtr.getRegion(), curAddr, 1);
            Entry<ALoc, KSet> overlap = env.getOverlapEntry(probeLoc);
            if (overlap != null) {
                ALoc entryLoc = overlap.getKey();
                KSet entryVal = overlap.getValue();
                if (builder != null) {
                    builder.addReadALoc(entryLoc);
                }
                if (entryLoc.getBegin() == curAddr
                        && entryLoc.getLen() > 1
                        && i + entryLoc.getLen() <= safeCount
                        && entryVal.isNormal()
                        && containsNonGlobalTarget(entryVal)) {
                    segments.add(new CopiedSegment(i, entryLoc.getLen(), entryVal));
                    prov = prov.union(entryVal.getProvenance());
                    taints |= entryVal.getTaints();
                    i += entryLoc.getLen();
                    continue;
                }
            }
            KSet byteKSet = readMemoryByte(env, srcPtr.getRegion(), curAddr, runCtx);
            prov = prov.union(byteKSet.getProvenance());
            taints |= byteKSet.getTaints();
            if (!byteKSet.isNormal() || !byteKSet.isSingleton()) {
                allConcrete = false;
            }
            segments.add(new CopiedSegment(i, 1, byteKSet));
            i++;
        }
        return new RawSnapshot(segments, prov, taints, allConcrete);
    }

    /**
     * Writes a previously captured {@link RawSnapshot} to {@code dstPtr}, packing contiguous
     * concrete bytes and preserving embedded NULs and uncertain spans.
     */
    protected static void writeCopiedSegments(
            AbsEnv outEnv,
            AbsVal dstPtr,
            RawSnapshot snapshot,
            boolean weak,
            ProvenanceSet extraProv,
            long extraTaints,
            ReadOnlyRunContext runCtx,
            ModelTransferResult.Builder builder) {
        if (outEnv == null || dstPtr == null || dstPtr.isBigVal() || snapshot == null) {
            return;
        }
        List<CopiedSegment> segs = snapshot.segments();
        boolean le = isLittleEndian(runCtx);
        ProvenanceSet tailProv = extraProv != null ? extraProv : ProvenanceSet.empty();
        int idx = 0;
        while (idx < segs.size()) {
            CopiedSegment cur = segs.get(idx);
            if (cur.len() > 1) {
                KSet preserved = cur.value().addProvenance(tailProv);
                if (extraTaints != 0L) {
                    preserved = preserved.setTaints(preserved.getTaints() | extraTaints);
                }
                writeALoc(outEnv, ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue() + cur.offset(), cur.len()),
                        preserved, !weak, builder);
                idx++;
                continue;
            }
            if (isConcreteSingleByte(cur.value())) {
                int runStartOff = cur.offset();
                List<Integer> byteVals = new ArrayList<>(8);
                ProvenanceSet runProv = tailProv;
                long runTaints = extraTaints;
                while (idx < segs.size() && byteVals.size() < 8) {
                    CopiedSegment next = segs.get(idx);
                    if (next.len() != 1 || !isConcreteSingleByte(next.value())
                            || next.offset() != runStartOff + byteVals.size()) {
                        break;
                    }
                    int bVal = (int) (next.value().iterator().next().getValue() & 0xFFL);
                    byteVals.add(bVal);
                    runProv = runProv.union(next.value().getProvenance());
                    runTaints |= next.value().getTaints();
                    idx++;
                }
                KSet packed = packConcreteBytes(byteVals, le, runProv, runTaints);
                writeALoc(outEnv,
                        ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue() + runStartOff, byteVals.size()),
                        packed, !weak, builder);
                continue;
            }
            // Coalesce contiguous uncertain bytes into TOP spans up to 8 bytes.
            int runStartOff = cur.offset();
            int uncertainLen = 0;
            ProvenanceSet runProv = tailProv;
            long runTaints = extraTaints;
            while (idx < segs.size() && uncertainLen < 8) {
                CopiedSegment next = segs.get(idx);
                if (next.len() != 1 || isConcreteSingleByte(next.value())
                        || next.offset() != runStartOff + uncertainLen) {
                    break;
                }
                runProv = runProv.union(next.value().getProvenance());
                runTaints |= next.value().getTaints();
                uncertainLen++;
                idx++;
            }
            KSet topSpan = KSet.getTop(runProv);
            if (runTaints != 0L) {
                topSpan = topSpan.setTaints(runTaints).addProvenance(runProv);
            }
            writeALoc(outEnv,
                    ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue() + runStartOff, uncertainLen),
                    topSpan, !weak, builder);
        }
    }

    private static boolean isConcreteSingleByte(KSet kSet) {
        if (kSet == null || !kSet.isNormal() || !kSet.isSingleton()) {
            return false;
        }
        AbsVal v = kSet.iterator().next();
        return v.getRegion().isGlobal() && !v.isBigVal();
    }

    private static KSet packConcreteBytes(
            List<Integer> byteVals, boolean littleEndian, ProvenanceSet prov, long taints) {
        int len = byteVals.size();
        byte[] raw = new byte[len];
        if (littleEndian) {
            for (int i = 0; i < len; i++) {
                raw[len - 1 - i] = (byte) (byteVals.get(i) & 0xFF);
            }
        } else {
            for (int i = 0; i < len; i++) {
                raw[i] = (byte) (byteVals.get(i) & 0xFF);
            }
        }
        AbsVal val = len > 8
                ? new AbsVal(new BigInteger(1, raw))
                : AbsVal.of(new BigInteger(1, raw).longValue());
        KSet res = new KSet(len * 8).insert(val).withProvenance(prov);
        return taints != 0L ? res.setTaints(taints) : res;
    }

    /**
     * Fills {@code count} bytes at {@code dstPtr} with constant byte {@code byteVal}.
     */
    protected static void fillConstantBytes(
            AbsEnv outEnv,
            AbsVal dstPtr,
            int byteVal,
            int count,
            boolean weak,
            ProvenanceSet prov,
            long taints,
            ModelTransferResult.Builder builder) {
        if (outEnv == null || dstPtr == null || dstPtr.isBigVal() || count <= 0) {
            return;
        }
        int safeCount = Math.min(count, StringUtils.MAX_LEN);
        int b = byteVal & 0xFF;
        ProvenanceSet safeProv = prov != null ? prov : ProvenanceSet.empty();
        int offset = 0;
        while (offset < safeCount) {
            int chunk = Math.min(8, safeCount - offset);
            long wordVal = 0L;
            for (int j = 0; j < chunk; j++) {
                wordVal = (wordVal << 8) | b;
            }
            KSet chunkKSet = new KSet(chunk * 8).insert(AbsVal.of(wordVal)).withProvenance(safeProv);
            if (taints != 0L) {
                chunkKSet = chunkKSet.setTaints(taints);
            }
            writeALoc(outEnv, ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue() + offset, chunk),
                    chunkKSet, !weak, builder);
            offset += chunk;
        }
    }

    /**
     * Conservatively clobbers writable memory upon an uncertain pointer or unbounded write size.
     */
    protected void clobberUncertainWrite(
            AbsEnv outEnv,
            KSet dstPtrKSet,
            ProvenanceSet prov,
            Context context,
            ReadOnlyRunContext runCtx,
            ModelTransferResult.Builder builder) {
        if (outEnv == null) {
            return;
        }
        ProvenanceSet safeProv = prov != null ? prov : ProvenanceSet.empty();
        KSet clobberTop = KSet.getTop(safeProv);
        outEnv.clobberWritable(clobberTop, context, getMemoryBlocks(runCtx));
        if (dstPtrKSet != null && dstPtrKSet.isNormal()) {
            for (AbsVal dstPtr : dstPtrKSet) {
                if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                    continue;
                }
                ALoc startLoc = ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue(), 1);
                if (!outEnv.get(startLoc).isTop()) {
                    writeALoc(outEnv, startLoc, clobberTop, false, builder);
                }
                if (builder != null) {
                    recordPointerAccessExtent(builder, outEnv, dstPtr, 1, true, !dstPtrKSet.isSingleton());
                }
            }
        }
        if (builder != null) {
            builder.clobberedWritable(true);
        }
    }

    /**
     * Snapshots up to {@code maxBytes} of a NUL-terminated C string from {@code srcPtr}.
     */
    protected static StringSnapshot snapshotNullTerminated(
            AbsEnv env,
            AbsVal srcPtr,
            int maxBytes,
            ReadOnlyRunContext runCtx,
            ModelTransferResult.Builder builder) {
        if (env == null || srcPtr == null || srcPtr.isBigVal() || maxBytes <= 0) {
            return new StringSnapshot(List.of(), false, 0, ProvenanceSet.empty(), 0L, false);
        }
        int limit = Math.min(maxBytes, StringUtils.MAX_LEN);
        List<KSet> bytes = new ArrayList<>();
        ProvenanceSet prov = ProvenanceSet.empty();
        long taints = 0L;
        boolean allConcrete = true;
        for (int i = 0; i < limit; i++) {
            long curAddr = srcPtr.getValue() + i;
            ALoc probeLoc = ALoc.getALoc(srcPtr.getRegion(), curAddr, 1);
            Entry<ALoc, KSet> overlap = env.getOverlapEntry(probeLoc);
            if (overlap != null && builder != null) {
                builder.addReadALoc(overlap.getKey());
            }
            KSet byteKSet = readMemoryByte(env, srcPtr.getRegion(), curAddr, runCtx);
            prov = prov.union(byteKSet.getProvenance());
            taints |= byteKSet.getTaints();
            if (!byteKSet.isNormal() || !byteKSet.isSingleton()) {
                if (i == 0 && probeLoc.isGlobalReadable()) {
                    String roStr = readProgramCString(srcPtr.getValue(), runCtx);
                    if (roStr != null) {
                        byte[] raw = roStr.getBytes(StandardCharsets.UTF_8);
                        int copyLen = Math.min(raw.length, limit - 1);
                        for (int j = 0; j < copyLen; j++) {
                            bytes.add(new KSet(8).insert(AbsVal.of(raw[j] & 0xFFL)));
                        }
                        return new StringSnapshot(bytes, copyLen == raw.length, copyLen + 1,
                                prov, taints, true);
                    }
                }
                allConcrete = false;
                return new StringSnapshot(bytes, false, bytes.size(), prov, taints, false);
            }
            AbsVal v = byteKSet.iterator().next();
            if (!v.getRegion().isGlobal() || v.isBigVal()) {
                allConcrete = false;
                return new StringSnapshot(bytes, false, bytes.size(), prov, taints, false);
            }
            long b = v.getValue() & 0xFFL;
            if (b == 0L) {
                return new StringSnapshot(bytes, true, i + 1, prov, taints, true);
            }
            bytes.add(byteKSet);
        }
        return new StringSnapshot(bytes, false, bytes.size(), prov, taints, allConcrete);
    }

    private static String readProgramCString(long addrVal, ReadOnlyRunContext runCtx) {
        FlatProgramAPI api = runCtx != null && runCtx.flatApi() != null
                ? runCtx.flatApi()
                : GlobalState.flatAPI;
        if (api == null) {
            return null;
        }
        return StringUtils.getStringFromProgramData(api.toAddr(addrVal));
    }

    /**
     * Evaluates raw fixed-width memory copy functions such as {@code memcpy}, {@code memmove},
     * {@code CopyMemory}, and {@code MoveMemory} with signature {@code (dst, src, size_t n) -> dst}.
     */
    protected ModelTransferResult evaluateRawBlockCopy(
            PcodeOp pcode,
            AbsEnv preEnv,
            Context context,
            Function calleeFunc,
            ReadOnlyRunContext runCtx) {
        AbsEnv outEnv = new AbsEnv(preEnv);
        ModelTransferResult.Builder builder = ModelTransferResult.builder(outEnv);

        ALoc retALoc = getModelReturnALoc(calleeFunc, false, runCtx);
        KSet dstPtrKSet = readParam(calleeFunc, 0, preEnv, runCtx, builder);
        KSet srcPtrKSet = readParam(calleeFunc, 1, preEnv, runCtx, builder);
        KSet sizeKSet = readParam(calleeFunc, 2, preEnv, runCtx, builder);

        ProvenanceSet argProv = dstPtrKSet.getProvenance()
                .union(srcPtrKSet.getProvenance())
                .union(sizeKSet.getProvenance());
        long argTaints = dstPtrKSet.getTaints() | srcPtrKSet.getTaints() | sizeKSet.getTaints();
        long maxSize = resolveMaxConcreteSize(sizeKSet, StringUtils.MAX_LEN);

        if (!dstPtrKSet.isNormal() || !sizeKSet.isNormal() || maxSize < 0L) {
            clobberUncertainWrite(outEnv, dstPtrKSet, argProv, context, runCtx, builder);
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        if (maxSize == 0L) {
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        int copyBytes = (int) maxSize;
        boolean dstMulti = !dstPtrKSet.isSingleton();
        if (!srcPtrKSet.isNormal()) {
            for (AbsVal dstPtr : dstPtrKSet) {
                if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                    continue;
                }
                recordPointerAccessExtent(builder, outEnv, dstPtr, copyBytes, true, dstMulti);
                writeALoc(outEnv,
                        ALoc.getALoc(dstPtr.getRegion(), dstPtr.getValue(), Math.min(8, copyBytes)),
                        KSet.getTop(argProv), !dstMulti, builder);
                clobberUncertainWrite(outEnv, dstPtrKSet, argProv, context, runCtx, builder);
            }
            writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
            return builder.build();
        }

        boolean srcMulti = !srcPtrKSet.isSingleton();
        boolean weak = dstMulti || srcMulti;
        for (AbsVal srcPtr : srcPtrKSet) {
            if (srcPtr.isBigVal()) {
                continue;
            }
            recordPointerAccessExtent(builder, outEnv, srcPtr, copyBytes, false, srcMulti);
            if (srcPtr.getRegion().isGlobal() && srcPtr.getValue() == 0L) {
                continue;
            }
            RawSnapshot snap = snapshotRawMemory(preEnv, srcPtr, copyBytes, runCtx, builder);
            for (AbsVal dstPtr : dstPtrKSet) {
                if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                    continue;
                }
                recordPointerAccessExtent(builder, outEnv, dstPtr, copyBytes, true, dstMulti);
                writeCopiedSegments(outEnv, dstPtr, snap, weak, argProv, argTaints, runCtx, builder);
            }
        }
        writeReturnDst(outEnv, retALoc, dstPtrKSet, argProv, argTaints, builder);
        return builder.build();
    }

    protected void zeroBufferRange(
            AbsEnv outEnv,
            KSet dstPtrKSet,
            int count,
            ProvenanceSet prov,
            long taints,
            ModelTransferResult.Builder builder) {
        if (dstPtrKSet == null || !dstPtrKSet.isNormal()) {
            return;
        }
        int safeBytes = Math.max(1, count);
        boolean weak = !dstPtrKSet.isSingleton();
        for (AbsVal dstPtr : dstPtrKSet) {
            if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                continue;
            }
            recordPointerAccessExtent(builder, outEnv, dstPtr, safeBytes, true, weak);
            fillConstantBytes(outEnv, dstPtr, 0, safeBytes, weak, prov, taints, builder);
        }
    }

    protected static void writeReturnDst(
            AbsEnv outEnv,
            ALoc retALoc,
            KSet dstPtrKSet,
            ProvenanceSet prov,
            long taints,
            ModelTransferResult.Builder builder) {
        if (retALoc == null) {
            return;
        }
        if (dstPtrKSet != null && dstPtrKSet.isNormal()) {
            writeALoc(outEnv, retALoc, dstPtrKSet, true, builder);
        } else {
            KSet topRet = KSet.getTop(prov);
            if (taints != 0L) {
                topRet = topRet.setTaints(taints).addProvenance(prov);
            }
            writeALoc(outEnv, retALoc, topRet, true, builder);
        }
    }
}
