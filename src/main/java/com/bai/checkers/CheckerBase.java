package com.bai.checkers;

import com.bai.contract.Identities.NativeOpId;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.CWEReport;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GlobalState;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Base class for compiled BinAbsInspector checkers providing unified strict evaluation hooks
 * ({@link #descriptor()}, {@link #collectSliceRequests}, {@link #onOpFact}, {@link #evaluate})
 * alongside legacy {@link #check()} compatibility and read-only parameter storage resolution (§8).
 */
public abstract class CheckerBase {

    protected String cwe;
    protected String version;
    protected String description;

    public CheckerBase(String cwe, String version) {
        this.cwe = cwe;
        this.version = version;
    }

    /**
     * Returns the immutable {@link CheckerDescriptor} for this checker.
     */
    public CheckerDescriptor descriptor() {
        String id = cwe != null && !cwe.isBlank()
                ? cwe.toLowerCase(Locale.ROOT)
                : getClass().getSimpleName().toLowerCase(Locale.ROOT);
        String ver = version != null && !version.isBlank() ? version : "0.1";
        String desc = description != null ? description : "";
        return new CheckerDescriptor(
                id,
                ver,
                desc,
                CheckerDescriptor.ALL_PROFILES,
                Set.of(),
                false,
                null);
    }

    /**
     * Optional streaming {@code DEPENDENCIES} Step 1 hook invoked per {@link FinalizedOpFact}
     * when this checker is selected, eligible, and {@code descriptor().usesSlices()} is {@code true}.
     */
    public List<SliceRequest> collectSliceRequests(FinalizedOpFact fact, ReadOnlyRunContext runContext) {
        return List.of();
    }

    /**
     * Optional context-level {@code DEPENDENCIES} Step 1 hook invoked for slice-using checkers.
     */
    public List<SliceRequest> collectSliceRequests(CheckerContext ctx) {
        return List.of();
    }

    /**
     * Returns {@code true} when {@link CheckerRunner} should deliver {@link FinalizedOpFact}s
     * during {@code CHECKING}'s single O(1)-memory streaming {@code PurePcodeTransfer} pass.
     */
    public boolean usesOpFactStream() {
        return false;
    }

    /**
     * Optional streaming {@code CHECKING} hook invoked during {@code PurePcodeTransfer} replay
     * when {@link #usesOpFactStream()} returns {@code true}.
     */
    public void onOpFact(FinalizedOpFact fact, CheckerContext ctx) {
    }

    /**
     * Uniform read-only post-convergence evaluation entry point (§8).
     */
    public CheckerExecutionResult evaluate(CheckerContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        return ctx.toResult(descriptor());
    }

    /**
     * Normalizes raw ELF/PE external symbol names (stripping {@code __imp_}, {@code @plt},
     * {@code @ordinal}, and optional leading {@code _}) without mutating Ghidra state.
     */
    public static String normalizeSymbolName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return null;
        }
        String candidate = rawName.trim();
        if (candidate.startsWith("__imp_")) {
            candidate = candidate.substring("__imp_".length());
        }
        int atIdx = candidate.indexOf('@');
        if (atIdx > 0) {
            candidate = candidate.substring(0, atIdx);
        }
        if (candidate.startsWith("_") && candidate.length() > 1 && !candidate.startsWith("__")) {
            return candidate.substring(1);
        }
        return candidate;
    }

    /**
     * Returns ordered candidate symbol forms for lookup against symbol tables (exact, stripped
     * {@code __imp_}/{@code @...}, and unprefixed {@code _}).
     */
    protected static List<String> symbolLookupCandidates(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return List.of();
        }
        List<String> candidates = new ArrayList<>(4);
        String trimmed = rawName.trim();
        candidates.add(trimmed);
        String stripped = trimmed;
        if (stripped.startsWith("__imp_")) {
            stripped = stripped.substring("__imp_".length());
        }
        int atIdx = stripped.indexOf('@');
        if (atIdx > 0) {
            stripped = stripped.substring(0, atIdx);
        }
        if (!stripped.equals(trimmed)) {
            candidates.add(stripped);
        }
        if (stripped.startsWith("_") && stripped.length() > 1) {
            candidates.add(stripped.substring(1));
        }
        return candidates;
    }

    /**
     * Resolves a canonical {@link NativeOpId} from a {@link ghidra.program.model.address.Address}
     * and 0-based op ordinal when a {@code PcodeOp} is not directly indexed.
     */
    protected static NativeOpId toNativeOpId(Address addr, int opOrdinal) {
        Objects.requireNonNull(addr, "addr");
        String space = addr.getAddressSpace() != null && addr.getAddressSpace().getName() != null
                && !addr.getAddressSpace().getName().isBlank()
                ? addr.getAddressSpace().getName()
                : "ram";
        return new NativeOpId(space, "0x" + Long.toHexString(addr.getOffset()), Math.max(0, opOrdinal));
    }

    /**
     * Resolves a Ghidra {@link Address} from a {@link NativeOpId} using {@link FrozenNativeFacts}.
     */
    protected static Address resolveOpAddress(FrozenNativeFacts facts, NativeOpId opId) {
        if (facts == null || opId == null || facts.readOnlyRunContext() == null) {
            return null;
        }
        FlatProgramAPI flatApi = facts.readOnlyRunContext().flatApi();
        if (flatApi != null) {
            return flatApi.toAddr(opId.instrOffsetHex());
        }
        Program program = facts.readOnlyRunContext().program();
        if (program != null && program.getAddressFactory() != null) {
            AddressSpace space = program.getAddressFactory().getAddressSpace(opId.space());
            if (space == null) {
                space = program.getAddressFactory().getDefaultAddressSpace();
            }
            if (space != null && opId.instrOffsetHex().startsWith("0x")) {
                long offset = Long.parseUnsignedLong(opId.instrOffsetHex().substring(2), 16);
                return space.getAddress(offset);
            }
        }
        return null;
    }

    /**
     * Resolves the {@link AbsEnv} at {@code callOpId} inside {@code callerCtx}.
     */
    protected static AbsEnv resolveCallSiteAbsEnv(
            FrozenNativeFacts facts, Context callerCtx, NativeOpId callOpId) {
        if (callerCtx == null || callOpId == null) {
            return null;
        }
        Address addr = resolveOpAddress(facts, callOpId);
        if (addr == null) {
            return null;
        }
        return callerCtx.getAbsEnvIn().get(addr);
    }

    /**
     * Extracts a normalized symbol name from a {@link ResolvedCallTarget}.
     */
    protected static String resolveTargetSymbol(ResolvedCallTarget target) {
        if (target == null) {
            return null;
        }
        String raw = target.externalSymbol();
        if ((raw == null || raw.isBlank()) && target.callee() != null) {
            Function unwrapped = GhidraAbiAdapter.unwrapThunk(target.callee());
            raw = unwrapped != null ? unwrapped.getName(false) : target.callee().getName(false);
        }
        return normalizeSymbolName(raw);
    }

    /**
     * Returns the unwrapped {@link Function} for a {@link ResolvedCallTarget}, if available.
     */
    protected static Function resolveTargetCallee(ResolvedCallTarget target) {
        if (target == null || target.callee() == null) {
            return null;
        }
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(target.callee());
        return unwrapped != null ? unwrapped : target.callee();
    }

    /**
     * Resolves parameter storage {@link ALoc}s for an offline checker without mutating {@code Program}.
     *
     * @param function the callee function (or thunk).
     * @param paramIdx 0-based parameter index.
     * @param absEnv the abstract environment at the call site.
     * @return a list of parameter {@link ALoc}s.
     */
    public static List<ALoc> getParamALocs(Function function, int paramIdx, AbsEnv absEnv) {
        GhidraAbiAdapter sessionAdapter = GlobalState.runSession != null
                ? GlobalState.runSession.getAbiAdapter()
                : null;
        return getParamALocs(function, paramIdx, absEnv, sessionAdapter, false, CallStage.PRE_CALL);
    }

    /**
     * Resolves parameter storage {@link ALoc}s using the supplied {@link GhidraAbiAdapter}
     * at {@link GhidraAbiAdapter.CallStage#PRE_CALL} with thunk unwrapping and zero program mutation.
     */
    public static List<ALoc> getParamALocs(
            Function function, int paramIdx, AbsEnv absEnv, GhidraAbiAdapter abiAdapter) {
        return getParamALocs(function, paramIdx, absEnv, abiAdapter, false, CallStage.PRE_CALL);
    }

    /**
     * Resolves parameter storage {@link ALoc}s using {@link GhidraAbiAdapter} at
     * {@link GhidraAbiAdapter.CallStage#PRE_CALL}, optionally falling back to the adapter's
     * {@code PrototypeModel} when {@code function} declares fewer parameters than {@code paramIdx}.
     */
    public static List<ALoc> getParamALocs(
            Function function,
            int paramIdx,
            AbsEnv absEnv,
            GhidraAbiAdapter abiAdapter,
            boolean allowAbiFallback) {
        return getParamALocs(function, paramIdx, absEnv, abiAdapter, allowAbiFallback, CallStage.PRE_CALL);
    }

    /**
     * Resolves parameter storage {@link ALoc}s using {@link GhidraAbiAdapter} at the specified
     * {@link CallStage} without mutating {@code Program}.
     */
    public static List<ALoc> getParamALocs(
            Function function,
            int paramIdx,
            AbsEnv absEnv,
            GhidraAbiAdapter abiAdapter,
            boolean allowAbiFallback,
            CallStage callStage) {
        if (function == null || absEnv == null || paramIdx < 0) {
            return new ArrayList<>();
        }
        CallStage effectiveStage = callStage != null ? callStage : CallStage.PRE_CALL;
        Function target = GhidraAbiAdapter.unwrapThunk(function);
        Parameter parameter = target != null ? target.getParameter(paramIdx) : null;
        if (parameter == null) {
            parameter = function.getParameter(paramIdx);
        }
        if (parameter == null && (!allowAbiFallback || abiAdapter == null)) {
            return new ArrayList<>();
        }

        if (abiAdapter != null) {
            if (parameter != null) {
                VariableStorage rawStorage = parameter.getVariableStorage();
                if (rawStorage != null && !rawStorage.isVoidStorage()
                        && !rawStorage.isBadStorage() && !rawStorage.isUnassignedStorage()) {
                    VariableStorage adjusted = abiAdapter.getParameterStorage(
                            function, paramIdx, effectiveStage);
                    return storageToALocs(adjusted, absEnv, 0L);
                }
                Varnode mockVarnode = parameter.getLastStorageVarnode();
                if (mockVarnode == null) {
                    return new ArrayList<>();
                }
                long legacyShift = effectiveStage.isPreReturnAddressPush()
                        ? computeLegacyStackShift(abiAdapter)
                        : 0L;
                return varnodeToALocs(mockVarnode, absEnv, legacyShift);
            }
            VariableStorage fallbackStorage = abiAdapter.getParameterStorage(
                    function, paramIdx, effectiveStage);
            return storageToALocs(fallbackStorage, absEnv, 0L);
        }

        Varnode varnode = parameter.getLastStorageVarnode();
        if (varnode == null) {
            return new ArrayList<>();
        }
        GhidraAbiAdapter legacyAdapter = tryCreateLegacyAdapter();
        if (legacyAdapter != null) {
            VariableStorage rawStorage = parameter.getVariableStorage();
            if (rawStorage != null && !rawStorage.isVoidStorage()
                    && !rawStorage.isBadStorage() && !rawStorage.isUnassignedStorage()) {
                VariableStorage adjusted = legacyAdapter.getParameterStorage(
                        function, paramIdx, effectiveStage);
                return storageToALocs(adjusted, absEnv, 0L);
            }
        }
        long shift = effectiveStage.isPreReturnAddressPush() ? computeLegacyStackShift(null) : 0L;
        return varnodeToALocs(varnode, absEnv, shift);
    }

    /**
     * Joins {@link KSet} values across the resolved parameter {@link ALoc}s, skipping {@code null} lookups.
     */
    public static KSet getParamKSet(Function function, int paramIdx, AbsEnv absEnv) {
        GhidraAbiAdapter sessionAdapter = GlobalState.runSession != null
                ? GlobalState.runSession.getAbiAdapter()
                : null;
        return getParamKSet(function, paramIdx, absEnv, sessionAdapter, false, CallStage.PRE_CALL);
    }

    /**
     * Joins {@link KSet} values across parameter {@link ALoc}s resolved via {@code abiAdapter}.
     */
    public static KSet getParamKSet(
            Function function, int paramIdx, AbsEnv absEnv, GhidraAbiAdapter abiAdapter) {
        return getParamKSet(function, paramIdx, absEnv, abiAdapter, false, CallStage.PRE_CALL);
    }

    /**
     * Joins {@link KSet} values across parameter {@link ALoc}s resolved via {@code abiAdapter}.
     */
    public static KSet getParamKSet(
            Function function,
            int paramIdx,
            AbsEnv absEnv,
            GhidraAbiAdapter abiAdapter,
            boolean allowAbiFallback) {
        return getParamKSet(function, paramIdx, absEnv, abiAdapter, allowAbiFallback, CallStage.PRE_CALL);
    }

    /**
     * Joins {@link KSet} values across parameter {@link ALoc}s resolved via {@code abiAdapter}
     * at the specified {@link CallStage}.
     */
    public static KSet getParamKSet(
            Function function,
            int paramIdx,
            AbsEnv absEnv,
            GhidraAbiAdapter abiAdapter,
            boolean allowAbiFallback,
            CallStage callStage) {
        KSet res = null;
        if (absEnv != null) {
            for (ALoc aLoc : getParamALocs(function, paramIdx, absEnv, abiAdapter, allowAbiFallback, callStage)) {
                KSet tmp = absEnv.get(aLoc);
                if (tmp == null) {
                    continue;
                }
                if (res == null) {
                    res = tmp;
                } else {
                    KSet union = res.join(tmp);
                    res = (union == null) ? res : union;
                }
            }
        }
        int wordBits = resolveWordBits(abiAdapter);
        return res == null ? KSet.getBot(wordBits) : res;
    }

    /**
     * Returns the active {@link GhidraAbiAdapter} from {@link GlobalState#runSession} or creates a
     * read-only legacy adapter from {@link GlobalState#currentProgram} when supported.
     */
    protected static GhidraAbiAdapter resolveAbiAdapter() {
        if (GlobalState.runSession != null && GlobalState.runSession.getAbiAdapter() != null) {
            return GlobalState.runSession.getAbiAdapter();
        }
        return tryCreateLegacyAdapter();
    }

    /**
     * Returns all converged {@link Context}s belonging to {@code function} from {@link Context#getPool()}.
     */
    protected static List<Context> getContextsForFunction(Function function) {
        List<Context> result = new ArrayList<>();
        if (function == null) {
            return result;
        }
        for (Context context : Context.getPool().keySet()) {
            if (Objects.equals(context.getFunction(), function)) {
                result.add(context);
            }
        }
        return result;
    }

    private static GhidraAbiAdapter tryCreateLegacyAdapter() {
        if (GlobalState.currentProgram == null) {
            return null;
        }
        try {
            return GhidraAbiAdapter.createLegacy(GlobalState.currentProgram);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static int resolveWordBits(GhidraAbiAdapter abiAdapter) {
        if (abiAdapter != null) {
            return abiAdapter.getWordBits();
        }
        if (GlobalState.arch != null) {
            return GlobalState.arch.getDefaultPointerSize() * 8;
        }
        if (GlobalState.currentProgram != null) {
            return GlobalState.currentProgram.getDefaultPointerSize() * 8;
        }
        return 64;
    }

    private static long computeLegacyStackShift(GhidraAbiAdapter abiAdapter) {
        if (abiAdapter != null) {
            return abiAdapter.getStackShift(null);
        }
        if (GlobalState.arch != null && GlobalState.arch.isX86()) {
            return GlobalState.arch.getDefaultPointerSize();
        }
        return 0L;
    }

    private static List<ALoc> storageToALocs(VariableStorage storage, AbsEnv absEnv, long preCallShift) {
        if (storage == null || storage.isVoidStorage() || storage.isBadStorage()
                || storage.isUnassignedStorage()) {
            return new ArrayList<>();
        }
        Varnode varnode = storage.getLastVarnode();
        if (varnode == null) {
            return new ArrayList<>();
        }
        return varnodeToALocs(varnode, absEnv, preCallShift);
    }

    private static List<ALoc> varnodeToALocs(Varnode varnode, AbsEnv absEnv, long preCallShift) {
        List<ALoc> res = new ArrayList<>();
        if (varnode.getAddress().isStackAddress()) {
            KSet spKSet = absEnv.get(ALoc.getSPALoc());
            if (spKSet == null || !spKSet.isNormal()) {
                return res;
            }
            for (AbsVal spAbsVal : spKSet) {
                ALoc adjusted = ALoc.getALoc(
                        spAbsVal.getRegion(),
                        spAbsVal.getValue() + varnode.getOffset() - preCallShift,
                        varnode.getSize());
                res.add(adjusted);
            }
        } else {
            ALoc regOrMemALoc = ALoc.getALoc(varnode);
            if (regOrMemALoc != null) {
                res.add(regOrMemALoc);
            }
        }
        return res;
    }

    /**
     * Run the checker in legacy mode.
     *
     * @return true if there are warnings generated, false otherwise.
     */
    public abstract boolean check();

    /**
     * Get a new report for this checker.
     */
    public CWEReport getNewReport(String details) {
        return new CWEReport(cwe, version, details);
    }

    /**
     * Get the cwe number.
     */
    public String getCwe() {
        return cwe;
    }
}
