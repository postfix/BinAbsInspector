package com.bai.checkers;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.util.CWEReport;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Base class for offline CWE checkers providing read-only parameter storage resolution.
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
        return getParamALocs(function, paramIdx, absEnv, sessionAdapter, false);
    }

    /**
     * Resolves parameter storage {@link ALoc}s using the supplied {@link GhidraAbiAdapter}
     * at {@link GhidraAbiAdapter.CallStage#PRE_CALL} with thunk unwrapping and zero program mutation.
     *
     * @param function the callee function (or thunk).
     * @param paramIdx 0-based parameter index.
     * @param absEnv the abstract environment at the call site.
     * @param abiAdapter optional ABI adapter for read-only calling-convention resolution.
     * @return a list of parameter {@link ALoc}s.
     */
    public static List<ALoc> getParamALocs(
            Function function, int paramIdx, AbsEnv absEnv, GhidraAbiAdapter abiAdapter) {
        return getParamALocs(function, paramIdx, absEnv, abiAdapter, false);
    }

    /**
     * Resolves parameter storage {@link ALoc}s using {@link GhidraAbiAdapter} at
     * {@link GhidraAbiAdapter.CallStage#PRE_CALL}, optionally falling back to the adapter's
     * {@code PrototypeModel} when {@code function} declares fewer parameters than {@code paramIdx}.
     *
     * @param function the callee function (or thunk).
     * @param paramIdx 0-based parameter index.
     * @param absEnv the abstract environment at the call site.
     * @param abiAdapter optional ABI adapter for read-only calling-convention resolution.
     * @param allowAbiFallback if {@code true}, queries {@code PrototypeModel} when parameter metadata is absent.
     * @return a list of parameter {@link ALoc}s.
     */
    public static List<ALoc> getParamALocs(
            Function function,
            int paramIdx,
            AbsEnv absEnv,
            GhidraAbiAdapter abiAdapter,
            boolean allowAbiFallback) {
        return getParamALocs(
                function, paramIdx, absEnv, abiAdapter, allowAbiFallback, GhidraAbiAdapter.CallStage.PRE_CALL);
    }

    /**
     * Resolves parameter storage {@link ALoc}s using {@link GhidraAbiAdapter} at the requested
     * {@link GhidraAbiAdapter.CallStage}, optionally falling back to the adapter's
     * {@code PrototypeModel} when {@code function} declares fewer parameters than {@code paramIdx}.
     *
     * @param function the callee function (or thunk).
     * @param paramIdx 0-based parameter index.
     * @param absEnv the abstract environment at the call site.
     * @param abiAdapter optional ABI adapter for read-only calling-convention resolution.
     * @param allowAbiFallback if {@code true}, queries {@code PrototypeModel} when parameter metadata is absent.
     * @param callStage call-site stack-pointer stage ({@code PRE_CALL} vs {@code AT_CALL_OP}).
     * @return a list of parameter {@link ALoc}s.
     */
    public static List<ALoc> getParamALocs(
            Function function,
            int paramIdx,
            AbsEnv absEnv,
            GhidraAbiAdapter abiAdapter,
            boolean allowAbiFallback,
            GhidraAbiAdapter.CallStage callStage) {
        if (function == null || absEnv == null || paramIdx < 0) {
            return new ArrayList<>();
        }
        GhidraAbiAdapter.CallStage effectiveStage = callStage != null
                ? callStage
                : GhidraAbiAdapter.CallStage.PRE_CALL;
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
        long legacyShift = effectiveStage.isPreReturnAddressPush()
                ? computeLegacyStackShift(null)
                : 0L;
        return varnodeToALocs(varnode, absEnv, legacyShift);
    }

    /**
     * Joins {@link KSet} values across the resolved parameter {@link ALoc}s, skipping {@code null} lookups.
     *
     * @param function the callee function (or thunk).
     * @param paramIdx 0-based parameter index.
     * @param absEnv the abstract environment at the call site.
     * @return the joined {@link KSet}, or {@code BOT} when no entry is found.
     */
    public static KSet getParamKSet(Function function, int paramIdx, AbsEnv absEnv) {
        GhidraAbiAdapter sessionAdapter = GlobalState.runSession != null
                ? GlobalState.runSession.getAbiAdapter()
                : null;
        return getParamKSet(function, paramIdx, absEnv, sessionAdapter, false);
    }

    /**
     * Joins {@link KSet} values across parameter {@link ALoc}s resolved via {@code abiAdapter}.
     *
     * @param function the callee function (or thunk).
     * @param paramIdx 0-based parameter index.
     * @param absEnv the abstract environment at the call site.
     * @param abiAdapter optional ABI adapter for read-only parameter resolution.
     * @return the joined {@link KSet}, or {@code BOT} when no entry is found.
     */
    public static KSet getParamKSet(
            Function function, int paramIdx, AbsEnv absEnv, GhidraAbiAdapter abiAdapter) {
        return getParamKSet(function, paramIdx, absEnv, abiAdapter, false);
    }

    /**
     * Joins {@link KSet} values across parameter {@link ALoc}s resolved via {@code abiAdapter}.
     *
     * @param function the callee function (or thunk).
     * @param paramIdx 0-based parameter index.
     * @param absEnv the abstract environment at the call site.
     * @param abiAdapter optional ABI adapter for read-only parameter resolution.
     * @param allowAbiFallback if {@code true}, queries {@code PrototypeModel} when parameter metadata is absent.
     * @return the joined {@link KSet}, or {@code BOT} when no entry is found.
     */
    public static KSet getParamKSet(
            Function function,
            int paramIdx,
            AbsEnv absEnv,
            GhidraAbiAdapter abiAdapter,
            boolean allowAbiFallback) {
        return getParamKSet(
                function, paramIdx, absEnv, abiAdapter, allowAbiFallback, GhidraAbiAdapter.CallStage.PRE_CALL);
    }

    /**
     * Joins {@link KSet} values across parameter {@link ALoc}s resolved via {@code abiAdapter}
     * at the specified {@link GhidraAbiAdapter.CallStage}.
     *
     * @param function the callee function (or thunk).
     * @param paramIdx 0-based parameter index.
     * @param absEnv the abstract environment at the call site.
     * @param abiAdapter optional ABI adapter for read-only parameter resolution.
     * @param allowAbiFallback if {@code true}, queries {@code PrototypeModel} when parameter metadata is absent.
     * @param callStage call-site stack-pointer stage ({@code PRE_CALL} vs {@code AT_CALL_OP}).
     * @return the joined {@link KSet}, or {@code BOT} when no entry is found.
     */
    public static KSet getParamKSet(
            Function function,
            int paramIdx,
            AbsEnv absEnv,
            GhidraAbiAdapter abiAdapter,
            boolean allowAbiFallback,
            GhidraAbiAdapter.CallStage callStage) {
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
     *
     * @return the ABI adapter, or {@code null} when unavailable.
     */
    protected static GhidraAbiAdapter resolveAbiAdapter() {
        if (GlobalState.runSession != null && GlobalState.runSession.getAbiAdapter() != null) {
            return GlobalState.runSession.getAbiAdapter();
        }
        return tryCreateLegacyAdapter();
    }

    /**
     * Returns all converged {@link Context}s belonging to {@code function} from {@link Context#getPool()}.
     *
     * @param function the target function.
     * @return matching contexts.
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
     * Run the checker.
     *
     * @return true if there are warnings generated, false otherwise.
     */
    public abstract boolean check();

    /**
     * Get a new report for this checker.
     *
     * @param details the detail description of the report.
     * @return the new cwe report.
     */
    public CWEReport getNewReport(String details) {
        return new CWEReport(cwe, version, details);
    }

    /**
     * Get the cwe number.
     *
     * @return the cwe number string.
     */
    public String getCwe() {
        return cwe;
    }
}
