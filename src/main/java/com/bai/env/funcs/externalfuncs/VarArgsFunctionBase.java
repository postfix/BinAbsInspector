package com.bai.env.funcs.externalfuncs;

import static ghidra.program.model.pcode.HighFunctionDBUtil.AUTO_CAT;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.funcs.FunctionSignatureRegistry;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.StringUtils;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.DataTypeSymbol;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.InvalidInputException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Stateless base class for format-string varargs C function models.
 * Stores per-call-site varargs overrides in {@link FunctionSignatureRegistry} (or legacy fallback
 * cleared on run reset) rather than mutable singleton fields.
 */
public abstract class VarArgsFunctionBase extends ExternalFunctionBase {

    private static final Map<Address, FunctionDefinition> LEGACY_VARARGS_OVERRIDES =
            Collections.synchronizedMap(new LinkedHashMap<>());

    private int formatStringParamIndex = 0;

    protected VarArgsFunctionBase(Set<String> symbols) {
        super(symbols);
    }

    protected void setFormatStringParamIndex(int idx) {
        this.formatStringParamIndex = idx;
    }

    protected int getFormatStringParamIndex() {
        return formatStringParamIndex;
    }

    /**
     * Clears legacy per-call-site varargs override cache (invoked on run reset).
     */
    public static void resetLegacyVarArgsOverrides() {
        LEGACY_VARARGS_OVERRIDES.clear();
    }

    @SuppressWarnings("deprecation")
    private static void writeSignature(Function function, Address callsite, FunctionSignature sig)
            throws InvalidInputException {
        ParameterDefinition[] params = sig.getArguments();
        FunctionDefinitionDataType fsig = new FunctionDefinitionDataType("tmpname");
        String ccName = sig.getCallingConventionName();
        if (ccName != null) {
            fsig.setGenericCallingConvention(
                    ghidra.program.model.data.GenericCallingConvention.getGenericCallingConvention(ccName));
        }
        fsig.setArguments(params);
        fsig.setReturnType(sig.getReturnType());
        fsig.setVarArgs(sig.hasVarArgs());

        DataTypeSymbol datsym = new DataTypeSymbol(fsig, "prt", AUTO_CAT);
        Program program = function.getProgram();
        SymbolTable symtab = program.getSymbolTable();
        DataTypeManager dtmanage = program.getDataTypeManager();
        Namespace space = HighFunction.findCreateOverrideSpace(function);
        if (space == null) {
            throw new InvalidInputException("Could not create \"override\" namespace");
        }
        datsym.writeSymbol(symtab, callsite, space, dtmanage, false);
    }

    private FunctionDefinition defineVarArgsSignature(
            Function callee, Address address, String format, ReadOnlyRunContext runCtx) {
        FunctionDefinition derived = buildDerivedVarArgsDefinition(format, callee, runCtx);
        if (address == null || derived == null) {
            return derived;
        }
        FunctionSignatureRegistry registry = FunctionSignatureRegistry.forContext(runCtx);
        if (registry != null) {
            registry.registerVarArgsOverride(address, derived);
        } else {
            LEGACY_VARARGS_OVERRIDES.put(address, derived);
        }
        if (runCtx != null || isStrictMode(runCtx)) {
            return derived;
        }
        Program program = callee != null && callee.getProgram() != null
                ? callee.getProgram()
                : GlobalState.currentProgram;
        if (program == null || GlobalState.flatAPI == null) {
            return derived;
        }
        final int tid = program.startTransaction("define vargs signature");
        boolean commit = false;
        try {
            Function caller = GlobalState.flatAPI.getFunctionContaining(address);
            if (caller != null) {
                writeSignature(caller, address, derived);
            }
            commit = true;
        } catch (Exception e) {
            Logging.error("Fail to define signature for " + callee + ": " + e.getMessage());
        } finally {
            program.endTransaction(tid, commit);
        }
        return derived;
    }

    private FunctionDefinition buildDerivedVarArgsDefinition(
            String format, Function callee, ReadOnlyRunContext runCtx) {
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(callee);
        Function target = unwrapped != null ? unwrapped : callee;
        FunctionDefinition rawDerived = StringUtils.getFunctionSignature(format, target);
        ParameterDefinition[] rawArgs = rawDerived.getArguments();
        int existingFixed = target != null ? target.getSignature().getArguments().length : 0;
        if (existingFixed >= defaultParameters.size()) {
            return rawDerived;
        }
        Program program = runCtx != null && runCtx.program() != null
                ? runCtx.program()
                : (target != null ? target.getProgram() : GlobalState.currentProgram);
        List<ParameterDefinitionImpl> fixedParams = resolveDefaultParametersForProgram(program);
        List<ParameterDefinition> combined = new ArrayList<>(fixedParams.size() + rawArgs.length);
        combined.addAll(fixedParams);
        for (int i = existingFixed; i < rawArgs.length; i++) {
            combined.add(rawArgs[i]);
        }
        FunctionDefinitionDataType result = new FunctionDefinitionDataType(
                target != null ? target.getName() : getMetadata().canonicalName());
        result.setArguments(combined.toArray(new ParameterDefinition[0]));
        DataType ret = resolveReturnTypeForProgram(program);
        if (ret != null) {
            result.setReturnType(ret);
        }
        result.setVarArgs(true);
        return result;
    }

    /**
     * Legacy hook preserving signature for {@code PcodeVisitor}.
     */
    public void processVarArgsSignature(PcodeOp pcode, AbsEnv absEnv, Function calleeFunc) {
        resolveOrDeriveVarArgsSignature(pcode, absEnv, calleeFunc, buildLegacyRunContext());
    }

    /**
     * Resolves or derives the call-site varargs signature without holding mutable state on {@code this}
     * and without mutating {@link Program} when {@code runCtx != null} or strict mode is active.
     */
    protected FunctionDefinition resolveOrDeriveVarArgsSignature(
            PcodeOp pcode, AbsEnv absEnv, Function calleeFunc, ReadOnlyRunContext runCtx) {
        if (pcode == null) {
            return null;
        }
        Address callAddress = Utils.getAddress(pcode);
        FunctionDefinition existing = getVarArgsSignature(callAddress, runCtx);
        if (existing != null) {
            return existing;
        }
        String fmtString = null;
        long maxSpecifier = 0;
        KSet bufPtrKSet = getParamKSet(calleeFunc, formatStringParamIndex, absEnv, runCtx);
        if (!bufPtrKSet.isNormal()) {
            return null;
        }
        for (AbsVal fmtPtr : bufPtrKSet) {
            String tmp = StringUtils.getString(fmtPtr, absEnv);
            if (tmp != null) {
                long specCount = tmp.chars().filter(ch -> ch == '%').count();
                if (specCount > maxSpecifier) {
                    maxSpecifier = specCount;
                    fmtString = tmp;
                }
            }
        }
        if (fmtString == null) {
            Logging.debug("Fail to get the format string from arg" + formatStringParamIndex
                    + " @ " + callAddress);
            return null;
        }
        return defineVarArgsSignature(calleeFunc, callAddress, fmtString, runCtx);
    }

    @Override
    public ModelTransferResult evaluate(
            PcodeOp pcode,
            AbsEnv preEnv,
            AbsEnv tmpEnv,
            Context context,
            Function callFunc,
            ReadOnlyRunContext runCtx) {
        AbsEnv outEnv = new AbsEnv(preEnv);
        ModelTransferResult.Builder builder = ModelTransferResult.builder(outEnv);

        ALoc retALoc = getModelReturnALoc(callFunc, false, runCtx);
        Program program = runCtx != null && runCtx.program() != null
                ? runCtx.program()
                : (callFunc != null ? callFunc.getProgram() : GlobalState.currentProgram);
        DataType effectiveReturnType = resolveReturnTypeForProgram(program);
        if (retALoc != null) {
            if (isIntegerDataType(effectiveReturnType)) {
                writeALoc(outEnv, retALoc, KSet.getTop(), true, builder);
            } else {
                Logging.warn("Wrong return value type for varargs function "
                        + (callFunc != null ? callFunc.getName() : getMetadata().canonicalName()));
            }
        }
        return builder.build();
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function callFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, callFunc);
    }

    /**
     * Looks up a call-site varargs override from {@code runCtx}'s {@link FunctionSignatureRegistry},
     * legacy override map, or Ghidra {@code HighFunctionDBUtil.readOverride} (read-only).
     */
    public static FunctionDefinition getVarArgsSignature(Address address, ReadOnlyRunContext runCtx) {
        if (address == null) {
            return null;
        }
        FunctionSignatureRegistry registry = FunctionSignatureRegistry.forContext(runCtx);
        if (registry != null) {
            FunctionDefinition fromReg = registry.getVarArgsOverride(address);
            if (fromReg != null) {
                return fromReg;
            }
        }
        FunctionDefinition fromLegacy = LEGACY_VARARGS_OVERRIDES.get(address);
        if (fromLegacy != null) {
            return fromLegacy;
        }
        Program program = runCtx != null && runCtx.program() != null
                ? runCtx.program()
                : GlobalState.currentProgram;
        if (program == null) {
            return null;
        }
        Symbol[] symbols = program.getSymbolTable().getSymbols(address);
        if (symbols == null || symbols.length == 0 || !SymbolType.LABEL.equals(symbols[0].getSymbolType())) {
            return null;
        }
        DataTypeSymbol symbol = HighFunctionDBUtil.readOverride(symbols[0]);
        if (symbol == null || !(symbol.getDataType() instanceof FunctionDefinition def)) {
            return null;
        }
        return def;
    }

    /**
     * Legacy overload returning the vararg function signature at {@code address}.
     */
    public static FunctionDefinition getVarArgsSignature(Address address) {
        return getVarArgsSignature(address, null);
    }
}
