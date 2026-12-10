package com.bai.checkers;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.ResolvedCallSiteIndex.CallSiteKey;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.CWEReport;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * CWE-467: Use of sizeof() on a Pointer Type
 */
public class CWE467 extends CheckerBase {

    public static final String CHECKER_ID = "cwe467";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            "0.1",
            "Use of sizeof() on a Pointer Type at allocation, copy, or compare call sites.",
            CheckerDescriptor.ALL_PROFILES,
            Set.<CapabilityId>of(),
            EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.DOMAIN,
                    NativeObligationId.CONVERGENCE),
            false,
            null);

    public CWE467() {
        super("CWE467", "0.1");
        description = "Use of sizeof() on a Pointer Type: The code calls sizeof() on a malloced pointer type, "
                + "which always returns the wordsize/8. This can produce an unexpected result "
                + "if the programmer intended to determine how much memory has been allocated.";
    }

    @Override
    public CheckerDescriptor descriptor() {
        return DESCRIPTOR;
    }

    private static final Map<String, Integer> interestingSymbols = Map.of(
            "strncpy", 2,
            "strncmp", 2,
            "strncat", 2,
            "memcpy", 2,
            "malloc", 0,
            "alloca", 0,
            "_alloca", 0,
            "wcsncpy", 2,
            "memmove", 2,
            "wmemmove", 2
    );

    @Override
    public CheckerExecutionResult evaluate(CheckerContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        FrozenNativeFacts facts = ctx.nativeFacts();
        if (facts == null || facts.readOnlyRunContext() == null) {
            return ctx.toResult(DESCRIPTOR);
        }
        GhidraAbiAdapter abiAdapter = facts.readOnlyRunContext().abiAdapter();
        int ptrSize = facts.readOnlyRunContext().architecture().getDefaultPointerSize();

        for (Map.Entry<CallSiteKey, Set<ResolvedCallTarget>> entry :
                facts.resolvedCallSiteIndex().entries().entrySet()) {
            CallSiteKey key = entry.getKey();
            ContextId callerCtxId = key.callerContextId();
            NativeOpId callOpId = key.callOpId();
            ctx.recordAccessedScope(ScopeId.context(callerCtxId));
            Context callerCtx = facts.context(callerCtxId);
            AbsEnv absEnv = resolveCallSiteAbsEnv(facts, callerCtx, callOpId);
            if (absEnv == null) {
                continue;
            }
            for (ResolvedCallTarget target : entry.getValue()) {
                Function callee = resolveTargetCallee(target);
                String normName = resolveTargetSymbol(target);
                if (normName == null || callee == null) {
                    continue;
                }
                Integer paramIndexObj = interestingSymbols.get(normName);
                if (paramIndexObj == null) {
                    continue;
                }
                int paramIndex = paramIndexObj;
                if (callee.getParameterCount() > 0 && paramIndex >= callee.getParameterCount()) {
                    continue;
                }
                KSet argKSet = getParamKSet(callee, paramIndex, absEnv, abiAdapter, true, CallStage.PRE_CALL);
                if (!argKSet.isNormal()) {
                    continue;
                }
                for (AbsVal argAbsVal : argKSet) {
                    if (argAbsVal.isBigVal() || !argAbsVal.getRegion().isGlobal()) {
                        continue;
                    }
                    if (argAbsVal.getValue() == ptrSize) {
                        ctx.emitObservation(ctx.buildObservation(
                                EvidenceKind.OBSERVATION,
                                "CWE-467",
                                null,
                                callOpId,
                                callerCtxId,
                                normName + ":SIZEOF_PTR",
                                "Sizeof(ptr) pattern found for \"" + normName + "()\" call",
                                List.of()));
                        break;
                    }
                }
            }
        }
        return ctx.toResult(DESCRIPTOR);
    }

    private boolean checkFunctionParameters(AbsEnv absEnv, Function callee, Address address) {
        String name = callee.getName();
        int paramIndex = interestingSymbols.get(name);
        if (paramIndex >= callee.getParameterCount()) {
            // Skip the call since Ghidra didn't detect suitable number of arguments
            Logging.debug("Not enough parameters for \"" + name + "()\" function");
            return false;
        }
        boolean result = false;
        KSet argKSet = getParamKSet(callee, paramIndex, absEnv);
        if (!argKSet.isNormal()) {
            return false;
        }
        for (AbsVal argAbsVal : argKSet) {
            // We skip non-global regions and big integer values
            if (argAbsVal.isBigVal() || !argAbsVal.getRegion().isGlobal()) {
                continue;
            }
            if (argAbsVal.getValue() == GlobalState.currentProgram.getDefaultPointerSize()) {
                // We might have found a use of a pattern `sizeof(ptr)`
                CWEReport report = getNewReport("Sizeof(ptr) pattern found for \""
                        + name + "()\" call").setAddress(address);
                Logging.report(report);
                result = true;
            }
        }
        return result;
    }

    @Override
    public boolean check() {
        boolean hasWarning = false;
        try {
            for (Reference reference : Utils.getReferences(new ArrayList<>(interestingSymbols.keySet()))) {
                Address toAddress = reference.getToAddress();
                Address fromAddress = reference.getFromAddress();
                Function callee = GlobalState.flatAPI.getFunctionAt(toAddress);
                Function caller = GlobalState.flatAPI.getFunctionContaining(fromAddress);
                if (callee == null || caller == null) {
                    continue;
                }
                Logging.debug(fromAddress + " -> " + toAddress + " " + callee.getName());
                // Get the list of contexts for the current function
                for (Context context : getContextsForFunction(caller)) {
                    AbsEnv absEnv = context.getAbsEnvIn().get(fromAddress);
                    if (absEnv == null) {
                        continue;
                    }
                    hasWarning |= checkFunctionParameters(absEnv, callee, fromAddress);
                }
            }
        } catch (Exception exception) {
            exception.printStackTrace();
        }
        return hasWarning;
    }
}
