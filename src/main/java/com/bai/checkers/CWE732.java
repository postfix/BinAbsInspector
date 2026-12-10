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
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * CWE-732: Incorrect Permission Assignment for Critical Resource
 */
public class CWE732 extends CheckerBase {

    public static final String CHECKER_ID = "cwe732";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            "0.1",
            "Incorrect Permission Assignment for Critical Resource (umask(0)).",
            CheckerDescriptor.LINUX_ELF64_ONLY,
            Set.<CapabilityId>of(),
            EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.DOMAIN,
                    NativeObligationId.CONVERGENCE),
            false,
            null);

    public CWE732() {
        super("CWE732", "0.1");
        description = "Incorrect Permission Assignment for Critical Resource: The product specifies permissions "
                + "for a security-critical resource in a way that allows that resource to be read or "
                + "modified by unintended actors.";
    }

    @Override
    public CheckerDescriptor descriptor() {
        return DESCRIPTOR;
    }

    private static final String umaskName = "umask";
    // TODO: We also should check if there are arguments for writing/creation
    private static final Set<String> fileSymbols = Set.of("fopen", "open");

    // umask values could be set separately for group and all
    // We return warning in case of "all"
    // TODO: Add more strategies in the future
    private boolean isUnintendedPermission(long mode) {
        return mode == 0;
    }

    @Override
    public CheckerExecutionResult evaluate(CheckerContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        FrozenNativeFacts facts = ctx.nativeFacts();
        if (facts == null) {
            return ctx.toResult(DESCRIPTOR);
        }
        GhidraAbiAdapter abiAdapter = facts.readOnlyRunContext() != null
                ? facts.readOnlyRunContext().abiAdapter()
                : null;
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
                if (!umaskName.equals(normName) || callee == null) {
                    continue;
                }
                if (callee.getParameterCount() > 0 && callee.getParameterCount() < 1) {
                    continue;
                }
                KSet argKSet = getParamKSet(callee, 0, absEnv, abiAdapter, true, CallStage.PRE_CALL);
                if (!argKSet.isNormal() || !argKSet.isSingleton()) {
                    continue;
                }
                AbsVal argAbsVal = argKSet.iterator().next();
                if (!argAbsVal.isBigVal()
                        && argAbsVal.getRegion().isGlobal()
                        && isUnintendedPermission(argAbsVal.getValue())) {
                    ctx.emitObservation(ctx.buildObservation(
                            EvidenceKind.OBSERVATION,
                            "CWE-732",
                            null,
                            callOpId,
                            callerCtxId,
                            "umask:MODE_0",
                            "Possibly incorrect permission assignment for critical resource pattern "
                                    + "found for \"umask()\" call",
                            List.of()));
                }
            }
        }
        return ctx.toResult(DESCRIPTOR);
    }

    private boolean checkFunctionParameters(AbsEnv absEnv, Function callee, Address address) {
        String name = callee.getName();
        if (callee.getParameterCount() < 1) {
            // Skip the call since Ghidra didn't detect suitable number of arguments
            Logging.debug("Not enough parameters for \"" + name + "()\" function");
            return false;
        }
        KSet argKSet = getParamKSet(callee, 0, absEnv);
        if (!argKSet.isNormal()) {
            Logging.debug("Abnormal KSet");
            return false;
        }
        if (!argKSet.isSingleton()) {
            return false;
        }
        AbsVal argAbsVal = argKSet.iterator().next();
        // We skip non-global regions and big integer values
        if (argAbsVal.isBigVal() || !argAbsVal.getRegion().isGlobal()) {
            return false;
        }
        if (isUnintendedPermission(argAbsVal.getValue())) {
            // We might have found a use of a pattern `umask(chmod-style argument)`
            CWEReport report = getNewReport(
                    "Possibly incorrect permission assignment for critical resource pattern found for \""
                            + name + "()\" call").setAddress(address);
            Logging.report(report);
            return true;
        }
        return false;
    }

    @Override
    public boolean check() {
        boolean hasWarning = false;
        for (Reference reference : Utils.getReferences(List.of(umaskName))) {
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
        return hasWarning;
    }
}
