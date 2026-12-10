package com.bai.checkers;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.TaintMap.OriginRecord;
import com.bai.env.TaintMap.Source;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.ResolvedCallSiteIndex.CallSiteKey;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.CWEReport;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.StringUtils;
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
import org.javimmutable.collections.JImmutableMap.Entry;

/**
 * CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection').
 */
public class CWE78 extends CheckerBase {

    public static final String CHECKER_ID = "cwe78";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            "0.1",
            "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection').",
            CheckerDescriptor.LINUX_ELF64_ONLY,
            Set.<CapabilityId>of(),
            EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.DOMAIN,
                    NativeObligationId.CONVERGENCE,
                    NativeObligationId.PROVENANCE),
            false,
            null);

    private record StrTaint(ProvenanceSet provenance, long legacyTaints, boolean incompleteProvenance) {
    }

    public CWE78() {
        super("CWE78", "0.1");
        description = "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection'): "
                + "The software constructs all or part of an OS command using externally-influenced input from "
                + "an upstream component, but it does not neutralize or incorrectly neutralizes special elements that "
                + "could modify the intended OS command when it is sent to a downstream component.";
    }

    @Override
    public CheckerDescriptor descriptor() {
        return DESCRIPTOR;
    }

    private static final Map<String, int[]> taintDstSymbols = Map.of(
            "system", new int[]{0},
            "popen", new int[]{0},
            "execl", new int[]{1, 2, 3, 4, 5},
            "execlp", new int[]{1, 2, 3, 4, 5}
    );

    private static String normalizeSinkSymbol(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return null;
        }
        String candidate = rawName.trim();
        if (taintDstSymbols.containsKey(candidate)) {
            return candidate;
        }
        if (candidate.startsWith("__imp_")) {
            candidate = candidate.substring("__imp_".length());
        }
        int atIdx = candidate.indexOf('@');
        if (atIdx > 0) {
            candidate = candidate.substring(0, atIdx);
        }
        if (taintDstSymbols.containsKey(candidate)) {
            return candidate;
        }
        if (candidate.startsWith("_")) {
            String unprefixed = candidate.substring(1);
            if (taintDstSymbols.containsKey(unprefixed)) {
                return unprefixed;
            }
        }
        return null;
    }

    private StrTaint getStrTaint(AbsVal ptr, AbsEnv absEnv) {
        int len = StringUtils.strlen(ptr, absEnv);
        int offset = 0;
        boolean sawIncompleteProv = false;
        while (offset < len) {
            ALoc aLoc = ALoc.getALoc(ptr.getRegion(), ptr.getValue() + offset, 1);
            Entry<ALoc, KSet> entry = absEnv.getOverlapEntry(aLoc);
            if (entry == null) {
                KSet byteKSet = absEnv.get(aLoc);
                if (byteKSet != null && byteKSet.isTaint()) {
                    return new StrTaint(
                            byteKSet.getProvenance(),
                            byteKSet.getTaints(),
                            byteKSet.getProvenance() != null && byteKSet.getProvenance().isIncomplete());
                }
                if (byteKSet != null && byteKSet.getProvenance() != null && byteKSet.getProvenance().isIncomplete()) {
                    sawIncompleteProv = true;
                }
                return sawIncompleteProv ? new StrTaint(ProvenanceSet.empty(), 0L, true) : null;
            }
            KSet val = entry.getValue();
            if (val.isTaint()) {
                return new StrTaint(
                        val.getProvenance(),
                        val.getTaints(),
                        val.getProvenance() != null && val.getProvenance().isIncomplete());
            }
            if (val.getProvenance() != null && val.getProvenance().isIncomplete()) {
                sawIncompleteProv = true;
            }
            offset += entry.getKey().getLen();
        }
        return sawIncompleteProv ? new StrTaint(ProvenanceSet.empty(), 0L, true) : null;
    }

    private boolean reportProvenance(
            ProvenanceSet provenance, long taints, int idx, String funcName, Address address) {
        List<Source> taintSourceList = TaintMap.getTaintSourceList(taints);
        for (TaintMap.Source taintSource : taintSourceList) {
            String srcFnName = taintSource.getFunction() != null
                    ? taintSource.getFunction().getName()
                    : "unknown";
            String srcCtxStr = taintSource.getContext() != null
                    ? taintSource.getContext().toString()
                    : "entry";
            CWEReport report = getNewReport("Potential OS Command Injection "
                    + "from source of "
                    + srcFnName + "(" + srcCtxStr
                    + ") at " + Utils.getOrdinal(idx + 1) + " argument of \""
                    + funcName + "()\" call").setAddress(address);
            Logging.report(report);
            return true;
        }
        if (provenance != null && !provenance.isEmpty()) {
            for (Integer originId : provenance.knownOriginIds()) {
                OriginRecord record = TaintMap.getOrigin(originId);
                if (record == null) {
                    continue;
                }
                String srcSymbol = record.symbolName() != null
                        ? record.symbolName()
                        : record.kind().name();
                String srcCtx = record.contextId() != null
                        ? record.contextId().canonicalKey()
                        : "entry";
                CWEReport report = getNewReport("Potential OS Command Injection "
                        + "from source of "
                        + srcSymbol + "(" + srcCtx
                        + ") at " + Utils.getOrdinal(idx + 1) + " argument of \""
                        + funcName + "()\" call").setAddress(address);
                Logging.report(report);
                return true;
            }
        }
        return false;
    }

    boolean checkFunctionParameters(AbsEnv absEnv, Function callee, Address address) {
        return checkFunctionParameters(absEnv, callee, address, resolveAbiAdapter());
    }

    boolean checkFunctionParameters(
            AbsEnv absEnv, Function callee, Address address, GhidraAbiAdapter abiAdapter) {
        if (absEnv == null || callee == null) {
            return false;
        }
        Function resolvedCallee = GhidraAbiAdapter.unwrapThunk(callee);
        String rawName = resolvedCallee != null ? resolvedCallee.getName() : callee.getName();
        String name = normalizeSinkSymbol(rawName);
        if (name == null) {
            name = normalizeSinkSymbol(callee.getName());
        }
        if (name == null) {
            return false;
        }
        int[] paramIndexes = taintDstSymbols.get(name);
        if (paramIndexes == null) {
            return false;
        }

        for (int idx : paramIndexes) {
            KSet ptrKSet = getParamKSet(callee, idx, absEnv, abiAdapter, true);
            if (ptrKSet.isTop()) {
                if (ptrKSet.isTaint() && reportProvenance(
                        ptrKSet.getProvenance(), ptrKSet.getTaints(), idx, name, address)) {
                    return true;
                }
                continue;
            }
            for (AbsVal ptr : ptrKSet) {
                StrTaint strTaint = getStrTaint(ptr, absEnv);
                if (strTaint == null) {
                    continue;
                }
                if (reportProvenance(
                        strTaint.provenance(), strTaint.legacyTaints(), idx, name, address)) {
                    return true;
                }
            }
        }
        return false;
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
                String normName = normalizeSinkSymbol(resolveTargetSymbol(target));
                if (normName == null || callee == null) {
                    continue;
                }
                int[] paramIndexes = taintDstSymbols.get(normName);
                if (paramIndexes == null) {
                    continue;
                }
                for (int idx : paramIndexes) {
                    KSet ptrKSet = getParamKSet(callee, idx, absEnv, abiAdapter, true, CallStage.PRE_CALL);
                    if (ptrKSet.isTop()) {
                        String srcDesc = describeProvenanceSource(ptrKSet.getProvenance(), ptrKSet.getTaints());
                        if (ptrKSet.isTaint() && srcDesc != null) {
                            String msg = "Potential OS Command Injection from source of " + srcDesc
                                    + " at " + Utils.getOrdinal(idx + 1) + " argument of \"" + normName + "()\" call";
                            ctx.emitObservation(ctx.buildObservation(
                                    EvidenceKind.OBSERVATION, "CWE-78", null,
                                    callOpId, callerCtxId, normName + ":ARG" + idx, msg, List.of()));
                        } else if (ptrKSet.getProvenance() != null && ptrKSet.getProvenance().isIncomplete()) {
                            var diag = ctx.emitDiagnostic(
                                    DiagnosticCode.PROVENANCE_BOUND_EXCEEDED,
                                    DiagnosticSeverity.WARNING,
                                    "Incomplete provenance at " + normName + "() argument " + idx,
                                    ScopeId.context(callerCtxId),
                                    callOpId);
                            ctx.emitObservation(ctx.buildObservation(
                                    EvidenceKind.INDETERMINATE, "CWE-78", null,
                                    callOpId, callerCtxId, normName + ":ARG" + idx + ":UNKNOWN_PROVENANCE",
                                    "Indeterminate OS Command Injection due to incomplete provenance at \""
                                            + normName + "()\"",
                                    List.of(diag.diagnosticId())));
                        }
                        continue;
                    }
                    for (AbsVal ptr : ptrKSet) {
                        StrTaint strTaint = getStrTaint(ptr, absEnv);
                        if (strTaint == null) {
                            continue;
                        }
                        String srcDesc = describeProvenanceSource(strTaint.provenance(), strTaint.legacyTaints());
                        if (srcDesc != null) {
                            String msg = "Potential OS Command Injection from source of " + srcDesc
                                    + " at " + Utils.getOrdinal(idx + 1) + " argument of \"" + normName + "()\" call";
                            ctx.emitObservation(ctx.buildObservation(
                                    EvidenceKind.OBSERVATION, "CWE-78", null,
                                    callOpId, callerCtxId, normName + ":ARG" + idx, msg, List.of()));
                        } else if (strTaint.incompleteProvenance()) {
                            var diag = ctx.emitDiagnostic(
                                    DiagnosticCode.PROVENANCE_BOUND_EXCEEDED,
                                    DiagnosticSeverity.WARNING,
                                    "Incomplete provenance at " + normName + "() argument " + idx,
                                    ScopeId.context(callerCtxId),
                                    callOpId);
                            ctx.emitObservation(ctx.buildObservation(
                                    EvidenceKind.INDETERMINATE, "CWE-78", null,
                                    callOpId, callerCtxId, normName + ":ARG" + idx + ":UNKNOWN_PROVENANCE",
                                    "Indeterminate OS Command Injection due to incomplete provenance at \""
                                            + normName + "()\"",
                                    List.of(diag.diagnosticId())));
                        }
                    }
                }
            }
        }
        return ctx.toResult(DESCRIPTOR);
    }

    private static String describeProvenanceSource(ProvenanceSet provenance, long taints) {
        List<Source> taintSourceList = TaintMap.getTaintSourceList(taints);
        for (Source taintSource : taintSourceList) {
            String srcFnName = taintSource.getFunction() != null ? taintSource.getFunction().getName() : "unknown";
            String srcCtxStr = taintSource.getContext() != null ? taintSource.getContext().toString() : "entry";
            return srcFnName + "(" + srcCtxStr + ")";
        }
        if (provenance != null && !provenance.isEmpty()) {
            for (Integer originId : provenance.knownOriginIds()) {
                OriginRecord record = TaintMap.getOrigin(originId);
                if (record == null) {
                    continue;
                }
                String srcSymbol = record.symbolName() != null ? record.symbolName() : record.kind().name();
                String srcCtx = record.contextId() != null ? record.contextId().canonicalKey() : "entry";
                return srcSymbol + "(" + srcCtx + ")";
            }
        }
        return null;
    }

    @Override
    public boolean check() {
        if (GlobalState.flatAPI == null || GlobalState.currentProgram == null) {
            return false;
        }
        GhidraAbiAdapter abiAdapter = resolveAbiAdapter();
        boolean hasWarning = false;
        for (Reference reference : Utils.getReferences(new ArrayList<>(taintDstSymbols.keySet()))) {
            Address toAddress = reference.getToAddress();
            Address fromAddress = reference.getFromAddress();
            Function callee = GlobalState.flatAPI.getFunctionAt(toAddress);
            Function caller = GlobalState.flatAPI.getFunctionContaining(fromAddress);
            if (callee == null || caller == null) {
                continue;
            }
            Logging.debug(fromAddress + " -> " + toAddress + " " + callee.getName());
            for (Context context : getContextsForFunction(caller)) {
                AbsEnv absEnv = context.getAbsEnvIn().get(fromAddress);
                if (absEnv == null) {
                    continue;
                }
                hasWarning |= checkFunctionParameters(absEnv, callee, fromAddress, abiAdapter);
            }
        }
        return hasWarning;
    }
}
