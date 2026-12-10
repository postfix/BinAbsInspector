package com.bai.checkers;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.TaintMap.OriginKind;
import com.bai.env.TaintMap.OriginRecord;
import com.bai.env.TaintMap.Source;
import com.bai.env.region.RegionBase;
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
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * CWE-134: Use of Externally-Controlled Format String
 */
public class CWE134 extends CheckerBase {

    public static final String CHECKER_ID = "cwe134";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            "0.1",
            "Use of Externally-Controlled Format String.",
            CheckerDescriptor.ALL_PROFILES,
            Set.<CapabilityId>of(),
            EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.DOMAIN,
                    NativeObligationId.CONVERGENCE,
                    NativeObligationId.PROVENANCE),
            false,
            null);

    public CWE134() {
        super("CWE134", "0.1");
        description = "Use of Externally-Controlled Format String: The software uses a function that "
                + "accepts a format string as an argument, but the format string originates from an external source.";
    }

    @Override
    public CheckerDescriptor descriptor() {
        return DESCRIPTOR;
    }

    private static final Map<String, Integer> interestingSymbols = Map.ofEntries(
            Map.entry("printf", 0),
            Map.entry("sprintf", 1),
            Map.entry("snprintf", 2),
            Map.entry("fprintf", 1),
            Map.entry("scanf", 0),
            Map.entry("__isoc99_scanf", 0),
            Map.entry("__iso99_scanf", 0),
            Map.entry("sscanf", 1),
            Map.entry("__isoc99_sscanf", 1),
            Map.entry("__iso99_sscanf", 1),
            Map.entry("vprintf", 0),
            Map.entry("vfprintf", 1)
    );

    private static boolean isAbsValWriteable(AbsVal ptr) {
        return isAbsValWriteable(ptr, GlobalState.currentProgram);
    }

    private static boolean isAbsValWriteable(AbsVal ptr, Program program) {
        RegionBase region = ptr.getRegion();
        if (region.isLocal() || region.isHeap()) {
            return true;
        }
        if (region.isGlobal() && !ptr.isBigVal() && program != null) {
            AddressSpace defaultSpace = program.getAddressFactory().getDefaultAddressSpace();
            Address address = defaultSpace != null ? defaultSpace.getAddress(ptr.getValue()) : null;
            MemoryBlock memoryBlock = address != null ? program.getMemory().getBlock(address) : null;
            if (memoryBlock == null) {
                return false;
            }
            return memoryBlock.isWrite();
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
        Program program = facts.readOnlyRunContext() != null
                ? facts.readOnlyRunContext().program()
                : null;
        Function entryFn = facts.entryFunction();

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
                if (hasEntryTaint(argKSet, entryFn)) {
                    ctx.emitObservation(ctx.buildObservation(
                            EvidenceKind.OBSERVATION,
                            "CWE-134",
                            null,
                            callOpId,
                            callerCtxId,
                            normName + ":FMT_TAINT",
                            "Potentially externally controlled format string from source of \"argv\" to \""
                                    + normName + "()\"",
                            List.of()));
                    continue;
                }
                if (argKSet.getProvenance() != null && argKSet.getProvenance().isIncomplete()) {
                    var diag = ctx.emitDiagnostic(
                            DiagnosticCode.PROVENANCE_BOUND_EXCEEDED,
                            DiagnosticSeverity.WARNING,
                            "Incomplete provenance for format string at " + normName + "()",
                            ScopeId.context(callerCtxId),
                            callOpId);
                    ctx.emitObservation(ctx.buildObservation(
                            EvidenceKind.INDETERMINATE,
                            "CWE-134",
                            null,
                            callOpId,
                            callerCtxId,
                            normName + ":FMT_UNKNOWN_PROVENANCE",
                            "Indeterminate format string provenance at \"" + normName + "()\"",
                            List.of(diag.diagnosticId())));
                    continue;
                }
                if (!argKSet.isNormal()) {
                    continue;
                }
                for (AbsVal argAbsVal : argKSet) {
                    if (isAbsValWriteable(argAbsVal, program)) {
                        ctx.emitObservation(ctx.buildObservation(
                                EvidenceKind.OBSERVATION,
                                "CWE-134",
                                null,
                                callOpId,
                                callerCtxId,
                                normName + ":FMT_WRITABLE",
                                "Potentially externally controlled format string \"" + normName + "()\" call",
                                List.of()));
                        break;
                    }
                }
            }
        }
        return ctx.toResult(DESCRIPTOR);
    }

    private static boolean hasEntryTaint(KSet argKSet, Function entryFn) {
        if (argKSet == null || !argKSet.isTaint()) {
            return false;
        }
        ProvenanceSet prov = argKSet.getProvenance();
        if (prov != null && !prov.isEmpty()) {
            for (Integer originId : prov.knownOriginIds()) {
                OriginRecord rec = TaintMap.getOrigin(originId);
                if (rec != null && rec.kind() == OriginKind.ENTRY_ARG) {
                    return true;
                }
            }
        }
        for (Source src : TaintMap.getTaintSourceList(argKSet.getTaints())) {
            if (src.getFunction() != null && src.getFunction().equals(entryFn)) {
                return true;
            }
        }
        return false;
    }

    private boolean isTaintSourceFromEntry(Source source) {
        return source.getFunction().equals(GlobalState.eEntryFunction);
    }

    private boolean checkFunctionParameters(Context context, AbsEnv absEnv, Function callee, Address address) {
        String name = callee.getName();
        int paramIndex = interestingSymbols.get(name);
        Logging.debug("Processing argument " + paramIndex + " at " + name + "()");
        if (callee.getParameterCount() < paramIndex) {
            Logging.debug("Not enough parameters for \"" + name + "()\" function");
            return false;
        }
        boolean result = false;
        KSet argKSet = getParamKSet(callee, paramIndex, absEnv);
        if (argKSet.isTaint()) {
            long taints = argKSet.getTaints();
            List<Source> taintSourceList = TaintMap.getTaintSourceList(taints);
            for (TaintMap.Source taintSource : taintSourceList) {
                if (isTaintSourceFromEntry(taintSource)) {
                    Logging.debug("*argv appears in argument!");
                    CWEReport report = getNewReport(
                            "Potentially externally controlled format string from source of \"argv\" to \""
                                    + name + "()\"").setAddress(address);
                    Logging.report(report);
                    return true;
                }
            }
        }
        if (!argKSet.isNormal()) {
            return false;
        }
        Logging.debug("KSet for argument: " + argKSet);
        for (AbsVal argAbsVal : argKSet) {
            if (!isAbsValWriteable(argAbsVal)) {
                Logging.debug("Argument is not writeable: " + argAbsVal);
                continue;
            }
            Logging.debug("Argument is writeable: " + argAbsVal);
            CWEReport report = getNewReport("Potentially externally controlled format string \""
                    + name + "()\" call").setAddress(address);
            Logging.report(report);
            result = true;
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
                for (Context context : getContextsForFunction(caller)) {
                    AbsEnv absEnv = context.getAbsEnvIn().get(fromAddress);
                    if (absEnv == null) {
                        continue;
                    }
                    hasWarning |= checkFunctionParameters(context, absEnv, callee, fromAddress);
                }
            }
        } catch (Exception exception) {
            exception.printStackTrace();
        }
        return hasWarning;
    }

}
