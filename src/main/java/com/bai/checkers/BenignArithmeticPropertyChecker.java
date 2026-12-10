package com.bai.checkers;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.ALoc;
import com.bai.env.AbsVal;
import com.bai.env.KSet;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FinalizedOpFact.FactKind;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.util.Architecture;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Qualified reference slice-using checker ({@code checker_id = "benign_arithmetic_property"})
 * matching non-SP/non-PC {@code INT_ADD} operations producing singleton {@code Global}-region
 * constants, requesting backward {@code DATA} slices during {@code DEPENDENCIES}, and emitting
 * canonical {@link AnalysisReport.Observation} records during {@code CHECKING} (§8).
 */
public class BenignArithmeticPropertyChecker extends CheckerBase {

    public static final String CHECKER_ID = "benign_arithmetic_property";
    public static final String VERSION = "0.1";
    public static final String RULE_TAG = "BENIGN_ARITH_CONST";
    public static final String SCOPE_NOTE =
            "Matches non-SP/non-PC INT_ADD operations producing singleton Global-region constants "
                    + "with FUNCTION-scope backward DATA slices.";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            VERSION,
            "Reference slice-using checker verifying backward DATA slices from constant INT_ADD operations.",
            CheckerDescriptor.ALL_PROFILES,
            EnumSet.of(CapabilityId.S01, CapabilityId.S03, CapabilityId.S04, CapabilityId.S06),
            EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.CONVERGENCE),
            true,
            SCOPE_NOTE);

    public BenignArithmeticPropertyChecker() {
        super(RULE_TAG, VERSION);
        this.description = DESCRIPTOR.description();
    }

    @Override
    public CheckerDescriptor descriptor() {
        return DESCRIPTOR;
    }

    @Override
    public List<SliceRequest> collectSliceRequests(FinalizedOpFact fact, ReadOnlyRunContext runContext) {
        if (!isConstantGlobalIntAddTrigger(fact, runContext)) {
            return List.of();
        }
        FunctionId fnId = resolveFunctionId(fact);
        if (fnId == null) {
            return List.of();
        }
        ScopeId scope = ScopeId.function(fnId);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(fact.context());
        String requestId = buildRequestId(fact.opId(), scope, ctxId);
        SliceRequest request = new SliceRequest(
                requestId,
                CHECKER_ID,
                fact.opId(),
                scope,
                SliceDirection.BACKWARD,
                SliceRelations.DATA,
                null);
        return List.of(request);
    }

    @Override
    public CheckerExecutionResult evaluate(CheckerContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        ReadOnlyRunContext runContext = ctx.nativeFacts() != null
                ? ctx.nativeFacts().readOnlyRunContext()
                : null;
        for (FinalizedOpFact trigger : ctx.matchedTriggers()) {
            if (trigger == null || trigger.opId() == null) {
                continue;
            }
            KSet out = trigger.outputValue();
            if (out == null || !out.isNormal() || !out.isSingleton()) {
                continue;
            }
            AbsVal val = out.iterator().next();
            if (val == null || val.getRegion() == null || !val.getRegion().isGlobal() || val.isBigVal()) {
                continue;
            }
            long constValue = val.getValue();
            String constHex = "0x" + Long.toHexString(constValue);
            ContextId ctxId = ResolvedCallSiteIndex.toContextId(trigger.context());

            List<SliceRequest> requests = ctx.triggerSliceRequests(trigger);
            if (requests.isEmpty()) {
                requests = collectSliceRequests(trigger, runContext);
            }
            for (SliceRequest req : requests) {
                Optional<AnalysisReport.SliceResultEntry> maybeSlice = ctx.frozenSliceResult(req);
                if (maybeSlice.isEmpty()) {
                    ctx.emitObservation(ctx.buildObservation(
                            EvidenceKind.INDETERMINATE,
                            null,
                            RULE_TAG,
                            trigger.opId(),
                            ctxId,
                            constHex,
                            "Constant INT_ADD " + constHex + " missing backward DATA slice result for "
                                    + req.requestId(),
                            List.of()));
                    continue;
                }
                AnalysisReport.SliceResultEntry slice = maybeSlice.get();
                List<String> sortedMembers = slice.members().stream()
                        .map(Identities.LocationId::canonicalKey)
                        .distinct()
                        .sorted()
                        .toList();
                String message = "Constant INT_ADD value=" + constHex
                        + ", backward DATA slice members (" + sortedMembers.size() + "): ["
                        + String.join(", ", sortedMembers) + "]";
                ctx.emitObservation(ctx.buildObservation(
                        EvidenceKind.OBSERVATION,
                        null,
                        RULE_TAG,
                        trigger.opId(),
                        ctxId,
                        constHex,
                        message,
                        slice.diagnosticIds()));
            }
        }
        return ctx.toResult(DESCRIPTOR);
    }

    @Override
    public boolean check() {
        // Strict slice-using reference checker has no legacy pre-Phase-4 GlobalState mode.
        return false;
    }

    /**
     * Returns {@code true} iff {@code fact} is a non-SP/non-PC {@code INT_ADD} operation
     * whose converged output is a singleton {@code Global}-region non-big constant.
     */
    public static boolean isConstantGlobalIntAddTrigger(
            FinalizedOpFact fact, ReadOnlyRunContext runContext) {
        if (fact == null
                || fact.kind() != FactKind.PCODE_OP
                || fact.opcode() != PcodeOp.INT_ADD
                || fact.opId() == null) {
            return false;
        }
        if (touchesSpOrPc(fact, runContext)) {
            return false;
        }
        KSet out = fact.outputValue();
        if (out == null || !out.isNormal() || !out.isSingleton()) {
            return false;
        }
        AbsVal val = out.iterator().next();
        return val != null
                && val.getRegion() != null
                && val.getRegion().isGlobal()
                && !val.isBigVal();
    }

    private static boolean touchesSpOrPc(FinalizedOpFact fact, ReadOnlyRunContext runContext) {
        Architecture arch = runContext != null ? runContext.architecture() : null;
        if (arch == null) {
            return false;
        }
        int spOffset = arch.getSpIndex();
        int pcOffset = arch.getPcIndex();
        int ptrBytes = Math.max(1, arch.getDefaultPointerSize());

        PcodeOp op = fact.pcodeOp();
        if (op != null) {
            Varnode out = op.getOutput();
            if (isSpOrPcVarnode(out, spOffset, pcOffset, ptrBytes)) {
                return true;
            }
            for (int i = 0; i < op.getNumInputs(); i++) {
                if (isSpOrPcVarnode(op.getInput(i), spOffset, pcOffset, ptrBytes)) {
                    return true;
                }
            }
        }
        for (ALoc aLoc : fact.writtenALocs()) {
            if (isSpOrPcALoc(aLoc, spOffset, pcOffset, ptrBytes)) {
                return true;
            }
        }
        for (ALoc aLoc : fact.readALocs()) {
            if (isSpOrPcALoc(aLoc, spOffset, pcOffset, ptrBytes)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isSpOrPcVarnode(Varnode vn, int spOffset, int pcOffset, int ptrBytes) {
        if (vn == null || !vn.isRegister()) {
            return false;
        }
        long start = vn.getOffset();
        long end = start + Math.max(1, vn.getSize());
        return rangesOverlap(start, end, spOffset, spOffset + ptrBytes)
                || rangesOverlap(start, end, pcOffset, pcOffset + ptrBytes);
    }

    private static boolean isSpOrPcALoc(ALoc aLoc, int spOffset, int pcOffset, int ptrBytes) {
        if (aLoc == null || aLoc.getRegion() == null || !aLoc.getRegion().isReg()) {
            return false;
        }
        long start = aLoc.getBegin();
        long end = start + Math.max(1, aLoc.getLen());
        return rangesOverlap(start, end, spOffset, spOffset + ptrBytes)
                || rangesOverlap(start, end, pcOffset, pcOffset + ptrBytes);
    }

    private static boolean rangesOverlap(long aStart, long aEnd, long bStart, long bEnd) {
        return aStart < bEnd && bStart < aEnd;
    }

    private static FunctionId resolveFunctionId(FinalizedOpFact fact) {
        if (fact.function() != null) {
            FunctionId id = ResolvedCallSiteIndex.toFunctionId(fact.function());
            if (id != null) {
                return id;
            }
        }
        if (fact.context() != null && fact.context().getFunction() != null) {
            FunctionId id = ResolvedCallSiteIndex.toFunctionId(fact.context().getFunction());
            if (id != null) {
                return id;
            }
        }
        if (fact.scopeId() != null) {
            if (fact.scopeId().functionId() != null) {
                return fact.scopeId().functionId();
            }
            if (fact.scopeId().contextId() != null) {
                return fact.scopeId().contextId().functionId();
            }
        }
        return null;
    }

    private static String buildRequestId(NativeOpId opId, ScopeId scope, ContextId ctxId) {
        String ctxPart = ctxId != null ? ctxId.canonicalKey() : scope.canonicalKey();
        return "benign_arith|" + ctxPart + "|" + opId.canonicalKey();
    }
}
