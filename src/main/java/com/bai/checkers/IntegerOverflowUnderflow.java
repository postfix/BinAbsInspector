package com.bai.checkers;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.LocationId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.ProvenanceSet.Membership;
import com.bai.env.TaintMap;
import com.bai.env.TaintMap.OriginRecord;
import com.bai.env.TaintMap.Source;
import com.bai.env.funcs.externalfuncs.FgetcFunction;
import com.bai.env.funcs.externalfuncs.FgetsFunction;
import com.bai.env.funcs.externalfuncs.FscanfFunction;
import com.bai.env.funcs.externalfuncs.GetcFunction;
import com.bai.env.funcs.externalfuncs.GetenvFunction;
import com.bai.env.funcs.externalfuncs.GetsFunction;
import com.bai.env.funcs.externalfuncs.RandFunction;
import com.bai.env.funcs.externalfuncs.ReadFunction;
import com.bai.env.funcs.externalfuncs.RecvFunction;
import com.bai.env.funcs.externalfuncs.ScanfFunction;
import com.bai.env.funcs.externalfuncs.SscanfFunction;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.util.CWEReport;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Post-convergence and legacy detector for CWE-190 (Integer Overflow) and CWE-191 (Integer Underflow).
 */
public class IntegerOverflowUnderflow extends CheckerBase {

    public static final String CHECKER_ID = "integer_overflow_underflow";
    public static final String CWE190 = "CWE190"; // Integer Overflow
    public static final String CWE191 = "CWE191"; // Integer Underflow
    public static final String VERSION = "0.1";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            VERSION,
            "Integer overflow and underflow detector for CWE-190 and CWE-191 with qualified input provenance.",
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

    public IntegerOverflowUnderflow() {
        super("IntegerOverflowUnderflow", VERSION);
        this.description = DESCRIPTOR.description();
    }

    @Override
    public CheckerDescriptor descriptor() {
        return DESCRIPTOR;
    }

    @Override
    public boolean usesOpFactStream() {
        return true;
    }

    @Override
    public void onOpFact(FinalizedOpFact fact, CheckerContext ctx) {
        if (fact == null || ctx == null) {
            return;
        }
        for (OverflowFinding finding : evaluateOpFact(fact)) {
            LocationId loc = fact.opId() != null
                    ? fact.opId()
                    : (finding.address() != null
                    ? toNativeOpId(finding.address(), fact.opIndex())
                    : new FunctionId("ram", "0x0"));
            ContextId ctxId = ResolvedCallSiteIndex.toContextId(
                    finding.context() != null ? finding.context() : fact.context());
            ScopeId scope = ctxId != null
                    ? ScopeId.context(ctxId)
                    : (fact.scopeId() != null ? fact.scopeId() : ScopeId.run());
            List<String> diagIds = List.of();
            if (finding.diagnosticCode() != null) {
                var diag = ctx.emitDiagnostic(
                        finding.diagnosticCode(),
                        DiagnosticSeverity.WARNING,
                        finding.details(),
                        scope,
                        loc);
                diagIds = List.of(diag.diagnosticId());
            }
            String formattedCwe = CWE190.equals(finding.cwe()) ? "CWE-190" : "CWE-191";
            String targetKey = formattedCwe
                    + (finding.diagnosticCode() != null ? ":" + finding.diagnosticCode().name() : ":ARITH");
            ctx.emitObservation(ctx.buildObservation(
                    finding.evidenceKind(),
                    formattedCwe,
                    null,
                    loc,
                    ctxId,
                    targetKey,
                    finding.details(),
                    diagIds));
        }
    }

    @Override
    public CheckerExecutionResult evaluate(CheckerContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        if (!ctx.opFactsStreamed() && ctx.nativeFacts() != null) {
            CheckerRunner.streamReplayAllContexts(ctx.nativeFacts(), fact -> onOpFact(fact, ctx));
        }
        return ctx.toResult(DESCRIPTOR);
    }

    @Override
    public boolean check() {
        int before = Logging.getCWEReports().size();
        CheckerManager.runLegacyPostConvergenceCheckers();
        return Logging.getCWEReports().size() > before;
    }

    /**
     * Immutable finding produced by post-convergence integer overflow/underflow evaluation.
     */
    public record OverflowFinding(
            String cwe,
            EvidenceKind evidenceKind,
            DiagnosticCode diagnosticCode,
            Address address,
            Context context,
            String details) {
    }

    private static final Set<String> taintSourceFunctionNames = new HashSet<>();

    static {
        taintSourceFunctionNames.addAll(ScanfFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(SscanfFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(FscanfFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(FgetsFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(FgetcFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(RandFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(RecvFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(ReadFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(GetcFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(GetsFunction.getStaticSymbols());
        taintSourceFunctionNames.addAll(GetenvFunction.getStaticSymbols());
    }

    /**
     * Returns {@code true} if {@code symbolName} (normalized) matches a qualified input taint source.
     *
     * @param symbolName raw or canonical external function symbol name.
     * @return {@code true} when qualified as a taint source.
     */
    public static boolean isQualifiedInputSource(String symbolName) {
        if (symbolName == null || symbolName.isBlank()) {
            return false;
        }
        String candidate = symbolName.trim();
        if (taintSourceFunctionNames.contains(candidate)) {
            return true;
        }
        if (candidate.startsWith("__imp_")) {
            candidate = candidate.substring("__imp_".length());
        }
        int atIdx = candidate.indexOf('@');
        if (atIdx > 0) {
            candidate = candidate.substring(0, atIdx);
        }
        if (taintSourceFunctionNames.contains(candidate)) {
            return true;
        }
        return candidate.startsWith("_")
                && taintSourceFunctionNames.contains(candidate.substring(1));
    }

    private static boolean isQualifiedInputOrigin(OriginRecord record) {
        return record != null && isQualifiedInputSource(record.symbolName());
    }

    private static CWEReport getOverflowNewReport(String details) {
        return new CWEReport(CWE190, VERSION, details);
    }

    private static CWEReport getUnderflowNewReport(String details) {
        return new CWEReport(CWE191, VERSION, details);
    }

    /**
     * Evaluates a finalized P-code operation fact for integer overflow ({@code INT_ADD}, {@code INT_MULT},
     * {@code INT_LEFT}) or underflow ({@code INT_SUB}, unary {@code INT_2COMP}) using {@link ProvenanceSet}
     * with legacy {@link TaintMap} fallback.
     *
     * @param fact finalized operation fact.
     * @return immutable list of overflow/underflow findings.
     */
    public static List<OverflowFinding> evaluateOpFact(FinalizedOpFact fact) {
        if (fact == null) {
            return List.of();
        }
        int opcode = fact.opcode();
        Boolean isOverflow = classifyOpcode(opcode);
        if (isOverflow == null) {
            return List.of();
        }

        List<KSet> inputs = fact.inputValues();
        KSet op1 = !inputs.isEmpty() ? inputs.get(0) : resolveOperand(fact, 0);
        KSet op2 = inputs.size() > 1 ? inputs.get(1) : resolveOperand(fact, 1);

        boolean top1 = op1 != null && op1.isTop();
        boolean top2 = op2 != null && op2.isTop();
        if (!(top1 || top2)) {
            return List.of();
        }
        boolean taint1 = op1 != null && op1.isTaint();
        boolean taint2 = op2 != null && op2.isTaint();
        if (!(taint1 || taint2)) {
            return List.of();
        }

        Address address = fact.instructionAddress();
        if (address == null && fact.pcodeOp() != null) {
            address = Utils.getAddress(fact.pcodeOp());
        }
        Context context = fact.context();
        String callerName = resolveCallerName(fact, address);

        OverflowFinding finding = evaluateOperandPair(op1, op2, callerName, address, context, isOverflow);
        return finding != null ? List.of(finding) : List.of();
    }

    /**
     * Replays converged {@link Context}s read-only and evaluates all arithmetic operations for CWE-190 / CWE-191.
     *
     * @param contexts converged contexts after {@code InterSolver.run()}.
     * @return immutable list of overflow/underflow findings.
     */
    public static List<OverflowFinding> evaluateConvergedContexts(Collection<Context> contexts) {
        return CheckerManager.collectPostConvergenceIntegerFindings(contexts);
    }

    /**
     * Forwards strictly definite {@link EvidenceKind#OBSERVATION} findings into {@link Logging#report(CWEReport)},
     * never emitting {@link EvidenceKind#INDETERMINATE} records in legacy report output.
     *
     * @param findings findings to filter and report.
     */
    public static void reportDefiniteFindings(List<OverflowFinding> findings) {
        if (findings == null) {
            return;
        }
        for (OverflowFinding finding : findings) {
            if (finding.evidenceKind() != EvidenceKind.OBSERVATION) {
                continue;
            }
            CWEReport report = CWE190.equals(finding.cwe())
                    ? getOverflowNewReport(finding.details())
                    : getUnderflowNewReport(finding.details());
            report = report.setAddress(finding.address());
            Logging.report(report);
        }
    }

    private static Boolean classifyOpcode(int opcode) {
        return switch (opcode) {
            case PcodeOp.INT_ADD, PcodeOp.INT_MULT, PcodeOp.INT_LEFT -> Boolean.TRUE;
            case PcodeOp.INT_SUB, PcodeOp.INT_2COMP -> Boolean.FALSE;
            default -> null;
        };
    }

    private static KSet resolveOperand(FinalizedOpFact fact, int index) {
        PcodeOp op = fact.pcodeOp();
        AbsEnv preEnv = fact.preEnv();
        if (op == null || preEnv == null || op.getNumInputs() <= index) {
            return null;
        }
        Varnode vn = op.getInput(index);
        if (vn == null || vn.isConstant()) {
            return null;
        }
        ALoc aLoc = ALoc.getALoc(vn);
        return aLoc == null ? null : preEnv.get(aLoc);
    }

    private static String resolveCallerName(FinalizedOpFact fact, Address address) {
        if (fact.function() != null) {
            return fact.function().getName();
        }
        if (fact.context() != null && fact.context().getFunction() != null) {
            return fact.context().getFunction().getName();
        }
        if (address != null && GlobalState.flatAPI != null) {
            Function caller = GlobalState.flatAPI.getFunctionContaining(address);
            if (caller != null) {
                return caller.getName();
            }
        }
        return "unknown";
    }

    private static OverflowFinding evaluateOperandPair(
            KSet op1, KSet op2, String callerName, Address address, Context context, boolean isOverflow) {
        OverflowFinding f1 = evaluateSingleOperand(op1, callerName, address, context, isOverflow);
        if (f1 != null && f1.evidenceKind() == EvidenceKind.OBSERVATION) {
            return f1;
        }
        OverflowFinding f2 = evaluateSingleOperand(op2, callerName, address, context, isOverflow);
        if (f2 != null && f2.evidenceKind() == EvidenceKind.OBSERVATION) {
            return f2;
        }
        return f1 != null ? f1 : f2;
    }

    private static OverflowFinding evaluateSingleOperand(
            KSet op, String callerName, Address address, Context context, boolean isOverflow) {
        if (op == null || !op.isTaint()) {
            return null;
        }
        String cwe = isOverflow ? CWE190 : CWE191;
        String type = isOverflow ? "Integer Overflow" : "Integer Underflow";
        ProvenanceSet prov = op.getProvenance();
        if (prov != null) {
            Membership membership = prov.matchesMembership(IntegerOverflowUnderflow::isQualifiedInputOrigin);
            if (membership == Membership.PRESENT) {
                for (Integer originId : prov.knownOriginIds()) {
                    OriginRecord rec = TaintMap.getOrigin(originId);
                    if (isQualifiedInputOrigin(rec)) {
                        String ctxDesc = rec.contextId() != null ? rec.contextId().canonicalKey() : "entry";
                        String details = "Potential " + type + " due to tainted input from source of "
                                + rec.symbolName() + "(" + ctxDesc + ") at inside of \"" + callerName + "()\"";
                        return new OverflowFinding(cwe, EvidenceKind.OBSERVATION, null, address, context, details);
                    }
                }
            }
            if (membership == Membership.UNKNOWN) {
                DiagnosticCode code = prov.getDiagnosticCodes().isEmpty()
                        ? DiagnosticCode.PROVENANCE_BOUND_EXCEEDED
                        : prov.getDiagnosticCodes().iterator().next();
                String details = "Potential " + type + " with incomplete provenance (" + code
                        + ") at inside of \"" + callerName + "()\"";
                return new OverflowFinding(
                        cwe, EvidenceKind.INDETERMINATE, code, address, context, details);
            }
        }

        List<Source> taintSourceList = TaintMap.getTaintSourceList(op.getTaints());
        for (Source taintSource : taintSourceList) {
            if (taintSource.getFunction() == null
                    || !isQualifiedInputSource(taintSource.getFunction().getName())) {
                continue;
            }
            String ctxStr = taintSource.getContext() != null ? taintSource.getContext().toString() : "entry";
            String details = "Potential " + type + " due to tainted input from source of "
                    + taintSource.getFunction().getName() + "(" + ctxStr
                    + ") at inside of \"" + callerName + "()\"";
            return new OverflowFinding(cwe, EvidenceKind.OBSERVATION, null, address, context, details);
        }
        return null;
    }

    /**
     * Checks whether operands of an arithmetic P-code operation carry tainted {@code TOP} input provenance
     * and reports {@code CWE190} or {@code CWE191}. Unary-safe when {@code op2} is {@code null}.
     *
     * @param op1 first operand {@link KSet} (nullable).
     * @param op2 second operand {@link KSet} (nullable for unary ops such as {@code INT_2COMP}).
     * @param pcode arithmetic P-code op.
     * @param isOverflow {@code true} for overflow ({@code CWE190}), {@code false} for underflow ({@code CWE191}).
     * @return {@code true} if a definite taint finding was reported, {@code false} otherwise.
     */
    public static boolean checkTaint(KSet op1, KSet op2, PcodeOp pcode, boolean isOverflow) {
        boolean top1 = op1 != null && op1.isTop();
        boolean top2 = op2 != null && op2.isTop();
        if (!(top1 || top2)) {
            return false;
        }
        boolean taint1 = op1 != null && op1.isTaint();
        boolean taint2 = op2 != null && op2.isTaint();
        if (!(taint1 || taint2)) {
            return false;
        }
        if (pcode == null || GlobalState.flatAPI == null) {
            return false;
        }
        Address address = Utils.getAddress(pcode);
        Function caller = GlobalState.flatAPI.getFunctionContaining(address);
        if (caller == null) {
            Logging.error("Cannot find function containing the possibly tainted integer operation: " + address);
            return false;
        }
        OverflowFinding finding = evaluateOperandPair(op1, op2, caller.getName(), address, null, isOverflow);
        if (finding != null && finding.evidenceKind() == EvidenceKind.OBSERVATION) {
            reportDefiniteFindings(List.of(finding));
            return true;
        }
        return false;
    }
}
