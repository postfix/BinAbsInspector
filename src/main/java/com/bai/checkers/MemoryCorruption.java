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
import com.bai.env.AbsVal;
import com.bai.env.AccessExtent;
import com.bai.env.AccessExtent.LocalAccessKind;
import com.bai.env.Context;
import com.bai.env.HeapStateMap;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.KSet;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.funcs.externalfuncs.FreeFunction;
import com.bai.env.funcs.externalfuncs.VarArgsFunctionBase;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FinalizedOpFact.FactKind;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.util.CWEReport;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Post-convergence and legacy detector for memory corruption weaknesses:
 * CWE-119, CWE-125, CWE-415, CWE-416, CWE-476, and CWE-787.
 */
public class MemoryCorruption extends CheckerBase {

    public static final String CHECKER_ID = "memory_corruption";
    public static final int TYPE_READ = 0;
    public static final int TYPE_WRITE = 1;
    public static final int TYPE_ARGS = 2;

    public static final String CWE119 = "CWE119"; // Buffer Overflow (Generic case)
    public static final String CWE125 = "CWE125"; // Out-of-bounds Read
    public static final String CWE415 = "CWE415"; // Double Free
    public static final String CWE416 = "CWE416"; // Use After Free
    public static final String CWE476 = "CWE476"; // NULL Pointer Dereference
    public static final String CWE787 = "CWE787"; // Out-of-bounds Write
    public static final String VERSION = "0.1";

    /**
     * Explicit scope note documenting frame-bounds-only guarantees for {@link Local} accesses.
     */
    public static final String SCOPE_NOTE =
            "Local stack bounds checking validates against Local.frameExtent only "
                    + "(FIXED_SCALAR_SLOT passes within frame bounds); intra-frame sub-object extents "
                    + "(INDEXED_OR_MULTI_LOCAL, MODELED_BUFFER_API) are UNKNOWN_OBJECT_EXTENT "
                    + "and reported as INDETERMINATE with UNKNOWN_SUBOBJECT_EXTENT.";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            VERSION,
            "Memory corruption detector for CWE-119, CWE-125, CWE-415, CWE-416, CWE-476, and CWE-787.",
            CheckerDescriptor.ALL_PROFILES,
            Set.<CapabilityId>of(),
            EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.DOMAIN,
                    NativeObligationId.CONVERGENCE,
                    NativeObligationId.MODELS),
            false,
            SCOPE_NOTE);

    public MemoryCorruption() {
        super("MemoryCorruption", VERSION);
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
        GhidraAbiAdapter abiAdapter = (ctx.nativeFacts() != null
                && ctx.nativeFacts().readOnlyRunContext() != null)
                ? ctx.nativeFacts().readOnlyRunContext().abiAdapter()
                : CheckerBase.resolveAbiAdapter();
        EvaluationSummary summary = evaluateOpFact(fact, abiAdapter);
        for (MemoryFinding finding : summary.findings()) {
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
            String formattedCwe = formatCweTag(finding.cwe());
            String regionTag = finding.extent() != null && finding.extent().getRegion() != null
                    ? finding.extent().getRegion().getClass().getSimpleName()
                    : "PTR";
            String targetKey = formattedCwe
                    + (finding.diagnosticCode() != null ? ":" + finding.diagnosticCode().name() : "")
                    + ":" + regionTag;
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

    private static String formatCweTag(String cwe) {
        if (cwe == null || cwe.isBlank()) {
            return null;
        }
        if (cwe.startsWith("CWE-")) {
            return cwe;
        }
        if (cwe.startsWith("CWE") && cwe.length() > 3) {
            return "CWE-" + cwe.substring(3);
        }
        return cwe;
    }

    /**
     * Immutable finding produced by post-convergence memory corruption evaluation.
     */
    public record MemoryFinding(
            String cwe,
            EvidenceKind evidenceKind,
            DiagnosticCode diagnosticCode,
            Address address,
            Context context,
            String details,
            AccessExtent extent) {
    }

    /**
     * Post-convergence evaluation summary including findings, incompleteness flag, and {@code scopeNote}.
     */
    public record EvaluationSummary(
            List<MemoryFinding> findings,
            boolean incomplete,
            String scopeNote) {
    }

    private static final Map<String, List<Integer>> nullPointerDeferenceCallWhiteListMap = new HashMap<>();

    /**
     * Returns the explicit scope note describing {@code Local} bounds semantics.
     *
     * @return the scope note string.
     */
    public static String getScopeNote() {
        return SCOPE_NOTE;
    }

    private static int getSafeUnitCnt() {
        return GlobalState.arch != null && GlobalState.arch.isX86() ? 1 : 0;
    }

    private static boolean isFreeCall(Function callee, int type) {
        if (type != TYPE_ARGS || callee == null) {
            return false;
        }
        String name = normalizeMemorySymbolName(callee.getName(false));
        return isFreeSymbolName(name);
    }

    private static boolean isFreeSymbolName(String symbolName) {
        if (symbolName == null || symbolName.isBlank()) {
            return false;
        }
        String norm = normalizeMemorySymbolName(symbolName);
        return FreeFunction.getStaticSymbols().contains(norm) || "HeapFree".equals(norm);
    }

    private static String normalizeMemorySymbolName(String rawName) {
        if (rawName == null) {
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
        return candidate;
    }

    private static HeapDescriptor resolveHeapDescriptor(Heap heap, AbsEnv env) {
        if (env != null && env.getHeapStateMap() != null) {
            HeapDescriptor desc = env.getHeapStateMap().get(heap);
            if (desc != null) {
                return desc;
            }
        }
        LifetimeState state = heap.isValid() ? LifetimeState.ALLOCATED : LifetimeState.FREED;
        long size = heap.getSize() >= 0L ? heap.getSize() : HeapDescriptor.UNKNOWN_SIZE;
        Address freeSite = null;
        if (!heap.isValid()) {
            freeSite = heap.getFreeSite();
        }
        return new HeapDescriptor(state, size, freeSite);
    }

    private static boolean shouldCheckNullPointerArg(String functionName, int idx) {
        if (isFreeSymbolName(functionName)) {
            return false;
        }
        List<Integer> indexes = nullPointerDeferenceCallWhiteListMap.get(functionName);
        if (indexes == null) {
            indexes = new ArrayList<>();
            ExternalFunctionBase functionModel = FunctionModelManager.getExternalFunction(functionName);
            if (functionModel != null) {
                indexes = functionModel.getPointerParameterIndexes();
            }
            nullPointerDeferenceCallWhiteListMap.put(functionName, indexes);
        }
        for (int i : indexes) {
            if (i == idx) {
                return true;
            }
        }
        return false;
    }

    /**
     * Evaluates a finalized operation or call-boundary fact produced after solver convergence.
     *
     * @param fact the finalized op fact.
     * @return evaluation summary with definite/indeterminate findings and {@code scopeNote}.
     */
    public static EvaluationSummary evaluateOpFact(FinalizedOpFact fact) {
        return evaluateOpFact(fact, null);
    }

    /**
     * Evaluates a finalized operation or call-boundary fact using an explicit read-only
     * {@link GhidraAbiAdapter}.
     */
    public static EvaluationSummary evaluateOpFact(FinalizedOpFact fact, GhidraAbiAdapter explicitAbi) {
        List<MemoryFinding> findings = new ArrayList<>();
        if (fact == null) {
            return new EvaluationSummary(List.of(), false, SCOPE_NOTE);
        }

        Address address = fact.instructionAddress();
        if (address == null && fact.pcodeOp() != null) {
            address = Utils.getAddress(fact.pcodeOp());
        }
        Context context = fact.context();
        AbsEnv preEnv = fact.preEnv();

        if (fact.kind() == FactKind.CALL_BOUNDARY
                || fact.opcode() == PcodeOp.CALL
                || fact.opcode() == PcodeOp.CALLIND) {
            evaluateCallBoundaryFact(fact, address, context, preEnv, explicitAbi, findings);
        } else if (fact.opcode() == PcodeOp.LOAD) {
            KSet ptrKSet = resolveFactPointerKSet(fact, preEnv, 1);
            int width = resolveFactAccessWidth(fact, true);
            evaluateMemoryOpFact(ptrKSet, width, preEnv, fact.accessExtents(),
                    address, context, TYPE_READ, findings);
        } else if (fact.opcode() == PcodeOp.STORE) {
            KSet ptrKSet = resolveFactPointerKSet(fact, preEnv, 1);
            int width = resolveFactAccessWidth(fact, false);
            evaluateMemoryOpFact(ptrKSet, width, preEnv, fact.accessExtents(),
                    address, context, TYPE_WRITE, findings);
        } else if (!fact.accessExtents().isEmpty()) {
            for (AccessExtent extent : fact.accessExtents()) {
                findings.addAll(evaluateAccessExtent(extent, address, context, fact.resolvedCallee(), TYPE_READ));
            }
        }

        boolean incomplete = findings.stream()
                .anyMatch(f -> f.evidenceKind() == EvidenceKind.INDETERMINATE);
        return new EvaluationSummary(List.copyOf(findings), incomplete, SCOPE_NOTE);
    }

    private static void evaluateMemoryOpFact(
            KSet ptrKSet,
            int accessWidthBytes,
            AbsEnv env,
            List<AccessExtent> extents,
            Address address,
            Context context,
            int type,
            List<MemoryFinding> findings) {
        if (extents != null && !extents.isEmpty()) {
            if (ptrKSet != null) {
                evaluateNullnessOnly(ptrKSet, address, context, null, type, 0, findings);
            }
            for (AccessExtent extent : extents) {
                findings.addAll(evaluateAccessExtent(extent, address, context, null, type));
            }
        } else if (ptrKSet != null) {
            findings.addAll(evaluatePointerAccess(
                    ptrKSet, accessWidthBytes, env, address, context, null, type, 0, null));
        }
    }

    private static void evaluateCallBoundaryFact(
            FinalizedOpFact fact,
            Address address,
            Context context,
            AbsEnv preEnv,
            GhidraAbiAdapter explicitAbi,
            List<MemoryFinding> findings) {
        Function callee = fact.resolvedCallee();
        String symbolName = fact.resolvedCalleeSymbol();
        if (symbolName == null && callee != null) {
            symbolName = callee.getName(false);
        }
        String normName = normalizeMemorySymbolName(symbolName);
        if (callee != null && preEnv != null) {
            GhidraAbiAdapter abiAdapter = explicitAbi != null ? explicitAbi : CheckerBase.resolveAbiAdapter();
            CallStage stage = fact.tailCall()
                    ? CallStage.PRE_CALL
                    : CallStage.AT_CALL_OP;
            if (isFreeSymbolName(normName)) {
                int freeArgIdx = "HeapFree".equals(normName) ? 2 : 0;
                KSet argKSet = resolveCallArgKSet(callee, null, freeArgIdx, preEnv, abiAdapter, stage);
                findings.addAll(evaluatePointerAccess(
                        argKSet, 1, preEnv, address, context, callee, TYPE_ARGS, freeArgIdx, null));
                return;
            }
            int paramCount;
            FunctionDefinition signature = address != null ? VarArgsFunctionBase.getVarArgsSignature(address) : null;
            if (signature == null) {
                paramCount = callee.getParameterCount();
            } else {
                paramCount = signature.getArguments().length;
            }
            for (int i = 0; i < paramCount; i++) {
                KSet pKSet = resolveCallArgKSet(callee, signature, i, preEnv, abiAdapter, stage);
                if (pKSet == null || pKSet.isBot()) {
                    continue;
                }
                if (normName != null && shouldCheckNullPointerArg(normName, i)) {
                    evaluateNullnessOnly(pKSet, address, context, callee, TYPE_ARGS, i, findings);
                }
                if (pKSet.isNormal()) {
                    findings.addAll(evaluateNonNullPointerSubset(
                            pKSet, 1, preEnv, address, context, callee, TYPE_ARGS,
                            LocalAccessKind.MODELED_BUFFER_API));
                }
            }
        } else if (!fact.accessExtents().isEmpty()) {
            for (AccessExtent extent : fact.accessExtents()) {
                findings.addAll(evaluateAccessExtent(extent, address, context, callee, TYPE_ARGS));
            }
        }
    }

    private static KSet resolveCallArgKSet(
            Function callee,
            FunctionDefinition signature,
            int argIndex,
            AbsEnv env,
            GhidraAbiAdapter abiAdapter,
            CallStage stage) {
        if (signature != null) {
            return ExternalFunctionBase.getVarArgsParamKSet(callee, signature, argIndex, env);
        }
        return CheckerBase.getParamKSet(callee, argIndex, env, abiAdapter, true, stage);
    }

    private static KSet resolveFactPointerKSet(FinalizedOpFact fact, AbsEnv env, int inputIdx) {
        if (fact.inputValues().size() > inputIdx) {
            return fact.inputValues().get(inputIdx);
        }
        if (fact.pcodeOp() != null && env != null && fact.pcodeOp().getNumInputs() > inputIdx) {
            return resolveOperandKSet(fact.pcodeOp().getInput(inputIdx), env);
        }
        return null;
    }

    private static KSet resolveOperandKSet(Varnode vn, AbsEnv env) {
        if (vn == null || env == null) {
            return null;
        }
        if (vn.isConstant()) {
            return new KSet(vn.getSize() * 8).insert(new AbsVal(Global.getInstance(), vn.getOffset()));
        }
        ALoc aLoc = ALoc.getALoc(vn);
        return aLoc == null ? null : env.get(aLoc);
    }

    private static int resolveFactAccessWidth(FinalizedOpFact fact, boolean isLoad) {
        if (fact.pcodeOp() != null) {
            Varnode target = isLoad
                    ? fact.pcodeOp().getOutput()
                    : (fact.pcodeOp().getNumInputs() >= 3 ? fact.pcodeOp().getInput(2) : null);
            if (target != null && target.getSize() > 0) {
                return target.getSize();
            }
        }
        if (!fact.accessExtents().isEmpty()) {
            return fact.accessExtents().get(0).getAccessWidthBytes();
        }
        return GlobalState.arch != null ? Math.max(1, GlobalState.arch.getDefaultPointerSize()) : 4;
    }

    /**
     * Evaluates a pointer {@link KSet} access against {@link HeapStateMap} (with {@link Heap#isValid()} fallback),
     * full {@code [offset, offset + accessWidthBytes)} bounds, and null-pointer dereference rules.
     *
     * @param ptrKSet pointer abstract value set.
     * @param accessWidthBytes accessed width in bytes (must be {@code >= 1}).
     * @param env abstract environment holding {@link HeapStateMap}.
     * @param address instruction/call-site address.
     * @param context analysis context.
     * @param callee optional callee for {@link #TYPE_ARGS}.
     * @param type one of {@link #TYPE_READ}, {@link #TYPE_WRITE}, {@link #TYPE_ARGS}.
     * @param argIndex 0-based argument index for {@link #TYPE_ARGS}.
     * @param localAccessKind optional classification for {@link Local} accesses.
     * @return immutable list of memory findings.
     */
    public static List<MemoryFinding> evaluatePointerAccess(
            KSet ptrKSet,
            int accessWidthBytes,
            AbsEnv env,
            Address address,
            Context context,
            Function callee,
            int type,
            int argIndex,
            LocalAccessKind localAccessKind) {
        List<MemoryFinding> findings = new ArrayList<>();
        if (ptrKSet == null) {
            return findings;
        }
        boolean freeCall = isFreeCall(callee, type);
        if (ptrKSet.isTop()) {
            if (freeCall) {
                findings.add(new MemoryFinding(
                        CWE415,
                        EvidenceKind.INDETERMINATE,
                        DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                        address,
                        context,
                        "MAY_BE_FREED: Potential double free on uncertain TOP pointer",
                        null));
            }
            return findings;
        }
        if (!ptrKSet.isNormal()) {
            return findings;
        }

        if (!freeCall) {
            evaluateNullnessOnly(ptrKSet, address, context, callee, type, argIndex, findings);
        }
        findings.addAll(evaluateNonNullPointerSubset(
                ptrKSet, accessWidthBytes, env, address, context, callee, type, localAccessKind));
        return List.copyOf(findings);
    }

    private static void evaluateNullnessOnly(
            KSet ptrKSet,
            Address address,
            Context context,
            Function callee,
            int type,
            int argIndex,
            List<MemoryFinding> findings) {
        if (ptrKSet == null || !ptrKSet.isNormal() || isFreeCall(callee, type)) {
            return;
        }
        boolean hasGlobalZero = false;
        int nonZeroCount = 0;
        for (AbsVal val : ptrKSet) {
            if (val.isGlobalZero()) {
                hasGlobalZero = true;
            } else {
                nonZeroCount++;
            }
        }
        if (!hasGlobalZero) {
            return;
        }
        if (nonZeroCount == 0 && ptrKSet.isSingleton()) {
            findings.add(new MemoryFinding(
                    CWE476,
                    EvidenceKind.OBSERVATION,
                    null,
                    address,
                    context,
                    buildNullDetails(callee, type, argIndex, false),
                    null));
        } else {
            findings.add(new MemoryFinding(
                    CWE476,
                    EvidenceKind.INDETERMINATE,
                    DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                    address,
                    context,
                    buildNullDetails(callee, type, argIndex, true),
                    null));
        }
    }

    private static List<MemoryFinding> evaluateNonNullPointerSubset(
            KSet ptrKSet,
            int accessWidthBytes,
            AbsEnv env,
            Address address,
            Context context,
            Function callee,
            int type,
            LocalAccessKind localAccessKind) {
        List<MemoryFinding> findings = new ArrayList<>();
        if (ptrKSet == null || !ptrKSet.isNormal()) {
            return findings;
        }
        List<AbsVal> nonNullVals = new ArrayList<>();
        for (AbsVal val : ptrKSet) {
            if (!val.isGlobalZero()) {
                nonNullVals.add(val);
            }
        }
        if (nonNullVals.isEmpty()) {
            return findings;
        }
        boolean freeCall = isFreeCall(callee, type);
        boolean multiNonNullTargets = nonNullVals.size() > 1;
        int width = Math.max(1, accessWidthBytes);

        for (AbsVal ptr : nonNullVals) {
            if (ptr.isBigVal()) {
                continue;
            }
            if (ptr.getRegion() instanceof Heap heap) {
                HeapDescriptor desc = resolveHeapDescriptor(heap, env);
                AccessExtent extent = AccessExtent.forHeap(heap, ptr.getOffset(), width, desc);
                evaluateHeapExtent(extent, heap, address, context, callee, type, freeCall,
                        multiNonNullTargets, findings);
            } else if (!freeCall && ptr.getRegion() instanceof Local local) {
                LocalAccessKind kind = localAccessKind != null
                        ? localAccessKind
                        : LocalAccessKind.FIXED_SCALAR_SLOT;
                AccessExtent extent = AccessExtent.forLocal(local, ptr.getOffset(), width, kind);
                evaluateLocalExtent(extent, address, context, callee, type, multiNonNullTargets, findings);
            }
        }
        return findings;
    }

    /**
     * Evaluates a pre-built {@link AccessExtent} for heap lifetime/OOB and {@code Local} frame/sub-object rules.
     *
     * @param extent the access extent descriptor.
     * @param address instruction/call-site address.
     * @param context analysis context.
     * @param callee optional callee for {@link #TYPE_ARGS}.
     * @param type one of {@link #TYPE_READ}, {@link #TYPE_WRITE}, {@link #TYPE_ARGS}.
     * @return immutable list of memory findings.
     */
    public static List<MemoryFinding> evaluateAccessExtent(
            AccessExtent extent, Address address, Context context, Function callee, int type) {
        if (extent == null) {
            return List.of();
        }
        List<MemoryFinding> findings = new ArrayList<>();
        boolean freeCall = isFreeCall(callee, type);
        if (extent.getRegion() instanceof Heap heap) {
            evaluateHeapExtent(extent, heap, address, context, callee, type, freeCall, false, findings);
        } else if (!freeCall && extent.getRegion() instanceof Local) {
            evaluateLocalExtent(extent, address, context, callee, type, false, findings);
        }
        return List.copyOf(findings);
    }

    private static void evaluateHeapExtent(
            AccessExtent extent,
            Heap heap,
            Address address,
            Context context,
            Function callee,
            int type,
            boolean freeCall,
            boolean multiNonNullTargets,
            List<MemoryFinding> findings) {
        LifetimeState state = extent.getLifetimeState();
        if (state == LifetimeState.FREED) {
            EvidenceKind kind = multiNonNullTargets ? EvidenceKind.INDETERMINATE : EvidenceKind.OBSERVATION;
            DiagnosticCode diag = multiNonNullTargets ? DiagnosticCode.UNCERTAIN_MEMORY_ALIAS : null;
            if (freeCall) {
                String details = multiNonNullTargets
                        ? "MAY_BE_FREED: Potential Double Free for chunk allocated at " + heap.getAllocAddress()
                        : "Double Free for chunk allocated at " + heap.getAllocAddress();
                findings.add(new MemoryFinding(CWE415, kind, diag, address, context, details, extent));
            } else {
                String details = (multiNonNullTargets ? "MAY_BE_FREED: " : "")
                        + buildUafDetails(heap, callee, type);
                findings.add(new MemoryFinding(CWE416, kind, diag, address, context, details, extent));
            }
            return;
        }
        if (state == LifetimeState.MAY_BE_FREED) {
            if (freeCall) {
                findings.add(new MemoryFinding(
                        CWE415,
                        EvidenceKind.INDETERMINATE,
                        DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                        address,
                        context,
                        "MAY_BE_FREED: Potential Double Free for chunk allocated at " + heap.getAllocAddress(),
                        extent));
            } else {
                findings.add(new MemoryFinding(
                        CWE416,
                        EvidenceKind.INDETERMINATE,
                        DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                        address,
                        context,
                        "MAY_BE_FREED: " + buildUafDetails(heap, callee, type),
                        extent));
            }
        }
        if (!freeCall && extent.hasKnownObjectExtent() && extent.exceedsKnownExtent()) {
            EvidenceKind kind = (multiNonNullTargets || state == LifetimeState.MAY_BE_FREED)
                    ? EvidenceKind.INDETERMINATE
                    : EvidenceKind.OBSERVATION;
            DiagnosticCode diag = kind == EvidenceKind.INDETERMINATE
                    ? DiagnosticCode.UNCERTAIN_MEMORY_ALIAS
                    : null;
            String cwe = mapOobCwe(type);
            String prefix = buildHeapOobPrefix(callee, type);
            String details = prefix + " for chunk allocated at " + heap.getAllocAddress() + ", when access";
            findings.add(new MemoryFinding(cwe, kind, diag, address, context, details, extent));
        }
    }

    private static void evaluateLocalExtent(
            AccessExtent extent,
            Address address,
            Context context,
            Function callee,
            int type,
            boolean multiNonNullTargets,
            List<MemoryFinding> findings) {
        String cwe = mapOobCwe(type);
        if (exceedsLocalFrameBounds(extent, type)) {
            EvidenceKind kind = multiNonNullTargets ? EvidenceKind.INDETERMINATE : EvidenceKind.OBSERVATION;
            DiagnosticCode diag = multiNonNullTargets ? DiagnosticCode.UNCERTAIN_MEMORY_ALIAS : null;
            findings.add(new MemoryFinding(
                    cwe,
                    kind,
                    diag,
                    address,
                    context,
                    buildStackOobDetails(callee, type),
                    extent));
            return;
        }
        if (extent.isUnknownSubobjectExtent()) {
            String details = "UNKNOWN_OBJECT_EXTENT for Local access (" + extent.getLocalAccessKind()
                    + "): " + SCOPE_NOTE;
            findings.add(new MemoryFinding(
                    cwe,
                    EvidenceKind.INDETERMINATE,
                    DiagnosticCode.UNKNOWN_SUBOBJECT_EXTENT,
                    address,
                    context,
                    details,
                    extent));
        }
    }

    private static boolean exceedsLocalFrameBounds(AccessExtent extent, int type) {
        long frameExtent = extent.getFrameExtent();
        if (frameExtent < 0L) {
            return false;
        }
        long start = extent.getStartOffset();
        long end = extent.getEndOffset();
        if (start < 0L) {
            if (extent.exceedsFrame()) {
                return true;
            }
            return type == TYPE_WRITE && end > 0L;
        }
        return type == TYPE_WRITE && end > frameExtent;
    }

    /**
     * Forwards strictly definite {@link EvidenceKind#OBSERVATION} findings into {@link Logging#report(CWEReport)},
     * never emitting {@link EvidenceKind#INDETERMINATE} records in legacy report output.
     *
     * @param findings memory findings to filter and report.
     */
    public static void reportDefiniteFindings(List<MemoryFinding> findings) {
        if (findings == null) {
            return;
        }
        for (MemoryFinding finding : findings) {
            if (finding.evidenceKind() != EvidenceKind.OBSERVATION) {
                continue;
            }
            CWEReport report = new CWEReport(finding.cwe(), VERSION, finding.details())
                    .setAddress(finding.address())
                    .setContext(finding.context());
            Logging.report(report);
        }
    }

    private static String mapOobCwe(int type) {
        return switch (type) {
            case TYPE_READ -> CWE125;
            case TYPE_WRITE -> CWE787;
            default -> CWE119;
        };
    }

    private static String buildNullDetails(Function callee, int type, int argIndex, boolean mayBeNull) {
        String prefix = mayBeNull ? "MAY_BE_NULL: Potential " : "";
        return switch (type) {
            case TYPE_READ -> prefix + "Null pointer dereference Read";
            case TYPE_WRITE -> prefix + "Null pointer dereference Write";
            case TYPE_ARGS -> {
                String calleeName = callee != null ? callee.getName(false) : "unknown";
                yield prefix + "Null pointer dereference when Call to \"" + calleeName + "\" at "
                        + Utils.getOrdinal(argIndex + 1) + " argument";
            }
            default -> prefix + "Null pointer dereference";
        };
    }

    private static String buildUafDetails(Heap chunk, Function callee, int type) {
        String base = switch (type) {
            case TYPE_READ -> "Use After Free Read";
            case TYPE_WRITE -> "Use After Free Write";
            case TYPE_ARGS -> {
                String calleeName = callee != null ? callee.getName(false) : "unknown";
                yield "Use After Free when Call to " + calleeName;
            }
            default -> "Use After Free";
        };
        return base + " for chunk allocated at " + chunk.getAllocAddress() + ", when access";
    }

    private static String buildHeapOobPrefix(Function callee, int type) {
        return switch (type) {
            case TYPE_READ -> "Heap Out-of-Bound Read";
            case TYPE_WRITE -> "Heap Out-of-Bound Write";
            case TYPE_ARGS -> {
                String calleeName = callee != null ? callee.getName(false) : "unknown";
                yield "Heap Out-of-Bound when Call to " + calleeName;
            }
            default -> "Heap Out-of-Bound";
        };
    }

    private static String buildStackOobDetails(Function callee, int type) {
        return switch (type) {
            case TYPE_READ -> "Stack Out-of-Bound Read";
            case TYPE_WRITE -> "Stack Out-of-Bound Write";
            case TYPE_ARGS -> {
                String calleeName = callee != null ? callee.getName(false) : "unknown";
                yield "Stack Out-of-Bound when Call to " + calleeName;
            }
            default -> "Stack Out-of-Bound";
        };
    }

    // -------------------------------------------------------------------------
    // Legacy static entry points retained until Wave 2D removes inline hooks
    // -------------------------------------------------------------------------

    /**
     * Checks whether a pointer {@link KSet} is a definite null pointer dereference and reports CWE-476.
     *
     * @param kSet pointer value set.
     * @param address access address.
     * @param context analysis context.
     * @param callee optional callee for {@link #TYPE_ARGS}.
     * @param type access kind.
     * @param argIndex 0-based argument index for {@link #TYPE_ARGS}.
     * @return {@code false} if a definite null dereference was reported, {@code true} otherwise.
     */
    public static boolean checkNullPointerDereference(
            KSet kSet, Address address, Context context, Function callee, int type, int argIndex) {
        if (kSet == null || !kSet.isNormal() || !kSet.isSingleton() || isFreeCall(callee, type)) {
            return true;
        }
        AbsVal ptr = kSet.iterator().next();
        if (ptr.isGlobalZero()) {
            CWEReport report = new CWEReport(
                    CWE476, VERSION, buildNullDetails(callee, type, argIndex, false))
                    .setAddress(address)
                    .setContext(context);
            Logging.report(report);
            return false;
        }
        return true;
    }

    /**
     * Checks a heap pointer for use-after-free using {@link Heap#isValid()} fallback.
     *
     * @param ptr pointer abstract value.
     * @param address access address.
     * @param context analysis context.
     * @param callee optional callee for {@link #TYPE_ARGS}.
     * @param type access kind.
     * @return {@code false} if freed, {@code true} otherwise.
     */
    public static boolean checkUseAfterFree(
            AbsVal ptr, Address address, Context context, Function callee, int type) {
        return checkUseAfterFree(ptr, null, address, context, callee, type);
    }

    /**
     * Checks a heap pointer for use-after-free consulting {@link HeapStateMap} in {@code env}
     * with fallback to {@link Heap#isValid()}.
     *
     * @param ptr pointer abstract value.
     * @param env optional abstract environment holding {@link HeapStateMap}.
     * @param address access address.
     * @param context analysis context.
     * @param callee optional callee for {@link #TYPE_ARGS}.
     * @param type access kind.
     * @return {@code false} if freed, {@code true} otherwise.
     */
    public static boolean checkUseAfterFree(
            AbsVal ptr, AbsEnv env, Address address, Context context, Function callee, int type) {
        if (ptr == null || !ptr.getRegion().isHeap()) {
            return true;
        }
        Heap chunk = (Heap) ptr.getRegion();
        HeapDescriptor desc = resolveHeapDescriptor(chunk, env);
        if (desc.isFreed()) {
            if (isFreeCall(callee, type)) {
                return false;
            }
            String details = buildUafDetails(chunk, callee, type);
            CWEReport report = new CWEReport(CWE416, VERSION, details)
                    .setAddress(address)
                    .setContext(context);
            Logging.report(report);
            return false;
        }
        return true;
    }

    /**
     * Checks a heap pointer for double free using {@link Heap#isValid()} fallback.
     *
     * @param ptr pointer abstract value.
     * @param address call-site address.
     * @param context analysis context.
     * @return {@code false} if freed, {@code true} otherwise.
     */
    public static boolean checkDoubleFree(AbsVal ptr, Address address, Context context) {
        return checkDoubleFree(ptr, null, address, context);
    }

    /**
     * Checks a heap pointer for double free consulting {@link HeapStateMap} in {@code env}
     * with fallback to {@link Heap#isValid()}.
     *
     * @param ptr pointer abstract value.
     * @param env optional abstract environment holding {@link HeapStateMap}.
     * @param address call-site address.
     * @param context analysis context.
     * @return {@code false} if freed, {@code true} otherwise.
     */
    public static boolean checkDoubleFree(
            AbsVal ptr, AbsEnv env, Address address, Context context) {
        if (ptr == null || !ptr.getRegion().isHeap()) {
            return true;
        }
        Heap chunk = (Heap) ptr.getRegion();
        HeapDescriptor desc = resolveHeapDescriptor(chunk, env);
        if (desc.isFreed()) {
            CWEReport report = new CWEReport(CWE415, VERSION, "Double Free")
                    .setAddress(address)
                    .setContext(context);
            Logging.report(report);
            return false;
        }
        return true;
    }

    /**
     * Checks a {@code free()} argument {@link KSet} over the non-null pointer subset using {@link HeapStateMap}
     * with {@link Heap#isValid()} fallback.
     *
     * @param ptrKSet argument pointer value set.
     * @param env abstract environment holding {@link HeapStateMap}.
     * @param address call-site address.
     * @param context analysis context.
     * @return {@code true} if no definite double-free was detected, {@code false} otherwise.
     */
    public static boolean checkFree(KSet ptrKSet, AbsEnv env, Address address, Context context) {
        if (ptrKSet == null || !ptrKSet.isNormal()) {
            return false;
        }
        List<AbsVal> nonNullVals = new ArrayList<>();
        for (AbsVal val : ptrKSet) {
            if (!val.isGlobalZero()) {
                nonNullVals.add(val);
            }
        }
        if (nonNullVals.size() == 1) {
            return checkDoubleFree(nonNullVals.get(0), env, address, context);
        }
        for (AbsVal val : nonNullVals) {
            if (!val.getRegion().isHeap()) {
                continue;
            }
            if (!checkDoubleFree(val, env, address, context)) {
                return false;
            }
        }
        return true;
    }

    private static boolean checkHeapOutOfBound(
            AbsVal ptr,
            HeapDescriptor desc,
            int accessWidthBytes,
            Address address,
            Context context,
            Function callee,
            int type) {
        Heap heap = (Heap) ptr.getRegion();
        AccessExtent extent = AccessExtent.forHeap(heap, ptr.getOffset(), Math.max(1, accessWidthBytes), desc);
        if (extent.exceedsKnownExtent()) {
            String details = buildHeapOobPrefix(callee, type);
            String cwe = mapOobCwe(type);
            Logging.debug("Check OOB for: " + ptr + " at " + address + "," + context);
            details += " for chunk allocated at " + heap.getAllocAddress() + ", when access";
            CWEReport report = new CWEReport(cwe, VERSION, details)
                    .setAddress(address)
                    .setContext(context);
            Logging.report(report);
            return false;
        }
        return true;
    }

    private static boolean checkStackOutOfBound(
            AbsVal ptr, Address address, Context context, Function callee, int type) {
        long offset = ptr.getOffset();
        if (context != null && context.getFunction() != null
                && Utils.isLeafFunction(context.getFunction()) && offset < 0) {
            return true;
        }
        if (offset >= 0 && type != TYPE_WRITE) {
            return true;
        }
        long absOffset = offset == Long.MIN_VALUE ? Long.MAX_VALUE : Math.abs(offset);
        long limit = ptr.getRegion().getSize()
                + (GlobalState.arch != null
                        ? (long) getSafeUnitCnt() * GlobalState.arch.getDefaultPointerSize()
                        : 0L);
        if (offset == Long.MIN_VALUE || absOffset > limit) {
            String details = buildStackOobDetails(callee, type);
            String cwe = mapOobCwe(type);
            Logging.debug("Check OOB for: " + ptr + " at " + address + "," + context);
            CWEReport report = new CWEReport(cwe, VERSION, details)
                    .setAddress(address)
                    .setContext(context);
            Logging.report(report);
            return false;
        }
        return true;
    }

    /**
     * Checks heap or stack out-of-bounds using {@link Heap#isValid()} fallback.
     *
     * @param ptr pointer abstract value.
     * @param address access address.
     * @param context analysis context.
     * @param callee optional callee for {@link #TYPE_ARGS}.
     * @param type access kind.
     * @return {@code true} if within bounds, {@code false} if out-of-bounds or invalid heap.
     */
    public static boolean checkOutOfBound(
            AbsVal ptr, Address address, Context context, Function callee, int type) {
        return checkOutOfBound(ptr, null, 1, address, context, callee, type);
    }

    /**
     * Checks heap or stack out-of-bounds consulting {@link HeapStateMap} in {@code env}
     * with fallback to {@link Heap#isValid()}.
     *
     * @param ptr pointer abstract value.
     * @param env optional abstract environment holding {@link HeapStateMap}.
     * @param accessWidthBytes accessed width in bytes.
     * @param address access address.
     * @param context analysis context.
     * @param callee optional callee for {@link #TYPE_ARGS}.
     * @param type access kind.
     * @return {@code true} if within bounds, {@code false} if out-of-bounds or invalid heap.
     */
    public static boolean checkOutOfBound(
            AbsVal ptr,
            AbsEnv env,
            int accessWidthBytes,
            Address address,
            Context context,
            Function callee,
            int type) {
        if (ptr == null) {
            return true;
        }
        if (ptr.getRegion().isHeap()) {
            Heap chunk = (Heap) ptr.getRegion();
            HeapDescriptor desc = resolveHeapDescriptor(chunk, env);
            if (desc.isAllocated()) {
                return checkHeapOutOfBound(ptr, desc, accessWidthBytes, address, context, callee, type);
            }
            return false;
        }
        if (ptr.getRegion().isLocal()) {
            return checkStackOutOfBound(ptr, address, context, callee, type);
        }
        return true;
    }

    /**
     * Checks a memory access {@link KSet} for null dereference, UAF, and bounds violations.
     *
     * @param ptrKSet pointer value set.
     * @param accessWidthBytes accessed width in bytes.
     * @param env abstract environment holding {@link HeapStateMap}.
     * @param address access address.
     * @param context analysis context.
     * @param callee optional callee for {@link #TYPE_ARGS}.
     * @param type access kind.
     * @param argIndex 0-based argument index for {@link #TYPE_ARGS}.
     * @return {@code true} if all checks pass, {@code false} if a definite violation is reported.
     */
    public static boolean checkMemoryAccess(
            KSet ptrKSet,
            int accessWidthBytes,
            AbsEnv env,
            Address address,
            Context context,
            Function callee,
            int type,
            int argIndex) {
        if (ptrKSet == null || !ptrKSet.isNormal()) {
            return true;
        }
        boolean passed = checkNullPointerDereference(ptrKSet, address, context, callee, type, argIndex);
        for (AbsVal ptr : ptrKSet) {
            if (ptr.isBigVal() || ptr.isGlobalZero()) {
                continue;
            }
            if (ptr.getRegion().isHeap()) {
                passed &= checkUseAfterFree(ptr, env, address, context, callee, type);
            }
            if (ptr.getRegion().isHeap() || ptr.getRegion().isLocal()) {
                passed &= checkOutOfBound(ptr, env, accessWidthBytes, address, context, callee, type);
            }
        }
        return passed;
    }

    /**
     * Checks external call arguments for double-free, null-pointer dereference, use-after-free,
     * and out-of-bounds accesses, consulting {@link HeapStateMap} in {@code inOutEnv} with
     * fallback to {@link Heap#isValid()}.
     *
     * @param pcode call P-code op.
     * @param inOutEnv abstract environment at the call site.
     * @param tmpEnv unused temporary environment retained for signature compatibility.
     * @param context analysis context.
     * @param calleeFunc callee function.
     * @return {@code true} if all checks pass, {@code false} otherwise.
     */
    public static boolean checkExternalCallParameters(
            PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
        if (pcode == null || inOutEnv == null || calleeFunc == null) {
            return true;
        }
        boolean isCheckPass = true;
        Address address = Utils.getAddress(pcode);
        String functionName = calleeFunc.getName(false);
        GhidraAbiAdapter abiAdapter = CheckerBase.resolveAbiAdapter();
        if (isFreeSymbolName(functionName)) {
            int freeArgIdx = "HeapFree".equals(normalizeMemorySymbolName(functionName)) ? 2 : 0;
            KSet pKSet = CheckerBase.getParamKSet(calleeFunc, freeArgIdx, inOutEnv, abiAdapter, true);
            if (!checkFree(pKSet, inOutEnv, address, context)) {
                return false;
            }
            return true;
        }

        int paramCount;
        FunctionDefinition signature = VarArgsFunctionBase.getVarArgsSignature(address);
        if (signature == null) {
            paramCount = calleeFunc.getParameterCount();
        } else {
            paramCount = signature.getArguments().length;
        }

        for (int i = 0; i < paramCount; i++) {
            KSet pKset = resolveCallArgKSet(calleeFunc, signature, i, inOutEnv, abiAdapter, CallStage.PRE_CALL);
            if (!pKset.isNormal()) {
                continue;
            }
            if (shouldCheckNullPointerArg(functionName, i)) {
                isCheckPass &= checkNullPointerDereference(
                        pKset, address, context, calleeFunc, TYPE_ARGS, i);
            }
            for (AbsVal argAbsVal : pKset) {
                if (argAbsVal.isGlobalZero()) {
                    continue;
                }
                boolean hasUAF = false;
                if (argAbsVal.getRegion().isHeap()) {
                    hasUAF = !checkUseAfterFree(
                            argAbsVal, inOutEnv, address, context, calleeFunc, TYPE_ARGS);
                    isCheckPass &= !hasUAF;
                }
                if (!hasUAF && (argAbsVal.getRegion().isHeap() || argAbsVal.getRegion().isLocal())) {
                    isCheckPass &= checkOutOfBound(
                            argAbsVal, inOutEnv, 1, address, context, calleeFunc, TYPE_ARGS);
                    if (!isCheckPass) {
                        return false;
                    }
                }
            }
        }
        return isCheckPass;
    }
}
