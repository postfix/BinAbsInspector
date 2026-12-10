package com.bai.dep;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities;
import com.bai.contract.SliceSeedSelector;
import com.bai.contract.StatusEnums;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.util.DiagnosticCollector;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.pcode.VarnodeAST;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Bounded optional Ghidra decompiler adapter wrapping {@link DecompInterface} and
 * {@link DecompilerUtils} for {@code DECOMPILER_LOCAL} SSA slicing (§7 S01/S06).
 * Keeps {@link Identities.HighPcodeOpId} / {@link Identities.HighVarnodeId} strictly
 * isolated from Raw P-code {@link Identities.NativeOpId} and leaves native S01 unaffected on failure.
 */
public final class DecompilerSliceAdapter {

    /**
     * Bounded decompiler response payload size in MiB (§2 / §7).
     */
    public static final int DEFAULT_MAX_PAYLOAD_MBYTES = 16;

    /**
     * Bounded per-function decompile timeout in seconds (§2 / §7).
     */
    public static final int DEFAULT_TIMEOUT_SECONDS = 15;

    private static final String ENV_ENABLE_DECOMPILER = "BAI_ENABLE_DECOMPILER";

    private static final Comparator<AnalysisReport.SliceEdge> SLICE_EDGE_ORDER = Comparator
            .comparingInt(AnalysisReport.SliceEdge::fromIndex)
            .thenComparingInt(AnalysisReport.SliceEdge::toIndex)
            .thenComparing(e -> e.kind().name())
            .thenComparing(e -> e.origin().name())
            .thenComparing(AnalysisReport.SliceEdge::scopeId)
            .thenComparing(e -> e.qualification().name());

    /**
     * Outcome produced by a single function decompilation attempt.
     */
    public record DecompileOutcome(
            boolean completed,
            boolean timedOut,
            boolean cancelled,
            boolean processCrashed,
            String errorMessage,
            HighFunction highFunction) {
    }

    /**
     * Injectable decompiler execution hook enabling deterministic unit testing of timeouts/crashes.
     */
    @FunctionalInterface
    public interface DecompileBackend {

        /**
         * Decompiles {@code function} within {@code program} under the given payload and timeout bounds.
         */
        DecompileOutcome decompile(
                Program program, Function function, int timeoutSeconds, int maxPayloadMBytes);
    }

    private final Program program;
    private final FrozenPcodeView pcodeView;
    private final boolean enabled;
    private final int timeoutSeconds;
    private final DecompileBackend backend;
    private final Map<Identities.FunctionId, DecompileOutcome> decompileCache = new LinkedHashMap<>();
    private final Map<Identities.FunctionId, DependencyGraph> graphCache = new LinkedHashMap<>();

    /**
     * Creates a bounded adapter honoring {@code BAI_ENABLE_DECOMPILER} with 15 s timeout and 16 MiB payload.
     */
    public DecompilerSliceAdapter(Program program, FrozenPcodeView pcodeView) {
        this(program, pcodeView, isEnvEnabled(), DEFAULT_TIMEOUT_SECONDS,
                DecompilerSliceAdapter::runGhidraDecompiler);
    }

    /**
     * Creates an adapter with explicit enabled flag and timeout.
     */
    public DecompilerSliceAdapter(
            Program program, FrozenPcodeView pcodeView, boolean enabled, int timeoutSeconds) {
        this(program, pcodeView, enabled, timeoutSeconds, DecompilerSliceAdapter::runGhidraDecompiler);
    }

    /**
     * Creates an adapter with an explicit {@link DecompileBackend}.
     */
    public DecompilerSliceAdapter(
            Program program,
            FrozenPcodeView pcodeView,
            boolean enabled,
            int timeoutSeconds,
            DecompileBackend backend) {
        this.program = program;
        this.pcodeView = pcodeView;
        this.enabled = enabled;
        this.timeoutSeconds = Math.max(1, timeoutSeconds);
        this.backend = Objects.requireNonNull(backend, "backend");
    }

    public boolean isEnabled() {
        return enabled;
    }

    public int timeoutSeconds() {
        return timeoutSeconds;
    }

    /**
     * Returns {@code true} if {@code opcode} is a synthetic High P-code SSA opcode ({@code MULTIEQUAL},
     * {@code INDIRECT}, {@code PTRADD}, {@code PTRSUB}, or {@code CAST}).
     */
    public static boolean isSyntheticHighOpcode(int opcode) {
        return opcode == PcodeOp.MULTIEQUAL
                || opcode == PcodeOp.INDIRECT
                || opcode == PcodeOp.PTRADD
                || opcode == PcodeOp.PTRSUB
                || opcode == PcodeOp.CAST;
    }

    /**
     * Checks whether {@code rawOp} and {@code highOp} match in output presence, input arity,
     * and normalized operand address-space categories (normalizing {@code stack} to {@code ram}).
     */
    public static boolean operandSpacesMatch(PcodeOp rawOp, PcodeOp highOp) {
        if (rawOp == null || highOp == null) {
            return false;
        }
        Varnode rawOut = rawOp.getOutput();
        Varnode highOut = highOp.getOutput();
        if ((rawOut == null) != (highOut == null)) {
            return false;
        }
        if (rawOut != null && !varnodeSpaceMatches(rawOut, highOut)) {
            return false;
        }
        int numInputs = rawOp.getNumInputs();
        if (numInputs != highOp.getNumInputs()) {
            return false;
        }
        for (int i = 0; i < numInputs; i++) {
            if (!varnodeSpaceMatches(rawOp.getInput(i), highOp.getInput(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Computes deterministic {@link Identities.HighPcodeOpId} correspondence against {@link FrozenPcodeView}.
     */
    public Identities.HighPcodeOpId resolveHighOpId(Identities.FunctionId functionId, PcodeOp highOp) {
        Objects.requireNonNull(functionId, "functionId");
        Objects.requireNonNull(highOp, "highOp");
        SequenceNumber seq = highOp.getSeqnum();
        Address targetAddr = seq != null ? seq.getTarget() : null;
        String seqTargetHex = targetAddr != null
                ? "0x" + Long.toHexString(targetAddr.getOffset())
                : functionId.entryOffsetHex();
        int seqTime = seq != null ? Math.max(0, seq.getTime()) : 0;
        int seqUniq = seq != null ? Math.max(0, seq.getOrder()) : 0;

        List<Identities.NativeOpId> mapped = new ArrayList<>();
        if (!isSyntheticHighOpcode(highOp.getOpcode()) && targetAddr != null && pcodeView != null) {
            FrozenInstructionOps rawInstr = pcodeView.get(targetAddr);
            if (rawInstr != null) {
                for (int i = 0; i < rawInstr.opCount(); i++) {
                    PcodeOp rawOp = rawInstr.op(i);
                    if (rawOp.getOpcode() == highOp.getOpcode() && operandSpacesMatch(rawOp, highOp)) {
                        mapped.add(rawInstr.opId(i));
                    }
                }
            }
        }

        StatusEnums.CorrespondenceStatus status;
        if (mapped.isEmpty()) {
            status = StatusEnums.CorrespondenceStatus.UNMAPPED;
        } else if (mapped.size() == 1) {
            status = StatusEnums.CorrespondenceStatus.VERIFIED_EXACT;
        } else {
            status = StatusEnums.CorrespondenceStatus.MULTI_TARGET;
        }
        return new Identities.HighPcodeOpId(functionId, seqTargetHex, seqTime, seqUniq, status, mapped);
    }

    /**
     * Converts a High P-code {@link VarnodeAST} into its namespaced {@link Identities.HighVarnodeId}.
     */
    public Identities.HighVarnodeId resolveHighVarnodeId(Identities.FunctionId functionId, VarnodeAST varnode) {
        Objects.requireNonNull(functionId, "functionId");
        Objects.requireNonNull(varnode, "varnode");
        Address addr = varnode.getAddress();
        AddressSpace spaceObj = addr != null ? addr.getAddressSpace() : null;
        String space = spaceObj != null ? spaceObj.getName() : "unique";
        String offsetHex = addr != null ? "0x" + Long.toHexString(addr.getOffset()) : "0x0";
        int size = Math.max(1, varnode.getSize());
        int uniqueId = Math.max(0, varnode.getUniqueId());
        PcodeOp def = varnode.getDef();
        Identities.HighPcodeOpId defOpId = def != null ? resolveHighOpId(functionId, def) : null;
        return new Identities.HighVarnodeId(functionId, space, offsetHex, size, defOpId, uniqueId);
    }

    /**
     * Lazily builds (and caches) a {@code DECOMPILER_LOCAL} {@link DependencyGraph} for {@code functionId}.
     */
    public Optional<DependencyGraph> buildDependencyGraph(
            Identities.FunctionId functionId, DiagnosticCollector diagnostics) {
        if (functionId == null || program == null || !enabled) {
            return Optional.empty();
        }
        DependencyGraph cached = graphCache.get(functionId);
        if (cached != null) {
            return Optional.of(cached);
        }

        DecompileOutcome outcome = getOrDecompile(functionId, diagnostics);
        if (outcome == null || !outcome.completed() || outcome.highFunction() == null) {
            return Optional.empty();
        }

        HighFunction highFn = outcome.highFunction();
        Identities.ScopeId scopeId = Identities.ScopeId.decompilerLocal(functionId);
        Set<Identities.SliceMemberId> members = new TreeSet<>();
        List<DependencyEdge> edges = new ArrayList<>();

        Map<PcodeOp, Identities.HighPcodeOpId> opIds = new LinkedHashMap<>();
        Iterator<PcodeOpAST> opIter = highFn.getPcodeOps();
        while (opIter.hasNext()) {
            PcodeOpAST op = opIter.next();
            Identities.HighPcodeOpId id = resolveHighOpId(functionId, op);
            opIds.put(op, id);
            members.add(id);
        }

        for (Map.Entry<PcodeOp, Identities.HighPcodeOpId> entry : opIds.entrySet()) {
            PcodeOp op = entry.getKey();
            Identities.HighPcodeOpId toId = entry.getValue();
            for (int i = 0; i < op.getNumInputs(); i++) {
                Varnode inVn = op.getInput(i);
                PcodeOp defOp = inVn != null ? inVn.getDef() : null;
                if (defOp != null) {
                    Identities.HighPcodeOpId fromId = opIds.computeIfAbsent(
                            defOp, d -> resolveHighOpId(functionId, d));
                    members.add(fromId);
                    StatusEnums.QualificationStatus qual = (fromId.correspondence() == StatusEnums.CorrespondenceStatus.UNMAPPED
                            || toId.correspondence() == StatusEnums.CorrespondenceStatus.UNMAPPED)
                            ? StatusEnums.QualificationStatus.UNMAPPED_DECOMPILER
                            : StatusEnums.QualificationStatus.QUALIFIED;
                    edges.add(new DependencyEdge(
                            fromId,
                            toId,
                            StatusEnums.DependencyKind.DECOMPILER_SSA,
                            StatusEnums.FactOrigin.DECOMPILER_HIGH_PCODE,
                            scopeId,
                            qual,
                            List.of()));
                }
            }
        }

        DependencyGraph graph = DependencyGraph.forDecompilerLocal(
                functionId, members, edges, true, List.of());
        graphCache.put(functionId, graph);
        return Optional.of(graph);
    }

    /**
     * Executes a {@code DECOMPILER_LOCAL} slice query using {@link DecompilerUtils} and bounded BFS.
     */
    public AnalysisReport.SliceResultEntry slice(
            String requestId,
            SliceService.SliceRequest req,
            DiagnosticCollector diagnostics,
            int effectiveWorkBudget,
            int[] runWideBudgetRemaining) {
        Objects.requireNonNull(req, "req");
        Identities.FunctionId fnId = req.scope().functionId();
        if (fnId == null) {
            return outOfScope(requestId, req, diagnostics, "DECOMPILER_LOCAL scope missing function_id");
        }
        if (req.relations() != StatusEnums.SliceRelations.DATA) {
            return outOfScope(requestId, req, diagnostics,
                    "DECOMPILER_LOCAL supports DATA relations only, got: " + req.relations());
        }
        if (!enabled) {
            return failedDecompile(requestId, req, diagnostics,
                    StatusEnums.DiagnosticCode.DECOMPILER_PROCESS_CRASHED,
                    "Decompiler slicing is disabled by configuration/environment");
        }
        if (program == null) {
            return outOfScope(requestId, req, diagnostics, "Program is unavailable for decompilation");
        }
        Function fn = findFunction(program, fnId);
        if (fn == null) {
            return outOfScope(requestId, req, diagnostics,
                    "Function not found for DECOMPILER_LOCAL scope: " + fnId.canonicalKey());
        }

        DecompileOutcome outcome = getOrDecompile(fnId, diagnostics);
        if (outcome == null || !outcome.completed() || outcome.highFunction() == null) {
            StatusEnums.DiagnosticCode code = (outcome != null && outcome.timedOut())
                    ? StatusEnums.DiagnosticCode.DECOMPILER_TIMEOUT
                    : StatusEnums.DiagnosticCode.DECOMPILER_PROCESS_CRASHED;
            String msg = (outcome != null && outcome.errorMessage() != null && !outcome.errorMessage().isBlank())
                    ? outcome.errorMessage()
                    : "Decompilation failed for " + fnId.canonicalKey();
            return failedDecompile(requestId, req, diagnostics, code, msg);
        }

        HighFunction highFn = outcome.highFunction();
        boolean isOpSeed = isOpSeedType(req.seed());
        boolean isVarnodeSeed = isVarnodeSeedType(req.seed());
        if (!isOpSeed && !isVarnodeSeed) {
            return outOfScope(requestId, req, diagnostics,
                    "Native seed cannot target DECOMPILER_LOCAL scope");
        }

        if (isOpSeed) {
            PcodeOpAST targetOp = findMatchingHighOp(highFn, fnId, req.seed());
            if (targetOp == null) {
                return outOfScope(requestId, req, diagnostics,
                        "High P-code op seed not found in " + fnId.canonicalKey());
            }
            return sliceHighOp(
                    requestId, req, fnId, targetOp, diagnostics,
                    effectiveWorkBudget, runWideBudgetRemaining);
        }

        VarnodeAST targetVn = findMatchingHighVarnode(highFn, fnId, req.seed());
        if (targetVn == null) {
            return outOfScope(requestId, req, diagnostics,
                    "High varnode seed not found in " + fnId.canonicalKey());
        }
        return sliceHighVarnode(
                requestId, req, fnId, targetVn, diagnostics,
                effectiveWorkBudget, runWideBudgetRemaining);
    }

    private AnalysisReport.SliceResultEntry sliceHighOp(
            String requestId,
            SliceService.SliceRequest req,
            Identities.FunctionId fnId,
            PcodeOpAST seedOp,
            DiagnosticCollector diagnostics,
            int effectiveWorkBudget,
            int[] runWideBudgetRemaining) {
        Identities.HighPcodeOpId seedId = resolveHighOpId(fnId, seedOp);
        boolean forward = req.direction() == StatusEnums.SliceDirection.FORWARD;

        if (forward && seedOp.getOutput() == null) {
            AnalysisReport.Diagnostic diag = diagnostics.emit(
                    StatusEnums.DiagnosticCode.VOID_SEED_FORWARD_UNSUPPORTED,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Forward slice on void High P-code op is unsupported",
                    req.scope(),
                    seedId);
            return new AnalysisReport.SliceResultEntry(
                    requestId,
                    seedId,
                    req.direction(),
                    req.relations(),
                    req.scope(),
                    StatusEnums.ComponentAssessment.NOT_EVALUATED,
                    List.of(),
                    List.of(),
                    List.of(diag.diagnosticId()));
        }

        Set<PcodeOp> allowedOps = new LinkedHashSet<>();
        allowedOps.add(seedOp);
        if (forward) {
            allowedOps.addAll(DecompilerUtils.getForwardSliceToPCodeOps(seedOp.getOutput()));
        } else {
            for (int i = 0; i < seedOp.getNumInputs(); i++) {
                Varnode inVn = seedOp.getInput(i);
                if (inVn != null) {
                    allowedOps.addAll(DecompilerUtils.getBackwardSliceToPCodeOps(inVn));
                }
            }
        }

        Map<PcodeOp, Identities.HighPcodeOpId> idCache = new HashMap<>();
        idCache.put(seedOp, seedId);
        Set<Identities.SliceMemberId> members = new TreeSet<>();
        Set<DependencyEdge> edges = new TreeSet<>();
        Set<PcodeOp> visitedOps = new LinkedHashSet<>();
        Deque<PcodeOp> queue = new ArrayDeque<>();

        visitedOps.add(seedOp);
        members.add(seedId);
        queue.add(seedOp);

        int reqRem = effectiveWorkBudget;
        boolean budgetExceeded = false;

        while (!queue.isEmpty() && !budgetExceeded) {
            PcodeOp cur = queue.removeFirst();
            Identities.HighPcodeOpId curId = idCache.computeIfAbsent(
                    cur, op -> resolveHighOpId(fnId, op));

            List<PcodeOp> neighbors = new ArrayList<>();
            if (forward) {
                Varnode out = cur.getOutput();
                if (out != null) {
                    Iterator<PcodeOp> descIt = out.getDescendants();
                    while (descIt.hasNext()) {
                        PcodeOp desc = descIt.next();
                        if (allowedOps.contains(desc)) {
                            neighbors.add(desc);
                        }
                    }
                }
            } else {
                for (int i = 0; i < cur.getNumInputs(); i++) {
                    Varnode inVn = cur.getInput(i);
                    PcodeOp defOp = inVn != null ? inVn.getDef() : null;
                    if (defOp != null && allowedOps.contains(defOp)) {
                        neighbors.add(defOp);
                    }
                }
            }

            // Sort neighbors canonically by HighPcodeOpId for deterministic BFS order.
            List<Map.Entry<PcodeOp, Identities.HighPcodeOpId>> sortedNeighbors = new ArrayList<>(neighbors.size());
            for (PcodeOp n : neighbors) {
                Identities.HighPcodeOpId nId = idCache.computeIfAbsent(n, op -> resolveHighOpId(fnId, op));
                sortedNeighbors.add(Map.entry(n, nId));
            }
            sortedNeighbors.sort(Map.Entry.comparingByValue());

            for (Map.Entry<PcodeOp, Identities.HighPcodeOpId> nextEntry : sortedNeighbors) {
                if (reqRem <= 0 || runWideBudgetRemaining[0] <= 0) {
                    budgetExceeded = true;
                    break;
                }
                reqRem--;
                runWideBudgetRemaining[0]--;

                PcodeOp nextOp = nextEntry.getKey();
                Identities.HighPcodeOpId nextId = nextEntry.getValue();
                Identities.HighPcodeOpId fromId = forward ? curId : nextId;
                Identities.HighPcodeOpId toId = forward ? nextId : curId;

                StatusEnums.QualificationStatus qual =
                        (fromId.correspondence() == StatusEnums.CorrespondenceStatus.UNMAPPED
                                || toId.correspondence() == StatusEnums.CorrespondenceStatus.UNMAPPED)
                                ? StatusEnums.QualificationStatus.UNMAPPED_DECOMPILER
                                : StatusEnums.QualificationStatus.QUALIFIED;

                edges.add(new DependencyEdge(
                        fromId,
                        toId,
                        StatusEnums.DependencyKind.DECOMPILER_SSA,
                        StatusEnums.FactOrigin.DECOMPILER_HIGH_PCODE,
                        req.scope(),
                        qual,
                        List.of()));
                members.add(nextId);
                if (visitedOps.add(nextOp)) {
                    queue.addLast(nextOp);
                }
            }
        }

        return finalizeSliceResult(requestId, req, seedId, members, edges, budgetExceeded, diagnostics);
    }

    private AnalysisReport.SliceResultEntry sliceHighVarnode(
            String requestId,
            SliceService.SliceRequest req,
            Identities.FunctionId fnId,
            VarnodeAST seedVn,
            DiagnosticCollector diagnostics,
            int effectiveWorkBudget,
            int[] runWideBudgetRemaining) {
        Identities.HighVarnodeId seedId = resolveHighVarnodeId(fnId, seedVn);
        boolean forward = req.direction() == StatusEnums.SliceDirection.FORWARD;

        Set<Varnode> allowedVns = new LinkedHashSet<>();
        allowedVns.add(seedVn);
        allowedVns.addAll(forward
                ? DecompilerUtils.getForwardSlice(seedVn)
                : DecompilerUtils.getBackwardSlice(seedVn));

        Map<VarnodeAST, Identities.HighVarnodeId> idCache = new HashMap<>();
        idCache.put(seedVn, seedId);
        Set<Identities.SliceMemberId> members = new TreeSet<>();
        Set<DependencyEdge> edges = new TreeSet<>();
        Set<VarnodeAST> visitedVns = new LinkedHashSet<>();
        Deque<VarnodeAST> queue = new ArrayDeque<>();

        visitedVns.add(seedVn);
        members.add(seedId);
        queue.add(seedVn);

        int reqRem = effectiveWorkBudget;
        boolean budgetExceeded = false;

        while (!queue.isEmpty() && !budgetExceeded) {
            VarnodeAST cur = queue.removeFirst();
            Identities.HighVarnodeId curId = idCache.computeIfAbsent(
                    cur, vn -> resolveHighVarnodeId(fnId, vn));

            List<VarnodeAST> neighbors = new ArrayList<>();
            if (forward) {
                Iterator<PcodeOp> descIt = cur.getDescendants();
                while (descIt.hasNext()) {
                    PcodeOp desc = descIt.next();
                    Varnode out = desc.getOutput();
                    if (out instanceof VarnodeAST outAst && allowedVns.contains(outAst)) {
                        neighbors.add(outAst);
                    }
                }
            } else {
                PcodeOp defOp = cur.getDef();
                if (defOp != null) {
                    for (int i = 0; i < defOp.getNumInputs(); i++) {
                        Varnode inVn = defOp.getInput(i);
                        if (inVn instanceof VarnodeAST inAst && allowedVns.contains(inAst)) {
                            neighbors.add(inAst);
                        }
                    }
                }
            }

            List<Map.Entry<VarnodeAST, Identities.HighVarnodeId>> sortedNeighbors =
                    new ArrayList<>(neighbors.size());
            for (VarnodeAST n : neighbors) {
                Identities.HighVarnodeId nId = idCache.computeIfAbsent(
                        n, vn -> resolveHighVarnodeId(fnId, vn));
                sortedNeighbors.add(Map.entry(n, nId));
            }
            sortedNeighbors.sort(Map.Entry.comparingByValue());

            for (Map.Entry<VarnodeAST, Identities.HighVarnodeId> nextEntry : sortedNeighbors) {
                if (reqRem <= 0 || runWideBudgetRemaining[0] <= 0) {
                    budgetExceeded = true;
                    break;
                }
                reqRem--;
                runWideBudgetRemaining[0]--;

                VarnodeAST nextVn = nextEntry.getKey();
                Identities.HighVarnodeId nextId = nextEntry.getValue();
                Identities.HighVarnodeId fromId = forward ? curId : nextId;
                Identities.HighVarnodeId toId = forward ? nextId : curId;

                boolean unmapped = (fromId.defOpId() != null
                        && fromId.defOpId().correspondence() == StatusEnums.CorrespondenceStatus.UNMAPPED)
                        || (toId.defOpId() != null
                        && toId.defOpId().correspondence() == StatusEnums.CorrespondenceStatus.UNMAPPED);
                StatusEnums.QualificationStatus qual = unmapped
                        ? StatusEnums.QualificationStatus.UNMAPPED_DECOMPILER
                        : StatusEnums.QualificationStatus.QUALIFIED;

                edges.add(new DependencyEdge(
                        fromId,
                        toId,
                        StatusEnums.DependencyKind.DECOMPILER_SSA,
                        StatusEnums.FactOrigin.DECOMPILER_HIGH_PCODE,
                        req.scope(),
                        qual,
                        List.of()));
                members.add(nextId);
                if (visitedVns.add(nextVn)) {
                    queue.addLast(nextVn);
                }
            }
        }

        return finalizeSliceResult(requestId, req, seedId, members, edges, budgetExceeded, diagnostics);
    }

    private AnalysisReport.SliceResultEntry finalizeSliceResult(
            String requestId,
            SliceService.SliceRequest req,
            Identities.SliceMemberId seedId,
            Set<Identities.SliceMemberId> members,
            Set<DependencyEdge> edges,
            boolean budgetExceeded,
            DiagnosticCollector diagnostics) {
        List<String> diagIds = new ArrayList<>();
        if (budgetExceeded) {
            AnalysisReport.Diagnostic diag = diagnostics.emit(
                    StatusEnums.DiagnosticCode.DEPENDENCY_BUDGET_EXCEEDED,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Decompiler slice exceeded dependency work budget",
                    req.scope(),
                    seedId);
            diagIds.add(diag.diagnosticId());
        }

        List<Identities.SliceMemberId> memberList = List.copyOf(members);
        Map<Identities.SliceMemberId, Integer> indexMap = new LinkedHashMap<>(memberList.size());
        for (int i = 0; i < memberList.size(); i++) {
            indexMap.put(memberList.get(i), i);
        }
        List<AnalysisReport.SliceEdge> sliceEdges = new ArrayList<>(edges.size());
        for (DependencyEdge edge : edges) {
            sliceEdges.add(new AnalysisReport.SliceEdge(
                    indexMap.get(edge.from()),
                    indexMap.get(edge.to()),
                    edge.kind(),
                    edge.origin(),
                    edge.scopeId(),
                    edge.qualification(),
                    edge.diagnosticIds()));
        }
        sliceEdges.sort(SLICE_EDGE_ORDER);
        StatusEnums.ComponentAssessment assessment = budgetExceeded
                ? StatusEnums.ComponentAssessment.INCOMPLETE
                : StatusEnums.ComponentAssessment.COMPLETE;
        return new AnalysisReport.SliceResultEntry(
                requestId,
                seedId,
                req.direction(),
                req.relations(),
                req.scope(),
                assessment,
                memberList,
                sliceEdges,
                diagIds);
    }

    private DecompileOutcome getOrDecompile(
            Identities.FunctionId fnId, DiagnosticCollector diagnostics) {
        DecompileOutcome cached = decompileCache.get(fnId);
        if (cached != null) {
            return cached;
        }
        Function fn = findFunction(program, fnId);
        if (fn == null) {
            return null;
        }
        DecompileOutcome outcome = backend.decompile(
                program, fn, timeoutSeconds, DEFAULT_MAX_PAYLOAD_MBYTES);
        decompileCache.put(fnId, outcome);
        if (outcome != null && !outcome.completed()) {
            StatusEnums.DiagnosticCode code = outcome.timedOut()
                    ? StatusEnums.DiagnosticCode.DECOMPILER_TIMEOUT
                    : StatusEnums.DiagnosticCode.DECOMPILER_PROCESS_CRASHED;
            String msg = outcome.errorMessage() != null && !outcome.errorMessage().isBlank()
                    ? outcome.errorMessage()
                    : (outcome.timedOut() ? "Decompiler timed out" : "Decompiler process crashed");
            diagnostics.emit(
                    code,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    msg,
                    Identities.ScopeId.decompilerLocal(fnId),
                    fnId);
        }
        return outcome;
    }

    private static DecompileOutcome runGhidraDecompiler(
            Program program, Function function, int timeoutSeconds, int maxPayloadMBytes) {
        DecompInterface ifc = new DecompInterface();
        try {
            DecompileOptions options = new DecompileOptions();
            options.setMaxPayloadMBytes(maxPayloadMBytes);
            options.setDefaultTimeout(timeoutSeconds);
            ifc.setOptions(options);
            if (!ifc.openProgram(program)) {
                return new DecompileOutcome(
                        false, false, false, true, ifc.getLastMessage(), null);
            }
            long startNanos = System.nanoTime();
            DecompileResults res = ifc.decompileFunction(
                    function, timeoutSeconds, TaskMonitor.DUMMY);
            long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
            if (res == null) {
                return new DecompileOutcome(false, false, false, true, "Null DecompileResults", null);
            }
            if (res.isTimedOut()) {
                return new DecompileOutcome(false, true, false, false, res.getErrorMessage(), null);
            }
            if (res.isCancelled()) {
                return new DecompileOutcome(false, false, true, false, res.getErrorMessage(), null);
            }
            if (!res.decompileCompleted() || res.getHighFunction() == null) {
                boolean crashed = elapsedMs < (timeoutSeconds * 1000L) || res.failedToStart();
                return new DecompileOutcome(false, false, false, crashed, res.getErrorMessage(), null);
            }
            return new DecompileOutcome(true, false, false, false, null, res.getHighFunction());
        } finally {
            ifc.dispose();
        }
    }

    private PcodeOpAST findMatchingHighOp(
            HighFunction highFn, Identities.FunctionId fnId, Identities.SliceSeedOrMember seed) {
        String targetHex;
        int seqTime;
        int seqUniq;
        if (seed instanceof SliceSeedSelector.DecompilerOpSeed opSeed) {
            if (!fnId.equals(opSeed.functionId())) {
                return null;
            }
            targetHex = opSeed.seqTargetHex();
            seqTime = opSeed.seqTime();
            seqUniq = opSeed.seqUniq();
        } else if (seed instanceof Identities.HighPcodeOpId opId) {
            if (!fnId.equals(opId.functionId())) {
                return null;
            }
            targetHex = opId.seqTargetHex();
            seqTime = opId.seqTime();
            seqUniq = opId.seqUniq();
        } else {
            return null;
        }

        Iterator<PcodeOpAST> it = highFn.getPcodeOps();
        while (it.hasNext()) {
            PcodeOpAST op = it.next();
            SequenceNumber seq = op.getSeqnum();
            if (seq.getTarget() == null) {
                continue;
            }
            String hex = "0x" + Long.toHexString(seq.getTarget().getOffset());
            if (targetHex.equals(hex) && seq.getTime() == seqTime && seq.getOrder() == seqUniq) {
                return op;
            }
        }
        return null;
    }

    private VarnodeAST findMatchingHighVarnode(
            HighFunction highFn, Identities.FunctionId fnId, Identities.SliceSeedOrMember seed) {
        String space;
        String offsetHex;
        int size;
        int uniqueId;
        if (seed instanceof SliceSeedSelector.DecompilerVarnodeSeed vnSeed) {
            if (!fnId.equals(vnSeed.functionId())) {
                return null;
            }
            space = vnSeed.space();
            offsetHex = vnSeed.offsetHex();
            size = vnSeed.size();
            uniqueId = vnSeed.uniqueId();
        } else if (seed instanceof Identities.HighVarnodeId vnId) {
            if (!fnId.equals(vnId.functionId())) {
                return null;
            }
            space = vnId.space();
            offsetHex = vnId.offsetHex();
            size = vnId.size();
            uniqueId = vnId.uniqueId();
        } else {
            return null;
        }

        Iterator<VarnodeAST> it = highFn.locRange();
        while (it.hasNext()) {
            VarnodeAST vn = it.next();
            Address addr = vn.getAddress();
            String vnSpace = addr.getAddressSpace() != null ? addr.getAddressSpace().getName() : "";
            String vnOffset = "0x" + Long.toHexString(addr.getOffset());
            if (space.equals(vnSpace)
                    && offsetHex.equals(vnOffset)
                    && vn.getSize() == size
                    && vn.getUniqueId() == uniqueId) {
                return vn;
            }
        }
        return null;
    }

    private static Function findFunction(Program program, Identities.FunctionId fnId) {
        FunctionIterator it = program.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function fn = it.next();
            if (fnId.equals(ResolvedCallSiteIndex.toFunctionId(fn))) {
                return fn;
            }
        }
        return null;
    }

    private static boolean varnodeSpaceMatches(Varnode rawVn, Varnode highVn) {
        if (rawVn == null || highVn == null) {
            return false;
        }
        return normalizeSpaceCategory(rawVn).equals(normalizeSpaceCategory(highVn));
    }

    private static String normalizeSpaceCategory(Varnode vn) {
        if (vn.isConstant()) {
            return "const";
        }
        if (vn.isRegister()) {
            return "register";
        }
        if (vn.isUnique()) {
            return "unique";
        }
        Address addr = vn.getAddress();
        if (addr != null) {
            if (addr.isStackAddress()) {
                return "ram";
            }
            AddressSpace space = addr.getAddressSpace();
            if (space != null) {
                String name = space.getName();
                if ("stack".equalsIgnoreCase(name)) {
                    return "ram";
                }
                if (space.isMemorySpace() || vn.isAddress()) {
                    return "ram";
                }
                return name;
            }
        }
        return "unknown";
    }

    private static boolean isOpSeedType(Identities.SliceSeedOrMember seed) {
        return seed instanceof SliceSeedSelector.DecompilerOpSeed
                || seed instanceof Identities.HighPcodeOpId;
    }

    private static boolean isVarnodeSeedType(Identities.SliceSeedOrMember seed) {
        return seed instanceof SliceSeedSelector.DecompilerVarnodeSeed
                || seed instanceof Identities.HighVarnodeId;
    }

    private static boolean isEnvEnabled() {
        String val = System.getenv(ENV_ENABLE_DECOMPILER);
        return val == null || !"false".equalsIgnoreCase(val.trim());
    }

    private static AnalysisReport.SliceResultEntry outOfScope(
            String requestId,
            SliceService.SliceRequest req,
            DiagnosticCollector diagnostics,
            String reason) {
        AnalysisReport.Diagnostic diag = diagnostics.emit(
                StatusEnums.DiagnosticCode.SEED_OUT_OF_SCOPE,
                StatusEnums.DiagnosticSeverity.WARNING,
                reason,
                req.scope(),
                req.seed() instanceof Identities.LocationId loc ? loc : null);
        return new AnalysisReport.SliceResultEntry(
                requestId,
                req.seed(),
                req.direction(),
                req.relations(),
                req.scope(),
                StatusEnums.ComponentAssessment.NOT_EVALUATED,
                List.of(),
                List.of(),
                List.of(diag.diagnosticId()));
    }

    private static AnalysisReport.SliceResultEntry failedDecompile(
            String requestId,
            SliceService.SliceRequest req,
            DiagnosticCollector diagnostics,
            StatusEnums.DiagnosticCode code,
            String message) {
        AnalysisReport.Diagnostic diag = diagnostics.emit(
                code,
                StatusEnums.DiagnosticSeverity.WARNING,
                message,
                req.scope(),
                req.seed() instanceof Identities.LocationId loc ? loc : null);
        return new AnalysisReport.SliceResultEntry(
                requestId,
                req.seed(),
                req.direction(),
                req.relations(),
                req.scope(),
                StatusEnums.ComponentAssessment.INCOMPLETE,
                List.of(),
                List.of(),
                List.of(diag.diagnosticId()));
    }
}
