package com.bai.dep;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities;
import com.bai.contract.ProfileManifest;
import com.bai.contract.SliceSeedSelector;
import com.bai.contract.StatusEnums;
import com.bai.contract.StrictJsonCodec;
import com.bai.dep.DependencyGraph.BoundaryLoadTarget;
import com.bai.dep.DependencyGraph.BoundaryStoreTarget;
import com.bai.dep.DependencyGraph.ContextBoundarySummary;
import com.bai.dep.DependencyGraph.EdgeMetadata;
import com.bai.dep.DependencyGraph.LocalContextDependencyGraph;
import com.bai.dep.DependencyGraph.MemorySpan;
import com.bai.env.ALoc;
import com.bai.env.Context;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.solver.ResolvedCallSiteIndex.CallSiteKey;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.DiagnosticCollector;
import com.bai.util.RunSession;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Demand-driven dependency graph materialization and cross-scope slicing service (§7 S06).
 * Enforces two-tier budget accounting (run-wide {@code dependency_work_budget} across builds + BFS
 * and cache-order-invariant per-request {@code work_budget} over BFS traversal units only),
 * CLI-before-checker execution ordering, and symmetric caller/callee {@code CONTEXT} BFS.
 */
public class SliceService {

    /**
     * Default run-wide dependency work budget used when {@link RunSession} is absent.
     */
    public static final int DEFAULT_DEPENDENCY_WORK_BUDGET = 100_000;

    /**
     * Immutable slice query descriptor matching {@code :contract} identity, scope, and budget types.
     */
    public record SliceRequest(
            String requestId,
            String checkerId,
            Identities.SliceSeedOrMember seed,
            Identities.ScopeId scope,
            StatusEnums.SliceDirection direction,
            StatusEnums.SliceRelations relations,
            Integer workBudget) {

        /**
         * Validates required query parameters.
         */
        public SliceRequest {
            Objects.requireNonNull(seed, "seed");
            Objects.requireNonNull(scope, "scope");
            Objects.requireNonNull(direction, "direction");
            Objects.requireNonNull(relations, "relations");
        }
    }

    /**
     * Canonical comparator for checker-declared requests sorted by
     * {@code (checkerId, seed, scope, direction, relations)}.
     */
    public static final Comparator<SliceRequest> CANONICAL_CHECKER_REQUEST_ORDER = Comparator
            .comparing(SliceRequest::checkerId, Comparator.nullsFirst(String::compareTo))
            .thenComparing(r -> canonicalSeedKey(r.seed()))
            .thenComparing(SliceRequest::scope)
            .thenComparing(r -> r.direction().name())
            .thenComparing(r -> r.relations().name())
            .thenComparing(SliceRequest::requestId, Comparator.nullsFirst(String::compareTo));

    /**
     * Canonical comparator for CLI requests sorted by {@code requestId}.
     */
    public static final Comparator<SliceRequest> CLI_REQUEST_ORDER = Comparator
            .comparing(SliceRequest::requestId, Comparator.nullsFirst(String::compareTo));

    private static final Comparator<AnalysisReport.SliceEdge> SLICE_EDGE_ORDER = Comparator
            .comparingInt(AnalysisReport.SliceEdge::fromIndex)
            .thenComparingInt(AnalysisReport.SliceEdge::toIndex)
            .thenComparing(e -> e.kind().name())
            .thenComparing(e -> e.origin().name())
            .thenComparing(AnalysisReport.SliceEdge::scopeId)
            .thenComparing(e -> e.qualification().name());

    private final FrozenNativeFacts facts;
    private final DiagnosticCollector diagnosticCollector;
    private final NativeDependencyExtractor extractor;
    private final DecompilerSliceAdapter decompilerAdapter;
    private final int runWideBudgetMax;
    private int runWideBudgetRemaining;

    private final Map<Identities.ScopeId, DependencyGraph> graphCache = new LinkedHashMap<>();
    private final Map<Identities.ContextId, LocalContextDependencyGraph> localCache = new LinkedHashMap<>();
    private final Set<Identities.ContextId> budgetChargedContexts = new LinkedHashSet<>();
    private final Set<Identities.FunctionId> budgetChargedFunctions = new LinkedHashSet<>();

    private final EnumSet<StatusEnums.CapabilityId> requiredCapabilities =
            EnumSet.noneOf(StatusEnums.CapabilityId.class);
    private final EnumMap<StatusEnums.CapabilityId, Set<String>> capabilityDiagIds =
            new EnumMap<>(StatusEnums.CapabilityId.class);
    private final EnumMap<StatusEnums.CapabilityId, StatusEnums.ComponentAssessment> capabilityAssessments =
            new EnumMap<>(StatusEnums.CapabilityId.class);
    private final EnumMap<StatusEnums.CapabilityId, String> capabilitySummaries =
            new EnumMap<>(StatusEnums.CapabilityId.class);

    private boolean hasNativeS01Demand;
    private boolean hasDecompilerDemand;
    private boolean nativeS01Degraded;
    private boolean decompilerDegraded;

    /**
     * Protected no-arg constructor for isolated test doubles.
     */
    protected SliceService() {
        this.facts = null;
        this.diagnosticCollector = new DiagnosticCollector();
        this.extractor = null;
        this.decompilerAdapter = null;
        this.runWideBudgetMax = DEFAULT_DEPENDENCY_WORK_BUDGET;
        this.runWideBudgetRemaining = DEFAULT_DEPENDENCY_WORK_BUDGET;
        for (StatusEnums.CapabilityId id : StatusEnums.CapabilityId.values()) {
            capabilityDiagIds.put(id, new LinkedHashSet<>());
            capabilityAssessments.put(id, StatusEnums.ComponentAssessment.NOT_EVALUATED);
            capabilitySummaries.put(id, "Not requested");
        }
    }

    /**
     * Creates a {@link SliceService} using the budget from {@link RunSession} or {@link #DEFAULT_DEPENDENCY_WORK_BUDGET}.
     */
    public SliceService(FrozenNativeFacts facts) {
        this(facts, null, null, resolveConfiguredBudget(facts));
    }

    /**
     * Creates a {@link SliceService} with an explicit run-wide work budget.
     */
    public SliceService(FrozenNativeFacts facts, int runWideBudget) {
        this(facts, null, null, runWideBudget);
    }

    /**
     * Creates a {@link SliceService} wired to {@code diagnosticCollector} and configured budget.
     */
    public SliceService(FrozenNativeFacts facts, DiagnosticCollector diagnosticCollector) {
        this(facts, diagnosticCollector, null, resolveConfiguredBudget(facts));
    }

    /**
     * Creates a {@link SliceService} with an explicit {@link DiagnosticCollector} and run-wide work budget.
     */
    public SliceService(
            FrozenNativeFacts facts,
            DiagnosticCollector diagnosticCollector,
            int runWideBudget) {
        this(facts, diagnosticCollector, null, runWideBudget);
    }

    /**
     * Creates a {@link SliceService} with explicit {@link DiagnosticCollector}, {@link DecompilerSliceAdapter},
     * and run-wide work budget.
     */
    public SliceService(
            FrozenNativeFacts facts,
            DiagnosticCollector diagnosticCollector,
            DecompilerSliceAdapter decompilerAdapter,
            int runWideBudget) {
        this.facts = Objects.requireNonNull(facts, "facts");
        this.diagnosticCollector = resolveDiagnosticCollector(facts, diagnosticCollector);
        this.extractor = new NativeDependencyExtractor(facts);
        this.decompilerAdapter = decompilerAdapter != null
                ? decompilerAdapter
                : new DecompilerSliceAdapter(
                        facts.readOnlyRunContext() != null ? facts.readOnlyRunContext().program() : null,
                        facts.pcodeView());
        this.runWideBudgetMax = Math.max(1, runWideBudget);
        this.runWideBudgetRemaining = this.runWideBudgetMax;
        for (StatusEnums.CapabilityId id : StatusEnums.CapabilityId.values()) {
            capabilityDiagIds.put(id, new LinkedHashSet<>());
            capabilityAssessments.put(id, StatusEnums.ComponentAssessment.NOT_EVALUATED);
            capabilitySummaries.put(id, "Not requested");
        }
    }

    /**
     * Returns the {@link DiagnosticCollector} receiving dependency/slicing diagnostics.
     */
    public DiagnosticCollector diagnosticCollector() {
        return diagnosticCollector;
    }

    /**
     * Returns an immutable snapshot of all {@link DependencyGraph}s materialized so far.
     */
    public Map<Identities.ScopeId, DependencyGraph> materializedGraphsSnapshot() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(graphCache));
    }

    /**
     * Returns remaining run-wide dependency work units.
     */
    public int remainingRunWideBudget() {
        return runWideBudgetRemaining;
    }

    /**
     * Executes CLI requests first (sorted by {@code requestId}), followed by checker requests
     * (sorted by {@link #CANONICAL_CHECKER_REQUEST_ORDER} under per-checker fair-share budget caps).
     */
    public List<AnalysisReport.SliceResultEntry> executeAll(
            List<SliceRequest> cliRequests, List<SliceRequest> checkerRequests) {
        List<AnalysisReport.SliceResultEntry> results = new ArrayList<>();
        if (cliRequests != null && !cliRequests.isEmpty()) {
            List<SliceRequest> sortedCli = new ArrayList<>(cliRequests);
            sortedCli.sort(CLI_REQUEST_ORDER);
            for (SliceRequest req : sortedCli) {
                results.add(slice(req));
            }
        }
        if (checkerRequests != null && !checkerRequests.isEmpty()) {
            List<SliceRequest> sortedChecker = new ArrayList<>(checkerRequests);
            sortedChecker.sort(CANONICAL_CHECKER_REQUEST_ORDER);

            Map<String, List<SliceRequest>> byChecker = new LinkedHashMap<>();
            for (SliceRequest req : sortedChecker) {
                String key = req.checkerId() != null ? req.checkerId() : "";
                byChecker.computeIfAbsent(key, ignored -> new ArrayList<>()).add(req);
            }
            int remainingCheckers = byChecker.size();
            for (Map.Entry<String, List<SliceRequest>> group : byChecker.entrySet()) {
                int checkerShare = Math.max(1, runWideBudgetRemaining / Math.max(1, remainingCheckers));
                int checkerSpent = 0;
                for (SliceRequest req : group.getValue()) {
                    int allowed = Math.max(0, checkerShare - checkerSpent);
                    int effectiveBudget = req.workBudget() != null
                            ? Math.min(req.workBudget(), Math.max(1, allowed))
                            : Math.max(1, allowed);
                    if (allowed <= 0) {
                        effectiveBudget = 0;
                    }
                    int beforeRun = runWideBudgetRemaining;
                    SliceRequest capped = new SliceRequest(
                            req.requestId(), req.checkerId(), req.seed(), req.scope(),
                            req.direction(), req.relations(), effectiveBudget);
                    results.add(slice(capped));
                    checkerSpent += Math.max(0, beforeRun - runWideBudgetRemaining);
                }
                remainingCheckers--;
            }
        }
        return Collections.unmodifiableList(results);
    }

    /**
     * Lazily materializes and caches the {@link DependencyGraph} for {@code scopeId}, charging
     * materialized nodes + edges against the run-wide budget (never against per-request BFS budgets).
     */
    public Optional<DependencyGraph> dependencyGraph(Identities.ScopeId scopeId) {
        if (scopeId == null || scopeId.kind() == StatusEnums.ScopeKind.RUN) {
            return Optional.empty();
        }
        DependencyGraph cached = graphCache.get(scopeId);
        if (cached != null) {
            return Optional.of(cached);
        }
        if (scopeId.kind() == StatusEnums.ScopeKind.CONTEXT) {
            LocalContextDependencyGraph local = getOrBuildLocalGraph(scopeId.contextId());
            if (local == null) {
                return Optional.empty();
            }
            DependencyGraph wrapped = local.toDependencyGraph();
            graphCache.put(scopeId, wrapped);
            return Optional.of(wrapped);
        }
        if (scopeId.kind() == StatusEnums.ScopeKind.FUNCTION) {
            Identities.FunctionId fnId = scopeId.functionId();
            DependencyGraph fnGraph = extractor.extractFunction(fnId);
            if (fnGraph == null) {
                return Optional.empty();
            }
            if (budgetChargedFunctions.add(fnId)) {
                for (Context ctx : facts.contextsForFunctionId(fnId)) {
                    Identities.ContextId cid = ResolvedCallSiteIndex.toContextId(ctx);
                    if (cid != null && budgetChargedContexts.add(cid)) {
                        chargeRunWideGraphUnits(extractor.extractContext(ctx).workUnits());
                    }
                }
            }
            registerDiagnostics(fnGraph.diagnostics());
            graphCache.put(scopeId, fnGraph);
            return Optional.of(fnGraph);
        }
        if (scopeId.kind() == StatusEnums.ScopeKind.DECOMPILER_LOCAL) {
            Optional<DependencyGraph> decompGraph = decompilerAdapter.buildDependencyGraph(
                    scopeId.functionId(), diagnosticCollector);
            decompGraph.ifPresent(g -> {
                chargeRunWideGraphUnits(g.workUnits());
                graphCache.put(scopeId, g);
            });
            return decompGraph;
        }
        return Optional.empty();
    }

    /**
     * Executes a single {@link SliceRequest} and updates S01–S06 capability statuses.
     */
    public AnalysisReport.SliceResultEntry slice(SliceRequest req) {
        Objects.requireNonNull(req, "req");
        String requestId = normalizeRequestId(req);
        EnumSet<StatusEnums.CapabilityId> demanded = requiredCapabilitiesFor(req.scope(), req.relations());
        markCapabilitiesDemanded(demanded, req.scope().kind());

        if (req.scope().kind() == StatusEnums.ScopeKind.RUN) {
            return outOfScopeResult(requestId, req, demanded, "RUN scope cannot be sliced");
        }
        if (req.scope().kind() == StatusEnums.ScopeKind.DECOMPILER_LOCAL) {
            int perReqBudget = req.workBudget() != null ? req.workBudget() : runWideBudgetMax;
            int[] runBudgetHolder = new int[]{runWideBudgetRemaining};
            AnalysisReport.SliceResultEntry decompRes = decompilerAdapter.slice(
                    requestId, req, diagnosticCollector, perReqBudget, runBudgetHolder);
            runWideBudgetRemaining = Math.max(0, runBudgetHolder[0]);
            if (decompRes.assessment() == StatusEnums.ComponentAssessment.INCOMPLETE) {
                decompilerDegraded = true;
            }
            for (String diagId : decompRes.diagnosticIds()) {
                capabilityDiagIds.get(StatusEnums.CapabilityId.S01).add(diagId);
                capabilityDiagIds.get(StatusEnums.CapabilityId.S06).add(diagId);
            }
            return decompRes;
        }

        Identities.NativeOpId resolvedSeed = resolveNativeSeed(req.seed());
        if (resolvedSeed == null) {
            return outOfScopeResult(requestId, req, demanded,
                    "Seed type is incompatible with native scope " + req.scope().kind());
        }

        Optional<DependencyGraph> rootOpt = dependencyGraph(req.scope());
        if (rootOpt.isEmpty()) {
            return outOfScopeResult(requestId, req, demanded,
                    "Target scope does not exist in converged native facts: " + req.scope().canonicalKey());
        }
        DependencyGraph rootGraph = rootOpt.get();
        if (!rootGraph.nodes().contains(resolvedSeed)) {
            return outOfScopeResult(requestId, req, demanded,
                    "Seed op " + resolvedSeed.canonicalKey() + " is not reachable in scope "
                            + req.scope().canonicalKey());
        }

        int perReqBudget = req.workBudget() != null ? req.workBudget() : runWideBudgetMax;
        if (!hasBudget(perReqBudget)) {
            AnalysisReport.Diagnostic diag = emitDiagnostic(
                    StatusEnums.DiagnosticCode.DEPENDENCY_BUDGET_EXCEEDED,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Dependency work budget exhausted before BFS traversal",
                    req.scope(),
                    resolvedSeed);
            degradeCapabilities(demanded, diag.diagnosticId(), false);
            return new AnalysisReport.SliceResultEntry(
                    requestId,
                    resolvedSeed,
                    req.direction(),
                    req.relations(),
                    req.scope(),
                    StatusEnums.ComponentAssessment.INCOMPLETE,
                    List.of(resolvedSeed),
                    List.of(),
                    List.of(diag.diagnosticId()));
        }

        if (req.scope().kind() == StatusEnums.ScopeKind.FUNCTION) {
            return sliceFunctionScope(requestId, req, resolvedSeed, rootGraph, demanded, perReqBudget);
        }
        return sliceContextScope(requestId, req, resolvedSeed, demanded, perReqBudget);
    }

    /**
     * Marks checker-required capabilities as evaluated when {@code collectSliceRequests} finishes
     * cleanly with zero matched triggers (§3.3).
     */
    public void markCheckerCapabilitiesEvaluated(
            Set<StatusEnums.CapabilityId> caps, boolean clean, String summary) {
        if (caps == null || caps.isEmpty()) {
            return;
        }
        for (StatusEnums.CapabilityId id : caps) {
            requiredCapabilities.add(id);
            if (clean) {
                if (capabilityAssessments.get(id) == StatusEnums.ComponentAssessment.NOT_EVALUATED) {
                    capabilityAssessments.put(id, StatusEnums.ComponentAssessment.COMPLETE);
                    if (summary != null && !summary.isBlank()) {
                        capabilitySummaries.put(id, summary);
                    }
                }
            } else {
                capabilityAssessments.put(id, StatusEnums.ComponentAssessment.INCOMPLETE);
            }
        }
    }

    /**
     * Returns canonical status entries for all 6 capabilities {@code S01}–{@code S06} (§3.3).
     */
    public List<AnalysisReport.CapabilityStatus> capabilityStatuses() {
        List<AnalysisReport.CapabilityStatus> statuses = new ArrayList<>(StatusEnums.CapabilityId.values().length);
        for (StatusEnums.CapabilityId id : StatusEnums.CapabilityId.values()) {
            boolean required = requiredCapabilities.contains(id);
            StatusEnums.ComponentAssessment assessment = computeCapabilityAssessment(id, required);
            String summary = required ? capabilitySummaries.get(id) : "Not requested";
            List<String> diagIds = capabilityDiagIds.get(id).stream().sorted().toList();
            statuses.add(new AnalysisReport.CapabilityStatus(
                    id,
                    true,
                    required,
                    summary,
                    assessment,
                    diagIds));
        }
        return Collections.unmodifiableList(statuses);
    }

    /**
     * Returns the rolled-up {@link AnalysisReport.DependenciesSection} per §3.3.
     */
    public AnalysisReport.DependenciesSection dependenciesSection() {
        List<AnalysisReport.CapabilityStatus> caps = capabilityStatuses();
        boolean anyRequiredIncomplete = false;
        boolean allNotEvaluated = true;
        for (AnalysisReport.CapabilityStatus cap : caps) {
            if (cap.assessment() != StatusEnums.ComponentAssessment.NOT_EVALUATED) {
                allNotEvaluated = false;
            }
            if (cap.required() && cap.assessment() != StatusEnums.ComponentAssessment.COMPLETE) {
                anyRequiredIncomplete = true;
            }
        }
        StatusEnums.OverallAssessment overall = allNotEvaluated
                ? StatusEnums.OverallAssessment.NOT_ASSESSED
                : (anyRequiredIncomplete
                        ? StatusEnums.OverallAssessment.INCOMPLETE
                        : StatusEnums.OverallAssessment.COMPLETE);
        return new AnalysisReport.DependenciesSection(overall, caps);
    }

    private AnalysisReport.SliceResultEntry sliceFunctionScope(
            String requestId,
            SliceRequest req,
            Identities.NativeOpId seed,
            DependencyGraph graph,
            EnumSet<StatusEnums.CapabilityId> demanded,
            int perReqBudget) {
        boolean forward = req.direction() == StatusEnums.SliceDirection.FORWARD;
        Set<Identities.SliceMemberId> visitedMembers = new TreeSet<>();
        Set<DependencyEdge> traversedEdges = new TreeSet<>();
        Deque<Identities.SliceMemberId> queue = new ArrayDeque<>();
        Set<String> sliceDiagIds = new LinkedHashSet<>();

        visitedMembers.add(seed);
        queue.add(seed);
        int reqBudgetRem = perReqBudget;
        boolean budgetExceeded = false;
        boolean incompleteEncountered = !graph.isComplete();
        if (incompleteEncountered) {
            sliceDiagIds.addAll(graph.diagnosticIds());
        }

        while (!queue.isEmpty() && !budgetExceeded) {
            Identities.SliceMemberId cur = queue.removeFirst();
            List<DependencyEdge> adj = forward ? graph.outgoing(cur) : graph.incoming(cur);
            for (DependencyEdge edge : adj) {
                if (!matchesRelations(edge.kind(), req.relations())) {
                    continue;
                }
                if (!hasBudget(reqBudgetRem)) {
                    budgetExceeded = true;
                    break;
                }
                reqBudgetRem--;
                runWideBudgetRemaining--;

                traversedEdges.add(edge);
                sliceDiagIds.addAll(edge.diagnosticIds());
                if (edge.qualification() != StatusEnums.QualificationStatus.QUALIFIED) {
                    incompleteEncountered = true;
                }

                Identities.SliceMemberId next = forward ? edge.to() : edge.from();
                if (visitedMembers.add(next)) {
                    queue.addLast(next);
                }
            }
        }

        if (budgetExceeded) {
            AnalysisReport.Diagnostic diag = emitDiagnostic(
                    StatusEnums.DiagnosticCode.DEPENDENCY_BUDGET_EXCEEDED,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Slice traversal exceeded dependency work budget",
                    req.scope(),
                    seed);
            sliceDiagIds.add(diag.diagnosticId());
            incompleteEncountered = true;
        }

        recordCapabilityOutcomes(demanded, traversedEdges, sliceDiagIds, incompleteEncountered, budgetExceeded);
        return buildSliceResultEntry(
                requestId, req, seed, visitedMembers, traversedEdges, sliceDiagIds, incompleteEncountered);
    }

    private AnalysisReport.SliceResultEntry sliceContextScope(
            String requestId,
            SliceRequest req,
            Identities.NativeOpId seed,
            EnumSet<StatusEnums.CapabilityId> demanded,
            int perReqBudget) {
        boolean forward = req.direction() == StatusEnums.SliceDirection.FORWARD;
        Identities.ContextId rootCtxId = req.scope().contextId();

        Set<Identities.SliceMemberId> visitedMembers = new TreeSet<>();
        Set<DependencyEdge> traversedEdges = new TreeSet<>();
        Set<String> sliceDiagIds = new LinkedHashSet<>();

        Set<ContextTraversalState> visitedStates = new LinkedHashSet<>();
        Deque<ContextTraversalState> queue = new ArrayDeque<>();

        ContextTraversalState start = new ContextTraversalState(
                seed, rootCtxId, null, null, false, false);
        visitedStates.add(start);
        visitedMembers.add(seed);
        queue.add(start);

        int reqBudgetRem = perReqBudget;
        boolean budgetExceeded = false;
        boolean incompleteEncountered = false;

        while (!queue.isEmpty() && !budgetExceeded) {
            ContextTraversalState state = queue.removeFirst();
            LocalContextDependencyGraph local = getOrBuildLocalGraph(state.contextId);
            if (local == null) {
                continue;
            }
            if (!local.isComplete()) {
                incompleteEncountered = true;
                sliceDiagIds.addAll(local.diagnosticIds());
            }
            if (local.callStringTruncated()) {
                AnalysisReport.Diagnostic truncDiag = emitDiagnostic(
                        StatusEnums.DiagnosticCode.CONTEXT_MERGED_TRAVERSAL,
                        StatusEnums.DiagnosticSeverity.WARNING,
                        "Traversal entered call-string-truncated context " + state.contextId.canonicalKey(),
                        local.scopeId(),
                        state.opId);
                sliceDiagIds.add(truncDiag.diagnosticId());
                incompleteEncountered = true;
            }

            // 1. Intraprocedural edges inside state.contextId (bypassing CALL summary passthrough on expanded callees).
            List<DependencyEdge> adj = forward ? local.outgoing(state.opId) : local.incoming(state.opId);
            for (DependencyEdge edge : adj) {
                if (!matchesRelations(edge.kind(), req.relations())) {
                    continue;
                }
                EdgeMetadata meta = local.edgeMetadata(edge);
                if (shouldBypassIntraproceduralEdge(edge, meta, state, forward)) {
                    continue;
                }
                if (!extentMatches(state.extentFilter, meta)) {
                    continue;
                }
                if (!hasBudget(reqBudgetRem)) {
                    budgetExceeded = true;
                    break;
                }
                reqBudgetRem--;
                runWideBudgetRemaining--;

                traversedEdges.add(edge);
                sliceDiagIds.addAll(edge.diagnosticIds());
                if (edge.qualification() != StatusEnums.QualificationStatus.QUALIFIED) {
                    incompleteEncountered = true;
                }

                Identities.SliceMemberId nextMember = forward ? edge.to() : edge.from();
                if (nextMember instanceof Identities.NativeOpId nextOp) {
                    ALoc nextReg = (edge.kind() == StatusEnums.DependencyKind.DATA_REG && meta != null)
                            ? meta.regALoc() : null;
                    visitedMembers.add(nextOp);
                    for (MemorySpan nextExtent : computeNextExtents(state.extentFilter, edge.kind(), meta)) {
                        ContextTraversalState nextState = new ContextTraversalState(
                                nextOp, state.contextId, nextExtent, nextReg, false, false);
                        if (visitedStates.add(nextState)) {
                            queue.addLast(nextState);
                        }
                    }
                }
            }
            if (budgetExceeded) {
                break;
            }

            // 2. Interprocedural DATA expansions across caller <-> callee boundaries.
            if (req.relations() != StatusEnums.SliceRelations.CONTROL) {
                if (forward) {
                    budgetExceeded = expandForwardCrossCall(
                            state, local, visitedStates, visitedMembers, traversedEdges,
                            sliceDiagIds, queue, new int[]{reqBudgetRem});
                } else {
                    budgetExceeded = expandBackwardCrossCall(
                            state, local, visitedStates, visitedMembers, traversedEdges,
                            sliceDiagIds, queue, new int[]{reqBudgetRem});
                }
                // Sync remaining budget from expansion helper.
                reqBudgetRem = lastExpansionRemainingBudget;
                if (lastExpansionIncomplete) {
                    incompleteEncountered = true;
                }
            }
        }

        if (budgetExceeded) {
            AnalysisReport.Diagnostic diag = emitDiagnostic(
                    StatusEnums.DiagnosticCode.DEPENDENCY_BUDGET_EXCEEDED,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Context-sensitive slice traversal exceeded dependency work budget",
                    req.scope(),
                    seed);
            sliceDiagIds.add(diag.diagnosticId());
            incompleteEncountered = true;
        }

        recordCapabilityOutcomes(demanded, traversedEdges, sliceDiagIds, incompleteEncountered, budgetExceeded);
        return buildSliceResultEntry(
                requestId, req, seed, visitedMembers, traversedEdges, sliceDiagIds, incompleteEncountered);
    }

    private int lastExpansionRemainingBudget;
    private boolean lastExpansionIncomplete;

    private boolean expandForwardCrossCall(
            ContextTraversalState state,
            LocalContextDependencyGraph local,
            Set<ContextTraversalState> visitedStates,
            Set<Identities.SliceMemberId> visitedMembers,
            Set<DependencyEdge> traversedEdges,
            Set<String> sliceDiagIds,
            Deque<ContextTraversalState> queue,
            int[] budgetHolder) {
        int rem = budgetHolder[0];
        boolean incomplete = false;

        // A. Caller -> Callee (entering callee at callOpId via DATA_CALL_ARG or callerStore -> calleeEntryLoad).
        if (!state.enteredFromCalleeReturn) {
            Set<ResolvedCallTarget> targets = facts.resolvedCallSiteIndex().targets(state.contextId, state.opId);
            for (ResolvedCallTarget target : targets) {
                if (target.calleeContextId() == null) {
                    continue;
                }
                LocalContextDependencyGraph calleeGraph = getOrBuildLocalGraph(target.calleeContextId());
                if (calleeGraph == null) {
                    continue;
                }
                boolean mergedCtx = local.callStringTruncated() || calleeGraph.callStringTruncated();
                for (Map.Entry<ALoc, Set<Identities.NativeOpId>> regEntry
                        : calleeGraph.boundarySummary().entryExposedRegUses().entrySet()) {
                    if (!regEntryMatches(state, regEntry.getKey())) {
                        continue;
                    }
                    for (Identities.NativeOpId calleeUseOp : regEntry.getValue()) {
                        if (outOfExpansionBudget(rem, incomplete)) {
                            return true;
                        }
                        rem--;
                        runWideBudgetRemaining--;

                        if (emitCrossCallRegEdge(
                                state.opId,
                                calleeUseOp,
                                StatusEnums.DependencyKind.DATA_CALL_ARG,
                                mergedCtx,
                                local.scopeId(),
                                state.opId,
                                "Call-string-merged traversal into " + target.calleeContextId().canonicalKey(),
                                sliceDiagIds,
                                traversedEdges)) {
                            incomplete = true;
                        }
                        visitedMembers.add(calleeUseOp);
                        ContextTraversalState next = new ContextTraversalState(
                                calleeUseOp, target.calleeContextId(), null, null, false, true);
                        if (visitedStates.add(next)) {
                            queue.addLast(next);
                        }
                    }
                }
            }

            // Caller store -> CallOp summary memory edge -> Callee entry-exposed load(s).
            for (DependencyEdge outEdge : local.outgoing(state.opId)) {
                EdgeMetadata meta = local.edgeMetadata(outEdge);
                if (!isCallSummaryMem(meta)) {
                    continue;
                }
                if (!(outEdge.to() instanceof Identities.NativeOpId callOpId)) {
                    continue;
                }
                for (MemorySpan edgeSpan : meta.memorySpans()) {
                    MemorySpan activeSpan = intersectExtent(state.extentFilter, edgeSpan);
                    if (activeSpan == null) {
                        continue;
                    }
                    for (ResolvedCallTarget target : facts.resolvedCallSiteIndex().targets(state.contextId, callOpId)) {
                        if (target.calleeContextId() == null) {
                            continue;
                        }
                        LocalContextDependencyGraph calleeGraph = getOrBuildLocalGraph(target.calleeContextId());
                        if (calleeGraph == null) {
                            continue;
                        }
                        boolean mergedCtx = local.callStringTruncated() || calleeGraph.callStringTruncated();
                        for (Map.Entry<MemorySpan, Set<BoundaryLoadTarget>> loadEntry
                                : calleeGraph.boundarySummary().entryExposedLoads().entrySet()) {
                            MemorySpan overlap = activeSpan.intersect(loadEntry.getKey());
                            if (overlap == null) {
                                continue;
                            }
                            for (BoundaryLoadTarget loadTarget : loadEntry.getValue()) {
                                if (outOfExpansionBudget(rem, incomplete)) {
                                    return true;
                                }
                                rem--;
                                runWideBudgetRemaining--;

                                boolean definite = overlap.definite() && loadTarget.definite()
                                        && outEdge.kind() == StatusEnums.DependencyKind.DATA_MEMORY_KNOWN;
                                if (emitCrossCallMemEdge(
                                        state.opId,
                                        loadTarget.opId(),
                                        definite,
                                        mergedCtx,
                                        local.scopeId(),
                                        callOpId,
                                        "Call-string-merged memory traversal across " + callOpId.canonicalKey(),
                                        outEdge.diagnosticIds(),
                                        sliceDiagIds,
                                        traversedEdges)) {
                                    incomplete = true;
                                }
                                visitedMembers.add(loadTarget.opId());
                                ContextTraversalState next = new ContextTraversalState(
                                        loadTarget.opId(), loadTarget.contextId(), overlap, null, false, true);
                                if (visitedStates.add(next)) {
                                    queue.addLast(next);
                                }
                            }
                        }
                    }
                }
            }
        }

        // B. Callee -> Caller (exiting callee via DATA_CALL_RETURN or exitReachingStores -> callerLoad).
        Context calleeCtx = facts.context(state.contextId);
        if (calleeCtx != null) {
            List<CallerCallSite> matchingCallers = resolveCallerCallSites(calleeCtx, state.contextId);
            boolean truncated = calleeCtx.isCallStringTruncated();

            // Exit-reaching register defs -> caller callOpId via DATA_CALL_RETURN.
            for (Map.Entry<ALoc, Set<Identities.NativeOpId>> retEntry
                    : local.boundarySummary().exitReachingRegDefs().entrySet()) {
                if (!retEntry.getValue().contains(state.opId)) {
                    continue;
                }
                for (CallerCallSite callerSite : matchingCallers) {
                    if (outOfExpansionBudget(rem, incomplete)) {
                        return true;
                    }
                    rem--;
                    runWideBudgetRemaining--;

                    if (emitCrossCallRegEdge(
                            state.opId,
                            callerSite.callOpId,
                            StatusEnums.DependencyKind.DATA_CALL_RETURN,
                            truncated,
                            local.scopeId(),
                            state.opId,
                            "Call-string-truncated callee return fans out across callers",
                            sliceDiagIds,
                            traversedEdges)) {
                        incomplete = true;
                    }
                    visitedMembers.add(callerSite.callOpId);
                    ContextTraversalState next = new ContextTraversalState(
                            callerSite.callOpId, callerSite.callerContextId, null, retEntry.getKey(), true, false);
                    if (visitedStates.add(next)) {
                        queue.addLast(next);
                    }
                }
            }

            // Exit-reaching stores -> callerLoad (directly bypassing callOpId summary passthrough).
            for (Map.Entry<MemorySpan, Set<BoundaryStoreTarget>> storeEntry
                    : local.boundarySummary().exitReachingStores().entrySet()) {
                boolean matchesOp = storeEntry.getValue().stream()
                        .anyMatch(st -> st.opId().equals(state.opId));
                if (!matchesOp) {
                    continue;
                }
                MemorySpan writeSpan = storeEntry.getKey();
                if (state.extentFilter != null && !state.extentFilter.overlaps(writeSpan)) {
                    continue;
                }
                MemorySpan activeWrite = state.extentFilter != null
                        ? state.extentFilter.intersect(writeSpan) : writeSpan;

                for (CallerCallSite callerSite : matchingCallers) {
                    LocalContextDependencyGraph callerGraph = getOrBuildLocalGraph(callerSite.callerContextId);
                    if (callerGraph == null) {
                        continue;
                    }
                    for (DependencyEdge callOut : callerGraph.outgoing(callerSite.callOpId)) {
                        EdgeMetadata meta = callerGraph.edgeMetadata(callOut);
                        if (!isCallSummaryMem(meta)) {
                            continue;
                        }
                        if (!(callOut.to() instanceof Identities.NativeOpId callerLoadOp)) {
                            continue;
                        }
                        for (MemorySpan edgeSpan : meta.memorySpans()) {
                            MemorySpan overlap = activeWrite.intersect(edgeSpan);
                            if (overlap == null) {
                                continue;
                            }
                            if (outOfExpansionBudget(rem, incomplete)) {
                                return true;
                            }
                            rem--;
                            runWideBudgetRemaining--;

                            boolean definite = overlap.definite()
                                    && callOut.kind() == StatusEnums.DependencyKind.DATA_MEMORY_KNOWN;
                            if (emitCrossCallMemEdge(
                                    state.opId,
                                    callerLoadOp,
                                    definite,
                                    truncated,
                                    local.scopeId(),
                                    state.opId,
                                    "Call-string-truncated callee store fans out across callers",
                                    callOut.diagnosticIds(),
                                    sliceDiagIds,
                                    traversedEdges)) {
                                incomplete = true;
                            }
                            visitedMembers.add(callerLoadOp);
                            ContextTraversalState next = new ContextTraversalState(
                                    callerLoadOp, callerSite.callerContextId, overlap, null, true, false);
                            if (visitedStates.add(next)) {
                                queue.addLast(next);
                            }
                        }
                    }
                }
            }
        }

        lastExpansionRemainingBudget = rem;
        lastExpansionIncomplete = incomplete;
        return false;
    }

    private boolean expandBackwardCrossCall(
            ContextTraversalState state,
            LocalContextDependencyGraph local,
            Set<ContextTraversalState> visitedStates,
            Set<Identities.SliceMemberId> visitedMembers,
            Set<DependencyEdge> traversedEdges,
            Set<String> sliceDiagIds,
            Deque<ContextTraversalState> queue,
            int[] budgetHolder) {
        int rem = budgetHolder[0];
        boolean incomplete = false;

        // A. Caller -> Callee backward (via callOpId return or via callerLoad <- calleeExitStore).
        if (!state.enteredFromCallerArg) {
            Set<ResolvedCallTarget> targets = facts.resolvedCallSiteIndex().targets(state.contextId, state.opId);
            for (ResolvedCallTarget target : targets) {
                if (target.calleeContextId() == null) {
                    continue;
                }
                LocalContextDependencyGraph calleeGraph = getOrBuildLocalGraph(target.calleeContextId());
                if (calleeGraph == null) {
                    continue;
                }
                boolean mergedCtx = local.callStringTruncated() || calleeGraph.callStringTruncated();
                for (Map.Entry<ALoc, Set<Identities.NativeOpId>> retEntry
                        : calleeGraph.boundarySummary().exitReachingRegDefs().entrySet()) {
                    if (!regEntryMatches(state, retEntry.getKey())) {
                        continue;
                    }
                    for (Identities.NativeOpId calleeDefOp : retEntry.getValue()) {
                        if (outOfExpansionBudget(rem, incomplete)) {
                            return true;
                        }
                        rem--;
                        runWideBudgetRemaining--;

                        if (emitCrossCallRegEdge(
                                calleeDefOp,
                                state.opId,
                                StatusEnums.DependencyKind.DATA_CALL_RETURN,
                                mergedCtx,
                                calleeGraph.scopeId(),
                                calleeDefOp,
                                "Call-string-merged backward traversal into callee return",
                                sliceDiagIds,
                                traversedEdges)) {
                            incomplete = true;
                        }
                        visitedMembers.add(calleeDefOp);
                        ContextTraversalState next = new ContextTraversalState(
                                calleeDefOp, target.calleeContextId(), null, null, true, false);
                        if (visitedStates.add(next)) {
                            queue.addLast(next);
                        }
                    }
                }
            }

            // callerLoad <- callOpId summary memory edge <- callee exitReachingStores.
            for (DependencyEdge inEdge : local.incoming(state.opId)) {
                EdgeMetadata meta = local.edgeMetadata(inEdge);
                if (!isCallSummaryMem(meta)) {
                    continue;
                }
                if (!(inEdge.from() instanceof Identities.NativeOpId callOpId)) {
                    continue;
                }
                for (MemorySpan edgeSpan : meta.memorySpans()) {
                    MemorySpan activeSpan = intersectExtent(state.extentFilter, edgeSpan);
                    if (activeSpan == null) {
                        continue;
                    }
                    for (ResolvedCallTarget target : facts.resolvedCallSiteIndex().targets(state.contextId, callOpId)) {
                        if (target.calleeContextId() == null) {
                            continue;
                        }
                        LocalContextDependencyGraph calleeGraph = getOrBuildLocalGraph(target.calleeContextId());
                        if (calleeGraph == null) {
                            continue;
                        }
                        boolean mergedCtx = local.callStringTruncated() || calleeGraph.callStringTruncated();
                        for (Map.Entry<MemorySpan, Set<BoundaryStoreTarget>> storeEntry
                                : calleeGraph.boundarySummary().exitReachingStores().entrySet()) {
                            MemorySpan overlap = activeSpan.intersect(storeEntry.getKey());
                            if (overlap == null) {
                                continue;
                            }
                            for (BoundaryStoreTarget storeTarget : storeEntry.getValue()) {
                                if (outOfExpansionBudget(rem, incomplete)) {
                                    return true;
                                }
                                rem--;
                                runWideBudgetRemaining--;

                                boolean definite = overlap.definite() && storeTarget.definite()
                                        && inEdge.kind() == StatusEnums.DependencyKind.DATA_MEMORY_KNOWN;
                                if (emitCrossCallMemEdge(
                                        storeTarget.opId(),
                                        state.opId,
                                        definite,
                                        mergedCtx,
                                        calleeGraph.scopeId(),
                                        storeTarget.opId(),
                                        "Call-string-merged backward memory traversal across " + callOpId.canonicalKey(),
                                        inEdge.diagnosticIds(),
                                        sliceDiagIds,
                                        traversedEdges)) {
                                    incomplete = true;
                                }
                                visitedMembers.add(storeTarget.opId());
                                ContextTraversalState next = new ContextTraversalState(
                                        storeTarget.opId(), storeTarget.contextId(), overlap, null, true, false);
                                if (visitedStates.add(next)) {
                                    queue.addLast(next);
                                }
                            }
                        }
                    }
                }
            }
        }

        // B. Callee -> Caller backward (entryExposedRegUses <- DATA_CALL_ARG or entryExposedLoads <- callerStore).
        Context calleeCtx = facts.context(state.contextId);
        if (calleeCtx != null) {
            List<CallerCallSite> matchingCallers = resolveCallerCallSites(calleeCtx, state.contextId);
            boolean truncated = calleeCtx.isCallStringTruncated();

            for (Map.Entry<ALoc, Set<Identities.NativeOpId>> regEntry
                    : local.boundarySummary().entryExposedRegUses().entrySet()) {
                if (!regEntry.getValue().contains(state.opId)) {
                    continue;
                }
                for (CallerCallSite callerSite : matchingCallers) {
                    if (outOfExpansionBudget(rem, incomplete)) {
                        return true;
                    }
                    rem--;
                    runWideBudgetRemaining--;

                    Identities.ScopeId callerScope = Identities.ScopeId.context(callerSite.callerContextId);
                    if (emitCrossCallRegEdge(
                            callerSite.callOpId,
                            state.opId,
                            StatusEnums.DependencyKind.DATA_CALL_ARG,
                            truncated,
                            callerScope,
                            callerSite.callOpId,
                            "Call-string-truncated callee arg fans out across callers",
                            sliceDiagIds,
                            traversedEdges)) {
                        incomplete = true;
                    }
                    visitedMembers.add(callerSite.callOpId);
                    ContextTraversalState next = new ContextTraversalState(
                            callerSite.callOpId, callerSite.callerContextId, null, regEntry.getKey(), false, true);
                    if (visitedStates.add(next)) {
                        queue.addLast(next);
                    }
                }
            }

            // Entry-exposed loads <- callerStore (directly bypassing callOpId summary passthrough).
            for (Map.Entry<MemorySpan, Set<BoundaryLoadTarget>> loadEntry
                    : local.boundarySummary().entryExposedLoads().entrySet()) {
                boolean matchesOp = loadEntry.getValue().stream()
                        .anyMatch(ld -> ld.opId().equals(state.opId));
                if (!matchesOp) {
                    continue;
                }
                MemorySpan readSpan = loadEntry.getKey();
                if (state.extentFilter != null && !state.extentFilter.overlaps(readSpan)) {
                    continue;
                }
                MemorySpan activeRead = state.extentFilter != null
                        ? state.extentFilter.intersect(readSpan) : readSpan;

                for (CallerCallSite callerSite : matchingCallers) {
                    LocalContextDependencyGraph callerGraph = getOrBuildLocalGraph(callerSite.callerContextId);
                    if (callerGraph == null) {
                        continue;
                    }
                    for (DependencyEdge callIn : callerGraph.incoming(callerSite.callOpId)) {
                        EdgeMetadata meta = callerGraph.edgeMetadata(callIn);
                        if (!isCallSummaryMem(meta)) {
                            continue;
                        }
                        if (!(callIn.from() instanceof Identities.NativeOpId callerStoreOp)) {
                            continue;
                        }
                        for (MemorySpan edgeSpan : meta.memorySpans()) {
                            MemorySpan overlap = activeRead.intersect(edgeSpan);
                            if (overlap == null) {
                                continue;
                            }
                            if (outOfExpansionBudget(rem, incomplete)) {
                                return true;
                            }
                            rem--;
                            runWideBudgetRemaining--;

                            boolean definite = overlap.definite()
                                    && callIn.kind() == StatusEnums.DependencyKind.DATA_MEMORY_KNOWN;
                            if (emitCrossCallMemEdge(
                                    callerStoreOp,
                                    state.opId,
                                    definite,
                                    truncated,
                                    callerGraph.scopeId(),
                                    callerStoreOp,
                                    "Call-string-truncated callee load fans out across callers",
                                    callIn.diagnosticIds(),
                                    sliceDiagIds,
                                    traversedEdges)) {
                                incomplete = true;
                            }
                            visitedMembers.add(callerStoreOp);
                            ContextTraversalState next = new ContextTraversalState(
                                    callerStoreOp, callerSite.callerContextId, overlap, null, false, true);
                            if (visitedStates.add(next)) {
                                queue.addLast(next);
                            }
                        }
                    }
                }
            }
        }

        lastExpansionRemainingBudget = rem;
        lastExpansionIncomplete = incomplete;
        return false;
    }

    private boolean outOfExpansionBudget(int rem, boolean incomplete) {
        if (!hasBudget(rem)) {
            lastExpansionRemainingBudget = rem;
            lastExpansionIncomplete = incomplete;
            return true;
        }
        return false;
    }

    private static boolean isCallSummaryMem(EdgeMetadata meta) {
        return meta != null && meta.callSummaryMemoryEdge() && !meta.memorySpans().isEmpty();
    }

    private static MemorySpan intersectExtent(MemorySpan activeExtent, MemorySpan span) {
        return activeExtent == null ? span : activeExtent.intersect(span);
    }

    private static boolean regEntryMatches(ContextTraversalState state, ALoc candidateReg) {
        return state.viaRegALoc == null || alocsOverlap(state.viaRegALoc, candidateReg);
    }

    private boolean hasBudget(int localRem) {
        return localRem > 0 && runWideBudgetRemaining > 0;
    }

    private boolean emitCrossCallRegEdge(
            Identities.NativeOpId from,
            Identities.NativeOpId to,
            StatusEnums.DependencyKind kind,
            boolean mergedCtx,
            Identities.ScopeId scopeId,
            Identities.NativeOpId diagLocation,
            String mergedMessage,
            Set<String> sliceDiagIds,
            Set<DependencyEdge> traversedEdges) {
        List<String> diags = new ArrayList<>();
        if (mergedCtx) {
            AnalysisReport.Diagnostic d = emitDiagnostic(
                    StatusEnums.DiagnosticCode.CONTEXT_MERGED_TRAVERSAL,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    mergedMessage,
                    scopeId,
                    diagLocation);
            diags.add(d.diagnosticId());
            sliceDiagIds.add(d.diagnosticId());
        }
        traversedEdges.add(new DependencyEdge(
                from,
                to,
                kind,
                mergedCtx
                        ? StatusEnums.FactOrigin.NATIVE_CONTEXT_MERGED
                        : StatusEnums.FactOrigin.NATIVE_CONTEXT_SENSITIVE,
                scopeId,
                mergedCtx
                        ? StatusEnums.QualificationStatus.INCOMPLETE_CONTEXT_MERGED
                        : StatusEnums.QualificationStatus.QUALIFIED,
                diags));
        return mergedCtx;
    }

    private boolean emitCrossCallMemEdge(
            Identities.NativeOpId from,
            Identities.NativeOpId to,
            boolean definite,
            boolean mergedCtx,
            Identities.ScopeId scopeId,
            Identities.NativeOpId diagLocation,
            String mergedMessage,
            List<String> baseDiags,
            Set<String> sliceDiagIds,
            Set<DependencyEdge> traversedEdges) {
        List<String> diags = new ArrayList<>(baseDiags);
        if (mergedCtx) {
            AnalysisReport.Diagnostic d = emitDiagnostic(
                    StatusEnums.DiagnosticCode.CONTEXT_MERGED_TRAVERSAL,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    mergedMessage,
                    scopeId,
                    diagLocation);
            diags.add(d.diagnosticId());
            sliceDiagIds.add(d.diagnosticId());
        }
        DependencyEdge direct = new DependencyEdge(
                from,
                to,
                definite
                        ? StatusEnums.DependencyKind.DATA_MEMORY_KNOWN
                        : StatusEnums.DependencyKind.DATA_MEMORY_MAY,
                mergedCtx
                        ? StatusEnums.FactOrigin.NATIVE_CONTEXT_MERGED
                        : StatusEnums.FactOrigin.NATIVE_CONTEXT_SENSITIVE,
                scopeId,
                mergedCtx
                        ? StatusEnums.QualificationStatus.INCOMPLETE_CONTEXT_MERGED
                        : (definite
                                ? StatusEnums.QualificationStatus.QUALIFIED
                                : StatusEnums.QualificationStatus.INCOMPLETE_ALIAS),
                diags);
        traversedEdges.add(direct);
        sliceDiagIds.addAll(direct.diagnosticIds());
        return mergedCtx || !definite;
    }

    private List<CallerCallSite> resolveCallerCallSites(Context calleeCtx, Identities.ContextId calleeCtxId) {
        Set<Context> callers = facts.callersOf(calleeCtx);
        if (callers.isEmpty()) {
            return List.of();
        }
        String immediateCallSiteHex = null;
        if (!calleeCtx.isCallStringTruncated()) {
            List<String> csHex = calleeCtxId.callStringHex();
            if (!csHex.isEmpty()) {
                immediateCallSiteHex = csHex.get(csHex.size() - 1);
            }
        }
        List<CallerCallSite> matched = new ArrayList<>();
        ResolvedCallSiteIndex index = facts.resolvedCallSiteIndex();
        for (Context callerCtx : callers) {
            Identities.ContextId callerCtxId = ResolvedCallSiteIndex.toContextId(callerCtx);
            if (callerCtxId == null) {
                continue;
            }
            for (CallSiteKey key : index.keysForContext(callerCtxId)) {
                if (!calleeCtx.isCallStringTruncated() && immediateCallSiteHex != null
                        && !immediateCallSiteHex.equals(key.callOpId().instrOffsetHex())) {
                    continue;
                }
                for (ResolvedCallTarget target : index.targets(callerCtxId, key.callOpId())) {
                    if (calleeCtxId.equals(target.calleeContextId())) {
                        matched.add(new CallerCallSite(callerCtxId, key.callOpId()));
                        break;
                    }
                }
            }
        }
        matched.sort(Comparator
                .comparing((CallerCallSite c) -> c.callerContextId)
                .thenComparing(c -> c.callOpId));
        return Collections.unmodifiableList(matched);
    }

    private boolean shouldBypassIntraproceduralEdge(
            DependencyEdge edge,
            EdgeMetadata meta,
            ContextTraversalState state,
            boolean forward) {
        if (meta == null) {
            return false;
        }
        // Bypass intraprocedural CALL summary memory edges whenever either endpoint is an expanded
        // internal call site; in CONTEXT scope, memory flows directly callerStore -> calleeEntryLoad
        // and calleeExitStore -> callerLoad rather than via summary pass-through at callOpId.
        if (meta.callSummaryMemoryEdge()) {
            if (edge.to() instanceof Identities.NativeOpId toOp
                    && hasExpandedInternalCallee(state.contextId, toOp)) {
                return true;
            }
            if (edge.from() instanceof Identities.NativeOpId fromOp
                    && hasExpandedInternalCallee(state.contextId, fromOp)) {
                return true;
            }
        }
        // When entering a callOp from caller arg def (forward), do not pass through callOp's summary
        // return register edge back into caller; when entering from caller return use (backward), do
        // not pass through callOp back to caller arg defs.
        if (meta.callSummaryRegPassthrough()) {
            if (forward && edge.from().equals(state.opId) && !state.enteredFromCalleeReturn
                    && hasExpandedInternalCallee(state.contextId, state.opId)) {
                return true;
            }
            if (!forward && edge.to().equals(state.opId) && !state.enteredFromCallerArg
                    && hasExpandedInternalCallee(state.contextId, state.opId)) {
                return true;
            }
        }
        return false;
    }

    private boolean hasExpandedInternalCallee(Identities.ContextId callerCtxId, Identities.NativeOpId callOpId) {
        for (ResolvedCallTarget target : facts.resolvedCallSiteIndex().targets(callerCtxId, callOpId)) {
            if (target.calleeContextId() != null && getOrBuildLocalGraph(target.calleeContextId()) != null) {
                return true;
            }
        }
        return false;
    }

    private static boolean extentMatches(MemorySpan activeExtent, EdgeMetadata meta) {
        if (activeExtent == null || meta == null || meta.memorySpans().isEmpty()) {
            return true;
        }
        for (MemorySpan span : meta.memorySpans()) {
            if (activeExtent.overlaps(span)) {
                return true;
            }
        }
        return false;
    }

    private static List<MemorySpan> computeNextExtents(
            MemorySpan current, StatusEnums.DependencyKind kind, EdgeMetadata meta) {
        if (kind != StatusEnums.DependencyKind.DATA_MEMORY_KNOWN
                && kind != StatusEnums.DependencyKind.DATA_MEMORY_MAY) {
            return Collections.singletonList(null);
        }
        if (meta == null) {
            return Collections.singletonList(current);
        }
        if (current == null) {
            return meta.memorySpans();
        }
        List<MemorySpan> matched = new ArrayList<>(meta.memorySpans().size());
        for (MemorySpan span : meta.memorySpans()) {
            MemorySpan overlap = current.intersect(span);
            if (overlap != null) {
                matched.add(overlap);
            }
        }
        return Collections.unmodifiableList(matched);
    }

    private LocalContextDependencyGraph getOrBuildLocalGraph(Identities.ContextId contextId) {
        if (contextId == null) {
            return null;
        }
        LocalContextDependencyGraph cached = localCache.get(contextId);
        if (cached != null) {
            return cached;
        }
        LocalContextDependencyGraph built = extractor.extractContext(contextId);
        if (built == null) {
            return null;
        }
        localCache.put(contextId, built);
        if (budgetChargedContexts.add(contextId)) {
            chargeRunWideGraphUnits(built.workUnits());
        }
        registerDiagnostics(built.diagnostics());
        return built;
    }

    private void chargeRunWideGraphUnits(int units) {
        if (units <= 0) {
            return;
        }
        runWideBudgetRemaining = Math.max(0, runWideBudgetRemaining - units);
    }

    private void registerDiagnostics(List<AnalysisReport.Diagnostic> diagnostics) {
        if (diagnostics == null) {
            return;
        }
        for (AnalysisReport.Diagnostic d : diagnostics) {
            if (d != null) {
                diagnosticCollector.emit(d.code(), d.severity(), d.message(), d.scopeId(), d.locationId());
            }
        }
    }

    private AnalysisReport.Diagnostic emitDiagnostic(
            StatusEnums.DiagnosticCode code,
            StatusEnums.DiagnosticSeverity severity,
            String message,
            Identities.ScopeId scope,
            Identities.LocationId location) {
        return diagnosticCollector.emit(code, severity, message, scope, location);
    }

    private AnalysisReport.SliceResultEntry outOfScopeResult(
            String requestId,
            SliceRequest req,
            EnumSet<StatusEnums.CapabilityId> demanded,
            String reason) {
        AnalysisReport.Diagnostic diag = emitDiagnostic(
                StatusEnums.DiagnosticCode.SEED_OUT_OF_SCOPE,
                StatusEnums.DiagnosticSeverity.WARNING,
                reason,
                req.scope(),
                req.seed() instanceof Identities.LocationId loc ? loc : null);
        degradeCapabilities(demanded, diag.diagnosticId(), true);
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

    private AnalysisReport.SliceResultEntry buildSliceResultEntry(
            String requestId,
            SliceRequest req,
            Identities.SliceMemberId seed,
            Set<Identities.SliceMemberId> visitedMembers,
            Set<DependencyEdge> traversedEdges,
            Set<String> sliceDiagIds,
            boolean incomplete) {
        List<Identities.SliceMemberId> memberList = List.copyOf(visitedMembers);
        Map<Identities.SliceMemberId, Integer> indexMap = new LinkedHashMap<>(memberList.size());
        for (int i = 0; i < memberList.size(); i++) {
            indexMap.put(memberList.get(i), i);
        }
        List<AnalysisReport.SliceEdge> sliceEdges = new ArrayList<>(traversedEdges.size());
        for (DependencyEdge edge : traversedEdges) {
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
        StatusEnums.ComponentAssessment assessment = incomplete
                ? StatusEnums.ComponentAssessment.INCOMPLETE
                : StatusEnums.ComponentAssessment.COMPLETE;
        List<String> sortedDiagIds = sliceDiagIds.stream().sorted().toList();
        return new AnalysisReport.SliceResultEntry(
                requestId,
                seed,
                req.direction(),
                req.relations(),
                req.scope(),
                assessment,
                memberList,
                sliceEdges,
                sortedDiagIds);
    }

    private void markCapabilitiesDemanded(
            EnumSet<StatusEnums.CapabilityId> demanded, StatusEnums.ScopeKind scopeKind) {
        if (scopeKind == StatusEnums.ScopeKind.DECOMPILER_LOCAL) {
            hasDecompilerDemand = true;
        } else {
            hasNativeS01Demand = true;
        }
        for (StatusEnums.CapabilityId id : demanded) {
            requiredCapabilities.add(id);
            if (capabilityAssessments.get(id) == StatusEnums.ComponentAssessment.NOT_EVALUATED) {
                capabilityAssessments.put(id, StatusEnums.ComponentAssessment.COMPLETE);
                capabilitySummaries.put(id, "Evaluated across requested scope");
            }
        }
    }

    private void degradeCapabilities(
            EnumSet<StatusEnums.CapabilityId> demanded, String diagId, boolean outOfScope) {
        for (StatusEnums.CapabilityId id : demanded) {
            if (diagId != null) {
                capabilityDiagIds.get(id).add(diagId);
            }
            if (outOfScope) {
                if (id == StatusEnums.CapabilityId.S06) {
                    capabilityAssessments.put(id, StatusEnums.ComponentAssessment.INCOMPLETE);
                }
            } else {
                capabilityAssessments.put(id, StatusEnums.ComponentAssessment.INCOMPLETE);
            }
        }
    }

    private void recordCapabilityOutcomes(
            EnumSet<StatusEnums.CapabilityId> demanded,
            Set<DependencyEdge> traversedEdges,
            Set<String> sliceDiagIds,
            boolean incomplete,
            boolean budgetExceeded) {

        for (DependencyEdge edge : traversedEdges) {
            switch (edge.qualification()) {
                case INCOMPLETE_CONTROL -> {
                    capabilityAssessments.put(
                            StatusEnums.CapabilityId.S02, StatusEnums.ComponentAssessment.INCOMPLETE);
                    capabilityDiagIds.get(StatusEnums.CapabilityId.S02).addAll(edge.diagnosticIds());
                }
                case INCOMPLETE_ALIAS -> {
                    capabilityAssessments.put(
                            StatusEnums.CapabilityId.S04, StatusEnums.ComponentAssessment.INCOMPLETE);
                    capabilityDiagIds.get(StatusEnums.CapabilityId.S04).addAll(edge.diagnosticIds());
                }
                case INCOMPLETE_CONTEXT_MERGED, INCOMPLETE_CALL -> {
                    capabilityAssessments.put(
                            StatusEnums.CapabilityId.S05, StatusEnums.ComponentAssessment.INCOMPLETE);
                    capabilityDiagIds.get(StatusEnums.CapabilityId.S05).addAll(edge.diagnosticIds());
                }
                case QUALIFIED, UNMAPPED_DECOMPILER -> {
                    // Does not degrade native capabilities.
                }
            }
        }
        if (budgetExceeded) {
            for (StatusEnums.CapabilityId id : demanded) {
                capabilityAssessments.put(id, StatusEnums.ComponentAssessment.INCOMPLETE);
                capabilityDiagIds.get(id).addAll(sliceDiagIds);
            }
        } else if (incomplete) {
            capabilityAssessments.put(StatusEnums.CapabilityId.S06, StatusEnums.ComponentAssessment.INCOMPLETE);
            capabilityDiagIds.get(StatusEnums.CapabilityId.S06).addAll(sliceDiagIds);
        }
    }

    private StatusEnums.ComponentAssessment computeCapabilityAssessment(
            StatusEnums.CapabilityId id, boolean required) {
        if (!required) {
            return StatusEnums.ComponentAssessment.NOT_EVALUATED;
        }
        if (id == StatusEnums.CapabilityId.S01) {
            if (hasNativeS01Demand) {
                return nativeS01Degraded
                        ? StatusEnums.ComponentAssessment.INCOMPLETE
                        : StatusEnums.ComponentAssessment.COMPLETE;
            }
            if (hasDecompilerDemand) {
                return decompilerDegraded
                        ? StatusEnums.ComponentAssessment.INCOMPLETE
                        : StatusEnums.ComponentAssessment.COMPLETE;
            }
        }
        if (id == StatusEnums.CapabilityId.S06 && !hasNativeS01Demand && hasDecompilerDemand
                && decompilerDegraded) {
            return StatusEnums.ComponentAssessment.INCOMPLETE;
        }
        return capabilityAssessments.get(id);
    }

    /**
     * Maps {@code (scope, relations)} to required capabilities {@code S01}–{@code S06} per §3.3.
     */
    public static EnumSet<StatusEnums.CapabilityId> requiredCapabilitiesFor(
            Identities.ScopeId scope, StatusEnums.SliceRelations relations) {
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(relations, "relations");
        if (scope.kind() == StatusEnums.ScopeKind.DECOMPILER_LOCAL) {
            return EnumSet.of(StatusEnums.CapabilityId.S01, StatusEnums.CapabilityId.S06);
        }
        EnumSet<StatusEnums.CapabilityId> caps = switch (relations) {
            case DATA -> EnumSet.of(
                    StatusEnums.CapabilityId.S01,
                    StatusEnums.CapabilityId.S03,
                    StatusEnums.CapabilityId.S04,
                    StatusEnums.CapabilityId.S06);
            case CONTROL -> EnumSet.of(
                    StatusEnums.CapabilityId.S02,
                    StatusEnums.CapabilityId.S03,
                    StatusEnums.CapabilityId.S06);
            case BOTH -> EnumSet.of(
                    StatusEnums.CapabilityId.S01,
                    StatusEnums.CapabilityId.S02,
                    StatusEnums.CapabilityId.S03,
                    StatusEnums.CapabilityId.S04,
                    StatusEnums.CapabilityId.S06);
        };
        if (scope.kind() == StatusEnums.ScopeKind.CONTEXT) {
            caps.add(StatusEnums.CapabilityId.S05);
        }
        return caps;
    }

    private static boolean matchesRelations(
            StatusEnums.DependencyKind kind, StatusEnums.SliceRelations relations) {
        return switch (relations) {
            case DATA -> kind != StatusEnums.DependencyKind.CONTROL_CFG;
            case CONTROL -> kind == StatusEnums.DependencyKind.CONTROL_CFG;
            case BOTH -> true;
        };
    }

    private static Identities.NativeOpId resolveNativeSeed(Identities.SliceSeedOrMember seed) {
        if (seed instanceof Identities.NativeOpId nativeOpId) {
            return nativeOpId;
        }
        if (seed instanceof SliceSeedSelector.NativeOpSeed opSeed) {
            return new Identities.NativeOpId(opSeed.space(), opSeed.instrOffsetHex(), opSeed.opOrdinal());
        }
        return null;
    }

    private static boolean alocsOverlap(ALoc a, ALoc b) {
        return a.getRegion().equals(b.getRegion())
                && a.getBegin() < b.getBegin() + b.getLen()
                && b.getBegin() < a.getBegin() + a.getLen();
    }

    private static int resolveConfiguredBudget(FrozenNativeFacts facts) {
        RunSession session = facts.runSession();
        if (session != null && session.getEffectiveConfig() != null) {
            ProfileManifest.LimitsSettings limits = session.getEffectiveConfig().limits();
            if (limits != null && limits.dependencyWorkBudget() != null) {
                return limits.dependencyWorkBudget();
            }
        }
        return DEFAULT_DEPENDENCY_WORK_BUDGET;
    }

    private static DiagnosticCollector resolveDiagnosticCollector(
            FrozenNativeFacts facts, DiagnosticCollector explicit) {
        if (explicit != null) {
            return explicit;
        }
        RunSession session = facts.runSession();
        if (session != null && session.getDiagnosticCollector() != null) {
            return session.getDiagnosticCollector();
        }
        return new DiagnosticCollector();
    }

    private static String normalizeRequestId(SliceRequest req) {
        if (req.requestId() != null && !req.requestId().isBlank()) {
            return req.requestId();
        }
        String payload = (req.checkerId() == null ? "" : req.checkerId())
                + "|" + canonicalSeedKey(req.seed())
                + "|" + req.scope().canonicalKey()
                + "|" + req.direction().name()
                + "|" + req.relations().name();
        return "slice-" + StrictJsonCodec.sha256Hex(payload).substring(0, 12);
    }

    private static String canonicalSeedKey(Identities.SliceSeedOrMember seed) {
        if (seed instanceof Identities.LocationId loc) {
            return loc.canonicalKey();
        }
        if (seed instanceof SliceSeedSelector.NativeOpSeed n) {
            return "NATIVE_OP_SEED:" + n.space() + ":" + n.instrOffsetHex() + ":" + n.opOrdinal();
        }
        if (seed instanceof SliceSeedSelector.DecompilerOpSeed d) {
            return "DECOMPILER_OP_SEED:" + d.functionId().canonicalKey()
                    + ":" + d.seqTargetHex() + ":" + d.seqTime() + ":" + d.seqUniq();
        }
        if (seed instanceof SliceSeedSelector.DecompilerVarnodeSeed v) {
            return "DECOMPILER_VARNODE_SEED:" + v.functionId().canonicalKey()
                    + ":" + v.space() + ":" + v.offsetHex() + ":" + v.size() + ":" + v.uniqueId();
        }
        return String.valueOf(seed);
    }

    private record CallerCallSite(Identities.ContextId callerContextId, Identities.NativeOpId callOpId) {
    }

    private record ContextTraversalState(
            Identities.NativeOpId opId,
            Identities.ContextId contextId,
            MemorySpan extentFilter,
            ALoc viaRegALoc,
            boolean enteredFromCalleeReturn,
            boolean enteredFromCallerArg) {
    }
}
