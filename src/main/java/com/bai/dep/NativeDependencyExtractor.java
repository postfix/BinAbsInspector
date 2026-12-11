package com.bai.dep;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities;
import com.bai.contract.StatusEnums;
import com.bai.dep.DependencyGraph.BoundaryLoadTarget;
import com.bai.dep.DependencyGraph.BoundaryStoreTarget;
import com.bai.dep.DependencyGraph.ContextBoundarySummary;
import com.bai.dep.DependencyGraph.EdgeMetadata;
import com.bai.dep.DependencyGraph.LocalContextDependencyGraph;
import com.bai.dep.DependencyGraph.MemorySpan;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.AccessExtent;
import com.bai.env.AccessExtent.LocalAccessKind;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.funcs.ConservativeUnknownCallModel;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.funcs.FunctionSignatureRegistry;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.RegionBase;
import com.bai.env.region.Unique;
import com.bai.solver.CFG;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.PurePcodeTransfer;
import com.bai.solver.PurePcodeTransfer.InstructionResult;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.solver.UnresolvedControlFlowLedger;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GhidraAbiAdapter.CallingConventionResolution;
import com.bai.util.Utils;
import ghidra.graph.DefaultGEdge;
import ghidra.graph.GDirectedGraph;
import ghidra.graph.GraphAlgorithms;
import ghidra.graph.GraphFactory;
import ghidra.graph.algo.ChkPostDominanceAlgorithm;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Strictly read-only native dependency extractor implementing S01 (intraprocedural data
 * dependence with byte-interval register/unique splitting), S02 (CFG control dependence via
 * Ghidra {@link GraphAlgorithms} over entry-reachable contracted CFGs), S03 (typed local
 * graphs), S04 (memory-aware byte-interval dependence), and S05 (context/procedure summaries).
 */
public final class NativeDependencyExtractor {

    private static final int MAX_DATAFLOW_PASSES = 64;

    private final FrozenNativeFacts facts;
    private final Map<Identities.ContextId, LocalContextDependencyGraph> contextCache = new LinkedHashMap<>();
    private final Set<Identities.ContextId> activeExtractions = new HashSet<>();

    /**
     * Creates a read-only native dependency extractor over {@code facts}.
     */
    public NativeDependencyExtractor(FrozenNativeFacts facts) {
        this.facts = Objects.requireNonNull(facts, "facts");
    }

    /**
     * Extracts (or returns memoized) {@link LocalContextDependencyGraph} for {@code context}.
     */
    public LocalContextDependencyGraph extractContext(Context context) {
        Objects.requireNonNull(context, "context");
        Identities.ContextId ctxId = ResolvedCallSiteIndex.toContextId(context);
        if (ctxId == null) {
            throw new IllegalArgumentException("Context has no valid FunctionId/ContextId: " + context);
        }
        LocalContextDependencyGraph cached = contextCache.get(ctxId);
        if (cached != null) {
            return cached;
        }
        return buildContextGraph(context, ctxId);
    }

    /**
     * Extracts (or returns memoized) {@link LocalContextDependencyGraph} for {@code contextId},
     * or {@code null} if {@code contextId} is absent from {@link FrozenNativeFacts}.
     */
    public LocalContextDependencyGraph extractContext(Identities.ContextId contextId) {
        if (contextId == null) {
            return null;
        }
        LocalContextDependencyGraph cached = contextCache.get(contextId);
        if (cached != null) {
            return cached;
        }
        Context ctx = facts.context(contextId);
        if (ctx == null) {
            return null;
        }
        return buildContextGraph(ctx, contextId);
    }

    /**
     * Builds a {@code FUNCTION}-scoped {@link DependencyGraph} by merging all converged
     * {@link Context}s for {@code functionId}, or {@code null} if none exist.
     */
    public DependencyGraph extractFunction(Identities.FunctionId functionId) {
        if (functionId == null) {
            return null;
        }
        List<Context> ctxs = facts.contextsForFunctionId(functionId);
        if (ctxs.isEmpty()) {
            return null;
        }
        List<LocalContextDependencyGraph> localGraphs = new ArrayList<>(ctxs.size());
        for (Context ctx : ctxs) {
            localGraphs.add(extractContext(ctx));
        }
        Identities.ScopeId fnScope = Identities.ScopeId.function(functionId);
        if (localGraphs.size() == 1) {
            LocalContextDependencyGraph single = localGraphs.get(0);
            StatusEnums.FactOrigin origin = single.callStringTruncated()
                    ? StatusEnums.FactOrigin.NATIVE_CONTEXT_MERGED
                    : StatusEnums.FactOrigin.NATIVE_CONTEXT_SENSITIVE;
            List<DependencyEdge> stampedEdges = new ArrayList<>(single.edges().size());
            for (DependencyEdge e : single.edges()) {
                stampedEdges.add(e.withScopeAndOrigin(fnScope, origin, e.kind()));
            }
            return DependencyGraph.forFunction(
                    functionId,
                    single.nodes(),
                    stampedEdges,
                    single.isComplete(),
                    single.diagnostics());
        }

        Set<Identities.NativeOpId> mergedNodes = new TreeSet<>();
        List<AnalysisReport.Diagnostic> mergedDiagnostics = new ArrayList<>();
        boolean complete = true;

        // Track memory edge target diversity per (endpoint op, kind) across contexts to upgrade
        // differing concrete targets to DATA_MEMORY_MAY (§7 line 520).
        Map<Identities.NativeOpId, Set<Identities.NativeOpId>> knownMemWritersByReader = new LinkedHashMap<>();
        Map<Identities.NativeOpId, Set<Identities.NativeOpId>> knownMemReadersByWriter = new LinkedHashMap<>();
        List<DependencyEdge> rawEdges = new ArrayList<>();

        for (LocalContextDependencyGraph local : localGraphs) {
            mergedNodes.addAll(local.nodes());
            mergedDiagnostics.addAll(local.diagnostics());
            if (!local.isComplete()) {
                complete = false;
            }
            for (DependencyEdge e : local.edges()) {
                rawEdges.add(e);
                if (e.kind() == StatusEnums.DependencyKind.DATA_MEMORY_KNOWN) {
                    Identities.NativeOpId fromOp = (Identities.NativeOpId) e.from();
                    Identities.NativeOpId toOp = (Identities.NativeOpId) e.to();
                    knownMemWritersByReader.computeIfAbsent(toOp, ignored -> new HashSet<>()).add(fromOp);
                    knownMemReadersByWriter.computeIfAbsent(fromOp, ignored -> new HashSet<>()).add(toOp);
                }
            }
        }

        List<DependencyEdge> mergedEdges = new ArrayList<>(rawEdges.size());
        for (DependencyEdge e : rawEdges) {
            StatusEnums.DependencyKind kind = e.kind();
            if (kind == StatusEnums.DependencyKind.DATA_MEMORY_KNOWN) {
                Identities.NativeOpId fromOp = (Identities.NativeOpId) e.from();
                Identities.NativeOpId toOp = (Identities.NativeOpId) e.to();
                boolean readerHasMultiple = knownMemWritersByReader
                        .getOrDefault(toOp, Set.of()).size() > 1;
                boolean writerHasMultiple = knownMemReadersByWriter
                        .getOrDefault(fromOp, Set.of()).size() > 1;
                if (readerHasMultiple || writerHasMultiple) {
                    kind = StatusEnums.DependencyKind.DATA_MEMORY_MAY;
                }
            }
            mergedEdges.add(e.withScopeAndOrigin(fnScope, StatusEnums.FactOrigin.NATIVE_CONTEXT_MERGED, kind));
        }

        return DependencyGraph.forFunction(
                functionId,
                mergedNodes,
                mergedEdges,
                complete,
                mergedDiagnostics);
    }

    private LocalContextDependencyGraph buildContextGraph(Context context, Identities.ContextId ctxId) {
        activeExtractions.add(ctxId);
        try {
            Function fn = context.getFunction();
            CFG cfg = facts.cfg(fn);
            FrozenPcodeView pcodeView = facts.pcodeView();
            Identities.ScopeId scopeId = Identities.ScopeId.context(ctxId);
            boolean truncated = context.isCallStringTruncated();
            StatusEnums.FactOrigin origin = truncated
                    ? StatusEnums.FactOrigin.NATIVE_CONTEXT_MERGED
                    : StatusEnums.FactOrigin.NATIVE_CONTEXT_SENSITIVE;

            ExtractionAccumulator acc = new ExtractionAccumulator(
                    ctxId, scopeId, origin, context, truncated);

            if (cfg == null || fn == null || fn.getEntryPoint() == null) {
                LocalContextDependencyGraph emptyGraph = acc.buildGraph(Map.of(), Map.of(), Map.of(), Map.of());
                contextCache.put(ctxId, emptyGraph);
                return emptyGraph;
            }

            // 1. Entry-reachable addresses V_reach_addr in deterministic order.
            List<Address> reachableAddrs = computeReachableAddresses(cfg, fn.getEntryPoint());
            Set<Address> reachableSet = new LinkedHashSet<>(reachableAddrs);

            // Collect all NativeOpIds in V_reach_addr and build intra-instruction control flags.
            Map<Address, FrozenInstructionOps> instrCache = new LinkedHashMap<>();
            Map<Address, IntraInstructionAnalysis> intraCache = new LinkedHashMap<>();
            for (Address addr : reachableAddrs) {
                FrozenInstructionOps instrOps = pcodeView.get(addr);
                if (instrOps != null) {
                    instrCache.put(addr, instrOps);
                    acc.nodes.addAll(instrOps.opIdList());
                    IntraInstructionAnalysis intra = analyzeIntraInstruction(instrOps, acc, scopeId, origin);
                    intraCache.put(addr, intra);
                }
            }

            // 2. S02: Inter-instruction CFG control dependence over contracted entry-reachable CFG.
            computeInterInstructionControlDependence(
                    cfg, fn, reachableAddrs, reachableSet, instrCache, acc);

            // 3. Replay PurePcodeTransfer once per executed instruction (reconstructing compacted straight-line runs).
            Map<Address, List<FinalizedOpFact>> replayedFacts = replayReachableInstructions(
                    cfg, reachableAddrs, instrCache, context, acc);

            // 4. S01/S04/S05: Forward byte-interval reaching-definitions over V_reach_addr.
            DataflowResult df = runReachingDefinitions(
                    cfg,
                    fn,
                    reachableAddrs,
                    reachableSet,
                    instrCache,
                    intraCache,
                    replayedFacts,
                    acc);

            LocalContextDependencyGraph graph = acc.buildGraph(
                    df.entryExposedLoads,
                    df.exitReachingStores,
                    df.entryExposedRegUses,
                    df.exitReachingRegDefs);
            contextCache.put(ctxId, graph);
            return graph;
        } finally {
            activeExtractions.remove(ctxId);
        }
    }

    private static List<Address> computeReachableAddresses(CFG cfg, Address entry) {
        if (entry == null || !cfg.containsNode(entry)) {
            return List.of();
        }
        Set<Address> visited = new LinkedHashSet<>();
        Deque<Address> queue = new ArrayDeque<>();
        visited.add(entry);
        queue.add(entry);
        while (!queue.isEmpty()) {
            Address cur = queue.removeFirst();
            List<Address> succs = new ArrayList<>(cfg.getSuccs(cur));
            Collections.sort(succs);
            for (Address succ : succs) {
                if (succ != null && visited.add(succ)) {
                    queue.addLast(succ);
                }
            }
        }
        // Order deterministically by CFG WTO when available, falling back to BFS order + address.
        Map<Address, Integer> wto = cfg.getWTOMap();
        List<Address> ordered = new ArrayList<>(visited);
        ordered.sort(Comparator
                .comparingInt((Address a) -> wto.getOrDefault(a, Integer.MAX_VALUE))
                .thenComparing(Address::compareTo));
        return ordered;
    }

    private IntraInstructionAnalysis analyzeIntraInstruction(
            FrozenInstructionOps instrOps,
            ExtractionAccumulator acc,
            Identities.ScopeId scopeId,
            StatusEnums.FactOrigin origin) {
        int n = instrOps.opCount();
        if (n == 0) {
            return new IntraInstructionAnalysis(Set.of(), false);
        }

        boolean hasIntraJump = false;
        boolean hasBackwardJump = false;
        Address instrAddr = instrOps.address();
        for (int i = 0; i < n; i++) {
            Integer targetPc = resolveIntraJumpTargetPc(instrOps.op(i), i, n, instrAddr);
            if (targetPc != null) {
                hasIntraJump = true;
                if (targetPc <= i) {
                    hasBackwardJump = true;
                }
            }
        }
        if (!hasIntraJump) {
            Set<Integer> all = new HashSet<>();
            for (int i = 0; i < n; i++) {
                all.add(i);
            }
            return new IntraInstructionAnalysis(all, false);
        }

        // Build small intra-instruction CFG over {ENTRY=-1, 0..n-1, EXIT=n}.
        // Synthetic entry vertex -1 guarantees inDegree(-1)==0 even if a backward jump targets op 0
        // (e.g. REP* P-code loops), keeping ChkPostDominanceAlgorithm well-defined.
        final int entryVertex = -1;
        final int exitVertex = n;
        GDirectedGraph<Integer, DefaultGEdge<Integer>> g = GraphFactory.createDirectedGraph();
        g.addVertex(entryVertex);
        for (int i = 0; i <= n; i++) {
            g.addVertex(i);
        }
        g.addEdge(new DefaultGEdge<>(entryVertex, 0));
        Map<Integer, Integer> originalOutDegree = new HashMap<>();
        for (int i = 0; i < n; i++) {
            PcodeOp op = instrOps.op(i);
            Integer targetPc = resolveIntraJumpTargetPc(op, i, n, instrAddr);
            if (targetPc != null) {
                int clampedTarget = (targetPc < 0 || targetPc >= n) ? exitVertex : targetPc;
                if (op.getOpcode() == PcodeOp.BRANCH) {
                    g.addEdge(new DefaultGEdge<>(i, clampedTarget));
                    originalOutDegree.put(i, 1);
                } else {
                    int fallthrough = (i + 1 < n) ? (i + 1) : exitVertex;
                    g.addEdge(new DefaultGEdge<>(i, fallthrough));
                    if (clampedTarget != fallthrough) {
                        g.addEdge(new DefaultGEdge<>(i, clampedTarget));
                        originalOutDegree.put(i, 2);
                    } else {
                        originalOutDegree.put(i, 1);
                    }
                }
            } else {
                int next = (i + 1 < n) ? (i + 1) : exitVertex;
                g.addEdge(new DefaultGEdge<>(i, next));
                originalOutDegree.put(i, 1);
            }
        }

        // Handle backward intra-instruction loops (e.g. REP*) so post-dominance stays well-defined.
        Set<Integer> reachToExit = computeReverseReachable(g, exitVertex);
        Set<Integer> nonTerminating = new HashSet<>();
        for (int i = 0; i < n; i++) {
            if (!reachToExit.contains(i)) {
                nonTerminating.add(i);
            }
        }
        if (!nonTerminating.isEmpty()) {
            GDirectedGraph<Integer, DefaultGEdge<Integer>> sub = GraphAlgorithms.createSubGraph(g, nonTerminating);
            for (Set<Integer> scc : GraphAlgorithms.getStronglyConnectedComponents(sub)) {
                if (isSinkScc(sub, scc)) {
                    int rep = Collections.min(scc);
                    g.addEdge(new DefaultGEdge<>(rep, exitVertex));
                }
            }
        }

        Set<Integer> unconditionalOps = new HashSet<>();
        try {
            ChkPostDominanceAlgorithm<Integer, DefaultGEdge<Integer>> postDom =
                    new ChkPostDominanceAlgorithm<>(g, TaskMonitor.DUMMY);
            Set<Integer> postDomEntry = postDom.getDominators(0);
            for (int i = 0; i < n; i++) {
                if (!hasBackwardJump && postDomEntry != null && postDomEntry.contains(i)) {
                    unconditionalOps.add(i);
                }
            }
            for (int b = 0; b < n; b++) {
                if (originalOutDegree.getOrDefault(b, 0) < 2) {
                    continue;
                }
                if (instrOps.op(b).getOpcode() != PcodeOp.CBRANCH) {
                    continue;
                }
                Set<Integer> bPostDoms = postDom.getDominators(b);
                for (Integer succ : g.getSuccessors(b)) {
                    Set<Integer> succPostDoms = postDom.getDominators(succ);
                    if (succPostDoms == null) {
                        continue;
                    }
                    for (int target : succPostDoms) {
                        if (target == exitVertex || target == b) {
                            continue;
                        }
                        if (bPostDoms == null || !bPostDoms.contains(target)) {
                            acc.addEdge(
                                    new DependencyEdge(
                                            instrOps.opId(b),
                                            instrOps.opId(target),
                                            StatusEnums.DependencyKind.CONTROL_CFG,
                                            origin,
                                            scopeId,
                                            StatusEnums.QualificationStatus.QUALIFIED,
                                            List.of()),
                                    null);
                        }
                    }
                }
            }
        } catch (CancelledException ignored) {
            // TaskMonitor.DUMMY never cancels.
        }
        return new IntraInstructionAnalysis(unconditionalOps, hasBackwardJump);
    }

    private static Integer resolveIntraJumpTargetPc(PcodeOp op, int opPc, int opCount, Address instrAddr) {
        if (op.getNumInputs() == 0 || op.getInput(0) == null) {
            return null;
        }
        int opcode = op.getOpcode();
        if (opcode != PcodeOp.BRANCH && opcode != PcodeOp.CBRANCH) {
            return null;
        }
        Varnode target = op.getInput(0);
        if (target.isConstant()) {
            return opPc + (int) target.getOffset();
        }
        if (target.isAddress()) {
            if (instrAddr != null && instrAddr.equals(target.getAddress())) {
                return 0;
            }
            // Mid-instruction branch/cbranch targeting inst_next (e.g., CMOVcc) exits this instruction.
            if (opPc < opCount - 1) {
                return opCount;
            }
        }
        return null;
    }

    private void computeInterInstructionControlDependence(
            CFG cfg,
            Function fn,
            List<Address> reachableAddrs,
            Set<Address> reachableSet,
            Map<Address, FrozenInstructionOps> instrCache,
            ExtractionAccumulator acc) {
        if (reachableAddrs.isEmpty()) {
            return;
        }
        Address entry = fn.getEntryPoint();

        // Build adjacency restricted strictly to V_reach_addr.
        Map<Address, List<Address>> reachSuccs = new LinkedHashMap<>();
        Map<Address, Set<Address>> reachPreds = new LinkedHashMap<>();
        for (Address a : reachableAddrs) {
            reachSuccs.put(a, new ArrayList<>());
            reachPreds.put(a, new LinkedHashSet<>());
        }
        for (Address a : reachableAddrs) {
            List<Address> succs = new ArrayList<>(cfg.getSuccs(a));
            Collections.sort(succs);
            for (Address s : succs) {
                if (reachableSet.contains(s)) {
                    reachSuccs.get(a).add(s);
                    reachPreds.get(s).add(a);
                }
            }
        }

        // Contract straight-line single-entry / single-exit chains into basic blocks.
        Set<Address> leaders = new LinkedHashSet<>();
        leaders.add(entry);
        for (Address a : reachableAddrs) {
            List<Address> succs = reachSuccs.get(a);
            if (succs.size() != 1 || reachPreds.get(a).size() != 1) {
                leaders.add(a);
                if (succs.size() > 1) {
                    leaders.addAll(succs);
                }
            } else {
                Address pred = reachPreds.get(a).iterator().next();
                if (reachSuccs.get(pred).size() != 1 || endsInExplicitControlOp(instrCache.get(pred))) {
                    leaders.add(a);
                }
            }
        }

        Map<Address, BasicBlockNode> addrToBlock = new LinkedHashMap<>();
        List<BasicBlockNode> blocks = new ArrayList<>();
        List<Address> sortedLeaders = new ArrayList<>(leaders);
        Collections.sort(sortedLeaders);

        for (Address leader : sortedLeaders) {
            if (addrToBlock.containsKey(leader)) {
                continue;
            }
            List<Address> blockAddrs = new ArrayList<>();
            Address cur = leader;
            while (!addrToBlock.containsKey(cur)) {
                blockAddrs.add(cur);
                List<Address> succs = reachSuccs.get(cur);
                if (succs.size() != 1) {
                    break;
                }
                Address next = succs.get(0);
                if (leaders.contains(next) || reachPreds.get(next).size() != 1) {
                    break;
                }
                cur = next;
            }
            Address lastAddr = blockAddrs.get(blockAddrs.size() - 1);
            FrozenInstructionOps lastInstr = instrCache.get(lastAddr);
            Identities.NativeOpId branchOpId = findInterBranchOpId(lastInstr);
            boolean noReturn = isNoReturnBlock(lastInstr, acc.contextId);

            List<Identities.NativeOpId> blockOpIds = new ArrayList<>();
            for (Address addr : blockAddrs) {
                FrozenInstructionOps ops = instrCache.get(addr);
                if (ops != null) {
                    blockOpIds.addAll(ops.opIdList());
                }
            }
            BasicBlockNode block = new BasicBlockNode(
                    leader,
                    lastAddr,
                    blockOpIds,
                    branchOpId,
                    noReturn,
                    reachSuccs.get(lastAddr).size());
            blocks.add(block);
            for (Address addr : blockAddrs) {
                addrToBlock.put(addr, block);
            }
        }

        // Construct contracted GDirectedGraph with SYNTH_ENTRY and SYNTH_EXIT.
        GDirectedGraph<CfgVertex, DefaultGEdge<CfgVertex>> graph = GraphFactory.createDirectedGraph();
        CfgVertex synthEntry = CfgVertex.synthEntry();
        CfgVertex synthExit = CfgVertex.synthExit();
        graph.addVertex(synthEntry);
        graph.addVertex(synthExit);

        Map<BasicBlockNode, CfgVertex> blockVertices = new LinkedHashMap<>();
        for (BasicBlockNode b : blocks) {
            CfgVertex v = CfgVertex.block(b);
            blockVertices.put(b, v);
            graph.addVertex(v);
        }

        BasicBlockNode entryBlock = addrToBlock.get(entry);
        if (entryBlock != null) {
            graph.addEdge(new DefaultGEdge<>(synthEntry, blockVertices.get(entryBlock)));
        }
        graph.addEdge(new DefaultGEdge<>(synthEntry, synthExit));

        Map<BasicBlockNode, List<BasicBlockNode>> origBlockSuccs = new LinkedHashMap<>();
        for (BasicBlockNode b : blocks) {
            List<BasicBlockNode> succBlocks = new ArrayList<>();
            for (Address sAddr : reachSuccs.get(b.lastAddr)) {
                BasicBlockNode sb = addrToBlock.get(sAddr);
                if (!succBlocks.contains(sb)) {
                    succBlocks.add(sb);
                    graph.addEdge(new DefaultGEdge<>(blockVertices.get(b), blockVertices.get(sb)));
                }
            }
            origBlockSuccs.put(b, succBlocks);
            if (b.originalOutDegree == 0 || b.noReturn) {
                graph.addEdge(new DefaultGEdge<>(blockVertices.get(b), synthExit));
            }
        }

        // Compute ReachToExit and entry-reachable sink SCCs for non-terminating loops.
        Set<CfgVertex> reachToExit = computeReverseReachable(graph, synthExit);
        Set<CfgVertex> nonTerminating = new LinkedHashSet<>();
        for (BasicBlockNode b : blocks) {
            CfgVertex v = blockVertices.get(b);
            if (!reachToExit.contains(v)) {
                nonTerminating.add(v);
            }
        }

        Map<CfgVertex, Set<CfgVertex>> repToSinkScc = new LinkedHashMap<>();
        Set<CfgVertex> nonTerminatingVertices = Set.copyOf(nonTerminating);
        String nonTermDiagId = null;

        if (!nonTerminating.isEmpty()) {
            GDirectedGraph<CfgVertex, DefaultGEdge<CfgVertex>> nonTermSub =
                    GraphAlgorithms.createSubGraph(graph, nonTerminating);
            Set<Set<CfgVertex>> sccs = GraphAlgorithms.getStronglyConnectedComponents(nonTermSub);
            Map<CfgVertex, Set<CfgVertex>> orderedSccs = new java.util.TreeMap<>(
                    Comparator.comparing(CfgVertex::sortAddress));
            for (Set<CfgVertex> scc : sccs) {
                if (isSinkScc(nonTermSub, scc)) {
                    CfgVertex rep = Collections.min(scc, Comparator.comparing(CfgVertex::sortAddress));
                    orderedSccs.put(rep, scc);
                }
            }
            for (Map.Entry<CfgVertex, Set<CfgVertex>> e : orderedSccs.entrySet()) {
                graph.addEdge(new DefaultGEdge<>(e.getKey(), synthExit));
                repToSinkScc.put(e.getKey(), e.getValue());
            }
            Identities.NativeOpId diagLoc = null;
            if (!repToSinkScc.isEmpty()) {
                CfgVertex firstRep = repToSinkScc.keySet().iterator().next();
                if (!firstRep.block.opIds.isEmpty()) {
                    diagLoc = firstRep.block.opIds.get(0);
                }
            }
            AnalysisReport.Diagnostic nonTermDiag = acc.emitDiagnostic(
                    StatusEnums.DiagnosticCode.NON_TERMINATING_LOOP,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Entry-reachable non-terminating loop detected during control-dependence analysis",
                    diagLoc);
            nonTermDiagId = nonTermDiag.diagnosticId();
        }

        // Check unresolved indirect branches in UnresolvedControlFlowLedger.
        Map<Identities.NativeOpId, String> unresolvedBranchDiags = collectUnresolvedBranchDiagnostics(acc);

        ChkPostDominanceAlgorithm<CfgVertex, DefaultGEdge<CfgVertex>> postDom;
        try {
            postDom = new ChkPostDominanceAlgorithm<>(graph, TaskMonitor.DUMMY);
        } catch (CancelledException e) {
            return;
        }

        // Map branch block -> set of controlled blocks.
        Map<BasicBlockNode, Set<BasicBlockNode>> branchControls = new LinkedHashMap<>();
        for (BasicBlockNode b : blocks) {
            // Strict pre-synthetic outDegree >= 2 and real CBRANCH/BRANCHIND guard (§7).
            if (b.originalOutDegree < 2 || b.branchOpId == null) {
                continue;
            }
            CfgVertex bv = blockVertices.get(b);
            Set<CfgVertex> bPostDoms = postDom.getDominators(bv);
            Set<BasicBlockNode> controlled = new LinkedHashSet<>();

            for (BasicBlockNode succBlock : origBlockSuccs.get(b)) {
                CfgVertex sv = blockVertices.get(succBlock);
                Set<CfgVertex> succPostDoms = postDom.getDominators(sv);
                if (succPostDoms == null) {
                    continue;
                }
                for (CfgVertex tv : succPostDoms) {
                    if (tv.block == null) {
                        continue;
                    }
                    if (tv.equals(bv) || bPostDoms == null || !bPostDoms.contains(tv)) {
                        controlled.add(tv.block);
                    }
                }
            }
            if (!controlled.isEmpty()) {
                branchControls.put(b, controlled);
            }
        }

        // Propagate CONTROL_CFG from any branch controlling sink SCC representative r to all blocks in C.
        Set<BasicBlockNode> governingBranches = new LinkedHashSet<>();
        for (Map.Entry<CfgVertex, Set<CfgVertex>> entryScc : repToSinkScc.entrySet()) {
            BasicBlockNode repBlock = entryScc.getKey().block;
            Set<CfgVertex> sccVertices = entryScc.getValue();
            for (Map.Entry<BasicBlockNode, Set<BasicBlockNode>> bc : branchControls.entrySet()) {
                if (bc.getValue().contains(repBlock)) {
                    governingBranches.add(bc.getKey());
                    for (CfgVertex memberVertex : sccVertices) {
                        if (memberVertex.block != null) {
                            bc.getValue().add(memberVertex.block);
                        }
                    }
                }
            }
        }

        // Materialize CONTROL_CFG edges from branchOpId to every NativeOpId in controlled blocks.
        for (Map.Entry<BasicBlockNode, Set<BasicBlockNode>> bc : branchControls.entrySet()) {
            BasicBlockNode b = bc.getKey();
            CfgVertex bv = blockVertices.get(b);
            boolean branchUnresolved = unresolvedBranchDiags.containsKey(b.branchOpId);
            String unresolvedDiagId = unresolvedBranchDiags.get(b.branchOpId);

            for (BasicBlockNode target : bc.getValue()) {
                CfgVertex tv = blockVertices.get(target);
                boolean touchesNonTerm = nonTerminatingVertices.contains(tv)
                        || nonTerminatingVertices.contains(bv)
                        || (governingBranches.contains(b) && nonTerminatingVertices.contains(tv));

                List<String> edgeDiagIds = new ArrayList<>();
                StatusEnums.QualificationStatus qual = StatusEnums.QualificationStatus.QUALIFIED;
                if (touchesNonTerm && nonTermDiagId != null) {
                    qual = StatusEnums.QualificationStatus.INCOMPLETE_CONTROL;
                    edgeDiagIds.add(nonTermDiagId);
                }
                if (branchUnresolved && unresolvedDiagId != null) {
                    qual = StatusEnums.QualificationStatus.INCOMPLETE_CONTROL;
                    edgeDiagIds.add(unresolvedDiagId);
                }
                for (Identities.NativeOpId targetOpId : target.opIds) {
                    acc.addEdge(
                            new DependencyEdge(
                                    b.branchOpId,
                                    targetOpId,
                                    StatusEnums.DependencyKind.CONTROL_CFG,
                                    acc.origin,
                                    acc.scopeId,
                                    qual,
                                    edgeDiagIds),
                            null);
                }
            }
        }
    }

    private Map<Identities.NativeOpId, String> collectUnresolvedBranchDiagnostics(ExtractionAccumulator acc) {
        Map<Identities.NativeOpId, String> result = new LinkedHashMap<>();
        UnresolvedControlFlowLedger ledger = facts.unresolvedControlFlowLedger();
        if (ledger == null) {
            return result;
        }
        Identities.ScopeId fnScope = Identities.ScopeId.function(acc.contextId.functionId());
        for (UnresolvedControlFlowLedger.Entry entry : ledger.entries()) {
            if (!acc.scopeId.equals(entry.scopeId()) && !fnScope.equals(entry.scopeId())) {
                continue;
            }
            if (entry.kind() == UnresolvedControlFlowLedger.Kind.UNRESOLVED_BRANCHIND
                    || entry.kind() == UnresolvedControlFlowLedger.Kind.MISSING_DISASSEMBLY) {
                AnalysisReport.Diagnostic diag = acc.emitDiagnostic(
                        entry.diagnosticCode(),
                        StatusEnums.DiagnosticSeverity.WARNING,
                        entry.detail(),
                        entry.nativeOpId());
                if (entry.nativeOpId() != null) {
                    result.put(entry.nativeOpId(), diag.diagnosticId());
                }
            }
        }
        return result;
    }

    private static boolean endsInExplicitControlOp(FrozenInstructionOps instrOps) {
        if (instrOps == null || instrOps.isEmpty()) {
            return false;
        }
        PcodeOp last = instrOps.op(instrOps.opCount() - 1);
        int opcode = last.getOpcode();
        return opcode == PcodeOp.BRANCH
                || opcode == PcodeOp.CBRANCH
                || opcode == PcodeOp.BRANCHIND
                || opcode == PcodeOp.RETURN;
    }

    private static Identities.NativeOpId findInterBranchOpId(FrozenInstructionOps instrOps) {
        if (instrOps == null || instrOps.isEmpty()) {
            return null;
        }
        Address instrAddr = instrOps.address();
        for (int i = instrOps.opCount() - 1; i >= 0; i--) {
            PcodeOp op = instrOps.op(i);
            int opcode = op.getOpcode();
            if (opcode == PcodeOp.BRANCHIND) {
                return instrOps.opId(i);
            }
            if (opcode == PcodeOp.CBRANCH
                    && resolveIntraJumpTargetPc(op, i, instrOps.opCount(), instrAddr) == null) {
                return instrOps.opId(i);
            }
        }
        return null;
    }

    private boolean isNoReturnBlock(
            FrozenInstructionOps lastInstr, Identities.ContextId ctxId) {
        if (lastInstr == null || lastInstr.isEmpty()) {
            return false;
        }
        for (int i = 0; i < lastInstr.opCount(); i++) {
            PcodeOp op = lastInstr.op(i);
            int opcode = op.getOpcode();
            if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND) {
                Set<ResolvedCallTarget> targets = facts.resolvedCallSiteIndex()
                        .targets(ctxId, lastInstr.opId(i));
                if (!targets.isEmpty()) {
                    boolean allNoReturn = true;
                    for (ResolvedCallTarget t : targets) {
                        if (t.callee() == null || !t.callee().hasNoReturn()) {
                            allNoReturn = false;
                            break;
                        }
                    }
                    if (allNoReturn) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private Map<Address, List<FinalizedOpFact>> replayReachableInstructions(
            CFG cfg,
            List<Address> reachableAddrs,
            Map<Address, FrozenInstructionOps> instrCache,
            Context context,
            ExtractionAccumulator acc) {
        Map<Address, List<FinalizedOpFact>> result = new LinkedHashMap<>();
        FrozenPcodeView pcodeView = facts.pcodeView();
        PurePcodeTransfer transfer = PurePcodeTransfer.forReplay(
                context,
                facts.readOnlyRunContext(),
                pcodeView,
                facts.resolvedCallSiteIndex(),
                fact -> { });

        Set<Address> visited = new HashSet<>();
        for (Address addr : reachableAddrs) {
            if (result.containsKey(addr)) {
                continue;
            }
            AbsEnv inEnv = context.getValueBeforeOrNull(addr);
            if (inEnv == null) {
                continue;
            }
            Address cur = addr;
            AbsEnv curInEnv = new AbsEnv(inEnv);
            while (cur != null && visited.add(cur)) {
                FrozenInstructionOps instrOps = instrCache.get(cur);
                AbsEnv nextInEnv = curInEnv;
                if (instrOps != null && !instrOps.isEmpty()) {
                    InstructionResult res = transfer.executeInstruction(instrOps, new AbsEnv(curInEnv));
                    result.put(cur, res.emittedFacts());
                    if (res.repWidened()) {
                        acc.emitDiagnostic(
                                StatusEnums.DiagnosticCode.CONVERGENCE_WIDENED,
                                StatusEnums.DiagnosticSeverity.WARNING,
                                "Intra-instruction loop widened during replay at "
                                        + instrOps.instrId().instrOffsetHex(),
                                instrOps.opId(0));
                    }
                    nextInEnv = res.outEnv();
                }
                Address next = cfg != null ? context.nextNonRetainedSuccessor(cfg, cur, pcodeView) : null;
                if (next == null || !instrCache.containsKey(next)) {
                    break;
                }
                cur = next;
                curInEnv = nextInEnv;
            }
        }
        return result;
    }

    private DataflowResult runReachingDefinitions(
            CFG cfg,
            Function fn,
            List<Address> reachableAddrs,
            Set<Address> reachableSet,
            Map<Address, FrozenInstructionOps> instrCache,
            Map<Address, IntraInstructionAnalysis> intraCache,
            Map<Address, List<FinalizedOpFact>> replayedFacts,
            ExtractionAccumulator acc) {
        Map<Address, Set<Address>> reachPreds = new LinkedHashMap<>();
        Map<Address, List<Address>> reachSuccs = new LinkedHashMap<>();
        for (Address a : reachableAddrs) {
            reachPreds.put(a, new LinkedHashSet<>());
            reachSuccs.put(a, new ArrayList<>());
        }
        for (Address a : reachableAddrs) {
            List<Address> succs = new ArrayList<>(cfg.getSuccs(a));
            Collections.sort(succs);
            for (Address s : succs) {
                if (reachableSet.contains(s)) {
                    reachSuccs.get(a).add(s);
                    reachPreds.get(s).add(a);
                }
            }
        }

        // Fixed-point forward reaching-definitions (state = IN at instruction).
        Map<Address, DefState> inStates = new LinkedHashMap<>();
        Map<Address, DefState> outStates = new LinkedHashMap<>();
        Address entryAddr = fn.getEntryPoint();

        boolean changed = true;
        int pass = 0;
        while (changed && pass < MAX_DATAFLOW_PASSES) {
            changed = false;
            pass++;
            for (Address addr : reachableAddrs) {
                DefState joinedIn;
                if (addr.equals(entryAddr)) {
                    joinedIn = new DefState();
                    for (Address pred : reachPreds.get(addr)) {
                        DefState predOut = outStates.get(pred);
                        if (predOut != null) {
                            joinedIn = DefState.join(joinedIn, predOut, true);
                        }
                    }
                } else {
                    joinedIn = null;
                    for (Address pred : reachPreds.get(addr)) {
                        DefState predOut = outStates.get(pred);
                        if (predOut != null) {
                            joinedIn = joinedIn == null ? predOut.copy() : DefState.join(joinedIn, predOut, false);
                        }
                    }
                    if (joinedIn == null) {
                        joinedIn = new DefState();
                    }
                }

                DefState prevIn = inStates.get(addr);
                if (prevIn != null && prevIn.equals(joinedIn) && outStates.containsKey(addr)) {
                    continue;
                }
                inStates.put(addr, joinedIn);

                DefState nextOut = transferInstructionDefs(
                        joinedIn.copy(),
                        instrCache.get(addr),
                        intraCache.get(addr),
                        replayedFacts.get(addr),
                        fn,
                        acc,
                        false);
                if (!nextOut.equals(outStates.get(addr))) {
                    outStates.put(addr, nextOut);
                    changed = true;
                }
            }
        }

        // Final edge-emission and summary pass using converged IN states.
        Map<MemorySpan, Set<BoundaryLoadTarget>> entryExposedLoads = new TreeMap<>();
        Map<MemorySpan, Set<BoundaryStoreTarget>> exitReachingStores = new TreeMap<>();
        Map<ALoc, Set<Identities.NativeOpId>> entryExposedRegUses = new TreeMap<>();
        Map<ALoc, Set<Identities.NativeOpId>> exitReachingRegDefs = new TreeMap<>();

        Local ownLocal = Local.getLocal(fn);
        for (Address addr : reachableAddrs) {
            DefState inState = inStates.getOrDefault(addr, new DefState());
            FrozenInstructionOps instrOps = instrCache.get(addr);
            if (instrOps == null) {
                continue;
            }
            DefState finalOut = transferInstructionDefs(
                    inState.copy(),
                    instrOps,
                    intraCache.get(addr),
                    replayedFacts.get(addr),
                    fn,
                    acc,
                    true);

            // Populate entry-exposed loads & reg uses collected during emission pass.
            for (Map.Entry<MemorySpan, Set<BoundaryLoadTarget>> e : finalOut.collectedEntryLoads.entrySet()) {
                entryExposedLoads.computeIfAbsent(e.getKey(), ignored -> new TreeSet<>()).addAll(e.getValue());
            }
            for (Map.Entry<ALoc, Set<Identities.NativeOpId>> e : finalOut.collectedEntryRegUses.entrySet()) {
                entryExposedRegUses.computeIfAbsent(e.getKey(), ignored -> new TreeSet<>()).addAll(e.getValue());
            }

            // Exit blocks (RETURN or terminal blocks in V_reach) feed exitReachingStores / exitReachingRegDefs.
            if (isExitInstruction(instrOps, reachSuccs.get(addr))) {
                collectExitDefs(finalOut, ownLocal, exitReachingStores, exitReachingRegDefs);
            }
        }

        return new DataflowResult(entryExposedLoads, exitReachingStores, entryExposedRegUses, exitReachingRegDefs);
    }

    private static boolean isExitInstruction(FrozenInstructionOps instrOps, List<Address> succs) {
        for (int i = 0; i < instrOps.opCount(); i++) {
            if (instrOps.op(i).getOpcode() == PcodeOp.RETURN) {
                return true;
            }
        }
        return succs == null || succs.isEmpty();
    }

    private static void collectExitDefs(
            DefState outState,
            Local ownLocal,
            Map<MemorySpan, Set<BoundaryStoreTarget>> exitReachingStores,
            Map<ALoc, Set<Identities.NativeOpId>> exitReachingRegDefs) {
        ByteDefMap regMap = outState.regions.get(Reg.getInstance());
        if (regMap != null) {
            for (DefSpan span : regMap.spans) {
                int len = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, span.end - span.begin));
                ALoc regLoc = ALoc.getALoc(Reg.getInstance(), span.begin, len);
                exitReachingRegDefs.computeIfAbsent(regLoc, ignored -> new TreeSet<>()).add(span.defOp);
            }
        }
        for (Map.Entry<RegionBase, ByteDefMap> e : outState.regions.entrySet()) {
            RegionBase region = e.getKey();
            if (region.isReg() || region.isUnique() || region.equals(ownLocal)) {
                continue;
            }
            for (DefSpan span : e.getValue().spans) {
                MemorySpan memSpan = new MemorySpan(region, span.begin, span.end, span.definite && !span.clobber);
                Set<BoundaryStoreTarget> set = exitReachingStores
                        .computeIfAbsent(memSpan, ignored -> new TreeSet<>());
                if (!span.forwardedStoreTargets.isEmpty()) {
                    set.addAll(span.forwardedStoreTargets);
                } else {
                    set.add(new BoundaryStoreTarget(span.originContextId, span.defOp, span.definite && !span.clobber));
                }
            }
        }
    }

    private DefState transferInstructionDefs(
            DefState state,
            FrozenInstructionOps instrOps,
            IntraInstructionAnalysis intra,
            List<FinalizedOpFact> factsList,
            Function fn,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        if (instrOps == null || instrOps.isEmpty()) {
            return state;
        }
        // Unique temporaries are strictly instruction-local (§6.1).
        state.clearUnique();

        Map<Identities.NativeOpId, FinalizedOpFact> factByOpId = new HashMap<>();
        if (factsList != null) {
            for (FinalizedOpFact f : factsList) {
                if (f.opId() != null) {
                    factByOpId.put(f.opId(), f);
                }
            }
        }

        Local ownLocal = Local.getLocal(fn);
        for (int i = 0; i < instrOps.opCount(); i++) {
            PcodeOp op = instrOps.op(i);
            Identities.NativeOpId opId = instrOps.opId(i);
            FinalizedOpFact fact = factByOpId.get(opId);
            boolean strongWriteAllowed = intra == null
                    || (!intra.hasBackwardJump && intra.unconditionalOps.contains(i));

            int opcode = op.getOpcode();
            if (fact != null && fact.kind() == FinalizedOpFact.FactKind.CALL_BOUNDARY) {
                transferCallOp(op, opId, fact, state, ownLocal, strongWriteAllowed, acc, emitEdges);
                continue;
            }
            if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND) {
                transferCallOp(op, opId, fact, state, ownLocal, strongWriteAllowed, acc, emitEdges);
                continue;
            }

            // 1. Process reads (registers, uniques, and memory).
            processOpReads(op, opId, fact, state, ownLocal, acc, emitEdges);

            // 2. Process writes (registers, uniques, and memory).
            processOpWrites(op, opId, fact, state, strongWriteAllowed, acc);
        }
        state.clearUnique();
        return state;
    }

    private void processOpReads(
            PcodeOp op,
            Identities.NativeOpId opId,
            FinalizedOpFact fact,
            DefState state,
            Local ownLocal,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        int opcode = op.getOpcode();

        // Register & Unique inputs from PcodeOp / FinalizedOpFact.
        List<ALoc> readLocs = fact != null ? fact.readALocs() : collectPcodeInputALocs(op);
        Set<ALoc> coveredMemLocs = new HashSet<>();

        if (opcode == PcodeOp.LOAD) {
            processLoadReads(op, opId, fact, state, ownLocal, coveredMemLocs, acc, emitEdges);
        }

        for (ALoc loc : readLocs) {
            if (loc == null) {
                continue;
            }
            RegionBase region = loc.getRegion();
            if (region.isReg()) {
                queryRegOrUniqueRead(loc, opId, state, StatusEnums.DependencyKind.DATA_REG, acc, emitEdges);
            } else if (region.isUnique()) {
                queryRegOrUniqueRead(loc, opId, state, StatusEnums.DependencyKind.DATA_UNIQUE, acc, emitEdges);
            } else if (!coveredMemLocs.contains(loc)) {
                // Direct Global/Local/Heap ALoc read (e.g., Global RAM operand in COPY/INT_ADD).
                long begin = loc.getBegin();
                long end = begin + loc.getLen();
                queryMemoryRead(
                        region, begin, end, true, null, opId, fact, state, ownLocal, acc, emitEdges);
            }
        }
    }

    private void processLoadReads(
            PcodeOp op,
            Identities.NativeOpId opId,
            FinalizedOpFact fact,
            DefState state,
            Local ownLocal,
            Set<ALoc> coveredMemLocs,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        Varnode ptrVn = op.getNumInputs() > 1 ? op.getInput(1) : null;
        if (ptrVn != null && !ptrVn.isConstant()) {
            ALoc ptrLoc = ALoc.getALoc(ptrVn);
            if (ptrLoc != null) {
                if (ptrLoc.getRegion().isReg()) {
                    queryRegOrUniqueRead(ptrLoc, opId, state, StatusEnums.DependencyKind.DATA_REG, acc, emitEdges);
                } else if (ptrLoc.getRegion().isUnique()) {
                    queryRegOrUniqueRead(ptrLoc, opId, state, StatusEnums.DependencyKind.DATA_UNIQUE, acc, emitEdges);
                }
            }
        }

        if (fact == null) {
            return;
        }
        KSet ptrKSet = fact.inputValues().size() >= 2 ? fact.inputValues().get(1) : null;
        boolean ptrUncertain = isUncertainPointer(ptrKSet);
        int widthBytes = op.getOutput() != null && op.getOutput().getSize() > 0
                ? op.getOutput().getSize()
                : 1;

        List<AccessExtent> extents = fact.accessExtents();
        if (!extents.isEmpty()) {
            boolean multiTarget = extents.size() > 1 || ptrUncertain;
            for (AccessExtent extent : extents) {
                RegionBase region = extent.getRegion();
                // PurePcodeTransfer builds Local AccessExtents with frame-relative offsets (ptr.getOffset());
                // DefState and ClobberState track Local byte spans in region coordinates (local.getBase() + off).
                long begin = (region instanceof Local local)
                        ? local.getBase() + extent.getStartOffset()
                        : extent.getStartOffset();
                long end = begin + extent.getAccessWidthBytes();
                ALoc memLoc = ALoc.getALoc(region, begin, extent.getAccessWidthBytes());
                coveredMemLocs.add(memLoc);
                boolean definite = !multiTarget
                        && extent.getLocalAccessKind() != LocalAccessKind.INDEXED_OR_MULTI_LOCAL;
                queryMemoryRead(
                        region, begin, end, definite, extent.getLocalAccessKind(),
                        opId, fact, state, ownLocal, acc, emitEdges);
            }
        }

        // Also cover Global/non-extent memory ALocs from fact.readALocs() (PurePcodeTransfer omits Global from extents).
        List<ALoc> memReadLocs = new ArrayList<>();
        for (ALoc loc : fact.readALocs()) {
            if (loc == null) {
                continue;
            }
            RegionBase r = loc.getRegion();
            if ((r.isGlobal() || r.isLocal() || r.isHeap()) && !coveredMemLocs.contains(loc)) {
                // Skip ptrVn's own Global address only if it's the direct Global ALoc of ptrVn itself?
                // Note: collectLoadReadALocs adds ptrVn (Reg/Unique) + target memLocs (Global/Local/Heap).
                if (ptrVn != null && ptrVn.isAddress() && loc.equals(ALoc.getALoc(ptrVn))) {
                    continue;
                }
                memReadLocs.add(loc);
            }
        }
        boolean multiMem = memReadLocs.size() > 1 || ptrUncertain;
        for (ALoc memLoc : memReadLocs) {
            coveredMemLocs.add(memLoc);
            long begin = memLoc.getBegin();
            long end = begin + Math.max(widthBytes, memLoc.getLen());
            queryMemoryRead(
                    memLoc.getRegion(), begin, end, !multiMem, null,
                    opId, fact, state, ownLocal, acc, emitEdges);
        }

        // If LOAD pointer was TOP/uninitialized/External/BigVal, link all live writable memory defs as MAY.
        if (ptrUncertain && extents.isEmpty() && memReadLocs.isEmpty()) {
            AnalysisReport.Diagnostic diag = acc.emitDiagnostic(
                    StatusEnums.DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "LOAD with uncertain/TOP pointer depends on may-alias memory writes",
                    opId);
            acc.uncertainAliasOps.add(opId);
            if (emitEdges) {
                for (Map.Entry<RegionBase, ByteDefMap> e : state.regions.entrySet()) {
                    if (e.getKey().isReg() || e.getKey().isUnique()) {
                        continue;
                    }
                    for (DefSpan span : e.getValue().spans) {
                        acc.addEdge(
                                new DependencyEdge(
                                        span.defOp,
                                        opId,
                                        StatusEnums.DependencyKind.DATA_MEMORY_MAY,
                                        acc.origin,
                                        acc.scopeId,
                                        StatusEnums.QualificationStatus.INCOMPLETE_ALIAS,
                                        List.of(diag.diagnosticId())),
                                new EdgeMetadata(
                                        null,
                                        new MemorySpan(e.getKey(), span.begin, span.end, false),
                                        false,
                                        false));
                    }
                }
            }
        }
    }

    private void queryRegOrUniqueRead(
            ALoc loc,
            Identities.NativeOpId useOpId,
            DefState state,
            StatusEnums.DependencyKind kind,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        RegionBase region = loc.getRegion();
        long begin = loc.getBegin();
        long end = begin + loc.getLen();
        ByteDefMap defMap = state.region(region);
        List<DefSpan> overlapping = defMap.overlapping(begin, end);

        if (emitEdges) {
            for (DefSpan span : overlapping) {
                if (span.defOp.equals(useOpId)) {
                    continue;
                }
                EdgeMetadata meta = region.isReg()
                        ? new EdgeMetadata(loc, List.of(), false, span.callSummaryRegPassthrough)
                        : null;
                acc.addEdge(
                        new DependencyEdge(
                                span.defOp,
                                useOpId,
                                kind,
                                acc.origin,
                                acc.scopeId,
                                StatusEnums.QualificationStatus.QUALIFIED,
                                span.diagnosticIds),
                        meta);
            }
            if (region.isReg() && !defMap.isMustCovered(begin, end)) {
                state.collectedEntryRegUses
                        .computeIfAbsent(loc, ignored -> new TreeSet<>())
                        .add(useOpId);
            }
        }
    }

    private void queryMemoryRead(
            RegionBase region,
            long begin,
            long end,
            boolean readDefinite,
            LocalAccessKind localAccessKind,
            Identities.NativeOpId useOpId,
            FinalizedOpFact fact,
            DefState state,
            Local ownLocal,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        ByteDefMap defMap = state.region(region);
        List<DefSpan> overlapping = defMap.overlapping(begin, end);

        boolean preEnvClobbered = fact != null && fact.preEnv() != null
                && !fact.preEnv().getClobberState().getOverlappingSpans(region, begin, end).isEmpty();
        boolean uncertain = !readDefinite
                || localAccessKind == LocalAccessKind.INDEXED_OR_MULTI_LOCAL
                || preEnvClobbered;

        String uncertainDiagId = null;
        if (uncertain || overlapping.stream().anyMatch(s -> s.clobber || !s.definite)) {
            AnalysisReport.Diagnostic diag = acc.emitDiagnostic(
                    StatusEnums.DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Memory read affected by multi-target or clobbered alias span",
                    useOpId);
            uncertainDiagId = diag.diagnosticId();
            acc.uncertainAliasOps.add(useOpId);
        }

        if (emitEdges) {
            for (DefSpan span : overlapping) {
                if (span.defOp.equals(useOpId)) {
                    continue;
                }
                boolean edgeDefinite = !uncertain && span.definite && !span.clobber;
                StatusEnums.DependencyKind kind = edgeDefinite
                        ? StatusEnums.DependencyKind.DATA_MEMORY_KNOWN
                        : StatusEnums.DependencyKind.DATA_MEMORY_MAY;
                StatusEnums.QualificationStatus qual = edgeDefinite
                        ? StatusEnums.QualificationStatus.QUALIFIED
                        : StatusEnums.QualificationStatus.INCOMPLETE_ALIAS;
                List<String> diagIds = new ArrayList<>(span.diagnosticIds);
                if (!edgeDefinite && uncertainDiagId != null) {
                    diagIds.add(uncertainDiagId);
                }

                long ovBegin = Math.max(begin, span.begin);
                long ovEnd = Math.min(end, span.end);
                MemorySpan memSpan = ovBegin < ovEnd
                        ? new MemorySpan(region, ovBegin, ovEnd, edgeDefinite)
                        : new MemorySpan(region, begin, end, edgeDefinite);

                acc.addEdge(
                        new DependencyEdge(
                                span.defOp,
                                useOpId,
                                kind,
                                acc.origin,
                                acc.scopeId,
                                qual,
                                diagIds),
                        new EdgeMetadata(null, memSpan, span.callSummaryMemoryEdge, false));
            }

            // Record entry-exposed load if not definitely killed along all paths from entry,
            // and the region is caller-visible (Global, Heap, or non-own Local / positive caller offset).
            if (isCallerVisibleMemory(region, begin, ownLocal) && !defMap.isMustCovered(begin, end)) {
                MemorySpan span = new MemorySpan(region, begin, end, readDefinite && !preEnvClobbered);
                state.collectedEntryLoads
                        .computeIfAbsent(span, ignored -> new TreeSet<>())
                        .add(new BoundaryLoadTarget(acc.contextId, useOpId, span.definite()));
                Function fn = acc.context.getFunction();
                int ptrBytes = facts.readOnlyRunContext().program() != null
                        ? facts.readOnlyRunContext().program().getDefaultPointerSize()
                        : 8;
                long frameRelBegin = (region instanceof Local local) ? (begin - local.getBase()) : begin;
                if (region.isLocal() && region.equals(ownLocal) && frameRelBegin >= ptrBytes
                        && fn != null
                        && (fn.getSignatureSource() == SourceType.DEFAULT || fn.getParameterCount() == 0)) {
                    acc.hasUnboundedCallArgs = true;
                }
            }
        }
    }

    private void processOpWrites(
            PcodeOp op,
            Identities.NativeOpId opId,
            FinalizedOpFact fact,
            DefState state,
            boolean strongWriteAllowed,
            ExtractionAccumulator acc) {
        int opcode = op.getOpcode();
        if (opcode == PcodeOp.STORE) {
            processStoreWrite(opId, fact, state, strongWriteAllowed, acc);
            return;
        }
        List<ALoc> writtenLocs = fact != null ? fact.writtenALocs() : collectPcodeOutputALocs(op);
        for (ALoc loc : writtenLocs) {
            if (loc == null) {
                continue;
            }
            RegionBase region = loc.getRegion();
            long begin = loc.getBegin();
            long end = begin + loc.getLen();
            if (region.isReg() || region.isUnique() || isMemoryRegion(region)) {
                state.region(region).write(
                        begin, end, opId, acc.contextId, true, false,
                        strongWriteAllowed, false, false, List.of(), List.of());
            }
        }
    }

    private void processStoreWrite(
            Identities.NativeOpId opId,
            FinalizedOpFact fact,
            DefState state,
            boolean strongWriteAllowed,
            ExtractionAccumulator acc) {
        if (fact == null) {
            return;
        }
        KSet dstPtrKSet = fact.inputValues().size() >= 2 ? fact.inputValues().get(1) : null;
        List<ALoc> writtenLocs = fact.writtenALocs();
        boolean uncertainPtr = isUncertainPointer(dstPtrKSet) || writtenLocs.isEmpty();

        if (uncertainPtr) {
            AnalysisReport.Diagnostic diag = acc.emitDiagnostic(
                    StatusEnums.DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Uncertain/TOP STORE pointer clobbers writable memory spans",
                    opId);
            acc.uncertainAliasOps.add(opId);
            acc.hasUncertainMemoryWrites = true;
            clobberAllLiveSpans(state, fact, opId, acc.contextId, List.of(diag.diagnosticId()));
            return;
        }

        boolean singleTarget = writtenLocs.size() == 1
                && (dstPtrKSet == null || !dstPtrKSet.mayBeUninitialized());
        boolean doStrong = strongWriteAllowed && singleTarget;
        for (ALoc storeLoc : writtenLocs) {
            RegionBase region = storeLoc.getRegion();
            if (region.isReg() || region.isUnique()) {
                continue;
            }
            state.region(region).write(
                    storeLoc.getBegin(),
                    storeLoc.getBegin() + storeLoc.getLen(),
                    opId,
                    acc.contextId,
                    singleTarget,
                    false,
                    doStrong,
                    false,
                    false,
                    List.of(),
                    List.of());
        }
    }

    private void transferCallOp(
            PcodeOp op,
            Identities.NativeOpId callOpId,
            FinalizedOpFact fact,
            DefState state,
            Local ownLocal,
            boolean strongWriteAllowed,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        // Read call target input if indirect.
        if (op.getOpcode() == PcodeOp.CALLIND && op.getNumInputs() > 0 && op.getInput(0) != null) {
            Varnode targetVn = op.getInput(0);
            if (!targetVn.isConstant()) {
                ALoc targetLoc = ALoc.getALoc(targetVn);
                if (targetLoc != null) {
                    if (targetLoc.getRegion().isReg()) {
                        queryRegOrUniqueRead(targetLoc, callOpId, state, StatusEnums.DependencyKind.DATA_REG,
                                acc, emitEdges);
                    } else if (targetLoc.getRegion().isUnique()) {
                        queryRegOrUniqueRead(targetLoc, callOpId, state, StatusEnums.DependencyKind.DATA_UNIQUE,
                                acc, emitEdges);
                    }
                }
            }
        }

        Set<ResolvedCallTarget> targets = facts.resolvedCallSiteIndex()
                .targets(acc.contextId, callOpId);

        if (targets.isEmpty() && fact != null && fact.resolvedCallee() != null) {
            Function callee = fact.resolvedCallee();
            targets = Set.of(new ResolvedCallTarget(
                    callee,
                    null,
                    fact.resolvedCalleeSymbol(),
                    fact.indirectCall(),
                    fact.tailCall(),
                    callee.isExternal() || FunctionModelManager.isFunctionAddressMapped(callee.getEntryPoint())));
        }

        // Check unresolved indirect call in ledger or empty targets on CALLIND.
        if (targets.isEmpty() && (op.getOpcode() == PcodeOp.CALLIND || (fact != null && fact.indirectCall()))) {
            handleUnknownCallEffects(callOpId, fact, state, acc, emitEdges,
                    StatusEnums.DiagnosticCode.UNRESOLVED_INDIRECT_CALL,
                    "Unresolved indirect call target conservatively clobbers writable memory");
            return;
        }

        if (targets.isEmpty()) {
            handleUnknownCallEffects(callOpId, fact, state, acc, emitEdges,
                    StatusEnums.DiagnosticCode.UNMODELED_EXTERNAL_CALL,
                    "Call site with no resolved target conservatively clobbers writable memory");
            return;
        }

        List<ResolvedCallTarget> internalTargets = new ArrayList<>();
        List<ResolvedCallTarget> externalTargets = new ArrayList<>();
        for (ResolvedCallTarget target : targets) {
            if (target.calleeContextId() != null) {
                internalTargets.add(target);
            } else {
                externalTargets.add(target);
            }
        }

        if (!internalTargets.isEmpty() && externalTargets.isEmpty()) {
            applyInternalCalleeSummaries(callOpId, internalTargets, state, ownLocal,
                    strongWriteAllowed, acc, emitEdges);
        } else if (internalTargets.isEmpty()) {
            applyExternalCalleeModels(op, callOpId, externalTargets, fact, state, ownLocal,
                    strongWriteAllowed, acc, emitEdges);
        } else {
            // Mixed indirect call targeting both internal and external callees -> weak join.
            applyInternalCalleeSummaries(callOpId, internalTargets, state, ownLocal,
                    false, acc, emitEdges);
            applyExternalCalleeModels(op, callOpId, externalTargets, fact, state, ownLocal,
                    false, acc, emitEdges);
        }
    }

    private void applyInternalCalleeSummaries(
            Identities.NativeOpId callOpId,
            List<ResolvedCallTarget> internalTargets,
            DefState state,
            Local ownLocal,
            boolean strongWriteAllowed,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        boolean singleCallee = internalTargets.size() == 1;
        GhidraAbiAdapter abi = facts.readOnlyRunContext().abiAdapter();
        Set<ALoc> argRegReads = new LinkedHashSet<>();
        Set<ALoc> killedRegs = new LinkedHashSet<>();
        Set<ALoc> returnRegs = new LinkedHashSet<>();

        for (ResolvedCallTarget target : internalTargets) {
            Function callee = target.callee();
            Identities.ContextId calleeCtxId = target.calleeContextId();
            ContextBoundarySummary calleeSummary = summarizeCallee(calleeCtxId);

            // S05: Connect argument registers via GhidraAbiAdapter + FunctionSignatureRegistry / stripped fallback.
            collectInternalCallArgRegs(callee, calleeSummary, abi, argRegReads, acc, callOpId);

            // S05: Return register(s) & caller-saved register kills.
            collectReturnAndKilledRegs(callee, abi, null, returnRegs, killedRegs);

            // S04: Project callee entryExposedLoads onto caller memory defs -> callOpId.
            for (Map.Entry<MemorySpan, Set<BoundaryLoadTarget>> e : calleeSummary.entryExposedLoads().entrySet()) {
                MemorySpan readSpan = e.getKey();
                queryMemoryReadForCallSummary(
                        readSpan, e.getValue(), callOpId, state, ownLocal, acc, emitEdges);
            }

            // S04: Project callee exitReachingStores onto caller memory state.
            boolean calleeHasUncertain = calleeSummary.hasUncertainMemoryWrites();
            for (Map.Entry<MemorySpan, Set<BoundaryStoreTarget>> e : calleeSummary.exitReachingStores().entrySet()) {
                MemorySpan writeSpan = e.getKey();
                boolean strong = strongWriteAllowed && singleCallee && writeSpan.definite() && !calleeHasUncertain;
                state.region(writeSpan.region()).write(
                        writeSpan.begin(),
                        writeSpan.end(),
                        callOpId,
                        acc.contextId,
                        writeSpan.definite(),
                        false,
                        strong,
                        true,
                        false,
                        List.of(),
                        new ArrayList<>(e.getValue()));
            }
            if (calleeHasUncertain) {
                acc.uncertainAliasOps.add(callOpId);
                acc.hasUncertainMemoryWrites = true;
            }
        }

        for (ALoc argReg : argRegReads) {
            queryRegOrUniqueRead(argReg, callOpId, state, StatusEnums.DependencyKind.DATA_REG, acc, emitEdges);
        }

        boolean passthrough = singleCallee;
        if (strongWriteAllowed && singleCallee) {
            for (ALoc killed : killedRegs) {
                state.region(Reg.getInstance()).kill(killed.getBegin(), killed.getBegin() + killed.getLen());
            }
        }
        for (ALoc retReg : returnRegs) {
            state.region(Reg.getInstance()).write(
                    retReg.getBegin(),
                    retReg.getBegin() + retReg.getLen(),
                    callOpId,
                    acc.contextId,
                    true,
                    false,
                    strongWriteAllowed && singleCallee,
                    false,
                    passthrough,
                    List.of(),
                    List.of());
        }
    }

    private void queryMemoryReadForCallSummary(
            MemorySpan readSpan,
            Set<BoundaryLoadTarget> calleeLoadTargets,
            Identities.NativeOpId callOpId,
            DefState state,
            Local ownLocal,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        RegionBase region = readSpan.region();
        ByteDefMap defMap = state.region(region);
        List<DefSpan> overlapping = defMap.overlapping(readSpan.begin(), readSpan.end());
        if (emitEdges) {
            for (DefSpan span : overlapping) {
                if (span.defOp.equals(callOpId)) {
                    continue;
                }
                boolean edgeDefinite = readSpan.definite() && span.definite && !span.clobber;
                long ovBegin = Math.max(readSpan.begin(), span.begin);
                long ovEnd = Math.min(readSpan.end(), span.end);
                MemorySpan ovSpan = ovBegin < ovEnd
                        ? new MemorySpan(region, ovBegin, ovEnd, edgeDefinite)
                        : readSpan;
                acc.addEdge(
                        new DependencyEdge(
                                span.defOp,
                                callOpId,
                                edgeDefinite
                                        ? StatusEnums.DependencyKind.DATA_MEMORY_KNOWN
                                        : StatusEnums.DependencyKind.DATA_MEMORY_MAY,
                                acc.origin,
                                acc.scopeId,
                                edgeDefinite
                                        ? StatusEnums.QualificationStatus.QUALIFIED
                                        : StatusEnums.QualificationStatus.INCOMPLETE_ALIAS,
                                span.diagnosticIds),
                        new EdgeMetadata(null, ovSpan, true, false));
            }
            if (isCallerVisibleMemory(region, readSpan.begin(), ownLocal)
                    && !defMap.isMustCovered(readSpan.begin(), readSpan.end())) {
                state.collectedEntryLoads
                        .computeIfAbsent(readSpan, ignored -> new TreeSet<>())
                        .addAll(calleeLoadTargets);
            }
        }
    }

    private void applyExternalCalleeModels(
            PcodeOp op,
            Identities.NativeOpId callOpId,
            List<ResolvedCallTarget> externalTargets,
            FinalizedOpFact fact,
            DefState state,
            Local ownLocal,
            boolean strongWriteAllowed,
            ExtractionAccumulator acc,
            boolean emitEdges) {
        GhidraAbiAdapter abi = facts.readOnlyRunContext().abiAdapter();
        boolean singleTarget = externalTargets.size() == 1;

        for (ResolvedCallTarget target : externalTargets) {
            Function callee = target.callee();
            String sym = target.externalSymbol();
            ExternalFunctionBase model = resolveExternalModel(callee, sym);

            if (model == null || model == ConservativeUnknownCallModel.INSTANCE) {
                handleUnknownCallEffects(callOpId, fact, state, acc, emitEdges,
                        StatusEnums.DiagnosticCode.UNMODELED_EXTERNAL_CALL,
                        "Unmodeled external call conservatively clobbers writable memory");
                continue;
            }

            ModelMetadata metadata = model.getMetadata();
            AbsEnv preEnv = fact != null && fact.preEnv() != null ? fact.preEnv() : new AbsEnv();
            ModelTransferResult res = model.evaluate(
                    op, preEnv, new AbsEnv(), acc.context, callee, facts.readOnlyRunContext());

            // Register reads from model + fallback signature params.
            Set<ALoc> readRegs = new LinkedHashSet<>();
            for (ALoc r : res.readALocs()) {
                if (r != null && r.getRegion().isReg()) {
                    readRegs.add(r);
                }
            }
            if (readRegs.isEmpty() && !metadata.preservesCallerSaved()) {
                collectSignatureArgRegs(callee, sym, abi, readRegs);
            }
            for (ALoc regLoc : readRegs) {
                queryRegOrUniqueRead(regLoc, callOpId, state, StatusEnums.DependencyKind.DATA_REG, acc, emitEdges);
            }

            // Memory reads from model.
            for (AccessExtent extent : res.readExtents()) {
                queryMemoryRead(
                        extent.getRegion(),
                        extent.getStartOffset(),
                        extent.getEndOffset(),
                        extent.getLocalAccessKind() != LocalAccessKind.INDEXED_OR_MULTI_LOCAL,
                        extent.getLocalAccessKind(),
                        callOpId,
                        fact,
                        state,
                        ownLocal,
                        acc,
                        emitEdges);
            }
            for (ALoc loc : res.readALocs()) {
                if (loc != null && isMemoryRegion(loc.getRegion())) {
                    queryMemoryRead(
                            loc.getRegion(), loc.getBegin(), loc.getBegin() + loc.getLen(),
                            true, null, callOpId, fact, state, ownLocal, acc, emitEdges);
                }
            }

            // Memory writes from model.
            for (AccessExtent extent : res.writeExtents()) {
                boolean definite = extent.getLocalAccessKind() != LocalAccessKind.INDEXED_OR_MULTI_LOCAL;
                state.region(extent.getRegion()).write(
                        extent.getStartOffset(),
                        extent.getEndOffset(),
                        callOpId,
                        acc.contextId,
                        definite,
                        false,
                        strongWriteAllowed && singleTarget && definite,
                        false,
                        false,
                        List.of(),
                        List.of());
            }
            for (ALoc loc : res.writtenALocs()) {
                if (loc != null && isMemoryRegion(loc.getRegion())) {
                    state.region(loc.getRegion()).write(
                            loc.getBegin(),
                            loc.getBegin() + loc.getLen(),
                            callOpId,
                            acc.contextId,
                            true,
                            false,
                            strongWriteAllowed && singleTarget,
                            false,
                            false,
                            List.of(),
                            List.of());
                }
            }

            if (res.clobberedWritable()) {
                AnalysisReport.Diagnostic diag = acc.emitDiagnostic(
                        StatusEnums.DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                        StatusEnums.DiagnosticSeverity.WARNING,
                        "Modeled call " + metadata.canonicalName() + " clobbers uncertain memory spans",
                        callOpId);
                acc.uncertainAliasOps.add(callOpId);
                acc.hasUncertainMemoryWrites = true;
                clobberAllLiveSpans(state, fact, callOpId, acc.contextId, List.of(diag.diagnosticId()));
            }

            // Register kills and return/written registers.
            if (!metadata.preservesCallerSaved()) {
                Set<ALoc> killedRegs = new LinkedHashSet<>();
                Set<ALoc> retRegs = new LinkedHashSet<>();
                collectReturnAndKilledRegs(callee, abi, metadata, retRegs, killedRegs);
                if (strongWriteAllowed && singleTarget) {
                    for (ALoc k : killedRegs) {
                        state.region(Reg.getInstance()).kill(k.getBegin(), k.getBegin() + k.getLen());
                    }
                }
                for (ALoc ret : retRegs) {
                    state.region(Reg.getInstance()).write(
                            ret.getBegin(), ret.getBegin() + ret.getLen(),
                            callOpId, acc.contextId, true, false,
                            strongWriteAllowed && singleTarget, false, false, List.of(), List.of());
                }
            }

            // Explicit written Reg ALocs from the model (e.g., ESP on PE32 _chkstk).
            for (ALoc loc : res.writtenALocs()) {
                if (loc != null && loc.getRegion().isReg()) {
                    state.region(Reg.getInstance()).write(
                            loc.getBegin(), loc.getBegin() + loc.getLen(),
                            callOpId, acc.contextId, true, false,
                            strongWriteAllowed && singleTarget, false, false, List.of(), List.of());
                }
            }
        }
    }

    private void handleUnknownCallEffects(
            Identities.NativeOpId callOpId,
            FinalizedOpFact fact,
            DefState state,
            ExtractionAccumulator acc,
            boolean emitEdges,
            StatusEnums.DiagnosticCode code,
            String message) {
        AnalysisReport.Diagnostic diag = acc.emitDiagnostic(
                code,
                StatusEnums.DiagnosticSeverity.WARNING,
                message,
                callOpId);
        acc.uncertainAliasOps.add(callOpId);
        acc.hasUncertainMemoryWrites = true;
        GhidraAbiAdapter abi = facts.readOnlyRunContext().abiAdapter();

        Set<ALoc> argRegs = new LinkedHashSet<>();
        collectSignatureArgRegs(fact != null ? fact.resolvedCallee() : null,
                fact != null ? fact.resolvedCalleeSymbol() : null, abi, argRegs);
        for (ALoc argReg : argRegs) {
            queryRegOrUniqueRead(argReg, callOpId, state, StatusEnums.DependencyKind.DATA_REG, acc, emitEdges);
        }

        List<String> diagIds = List.of(diag.diagnosticId());
        clobberAllLiveSpans(state, fact, callOpId, acc.contextId, diagIds);

        Set<ALoc> killedRegs = new LinkedHashSet<>();
        Set<ALoc> retRegs = new LinkedHashSet<>();
        collectReturnAndKilledRegs(fact != null ? fact.resolvedCallee() : null, abi, null, retRegs, killedRegs);
        for (ALoc k : killedRegs) {
            state.region(Reg.getInstance()).kill(k.getBegin(), k.getBegin() + k.getLen());
        }
        for (ALoc ret : retRegs) {
            state.region(Reg.getInstance()).write(
                    ret.getBegin(), ret.getBegin() + ret.getLen(),
                    callOpId, acc.contextId, true, false, true, false, false, diagIds, List.of());
        }
    }

    private ContextBoundarySummary summarizeCallee(Identities.ContextId calleeCtxId) {
        if (calleeCtxId == null) {
            return ContextBoundarySummary.empty(null);
        }
        LocalContextDependencyGraph cached = contextCache.get(calleeCtxId);
        if (cached != null) {
            return cached.boundarySummary();
        }
        if (activeExtractions.contains(calleeCtxId)) {
            return ContextBoundarySummary.empty(calleeCtxId);
        }
        LocalContextDependencyGraph built = extractContext(calleeCtxId);
        return built != null ? built.boundarySummary() : ContextBoundarySummary.empty(calleeCtxId);
    }

    private void collectInternalCallArgRegs(
            Function callee,
            ContextBoundarySummary calleeSummary,
            GhidraAbiAdapter abi,
            Set<ALoc> outArgRegs,
            ExtractionAccumulator acc,
            Identities.NativeOpId callOpId) {
        if (abi == null) {
            outArgRegs.addAll(calleeSummary.entryExposedRegUses().keySet());
        } else {
            boolean doneWithSignature = false;
            if (callee.getSignatureSource() != SourceType.DEFAULT && callee.getParameterCount() > 0) {
                PrototypeModel sigProto = abi.resolveCallingConvention(callee).prototypeModel();
                int paramCount = callee.getParameterCount();
                for (int i = 0; i < paramCount; i++) {
                    addRegisterStorageToSet(abi.getParameterStorage(callee, i, CallStage.AT_CALL_OP), outArgRegs);
                }
                doneWithSignature = sigProto != null && !outArgRegs.isEmpty();
            }

            if (!doneWithSignature) {
                // Stripped or stack-only internal callee fallback: intersect ABI arg regs with callee entry-exposed uses (§7 S05).
                PrototypeModel proto = abi.resolveCallingConvention(callee).prototypeModel();
                Set<ALoc> candidateAbiRegs = new LinkedHashSet<>();
                for (int i = 0; i < 6; i++) {
                    addRegisterStorageToSet(
                            abi.getParameterStorage(proto, i, abi.getSizeTDataType(), CallStage.AT_CALL_OP),
                            candidateAbiRegs);
                }
                for (ALoc usedReg : calleeSummary.entryExposedRegUses().keySet()) {
                    for (ALoc abiReg : candidateAbiRegs) {
                        if (alocsOverlap(usedReg, abiReg)) {
                            outArgRegs.add(usedReg);
                        }
                    }
                }
            }
        }

        if (calleeSummary.hasUnboundedCallArgs()) {
            acc.emitDiagnostic(
                    StatusEnums.DiagnosticCode.UNBOUNDED_CALL_ARGS,
                    StatusEnums.DiagnosticSeverity.WARNING,
                    "Stripped internal callee stack arguments could not be bounded",
                    callOpId);
            acc.hasUnboundedCallArgs = true;
        }
    }

    private void collectSignatureArgRegs(
            Function callee, String sym, GhidraAbiAdapter abi, Set<ALoc> outRegs) {
        if (abi == null) {
            return;
        }
        FunctionSignatureRegistry registry = FunctionSignatureRegistry.forContext(facts.readOnlyRunContext());
        if (sym != null && registry != null && registry.lookupSpec(sym).isPresent()) {
            var spec = registry.lookupSpec(sym).get();
            PrototypeModel proto = abi.resolveCallingConvention(callee, spec.callingConvention()).prototypeModel();
            for (int i = 0; i < spec.parameters().size(); i++) {
                var paramSpec = spec.parameters().get(i);
                VariableStorage vs = abi.getParameterStorage(
                        proto, i, registry.resolveDataType(paramSpec.typeKind()), CallStage.AT_CALL_OP);
                addRegisterStorageToSet(vs, outRegs);
            }
            return;
        }
        if (callee != null && callee.getParameterCount() > 0) {
            for (int i = 0; i < callee.getParameterCount(); i++) {
                addRegisterStorageToSet(abi.getParameterStorage(callee, i, CallStage.AT_CALL_OP), outRegs);
            }
        }
    }

    private static void collectReturnAndKilledRegs(
            Function callee,
            GhidraAbiAdapter abi,
            ModelMetadata metadata,
            Set<ALoc> outReturnRegs,
            Set<ALoc> outKilledRegs) {
        if (abi == null) {
            return;
        }
        String pinnedCc = metadata != null ? metadata.callingConvention() : null;
        CallingConventionResolution cc = abi.resolveCallingConvention(callee, pinnedCc);
        PrototypeModel proto = cc.prototypeModel();

        VariableStorage retStorage = callee != null
                ? abi.getReturnStorage(callee)
                : abi.getReturnStorage(proto, abi.getSizeTDataType());
        addRegisterStorageToSet(retStorage, outReturnRegs);

        for (Register r : abi.getKilledByCallRegisters(proto)) {
            if (r == null) {
                continue;
            }
            ALoc killed = ALoc.getALoc(Reg.getInstance(), r.getOffset(), r.getNumBytes());
            boolean isReturn = false;
            for (ALoc ret : outReturnRegs) {
                if (alocsOverlap(killed, ret)) {
                    isReturn = true;
                    break;
                }
            }
            if (!isReturn) {
                outKilledRegs.add(killed);
            }
        }
    }

    private static void addRegisterStorageToSet(VariableStorage vs, Set<ALoc> outRegs) {
        if (vs == null || !vs.isRegisterStorage()) {
            return;
        }
        for (Varnode vn : vs.getVarnodes()) {
            if (vn.isRegister()) {
                ALoc loc = ALoc.getALoc(vn);
                if (loc != null) {
                    outRegs.add(loc);
                }
            }
        }
    }

    private static ExternalFunctionBase resolveExternalModel(Function callee, String sym) {
        if (callee != null) {
            ExternalFunctionBase byFn = FunctionModelManager.getExternalFunction(callee);
            if (byFn != null) {
                return byFn;
            }
        }
        if (sym != null && !sym.isBlank()) {
            return FunctionModelManager.getExternalFunction(sym);
        }
        return null;
    }

    private static boolean isUncertainPointer(KSet ptrKSet) {
        if (ptrKSet == null || !ptrKSet.isNormal() || ptrKSet.getProvenance().isIncomplete()) {
            return true;
        }
        for (AbsVal val : ptrKSet) {
            if (val.isBigVal() || val.getRegion().isExternal()) {
                return true;
            }
        }
        return false;
    }

    private static boolean isMemoryRegion(RegionBase r) {
        return r.isGlobal() || r.isLocal() || r.isHeap();
    }

    private static void clobberAllLiveSpans(
            DefState state,
            FinalizedOpFact fact,
            Identities.NativeOpId callOpId,
            Identities.ContextId contextId,
            List<String> diagIds) {
        for (RegionBase region : collectWritableRegionsForClobber(state, fact)) {
            ByteDefMap map = state.region(region);
            long minBegin = Long.MAX_VALUE;
            long maxEnd = Long.MIN_VALUE;
            for (DefSpan existing : map.spans) {
                minBegin = Math.min(minBegin, existing.begin);
                maxEnd = Math.max(maxEnd, existing.end);
            }
            if (minBegin < maxEnd) {
                map.write(minBegin, maxEnd, callOpId, contextId,
                        false, true, false, false, false, diagIds, List.of());
            }
        }
    }

    private static List<RegionBase> collectWritableRegionsForClobber(DefState state, FinalizedOpFact fact) {
        Set<RegionBase> regions = new LinkedHashSet<>();
        for (RegionBase r : state.regions.keySet()) {
            if (isMemoryRegion(r)) {
                regions.add(r);
            }
        }
        if (fact != null && fact.preEnv() != null) {
            for (var entry : fact.preEnv().getEnvMap()) {
                RegionBase r = entry.getKey().getRegion();
                if (isMemoryRegion(r)) {
                    regions.add(r);
                }
            }
        }
        return List.copyOf(regions);
    }

    private static boolean isCallerVisibleMemory(RegionBase region, long begin, Local ownLocal) {
        if (region.isGlobal() || region.isHeap()) {
            return true;
        }
        if (region instanceof Local local) {
            return !region.equals(ownLocal) || (begin - local.getBase()) >= 0L;
        }
        return false;
    }

    private static List<ALoc> collectPcodeInputALocs(PcodeOp op) {
        List<ALoc> res = new ArrayList<>();
        for (int i = 0; i < op.getNumInputs(); i++) {
            Varnode vn = op.getInput(i);
            if (vn != null && !vn.isConstant()) {
                ALoc loc = ALoc.getALoc(vn);
                if (loc != null && !res.contains(loc)) {
                    res.add(loc);
                }
            }
        }
        return res;
    }

    private static List<ALoc> collectPcodeOutputALocs(PcodeOp op) {
        Varnode out = op.getOutput();
        if (out == null) {
            return List.of();
        }
        ALoc loc = ALoc.getALoc(out);
        return loc != null ? List.of(loc) : List.of();
    }

    private static boolean alocsOverlap(ALoc a, ALoc b) {
        return a.getRegion().equals(b.getRegion())
                && a.getBegin() < b.getBegin() + b.getLen()
                && b.getBegin() < a.getBegin() + a.getLen();
    }

    private static <V> Set<V> computeReverseReachable(
            GDirectedGraph<V, DefaultGEdge<V>> graph, V sink) {
        Set<V> visited = new LinkedHashSet<>();
        Deque<V> queue = new ArrayDeque<>();
        visited.add(sink);
        queue.add(sink);
        while (!queue.isEmpty()) {
            V cur = queue.removeFirst();
            for (V pred : graph.getPredecessors(cur)) {
                if (visited.add(pred)) {
                    queue.addLast(pred);
                }
            }
        }
        return visited;
    }

    private static <V> boolean isSinkScc(GDirectedGraph<V, DefaultGEdge<V>> sub, Set<V> scc) {
        for (V u : scc) {
            for (V succ : sub.getSuccessors(u)) {
                if (!scc.contains(succ)) {
                    return false;
                }
            }
        }
        return true;
    }

    private static final class ExtractionAccumulator {
        final Identities.ContextId contextId;
        final Identities.ScopeId scopeId;
        final StatusEnums.FactOrigin origin;
        final Context context;
        final boolean callStringTruncated;
        final Set<Identities.NativeOpId> nodes = new TreeSet<>();
        final List<DependencyEdge> edges = new ArrayList<>();
        final Map<DependencyEdge, EdgeMetadata> edgeMetadata = new LinkedHashMap<>();
        final Map<String, AnalysisReport.Diagnostic> diagnosticsById = new LinkedHashMap<>();
        final Set<Identities.NativeOpId> uncertainAliasOps = new TreeSet<>();
        boolean hasUncertainMemoryWrites;
        boolean hasUnboundedCallArgs;
        boolean complete = true;

        ExtractionAccumulator(
                Identities.ContextId contextId,
                Identities.ScopeId scopeId,
                StatusEnums.FactOrigin origin,
                Context context,
                boolean callStringTruncated) {
            this.contextId = contextId;
            this.scopeId = scopeId;
            this.origin = origin;
            this.context = context;
            this.callStringTruncated = callStringTruncated;
        }

        void addEdge(DependencyEdge edge, EdgeMetadata meta) {
            edges.add(edge);
            if (meta != null) {
                edgeMetadata.merge(edge, meta, EdgeMetadata::merge);
            }
            if (edge.qualification() != StatusEnums.QualificationStatus.QUALIFIED) {
                complete = false;
            }
        }

        AnalysisReport.Diagnostic emitDiagnostic(
                StatusEnums.DiagnosticCode code,
                StatusEnums.DiagnosticSeverity severity,
                String message,
                Identities.LocationId locationId) {
            String diagId = StatusEnums.computeDiagnosticId(code, scopeId, locationId, message);
            AnalysisReport.Diagnostic existing = diagnosticsById.get(diagId);
            if (existing != null) {
                return existing;
            }
            AnalysisReport.Diagnostic created = new AnalysisReport.Diagnostic(
                    diagId, code, severity, message, scopeId, locationId);
            diagnosticsById.put(diagId, created);
            if (code == StatusEnums.DiagnosticCode.NON_TERMINATING_LOOP
                    || code == StatusEnums.DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH
                    || code == StatusEnums.DiagnosticCode.UNRESOLVED_INDIRECT_CALL
                    || code == StatusEnums.DiagnosticCode.UNCERTAIN_MEMORY_ALIAS
                    || code == StatusEnums.DiagnosticCode.UNBOUNDED_CALL_ARGS) {
                complete = false;
            }
            return created;
        }

        LocalContextDependencyGraph buildGraph(
                Map<MemorySpan, Set<BoundaryLoadTarget>> entryExposedLoads,
                Map<MemorySpan, Set<BoundaryStoreTarget>> exitReachingStores,
                Map<ALoc, Set<Identities.NativeOpId>> entryExposedRegUses,
                Map<ALoc, Set<Identities.NativeOpId>> exitReachingRegDefs) {
            List<AnalysisReport.Diagnostic> diagList = List.copyOf(diagnosticsById.values());
            ContextBoundarySummary summary = ContextBoundarySummary.of(
                    contextId,
                    entryExposedLoads,
                    exitReachingStores,
                    entryExposedRegUses,
                    exitReachingRegDefs,
                    List.of(),
                    uncertainAliasOps,
                    hasUncertainMemoryWrites,
                    hasUnboundedCallArgs,
                    complete,
                    diagList);
            return LocalContextDependencyGraph.of(
                    contextId,
                    callStringTruncated,
                    nodes,
                    edges,
                    summary,
                    complete,
                    diagList,
                    edgeMetadata,
                    uncertainAliasOps);
        }
    }

    private record IntraInstructionAnalysis(Set<Integer> unconditionalOps, boolean hasBackwardJump) {
    }

    private static final class BasicBlockNode {
        final Address startAddr;
        final Address lastAddr;
        final List<Identities.NativeOpId> opIds;
        final Identities.NativeOpId branchOpId;
        final boolean noReturn;
        final int originalOutDegree;

        BasicBlockNode(
                Address startAddr,
                Address lastAddr,
                List<Identities.NativeOpId> opIds,
                Identities.NativeOpId branchOpId,
                boolean noReturn,
                int originalOutDegree) {
            this.startAddr = startAddr;
            this.lastAddr = lastAddr;
            this.opIds = opIds;
            this.branchOpId = branchOpId;
            this.noReturn = noReturn;
            this.originalOutDegree = originalOutDegree;
        }
    }

    private static final class CfgVertex {
        private static final CfgVertex SYNTH_ENTRY = new CfgVertex(null, "SYNTH_ENTRY");
        private static final CfgVertex SYNTH_EXIT = new CfgVertex(null, "SYNTH_EXIT");

        final BasicBlockNode block;
        final String label;

        private CfgVertex(BasicBlockNode block, String label) {
            this.block = block;
            this.label = label;
        }

        static CfgVertex synthEntry() {
            return SYNTH_ENTRY;
        }

        static CfgVertex synthExit() {
            return SYNTH_EXIT;
        }

        static CfgVertex block(BasicBlockNode block) {
            return new CfgVertex(block, block.startAddr.toString());
        }

        Address sortAddress() {
            return block != null ? block.startAddr : null;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    private record DefSpan(
            long begin,
            long end,
            Identities.NativeOpId defOp,
            Identities.ContextId originContextId,
            boolean definite,
            boolean clobber,
            boolean callSummaryMemoryEdge,
            boolean callSummaryRegPassthrough,
            List<String> diagnosticIds,
            List<BoundaryStoreTarget> forwardedStoreTargets) implements Comparable<DefSpan> {

        private static final Comparator<DefSpan> ORDER = Comparator
                .comparingLong(DefSpan::begin)
                .thenComparingLong(DefSpan::end)
                .thenComparing(DefSpan::defOp)
                .thenComparing(DefSpan::definite)
                .thenComparing(DefSpan::clobber);

        DefSpan withRange(long nextBegin, long nextEnd) {
            return new DefSpan(
                    nextBegin, nextEnd, defOp, originContextId, definite, clobber,
                    callSummaryMemoryEdge, callSummaryRegPassthrough,
                    diagnosticIds, forwardedStoreTargets);
        }

        @Override
        public int compareTo(DefSpan other) {
            return ORDER.compare(this, other);
        }
    }

    private record ClosedInterval(long begin, long end) implements Comparable<ClosedInterval> {
        private static final Comparator<ClosedInterval> ORDER = Comparator
                .comparingLong(ClosedInterval::begin)
                .thenComparingLong(ClosedInterval::end);

        @Override
        public int compareTo(ClosedInterval other) {
            return ORDER.compare(this, other);
        }
    }

    private static final class ByteDefMap {
        final List<DefSpan> spans = new ArrayList<>();
        final List<ClosedInterval> mustDef = new ArrayList<>();

        ByteDefMap copy() {
            ByteDefMap c = new ByteDefMap();
            c.spans.addAll(spans);
            c.mustDef.addAll(mustDef);
            return c;
        }

        List<DefSpan> overlapping(long qBegin, long qEnd) {
            List<DefSpan> result = new ArrayList<>();
            for (DefSpan s : spans) {
                if (s.begin < qEnd && qBegin < s.end) {
                    result.add(s);
                }
            }
            return result;
        }

        boolean isMustCovered(long qBegin, long qEnd) {
            if (qBegin >= qEnd) {
                return true;
            }
            long cur = qBegin;
            for (ClosedInterval iv : mustDef) {
                if (iv.end <= cur) {
                    continue;
                }
                if (iv.begin > cur) {
                    return false;
                }
                cur = Math.max(cur, iv.end);
                if (cur >= qEnd) {
                    return true;
                }
            }
            return cur >= qEnd;
        }

        void kill(long wBegin, long wEnd) {
            if (wBegin >= wEnd) {
                return;
            }
            List<DefSpan> next = new ArrayList<>(spans.size());
            for (DefSpan s : spans) {
                if (s.end <= wBegin || s.begin >= wEnd) {
                    next.add(s);
                } else {
                    if (s.begin < wBegin) {
                        next.add(s.withRange(s.begin, wBegin));
                    }
                    if (s.end > wEnd) {
                        next.add(s.withRange(wEnd, s.end));
                    }
                }
            }
            spans.clear();
            spans.addAll(next);
            Collections.sort(spans);
        }

        void write(
                long wBegin,
                long wEnd,
                Identities.NativeOpId defOp,
                Identities.ContextId ctxId,
                boolean definite,
                boolean clobber,
                boolean strongKill,
                boolean callSummaryMemoryEdge,
                boolean callSummaryRegPassthrough,
                List<String> diagIds,
                List<BoundaryStoreTarget> forwardedStoreTargets) {
            if (wBegin >= wEnd) {
                return;
            }
            if (strongKill) {
                kill(wBegin, wEnd);
                addMustInterval(wBegin, wEnd);
            }
            DefSpan added = new DefSpan(
                    wBegin, wEnd, defOp, ctxId, definite, clobber,
                    callSummaryMemoryEdge, callSummaryRegPassthrough,
                    diagIds == null ? List.of() : List.copyOf(diagIds),
                    forwardedStoreTargets == null ? List.of() : List.copyOf(forwardedStoreTargets));
            if (!spans.contains(added)) {
                spans.add(added);
                Collections.sort(spans);
            }
        }

        private void addMustInterval(long begin, long end) {
            mustDef.add(new ClosedInterval(begin, end));
            Collections.sort(mustDef);
            List<ClosedInterval> merged = new ArrayList<>();
            for (ClosedInterval iv : mustDef) {
                if (merged.isEmpty()) {
                    merged.add(iv);
                } else {
                    ClosedInterval last = merged.get(merged.size() - 1);
                    if (iv.begin <= last.end) {
                        merged.set(merged.size() - 1,
                                new ClosedInterval(last.begin, Math.max(last.end, iv.end)));
                    } else {
                        merged.add(iv);
                    }
                }
            }
            mustDef.clear();
            mustDef.addAll(merged);
        }

        static ByteDefMap join(ByteDefMap a, ByteDefMap b, boolean intersectMust) {
            ByteDefMap joined = new ByteDefMap();
            TreeSet<DefSpan> unionSpans = new TreeSet<>(a.spans);
            unionSpans.addAll(b.spans);
            joined.spans.addAll(unionSpans);
            if (intersectMust) {
                joined.mustDef.addAll(intersectIntervals(a.mustDef, b.mustDef));
            }
            return joined;
        }

        private static List<ClosedInterval> intersectIntervals(
                List<ClosedInterval> left, List<ClosedInterval> right) {
            List<ClosedInterval> out = new ArrayList<>();
            int i = 0;
            int j = 0;
            while (i < left.size() && j < right.size()) {
                ClosedInterval l = left.get(i);
                ClosedInterval r = right.get(j);
                long b = Math.max(l.begin, r.begin);
                long e = Math.min(l.end, r.end);
                if (b < e) {
                    out.add(new ClosedInterval(b, e));
                }
                if (l.end < r.end) {
                    i++;
                } else {
                    j++;
                }
            }
            return out;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof ByteDefMap other)) {
                return false;
            }
            return spans.equals(other.spans) && mustDef.equals(other.mustDef);
        }

        @Override
        public int hashCode() {
            return Objects.hash(spans, mustDef);
        }
    }

    private static final class DefState {
        final Map<RegionBase, ByteDefMap> regions = new TreeMap<>(ALoc.REGION_COMPARATOR);
        final Map<MemorySpan, Set<BoundaryLoadTarget>> collectedEntryLoads = new TreeMap<>();
        final Map<ALoc, Set<Identities.NativeOpId>> collectedEntryRegUses = new TreeMap<>();

        DefState copy() {
            DefState c = new DefState();
            for (Map.Entry<RegionBase, ByteDefMap> e : regions.entrySet()) {
                c.regions.put(e.getKey(), e.getValue().copy());
            }
            return c;
        }

        ByteDefMap region(RegionBase region) {
            return regions.computeIfAbsent(region, ignored -> new ByteDefMap());
        }

        void clearUnique() {
            regions.remove(Unique.getInstance());
        }

        static DefState join(DefState a, DefState b, boolean entryBackEdge) {
            DefState out = new DefState();
            Set<RegionBase> allRegions = new TreeSet<>(ALoc.REGION_COMPARATOR);
            allRegions.addAll(a.regions.keySet());
            allRegions.addAll(b.regions.keySet());
            for (RegionBase r : allRegions) {
                ByteDefMap ma = a.regions.get(r);
                ByteDefMap mb = b.regions.get(r);
                if (ma == null) {
                    out.regions.put(r, copyOneSide(mb, entryBackEdge));
                } else if (mb == null) {
                    out.regions.put(r, copyOneSide(ma, entryBackEdge));
                } else {
                    out.regions.put(r, ByteDefMap.join(ma, mb, !entryBackEdge));
                }
            }
            return out;
        }

        private static ByteDefMap copyOneSide(ByteDefMap src, boolean entryBackEdge) {
            ByteDefMap copy = src.copy();
            if (!entryBackEdge) {
                copy.mustDef.clear();
            }
            return copy;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof DefState other)) {
                return false;
            }
            return regions.equals(other.regions);
        }

        @Override
        public int hashCode() {
            return regions.hashCode();
        }
    }

    private record DataflowResult(
            Map<MemorySpan, Set<BoundaryLoadTarget>> entryExposedLoads,
            Map<MemorySpan, Set<BoundaryStoreTarget>> exitReachingStores,
            Map<ALoc, Set<Identities.NativeOpId>> entryExposedRegUses,
            Map<ALoc, Set<Identities.NativeOpId>> exitReachingRegDefs) {
    }
}
