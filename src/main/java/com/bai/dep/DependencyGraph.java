package com.bai.dep;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities;
import com.bai.env.ALoc;
import com.bai.env.ClobberState;
import com.bai.env.region.RegionBase;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Immutable typed dependency graph container for {@code FUNCTION}, {@code CONTEXT}, and
 * {@code DECOMPILER_LOCAL} scopes (§7 S03). Holds nested {@link LocalContextDependencyGraph}
 * and op-endpoint {@link ContextBoundarySummary}.
 */
public final class DependencyGraph {

    private static final Comparator<AnalysisReport.Diagnostic> DIAGNOSTIC_ORDER = Comparator
            .comparing((AnalysisReport.Diagnostic d) -> d.code().name())
            .thenComparing(AnalysisReport.Diagnostic::diagnosticId);

    /**
     * Half-open byte span inside a memory region used for boundary summarization and extent filtering.
     */
    public record MemorySpan(
            RegionBase region,
            long begin,
            long end,
            boolean definite) implements Comparable<MemorySpan> {

        private static final Comparator<MemorySpan> ORDER = Comparator
                .comparing(MemorySpan::region, ALoc.REGION_COMPARATOR)
                .thenComparingLong(MemorySpan::begin)
                .thenComparingLong(MemorySpan::end)
                .thenComparing(MemorySpan::definite);

        /**
         * Validates non-null region and half-open interval ordering {@code begin < end}.
         */
        public MemorySpan {
            Objects.requireNonNull(region, "region");
            if (begin >= end) {
                throw new IllegalArgumentException(
                        "MemorySpan requires begin < end, got [" + begin + ", " + end + ")");
            }
        }

        /**
         * Returns {@code true} if {@code other} belongs to the same region and overlaps this span.
         */
        public boolean overlaps(MemorySpan other) {
            return other != null
                    && region.equals(other.region)
                    && begin < other.end
                    && other.begin < end;
        }

        /**
         * Returns the overlapping intersection span, or {@code null} if disjoint.
         */
        public MemorySpan intersect(MemorySpan other) {
            if (!overlaps(other)) {
                return null;
            }
            long b = Math.max(begin, other.begin);
            long e = Math.min(end, other.end);
            return new MemorySpan(region, b, e, definite && other.definite);
        }

        @Override
        public int compareTo(MemorySpan other) {
            return ORDER.compare(this, other);
        }
    }

    /**
     * Callee entry-exposed memory load target identified by context and operation ID.
     */
    public record BoundaryLoadTarget(
            Identities.ContextId contextId,
            Identities.NativeOpId opId,
            boolean definite) implements Comparable<BoundaryLoadTarget> {

        private static final Comparator<BoundaryLoadTarget> ORDER = Comparator
                .comparing(BoundaryLoadTarget::contextId)
                .thenComparing(BoundaryLoadTarget::opId)
                .thenComparing(BoundaryLoadTarget::definite);

        public BoundaryLoadTarget {
            Objects.requireNonNull(contextId, "contextId");
            Objects.requireNonNull(opId, "opId");
        }

        @Override
        public int compareTo(BoundaryLoadTarget other) {
            return ORDER.compare(this, other);
        }
    }

    /**
     * Callee exit-reaching memory store target identified by context and operation ID.
     */
    public record BoundaryStoreTarget(
            Identities.ContextId contextId,
            Identities.NativeOpId opId,
            boolean definite) implements Comparable<BoundaryStoreTarget> {

        private static final Comparator<BoundaryStoreTarget> ORDER = Comparator
                .comparing(BoundaryStoreTarget::contextId)
                .thenComparing(BoundaryStoreTarget::opId)
                .thenComparing(BoundaryStoreTarget::definite);

        public BoundaryStoreTarget {
            Objects.requireNonNull(contextId, "contextId");
            Objects.requireNonNull(opId, "opId");
        }

        @Override
        public int compareTo(BoundaryStoreTarget other) {
            return ORDER.compare(this, other);
        }
    }

    /**
     * Op-level entry-exposed read and exit-reaching write summary for a single {@link Identities.ContextId}.
     */
    public static final class ContextBoundarySummary {

        private final Identities.ContextId contextId;
        private final Map<MemorySpan, Set<BoundaryLoadTarget>> entryExposedLoads;
        private final Map<MemorySpan, Set<BoundaryStoreTarget>> exitReachingStores;
        private final Map<ALoc, Set<Identities.NativeOpId>> entryExposedRegUses;
        private final Map<ALoc, Set<Identities.NativeOpId>> exitReachingRegDefs;
        private final List<ClobberState.ClobberSpan> clobberedSpans;
        private final Set<Identities.NativeOpId> uncertainAliasOps;
        private final boolean hasUncertainMemoryWrites;
        private final boolean hasUnboundedCallArgs;
        private final boolean complete;
        private final List<AnalysisReport.Diagnostic> diagnostics;

        private ContextBoundarySummary(
                Identities.ContextId contextId,
                Map<MemorySpan, Set<BoundaryLoadTarget>> entryExposedLoads,
                Map<MemorySpan, Set<BoundaryStoreTarget>> exitReachingStores,
                Map<ALoc, Set<Identities.NativeOpId>> entryExposedRegUses,
                Map<ALoc, Set<Identities.NativeOpId>> exitReachingRegDefs,
                List<ClobberState.ClobberSpan> clobberedSpans,
                Set<Identities.NativeOpId> uncertainAliasOps,
                boolean hasUncertainMemoryWrites,
                boolean hasUnboundedCallArgs,
                boolean complete,
                List<AnalysisReport.Diagnostic> diagnostics) {
            this.contextId = contextId;
            this.entryExposedLoads = freezeOrderedSetMap(entryExposedLoads);
            this.exitReachingStores = freezeOrderedSetMap(exitReachingStores);
            this.entryExposedRegUses = freezeOrderedSetMap(entryExposedRegUses);
            this.exitReachingRegDefs = freezeOrderedSetMap(exitReachingRegDefs);
            this.clobberedSpans = clobberedSpans == null ? List.of() : List.copyOf(clobberedSpans);
            this.uncertainAliasOps = uncertainAliasOps == null
                    ? Set.of() : Collections.unmodifiableSet(new TreeSet<>(uncertainAliasOps));
            this.hasUncertainMemoryWrites = hasUncertainMemoryWrites;
            this.hasUnboundedCallArgs = hasUnboundedCallArgs;
            this.complete = complete;
            this.diagnostics = sortDiagnostics(diagnostics);
        }

        /**
         * Creates a populated {@link ContextBoundarySummary}.
         */
        public static ContextBoundarySummary of(
                Identities.ContextId contextId,
                Map<MemorySpan, Set<BoundaryLoadTarget>> entryExposedLoads,
                Map<MemorySpan, Set<BoundaryStoreTarget>> exitReachingStores,
                Map<ALoc, Set<Identities.NativeOpId>> entryExposedRegUses,
                Map<ALoc, Set<Identities.NativeOpId>> exitReachingRegDefs,
                List<ClobberState.ClobberSpan> clobberedSpans,
                Set<Identities.NativeOpId> uncertainAliasOps,
                boolean hasUncertainMemoryWrites,
                boolean hasUnboundedCallArgs,
                boolean complete,
                List<AnalysisReport.Diagnostic> diagnostics) {
            return new ContextBoundarySummary(
                    contextId,
                    entryExposedLoads,
                    exitReachingStores,
                    entryExposedRegUses,
                    exitReachingRegDefs,
                    clobberedSpans,
                    uncertainAliasOps,
                    hasUncertainMemoryWrites,
                    hasUnboundedCallArgs,
                    complete,
                    diagnostics);
        }

        /**
         * Returns an empty summary for {@code contextId} (or {@code null} for non-context scopes).
         */
        public static ContextBoundarySummary empty(Identities.ContextId contextId) {
            return new ContextBoundarySummary(
                    contextId,
                    Map.of(),
                    Map.of(),
                    Map.of(),
                    Map.of(),
                    List.of(),
                    Set.of(),
                    false,
                    false,
                    true,
                    List.of());
        }

        public Identities.ContextId contextId() {
            return contextId;
        }

        public Map<MemorySpan, Set<BoundaryLoadTarget>> entryExposedLoads() {
            return entryExposedLoads;
        }

        public Map<MemorySpan, Set<BoundaryStoreTarget>> exitReachingStores() {
            return exitReachingStores;
        }

        public Map<ALoc, Set<Identities.NativeOpId>> entryExposedRegUses() {
            return entryExposedRegUses;
        }

        public Map<ALoc, Set<Identities.NativeOpId>> exitReachingRegDefs() {
            return exitReachingRegDefs;
        }

        public List<ClobberState.ClobberSpan> clobberedSpans() {
            return clobberedSpans;
        }

        public Set<Identities.NativeOpId> uncertainAliasOps() {
            return uncertainAliasOps;
        }

        public boolean hasUncertainMemoryWrites() {
            return hasUncertainMemoryWrites;
        }

        public boolean hasUnboundedCallArgs() {
            return hasUnboundedCallArgs;
        }

        public boolean isComplete() {
            return complete;
        }

        public List<AnalysisReport.Diagnostic> diagnostics() {
            return diagnostics;
        }

        private static <K extends Comparable<? super K>, V extends Comparable<? super V>>
                Map<K, Set<V>> freezeOrderedSetMap(Map<K, Set<V>> source) {
            if (source == null || source.isEmpty()) {
                return Map.of();
            }
            TreeMap<K, Set<V>> copy = new TreeMap<>();
            for (Map.Entry<K, Set<V>> e : source.entrySet()) {
                if (!e.getValue().isEmpty()) {
                    copy.put(e.getKey(), Collections.unmodifiableSet(new TreeSet<>(e.getValue())));
                }
            }
            return Collections.unmodifiableMap(copy);
        }
    }

    /**
     * Metadata retained alongside edges for extent-carrying traversal and expanded-call passthrough bypass.
     */
    public record EdgeMetadata(
            ALoc regALoc,
            List<MemorySpan> memorySpans,
            boolean callSummaryMemoryEdge,
            boolean callSummaryRegPassthrough) {

        public EdgeMetadata {
            memorySpans = memorySpans == null ? List.of() : List.copyOf(memorySpans);
        }

        public EdgeMetadata(
                ALoc regALoc,
                MemorySpan memorySpan,
                boolean callSummaryMemoryEdge,
                boolean callSummaryRegPassthrough) {
            this(regALoc,
                    memorySpan == null ? List.of() : List.of(memorySpan),
                    callSummaryMemoryEdge,
                    callSummaryRegPassthrough);
        }

        public static EdgeMetadata merge(EdgeMetadata a, EdgeMetadata b) {
            ALoc mergedReg = a.regALoc != null ? a.regALoc : b.regALoc;
            Set<MemorySpan> spans = new TreeSet<>(a.memorySpans);
            spans.addAll(b.memorySpans);
            return new EdgeMetadata(
                    mergedReg,
                    List.copyOf(spans),
                    a.callSummaryMemoryEdge || b.callSummaryMemoryEdge,
                    a.callSummaryRegPassthrough || b.callSummaryRegPassthrough);
        }
    }

    /**
     * Immutable single-{@link Identities.ContextId} local native dependency graph (§7 S03).
     */
    public static final class LocalContextDependencyGraph {

        private final Identities.ContextId contextId;
        private final Identities.ScopeId scopeId;
        private final boolean callStringTruncated;
        private final Set<Identities.NativeOpId> nodes;
        private final List<DependencyEdge> edges;
        private final Map<Identities.SliceMemberId, List<DependencyEdge>> outgoing;
        private final Map<Identities.SliceMemberId, List<DependencyEdge>> incoming;
        private final ContextBoundarySummary boundarySummary;
        private final boolean complete;
        private final List<AnalysisReport.Diagnostic> diagnostics;
        private final List<String> diagnosticIds;
        private final Map<DependencyEdge, EdgeMetadata> edgeMetadata;
        private final Set<Identities.NativeOpId> uncertainAliasOps;

        private LocalContextDependencyGraph(
                Identities.ContextId contextId,
                boolean callStringTruncated,
                Set<Identities.NativeOpId> nodes,
                List<DependencyEdge> edges,
                ContextBoundarySummary boundarySummary,
                boolean complete,
                List<AnalysisReport.Diagnostic> diagnostics,
                Map<DependencyEdge, EdgeMetadata> edgeMetadata,
                Set<Identities.NativeOpId> uncertainAliasOps) {
            this.contextId = Objects.requireNonNull(contextId, "contextId");
            this.scopeId = Identities.ScopeId.context(contextId);
            this.callStringTruncated = callStringTruncated;
            this.nodes = freezeNativeNodes(nodes);
            this.edges = sortAndDeduplicateEdges(edges);
            this.outgoing = buildAdjacency(this.edges, true);
            this.incoming = buildAdjacency(this.edges, false);
            this.boundarySummary = boundarySummary != null
                    ? boundarySummary : ContextBoundarySummary.empty(contextId);
            this.complete = complete;
            this.diagnostics = sortDiagnostics(diagnostics);
            this.diagnosticIds = collectDiagnosticIds(this.diagnostics);
            this.edgeMetadata = edgeMetadata == null
                    ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(edgeMetadata));
            this.uncertainAliasOps = uncertainAliasOps == null
                    ? Set.of() : Collections.unmodifiableSet(new TreeSet<>(uncertainAliasOps));
        }

        /**
         * Creates a {@link LocalContextDependencyGraph} from extracted edges, nodes, and summary.
         */
        public static LocalContextDependencyGraph of(
                Identities.ContextId contextId,
                boolean callStringTruncated,
                Set<Identities.NativeOpId> nodes,
                List<DependencyEdge> edges,
                ContextBoundarySummary boundarySummary,
                boolean complete,
                List<AnalysisReport.Diagnostic> diagnostics,
                Map<DependencyEdge, EdgeMetadata> edgeMetadata,
                Set<Identities.NativeOpId> uncertainAliasOps) {
            return new LocalContextDependencyGraph(
                    contextId,
                    callStringTruncated,
                    nodes,
                    edges,
                    boundarySummary,
                    complete,
                    diagnostics,
                    edgeMetadata,
                    uncertainAliasOps);
        }

        public Identities.ContextId contextId() {
            return contextId;
        }

        public Identities.ScopeId scopeId() {
            return scopeId;
        }

        public boolean callStringTruncated() {
            return callStringTruncated;
        }

        public Set<Identities.NativeOpId> nodes() {
            return nodes;
        }

        public List<DependencyEdge> edges() {
            return edges;
        }

        public List<DependencyEdge> outgoing(Identities.SliceMemberId node) {
            return node == null ? List.of() : outgoing.getOrDefault(node, List.of());
        }

        public List<DependencyEdge> incoming(Identities.SliceMemberId node) {
            return node == null ? List.of() : incoming.getOrDefault(node, List.of());
        }

        public ContextBoundarySummary boundarySummary() {
            return boundarySummary;
        }

        public boolean isComplete() {
            return complete;
        }

        public List<AnalysisReport.Diagnostic> diagnostics() {
            return diagnostics;
        }

        public List<String> diagnosticIds() {
            return diagnosticIds;
        }

        public EdgeMetadata edgeMetadata(DependencyEdge edge) {
            return edge == null ? null : edgeMetadata.get(edge);
        }

        public Set<Identities.NativeOpId> uncertainAliasOps() {
            return uncertainAliasOps;
        }

        public int workUnits() {
            return nodes.size() + edges.size();
        }

        /**
         * Wraps this context-local graph as a top-level {@link DependencyGraph}.
         */
        public DependencyGraph toDependencyGraph() {
            return DependencyGraph.fromLocalContext(this);
        }
    }

    private final Identities.ScopeId scopeId;
    private final Set<Identities.NativeOpId> nodes;
    private final Set<Identities.SliceMemberId> members;
    private final List<DependencyEdge> edges;
    private final Map<Identities.SliceMemberId, List<DependencyEdge>> outgoing;
    private final Map<Identities.SliceMemberId, List<DependencyEdge>> incoming;
    private final ContextBoundarySummary boundarySummary;
    private final LocalContextDependencyGraph localContextGraph;
    private final boolean complete;
    private final List<AnalysisReport.Diagnostic> diagnostics;
    private final List<String> diagnosticIds;

    /**
     * Convenience constructor for building a {@link DependencyGraph} for any {@link Identities.ScopeId}.
     */
    public DependencyGraph(
            Identities.ScopeId scopeId,
            List<DependencyEdge> edges,
            Set<Identities.NativeOpId> nodes,
            boolean complete,
            List<AnalysisReport.Diagnostic> diagnostics) {
        this(
                scopeId,
                nodes,
                nodes != null ? new TreeSet<>(nodes) : Set.of(),
                edges,
                ContextBoundarySummary.empty(scopeId != null ? scopeId.contextId() : null),
                null,
                complete,
                diagnostics);
    }

    private DependencyGraph(
            Identities.ScopeId scopeId,
            Set<Identities.NativeOpId> nodes,
            Set<Identities.SliceMemberId> members,
            List<DependencyEdge> edges,
            ContextBoundarySummary boundarySummary,
            LocalContextDependencyGraph localContextGraph,
            boolean complete,
            List<AnalysisReport.Diagnostic> diagnostics) {
        this.scopeId = Objects.requireNonNull(scopeId, "scopeId");
        this.nodes = freezeNativeNodes(nodes);
        this.members = freezeSliceMembers(members);
        this.edges = sortAndDeduplicateEdges(edges);
        this.outgoing = buildAdjacency(this.edges, true);
        this.incoming = buildAdjacency(this.edges, false);
        this.boundarySummary = boundarySummary != null
                ? boundarySummary
                : ContextBoundarySummary.empty(scopeId.contextId());
        this.localContextGraph = localContextGraph;
        this.complete = complete;
        this.diagnostics = sortDiagnostics(diagnostics);
        this.diagnosticIds = collectDiagnosticIds(this.diagnostics);
    }

    /**
     * Wraps a {@link LocalContextDependencyGraph} as a {@link DependencyGraph}.
     */
    public static DependencyGraph fromLocalContext(LocalContextDependencyGraph local) {
        Objects.requireNonNull(local, "local");
        Set<Identities.SliceMemberId> members = new TreeSet<>(local.nodes());
        return new DependencyGraph(
                local.scopeId(),
                local.nodes(),
                members,
                local.edges(),
                local.boundarySummary(),
                local,
                local.isComplete(),
                local.diagnostics());
    }

    /**
     * Creates a {@code FUNCTION}-scoped {@link DependencyGraph}.
     */
    public static DependencyGraph forFunction(
            Identities.FunctionId functionId,
            Set<Identities.NativeOpId> nodes,
            List<DependencyEdge> edges,
            boolean complete,
            List<AnalysisReport.Diagnostic> diagnostics) {
        Objects.requireNonNull(functionId, "functionId");
        Set<Identities.SliceMemberId> members = new TreeSet<>(nodes != null ? nodes : Set.of());
        return new DependencyGraph(
                Identities.ScopeId.function(functionId),
                nodes,
                members,
                edges,
                ContextBoundarySummary.empty(null),
                null,
                complete,
                diagnostics);
    }

    /**
     * Creates a {@code DECOMPILER_LOCAL}-scoped {@link DependencyGraph}.
     */
    public static DependencyGraph forDecompilerLocal(
            Identities.FunctionId functionId,
            Set<Identities.SliceMemberId> members,
            List<DependencyEdge> edges,
            boolean complete,
            List<AnalysisReport.Diagnostic> diagnostics) {
        Objects.requireNonNull(functionId, "functionId");
        return new DependencyGraph(
                Identities.ScopeId.decompilerLocal(functionId),
                Set.of(),
                members,
                edges,
                ContextBoundarySummary.empty(null),
                null,
                complete,
                diagnostics);
    }

    public Identities.ScopeId scopeId() {
        return scopeId;
    }

    public List<DependencyEdge> edges() {
        return edges;
    }

    public Set<Identities.NativeOpId> nodes() {
        return nodes;
    }

    public Set<Identities.SliceMemberId> members() {
        return members;
    }

    public boolean isComplete() {
        return complete;
    }

    public List<AnalysisReport.Diagnostic> diagnostics() {
        return diagnostics;
    }

    public List<String> diagnosticIds() {
        return diagnosticIds;
    }

    public List<DependencyEdge> outgoing(Identities.SliceMemberId node) {
        return node == null ? List.of() : outgoing.getOrDefault(node, List.of());
    }

    public List<DependencyEdge> incoming(Identities.SliceMemberId node) {
        return node == null ? List.of() : incoming.getOrDefault(node, List.of());
    }

    public ContextBoundarySummary boundarySummary() {
        return boundarySummary;
    }

    public Optional<LocalContextDependencyGraph> localContextGraph() {
        return Optional.ofNullable(localContextGraph);
    }

    public int workUnits() {
        return members.size() + edges.size();
    }

    private static Set<Identities.NativeOpId> freezeNativeNodes(Set<Identities.NativeOpId> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return Set.of();
        }
        return Collections.unmodifiableSet(new TreeSet<>(nodes));
    }

    private static Set<Identities.SliceMemberId> freezeSliceMembers(Set<Identities.SliceMemberId> members) {
        if (members == null || members.isEmpty()) {
            return Set.of();
        }
        return Collections.unmodifiableSet(new TreeSet<>(members));
    }

    private static List<DependencyEdge> sortAndDeduplicateEdges(List<DependencyEdge> rawEdges) {
        if (rawEdges == null || rawEdges.isEmpty()) {
            return List.of();
        }
        TreeSet<DependencyEdge> sorted = new TreeSet<>(rawEdges);
        return List.copyOf(sorted);
    }

    private static Map<Identities.SliceMemberId, List<DependencyEdge>> buildAdjacency(
            List<DependencyEdge> edges, boolean outgoingDir) {
        if (edges.isEmpty()) {
            return Map.of();
        }
        Map<Identities.SliceMemberId, List<DependencyEdge>> grouped = new LinkedHashMap<>();
        for (DependencyEdge edge : edges) {
            Identities.SliceMemberId key = outgoingDir ? edge.from() : edge.to();
            grouped.computeIfAbsent(key, ignored -> new ArrayList<>()).add(edge);
        }
        Map<Identities.SliceMemberId, List<DependencyEdge>> frozen = new LinkedHashMap<>(grouped.size());
        for (Map.Entry<Identities.SliceMemberId, List<DependencyEdge>> e : grouped.entrySet()) {
            List<DependencyEdge> sorted = new ArrayList<>(e.getValue());
            Collections.sort(sorted);
            frozen.put(e.getKey(), Collections.unmodifiableList(sorted));
        }
        return Collections.unmodifiableMap(frozen);
    }

    private static List<AnalysisReport.Diagnostic> sortDiagnostics(List<AnalysisReport.Diagnostic> diagnostics) {
        if (diagnostics == null || diagnostics.isEmpty()) {
            return List.of();
        }
        Map<String, AnalysisReport.Diagnostic> dedup = new LinkedHashMap<>();
        for (AnalysisReport.Diagnostic d : diagnostics) {
            if (d != null) {
                dedup.putIfAbsent(d.diagnosticId(), d);
            }
        }
        List<AnalysisReport.Diagnostic> sorted = new ArrayList<>(dedup.values());
        sorted.sort(DIAGNOSTIC_ORDER);
        return List.copyOf(sorted);
    }

    private static List<String> collectDiagnosticIds(List<AnalysisReport.Diagnostic> diagnostics) {
        if (diagnostics.isEmpty()) {
            return List.of();
        }
        Set<String> ids = new LinkedHashSet<>();
        for (AnalysisReport.Diagnostic d : diagnostics) {
            ids.add(d.diagnosticId());
        }
        return List.copyOf(ids);
    }
}
