package com.bai.checkers;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.LocationId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.ScopeKind;
import com.bai.dep.DependencyGraph;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.util.RunSession;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * Strictly read-only, per-checker instrumented view passed to
 * {@link CheckerBase#collectSliceRequests(CheckerContext)},
 * {@link CheckerBase#onOpFact(FinalizedOpFact, CheckerContext)}, and
 * {@link CheckerBase#evaluate(CheckerContext)} (§8).
 *
 * <p>Records all inspected scopes, dependency graphs, and frozen slice results so
 * {@link CheckerRunner} can compute scoped completeness without mutating native facts.
 */
public final class CheckerContext {

    private final CheckerDescriptor descriptor;
    private final FrozenNativeFacts nativeFacts;
    private final RunSession runSession;
    private final Function<ScopeId, Optional<DependencyGraph>> graphLookup;
    private final Map<SliceRequest, AnalysisReport.SliceResultEntry> frozenSliceResults;
    private final List<FinalizedOpFact> matchedTriggers;
    private final Map<NativeOpId, List<SliceRequest>> triggerRequestsByOpId;
    private final List<SliceRequest> allTriggerRequests;

    private final Set<ScopeId> accessedScopes = new LinkedHashSet<>();
    private final Set<SliceRequest> accessedSliceRequests = new LinkedHashSet<>();
    private final Set<String> dependencyDiagnosticIds = new LinkedHashSet<>();
    private final List<AnalysisReport.Observation> emittedObservations = new ArrayList<>();
    private final List<AnalysisReport.Diagnostic> emittedDiagnostics = new ArrayList<>();
    private boolean incompleteDependencyObserved;
    private boolean incompleteSliceObserved;
    private boolean missingSliceObserved;
    private boolean runWideScopeAccessed;
    private boolean opFactsStreamed;
    private String customScopeNote;

    /**
     * Creates a read-only instrumented context for a checker invocation.
     */
    public CheckerContext(
            CheckerDescriptor descriptor,
            FrozenNativeFacts nativeFacts,
            RunSession runSession,
            Function<ScopeId, Optional<DependencyGraph>> graphLookup,
            Map<SliceRequest, AnalysisReport.SliceResultEntry> frozenSliceResults,
            List<FinalizedOpFact> matchedTriggers,
            Map<NativeOpId, List<SliceRequest>> triggerRequestsByOpId) {
        this.descriptor = descriptor;
        this.nativeFacts = nativeFacts;
        this.runSession = runSession;
        this.graphLookup = graphLookup != null ? graphLookup : ignored -> Optional.empty();
        this.frozenSliceResults = frozenSliceResults == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(frozenSliceResults));
        this.matchedTriggers = matchedTriggers == null
                ? List.of()
                : List.copyOf(matchedTriggers);

        Map<NativeOpId, List<SliceRequest>> reqMap = new LinkedHashMap<>();
        List<SliceRequest> flatReqs = new ArrayList<>();
        if (triggerRequestsByOpId != null) {
            for (Map.Entry<NativeOpId, List<SliceRequest>> e : triggerRequestsByOpId.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    List<SliceRequest> copy = List.copyOf(e.getValue());
                    reqMap.put(e.getKey(), copy);
                    flatReqs.addAll(copy);
                }
            }
        }
        this.triggerRequestsByOpId = Collections.unmodifiableMap(reqMap);
        this.allTriggerRequests = List.copyOf(flatReqs);
    }

    /**
     * Convenience constructor for standalone unit tests without slices or precomputed graphs.
     */
    public CheckerContext(
            CheckerDescriptor descriptor,
            FrozenNativeFacts nativeFacts,
            RunSession runSession) {
        this(descriptor, nativeFacts, runSession, null, null, null, null);
    }

    /**
     * Returns the descriptor of the checker currently executing with this context, if bound.
     */
    public CheckerDescriptor descriptor() {
        return descriptor;
    }

    /**
     * Returns the immutable post-convergence native facts snapshot (nullable if {@code ANALYZING} never started).
     */
    public FrozenNativeFacts nativeFacts() {
        return nativeFacts;
    }

    /**
     * Returns the current {@link RunSession}.
     */
    public RunSession runSession() {
        return runSession;
    }

    /**
     * Returns the active {@link ProfileManifest}, or {@code null} when no session is bound.
     */
    public ProfileManifest profileManifest() {
        return runSession != null ? runSession.getProfileManifest() : null;
    }

    /**
     * Looks up a dependency graph materialized during {@code DEPENDENCIES} for {@code scopeId}
     * without triggering post-freeze graph construction, recording {@code scopeId} for scoped
     * completeness attribution.
     */
    public Optional<DependencyGraph> dependencyGraph(ScopeId scopeId) {
        if (scopeId == null) {
            return Optional.empty();
        }
        recordAccessedScope(scopeId);
        Optional<DependencyGraph> maybeGraph = graphLookup.apply(scopeId);
        if (maybeGraph != null && maybeGraph.isPresent()) {
            DependencyGraph graph = maybeGraph.get();
            if (!graph.isComplete()) {
                incompleteDependencyObserved = true;
                dependencyDiagnosticIds.addAll(graph.diagnosticIds());
                for (AnalysisReport.Diagnostic diag : graph.diagnostics()) {
                    emitDiagnostic(diag);
                }
            }
            return Optional.of(graph);
        }
        return Optional.empty();
    }

    /**
     * Returns sparse matched trigger facts collected for this checker during {@code DEPENDENCIES} Step 1.
     */
    public List<FinalizedOpFact> matchedTriggers() {
        for (FinalizedOpFact trigger : matchedTriggers) {
            recordScopeFromFact(trigger);
        }
        return matchedTriggers;
    }

    /**
     * Returns slice requests collected for {@code trigger} during {@code DEPENDENCIES} Step 1.
     */
    public List<SliceRequest> triggerSliceRequests(FinalizedOpFact trigger) {
        if (trigger == null || trigger.opId() == null) {
            return List.of();
        }
        return triggerRequestsByOpId.getOrDefault(trigger.opId(), List.of());
    }

    /**
     * Returns all slice requests collected for this checker during {@code DEPENDENCIES} Step 1.
     */
    public List<SliceRequest> allTriggerSliceRequests() {
        return allTriggerRequests;
    }

    /**
     * Looks up a frozen {@link AnalysisReport.SliceResultEntry} materialized during {@code DEPENDENCIES},
     * recording the queried scope and any incomplete slice status for completeness rollup.
     */
    public Optional<AnalysisReport.SliceResultEntry> frozenSliceResult(SliceRequest req) {
        if (req == null) {
            return Optional.empty();
        }
        accessedSliceRequests.add(req);
        if (req.scope() != null) {
            recordAccessedScope(req.scope());
        }
        AnalysisReport.SliceResultEntry entry = frozenSliceResults.get(req);
        if (entry == null) {
            missingSliceObserved = true;
            return Optional.empty();
        }
        if (entry.assessment() != ComponentAssessment.COMPLETE) {
            incompleteSliceObserved = true;
            dependencyDiagnosticIds.addAll(entry.diagnosticIds());
        }
        return Optional.of(entry);
    }

    /**
     * Records that the checker inspected {@code scopeId} for scoped obligation completeness attribution.
     */
    public void recordAccessedScope(ScopeId scopeId) {
        if (scopeId == null) {
            return;
        }
        if (scopeId.kind() == ScopeKind.RUN) {
            runWideScopeAccessed = true;
        } else {
            accessedScopes.add(scopeId);
        }
    }

    /**
     * Records scope attribution from a replayed {@link FinalizedOpFact}.
     */
    public void recordScopeFromFact(FinalizedOpFact fact) {
        if (fact == null) {
            return;
        }
        if (fact.scopeId() != null) {
            recordAccessedScope(fact.scopeId());
            return;
        }
        if (fact.context() != null) {
            ContextId ctxId = ResolvedCallSiteIndex.toContextId(fact.context());
            if (ctxId != null) {
                recordAccessedScope(ScopeId.context(ctxId));
                return;
            }
        }
        if (fact.function() != null) {
            FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fact.function());
            if (fnId != null) {
                recordAccessedScope(ScopeId.function(fnId));
            }
        }
    }

    /**
     * Emits a canonical observation or indeterminate record into this checker's isolated buffer.
     */
    public void emitObservation(AnalysisReport.Observation observation) {
        Objects.requireNonNull(observation, "observation");
        emittedObservations.add(observation);
        if (observation.contextId() != null) {
            recordAccessedScope(ScopeId.context(observation.contextId()));
        } else if (observation.locationId() instanceof FunctionId fnId) {
            recordAccessedScope(ScopeId.function(fnId));
        }
    }

    /**
     * Emits a diagnostic into this checker's isolated buffer.
     */
    public void emitDiagnostic(AnalysisReport.Diagnostic diagnostic) {
        Objects.requireNonNull(diagnostic, "diagnostic");
        emittedDiagnostics.add(diagnostic);
        if (diagnostic.scopeId() != null) {
            recordAccessedScope(diagnostic.scopeId());
        }
    }

    /**
     * Creates and emits a diagnostic using canonical {@code DIAG-} ID hashing.
     */
    public AnalysisReport.Diagnostic emitDiagnostic(
            DiagnosticCode code,
            DiagnosticSeverity severity,
            String message,
            ScopeId scopeId,
            LocationId locationId) {
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(severity, "severity");
        String effectiveMsg = (message == null || message.isBlank()) ? code.name() : message;
        ScopeId effectiveScope = scopeId != null ? scopeId : ScopeId.run();
        String diagId = StatusEnums.computeDiagnosticId(code, effectiveScope, locationId, effectiveMsg);
        AnalysisReport.Diagnostic diag = new AnalysisReport.Diagnostic(
                diagId, code, severity, effectiveMsg, effectiveScope, locationId);
        emitDiagnostic(diag);
        return diag;
    }

    /**
     * Builds an {@link AnalysisReport.Observation} with deterministic {@code canonical_evidence_key}
     * and {@code observation_id} matching §3.2.
     */
    public AnalysisReport.Observation buildObservation(
            EvidenceKind evidenceKind,
            String cwe,
            String ruleTag,
            LocationId locationId,
            ContextId contextId,
            String canonicalTargetKey,
            String message,
            List<String> diagnosticIds) {
        Objects.requireNonNull(evidenceKind, "evidenceKind");
        Objects.requireNonNull(locationId, "locationId");
        Objects.requireNonNull(canonicalTargetKey, "canonicalTargetKey");
        String checkerId = descriptor != null ? descriptor.checkerId() : "unknown";
        String checkerVersion = descriptor != null ? descriptor.version() : "0.1";
        String cweOrRuleTag = (cwe != null && !cwe.isBlank()) ? cwe : ruleTag;
        if (cweOrRuleTag == null || cweOrRuleTag.isBlank()) {
            cweOrRuleTag = checkerId;
        }
        String canonicalKey = StatusEnums.computeCanonicalEvidenceKey(
                locationId, contextId, evidenceKind, cweOrRuleTag, canonicalTargetKey);
        String observationId = StatusEnums.computeObservationId(checkerId, checkerVersion, canonicalKey);
        List<String> safeDiagIds = diagnosticIds == null ? List.of() : diagnosticIds.stream().distinct().sorted().toList();
        return new AnalysisReport.Observation(
                observationId,
                evidenceKind,
                (cwe != null && !cwe.isBlank()) ? cwe : null,
                locationId,
                contextId,
                canonicalKey,
                (message == null || message.isBlank()) ? canonicalTargetKey : message,
                safeDiagIds);
    }

    /**
     * Sets an optional per-run scope note override for this checker result.
     */
    public void setCustomScopeNote(String customScopeNote) {
        this.customScopeNote = customScopeNote;
    }

    /**
     * Returns an unmodifiable snapshot of emitted observations.
     */
    public List<AnalysisReport.Observation> emittedObservations() {
        return List.copyOf(emittedObservations);
    }

    /**
     * Returns an unmodifiable snapshot of emitted diagnostics.
     */
    public List<AnalysisReport.Diagnostic> emittedDiagnostics() {
        return List.copyOf(emittedDiagnostics);
    }

    /**
     * Returns an immutable interim {@link CheckerExecutionResult} reflecting buffered emissions.
     */
    public CheckerExecutionResult toResult(CheckerDescriptor activeDescriptor) {
        CheckerDescriptor desc = activeDescriptor != null ? activeDescriptor : descriptor;
        Objects.requireNonNull(desc, "descriptor");
        boolean hasIndeterminate = emittedObservations.stream()
                .anyMatch(o -> o.evidenceKind() == EvidenceKind.INDETERMINATE);
        ComponentAssessment assessment = (hasIndeterminate
                || incompleteDependencyObserved
                || incompleteSliceObserved
                || missingSliceObserved)
                ? ComponentAssessment.INCOMPLETE
                : ComponentAssessment.COMPLETE;
        String note = customScopeNote != null ? customScopeNote : desc.scopeNote();
        return new CheckerExecutionResult(
                desc,
                assessment,
                emittedObservations,
                emittedDiagnostics,
                note,
                0L);
    }

    Set<ScopeId> accessedScopes() {
        return Collections.unmodifiableSet(accessedScopes);
    }

    Set<SliceRequest> accessedSliceRequests() {
        return Collections.unmodifiableSet(accessedSliceRequests);
    }

    Set<String> dependencyDiagnosticIds() {
        return Collections.unmodifiableSet(dependencyDiagnosticIds);
    }

    boolean isIncompleteDependencyObserved() {
        return incompleteDependencyObserved;
    }

    boolean isIncompleteSliceObserved() {
        return incompleteSliceObserved;
    }

    boolean isMissingSliceObserved() {
        return missingSliceObserved;
    }

    boolean isRunWideScopeAccessed() {
        return runWideScopeAccessed;
    }

    boolean opFactsStreamed() {
        return opFactsStreamed;
    }

    void markOpFactsStreamed() {
        this.opFactsStreamed = true;
    }

    String customScopeNote() {
        return customScopeNote;
    }

    void clearBufferedEmissions() {
        emittedObservations.clear();
        emittedDiagnostics.clear();
    }
}
