package com.bai.checkers;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.Identities.SliceSeedOrMember;
import com.bai.contract.SliceSeedSelector;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.dep.DependencyGraph;
import com.bai.dep.SliceService;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.solver.CFG;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.OpFactObserver;
import com.bai.solver.PurePcodeTransfer;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.util.ObligationTracker;
import com.bai.util.RunSession;
import ghidra.program.model.address.Address;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Orchestrates Phase 4 strict checker execution across {@code DEPENDENCIES} Step 1
 * (pre-materialization eligibility + exception-isolated {@code collectSliceRequests}) and
 * {@code CHECKING} (post-materialization capability gating, single-pass streaming
 * {@code PurePcodeTransfer} replay, scoped completeness attribution, exception isolation,
 * and canonical {@code observation_id} deduplication) (§3.3, §5, §8).
 */
public final class CheckerRunner {

    /**
     * Canonical scope summary recorded when a qualified slice-using checker completes Step 1 cleanly
     * with zero matched triggers.
     */
    public static final String ZERO_TRIGGER_SCOPE_SUMMARY = "0 slice triggers matched across analyzed scope";

    private static final Comparator<SliceRequest> SLICE_REQUEST_ORDER = Comparator
            .comparing((SliceRequest r) -> r.checkerId() == null ? "" : r.checkerId())
            .thenComparing(r -> seedCanonicalKey(r.seed()))
            .thenComparing(r -> r.scope() == null ? "" : r.scope().canonicalKey())
            .thenComparing(r -> r.direction() == null ? "" : r.direction().name())
            .thenComparing(r -> r.relations() == null ? "" : r.relations().name())
            .thenComparing(r -> r.requestId() == null ? "" : r.requestId());

    private final Map<String, Supplier<CheckerBase>> registry;

    /**
     * Creates a runner backed by {@link CheckerManager#STRICT_CHECKER_MAP}.
     */
    public CheckerRunner() {
        this(CheckerManager.STRICT_CHECKER_MAP);
    }

    /**
     * Creates a runner backed by a custom strict checker registry (for isolated testing).
     */
    public CheckerRunner(Map<String, Supplier<CheckerBase>> registry) {
        this.registry = Collections.unmodifiableMap(
                new LinkedHashMap<>(Objects.requireNonNull(registry, "registry")));
    }

    /**
     * Immutable output of {@code DEPENDENCIES} Step 1 ({@code collectSliceRequests}).
     */
    public static final class SliceCollectionResult {

        private final List<SliceRequest> sliceRequests;
        private final Map<String, List<FinalizedOpFact>> matchedTriggersByChecker;
        private final Map<String, Map<NativeOpId, List<SliceRequest>>> requestsByCheckerAndOp;
        private final Map<String, AnalysisReport.Diagnostic> preMaterializationFailures;
        private final Map<String, ComponentAssessment> preFailureAssessment;
        private final Set<CapabilityId> zeroTriggerCapabilities;
        private final Set<String> zeroTriggerCheckerIds;

        private SliceCollectionResult(
                List<SliceRequest> sliceRequests,
                Map<String, List<FinalizedOpFact>> matchedTriggersByChecker,
                Map<String, Map<NativeOpId, List<SliceRequest>>> requestsByCheckerAndOp,
                Map<String, AnalysisReport.Diagnostic> preMaterializationFailures,
                Map<String, ComponentAssessment> preFailureAssessment,
                Set<CapabilityId> zeroTriggerCapabilities,
                Set<String> zeroTriggerCheckerIds) {
            this.sliceRequests = sliceRequests;
            this.matchedTriggersByChecker = matchedTriggersByChecker;
            this.requestsByCheckerAndOp = requestsByCheckerAndOp;
            this.preMaterializationFailures = preMaterializationFailures;
            this.preFailureAssessment = preFailureAssessment;
            this.zeroTriggerCapabilities = zeroTriggerCapabilities;
            this.zeroTriggerCheckerIds = zeroTriggerCheckerIds;
        }

        public static SliceCollectionResult empty() {
            return new SliceCollectionResult(
                    List.of(), Map.of(), Map.of(), Map.of(), Map.of(), Set.of(), Set.of());
        }

        public List<SliceRequest> sliceRequests() {
            return sliceRequests;
        }

        public List<FinalizedOpFact> matchedTriggers(String checkerId) {
            return matchedTriggersByChecker.getOrDefault(checkerId, List.of());
        }

        public Map<NativeOpId, List<SliceRequest>> triggerRequestsFor(String checkerId) {
            return requestsByCheckerAndOp.getOrDefault(checkerId, Map.of());
        }

        public Set<CapabilityId> zeroTriggerCapabilities() {
            return zeroTriggerCapabilities;
        }

        public Set<String> zeroTriggerCheckerIds() {
            return zeroTriggerCheckerIds;
        }

        public Optional<ComponentAssessment> preFailureAssessment(String checkerId) {
            return Optional.ofNullable(preFailureAssessment.get(checkerId));
        }

        public Optional<AnalysisReport.Diagnostic> preFailureDiagnostic(String checkerId) {
            return Optional.ofNullable(preMaterializationFailures.get(checkerId));
        }
    }

    /**
     * Executes {@code DEPENDENCIES} Step 1: checks pre-materialization eligibility
     * ({@code supportedProfiles}, {@code ANALYZING} started, required capabilities statically qualified)
     * and invokes {@code collectSliceRequests} under per-checker exception isolation for eligible
     * slice-using checkers.
     */
    public SliceCollectionResult collectSliceRequests(
            RunSession runSession,
            FrozenNativeFacts nativeFacts,
            Collection<String> selectedCheckerIds,
            Set<CapabilityId> qualifiedCapabilities) {
        return collectSliceRequests(
                runSession,
                nativeFacts,
                selectedCheckerIds,
                qualifiedCapabilities,
                observer -> streamReplayAllContexts(nativeFacts, observer));
    }

    /**
     * Executes {@code DEPENDENCIES} Step 1 using the supplied streaming {@code replayDriver}
     * (e.g. {@code ScopeReplayCoordinator::replayAll}).
     */
    public SliceCollectionResult collectSliceRequests(
            RunSession runSession,
            FrozenNativeFacts nativeFacts,
            Collection<String> selectedCheckerIds,
            Set<CapabilityId> qualifiedCapabilities,
            Consumer<OpFactObserver> replayDriver) {
        Objects.requireNonNull(runSession, "runSession");
        Consumer<OpFactObserver> effectiveReplay = replayDriver != null
                ? replayDriver
                : observer -> streamReplayAllContexts(nativeFacts, observer);
        List<String> sortedIds = normalizeSelectedIds(selectedCheckerIds);
        Set<CapabilityId> qualifiedSet = qualifiedCapabilities == null
                ? Collections.emptySet()
                : EnumSet.copyOf(qualifiedCapabilities);
        String profileId = runSession.getProfileManifest().profileId();

        Map<String, CheckerBase> eligibleSliceCheckers = new LinkedHashMap<>();
        Map<String, CheckerDescriptor> descriptorsById = new LinkedHashMap<>();
        Map<String, List<FinalizedOpFact>> triggersByChecker = new LinkedHashMap<>();
        Map<String, Map<NativeOpId, List<SliceRequest>>> requestsByCheckerOp = new LinkedHashMap<>();
        Map<String, List<SliceRequest>> directRequestsByChecker = new LinkedHashMap<>();
        Map<String, AnalysisReport.Diagnostic> preFailureDiags = new LinkedHashMap<>();
        Map<String, ComponentAssessment> preFailureStatus = new LinkedHashMap<>();

        for (String checkerId : sortedIds) {
            Supplier<CheckerBase> supplier = registry.get(checkerId);
            if (supplier == null) {
                AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                        DiagnosticCode.CHECKER_PREREQUISITE_UNMET,
                        DiagnosticSeverity.WARNING,
                        "Checker '" + checkerId + "' is not registered in STRICT_CHECKER_MAP");
                preFailureDiags.put(checkerId, diag);
                preFailureStatus.put(checkerId, ComponentAssessment.NOT_EVALUATED);
                continue;
            }
            CheckerBase instance;
            CheckerDescriptor desc;
            try {
                instance = Objects.requireNonNull(supplier.get(), "Checker supplier returned null");
                desc = Objects.requireNonNull(instance.descriptor(), "Checker descriptor() returned null");
            } catch (Exception ex) {
                AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                        DiagnosticCode.CHECKER_EXCEPTION,
                        DiagnosticSeverity.ERROR,
                        "Checker '" + checkerId + "' threw during initialization: " + safeMessage(ex));
                preFailureDiags.put(checkerId, diag);
                preFailureStatus.put(checkerId, ComponentAssessment.ERROR);
                continue;
            }
            descriptorsById.put(checkerId, desc);

            String prereqReason = checkPreMaterializationEligibility(
                    desc, profileId, runSession.isAnalyzingStarted(), nativeFacts, qualifiedSet);
            if (prereqReason != null) {
                AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                        DiagnosticCode.CHECKER_PREREQUISITE_UNMET,
                        DiagnosticSeverity.INFO,
                        "Checker '" + checkerId + "' prerequisite unmet: " + prereqReason);
                preFailureDiags.put(checkerId, diag);
                preFailureStatus.put(checkerId, ComponentAssessment.NOT_EVALUATED);
                continue;
            }

            if (desc.usesSlices()) {
                eligibleSliceCheckers.put(checkerId, instance);
                triggersByChecker.put(checkerId, new ArrayList<>());
                requestsByCheckerOp.put(checkerId, new LinkedHashMap<>());
                directRequestsByChecker.put(checkerId, new ArrayList<>());
            }
        }

        if (!eligibleSliceCheckers.isEmpty()) {
            // Stream FinalizedOpFact replay pass strictly when at least one eligible slice-using checker exists
            if (nativeFacts != null && !nativeFacts.contexts().isEmpty()) {
                replayFactsForSliceCollection(
                        runSession,
                        nativeFacts,
                        eligibleSliceCheckers,
                        triggersByChecker,
                        requestsByCheckerOp,
                        preFailureDiags,
                        preFailureStatus,
                        effectiveReplay);
            }

            // Also run CheckerContext-level collectSliceRequests(CheckerContext) for surviving slice checkers
            for (String checkerId : new ArrayList<>(eligibleSliceCheckers.keySet())) {
                CheckerBase checker = eligibleSliceCheckers.get(checkerId);
                CheckerDescriptor desc = descriptorsById.get(checkerId);
                CheckerContext step1Ctx = new CheckerContext(desc, nativeFacts, runSession);
                try {
                    List<SliceRequest> ctxReqs = checker.collectSliceRequests(step1Ctx);
                    if (ctxReqs != null && !ctxReqs.isEmpty()) {
                        directRequestsByChecker.get(checkerId).addAll(ctxReqs);
                    }
                } catch (Exception ex) {
                    isolateStep1Failure(
                            checkerId,
                            ex,
                            runSession,
                            eligibleSliceCheckers,
                            triggersByChecker,
                            requestsByCheckerOp,
                            directRequestsByChecker,
                            preFailureDiags,
                            preFailureStatus);
                }
            }
        }

        List<SliceRequest> allRequests = new ArrayList<>();
        Set<CapabilityId> zeroTriggerCapabilities = EnumSet.noneOf(CapabilityId.class);
        Set<String> zeroTriggerCheckerIds = new LinkedHashSet<>();

        for (String checkerId : sortedIds) {
            if (!eligibleSliceCheckers.containsKey(checkerId)) {
                continue;
            }
            List<SliceRequest> checkerReqs = new ArrayList<>();
            Map<NativeOpId, List<SliceRequest>> byOp = requestsByCheckerOp.get(checkerId);
            if (byOp != null) {
                for (List<SliceRequest> opReqs : byOp.values()) {
                    checkerReqs.addAll(opReqs);
                }
            }
            List<SliceRequest> direct = directRequestsByChecker.get(checkerId);
            if (direct != null) {
                checkerReqs.addAll(direct);
            }
            if (checkerReqs.isEmpty()) {
                zeroTriggerCheckerIds.add(checkerId);
                CheckerDescriptor desc = descriptorsById.get(checkerId);
                if (desc != null) {
                    zeroTriggerCapabilities.addAll(desc.requiredCapabilities());
                }
            } else {
                allRequests.addAll(checkerReqs);
            }
        }

        allRequests.sort(SLICE_REQUEST_ORDER);

        Map<String, List<FinalizedOpFact>> frozenTriggers = new LinkedHashMap<>();
        for (Map.Entry<String, List<FinalizedOpFact>> e : triggersByChecker.entrySet()) {
            frozenTriggers.put(e.getKey(), List.copyOf(e.getValue()));
        }
        Map<String, Map<NativeOpId, List<SliceRequest>>> frozenRequestsByOp = new LinkedHashMap<>();
        for (Map.Entry<String, Map<NativeOpId, List<SliceRequest>>> e : requestsByCheckerOp.entrySet()) {
            Map<NativeOpId, List<SliceRequest>> inner = new LinkedHashMap<>();
            for (Map.Entry<NativeOpId, List<SliceRequest>> opEntry : e.getValue().entrySet()) {
                inner.put(opEntry.getKey(), List.copyOf(opEntry.getValue()));
            }
            frozenRequestsByOp.put(e.getKey(), Collections.unmodifiableMap(inner));
        }

        return new SliceCollectionResult(
                Collections.unmodifiableList(allRequests),
                Collections.unmodifiableMap(frozenTriggers),
                Collections.unmodifiableMap(frozenRequestsByOp),
                Collections.unmodifiableMap(preFailureDiags),
                Collections.unmodifiableMap(preFailureStatus),
                Collections.unmodifiableSet(zeroTriggerCapabilities),
                Collections.unmodifiableSet(zeroTriggerCheckerIds));
    }

    /**
     * Convenience helper updating {@link AnalysisReport.CapabilityStatus} entries so capabilities
     * required only by cleanly zero-trigger slice-using checkers report {@link ComponentAssessment#COMPLETE}
     * with {@link #ZERO_TRIGGER_SCOPE_SUMMARY} instead of {@link ComponentAssessment#NOT_EVALUATED}.
     */
    public static List<AnalysisReport.CapabilityStatus> applyZeroTriggerCapabilities(
            List<AnalysisReport.CapabilityStatus> rawCapabilities,
            SliceCollectionResult prep,
            Set<CapabilityId> cliRequiredCapabilities) {
        if (rawCapabilities == null) {
            return List.of();
        }
        Set<CapabilityId> zeroCaps = prep != null ? prep.zeroTriggerCapabilities() : Collections.emptySet();
        Set<CapabilityId> cliCaps = cliRequiredCapabilities == null
                ? Collections.emptySet()
                : cliRequiredCapabilities;
        List<AnalysisReport.CapabilityStatus> updated = new ArrayList<>(rawCapabilities.size());
        for (AnalysisReport.CapabilityStatus status : rawCapabilities) {
            if (status.qualified()
                    && status.assessment() == ComponentAssessment.NOT_EVALUATED
                    && zeroCaps.contains(status.id())
                    && !cliCaps.contains(status.id())) {
                updated.add(new AnalysisReport.CapabilityStatus(
                        status.id(),
                        true,
                        true,
                        ZERO_TRIGGER_SCOPE_SUMMARY,
                        ComponentAssessment.COMPLETE,
                        status.diagnosticIds()));
            } else {
                updated.add(status);
            }
        }
        return List.copyOf(updated);
    }

    /**
     * Executes {@code CHECKING} over {@code selectedCheckerIds}, gating against frozen capabilities,
     * running at most one O(1)-memory streaming {@code PurePcodeTransfer} pass for op-level checkers,
     * computing scoped completeness via instrumented {@link CheckerContext}s, isolating exceptions,
     * and returning canonically sorted {@link CheckerExecutionResult}s.
     */
    public List<CheckerExecutionResult> runCheckers(
            RunSession runSession,
            FrozenNativeFacts nativeFacts,
            SliceService sliceService,
            SliceCollectionResult slicePrep,
            Collection<String> selectedCheckerIds) {
        Objects.requireNonNull(runSession, "runSession");
        SliceCollectionResult prep = slicePrep != null ? slicePrep : SliceCollectionResult.empty();
        Map<SliceRequest, AnalysisReport.SliceResultEntry> frozenSliceResults = new LinkedHashMap<>();
        if (sliceService != null) {
            for (SliceRequest req : prep.sliceRequests()) {
                AnalysisReport.SliceResultEntry res = sliceService.slice(req);
                if (res != null) {
                    frozenSliceResults.put(req, res);
                }
            }
        }
        List<AnalysisReport.CapabilityStatus> rawCaps = sliceService != null
                ? sliceService.capabilityStatuses()
                : List.of();
        List<AnalysisReport.CapabilityStatus> effectiveCaps = applyZeroTriggerCapabilities(
                rawCaps, prep, Collections.emptySet());
        Function<ScopeId, Optional<DependencyGraph>> graphLookup = sliceService != null
                ? sliceService::dependencyGraph
                : ignored -> Optional.empty();
        return runCheckers(
                runSession,
                nativeFacts,
                effectiveCaps,
                graphLookup,
                frozenSliceResults,
                prep,
                selectedCheckerIds,
                observer -> streamReplayAllContexts(nativeFacts, observer));
    }

    /**
     * Executes {@code CHECKING} over pre-frozen {@code DEPENDENCIES} outputs ({@code frozenCapabilities},
     * {@code frozenGraphLookup}, {@code frozenSliceResults}) without triggering post-freeze slice or graph
     * construction, streaming op-level facts via {@code replayDriver} at most once (§5, §8).
     */
    public List<CheckerExecutionResult> runCheckers(
            RunSession runSession,
            FrozenNativeFacts nativeFacts,
            List<AnalysisReport.CapabilityStatus> frozenCapabilities,
            Function<ScopeId, Optional<DependencyGraph>> frozenGraphLookup,
            Map<SliceRequest, AnalysisReport.SliceResultEntry> frozenSliceResults,
            SliceCollectionResult slicePrep,
            Collection<String> selectedCheckerIds,
            Consumer<OpFactObserver> replayDriver) {
        Objects.requireNonNull(runSession, "runSession");
        SliceCollectionResult prep = slicePrep != null ? slicePrep : SliceCollectionResult.empty();
        List<String> sortedIds = normalizeSelectedIds(selectedCheckerIds);
        Consumer<OpFactObserver> effectiveReplay = replayDriver != null
                ? replayDriver
                : observer -> streamReplayAllContexts(nativeFacts, observer);

        List<AnalysisReport.CapabilityStatus> effectiveCaps = frozenCapabilities != null
                ? frozenCapabilities
                : List.of();
        Map<CapabilityId, AnalysisReport.CapabilityStatus> capById = new EnumMap<>(CapabilityId.class);
        for (AnalysisReport.CapabilityStatus cap : effectiveCaps) {
            capById.put(cap.id(), cap);
        }

        Map<SliceRequest, AnalysisReport.SliceResultEntry> safeSliceResults = frozenSliceResults != null
                ? frozenSliceResults
                : Collections.emptyMap();
        Function<ScopeId, Optional<DependencyGraph>> graphLookup = frozenGraphLookup != null
                ? frozenGraphLookup
                : ignored -> Optional.empty();

        String profileId = runSession.getProfileManifest().profileId();
        Map<String, CheckerExecutionResult> finishedResults = new LinkedHashMap<>();
        Map<String, CheckerBase> activeCheckers = new LinkedHashMap<>();
        Map<String, CheckerDescriptor> activeDescriptors = new LinkedHashMap<>();
        Map<String, CheckerContext> activeContexts = new LinkedHashMap<>();
        Map<String, Long> startNanos = new LinkedHashMap<>();
        List<String> streamingCheckerIds = new ArrayList<>();

        for (String checkerId : sortedIds) {
            long start = System.nanoTime();
            Optional<ComponentAssessment> preFailStatus = prep.preFailureAssessment(checkerId);
            if (preFailStatus.isPresent()) {
                CheckerDescriptor desc = resolveFailureDescriptor(checkerId);
                List<AnalysisReport.Diagnostic> diags = prep.preFailureDiagnostic(checkerId)
                        .map(List::of)
                        .orElse(List.of());
                finishedResults.put(checkerId, new CheckerExecutionResult(
                        desc,
                        preFailStatus.get(),
                        List.of(),
                        diags,
                        desc.scopeNote(),
                        elapsedMs(start)));
                continue;
            }

            Supplier<CheckerBase> supplier = registry.get(checkerId);
            if (supplier == null) {
                AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                        DiagnosticCode.CHECKER_PREREQUISITE_UNMET,
                        DiagnosticSeverity.WARNING,
                        "Checker '" + checkerId + "' is not registered in STRICT_CHECKER_MAP");
                CheckerDescriptor desc = fallbackDescriptor(checkerId);
                finishedResults.put(checkerId, new CheckerExecutionResult(
                        desc, ComponentAssessment.NOT_EVALUATED, List.of(), List.of(diag), null, elapsedMs(start)));
                continue;
            }

            CheckerBase checker;
            CheckerDescriptor desc;
            try {
                checker = Objects.requireNonNull(supplier.get(), "Checker supplier returned null");
                desc = Objects.requireNonNull(checker.descriptor(), "Checker descriptor() returned null");
            } catch (Exception ex) {
                AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                        DiagnosticCode.CHECKER_EXCEPTION,
                        DiagnosticSeverity.ERROR,
                        "Checker '" + checkerId + "' threw during initialization: " + safeMessage(ex));
                CheckerDescriptor descFallback = fallbackDescriptor(checkerId);
                finishedResults.put(checkerId, new CheckerExecutionResult(
                        descFallback, ComponentAssessment.ERROR, List.of(), List.of(diag), null, elapsedMs(start)));
                continue;
            }

            String preReason = checkPreMaterializationEligibility(
                    desc, profileId, runSession.isAnalyzingStarted(), nativeFacts, qualifiedCapsFrom(capById));
            if (preReason != null) {
                AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                        DiagnosticCode.CHECKER_PREREQUISITE_UNMET,
                        DiagnosticSeverity.INFO,
                        "Checker '" + checkerId + "' prerequisite unmet: " + preReason);
                finishedResults.put(checkerId, new CheckerExecutionResult(
                        desc, ComponentAssessment.NOT_EVALUATED, List.of(), List.of(diag), desc.scopeNote(),
                        elapsedMs(start)));
                continue;
            }

            String postReason = checkPostMaterializationGating(desc, capById);
            if (postReason != null) {
                AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                        DiagnosticCode.CHECKER_PREREQUISITE_UNMET,
                        DiagnosticSeverity.INFO,
                        "Checker '" + checkerId + "' post-materialization gate unmet: " + postReason);
                finishedResults.put(checkerId, new CheckerExecutionResult(
                        desc, ComponentAssessment.NOT_EVALUATED, List.of(), List.of(diag), desc.scopeNote(),
                        elapsedMs(start)));
                continue;
            }

            CheckerContext checkerCtx = new CheckerContext(
                    desc,
                    nativeFacts,
                    runSession,
                    graphLookup,
                    safeSliceResults,
                    prep.matchedTriggers(checkerId),
                    prep.triggerRequestsFor(checkerId));
            if (prep.zeroTriggerCheckerIds().contains(checkerId) && desc.scopeNote() == null) {
                checkerCtx.setCustomScopeNote(ZERO_TRIGGER_SCOPE_SUMMARY);
            }

            activeCheckers.put(checkerId, checker);
            activeDescriptors.put(checkerId, desc);
            activeContexts.put(checkerId, checkerCtx);
            startNanos.put(checkerId, start);
            if (checker.usesOpFactStream()) {
                streamingCheckerIds.add(checkerId);
            }
        }

        // Run at most one O(1)-memory read-only streaming PurePcodeTransfer pass for op-stream checkers
        if (!streamingCheckerIds.isEmpty() && nativeFacts != null && !nativeFacts.contexts().isEmpty()) {
            streamCheckingOpFacts(
                    runSession,
                    streamingCheckerIds,
                    activeCheckers,
                    activeDescriptors,
                    activeContexts,
                    startNanos,
                    finishedResults,
                    effectiveReplay);
        }

        // Run evaluate(CheckerContext) for all non-errored active checkers
        for (String checkerId : sortedIds) {
            if (finishedResults.containsKey(checkerId)) {
                continue;
            }
            CheckerBase checker = activeCheckers.get(checkerId);
            CheckerDescriptor desc = activeDescriptors.get(checkerId);
            CheckerContext checkerCtx = activeContexts.get(checkerId);
            long start = startNanos.get(checkerId);

            CheckerExecutionResult rawResult;
            try {
                if (checker.usesOpFactStream()) {
                    checkerCtx.markOpFactsStreamed();
                }
                rawResult = checker.evaluate(checkerCtx);
            } catch (Exception ex) {
                checkerCtx.clearBufferedEmissions();
                AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                        DiagnosticCode.CHECKER_EXCEPTION,
                        DiagnosticSeverity.ERROR,
                        "Checker '" + checkerId + "' threw during evaluate(): " + safeMessage(ex));
                finishedResults.put(checkerId, new CheckerExecutionResult(
                        desc, ComponentAssessment.ERROR, List.of(), List.of(diag), desc.scopeNote(),
                        elapsedMs(start)));
                continue;
            }

            CheckerExecutionResult finalized = finalizeCheckerResult(
                    desc,
                    checkerCtx,
                    rawResult,
                    runSession,
                    nativeFacts,
                    capById,
                    elapsedMs(start));
            finishedResults.put(checkerId, finalized);
        }

        List<CheckerExecutionResult> ordered = new ArrayList<>(sortedIds.size());
        for (String checkerId : sortedIds) {
            CheckerExecutionResult res = finishedResults.get(checkerId);
            if (res != null) {
                ordered.add(res);
            }
        }
        return Collections.unmodifiableList(ordered);
    }

    private void replayFactsForSliceCollection(
            RunSession runSession,
            FrozenNativeFacts nativeFacts,
            Map<String, CheckerBase> eligibleSliceCheckers,
            Map<String, List<FinalizedOpFact>> triggersByChecker,
            Map<String, Map<NativeOpId, List<SliceRequest>>> requestsByCheckerOp,
            Map<String, AnalysisReport.Diagnostic> preFailureDiags,
            Map<String, ComponentAssessment> preFailureStatus,
            Consumer<OpFactObserver> replayDriver) {
        List<String> activeIds = new ArrayList<>(eligibleSliceCheckers.keySet());
        OpFactObserver observer = fact -> {
            for (String checkerId : new ArrayList<>(activeIds)) {
                CheckerBase checker = eligibleSliceCheckers.get(checkerId);
                if (checker == null) {
                    continue;
                }
                try {
                    List<SliceRequest> reqs = checker.collectSliceRequests(fact, nativeFacts.readOnlyRunContext());
                    if (reqs != null && !reqs.isEmpty()) {
                        triggersByChecker.get(checkerId).add(fact);
                        if (fact.opId() != null) {
                            requestsByCheckerOp.get(checkerId)
                                    .computeIfAbsent(fact.opId(), ignored -> new ArrayList<>())
                                    .addAll(reqs);
                        }
                    }
                } catch (Exception ex) {
                    activeIds.remove(checkerId);
                    isolateStep1Failure(
                            checkerId,
                            ex,
                            runSession,
                            eligibleSliceCheckers,
                            triggersByChecker,
                            requestsByCheckerOp,
                            null,
                            preFailureDiags,
                            preFailureStatus);
                }
            }
        };
        replayDriver.accept(observer);
    }

    private static void streamCheckingOpFacts(
            RunSession runSession,
            List<String> streamingCheckerIds,
            Map<String, CheckerBase> activeCheckers,
            Map<String, CheckerDescriptor> activeDescriptors,
            Map<String, CheckerContext> activeContexts,
            Map<String, Long> startNanos,
            Map<String, CheckerExecutionResult> finishedResults,
            Consumer<OpFactObserver> replayDriver) {
        List<String> liveIds = new ArrayList<>(streamingCheckerIds);
        OpFactObserver observer = fact -> {
            for (String checkerId : new ArrayList<>(liveIds)) {
                CheckerBase checker = activeCheckers.get(checkerId);
                CheckerContext ctx = activeContexts.get(checkerId);
                CheckerDescriptor desc = activeDescriptors.get(checkerId);
                if (checker == null || ctx == null) {
                    continue;
                }
                try {
                    ctx.recordScopeFromFact(fact);
                    checker.onOpFact(fact, ctx);
                } catch (Exception ex) {
                    liveIds.remove(checkerId);
                    ctx.clearBufferedEmissions();
                    AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                            DiagnosticCode.CHECKER_EXCEPTION,
                            DiagnosticSeverity.ERROR,
                            "Checker '" + checkerId + "' threw during onOpFact(): " + safeMessage(ex));
                    long duration = elapsedMs(startNanos.get(checkerId));
                    finishedResults.put(checkerId, new CheckerExecutionResult(
                            desc, ComponentAssessment.ERROR, List.of(), List.of(diag), desc.scopeNote(), duration));
                }
            }
        };
        replayDriver.accept(observer);
    }

    static void streamReplayAllContexts(FrozenNativeFacts nativeFacts, OpFactObserver observer) {
        if (nativeFacts == null || nativeFacts.contexts().isEmpty() || nativeFacts.readOnlyRunContext() == null) {
            return;
        }
        FrozenPcodeView pcodeView = nativeFacts.pcodeView();
        for (Context ctx : nativeFacts.contexts()) {
            if (ctx == null || ctx.getAbsEnvIn() == null || ctx.getAbsEnvIn().isEmpty()) {
                continue;
            }
            PurePcodeTransfer transfer = PurePcodeTransfer.forReplay(
                    ctx,
                    nativeFacts.readOnlyRunContext(),
                    pcodeView,
                    nativeFacts.resolvedCallSiteIndex(),
                    observer);
            ghidra.program.model.listing.Function fn = ctx.getFunction();
            CFG cfg = fn != null ? nativeFacts.cfg(fn) : null;
            Set<Address> replayedAddrs = new HashSet<>();
            List<Address> sortedAddrs = new ArrayList<>(ctx.getAbsEnvIn().keySet());
            sortedAddrs.sort(Comparator.nullsLast(Comparator.naturalOrder()));
            for (Address addr : sortedAddrs) {
                AbsEnv inEnv = addr != null ? ctx.getAbsEnvIn().get(addr) : null;
                if (addr == null || inEnv == null) {
                    continue;
                }
                Address cur = addr;
                AbsEnv curInEnv = new AbsEnv(inEnv);
                while (cur != null && replayedAddrs.add(cur)) {
                    AbsEnv outEnv = transfer.executeInstruction(cur, new AbsEnv(curInEnv)).outEnv();
                    Address next = cfg != null ? ctx.nextNonRetainedSuccessor(cfg, cur, pcodeView) : null;
                    if (next == null) {
                        break;
                    }
                    cur = next;
                    curInEnv = outEnv;
                }
            }
        }
    }

    private CheckerExecutionResult finalizeCheckerResult(
            CheckerDescriptor desc,
            CheckerContext checkerCtx,
            CheckerExecutionResult rawResult,
            RunSession runSession,
            FrozenNativeFacts nativeFacts,
            Map<CapabilityId, AnalysisReport.CapabilityStatus> capById,
            long durationMs) {
        List<AnalysisReport.Observation> mergedObs = new ArrayList<>(checkerCtx.emittedObservations());
        List<AnalysisReport.Diagnostic> mergedDiags = new ArrayList<>(checkerCtx.emittedDiagnostics());
        if (rawResult != null) {
            for (AnalysisReport.Observation obs : rawResult.observations()) {
                if (!mergedObs.contains(obs)) {
                    mergedObs.add(obs);
                }
            }
            for (AnalysisReport.Diagnostic diag : rawResult.diagnostics()) {
                if (!mergedDiags.contains(diag)) {
                    mergedDiags.add(diag);
                }
            }
        }

        // Register checker-emitted diagnostics in RunSession's collector so AnalysisReport never has dangling IDs
        Map<String, AnalysisReport.Diagnostic> knownDiagsById = new LinkedHashMap<>();
        for (AnalysisReport.Diagnostic existing : runSession.getDiagnosticCollector().getDiagnostics()) {
            knownDiagsById.put(existing.diagnosticId(), existing);
        }
        List<AnalysisReport.Diagnostic> persistedDiags = new ArrayList<>();
        for (AnalysisReport.Diagnostic diag : mergedDiags) {
            AnalysisReport.Diagnostic registered = runSession.getDiagnosticCollector().emit(
                    diag.code(),
                    diag.severity(),
                    diag.message(),
                    diag.scopeId(),
                    diag.locationId());
            knownDiagsById.put(registered.diagnosticId(), registered);
            persistedDiags.add(registered);
        }

        boolean incomplete = false;
        for (AnalysisReport.Observation obs : mergedObs) {
            if (obs.evidenceKind() == com.bai.contract.StatusEnums.EvidenceKind.INDETERMINATE) {
                incomplete = true;
            }
            for (String diagId : obs.diagnosticIds()) {
                AnalysisReport.Diagnostic resolved = knownDiagsById.get(diagId);
                if (resolved != null) {
                    persistedDiags.add(resolved);
                }
            }
        }

        if (checkerCtx.isIncompleteDependencyObserved()
                || checkerCtx.isIncompleteSliceObserved()
                || checkerCtx.isMissingSliceObserved()) {
            incomplete = true;
        }

        // Check incomplete required capabilities (NOT_EVALUATED/ERROR already gated out above)
        for (CapabilityId capId : desc.requiredCapabilities()) {
            AnalysisReport.CapabilityStatus status = capById.get(capId);
            if (status != null && status.assessment() != ComponentAssessment.COMPLETE) {
                incomplete = true;
                for (String diagId : status.diagnosticIds()) {
                    AnalysisReport.Diagnostic resolved = knownDiagsById.get(diagId);
                    if (resolved != null) {
                        persistedDiags.add(resolved);
                    }
                }
            }
        }

        for (String depDiagId : checkerCtx.dependencyDiagnosticIds()) {
            AnalysisReport.Diagnostic resolved = knownDiagsById.get(depDiagId);
            if (resolved != null) {
                persistedDiags.add(resolved);
            }
        }

        // Compute scoped native obligation completeness across CheckerContext's recorded scopes
        Collection<ScopeId> scopesToCheck = resolveEffectiveCheckedScopes(checkerCtx, nativeFacts);
        ObligationTracker tracker = runSession.getObligationTracker();
        if (tracker.hasUnmetObligationInScopes(scopesToCheck, desc.requiredObligations())) {
            incomplete = true;
            List<String> unmetDiagIds = tracker.getDiagnosticIdsForScopes(
                    scopesToCheck, desc.requiredObligations());
            for (String diagId : unmetDiagIds) {
                AnalysisReport.Diagnostic resolved = knownDiagsById.get(diagId);
                if (resolved != null) {
                    persistedDiags.add(resolved);
                }
            }
        }

        ComponentAssessment finalAssessment = incomplete
                ? ComponentAssessment.INCOMPLETE
                : ComponentAssessment.COMPLETE;
        String scopeNote = checkerCtx.customScopeNote() != null
                ? checkerCtx.customScopeNote()
                : (rawResult != null && rawResult.scopeNote() != null ? rawResult.scopeNote() : desc.scopeNote());

        return new CheckerExecutionResult(
                desc,
                finalAssessment,
                mergedObs,
                persistedDiags,
                scopeNote,
                durationMs);
    }

    private static Collection<ScopeId> resolveEffectiveCheckedScopes(
            CheckerContext checkerCtx, FrozenNativeFacts nativeFacts) {
        if (!checkerCtx.isRunWideScopeAccessed() && !checkerCtx.accessedScopes().isEmpty()) {
            return checkerCtx.accessedScopes();
        }
        if (nativeFacts == null || nativeFacts.contexts().isEmpty()) {
            return Collections.emptyList();
        }
        List<ScopeId> allScopes = new ArrayList<>();
        for (Context ctx : nativeFacts.contexts()) {
            ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
            if (ctxId != null) {
                allScopes.add(ScopeId.context(ctxId));
            }
        }
        return Collections.unmodifiableList(allScopes);
    }

    private static String checkPreMaterializationEligibility(
            CheckerDescriptor desc,
            String profileId,
            boolean analyzingStarted,
            FrozenNativeFacts nativeFacts,
            Set<CapabilityId> qualifiedCapabilities) {
        if (!desc.supportedProfiles().contains(profileId)) {
            return "profile '" + profileId + "' not in supportedProfiles " + desc.supportedProfiles();
        }
        if (!analyzingStarted || nativeFacts == null) {
            return "ANALYZING phase did not start";
        }
        for (CapabilityId cap : desc.requiredCapabilities()) {
            if (!qualifiedCapabilities.contains(cap)) {
                return "required capability " + cap + " is not statically qualified";
            }
        }
        return null;
    }

    private static String checkPostMaterializationGating(
            CheckerDescriptor desc,
            Map<CapabilityId, AnalysisReport.CapabilityStatus> capById) {
        for (CapabilityId reqCap : desc.requiredCapabilities()) {
            AnalysisReport.CapabilityStatus status = capById.get(reqCap);
            if (status == null) {
                return "required capability " + reqCap + " missing from dependencies";
            }
            if (!status.qualified()) {
                return "required capability " + reqCap + " is not qualified";
            }
            if (status.assessment() == ComponentAssessment.NOT_EVALUATED
                    || status.assessment() == ComponentAssessment.ERROR) {
                return "required capability " + reqCap + " finished " + status.assessment();
            }
        }
        return null;
    }

    private static Set<CapabilityId> qualifiedCapsFrom(
            Map<CapabilityId, AnalysisReport.CapabilityStatus> capById) {
        Set<CapabilityId> qualified = EnumSet.noneOf(CapabilityId.class);
        for (AnalysisReport.CapabilityStatus status : capById.values()) {
            if (status.qualified()) {
                qualified.add(status.id());
            }
        }
        return qualified;
    }

    private void isolateStep1Failure(
            String checkerId,
            Exception ex,
            RunSession runSession,
            Map<String, CheckerBase> eligibleSliceCheckers,
            Map<String, List<FinalizedOpFact>> triggersByChecker,
            Map<String, Map<NativeOpId, List<SliceRequest>>> requestsByCheckerOp,
            Map<String, List<SliceRequest>> directRequestsByChecker,
            Map<String, AnalysisReport.Diagnostic> preFailureDiags,
            Map<String, ComponentAssessment> preFailureStatus) {
        eligibleSliceCheckers.remove(checkerId);
        triggersByChecker.remove(checkerId);
        requestsByCheckerOp.remove(checkerId);
        if (directRequestsByChecker != null) {
            directRequestsByChecker.remove(checkerId);
        }
        AnalysisReport.Diagnostic diag = runSession.getDiagnosticCollector().emit(
                DiagnosticCode.CHECKER_EXCEPTION,
                DiagnosticSeverity.ERROR,
                "Checker '" + checkerId + "' threw during collectSliceRequests(): " + safeMessage(ex));
        preFailureDiags.put(checkerId, diag);
        preFailureStatus.put(checkerId, ComponentAssessment.ERROR);
    }

    private CheckerDescriptor resolveFailureDescriptor(String checkerId) {
        Supplier<CheckerBase> supplier = registry.get(checkerId);
        if (supplier != null) {
            try {
                CheckerBase instance = supplier.get();
                if (instance != null && instance.descriptor() != null) {
                    return instance.descriptor();
                }
            } catch (Exception ignored) {
                // Fall back to minimal descriptor when supplier/descriptor itself failed
            }
        }
        return fallbackDescriptor(checkerId);
    }

    private static CheckerDescriptor fallbackDescriptor(String checkerId) {
        return new CheckerDescriptor(
                checkerId,
                "0.1",
                "",
                CheckerDescriptor.ALL_PROFILES,
                Set.of(),
                false,
                null);
    }

    private static List<String> normalizeSelectedIds(Collection<String> selectedCheckerIds) {
        if (selectedCheckerIds == null || selectedCheckerIds.isEmpty()) {
            return List.of();
        }
        return selectedCheckerIds.stream()
                .filter(Objects::nonNull)
                .distinct()
                .sorted()
                .toList();
    }

    private static String seedCanonicalKey(SliceSeedOrMember seed) {
        if (seed == null) {
            return "";
        }
        if (seed instanceof com.bai.contract.Identities.LocationId loc) {
            return loc.canonicalKey();
        }
        if (seed instanceof SliceSeedSelector.NativeOpSeed nat) {
            return "NATIVE_OP_SEED:" + nat.space() + ":" + nat.instrOffsetHex() + ":" + nat.opOrdinal();
        }
        if (seed instanceof SliceSeedSelector.DecompilerOpSeed decOp) {
            return "DECOMPILER_OP_SEED:" + decOp.functionId().canonicalKey()
                    + ":" + decOp.seqTargetHex() + ":" + decOp.seqTime() + ":" + decOp.seqUniq();
        }
        if (seed instanceof SliceSeedSelector.DecompilerVarnodeSeed decVn) {
            return "DECOMPILER_VARNODE_SEED:" + decVn.functionId().canonicalKey()
                    + ":" + decVn.space() + ":" + decVn.offsetHex()
                    + ":" + decVn.size() + ":" + decVn.uniqueId();
        }
        return seed.toString();
    }

    private static long elapsedMs(long startNanos) {
        return Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
    }

    private static String safeMessage(Exception ex) {
        String msg = ex.getMessage();
        return (msg == null || msg.isBlank()) ? ex.getClass().getSimpleName() : ex.getClass().getSimpleName() + ": " + msg;
    }
}
