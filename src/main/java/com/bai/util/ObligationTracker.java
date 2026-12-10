package com.bai.util;

import com.bai.contract.AnalysisReport;
import com.bai.contract.ContractValidator;
import com.bai.contract.Identities;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.ScopeKind;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Tracks all 7 native soundness/completeness obligations ({@code SCOPE}, {@code SEMANTICS},
 * {@code DOMAIN}, {@code CONVERGENCE}, {@code MODELS}, {@code SOLVER}, {@code PROVENANCE})
 * per §3.3, starting at {@link ObligationStatus#SATISFIED} and degrading monotonically,
 * while tracking per-scope diagnostic attribution for checker completeness rollup (§8).
 */
public class ObligationTracker {

    private final EnumMap<NativeObligationId, ObligationStatus> runWideStatus =
            new EnumMap<>(NativeObligationId.class);
    private final EnumMap<NativeObligationId, Set<String>> runWideDiagnosticIds =
            new EnumMap<>(NativeObligationId.class);
    private final Map<Identities.ScopeId, EnumMap<NativeObligationId, ObligationStatus>> scopedStatus =
            new HashMap<>();
    private final Map<Identities.ScopeId, EnumMap<NativeObligationId, Set<String>>> scopedDiagnosticIds =
            new HashMap<>();
    private int unresolvedControlFlowCount;

    /**
     * Creates a tracker with all 7 native obligations initialized to {@link ObligationStatus#SATISFIED}.
     */
    public ObligationTracker() {
        for (NativeObligationId id : NativeObligationId.values()) {
            runWideStatus.put(id, ObligationStatus.SATISFIED);
            runWideDiagnosticIds.put(id, new LinkedHashSet<>());
        }
    }

    /**
     * Maps a {@link DiagnosticCode} to its governing {@link NativeObligationId} per §3.3, if any.
     */
    public static Optional<NativeObligationId> obligationFor(DiagnosticCode code) {
        if (code == null) {
            return Optional.empty();
        }
        return switch (code) {
            case UNRESOLVED_INDIRECT_BRANCH, UNRESOLVED_INDIRECT_CALL -> Optional.of(NativeObligationId.SCOPE);
            case UNSUPPORTED_PCODE_OP, UNQUALIFIED_CALLING_CONVENTION -> Optional.of(NativeObligationId.SEMANTICS);
            case UNCERTAIN_MEMORY_ALIAS, UNINITIALIZED_READ -> Optional.of(NativeObligationId.DOMAIN);
            case CONVERGENCE_BUDGET_EXCEEDED, CONVERGENCE_WIDENED -> Optional.of(NativeObligationId.CONVERGENCE);
            case UNMODELED_EXTERNAL_CALL -> Optional.of(NativeObligationId.MODELS);
            case SOLVER_DISABLED, SOLVER_NON_DECISIVE -> Optional.of(NativeObligationId.SOLVER);
            case PROVENANCE_BOUND_EXCEEDED -> Optional.of(NativeObligationId.PROVENANCE);
            default -> Optional.empty();
        };
    }

    /**
     * Maps an obligation-degrading {@link DiagnosticCode} to its target {@link ObligationStatus} per §3.3.
     */
    public static ObligationStatus targetStatusFor(DiagnosticCode code) {
        if (code == DiagnosticCode.SOLVER_DISABLED) {
            return ObligationStatus.NOT_EVALUATED;
        }
        return ObligationStatus.UNSATISFIED;
    }

    /**
     * Records a diagnostic produced by {@link DiagnosticCollector}, updating run-wide and
     * scoped obligations monotonically. Only diagnostic IDs actually retained by the collector
     * are linked to avoid dangling references in {@code AnalysisReport}.
     */
    public synchronized void recordDiagnostic(AnalysisReport.Diagnostic diagnostic, boolean retainedInCollector) {
        Objects.requireNonNull(diagnostic, "diagnostic");
        if (diagnostic.code() == DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH
                || diagnostic.code() == DiagnosticCode.UNRESOLVED_INDIRECT_CALL) {
            unresolvedControlFlowCount++;
        }
        Optional<NativeObligationId> maybeObligation = obligationFor(diagnostic.code());
        if (maybeObligation.isEmpty()) {
            return;
        }
        NativeObligationId obligation = maybeObligation.get();
        ObligationStatus targetStatus = targetStatusFor(diagnostic.code());
        String retainedId = retainedInCollector ? diagnostic.diagnosticId() : null;

        applyMonotonic(runWideStatus, runWideDiagnosticIds, obligation, targetStatus, retainedId);

        Identities.ScopeId scopeId = diagnostic.scopeId();
        if (scopeId != null && scopeId.kind() != ScopeKind.RUN) {
            recordInScope(scopeId, obligation, targetStatus, retainedId);
            if (scopeId.kind() == ScopeKind.CONTEXT && scopeId.contextId() != null) {
                Identities.ScopeId fnScope = Identities.ScopeId.function(scopeId.contextId().functionId());
                recordInScope(fnScope, obligation, targetStatus, retainedId);
            }
        }
    }

    /**
     * Convenience overload assuming {@code diagnostic} is retained in the collector.
     */
    public synchronized void recordDiagnostic(AnalysisReport.Diagnostic diagnostic) {
        recordDiagnostic(diagnostic, true);
    }

    /**
     * Monotonically degrades an obligation to {@code status} (optionally attaching {@code diagnosticId}).
     */
    public synchronized void degrade(
            NativeObligationId obligation, ObligationStatus status, String diagnosticId) {
        Objects.requireNonNull(obligation, "obligation");
        Objects.requireNonNull(status, "status");
        applyMonotonic(runWideStatus, runWideDiagnosticIds, obligation, status, diagnosticId);
    }

    /**
     * Monotonically downgrades {@code obligation} to {@link ObligationStatus#UNSATISFIED}.
     */
    public synchronized void markFailed(NativeObligationId obligation, String diagnosticId) {
        degrade(obligation, ObligationStatus.UNSATISFIED, diagnosticId);
    }

    /**
     * Monotonically downgrades {@code obligation} from {@link ObligationStatus#SATISFIED}
     * to {@link ObligationStatus#NOT_EVALUATED} (no-op if already {@link ObligationStatus#UNSATISFIED}).
     */
    public synchronized void markNotEvaluated(NativeObligationId obligation, String diagnosticId) {
        degrade(obligation, ObligationStatus.NOT_EVALUATED, diagnosticId);
    }

    /**
     * Marks all obligations that have not failed as {@link ObligationStatus#NOT_EVALUATED}
     * (used when the {@code ANALYZING} phase never started).
     */
    public synchronized void markAnalyzingNotStarted() {
        for (NativeObligationId id : NativeObligationId.values()) {
            applyMonotonic(runWideStatus, runWideDiagnosticIds, id, ObligationStatus.NOT_EVALUATED, null);
        }
    }

    /**
     * Records an unresolved indirect branch or call site toward {@code unresolved_control_flow_count}.
     */
    public synchronized void incrementUnresolvedControlFlowCount() {
        unresolvedControlFlowCount++;
    }

    /**
     * Returns the total recorded unresolved indirect control-flow event count.
     */
    public synchronized int getUnresolvedControlFlowCount() {
        return unresolvedControlFlowCount;
    }

    /**
     * Returns the current run-wide status for {@code obligation}.
     */
    public synchronized ObligationStatus getStatus(NativeObligationId obligation) {
        Objects.requireNonNull(obligation, "obligation");
        return runWideStatus.get(obligation);
    }

    /**
     * Returns the effective obligation status within {@code scopeId}, combining exact scope,
     * enclosing function scope (for context scopes), and run-wide triggers.
     */
    public synchronized ObligationStatus getStatusForScope(
            Identities.ScopeId scopeId, NativeObligationId obligation) {
        Objects.requireNonNull(obligation, "obligation");
        ObligationStatus worst = ObligationStatus.SATISFIED;
        if (obligation == NativeObligationId.SCOPE
                || obligation == NativeObligationId.CONVERGENCE
                || obligation == NativeObligationId.SOLVER) {
            worst = worseOf(worst, runWideStatus.get(obligation));
        }
        if (scopeId != null) {
            worst = worseOf(worst, statusInExactScope(scopeId, obligation));
            if (scopeId.kind() == ScopeKind.CONTEXT && scopeId.contextId() != null) {
                worst = worseOf(worst, statusInExactScope(
                        Identities.ScopeId.function(scopeId.contextId().functionId()), obligation));
            }
        }
        return worst;
    }

    /**
     * Returns {@code true} if any obligation in {@code requiredObligations} is {@code UNSATISFIED}
     * or {@code NOT_EVALUATED} across {@code scopes} (plus run-wide {@code SCOPE}/{@code CONVERGENCE}).
     */
    public synchronized boolean hasUnmetObligationInScopes(
            Collection<Identities.ScopeId> scopes, Set<NativeObligationId> requiredObligations) {
        if (requiredObligations == null || requiredObligations.isEmpty()) {
            return false;
        }
        for (NativeObligationId ob : requiredObligations) {
            if (ob == NativeObligationId.SCOPE || ob == NativeObligationId.CONVERGENCE) {
                if (runWideStatus.get(ob) != ObligationStatus.SATISFIED) {
                    return true;
                }
            }
            if (scopes == null || scopes.isEmpty()) {
                if (runWideStatus.get(ob) != ObligationStatus.SATISFIED) {
                    return true;
                }
            } else {
                for (Identities.ScopeId scope : scopes) {
                    if (getStatusForScope(scope, ob) != ObligationStatus.SATISFIED) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Returns sorted distinct diagnostic IDs degrading any of {@code requiredObligations}
     * within {@code scopes} (including run-wide {@code SCOPE}/{@code CONVERGENCE} triggers).
     */
    public synchronized List<String> getDiagnosticIdsForScopes(
            Collection<Identities.ScopeId> scopes, Set<NativeObligationId> requiredObligations) {
        if (requiredObligations == null || requiredObligations.isEmpty()) {
            return List.of();
        }
        Set<String> result = new LinkedHashSet<>();
        for (NativeObligationId ob : requiredObligations) {
            if (scopes == null || scopes.isEmpty()
                    || ob == NativeObligationId.SCOPE
                    || ob == NativeObligationId.CONVERGENCE) {
                result.addAll(runWideDiagnosticIds.get(ob));
            }
            if (scopes != null) {
                for (Identities.ScopeId scope : scopes) {
                    addScopeDiagnostics(scope, ob, result);
                    if (scope != null && scope.kind() == ScopeKind.CONTEXT && scope.contextId() != null) {
                        addScopeDiagnostics(
                                Identities.ScopeId.function(scope.contextId().functionId()), ob, result);
                    }
                }
            }
        }
        return result.stream().sorted().toList();
    }

    /**
     * Returns all 7 {@link AnalysisReport.NativeObligation} entries ordered by enum ordinal.
     */
    public synchronized List<AnalysisReport.NativeObligation> toNativeObligations() {
        List<AnalysisReport.NativeObligation> list = new ArrayList<>(NativeObligationId.values().length);
        for (NativeObligationId id : NativeObligationId.values()) {
            List<String> sortedIds = runWideDiagnosticIds.get(id).stream().sorted().toList();
            list.add(new AnalysisReport.NativeObligation(id, runWideStatus.get(id), sortedIds));
        }
        return Collections.unmodifiableList(list);
    }

    /**
     * Derives {@code native.assessment} from the 7 obligations using {@link ContractValidator}.
     */
    public synchronized OverallAssessment computeNativeAssessment() {
        return ContractValidator.computeNativeAssessment(toNativeObligations());
    }

    private void recordInScope(
            Identities.ScopeId scopeId,
            NativeObligationId obligation,
            ObligationStatus targetStatus,
            String retainedId) {
        EnumMap<NativeObligationId, ObligationStatus> statusMap = scopedStatus.computeIfAbsent(
                scopeId, k -> new EnumMap<>(NativeObligationId.class));
        EnumMap<NativeObligationId, Set<String>> diagMap = scopedDiagnosticIds.computeIfAbsent(
                scopeId, k -> new EnumMap<>(NativeObligationId.class));
        applyMonotonic(statusMap, diagMap, obligation, targetStatus, retainedId);
    }

    private ObligationStatus statusInExactScope(Identities.ScopeId scopeId, NativeObligationId obligation) {
        EnumMap<NativeObligationId, ObligationStatus> statusMap = scopedStatus.get(scopeId);
        if (statusMap == null) {
            return ObligationStatus.SATISFIED;
        }
        return statusMap.getOrDefault(obligation, ObligationStatus.SATISFIED);
    }

    private void addScopeDiagnostics(
            Identities.ScopeId scopeId, NativeObligationId obligation, Set<String> out) {
        if (scopeId == null) {
            return;
        }
        EnumMap<NativeObligationId, Set<String>> diagMap = scopedDiagnosticIds.get(scopeId);
        if (diagMap != null) {
            Set<String> ids = diagMap.get(obligation);
            if (ids != null) {
                out.addAll(ids);
            }
        }
    }

    private static void applyMonotonic(
            EnumMap<NativeObligationId, ObligationStatus> statusMap,
            EnumMap<NativeObligationId, Set<String>> diagMap,
            NativeObligationId obligation,
            ObligationStatus targetStatus,
            String diagnosticId) {
        ObligationStatus current = statusMap.getOrDefault(obligation, ObligationStatus.SATISFIED);
        statusMap.put(obligation, worseOf(current, targetStatus));
        if (diagnosticId != null && !diagnosticId.isBlank()) {
            diagMap.computeIfAbsent(obligation, k -> new LinkedHashSet<>()).add(diagnosticId);
        }
    }

    private static ObligationStatus worseOf(ObligationStatus a, ObligationStatus b) {
        return rank(b) > rank(a) ? b : a;
    }

    private static int rank(ObligationStatus status) {
        return switch (status) {
            case SATISFIED -> 0;
            case NOT_EVALUATED -> 1;
            case UNSATISFIED -> 2;
        };
    }

    /**
     * Convenience helper returning an unmodifiable set of obligations from varargs.
     */
    public static Set<NativeObligationId> obligationSet(NativeObligationId... ids) {
        if (ids == null || ids.length == 0) {
            return Collections.emptySet();
        }
        EnumSet<NativeObligationId> set = EnumSet.noneOf(NativeObligationId.class);
        Collections.addAll(set, ids);
        return Collections.unmodifiableSet(set);
    }
}
