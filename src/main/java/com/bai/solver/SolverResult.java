package com.bai.solver;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.LocationId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.env.ALoc;
import com.bai.env.Interval;
import com.bai.util.DiagnosticCollector;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable outcome of a {@link ConstraintSolver} branch query, carrying the 7-state
 * {@link SolverOutcome}, refined {@link ALoc} {@link Interval} bounds, cache status,
 * disabled marker, and scope-free {@link DiagnosticTemplate}s for per-context re-stamping (§6.4).
 */
public final class SolverResult {

    /**
     * Seven-state outcome of a branch constraint solver query.
     */
    public enum SolverOutcome {
        SAT_PRUNED,
        SAT_NO_REFINEMENT,
        UNSAT,
        UNSUPPORTED,
        UNKNOWN,
        TIMEOUT,
        ERROR;

        /**
         * Returns {@code true} when the solver proved satisfiability or unsatisfiability soundly.
         */
        public boolean isDecisive() {
            return this == SAT_PRUNED || this == SAT_NO_REFINEMENT || this == UNSAT;
        }

        /**
         * Returns {@code true} when the queried branch condition is satisfiable.
         */
        public boolean isSatisfiable() {
            return this == SAT_PRUNED || this == SAT_NO_REFINEMENT;
        }

        /**
         * Returns {@code true} for deterministic outcomes eligible for the bounded per-run LRU cache.
         */
        public boolean isDeterministicCacheable() {
            return this == SAT_PRUNED || this == SAT_NO_REFINEMENT || this == UNSAT || this == UNSUPPORTED;
        }
    }

    /**
     * Scope-free diagnostic template attached to a {@link SolverResult} so cached deterministic
     * outcomes can be re-stamped with the querying {@link ContextId} and branch location.
     */
    public record DiagnosticTemplate(
            DiagnosticCode code,
            DiagnosticSeverity severity,
            String message,
            String detail) {

        public DiagnosticTemplate {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(severity, "severity");
        }

        /**
         * Formats the combined message and optional detail suffix deterministically.
         */
        public String formattedMessage() {
            boolean hasMessage = message != null && !message.isBlank();
            boolean hasDetail = detail != null && !detail.isBlank();
            if (hasMessage && hasDetail) {
                return message + ": " + detail;
            }
            if (hasMessage) {
                return message;
            }
            if (hasDetail) {
                return detail;
            }
            return code.name();
        }

        /**
         * Emits this template into {@code collector} stamped with {@code scope} and {@code location}.
         */
        public AnalysisReport.Diagnostic emit(
                DiagnosticCollector collector, ScopeId scope, LocationId location) {
            Objects.requireNonNull(collector, "collector");
            ScopeId effectiveScope = scope != null ? scope : ScopeId.run();
            return collector.emit(code, severity, formattedMessage(), effectiveScope, location);
        }
    }

    private final SolverOutcome outcome;
    private final Map<ALoc, Interval> bounds;
    private final boolean fromCache;
    private final boolean disabled;
    private final List<DiagnosticTemplate> diagnosticTemplates;

    /**
     * Creates an enabled {@link SolverResult} with immutable bounds and diagnostic templates.
     */
    public SolverResult(
            SolverOutcome outcome,
            Map<ALoc, Interval> bounds,
            boolean fromCache,
            List<DiagnosticTemplate> diagnosticTemplates) {
        this(outcome, bounds, fromCache, false, diagnosticTemplates);
    }

    private SolverResult(
            SolverOutcome outcome,
            Map<ALoc, Interval> bounds,
            boolean fromCache,
            boolean disabled,
            List<DiagnosticTemplate> diagnosticTemplates) {
        this.outcome = Objects.requireNonNull(outcome, "outcome");
        Map<ALoc, Interval> copy = bounds == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(bounds));
        this.bounds = copy;
        this.fromCache = fromCache;
        this.disabled = disabled;
        this.diagnosticTemplates = diagnosticTemplates == null
                ? List.of()
                : List.copyOf(diagnosticTemplates);
    }

    /**
     * Returns a {@link SolverResult} representing a Z3-disabled solver query.
     */
    public static SolverResult disabled() {
        return new SolverResult(SolverOutcome.UNKNOWN, Collections.emptyMap(), false, true, List.of());
    }

    /**
     * Creates a decisive or non-decisive result with no diagnostics and {@code fromCache = false}.
     */
    public static SolverResult of(SolverOutcome outcome, Map<ALoc, Interval> bounds) {
        return new SolverResult(outcome, bounds, false, false, List.of());
    }

    /**
     * Creates a result with diagnostic templates and {@code fromCache = false}.
     */
    public static SolverResult of(
            SolverOutcome outcome,
            Map<ALoc, Interval> bounds,
            List<DiagnosticTemplate> diagnosticTemplates) {
        return new SolverResult(outcome, bounds, false, false, diagnosticTemplates);
    }

    /**
     * Returns a copy of this result marked as served from the bounded per-run cache.
     */
    public SolverResult asCacheHit() {
        if (fromCache) {
            return this;
        }
        return new SolverResult(outcome, bounds, true, disabled, diagnosticTemplates);
    }

    /**
     * Returns the 7-state solver outcome.
     */
    public SolverOutcome getOutcome() {
        return outcome;
    }

    /**
     * Returns an unmodifiable map of refined {@link ALoc} interval bounds.
     */
    public Map<ALoc, Interval> getBounds() {
        return bounds;
    }

    /**
     * Returns {@code true} if this result was served from the bounded per-run LRU cache.
     */
    public boolean isFromCache() {
        return fromCache;
    }

    /**
     * Returns {@code true} if Z3 solving is disabled by configuration.
     */
    public boolean isDisabled() {
        return disabled;
    }

    /**
     * Returns {@code true} if Z3 is enabled and this query reached a decisive outcome.
     */
    public boolean isDecisive() {
        return !disabled && outcome.isDecisive();
    }

    /**
     * Returns the immutable list of scope-free diagnostic templates.
     */
    public List<DiagnosticTemplate> getDiagnosticTemplates() {
        return diagnosticTemplates;
    }

    /**
     * Stamps all diagnostic templates into {@code collector} under {@code scope} and {@code location}.
     */
    public List<AnalysisReport.Diagnostic> emitDiagnostics(
            DiagnosticCollector collector, ScopeId scope, LocationId location) {
        if (collector == null || diagnosticTemplates.isEmpty()) {
            return List.of();
        }
        List<AnalysisReport.Diagnostic> emitted = new ArrayList<>(diagnosticTemplates.size());
        for (DiagnosticTemplate template : diagnosticTemplates) {
            emitted.add(template.emit(collector, scope, location));
        }
        return Collections.unmodifiableList(emitted);
    }

    /**
     * Stamps all diagnostic templates into {@code collector} using {@code contextId} (falling back
     * to {@code fallbackFunctionId} or {@link ScopeId#run()} when absent).
     */
    public List<AnalysisReport.Diagnostic> emitDiagnosticsForContext(
            DiagnosticCollector collector,
            ContextId contextId,
            FunctionId fallbackFunctionId,
            LocationId location) {
        ScopeId scope;
        if (contextId != null) {
            scope = ScopeId.context(contextId);
        } else if (fallbackFunctionId != null) {
            scope = ScopeId.function(fallbackFunctionId);
        } else {
            scope = ScopeId.run();
        }
        return emitDiagnostics(collector, scope, location);
    }
}
