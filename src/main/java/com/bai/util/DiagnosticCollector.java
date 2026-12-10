package com.bai.util;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Deterministic, eagerly deduplicated, bounded collector of {@link AnalysisReport.Diagnostic}
 * records with optional {@link ObligationTracker} linkage.
 */
public class DiagnosticCollector {

    /**
     * Default maximum number of distinct diagnostics retained per run to prevent report bloat.
     */
    public static final int DEFAULT_MAX_DIAGNOSTICS = 4096;

    private static final Comparator<AnalysisReport.Diagnostic> CANONICAL_ORDER = Comparator
            .comparing((AnalysisReport.Diagnostic d) -> d.code().name())
            .thenComparing(AnalysisReport.Diagnostic::diagnosticId);

    private final int maxDiagnostics;
    private final Map<String, AnalysisReport.Diagnostic> diagnosticsById = new LinkedHashMap<>();
    private ObligationTracker obligationTracker;
    private int droppedCount;

    /**
     * Creates a collector with {@link #DEFAULT_MAX_DIAGNOSTICS} capacity and no linked obligation tracker.
     */
    public DiagnosticCollector() {
        this(DEFAULT_MAX_DIAGNOSTICS, null);
    }

    /**
     * Creates a collector with the given capacity and no linked obligation tracker.
     */
    public DiagnosticCollector(int maxDiagnostics) {
        this(maxDiagnostics, null);
    }

    /**
     * Creates a collector with {@link #DEFAULT_MAX_DIAGNOSTICS} capacity linked to {@code obligationTracker}.
     */
    public DiagnosticCollector(ObligationTracker obligationTracker) {
        this(DEFAULT_MAX_DIAGNOSTICS, obligationTracker);
    }

    /**
     * Creates a bounded collector linked to an optional {@link ObligationTracker}.
     */
    public DiagnosticCollector(int maxDiagnostics, ObligationTracker obligationTracker) {
        if (maxDiagnostics < 1) {
            throw new IllegalArgumentException("maxDiagnostics must be >= 1, got: " + maxDiagnostics);
        }
        this.maxDiagnostics = maxDiagnostics;
        this.obligationTracker = obligationTracker;
    }

    /**
     * Links or replaces the {@link ObligationTracker} notified on emitted diagnostics.
     */
    public synchronized void setObligationTracker(ObligationTracker obligationTracker) {
        this.obligationTracker = obligationTracker;
    }

    /**
     * Emits a diagnostic for a {@link Identities.NativeOpId} with optional detail suffix,
     * deduplicating eagerly and notifying any linked {@link ObligationTracker}.
     */
    public synchronized AnalysisReport.Diagnostic emit(
            DiagnosticCode code,
            DiagnosticSeverity severity,
            String message,
            Identities.ScopeId scope,
            Identities.NativeOpId opId,
            String details) {
        String fullMessage = formatMessage(code, message, details);
        return emit(code, severity, fullMessage, scope, (Identities.LocationId) opId);
    }

    /**
     * Emits a diagnostic for any {@link Identities.LocationId} (or {@code null}),
     * deduplicating eagerly and notifying any linked {@link ObligationTracker}.
     */
    public synchronized AnalysisReport.Diagnostic emit(
            DiagnosticCode code,
            DiagnosticSeverity severity,
            String message,
            Identities.ScopeId scope,
            Identities.LocationId locationId) {
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(severity, "severity");
        String effectiveMessage = (message == null || message.isBlank()) ? code.name() : message;
        Identities.ScopeId effectiveScope = scope != null ? scope : Identities.ScopeId.run();
        String diagnosticId = StatusEnums.computeDiagnosticId(code, effectiveScope, locationId, effectiveMessage);

        AnalysisReport.Diagnostic existing = diagnosticsById.get(diagnosticId);
        if (existing != null) {
            if (obligationTracker != null) {
                obligationTracker.recordDiagnostic(existing, true);
            }
            return existing;
        }

        AnalysisReport.Diagnostic created = new AnalysisReport.Diagnostic(
                diagnosticId, code, severity, effectiveMessage, effectiveScope, locationId);
        boolean retained = false;
        if (diagnosticsById.size() < maxDiagnostics) {
            diagnosticsById.put(diagnosticId, created);
            retained = true;
        } else {
            droppedCount++;
        }

        if (obligationTracker != null) {
            obligationTracker.recordDiagnostic(created, retained);
        }
        return created;
    }

    /**
     * Emits a run-scoped diagnostic without a location.
     */
    public synchronized AnalysisReport.Diagnostic emit(
            DiagnosticCode code, DiagnosticSeverity severity, String message) {
        return emit(code, severity, message, Identities.ScopeId.run(), (Identities.LocationId) null);
    }

    /**
     * Emits a scoped diagnostic without a location.
     */
    public synchronized AnalysisReport.Diagnostic emit(
            DiagnosticCode code,
            DiagnosticSeverity severity,
            String message,
            Identities.ScopeId scope) {
        return emit(code, severity, message, scope, (Identities.LocationId) null);
    }

    /**
     * Returns an unmodifiable snapshot of retained diagnostics in canonical {@code (code, diagnostic_id)} order.
     */
    public synchronized List<AnalysisReport.Diagnostic> getDiagnostics() {
        return diagnosticsById.values().stream()
                .sorted(CANONICAL_ORDER)
                .toList();
    }

    /**
     * Returns {@code true} if a diagnostic with {@code diagnosticId} is currently retained.
     */
    public synchronized boolean containsId(String diagnosticId) {
        return diagnosticId != null && diagnosticsById.containsKey(diagnosticId);
    }

    /**
     * Returns the number of retained distinct diagnostics.
     */
    public synchronized int size() {
        return diagnosticsById.size();
    }

    /**
     * Returns the configured retention cap.
     */
    public int getMaxDiagnostics() {
        return maxDiagnostics;
    }

    /**
     * Returns the number of distinct diagnostics dropped after reaching {@link #maxDiagnostics}.
     */
    public synchronized int getDroppedCount() {
        return droppedCount;
    }

    /**
     * Returns {@code true} if at least one distinct diagnostic was dropped due to capacity.
     */
    public synchronized boolean isTruncated() {
        return droppedCount > 0;
    }

    private static String formatMessage(DiagnosticCode code, String message, String details) {
        boolean hasMsg = message != null && !message.isBlank();
        boolean hasDetails = details != null && !details.isBlank();
        if (hasMsg && hasDetails) {
            return message + ": " + details;
        }
        if (hasMsg) {
            return message;
        }
        if (hasDetails) {
            return details;
        }
        return code.name();
    }
}
