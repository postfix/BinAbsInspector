package com.bai.checkers;

import com.bai.contract.AnalysisReport;
import com.bai.contract.StatusEnums.ComponentAssessment;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable per-checker evaluation result carrying canonically deduplicated
 * {@link AnalysisReport.Observation} and {@link AnalysisReport.Diagnostic} lists (§3.2, §8).
 */
public record CheckerExecutionResult(
        CheckerDescriptor descriptor,
        ComponentAssessment assessment,
        List<AnalysisReport.Observation> observations,
        List<AnalysisReport.Diagnostic> diagnostics,
        String scopeNote,
        long durationMs) {

    private static final Comparator<AnalysisReport.Observation> OBSERVATION_ORDER = Comparator
            .comparing(AnalysisReport.Observation::locationId)
            .thenComparing(
                    AnalysisReport.Observation::contextId,
                    Comparator.nullsFirst(Comparator.naturalOrder()))
            .thenComparing(o -> o.evidenceKind().name())
            .thenComparing(AnalysisReport.Observation::canonicalEvidenceKey);

    private static final Comparator<AnalysisReport.Diagnostic> DIAGNOSTIC_ORDER = Comparator
            .comparing((AnalysisReport.Diagnostic d) -> d.code().name())
            .thenComparing(AnalysisReport.Diagnostic::diagnosticId);

    public CheckerExecutionResult {
        Objects.requireNonNull(descriptor, "descriptor");
        Objects.requireNonNull(assessment, "assessment");
        if (durationMs < 0L) {
            throw new IllegalArgumentException("durationMs must be >= 0, got: " + durationMs);
        }

        if (assessment == ComponentAssessment.NOT_EVALUATED || assessment == ComponentAssessment.ERROR) {
            observations = List.of();
        } else if (observations == null || observations.isEmpty()) {
            observations = List.of();
        } else {
            observations = deduplicateAndSortObservations(observations);
        }

        if (diagnostics == null || diagnostics.isEmpty()) {
            diagnostics = List.of();
        } else {
            diagnostics = deduplicateAndSortDiagnostics(diagnostics);
        }
    }

    public String checkerId() {
        return descriptor.checkerId();
    }

    public String version() {
        return descriptor.version();
    }

    /**
     * Returns sorted distinct diagnostic IDs associated with this checker result.
     */
    public List<String> diagnosticIds() {
        return diagnostics.stream()
                .map(AnalysisReport.Diagnostic::diagnosticId)
                .distinct()
                .sorted()
                .toList();
    }

    /**
     * Converts this execution result to the canonical {@link AnalysisReport.CheckerResultEntry} DTO.
     */
    public AnalysisReport.CheckerResultEntry toReportEntry() {
        return new AnalysisReport.CheckerResultEntry(
                descriptor.checkerId(),
                descriptor.version(),
                assessment,
                scopeNote,
                diagnosticIds(),
                observations);
    }

    private static List<AnalysisReport.Observation> deduplicateAndSortObservations(
            List<AnalysisReport.Observation> raw) {
        Map<String, AnalysisReport.Observation> byId = new LinkedHashMap<>();
        for (AnalysisReport.Observation obs : raw) {
            if (obs == null) {
                continue;
            }
            AnalysisReport.Observation existing = byId.get(obs.observationId());
            if (existing == null) {
                List<String> sortedDiagIds = obs.diagnosticIds().stream().distinct().sorted().toList();
                byId.put(
                        obs.observationId(),
                        new AnalysisReport.Observation(
                                obs.observationId(),
                                obs.evidenceKind(),
                                obs.cwe(),
                                obs.locationId(),
                                obs.contextId(),
                                obs.canonicalEvidenceKey(),
                                obs.message(),
                                sortedDiagIds));
            } else {
                Set<String> mergedDiagIds = new LinkedHashSet<>(existing.diagnosticIds());
                mergedDiagIds.addAll(obs.diagnosticIds());
                List<String> sortedMerged = mergedDiagIds.stream().distinct().sorted().toList();
                if (!sortedMerged.equals(existing.diagnosticIds())) {
                    byId.put(
                            existing.observationId(),
                            new AnalysisReport.Observation(
                                    existing.observationId(),
                                    existing.evidenceKind(),
                                    existing.cwe(),
                                    existing.locationId(),
                                    existing.contextId(),
                                    existing.canonicalEvidenceKey(),
                                    existing.message(),
                                    sortedMerged));
                }
            }
        }
        List<AnalysisReport.Observation> sorted = new ArrayList<>(byId.values());
        sorted.sort(OBSERVATION_ORDER);
        return List.copyOf(sorted);
    }

    private static List<AnalysisReport.Diagnostic> deduplicateAndSortDiagnostics(
            List<AnalysisReport.Diagnostic> raw) {
        Map<String, AnalysisReport.Diagnostic> byId = new LinkedHashMap<>();
        for (AnalysisReport.Diagnostic diag : raw) {
            if (diag != null) {
                byId.putIfAbsent(diag.diagnosticId(), diag);
            }
        }
        List<AnalysisReport.Diagnostic> sorted = new ArrayList<>(byId.values());
        sorted.sort(DIAGNOSTIC_ORDER);
        return List.copyOf(sorted);
    }
}
