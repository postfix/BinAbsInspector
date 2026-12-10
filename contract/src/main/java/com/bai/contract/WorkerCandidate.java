package com.bai.contract;

import com.bai.contract.AnalysisReport.CheckerResultEntry;
import com.bai.contract.AnalysisReport.DependenciesSection;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.NativeSection;
import com.bai.contract.AnalysisReport.ScopeSection;
import com.bai.contract.AnalysisReport.SliceResultEntry;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Objects;

/**
 * Untrusted worker-authored output read from {@code /run/work/candidate.json} before
 * validation and supervisor merge into {@link AnalysisReport}.
 */
public record WorkerCandidate(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("ghidra_revision") String ghidraRevision,
        @JsonProperty("import_snapshot_id") String importSnapshotId,
        @JsonProperty("execution") ExecutionSummary execution,
        @JsonProperty("scope") ScopeSection scope,
        @JsonProperty("native") NativeSection nativeSection,
        @JsonProperty("dependencies") DependenciesSection dependencies,
        @JsonProperty("slices") List<SliceResultEntry> slices,
        @JsonProperty("checkers") List<CheckerResultEntry> checkers,
        @JsonProperty("diagnostics") List<Diagnostic> diagnostics) {

    @JsonCreator
    public WorkerCandidate {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Objects.requireNonNull(execution, "execution");
        Objects.requireNonNull(slices, "slices");
        Objects.requireNonNull(checkers, "checkers");
        Objects.requireNonNull(diagnostics, "diagnostics");
        slices = List.copyOf(slices);
        checkers = List.copyOf(checkers);
        diagnostics = List.copyOf(diagnostics);
    }
}
