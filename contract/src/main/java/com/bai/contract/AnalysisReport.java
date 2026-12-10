package com.bai.contract;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.LocationId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.Identities.SliceMemberId;
import com.bai.contract.Identities.SliceSeedOrMember;
import com.bai.contract.StatusEnums.CallerMemoryAssumption;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DependencyKind;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EntryRegistersAssumption;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.FactOrigin;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.QualificationStatus;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.contract.StatusEnums.StackPointerAssumption;
import com.bai.contract.StatusEnums.WritableGlobalsAssumption;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Objects;

/**
 * Canonical top-level analysis report published by {@code bai analyze} and shared report section DTOs.
 */
public record AnalysisReport(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("run_id") String runId,
        @JsonProperty("artifact_sha256") String artifactSha256,
        @JsonProperty("engine_revision") String engineRevision,
        @JsonProperty("manifest_sha256") String manifestSha256,
        @JsonProperty("oci_image_digest") String ociImageDigest,
        @JsonProperty("ghidra_revision") String ghidraRevision,
        @JsonProperty("import_snapshot_id") String importSnapshotId,
        @JsonProperty("effective_config") AnalysisConfig effectiveConfig,
        @JsonProperty("config_sha256") String configSha256,
        @JsonProperty("execution") ExecutionSummary execution,
        @JsonProperty("assessment") OverallAssessment assessment,
        @JsonProperty("resources") Resources resources,
        @JsonProperty("scope") ScopeSection scope,
        @JsonProperty("native") NativeSection nativeSection,
        @JsonProperty("dependencies") DependenciesSection dependencies,
        @JsonProperty("slices") List<SliceResultEntry> slices,
        @JsonProperty("checkers") List<CheckerResultEntry> checkers,
        @JsonProperty("diagnostics") List<Diagnostic> diagnostics) {

    @JsonCreator
    public AnalysisReport {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Identities.requireNonBlank(runId, "run_id");
        Identities.requireNonBlank(engineRevision, "engine_revision");
        Objects.requireNonNull(execution, "execution");
        Objects.requireNonNull(assessment, "assessment");
        Objects.requireNonNull(resources, "resources");
        Objects.requireNonNull(slices, "slices");
        Objects.requireNonNull(checkers, "checkers");
        Objects.requireNonNull(diagnostics, "diagnostics");
        slices = List.copyOf(slices);
        checkers = List.copyOf(checkers);
        diagnostics = List.copyOf(diagnostics);
    }

    /**
     * Execution outcome and reason code pair.
     */
    public record ExecutionSummary(
            @JsonProperty("outcome") ExecutionOutcome outcome,
            @JsonProperty("reason_code") ExecutionReasonCode reasonCode) {

        @JsonCreator
        public ExecutionSummary {
            Objects.requireNonNull(outcome, "outcome");
            Objects.requireNonNull(reasonCode, "reason_code");
        }
    }

    /**
     * Measured host-observed resource metrics (fields nullable on early failures or unavailable cgroup reads).
     */
    public record Resources(
            @JsonProperty("wall_time_ms") Long wallTimeMs,
            @JsonProperty("peak_memory_bytes") Long peakMemoryBytes,
            @JsonProperty("workspace_bytes") Long workspaceBytes) {

        @JsonCreator
        public Resources {
        }
    }

    /**
     * Entry-point resolution and initialization assumptions section.
     */
    public record ScopeSection(
            @JsonProperty("requested_entry") AnalysisConfig.EntryPoint requestedEntry,
            @JsonProperty("resolved_entry") ResolvedEntry resolvedEntry,
            @JsonProperty("profile_id") String profileId,
            @JsonProperty("entry_assumptions") EntryAssumptions entryAssumptions,
            @JsonProperty("selected_checker_ids") List<String> selectedCheckerIds) {

        @JsonCreator
        public ScopeSection {
            Objects.requireNonNull(requestedEntry, "requested_entry");
            Identities.requireNonBlank(profileId, "profile_id");
            Objects.requireNonNull(entryAssumptions, "entry_assumptions");
            Objects.requireNonNull(selectedCheckerIds, "selected_checker_ids");
            selectedCheckerIds = List.copyOf(selectedCheckerIds);
        }
    }

    /**
     * Resolved Ghidra entry function location.
     */
    public record ResolvedEntry(
            @JsonProperty("function_id") FunctionId functionId,
            @JsonProperty("address_hex") String addressHex,
            @JsonProperty("file_offset") Long fileOffset) {

        @JsonCreator
        public ResolvedEntry {
            Objects.requireNonNull(functionId, "function_id");
            Identities.requireHexOffset(addressHex, "address_hex");
            if (fileOffset != null && fileOffset < 0) {
                throw new IllegalArgumentException("file_offset must be >= 0");
            }
        }
    }

    /**
     * Explicit entry abstract-state initialization assumptions.
     */
    public record EntryAssumptions(
            @JsonProperty("entry_mode") EntryMode entryMode,
            @JsonProperty("entry_registers") EntryRegistersAssumption entryRegisters,
            @JsonProperty("caller_memory") CallerMemoryAssumption callerMemory,
            @JsonProperty("writable_globals") WritableGlobalsAssumption writableGlobals,
            @JsonProperty("stack_pointer") StackPointerAssumption stackPointer) {

        @JsonCreator
        public EntryAssumptions {
            Objects.requireNonNull(entryMode, "entry_mode");
            Objects.requireNonNull(entryRegisters, "entry_registers");
            Objects.requireNonNull(callerMemory, "caller_memory");
            Objects.requireNonNull(writableGlobals, "writable_globals");
            Objects.requireNonNull(stackPointer, "stack_pointer");
        }
    }

    /**
     * Native engine obligation status and P-code opcode coverage summary.
     */
    public record NativeSection(
            @JsonProperty("assessment") OverallAssessment assessment,
            @JsonProperty("obligations") List<NativeObligation> obligations,
            @JsonProperty("encountered_unique_opcodes") List<String> encounteredUniqueOpcodes,
            @JsonProperty("supported_evaluated_opcodes") List<String> supportedEvaluatedOpcodes,
            @JsonProperty("encountered_unique_op_count") int encounteredUniqueOpCount,
            @JsonProperty("supported_evaluated_op_count") int supportedEvaluatedOpCount,
            @JsonProperty("unresolved_control_flow_count") int unresolvedControlFlowCount) {

        @JsonCreator
        public NativeSection {
            Objects.requireNonNull(assessment, "assessment");
            Objects.requireNonNull(obligations, "obligations");
            Objects.requireNonNull(encounteredUniqueOpcodes, "encountered_unique_opcodes");
            Objects.requireNonNull(supportedEvaluatedOpcodes, "supported_evaluated_opcodes");
            obligations = List.copyOf(obligations);
            encounteredUniqueOpcodes = List.copyOf(encounteredUniqueOpcodes);
            supportedEvaluatedOpcodes = List.copyOf(supportedEvaluatedOpcodes);
        }
    }

    /**
     * Single native obligation evaluation entry.
     */
    public record NativeObligation(
            @JsonProperty("id") NativeObligationId id,
            @JsonProperty("status") ObligationStatus status,
            @JsonProperty("diagnostic_ids") List<String> diagnosticIds) {

        @JsonCreator
        public NativeObligation {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(status, "status");
            Objects.requireNonNull(diagnosticIds, "diagnostic_ids");
            diagnosticIds = List.copyOf(diagnosticIds);
        }
    }

    /**
     * Dependency/slicing capability matrix section.
     */
    public record DependenciesSection(
            @JsonProperty("assessment") OverallAssessment assessment,
            @JsonProperty("capabilities") List<CapabilityStatus> capabilities) {

        @JsonCreator
        public DependenciesSection {
            Objects.requireNonNull(assessment, "assessment");
            Objects.requireNonNull(capabilities, "capabilities");
            capabilities = List.copyOf(capabilities);
        }
    }

    /**
     * Status of a single capability S01-S06.
     */
    public record CapabilityStatus(
            @JsonProperty("id") CapabilityId id,
            @JsonProperty("qualified") boolean qualified,
            @JsonProperty("required") boolean required,
            @JsonProperty("scope_summary") String scopeSummary,
            @JsonProperty("assessment") ComponentAssessment assessment,
            @JsonProperty("diagnostic_ids") List<String> diagnosticIds) {

        @JsonCreator
        public CapabilityStatus {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(scopeSummary, "scope_summary");
            Objects.requireNonNull(assessment, "assessment");
            Objects.requireNonNull(diagnosticIds, "diagnostic_ids");
            diagnosticIds = List.copyOf(diagnosticIds);
        }
    }

    /**
     * Materialized result for one user-configured {@code slice_requests[]} query.
     */
    public record SliceResultEntry(
            @JsonProperty("request_id") String requestId,
            @JsonProperty("seed") SliceSeedOrMember seed,
            @JsonProperty("direction") SliceDirection direction,
            @JsonProperty("relations") SliceRelations relations,
            @JsonProperty("scope") ScopeId scope,
            @JsonProperty("assessment") ComponentAssessment assessment,
            @JsonProperty("members") List<SliceMemberId> members,
            @JsonProperty("edges") List<SliceEdge> edges,
            @JsonProperty("diagnostic_ids") List<String> diagnosticIds) {

        @JsonCreator
        public SliceResultEntry {
            Identities.requireNonBlank(requestId, "request_id");
            Objects.requireNonNull(seed, "seed");
            Objects.requireNonNull(direction, "direction");
            Objects.requireNonNull(relations, "relations");
            Objects.requireNonNull(scope, "scope");
            Objects.requireNonNull(assessment, "assessment");
            Objects.requireNonNull(members, "members");
            Objects.requireNonNull(edges, "edges");
            Objects.requireNonNull(diagnosticIds, "diagnostic_ids");
            members = List.copyOf(members);
            edges = List.copyOf(edges);
            diagnosticIds = List.copyOf(diagnosticIds);
        }
    }

    /**
     * Directed dependency edge indexing into {@code slices[].members[]}.
     */
    public record SliceEdge(
            @JsonProperty("from_index") int fromIndex,
            @JsonProperty("to_index") int toIndex,
            @JsonProperty("kind") DependencyKind kind,
            @JsonProperty("origin") FactOrigin origin,
            @JsonProperty("scope_id") ScopeId scopeId,
            @JsonProperty("qualification") QualificationStatus qualification,
            @JsonProperty("diagnostic_ids") List<String> diagnosticIds) {

        @JsonCreator
        public SliceEdge {
            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(origin, "origin");
            Objects.requireNonNull(scopeId, "scope_id");
            Objects.requireNonNull(qualification, "qualification");
            Objects.requireNonNull(diagnosticIds, "diagnostic_ids");
            diagnosticIds = List.copyOf(diagnosticIds);
        }
    }

    /**
     * Materialized result for one selected compiled Java checker.
     */
    public record CheckerResultEntry(
            @JsonProperty("checker_id") String checkerId,
            @JsonProperty("version") String version,
            @JsonProperty("assessment") ComponentAssessment assessment,
            @JsonProperty("scope_note") String scopeNote,
            @JsonProperty("diagnostic_ids") List<String> diagnosticIds,
            @JsonProperty("observations") List<Observation> observations) {

        @JsonCreator
        public CheckerResultEntry {
            Identities.requireNonBlank(checkerId, "checker_id");
            Identities.requireNonBlank(version, "version");
            Objects.requireNonNull(assessment, "assessment");
            Objects.requireNonNull(diagnosticIds, "diagnostic_ids");
            Objects.requireNonNull(observations, "observations");
            diagnosticIds = List.copyOf(diagnosticIds);
            observations = List.copyOf(observations);
        }
    }

    /**
     * Deduplicated checker observation or indeterminate record.
     */
    public record Observation(
            @JsonProperty("observation_id") String observationId,
            @JsonProperty("evidence_kind") EvidenceKind evidenceKind,
            @JsonProperty("cwe") String cwe,
            @JsonProperty("location_id") LocationId locationId,
            @JsonProperty("context_id") ContextId contextId,
            @JsonProperty("canonical_evidence_key") String canonicalEvidenceKey,
            @JsonProperty("message") String message,
            @JsonProperty("diagnostic_ids") List<String> diagnosticIds) {

        @JsonCreator
        public Observation {
            Identities.requireNonBlank(observationId, "observation_id");
            Objects.requireNonNull(evidenceKind, "evidence_kind");
            Objects.requireNonNull(locationId, "location_id");
            Identities.requireNonBlank(canonicalEvidenceKey, "canonical_evidence_key");
            Identities.requireNonBlank(message, "message");
            Objects.requireNonNull(diagnosticIds, "diagnostic_ids");
            diagnosticIds = List.copyOf(diagnosticIds);
        }
    }

    /**
     * Deduplicated run, engine, dependency, checker, or supervisor diagnostic entry.
     */
    public record Diagnostic(
            @JsonProperty("diagnostic_id") String diagnosticId,
            @JsonProperty("code") DiagnosticCode code,
            @JsonProperty("severity") DiagnosticSeverity severity,
            @JsonProperty("message") String message,
            @JsonProperty("scope_id") ScopeId scopeId,
            @JsonProperty("location_id") LocationId locationId) {

        @JsonCreator
        public Diagnostic {
            Identities.requireNonBlank(diagnosticId, "diagnostic_id");
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(severity, "severity");
            Identities.requireNonBlank(message, "message");
        }
    }
}
