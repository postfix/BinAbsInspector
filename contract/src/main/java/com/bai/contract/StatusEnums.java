package com.bai.contract;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;

/**
 * Canonical status enums, taxonomies, and deterministic ID generators shared across
 * {@code :contract}, {@code :supervisor}, and the headless worker.
 */
public final class StatusEnums {

    /**
     * Outcome of a supervised worker invocation.
     */
    public enum ExecutionOutcome {
        SUCCESS,
        ABORTED,
        FAILED
    }

    /**
     * Overall completeness assessment used at report root, native section, and dependencies section.
     */
    public enum OverallAssessment {
        COMPLETE,
        INCOMPLETE,
        NOT_ASSESSED
    }

    /**
     * Per-component assessment for dependency capabilities, slice results, and checkers.
     */
    public enum ComponentAssessment {
        COMPLETE,
        INCOMPLETE,
        NOT_EVALUATED,
        ERROR
    }

    /**
     * Seven run-wide native soundness/completeness obligations.
     */
    public enum NativeObligationId {
        SCOPE,
        SEMANTICS,
        DOMAIN,
        CONVERGENCE,
        MODELS,
        SOLVER,
        PROVENANCE
    }

    /**
     * Status of a single native obligation.
     */
    public enum ObligationStatus {
        SATISFIED,
        UNSATISFIED,
        NOT_EVALUATED
    }

    /**
     * Slicing and dependency capabilities S01-S06.
     */
    public enum CapabilityId {
        S01,
        S02,
        S03,
        S04,
        S05,
        S06
    }

    /**
     * Entry-point initialization assumptions mode.
     */
    public enum EntryMode {
        GENERIC,
        C_MAIN
    }

    /**
     * Correspondence between a High P-code operation and Raw P-code operations.
     */
    public enum CorrespondenceStatus {
        VERIFIED_EXACT,
        MULTI_TARGET,
        UNMAPPED
    }

    /**
     * Program slice traversal direction.
     */
    public enum SliceDirection {
        FORWARD,
        BACKWARD
    }

    /**
     * Dependency relation filter for a slice query.
     */
    public enum SliceRelations {
        DATA,
        CONTROL,
        BOTH
    }

    /**
     * Typed dependency edge classifications.
     */
    public enum DependencyKind {
        DATA_REG,
        DATA_UNIQUE,
        DATA_MEMORY_KNOWN,
        DATA_MEMORY_MAY,
        DATA_CALL_ARG,
        DATA_CALL_RETURN,
        CONTROL_CFG,
        DECOMPILER_SSA
    }

    /**
     * Origin classification of a dependency fact.
     */
    public enum FactOrigin {
        NATIVE_CONTEXT_SENSITIVE,
        NATIVE_CONTEXT_MERGED,
        DECOMPILER_HIGH_PCODE
    }

    /**
     * Qualification status of a dependency edge.
     */
    public enum QualificationStatus {
        QUALIFIED,
        INCOMPLETE_ALIAS,
        INCOMPLETE_CONTROL,
        INCOMPLETE_CALL,
        INCOMPLETE_CONTEXT_MERGED,
        UNMAPPED_DECOMPILER
    }

    /**
     * Machine-readable execution reason codes mapped 1-to-1 to exit codes.
     */
    public enum ExecutionReasonCode {
        COMPLETED,
        INCOMPLETE_ASSESSMENT,
        NOT_ASSESSED,
        INVALID_INPUT,
        INVALID_CONFIG,
        INVALID_ENTRY,
        UNSUPPORTED_PROFILE,
        PROFILE_MISMATCH,
        CONTAINMENT_UNAVAILABLE,
        DEADLINE_EXCEEDED,
        CANCELLED,
        MEMORY_LIMIT_EXCEEDED,
        WORKSPACE_LIMIT_EXCEEDED,
        REPORT_LIMIT_EXCEEDED,
        WORKER_CRASHED,
        MALFORMED_CANDIDATE,
        PUBLICATION_FAILED,
        INTERNAL_ERROR
    }

    /**
     * Severity level for diagnostics.
     */
    public enum DiagnosticSeverity {
        ERROR,
        WARNING,
        INFO
    }

    /**
     * Checker observation certainty classification.
     */
    public enum EvidenceKind {
        OBSERVATION,
        INDETERMINATE
    }

    /**
     * Diagnostic codes emitted by engine, dependency module, checkers, worker, or supervisor.
     */
    public enum DiagnosticCode {
        UNSUPPORTED_PCODE_OP,
        UNRESOLVED_INDIRECT_BRANCH,
        UNRESOLVED_INDIRECT_CALL,
        UNCERTAIN_MEMORY_ALIAS,
        UNKNOWN_SUBOBJECT_EXTENT,
        UNINITIALIZED_READ,
        UNQUALIFIED_CALLING_CONVENTION,
        UNMODELED_EXTERNAL_CALL,
        SOLVER_NON_DECISIVE,
        SOLVER_DISABLED,
        PROVENANCE_BOUND_EXCEEDED,
        CONVERGENCE_BUDGET_EXCEEDED,
        CONVERGENCE_WIDENED,
        DEPENDENCY_BUDGET_EXCEEDED,
        DECOMPILER_TIMEOUT,
        DECOMPILER_PROCESS_CRASHED,
        DECOMPILER_OOM_CONTAINED,
        NON_TERMINATING_LOOP,
        SEED_OUT_OF_SCOPE,
        UNBOUNDED_CALL_ARGS,
        CONTEXT_MERGED_TRAVERSAL,
        VOID_SEED_FORWARD_UNSUPPORTED,
        CHECKER_PREREQUISITE_UNMET,
        CHECKER_EXCEPTION,
        INVALID_ENTRY_TARGET,
        PROFILE_BINARY_MISMATCH,
        CONTAINMENT_CHECK_FAILED,
        CONFIG_VALIDATION_FAILED,
        INPUT_VALIDATION_FAILED,
        UNSUPPORTED_PROFILE,
        EXECUTION_ABORTED,
        RESOURCE_LIMIT_EXCEEDED,
        WORKER_EXECUTION_FAILED,
        APK_MANIFEST_DECODE_FAILED,
        DEX_FRONTEND_LIFT_FAILED,
        DEX_METHOD_LIMIT_EXCEEDED,
        DEX_CALLGRAPH_EDGE_LIMIT_EXCEEDED,
        DEX_PHANTOM_CLASS_SYNTHESIZED,
        DYNAMIC_CODE_LOADING_UNRESOLVED,
        REFLECTION_TARGET_UNRESOLVED,
        NO_QUALIFIED_NATIVE_LIBS,
        NON_JNI_SUPPORT_LIBRARY,
        UNSUPPORTED_ABI_ONLY,
        NATIVE_LIBRARY_LIMIT_EXCEEDED,
        UNRESOLVED_JNI_LIBRARY_LOAD,
        NATIVE_RETURN_UNMODELED,
        UNRESOLVED_JNI_REGISTRATION,
        JNI_ENTRY_LIMIT_EXCEEDED,
        JNI_CALLBACK_UNMODELED,
        JNI_MANAGED_STATE_MUTATION_UNMODELED,
        JNI_MANAGED_STATE_READ_UNMODELED,
        JNI_OBJECT_IDENTITY_UNTRACKED,
        JNI_UNSEEDED_ARG,
        UNMATCHED_JNI_METHOD
    }

    /**
     * Android APK analysis pipeline mode (§3.1).
     */
    public enum AndroidAnalysisMode {
        DEX_ONLY,
        DEX_AND_NATIVE
    }

    /**
     * Android manifest component classification (§3.3).
     */
    public enum AndroidComponentType {
        ACTIVITY,
        SERVICE,
        RECEIVER,
        PROVIDER,
        APPLICATION
    }

    /**
     * Positive JNI argument taint provenance passed from DEX analysis to native JNI analysis (§3.3).
     */
    public enum JniArgProvenance {
        TAINTED,
        UNKNOWN
    }

    /**
     * Six Android-specific completeness obligations (§3.3, §3.5.1).
     */
    public enum AndroidObligationId {
        APK_INTAKE,
        MANIFEST_MODEL,
        DEX_IR_LIFT,
        DEX_CALLGRAPH,
        DEX_TAINT_SLICING,
        JNI_BRIDGE
    }

    /**
     * Scope tag kinds.
     */
    public enum ScopeKind {
        RUN,
        FUNCTION,
        CONTEXT,
        DECOMPILER_LOCAL
    }

    /**
     * Entry-point register seeding assumption.
     */
    public enum EntryRegistersAssumption {
        TOP,
        C_MAIN_ARGS
    }

    /**
     * Entry-point caller-memory seeding assumption.
     */
    public enum CallerMemoryAssumption {
        TOP
    }

    /**
     * Entry-point writable-global seeding assumption.
     */
    public enum WritableGlobalsAssumption {
        TOP,
        IMAGE_BYTES
    }

    /**
     * Entry-point stack-pointer seeding assumption.
     */
    public enum StackPointerAssumption {
        LOCAL_BASE
    }

    /**
     * Subset of {@link ExecutionReasonCode} values that an untrusted worker may emit when {@code outcome == FAILED}.
     */
    public static final Set<ExecutionReasonCode> WORKER_ALLOWED_FAILED_REASON_CODES =
            Collections.unmodifiableSet(EnumSet.of(
                    ExecutionReasonCode.INVALID_INPUT,
                    ExecutionReasonCode.PROFILE_MISMATCH,
                    ExecutionReasonCode.INVALID_ENTRY,
                    ExecutionReasonCode.REPORT_LIMIT_EXCEEDED,
                    ExecutionReasonCode.INTERNAL_ERROR
            ));

    private StatusEnums() {
    }

    /**
     * Computes deterministic {@code diagnostic_id} per §3.2:
     * {@code "DIAG-" + sha256(code + "|" + scopeKey + "|" + locationKey + "|" + message).substring(0, 12)}.
     */
    public static String computeDiagnosticId(
            DiagnosticCode code,
            Identities.ScopeId scopeId,
            Identities.LocationId locationId,
            String message) {
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(message, "message");
        String scopeKey = scopeId == null ? "" : scopeId.canonicalKey();
        String locationKey = locationId == null ? "" : locationId.canonicalKey();
        String payload = code.name() + "|" + scopeKey + "|" + locationKey + "|" + message;
        return "DIAG-" + StrictJsonCodec.sha256Hex(payload).substring(0, 12);
    }

    /**
     * Computes deterministic {@code canonical_evidence_key} per §3.2.
     */
    public static String computeCanonicalEvidenceKey(
            Identities.LocationId locationId,
            Identities.ContextId contextId,
            EvidenceKind evidenceKind,
            String cweOrRuleTag,
            String canonicalTargetKey) {
        Objects.requireNonNull(locationId, "locationId");
        Objects.requireNonNull(evidenceKind, "evidenceKind");
        Objects.requireNonNull(cweOrRuleTag, "cweOrRuleTag");
        Objects.requireNonNull(canonicalTargetKey, "canonicalTargetKey");
        String locationKey = locationId.canonicalKey();
        String contextKey = contextId == null ? "" : contextId.canonicalKey();
        return locationKey + "|" + contextKey + "|" + evidenceKind.name() + "|"
                + cweOrRuleTag + "|" + canonicalTargetKey;
    }

    /**
     * Computes deterministic {@code observation_id} per §3.2:
     * {@code "OBS-" + sha256(checkerId + "|" + version + "|" + canonicalEvidenceKey).substring(0, 16)}.
     */
    public static String computeObservationId(String checkerId, String version, String canonicalEvidenceKey) {
        Objects.requireNonNull(checkerId, "checkerId");
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(canonicalEvidenceKey, "canonicalEvidenceKey");
        String payload = checkerId + "|" + version + "|" + canonicalEvidenceKey;
        return "OBS-" + StrictJsonCodec.sha256Hex(payload).substring(0, 16);
    }

    /**
     * Computes deterministic {@code import_snapshot_id} per §3.1.
     */
    public static String computeImportSnapshotId(
            String artifactSha256, String manifestSha256, String ghidraRevision) {
        Objects.requireNonNull(artifactSha256, "artifactSha256");
        Objects.requireNonNull(manifestSha256, "manifestSha256");
        Objects.requireNonNull(ghidraRevision, "ghidraRevision");
        return StrictJsonCodec.sha256Hex(artifactSha256 + "|" + manifestSha256 + "|" + ghidraRevision);
    }
}
