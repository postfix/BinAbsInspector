package com.bai.contract;

import com.bai.contract.AnalysisConfig.SliceRequestSpec;
import com.bai.contract.AnalysisReport.CapabilityStatus;
import com.bai.contract.AnalysisReport.CheckerResultEntry;
import com.bai.contract.AnalysisReport.DependenciesSection;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.NativeObligation;
import com.bai.contract.AnalysisReport.NativeSection;
import com.bai.contract.AnalysisReport.Observation;
import com.bai.contract.AnalysisReport.Resources;
import com.bai.contract.AnalysisReport.ScopeSection;
import com.bai.contract.AnalysisReport.SliceEdge;
import com.bai.contract.AnalysisReport.SliceResultEntry;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.Identities.SliceMemberId;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.ScopeKind;
import com.bai.contract.StatusEnums.SliceRelations;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Validates and materializes {@link AnalysisConfig}, validates untrusted {@link WorkerCandidate}
 * payloads, computes §3.3 assessment rollups, maps §4.1 exit codes, and canonicalizes reports.
 */
public final class ContractValidator {

    private static final long MIN_WORKER_MEMORY_BYTES = 1610612736L;
    private static final Pattern OCI_DIGEST_PATTERN = Pattern.compile("^sha256:[0-9a-f]{64}$");
    private static final Pattern DIAG_ID_PATTERN = Pattern.compile("^DIAG-[0-9a-f]{12}$");
    private static final Pattern OBS_ID_PATTERN = Pattern.compile("^OBS-[0-9a-f]{16}$");

    private ContractValidator() {
    }

    /**
     * Exception thrown when configuration, cross-field invariants, or report payloads violate contract rules.
     */
    public static final class ContractValidationException extends IllegalArgumentException {
        public ContractValidationException(String message) {
            super(message);
        }
    }

    /**
     * Validates {@code raw} against {@code manifest}, materializes all defaulted fields,
     * enforces §2.1 bounds and §3.2 cross-field rules, and returns {@code effective_config}.
     */
    public static AnalysisConfig validateAndMaterializeConfig(AnalysisConfig raw, ProfileManifest manifest) {
        if (raw == null) {
            throw new ContractValidationException("AnalysisConfig must not be null");
        }
        if (manifest == null) {
            throw new ContractValidationException("ProfileManifest must not be null");
        }
        if (!manifest.profileId().equals(raw.profileId())) {
            throw new ContractValidationException(
                    "profile_id mismatch: config=" + raw.profileId() + ", manifest=" + manifest.profileId());
        }
        if (!"ram".equals(raw.entry().space())) {
            throw new ContractValidationException("entry.space must be 'ram', got: " + raw.entry().space());
        }

        List<String> validatedCheckers = validateCheckerIds(raw.checkerIds(), manifest.registeredCheckerIds());
        EntryMode entryMode = raw.entryMode() != null ? raw.entryMode() : EntryMode.GENERIC;
        AnalysisSettings effectiveAnalysis = materializeAndValidateAnalysis(raw.analysis(), manifest);
        LimitsSettings effectiveLimits = materializeAndValidateLimits(raw.limits(), manifest);
        List<SliceRequestSpec> effectiveSlices = materializeAndValidateSliceRequests(
                raw.sliceRequests(), effectiveAnalysis, effectiveLimits);

        return new AnalysisConfig(
                1,
                raw.profileId(),
                raw.entry(),
                entryMode,
                validatedCheckers,
                effectiveSlices,
                effectiveAnalysis,
                effectiveLimits
        );
    }

    /**
     * Computes canonical {@code config_sha256} over materialized {@code effectiveConfig}.
     */
    public static String computeConfigSha256(AnalysisConfig effectiveConfig) {
        if (effectiveConfig == null) {
            throw new ContractValidationException("effective_config must not be null");
        }
        return StrictJsonCodec.canonicalSha256(effectiveConfig);
    }

    /**
     * Validates an untrusted {@link WorkerCandidate} per §3.2 and §3.3.
     */
    public static void validateWorkerCandidate(WorkerCandidate candidate) {
        if (candidate == null) {
            throw new ContractValidationException("WorkerCandidate must not be null");
        }
        ExecutionSummary exec = candidate.execution();
        if (exec.outcome() == ExecutionOutcome.ABORTED) {
            throw new ContractValidationException("WorkerCandidate must not emit execution.outcome=ABORTED");
        }
        if (exec.outcome() == ExecutionOutcome.FAILED
                && !StatusEnums.WORKER_ALLOWED_FAILED_REASON_CODES.contains(exec.reasonCode())) {
            throw new ContractValidationException(
                    "WorkerCandidate emitted disallowed FAILED reason_code: " + exec.reasonCode());
        }
        if (exec.outcome() == ExecutionOutcome.SUCCESS
                && exec.reasonCode() != ExecutionReasonCode.COMPLETED
                && exec.reasonCode() != ExecutionReasonCode.INCOMPLETE_ASSESSMENT
                && exec.reasonCode() != ExecutionReasonCode.NOT_ASSESSED) {
            throw new ContractValidationException(
                    "WorkerCandidate emitted invalid SUCCESS reason_code: " + exec.reasonCode());
        }
        if (candidate.importSnapshotId() != null) {
            requireSha256(candidate.importSnapshotId(), "import_snapshot_id");
            if (candidate.ghidraRevision() == null || candidate.ghidraRevision().isBlank()) {
                throw new ContractValidationException(
                        "ghidra_revision must be non-blank when import_snapshot_id is present");
            }
        }

        validateBodySections(
                exec,
                null,
                candidate.scope(),
                candidate.nativeSection(),
                candidate.dependencies(),
                candidate.slices(),
                candidate.checkers(),
                candidate.diagnostics());
    }

    /**
     * Validates a complete {@link AnalysisReport} per §3.2, §3.3, and §4.1.
     */
    public static void validateAnalysisReport(AnalysisReport report) {
        if (report == null) {
            throw new ContractValidationException("AnalysisReport must not be null");
        }
        requireNonNullSha256IfPresent(report.artifactSha256(), "artifact_sha256");
        requireNonNullSha256IfPresent(report.manifestSha256(), "manifest_sha256");
        if (report.ociImageDigest() != null && !OCI_DIGEST_PATTERN.matcher(report.ociImageDigest()).matches()) {
            throw new ContractValidationException("Invalid oci_image_digest: " + report.ociImageDigest());
        }
        requireNonNullSha256IfPresent(report.importSnapshotId(), "import_snapshot_id");
        requireNonNullSha256IfPresent(report.configSha256(), "config_sha256");

        if ((report.effectiveConfig() == null) != (report.configSha256() == null)) {
            throw new ContractValidationException("effective_config and config_sha256 must both be null or non-null");
        }
        if (report.effectiveConfig() != null) {
            String expectedConfigSha = computeConfigSha256(report.effectiveConfig());
            if (!expectedConfigSha.equals(report.configSha256())) {
                throw new ContractValidationException(
                        "config_sha256 mismatch: expected " + expectedConfigSha + ", got " + report.configSha256());
            }
        }
        if (report.importSnapshotId() != null
                && report.artifactSha256() != null
                && report.manifestSha256() != null
                && report.ghidraRevision() != null) {
            String expectedSnapshot = StatusEnums.computeImportSnapshotId(
                    report.artifactSha256(), report.manifestSha256(), report.ghidraRevision());
            if (!expectedSnapshot.equals(report.importSnapshotId())) {
                throw new ContractValidationException("import_snapshot_id mismatch");
            }
        }

        validateResources(report.resources());
        validateBodySections(
                report.execution(),
                report.assessment(),
                report.scope(),
                report.nativeSection(),
                report.dependencies(),
                report.slices(),
                report.checkers(),
                report.diagnostics());
        exitCodeFor(report.execution().outcome(), report.assessment(), report.execution().reasonCode());
    }

    /**
     * Computes {@code native.assessment} from the 7 native obligations per §3.3.
     */
    public static OverallAssessment computeNativeAssessment(List<NativeObligation> obligations) {
        if (obligations == null || obligations.size() != NativeObligationId.values().length) {
            throw new ContractValidationException("native.obligations must contain exactly 7 obligations");
        }
        EnumSet<NativeObligationId> seen = EnumSet.noneOf(NativeObligationId.class);
        boolean allSatisfied = true;
        boolean allNotEvaluated = true;
        for (NativeObligation obligation : obligations) {
            if (obligation == null || !seen.add(obligation.id())) {
                throw new ContractValidationException("Duplicate or null native obligation");
            }
            if (obligation.status() != ObligationStatus.SATISFIED) {
                allSatisfied = false;
            }
            if (obligation.status() != ObligationStatus.NOT_EVALUATED) {
                allNotEvaluated = false;
            }
        }
        if (allSatisfied) {
            return OverallAssessment.COMPLETE;
        }
        if (allNotEvaluated) {
            return OverallAssessment.NOT_ASSESSED;
        }
        return OverallAssessment.INCOMPLETE;
    }

    /**
     * Computes top-level {@code assessment} per §3.3.
     */
    public static OverallAssessment computeOverallAssessment(
            ExecutionOutcome outcome,
            NativeSection nativeSection,
            DependenciesSection dependenciesSection,
            List<SliceResultEntry> slices,
            List<CheckerResultEntry> checkers) {
        Objects.requireNonNull(outcome, "outcome");
        if (outcome == ExecutionOutcome.FAILED || outcome == ExecutionOutcome.ABORTED) {
            return OverallAssessment.NOT_ASSESSED;
        }
        if (nativeSection == null || dependenciesSection == null) {
            throw new ContractValidationException(
                    "SUCCESS execution requires non-null native and dependencies sections");
        }
        boolean noEvaluatedSlices = slices.stream()
                .allMatch(s -> s.assessment() == ComponentAssessment.NOT_EVALUATED);
        boolean noEvaluatedCheckers = checkers.stream()
                .allMatch(c -> c.assessment() == ComponentAssessment.NOT_EVALUATED);

        if (nativeSection.assessment() == OverallAssessment.NOT_ASSESSED
                && dependenciesSection.assessment() == OverallAssessment.NOT_ASSESSED
                && noEvaluatedSlices
                && noEvaluatedCheckers) {
            return OverallAssessment.NOT_ASSESSED;
        }

        boolean allSlicesComplete = slices.stream()
                .allMatch(s -> s.assessment() == ComponentAssessment.COMPLETE);
        boolean allCheckersComplete = checkers.stream()
                .allMatch(c -> c.assessment() == ComponentAssessment.COMPLETE);

        if (nativeSection.assessment() == OverallAssessment.COMPLETE
                && dependenciesSection.assessment() == OverallAssessment.COMPLETE
                && allSlicesComplete
                && allCheckersComplete) {
            return OverallAssessment.COMPLETE;
        }
        return OverallAssessment.INCOMPLETE;
    }

    /**
     * Maps {@code (outcome, assessment, reasonCode)} to the deterministic §4.1 exit code.
     */
    public static int exitCodeFor(
            ExecutionOutcome outcome,
            OverallAssessment assessment,
            ExecutionReasonCode reasonCode) {
        Objects.requireNonNull(outcome, "outcome");
        Objects.requireNonNull(assessment, "assessment");
        Objects.requireNonNull(reasonCode, "reasonCode");

        return switch (outcome) {
            case SUCCESS -> switch (assessment) {
                case COMPLETE -> {
                    if (reasonCode != ExecutionReasonCode.COMPLETED) {
                        throw invalidTuple(outcome, assessment, reasonCode);
                    }
                    yield 0;
                }
                case INCOMPLETE -> {
                    if (reasonCode != ExecutionReasonCode.INCOMPLETE_ASSESSMENT) {
                        throw invalidTuple(outcome, assessment, reasonCode);
                    }
                    yield 4;
                }
                case NOT_ASSESSED -> {
                    if (reasonCode != ExecutionReasonCode.NOT_ASSESSED) {
                        throw invalidTuple(outcome, assessment, reasonCode);
                    }
                    yield 4;
                }
            };
            case ABORTED -> {
                if (assessment != OverallAssessment.NOT_ASSESSED
                        || (reasonCode != ExecutionReasonCode.DEADLINE_EXCEEDED
                        && reasonCode != ExecutionReasonCode.CANCELLED)) {
                    throw invalidTuple(outcome, assessment, reasonCode);
                }
                yield 4;
            }
            case FAILED -> {
                if (assessment != OverallAssessment.NOT_ASSESSED) {
                    throw invalidTuple(outcome, assessment, reasonCode);
                }
                yield switch (reasonCode) {
                    case INVALID_INPUT, INVALID_CONFIG, INVALID_ENTRY -> 2;
                    case UNSUPPORTED_PROFILE, PROFILE_MISMATCH, CONTAINMENT_UNAVAILABLE -> 3;
                    case MEMORY_LIMIT_EXCEEDED, WORKSPACE_LIMIT_EXCEEDED, REPORT_LIMIT_EXCEEDED,
                            WORKER_CRASHED, MALFORMED_CANDIDATE, PUBLICATION_FAILED, INTERNAL_ERROR -> 5;
                    default -> throw invalidTuple(outcome, assessment, reasonCode);
                };
            }
        };
    }

    /**
     * Returns a deterministically sorted copy of {@code report} per §3.2.
     */
    public static AnalysisReport canonicalizeReport(AnalysisReport report) {
        Objects.requireNonNull(report, "report");
        NativeSection sortedNative = report.nativeSection() == null ? null : canonicalizeNative(report.nativeSection());
        DependenciesSection sortedDeps = report.dependencies() == null
                ? null : canonicalizeDependencies(report.dependencies());
        return new AnalysisReport(
                report.schemaVersion(),
                report.runId(),
                report.artifactSha256(),
                report.engineRevision(),
                report.manifestSha256(),
                report.ociImageDigest(),
                report.ghidraRevision(),
                report.importSnapshotId(),
                report.effectiveConfig(),
                report.configSha256(),
                report.execution(),
                report.assessment(),
                report.resources(),
                report.scope(),
                sortedNative,
                sortedDeps,
                canonicalizeSlices(report.slices()),
                canonicalizeCheckers(report.checkers()),
                canonicalizeDiagnostics(report.diagnostics())
        );
    }

    private static ContractValidationException invalidTuple(
            ExecutionOutcome outcome, OverallAssessment assessment, ExecutionReasonCode reasonCode) {
        return new ContractValidationException(
                "Invalid outcome/assessment/reason_code tuple: ("
                        + outcome + ", " + assessment + ", " + reasonCode + ")");
    }

    private static List<String> validateCheckerIds(List<String> requested, List<String> registered) {
        Set<String> allowed = new HashSet<>(registered);
        Set<String> seen = new HashSet<>();
        for (String id : requested) {
            if (id.isBlank()) {
                throw new ContractValidationException("checker_ids contains blank entry");
            }
            if (!allowed.contains(id)) {
                throw new ContractValidationException("Unknown checker_id: " + id);
            }
            if (!seen.add(id)) {
                throw new ContractValidationException("Duplicate checker_id: " + id);
            }
        }
        return List.copyOf(requested);
    }

    private static AnalysisSettings materializeAndValidateAnalysis(
            AnalysisSettings raw, ProfileManifest manifest) {
        AnalysisSettings def = manifest.defaults().analysis();
        AnalysisSettings ceil = manifest.ceilings().analysis();

        int k = raw != null && raw.k() != null ? raw.k() : def.k();
        int callStringK = raw != null && raw.callStringK() != null ? raw.callStringK() : def.callStringK();
        int maxOrigins = raw != null && raw.maxOrigins() != null ? raw.maxOrigins() : def.maxOrigins();
        int maxSteps = raw != null && raw.maxWorklistSteps() != null
                ? raw.maxWorklistSteps() : def.maxWorklistSteps();
        boolean enableZ3 = raw != null && raw.enableZ3() != null ? raw.enableZ3() : def.enableZ3();

        requireRange(k, 1, ceil.k(), "analysis.k");
        requireRange(callStringK, 1, ceil.callStringK(), "analysis.call_string_k");
        requireRange(maxOrigins, 65, ceil.maxOrigins(), "analysis.max_origins");
        requireRange(maxSteps, 1000, ceil.maxWorklistSteps(), "analysis.max_worklist_steps");

        return new AnalysisSettings(k, callStringK, maxOrigins, maxSteps, enableZ3);
    }

    private static LimitsSettings materializeAndValidateLimits(LimitsSettings raw, ProfileManifest manifest) {
        LimitsSettings def = manifest.defaults().limits();
        LimitsSettings ceil = manifest.ceilings().limits();

        long artifactBytes = raw != null && raw.artifactBytes() != null
                ? raw.artifactBytes() : def.artifactBytes();
        long wallTimeMs = raw != null && raw.wallTimeMs() != null
                ? raw.wallTimeMs() : def.wallTimeMs();
        long solverQueryMs = raw != null && raw.solverQueryMs() != null
                ? raw.solverQueryMs() : def.solverQueryMs();
        long solverTotalMs = raw != null && raw.solverTotalMs() != null
                ? raw.solverTotalMs() : def.solverTotalMs();
        int depBudget = raw != null && raw.dependencyWorkBudget() != null
                ? raw.dependencyWorkBudget() : def.dependencyWorkBudget();
        long workerMemBytes = raw != null && raw.workerMemoryBytes() != null
                ? raw.workerMemoryBytes() : def.workerMemoryBytes();
        int workerTasks = raw != null && raw.workerTasks() != null
                ? raw.workerTasks() : def.workerTasks();
        long workspaceBytes = raw != null && raw.workspaceBytes() != null
                ? raw.workspaceBytes() : def.workspaceBytes();
        long reportBytes = raw != null && raw.reportBytes() != null
                ? raw.reportBytes() : def.reportBytes();
        long graceMs = raw != null && raw.terminationGraceMs() != null
                ? raw.terminationGraceMs() : def.terminationGraceMs();

        requireRange(artifactBytes, 1L, ceil.artifactBytes(), "limits.artifact_bytes");
        requireRange(wallTimeMs, 5000L, ceil.wallTimeMs(), "limits.wall_time_ms");
        requireRange(solverQueryMs, 100L, ceil.solverQueryMs(), "limits.solver_query_ms");
        requireRange(solverTotalMs, solverQueryMs, ceil.solverTotalMs(), "limits.solver_total_ms");
        requireRange(depBudget, 1000L, ceil.dependencyWorkBudget(), "limits.dependency_work_budget");
        requireRange(workerMemBytes, MIN_WORKER_MEMORY_BYTES, ceil.workerMemoryBytes(), "limits.worker_memory_bytes");
        requireRange(workerTasks, 64L, ceil.workerTasks(), "limits.worker_tasks");
        requireRange(workspaceBytes, 4L, ceil.workspaceBytes(), "limits.workspace_bytes");
        requireRange(reportBytes, 65536L, ceil.reportBytes(), "limits.report_bytes");
        requireRange(graceMs, 500L, ceil.terminationGraceMs(), "limits.termination_grace_ms");

        if (solverTotalMs > wallTimeMs) {
            throw new ContractValidationException("limits.solver_total_ms must be <= limits.wall_time_ms");
        }
        if (graceMs > wallTimeMs) {
            throw new ContractValidationException("limits.termination_grace_ms must be <= limits.wall_time_ms");
        }
        if (reportBytes > workspaceBytes) {
            throw new ContractValidationException("limits.report_bytes must be <= limits.workspace_bytes");
        }
        if (artifactBytes > workspaceBytes / 4L) {
            throw new ContractValidationException("limits.workspace_bytes must be >= limits.artifact_bytes * 4");
        }

        return new LimitsSettings(
                artifactBytes,
                wallTimeMs,
                solverQueryMs,
                solverTotalMs,
                depBudget,
                workerMemBytes,
                workerTasks,
                workspaceBytes,
                reportBytes,
                graceMs
        );
    }

    private static List<SliceRequestSpec> materializeAndValidateSliceRequests(
            List<SliceRequestSpec> rawRequests,
            AnalysisSettings effectiveAnalysis,
            LimitsSettings effectiveLimits) {
        if (rawRequests == null || rawRequests.isEmpty()) {
            return List.of();
        }
        Set<String> seenIds = new HashSet<>();
        List<SliceRequestSpec> materialized = new ArrayList<>(rawRequests.size());
        for (SliceRequestSpec req : rawRequests) {
            if (!seenIds.add(req.requestId())) {
                throw new ContractValidationException("Duplicate slice_requests request_id: " + req.requestId());
            }
            validateScopeStructure(req.scope(), false);
            validateSeedScopeCompatibility(req.seed(), req.scope());

            if (req.scope().kind() == ScopeKind.DECOMPILER_LOCAL && req.relations() != SliceRelations.DATA) {
                throw new ContractValidationException(
                        "DECOMPILER_LOCAL slice_request requires relations=DATA, got: " + req.relations());
            }
            if (req.scope().kind() == ScopeKind.CONTEXT
                    && req.scope().contextId().callStringHex().size() > effectiveAnalysis.callStringK()) {
                throw new ContractValidationException(
                        "slice_request context call_string_hex length exceeds analysis.call_string_k");
            }

            int budget = req.workBudget() != null ? req.workBudget() : effectiveLimits.dependencyWorkBudget();
            if (budget < 1 || budget > effectiveLimits.dependencyWorkBudget()) {
                throw new ContractValidationException(
                        "slice_request work_budget must be in [1, limits.dependency_work_budget], got: " + budget);
            }

            materialized.add(new SliceRequestSpec(
                    req.requestId(),
                    req.seed(),
                    req.direction(),
                    req.relations(),
                    req.scope(),
                    budget
            ));
        }
        return List.copyOf(materialized);
    }

    private static void validateScopeStructure(ScopeId scope, boolean allowRun) {
        if (scope == null) {
            throw new ContractValidationException("scope must not be null");
        }
        switch (scope.kind()) {
            case RUN -> {
                if (!allowRun) {
                    throw new ContractValidationException("RUN scope is not permitted in slice_requests");
                }
                if (scope.functionId() != null || scope.contextId() != null) {
                    throw new ContractValidationException("RUN scope must not carry function_id or context_id");
                }
            }
            case FUNCTION, DECOMPILER_LOCAL -> {
                if (scope.functionId() == null || scope.contextId() != null) {
                    throw new ContractValidationException(
                            scope.kind() + " scope requires function_id and must omit context_id");
                }
            }
            case CONTEXT -> {
                if (scope.contextId() == null || scope.functionId() != null) {
                    throw new ContractValidationException(
                            "CONTEXT scope requires context_id and must omit function_id");
                }
            }
            default -> throw new ContractValidationException("Unsupported scope kind: " + scope.kind());
        }
    }

    private static void validateSeedScopeCompatibility(SliceSeedSelector seed, ScopeId scope) {
        boolean isNativeSeed = seed instanceof SliceSeedSelector.NativeOpSeed;
        boolean isDecompilerScope = scope.kind() == ScopeKind.DECOMPILER_LOCAL;
        if (isNativeSeed && isDecompilerScope) {
            throw new ContractValidationException("Native seed cannot target DECOMPILER_LOCAL scope");
        }
        if (!isNativeSeed && !isDecompilerScope) {
            throw new ContractValidationException("Decompiler seed requires DECOMPILER_LOCAL scope");
        }
    }

    private static void validateResources(Resources resources) {
        if (resources == null) {
            throw new ContractValidationException("resources must not be null");
        }
        if (resources.wallTimeMs() != null && resources.wallTimeMs() < 0) {
            throw new ContractValidationException("resources.wall_time_ms must be >= 0");
        }
        if (resources.peakMemoryBytes() != null && resources.peakMemoryBytes() < 0) {
            throw new ContractValidationException("resources.peak_memory_bytes must be >= 0");
        }
        if (resources.workspaceBytes() != null && resources.workspaceBytes() < 0) {
            throw new ContractValidationException("resources.workspace_bytes must be >= 0");
        }
    }

    private static void validateBodySections(
            ExecutionSummary exec,
            OverallAssessment explicitAssessment,
            ScopeSection scope,
            NativeSection nativeSection,
            DependenciesSection dependenciesSection,
            List<SliceResultEntry> slices,
            List<CheckerResultEntry> checkers,
            List<Diagnostic> diagnostics) {
        Set<String> validDiagnosticIds = validateDiagnostics(diagnostics);

        if (exec.outcome() == ExecutionOutcome.FAILED || exec.outcome() == ExecutionOutcome.ABORTED) {
            if (nativeSection != null || dependenciesSection != null || !slices.isEmpty() || !checkers.isEmpty()) {
                throw new ContractValidationException(
                        exec.outcome() + " report must have null native/dependencies and empty slices/checkers");
            }
            if (explicitAssessment != null && explicitAssessment != OverallAssessment.NOT_ASSESSED) {
                throw new ContractValidationException(exec.outcome() + " report must have assessment=NOT_ASSESSED");
            }
            return;
        }

        if (nativeSection == null || dependenciesSection == null) {
            throw new ContractValidationException("SUCCESS report requires non-null native and dependencies sections");
        }
        validateNativeSection(nativeSection, validDiagnosticIds);
        validateDependenciesSection(dependenciesSection, validDiagnosticIds);
        validateSlices(slices, validDiagnosticIds);
        validateCheckers(checkers, validDiagnosticIds);

        OverallAssessment computed = computeOverallAssessment(
                exec.outcome(), nativeSection, dependenciesSection, slices, checkers);
        if (explicitAssessment != null && explicitAssessment != computed) {
            throw new ContractValidationException(
                    "assessment mismatch: expected " + computed + ", got " + explicitAssessment);
        }
        ExecutionReasonCode expectedReason = switch (computed) {
            case COMPLETE -> ExecutionReasonCode.COMPLETED;
            case INCOMPLETE -> ExecutionReasonCode.INCOMPLETE_ASSESSMENT;
            case NOT_ASSESSED -> ExecutionReasonCode.NOT_ASSESSED;
        };
        if (exec.reasonCode() != expectedReason) {
            throw new ContractValidationException(
                    "SUCCESS reason_code mismatch: expected " + expectedReason + ", got " + exec.reasonCode());
        }
    }

    private static Set<String> validateDiagnostics(List<Diagnostic> diagnostics) {
        Set<String> ids = new HashSet<>();
        for (Diagnostic d : diagnostics) {
            if (!DIAG_ID_PATTERN.matcher(d.diagnosticId()).matches()) {
                throw new ContractValidationException("Invalid diagnostic_id: " + d.diagnosticId());
            }
            if (!ids.add(d.diagnosticId())) {
                throw new ContractValidationException("Duplicate diagnostic_id: " + d.diagnosticId());
            }
            if (d.scopeId() != null) {
                validateScopeStructure(d.scopeId(), true);
            }
        }
        return ids;
    }

    private static void validateNativeSection(NativeSection nativeSection, Set<String> validDiagnosticIds) {
        OverallAssessment computed = computeNativeAssessment(nativeSection.obligations());
        if (nativeSection.assessment() != computed) {
            throw new ContractValidationException(
                    "native.assessment mismatch: expected " + computed + ", got " + nativeSection.assessment());
        }
        for (NativeObligation obligation : nativeSection.obligations()) {
            requireDiagnosticRefsExist(obligation.diagnosticIds(), validDiagnosticIds, "native.obligations");
        }
        if (nativeSection.encounteredUniqueOpCount() < 0
                || nativeSection.supportedEvaluatedOpCount() < 0
                || nativeSection.unresolvedControlFlowCount() < 0) {
            throw new ContractValidationException("native counts must be >= 0");
        }
        if (nativeSection.supportedEvaluatedOpCount() > nativeSection.encounteredUniqueOpCount()) {
            throw new ContractValidationException(
                    "supported_evaluated_op_count cannot exceed encountered_unique_op_count");
        }
        requireSortedDistinctStrings(nativeSection.encounteredUniqueOpcodes(), "encountered_unique_opcodes");
        requireSortedDistinctStrings(nativeSection.supportedEvaluatedOpcodes(), "supported_evaluated_opcodes");
    }

    private static void validateDependenciesSection(
            DependenciesSection deps, Set<String> validDiagnosticIds) {
        if (deps.capabilities().size() != CapabilityId.values().length) {
            throw new ContractValidationException("dependencies.capabilities must contain exactly 6 entries");
        }
        EnumSet<CapabilityId> seen = EnumSet.noneOf(CapabilityId.class);
        boolean anyRequiredNotComplete = false;
        boolean allNotEvaluated = true;
        for (CapabilityStatus cap : deps.capabilities()) {
            if (cap == null || !seen.add(cap.id())) {
                throw new ContractValidationException("Duplicate or null dependency capability");
            }
            requireDiagnosticRefsExist(cap.diagnosticIds(), validDiagnosticIds, "dependencies.capabilities");
            if (!cap.qualified() && cap.assessment() == ComponentAssessment.COMPLETE) {
                throw new ContractValidationException(
                        "Unqualified capability cannot report COMPLETE: " + cap.id());
            }
            if (cap.required() && cap.assessment() != ComponentAssessment.COMPLETE) {
                anyRequiredNotComplete = true;
            }
            if (cap.assessment() != ComponentAssessment.NOT_EVALUATED) {
                allNotEvaluated = false;
            }
        }
        switch (deps.assessment()) {
            case COMPLETE -> {
                if (anyRequiredNotComplete) {
                    throw new ContractValidationException(
                            "dependencies.assessment=COMPLETE requires all required capabilities COMPLETE");
                }
            }
            case NOT_ASSESSED -> {
                if (!allNotEvaluated) {
                    throw new ContractValidationException(
                            "dependencies.assessment=NOT_ASSESSED requires all capabilities NOT_EVALUATED");
                }
            }
            case INCOMPLETE -> {
                if (!anyRequiredNotComplete) {
                    throw new ContractValidationException(
                            "dependencies.assessment=INCOMPLETE requires an incomplete required capability");
                }
            }
            default -> throw new ContractValidationException("Unexpected dependencies.assessment");
        }
    }

    private static void validateSlices(List<SliceResultEntry> slices, Set<String> validDiagnosticIds) {
        Set<String> seenRequestIds = new HashSet<>();
        for (SliceResultEntry slice : slices) {
            if (!seenRequestIds.add(slice.requestId())) {
                throw new ContractValidationException("Duplicate slice request_id: " + slice.requestId());
            }
            validateScopeStructure(slice.scope(), false);
            requireDiagnosticRefsExist(slice.diagnosticIds(), validDiagnosticIds, "slices");
            boolean evaluated = slice.assessment() == ComponentAssessment.COMPLETE
                    || slice.assessment() == ComponentAssessment.INCOMPLETE;
            if (evaluated && !(slice.seed() instanceof SliceMemberId)) {
                throw new ContractValidationException(
                        "Evaluated slice must carry resolved SliceMemberId seed: " + slice.requestId());
            }
            int memberCount = slice.members().size();
            for (SliceEdge edge : slice.edges()) {
                if (edge.fromIndex() < 0 || edge.fromIndex() >= memberCount
                        || edge.toIndex() < 0 || edge.toIndex() >= memberCount) {
                    throw new ContractValidationException(
                            "Slice edge index out of bounds in slice: " + slice.requestId());
                }
                validateScopeStructure(edge.scopeId(), true);
                requireDiagnosticRefsExist(edge.diagnosticIds(), validDiagnosticIds, "slices.edges");
            }
        }
    }

    private static void validateCheckers(List<CheckerResultEntry> checkers, Set<String> validDiagnosticIds) {
        Set<String> seenIds = new HashSet<>();
        for (CheckerResultEntry checker : checkers) {
            if (!seenIds.add(checker.checkerId())) {
                throw new ContractValidationException("Duplicate checker_id in checkers[]: " + checker.checkerId());
            }
            requireDiagnosticRefsExist(checker.diagnosticIds(), validDiagnosticIds, "checkers");
            if ((checker.assessment() == ComponentAssessment.NOT_EVALUATED
                    || checker.assessment() == ComponentAssessment.ERROR)
                    && !checker.observations().isEmpty()) {
                throw new ContractValidationException(
                        "Checker with assessment=" + checker.assessment() + " must have zero observations");
            }
            for (Observation obs : checker.observations()) {
                if (!OBS_ID_PATTERN.matcher(obs.observationId()).matches()) {
                    throw new ContractValidationException("Invalid observation_id: " + obs.observationId());
                }
                if (checker.assessment() == ComponentAssessment.COMPLETE
                        && obs.evidenceKind() == EvidenceKind.INDETERMINATE) {
                    throw new ContractValidationException(
                            "COMPLETE checker cannot emit INDETERMINATE observation: " + checker.checkerId());
                }
                requireDiagnosticRefsExist(obs.diagnosticIds(), validDiagnosticIds, "checkers.observations");
            }
        }
    }

    private static void requireDiagnosticRefsExist(
            List<String> refs, Set<String> validDiagnosticIds, String location) {
        for (String ref : refs) {
            if (!validDiagnosticIds.contains(ref)) {
                throw new ContractValidationException(
                        "Dangling diagnostic_id reference '" + ref + "' in " + location);
            }
        }
    }

    private static void requireSortedDistinctStrings(List<String> values, String fieldName) {
        for (int i = 0; i < values.size(); i++) {
            String cur = values.get(i);
            if (cur.isBlank()) {
                throw new ContractValidationException(fieldName + " contains blank element");
            }
            if (i > 0 && values.get(i - 1).compareTo(cur) >= 0) {
                throw new ContractValidationException(fieldName + " must be strictly sorted and distinct");
            }
        }
    }

    private static void requireRange(long value, long min, long max, String fieldName) {
        if (value < min || value > max) {
            throw new ContractValidationException(
                    fieldName + " out of range [" + min + ", " + max + "], got: " + value);
        }
    }

    private static void requireSha256(String value, String fieldName) {
        if (value == null || !Identities.SHA256_PATTERN.matcher(value).matches()) {
            throw new ContractValidationException(fieldName + " must be 64 lowercase hex chars, got: " + value);
        }
    }

    private static void requireNonNullSha256IfPresent(String value, String fieldName) {
        if (value != null) {
            requireSha256(value, fieldName);
        }
    }

    private static NativeSection canonicalizeNative(NativeSection nativeSection) {
        List<NativeObligation> sortedObligations = nativeSection.obligations().stream()
                .map(o -> new NativeObligation(o.id(), o.status(), sortStrings(o.diagnosticIds())))
                .sorted(Comparator.comparingInt(o -> o.id().ordinal()))
                .toList();
        return new NativeSection(
                nativeSection.assessment(),
                sortedObligations,
                nativeSection.encounteredUniqueOpcodes().stream().distinct().sorted().toList(),
                nativeSection.supportedEvaluatedOpcodes().stream().distinct().sorted().toList(),
                nativeSection.encounteredUniqueOpCount(),
                nativeSection.supportedEvaluatedOpCount(),
                nativeSection.unresolvedControlFlowCount()
        );
    }

    private static DependenciesSection canonicalizeDependencies(DependenciesSection deps) {
        List<CapabilityStatus> sortedCaps = deps.capabilities().stream()
                .map(c -> new CapabilityStatus(
                        c.id(), c.qualified(), c.required(), c.scopeSummary(), c.assessment(),
                        sortStrings(c.diagnosticIds())))
                .sorted(Comparator.comparingInt(c -> c.id().ordinal()))
                .toList();
        return new DependenciesSection(deps.assessment(), sortedCaps);
    }

    private static List<SliceResultEntry> canonicalizeSlices(List<SliceResultEntry> slices) {
        Comparator<SliceEdge> edgeComparator = Comparator
                .comparingInt(SliceEdge::fromIndex)
                .thenComparingInt(SliceEdge::toIndex)
                .thenComparing(e -> e.kind().name())
                .thenComparing(e -> e.origin().name())
                .thenComparing(SliceEdge::scopeId)
                .thenComparing(e -> e.qualification().name());

        return slices.stream()
                .map(s -> new SliceResultEntry(
                        s.requestId(),
                        s.seed(),
                        s.direction(),
                        s.relations(),
                        s.scope(),
                        s.assessment(),
                        s.members(),
                        s.edges().stream()
                                .map(e -> new SliceEdge(
                                        e.fromIndex(), e.toIndex(), e.kind(), e.origin(),
                                        e.scopeId(), e.qualification(), sortStrings(e.diagnosticIds())))
                                .sorted(edgeComparator)
                                .toList(),
                        sortStrings(s.diagnosticIds())))
                .sorted(Comparator.comparing(SliceResultEntry::requestId))
                .toList();
    }

    private static List<CheckerResultEntry> canonicalizeCheckers(List<CheckerResultEntry> checkers) {
        Comparator<Observation> obsComparator = Comparator
                .comparing(Observation::locationId)
                .thenComparing(Observation::contextId, Comparator.nullsFirst(Comparator.naturalOrder()))
                .thenComparing(o -> o.evidenceKind().name())
                .thenComparing(Observation::canonicalEvidenceKey);

        return checkers.stream()
                .map(c -> new CheckerResultEntry(
                        c.checkerId(),
                        c.version(),
                        c.assessment(),
                        c.scopeNote(),
                        sortStrings(c.diagnosticIds()),
                        c.observations().stream()
                                .map(o -> new Observation(
                                        o.observationId(), o.evidenceKind(), o.cwe(), o.locationId(),
                                        o.contextId(), o.canonicalEvidenceKey(), o.message(),
                                        sortStrings(o.diagnosticIds())))
                                .sorted(obsComparator)
                                .toList()))
                .sorted(Comparator.comparing(CheckerResultEntry::checkerId))
                .toList();
    }

    private static List<Diagnostic> canonicalizeDiagnostics(List<Diagnostic> diagnostics) {
        return diagnostics.stream()
                .sorted(Comparator
                        .comparing((Diagnostic d) -> d.code().name())
                        .thenComparing(Diagnostic::diagnosticId))
                .toList();
    }

    private static List<String> sortStrings(List<String> input) {
        return input.stream().distinct().sorted().toList();
    }
}
