package com.bai.util;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.WorkerRequest;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;
import java.time.Instant;
import java.util.Objects;

/**
 * Per-run scoped state holder for {@link ProfileManifest}, effective {@link AnalysisConfig},
 * {@link DiagnosticCollector}, {@link ObligationTracker}, {@link GhidraAbiAdapter},
 * {@link TaskMonitor}, provenance metadata, and strict-vs-legacy mode flag (§5).
 */
public class RunSession {

    private final String runId;
    private final String artifactSha256;
    private final String manifestSha256;
    private final ProfileManifest profileManifest;
    private final AnalysisConfig effectiveConfig;
    private final DiagnosticCollector diagnosticCollector;
    private final ObligationTracker obligationTracker;
    private final TaskMonitor taskMonitor;
    private final boolean strictMode;
    private final Instant startedAt;
    private final long startedNanoTime;

    private volatile Instant finishedAt;
    private volatile GhidraAbiAdapter abiAdapter;
    private volatile Function entryFunction;
    private volatile String ghidraRevision;
    private volatile String importSnapshotId;
    private volatile boolean analyzingStarted;
    private volatile boolean preAnalysisFailed;
    private volatile ExecutionReasonCode preAnalysisFailureReason;
    private volatile String preAnalysisFailureMessage;

    private RunSession(
            String runId,
            String artifactSha256,
            String manifestSha256,
            ProfileManifest profileManifest,
            AnalysisConfig effectiveConfig,
            DiagnosticCollector diagnosticCollector,
            ObligationTracker obligationTracker,
            TaskMonitor taskMonitor,
            boolean strictMode) {
        this.runId = runId;
        this.artifactSha256 = artifactSha256;
        this.manifestSha256 = manifestSha256;
        this.profileManifest = Objects.requireNonNull(profileManifest, "profileManifest");
        this.effectiveConfig = Objects.requireNonNull(effectiveConfig, "effectiveConfig");
        this.obligationTracker = Objects.requireNonNull(obligationTracker, "obligationTracker");
        this.diagnosticCollector = Objects.requireNonNull(diagnosticCollector, "diagnosticCollector");
        this.diagnosticCollector.setObligationTracker(this.obligationTracker);
        this.taskMonitor = taskMonitor != null ? taskMonitor : TaskMonitor.DUMMY;
        this.strictMode = strictMode;
        this.startedAt = Instant.now();
        this.startedNanoTime = System.nanoTime();
    }

    /**
     * Creates a strict worker {@link RunSession} from a validated {@link WorkerRequest} and {@link ProfileManifest}.
     */
    public static RunSession forStrictRun(
            WorkerRequest request, ProfileManifest manifest, TaskMonitor monitor) {
        Objects.requireNonNull(request, "request");
        Objects.requireNonNull(manifest, "manifest");
        ObligationTracker tracker = new ObligationTracker();
        DiagnosticCollector collector = new DiagnosticCollector(tracker);
        return new RunSession(
                request.runId(),
                request.artifactSha256(),
                request.manifestSha256(),
                manifest,
                request.effectiveConfig(),
                collector,
                tracker,
                monitor,
                true);
    }

    /**
     * Creates a {@link RunSession} for programmatic or test execution with an explicit strict-vs-legacy flag.
     */
    public static RunSession create(
            ProfileManifest manifest,
            AnalysisConfig effectiveConfig,
            boolean strictMode,
            TaskMonitor monitor) {
        Objects.requireNonNull(manifest, "manifest");
        Objects.requireNonNull(effectiveConfig, "effectiveConfig");
        ObligationTracker tracker = new ObligationTracker();
        DiagnosticCollector collector = new DiagnosticCollector(tracker);
        String manifestHash = ProfileManifest.embeddedProfileIds().contains(manifest.profileId())
                ? ProfileManifest.embeddedManifestSha256(manifest.profileId())
                : null;
        return new RunSession(
                null,
                null,
                manifestHash,
                manifest,
                effectiveConfig,
                collector,
                tracker,
                monitor,
                strictMode);
    }

    public String getRunId() {
        return runId;
    }

    public String getArtifactSha256() {
        return artifactSha256;
    }

    public String getManifestSha256() {
        return manifestSha256;
    }

    public ProfileManifest getProfileManifest() {
        return profileManifest;
    }

    public AnalysisConfig getEffectiveConfig() {
        return effectiveConfig;
    }

    public DiagnosticCollector getDiagnosticCollector() {
        return diagnosticCollector;
    }

    public ObligationTracker getObligationTracker() {
        return obligationTracker;
    }

    public TaskMonitor getTaskMonitor() {
        return taskMonitor;
    }

    public boolean isStrictMode() {
        return strictMode;
    }

    public Instant getStartedAt() {
        return startedAt;
    }

    public Instant getFinishedAt() {
        return finishedAt;
    }

    /**
     * Marks run completion timestamp (idempotent).
     */
    public void markFinished() {
        if (this.finishedAt == null) {
            this.finishedAt = Instant.now();
        }
    }

    /**
     * Returns elapsed run duration in milliseconds based on monotonic clock.
     */
    public long getElapsedMillis() {
        return Math.max(0L, (System.nanoTime() - startedNanoTime) / 1_000_000L);
    }

    /**
     * Returns {@code true} when {@code analysis.enable_z3} is enabled in {@link #getEffectiveConfig()}.
     */
    public boolean isZ3Enabled() {
        return effectiveConfig.analysis() != null
                && Boolean.TRUE.equals(effectiveConfig.analysis().enableZ3());
    }

    /**
     * Returns {@code true} when writable globals should be seeded from initialized image bytes
     * ({@code C_MAIN} or legacy non-strict mode), or {@code false} for strict {@code GENERIC} {@code TOP}.
     */
    public boolean isWritableGlobalsImageBytes() {
        return effectiveConfig.entryMode() == EntryMode.C_MAIN || !strictMode;
    }

    public GhidraAbiAdapter getAbiAdapter() {
        return abiAdapter;
    }

    public void setAbiAdapter(GhidraAbiAdapter abiAdapter) {
        this.abiAdapter = abiAdapter;
    }

    public Function getEntryFunction() {
        return entryFunction;
    }

    public void setEntryFunction(Function entryFunction) {
        this.entryFunction = entryFunction;
    }

    public String getGhidraRevision() {
        return ghidraRevision;
    }

    public String getImportSnapshotId() {
        return importSnapshotId;
    }

    /**
     * Stamps {@code ghidraRevision} and computes {@code importSnapshotId} when artifact and manifest
     * SHA-256 hashes are available.
     */
    public void stampImportMetadata(String ghidraRevision) {
        if (ghidraRevision == null || ghidraRevision.isBlank()) {
            throw new IllegalArgumentException("ghidraRevision must be non-blank");
        }
        this.ghidraRevision = ghidraRevision;
        if (artifactSha256 != null && manifestSha256 != null) {
            this.importSnapshotId = StatusEnums.computeImportSnapshotId(
                    artifactSha256, manifestSha256, ghidraRevision);
        }
    }

    /**
     * Stamps explicit {@code ghidraRevision} and {@code importSnapshotId}.
     */
    public void stampImportMetadata(String ghidraRevision, String importSnapshotId) {
        if (ghidraRevision == null || ghidraRevision.isBlank()) {
            throw new IllegalArgumentException("ghidraRevision must be non-blank");
        }
        this.ghidraRevision = ghidraRevision;
        this.importSnapshotId = importSnapshotId;
    }

    public boolean isAnalyzingStarted() {
        return analyzingStarted;
    }

    /**
     * Records transition into {@code ANALYZING}, marking {@code SOLVER} as {@code NOT_EVALUATED}
     * with {@link DiagnosticCode#SOLVER_DISABLED} if Z3 is disabled by configuration.
     */
    public void markAnalyzingStarted() {
        this.analyzingStarted = true;
        if (!isZ3Enabled()) {
            var diag = diagnosticCollector.emit(
                    DiagnosticCode.SOLVER_DISABLED,
                    DiagnosticSeverity.INFO,
                    "Z3 constraint solver is disabled by configuration");
            obligationTracker.markNotEvaluated(NativeObligationId.SOLVER, diag.diagnosticId());
        }
    }

    /**
     * Records a pre-analysis validation failure from {@code BinAbsInspectorPreAnalysis}.
     */
    public void recordPreAnalysisFailure(ExecutionReasonCode reasonCode, String message) {
        this.preAnalysisFailed = true;
        this.preAnalysisFailureReason = Objects.requireNonNull(reasonCode, "reasonCode");
        this.preAnalysisFailureMessage = message;
    }

    public boolean isPreAnalysisFailed() {
        return preAnalysisFailed;
    }

    public ExecutionReasonCode getPreAnalysisFailureReason() {
        return preAnalysisFailureReason;
    }

    public String getPreAnalysisFailureMessage() {
        return preAnalysisFailureMessage;
    }
}
