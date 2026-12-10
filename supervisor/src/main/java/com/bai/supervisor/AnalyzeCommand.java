package com.bai.supervisor;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.Resources;
import com.bai.contract.ContractValidator;
import com.bai.contract.ContractValidator.ContractValidationException;
import com.bai.contract.ProfileManifest;
import com.bai.contract.RuntimePins;
import com.bai.contract.RuntimePins.Pin;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StdoutInvocationStatus;
import com.bai.contract.StrictJsonCodec;
import com.bai.supervisor.PodmanContainerRunner.CommandExecutor;
import com.bai.supervisor.PodmanContainerRunner.CommandResult;
import com.bai.supervisor.PodmanContainerRunner.ContainerLaunchSpec;
import com.bai.supervisor.PodmanContainerRunner.ContainerRunOutcome;
import com.bai.supervisor.PodmanContainerRunner.DefaultCommandExecutor;
import com.bai.supervisor.PodmanContainerRunner.TerminalDecision;
import com.bai.supervisor.PodmanContainerRunner.TerminalDecisionLock;
import com.bai.supervisor.PodmanContainerRunner.UidGid;
import com.bai.supervisor.PodmanContainerRunner.UidGidProvider;
import com.bai.supervisor.ReportPublisher.PublicationResult;
import com.bai.supervisor.ReportPublisher.ReportMetadata;
import com.bai.supervisor.RunStagingManager.InputValidationException;
import com.bai.supervisor.RunStagingManager.StagedRun;
import com.bai.supervisor.RunStagingManager.StagingIoException;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Orchestrates {@code bai analyze}: strict config/profile validation, fast zero-container
 * host preflight, single-pass staging, rootless Podman execution with shutdown-hook cancellation,
 * bounded report validation/publication, and {@link StdoutInvocationStatus} emission.
 */
public final class AnalyzeCommand {

    public static final int MAX_STDOUT_STATUS_BYTES = 4096;
    private static final long MAX_CONFIG_FILE_BYTES = 4L * 1024L * 1024L;
    private static final long CONTROL_TIMEOUT_MS = 15000L;

    /**
     * Parsed arguments for {@code bai analyze}.
     */
    public record AnalyzeRequest(
            Path inputPath,
            Path configPath,
            Path outputPath,
            Path workRoot,
            Path runtimePinsPath) {
    }

    private final CommandExecutor executor;
    private final CgroupMetricsReader cgroupReader;
    private final RunStagingManager stagingManager;
    private final ReportPublisher reportPublisher;
    private final PodmanContainerRunner containerRunner;
    private final UidGidProvider uidGidProvider;
    private final Supplier<String> runIdSupplier;
    private final String engineRevision;

    /**
     * Creates an {@code AnalyzeCommand} wired to real host subsystems.
     */
    public AnalyzeCommand() {
        this(
                new DefaultCommandExecutor(),
                new CgroupMetricsReader(),
                new RunStagingManager(),
                new ReportPublisher());
    }

    private AnalyzeCommand(
            CommandExecutor executor,
            CgroupMetricsReader cgroupReader,
            RunStagingManager stagingManager,
            ReportPublisher reportPublisher) {
        this(
                executor,
                cgroupReader,
                stagingManager,
                reportPublisher,
                new PodmanContainerRunner(
                        executor,
                        cgroupReader,
                        stagingManager,
                        reportPublisher,
                        System::currentTimeMillis,
                        PodmanContainerRunner.DEFAULT_POLL_INTERVAL_MS),
                PodmanContainerRunner.defaultUidGidProvider(cgroupReader, executor),
                () -> "run-" + UUID.randomUUID(),
                VersionCommand.defaultEngineRevision());
    }

    /**
     * Creates an {@code AnalyzeCommand} with injectable dependencies for failure-injection testing.
     */
    public AnalyzeCommand(
            CommandExecutor executor,
            CgroupMetricsReader cgroupReader,
            RunStagingManager stagingManager,
            ReportPublisher reportPublisher,
            PodmanContainerRunner containerRunner,
            UidGidProvider uidGidProvider,
            Supplier<String> runIdSupplier,
            String engineRevision) {
        this.executor = Objects.requireNonNull(executor, "executor");
        this.cgroupReader = Objects.requireNonNull(cgroupReader, "cgroupReader");
        this.stagingManager = Objects.requireNonNull(stagingManager, "stagingManager");
        this.reportPublisher = Objects.requireNonNull(reportPublisher, "reportPublisher");
        this.containerRunner = Objects.requireNonNull(containerRunner, "containerRunner");
        this.uidGidProvider = Objects.requireNonNull(uidGidProvider, "uidGidProvider");
        this.runIdSupplier = Objects.requireNonNull(runIdSupplier, "runIdSupplier");
        this.engineRevision = Objects.requireNonNull(engineRevision, "engineRevision");
    }

    /**
     * Executes {@code bai analyze} with a fresh {@link TerminalDecisionLock}.
     */
    public int execute(AnalyzeRequest req, Map<String, String> env, PrintStream out, PrintStream err) {
        return execute(req, env, out, err, new TerminalDecisionLock());
    }

    /**
     * Executes {@code bai analyze} using {@code decisionLock} (injectable for deterministic cancel-race tests).
     */
    public int execute(
            AnalyzeRequest req,
            Map<String, String> env,
            PrintStream out,
            PrintStream err,
            TerminalDecisionLock decisionLock) {
        Objects.requireNonNull(req, "req");
        Objects.requireNonNull(env, "env");
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(err, "err");
        Objects.requireNonNull(decisionLock, "decisionLock");

        String runId = runIdSupplier.get();
        List<Diagnostic> preflightDiags = new ArrayList<>();

        AnalysisConfig rawConfig;
        try {
            String configJson = readConfigJson(req.configPath());
            reportPublisher.validateConfigSchema(configJson);
            rawConfig = StrictJsonCodec.readValue(configJson, AnalysisConfig.class);
        } catch (IllegalArgumentException e) {
            preflightDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONFIG_VALIDATION_FAILED, DiagnosticSeverity.ERROR, e.getMessage()));
            return publishPreflightFailure(
                    req.outputPath(),
                    new ReportMetadata(runId, null, engineRevision, null, null, null, null, emptyResources()),
                    ExecutionReasonCode.INVALID_CONFIG,
                    preflightDiags,
                    out,
                    err);
        }

        if (!ProfileManifest.embeddedProfileIds().contains(rawConfig.profileId())) {
            preflightDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.UNSUPPORTED_PROFILE,
                    DiagnosticSeverity.ERROR,
                    "Unsupported profile_id: " + rawConfig.profileId()));
            return publishPreflightFailure(
                    req.outputPath(),
                    new ReportMetadata(runId, null, engineRevision, null, null, null, null, emptyResources()),
                    ExecutionReasonCode.UNSUPPORTED_PROFILE,
                    preflightDiags,
                    out,
                    err);
        }

        ProfileManifest manifest = ProfileManifest.loadEmbedded(rawConfig.profileId());
        String manifestSha256 = ProfileManifest.embeddedManifestSha256(rawConfig.profileId());

        AnalysisConfig effectiveConfig;
        String configSha256;
        try {
            effectiveConfig = ContractValidator.validateAndMaterializeConfig(rawConfig, manifest);
            configSha256 = ContractValidator.computeConfigSha256(effectiveConfig);
        } catch (ContractValidationException e) {
            preflightDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONFIG_VALIDATION_FAILED, DiagnosticSeverity.ERROR, e.getMessage()));
            return publishPreflightFailure(
                    req.outputPath(),
                    new ReportMetadata(
                            runId, null, engineRevision, manifestSha256, null, null, null, emptyResources()),
                    ExecutionReasonCode.INVALID_CONFIG,
                    preflightDiags,
                    out,
                    err);
        }

        long maxReportBytes = effectiveConfig.limits().reportBytes();
        String ociImageRef;
        String ociImageDigest;
        try {
            Path pinsPath = VersionCommand.resolveRuntimePinsPath(req.runtimePinsPath(), env);
            RuntimePins pins = VersionCommand.loadAndValidateRuntimePins(pinsPath);
            Pin pin = VersionCommand.indexPinsByProfile(pins).get(effectiveConfig.profileId());
            if (pin == null) {
                throw new IllegalArgumentException(
                        "runtime-pins.json missing pin for profile " + effectiveConfig.profileId());
            }
            ociImageRef = pin.ociImageRef();
            ociImageDigest = VersionCommand.extractOciDigest(ociImageRef);
        } catch (IllegalArgumentException e) {
            preflightDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED, DiagnosticSeverity.ERROR, e.getMessage()));
            return publishPreflightFailure(
                    req.outputPath(),
                    maxReportBytes,
                    new ReportMetadata(
                            runId,
                            null,
                            engineRevision,
                            manifestSha256,
                            null,
                            effectiveConfig,
                            configSha256,
                            emptyResources()),
                    ExecutionReasonCode.CONTAINMENT_UNAVAILABLE,
                    preflightDiags,
                    out,
                    err);
        }

        PreflightHostResult hostCheck = checkHostContainmentForProfile(ociImageRef, preflightDiags);
        if (!hostCheck.ok()) {
            return publishPreflightFailure(
                    req.outputPath(),
                    maxReportBytes,
                    new ReportMetadata(
                            runId,
                            null,
                            engineRevision,
                            manifestSha256,
                            ociImageDigest,
                            effectiveConfig,
                            configSha256,
                            emptyResources()),
                    ExecutionReasonCode.CONTAINMENT_UNAVAILABLE,
                    preflightDiags,
                    out,
                    err);
        }

        StagedRun stagedRun;
        try {
            Path workRoot = stagingManager.resolveWorkRoot(req.workRoot(), env);
            stagedRun = stagingManager.stageRun(
                    runId,
                    req.inputPath(),
                    workRoot,
                    effectiveConfig.profileId(),
                    manifestSha256,
                    effectiveConfig);
        } catch (InputValidationException e) {
            preflightDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.INPUT_VALIDATION_FAILED, DiagnosticSeverity.ERROR, e.getMessage()));
            return publishPreflightFailure(
                    req.outputPath(),
                    maxReportBytes,
                    new ReportMetadata(
                            runId,
                            null,
                            engineRevision,
                            manifestSha256,
                            ociImageDigest,
                            effectiveConfig,
                            configSha256,
                            emptyResources()),
                    ExecutionReasonCode.INVALID_INPUT,
                    preflightDiags,
                    out,
                    err);
        } catch (StagingIoException | IllegalStateException e) {
            preflightDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.WORKER_EXECUTION_FAILED, DiagnosticSeverity.ERROR, e.getMessage()));
            return publishPreflightFailure(
                    req.outputPath(),
                    maxReportBytes,
                    new ReportMetadata(
                            runId,
                            null,
                            engineRevision,
                            manifestSha256,
                            ociImageDigest,
                            effectiveConfig,
                            configSha256,
                            emptyResources()),
                    ExecutionReasonCode.INTERNAL_ERROR,
                    preflightDiags,
                    out,
                    err);
        }

        Thread shutdownHook = new Thread(
                () -> decisionLock.tryDecide(TerminalDecision.CANCELLED),
                "bai-cancel-" + runId);
        boolean hookRegistered = registerShutdownHook(shutdownHook);

        ContainerRunOutcome outcome;
        try {
            ContainerLaunchSpec launchSpec = new ContainerLaunchSpec(
                    runId,
                    ociImageRef,
                    manifestSha256,
                    effectiveConfig,
                    stagedRun,
                    hostCheck.selinuxEnforcing(),
                    hostCheck.uidGid().uid(),
                    hostCheck.uidGid().gid());
            outcome = containerRunner.runContainer(launchSpec, decisionLock);
        } finally {
            if (hookRegistered) {
                unregisterShutdownHook(shutdownHook);
            }
        }

        ReportMetadata metadata = new ReportMetadata(
                runId,
                stagedRun.artifactSha256(),
                engineRevision,
                manifestSha256,
                ociImageDigest,
                effectiveConfig,
                configSha256,
                outcome.resources());

        PublicationResult pub = reportPublisher.publishReport(
                req.outputPath(),
                maxReportBytes,
                metadata,
                outcome.preservedCandidate(),
                outcome.authoritativeExecution(),
                outcome.diagnostics());
        emitStatusAndDiagnostics(runId, pub, out, err);
        return pub.exitCode();
    }

    private PreflightHostResult checkHostContainmentForProfile(
            String ociImageRef, List<Diagnostic> diagnostics) {
        UidGid uidGid;
        try {
            uidGid = uidGidProvider.currentUidGid();
            if (uidGid.uid() <= 0) {
                diagnostics.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Refusing to run rootless containment under UID " + uidGid.uid()));
                return new PreflightHostResult(false, null, false);
            }
        } catch (IOException e) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Unable to resolve host UID/GID: " + e.getMessage()));
            return new PreflightHostResult(false, null, false);
        }

        try {
            CommandResult info = executor.runCommand(
                    List.of("podman", "info", "--format", "{{.Host.Security.Rootless}}"),
                    CONTROL_TIMEOUT_MS);
            if (info.exitCode() != 0 || !"true".equalsIgnoreCase(info.stdout().trim())) {
                diagnostics.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Rootless podman unavailable (exit=" + info.exitCode() + ")"));
                return new PreflightHostResult(false, uidGid, false);
            }
        } catch (IOException e) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Podman unavailable: " + e.getMessage()));
            return new PreflightHostResult(false, uidGid, false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Interrupted checking rootless podman"));
            return new PreflightHostResult(false, uidGid, false);
        }

        var delegation = cgroupReader.checkDelegation();
        if (!delegation.cgroupV2Memory() || !delegation.cgroupV2Pids()) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "cgroup v2 memory and pids controllers must be delegated (memory="
                            + delegation.cgroupV2Memory() + ", pids=" + delegation.cgroupV2Pids() + ")"));
            return new PreflightHostResult(false, uidGid, false);
        }

        boolean selinuxEnforcing = probeSelinuxEnforcing();

        try {
            CommandResult imgRes = executor.runCommand(
                    List.of("podman", "image", "exists", ociImageRef), CONTROL_TIMEOUT_MS);
            if (imgRes.exitCode() != 0) {
                diagnostics.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Pinned OCI image is not present locally (no pull): " + ociImageRef));
                return new PreflightHostResult(false, uidGid, selinuxEnforcing);
            }
        } catch (IOException e) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Failed checking local OCI image: " + e.getMessage()));
            return new PreflightHostResult(false, uidGid, selinuxEnforcing);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Interrupted checking local OCI image"));
            return new PreflightHostResult(false, uidGid, selinuxEnforcing);
        }

        return new PreflightHostResult(true, uidGid, selinuxEnforcing);
    }

    private boolean probeSelinuxEnforcing() {
        if (cgroupReader.isSelinuxEnforcing()) {
            return true;
        }
        try {
            CommandResult res = executor.runCommand(List.of("getenforce"), CONTROL_TIMEOUT_MS);
            return res.exitCode() == 0 && "Enforcing".equalsIgnoreCase(res.stdout().trim());
        } catch (IOException ignored) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private int publishPreflightFailure(
            Path outputPath,
            ReportMetadata metadata,
            ExecutionReasonCode reasonCode,
            List<Diagnostic> diags,
            PrintStream out,
            PrintStream err) {
        return publishPreflightFailure(
                outputPath,
                ReportPublisher.DEFAULT_FALLBACK_REPORT_BYTES,
                metadata,
                reasonCode,
                diags,
                out,
                err);
    }

    private int publishPreflightFailure(
            Path outputPath,
            long maxReportBytes,
            ReportMetadata metadata,
            ExecutionReasonCode reasonCode,
            List<Diagnostic> diags,
            PrintStream out,
            PrintStream err) {
        PublicationResult pub = reportPublisher.publishReport(
                outputPath,
                maxReportBytes,
                metadata,
                null,
                new ExecutionSummary(ExecutionOutcome.FAILED, reasonCode),
                diags);
        emitStatusAndDiagnostics(metadata.runId(), pub, out, err);
        return pub.exitCode();
    }

    private static String readConfigJson(Path configPath) {
        if (configPath == null) {
            throw new IllegalArgumentException("Missing --config path");
        }
        if (Files.isSymbolicLink(configPath) || !Files.isRegularFile(configPath, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("Config path must be an existing regular file: " + configPath);
        }
        try {
            long size = Files.size(configPath);
            if (size <= 0L || size > MAX_CONFIG_FILE_BYTES) {
                throw new IllegalArgumentException("Config file size out of bounds: " + size);
            }
            return Files.readString(configPath, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalArgumentException("Failed to read config file " + configPath + ": " + e.getMessage(), e);
        }
    }

    private static void emitStatusAndDiagnostics(
            String runId, PublicationResult pub, PrintStream out, PrintStream err) {
        String reportPathStr = pub.reportPath() != null ? pub.reportPath().toString() : null;
        StdoutInvocationStatus status = new StdoutInvocationStatus(
                1,
                runId,
                "analyze",
                pub.exitCode(),
                pub.outcome(),
                pub.reasonCode(),
                pub.assessment(),
                reportPathStr,
                pub.diagnostics().size());
        writeBoundedInvocationStatus(out, status);
        for (Diagnostic d : pub.diagnostics()) {
            err.println("[" + d.severity() + "] " + d.code() + ": " + d.message());
        }
    }

    /**
     * Serializes {@link StdoutInvocationStatus} to {@code out}, guaranteeing {@code <= 4096} UTF-8 bytes.
     */
    static void writeBoundedInvocationStatus(PrintStream out, StdoutInvocationStatus status) {
        String json = StrictJsonCodec.writeCompactJson(status);
        if (json.getBytes(StandardCharsets.UTF_8).length > MAX_STDOUT_STATUS_BYTES) {
            StdoutInvocationStatus bounded = new StdoutInvocationStatus(
                    status.schemaVersion(),
                    status.runId(),
                    status.command(),
                    status.exitCode(),
                    status.executionOutcome(),
                    status.reasonCode(),
                    status.assessment(),
                    null,
                    status.diagnosticCount());
            json = StrictJsonCodec.writeCompactJson(bounded);
        }
        out.println(json);
    }

    private static Resources emptyResources() {
        return new Resources(null, null, null);
    }

    private static boolean registerShutdownHook(Thread hook) {
        try {
            Runtime.getRuntime().addShutdownHook(hook);
            return true;
        } catch (IllegalStateException ignored) {
            return false;
        }
    }

    private static void unregisterShutdownHook(Thread hook) {
        try {
            Runtime.getRuntime().removeShutdownHook(hook);
        } catch (IllegalStateException ignored) {
            // Shutdown already in progress
        }
    }

    private record PreflightHostResult(boolean ok, UidGid uidGid, boolean selinuxEnforcing) {
    }
}
