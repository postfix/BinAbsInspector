package com.bai.supervisor;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.SliceRequestSpec;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.Resources;
import com.bai.contract.SliceSeedSelector;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.ScopeKind;
import com.bai.contract.WorkerCandidate;
import com.bai.supervisor.ReportPublisher.MalformedCandidateException;
import com.bai.supervisor.ReportPublisher.ReportLimitExceededException;
import com.bai.supervisor.RunStagingManager.StagedRun;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Executes and monitors a single rootless Podman worker container, enforces the single-owner
 * {@link TerminalDecisionLock}, samples live cgroup {@code memory.peak} and {@code workspace_bytes},
 * owns non-zero exit {@code .prescript-started}/stderr classification and sacrificial decompiler OOM
 * correlation, and guarantees container and staging cleanup in {@code finally}.
 */
public final class PodmanContainerRunner {

    public static final int RING_BUFFER_BYTES = 256 * 1024;
    public static final long DEFAULT_POLL_INTERVAL_MS = 250L;
    private static final long CONTROL_CMD_TIMEOUT_MS = 15000L;

    /**
     * Result of a short-lived host/Podman control command.
     */
    public record CommandResult(int exitCode, String stdout, String stderr) {
    }

    /**
     * Abstraction over a running container process for testability and failure injection.
     */
    public interface ContainerProcess {
        InputStream stdout();

        InputStream stderr();

        boolean isAlive();

        boolean waitFor(long timeoutMs) throws InterruptedException;

        int waitFor() throws InterruptedException;

        void destroyForcibly();
    }

    /**
     * Abstraction over host command and container process execution.
     */
    public interface CommandExecutor {
        CommandResult runCommand(List<String> command, long timeoutMs) throws IOException, InterruptedException;

        ContainerProcess startContainer(List<String> command) throws IOException;
    }

    /**
     * Host UID/GID pair used for {@code --userns=keep-id --user <uid>:<gid>}.
     */
    public record UidGid(int uid, int gid) {
    }

    /**
     * Abstraction providing the invoking host UID and GID.
     */
    public interface UidGidProvider {
        UidGid currentUidGid() throws IOException;
    }

    /**
     * Monotonic millisecond clock abstraction.
     */
    public interface ClockMillis {
        long nowMillis();
    }

    /**
     * All parameters required to launch and supervise one worker container.
     */
    public record ContainerLaunchSpec(
            String runId,
            String ociImageRef,
            String manifestSha256,
            AnalysisConfig effectiveConfig,
            StagedRun stagedRun,
            boolean selinuxEnforcing,
            int hostUid,
            int hostGid) {

        public String containerName() {
            return "bai-" + runId;
        }
    }

    /**
     * Terminal states competing for single-owner decision under {@link TerminalDecisionLock}.
     */
    public enum TerminalDecision {
        NORMAL_EXIT,
        NON_ZERO_EXIT,
        DEADLINE_EXCEEDED,
        CANCELLED,
        WORKSPACE_LIMIT_EXCEEDED,
        LAUNCH_FAILED
    }

    /**
     * Single-owner lock ensuring at most one terminal decision wins concurrent abort/exit races.
     */
    public static final class TerminalDecisionLock {

        private TerminalDecision winner;

        /**
         * Attempts to claim terminal ownership with {@code candidate}; returns {@code true} iff this call won.
         */
        public synchronized boolean tryDecide(TerminalDecision candidate) {
            Objects.requireNonNull(candidate, "candidate");
            if (winner != null) {
                return false;
            }
            winner = candidate;
            notifyAll();
            return true;
        }

        /**
         * Returns the winning decision, or {@code null} if none has been recorded yet.
         */
        public synchronized TerminalDecision get() {
            return winner;
        }
    }

    /**
     * Authoritative container execution outcome, preserved candidate (if any), measured resources, and diagnostics.
     */
    public record ContainerRunOutcome(
            WorkerCandidate preservedCandidate,
            ExecutionSummary authoritativeExecution,
            Resources resources,
            List<Diagnostic> diagnostics,
            boolean containmentLaunchFailure) {
    }

    private final CommandExecutor commandExecutor;
    private final CgroupMetricsReader cgroupReader;
    private final RunStagingManager stagingManager;
    private final ReportPublisher reportPublisher;
    private final ClockMillis clock;
    private final long pollIntervalMs;

    /**
     * Creates a runner backed by real OS {@link ProcessBuilder} execution and 250 ms polling.
     */
    public PodmanContainerRunner(
            CgroupMetricsReader cgroupReader,
            RunStagingManager stagingManager,
            ReportPublisher reportPublisher) {
        this(new DefaultCommandExecutor(), cgroupReader, stagingManager, reportPublisher,
                System::currentTimeMillis, DEFAULT_POLL_INTERVAL_MS);
    }

    /**
     * Creates a runner with injectable executor, clock, and poll interval for deterministic failure-injection tests.
     */
    public PodmanContainerRunner(
            CommandExecutor commandExecutor,
            CgroupMetricsReader cgroupReader,
            RunStagingManager stagingManager,
            ReportPublisher reportPublisher,
            ClockMillis clock,
            long pollIntervalMs) {
        this.commandExecutor = Objects.requireNonNull(commandExecutor, "commandExecutor");
        this.cgroupReader = Objects.requireNonNull(cgroupReader, "cgroupReader");
        this.stagingManager = Objects.requireNonNull(stagingManager, "stagingManager");
        this.reportPublisher = Objects.requireNonNull(reportPublisher, "reportPublisher");
        this.clock = Objects.requireNonNull(clock, "clock");
        if (pollIntervalMs < 1L) {
            throw new IllegalArgumentException("pollIntervalMs must be >= 1");
        }
        this.pollIntervalMs = pollIntervalMs;
    }

    /**
     * Returns a default {@link UidGidProvider} reading {@code /proc/self/status} with {@code id} fallback.
     */
    public static UidGidProvider defaultUidGidProvider(
            CgroupMetricsReader cgroupReader, CommandExecutor executor) {
        return () -> {
            var fromProc = cgroupReader.readEffectiveUidGid();
            if (fromProc.isPresent()) {
                int[] ids = fromProc.get();
                return new UidGid(ids[0], ids[1]);
            }
            try {
                CommandResult uidRes = executor.runCommand(List.of("id", "-u"), CONTROL_CMD_TIMEOUT_MS);
                CommandResult gidRes = executor.runCommand(List.of("id", "-g"), CONTROL_CMD_TIMEOUT_MS);
                if (uidRes.exitCode() == 0 && gidRes.exitCode() == 0) {
                    return new UidGid(
                            Integer.parseInt(uidRes.stdout().trim()),
                            Integer.parseInt(gidRes.stdout().trim()));
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted resolving host UID/GID", e);
            } catch (NumberFormatException e) {
                throw new IOException("Invalid UID/GID output", e);
            }
            throw new IOException("Unable to determine host UID/GID");
        };
    }

    /**
     * Derives {@code BAI_ENABLE_DECOMPILER} solely from whether {@code effectiveConfig.slice_requests}
     * contains a {@code DECOMPILER_*} seed or {@code DECOMPILER_LOCAL} scope.
     */
    public static boolean deriveEnableDecompiler(AnalysisConfig effectiveConfig) {
        if (effectiveConfig == null || effectiveConfig.sliceRequests() == null) {
            return false;
        }
        for (SliceRequestSpec req : effectiveConfig.sliceRequests()) {
            if (req.scope().kind() == ScopeKind.DECOMPILER_LOCAL) {
                return true;
            }
            if (req.seed() instanceof SliceSeedSelector.DecompilerOpSeed
                    || req.seed() instanceof SliceSeedSelector.DecompilerVarnodeSeed) {
                return true;
            }
        }
        return false;
    }

    /**
     * Constructs the rootless Podman CLI invocation for {@code spec}, refusing UID {@code 0}.
     */
    public static List<String> buildPodmanRunCommand(ContainerLaunchSpec spec) {
        Objects.requireNonNull(spec, "spec");
        if (spec.hostUid() <= 0) {
            throw new IllegalStateException("Refusing to run container as UID " + spec.hostUid());
        }
        if (spec.hostGid() < 0) {
            throw new IllegalStateException("Invalid host GID: " + spec.hostGid());
        }
        AnalysisConfig cfg = spec.effectiveConfig();
        long memBytes = cfg.limits().workerMemoryBytes();
        int pidsLimit = cfg.limits().workerTasks();
        long workspaceBytes = cfg.limits().workspaceBytes();
        boolean enableZ3 = Boolean.TRUE.equals(cfg.analysis().enableZ3());
        boolean enableDecompiler = deriveEnableDecompiler(cfg);

        String mountSuffix = spec.selinuxEnforcing() ? ",Z" : "";
        String inputMount = spec.stagedRun().inputDir().toAbsolutePath().normalize()
                + ":/run/input:ro" + mountSuffix;
        String workMount = spec.stagedRun().workDir().toAbsolutePath().normalize()
                + ":/run/work:rw" + mountSuffix;

        List<String> cmd = new ArrayList<>();
        cmd.add("podman");
        cmd.add("run");
        cmd.add("--name");
        cmd.add(spec.containerName());
        cmd.add("--userns=keep-id");
        cmd.add("--user");
        cmd.add(spec.hostUid() + ":" + spec.hostGid());
        cmd.add("--network=none");
        cmd.add("--read-only");
        cmd.add("--cap-drop=ALL");
        cmd.add("--security-opt=no-new-privileges");
        cmd.add("--cpus=2");
        cmd.add("--memory=" + memBytes);
        cmd.add("--memory-swap=" + memBytes);
        cmd.add("--pids-limit=" + pidsLimit);
        cmd.add("--ulimit");
        cmd.add("fsize=" + workspaceBytes);
        cmd.add("--ulimit");
        cmd.add("nofile=1024");
        cmd.add("--tmpfs");
        cmd.add("/tmp:rw,noexec,nosuid,size=64m");
        cmd.add("-v");
        cmd.add(inputMount);
        cmd.add("-v");
        cmd.add(workMount);
        cmd.add("-e");
        cmd.add("BAI_WORKER_MEMORY_BYTES=" + memBytes);
        cmd.add("-e");
        cmd.add("BAI_ENABLE_Z3=" + enableZ3);
        cmd.add("-e");
        cmd.add("BAI_ENABLE_DECOMPILER=" + enableDecompiler);
        cmd.add("-e");
        cmd.add("HOME=/run/work/home");
        cmd.add("-e");
        cmd.add("XDG_CONFIG_HOME=/run/work/home/.config");
        cmd.add("-e");
        cmd.add("XDG_CACHE_HOME=/run/work/home/.cache");
        cmd.add(spec.ociImageRef());
        return List.copyOf(cmd);
    }

    /**
     * Runs the container under live monitoring and {@link TerminalDecisionLock}, classifies
     * outcome before cleanup, and guarantees container removal and staging deletion in {@code finally}.
     */
    public ContainerRunOutcome runContainer(ContainerLaunchSpec spec, TerminalDecisionLock decisionLock) {
        Objects.requireNonNull(spec, "spec");
        Objects.requireNonNull(decisionLock, "decisionLock");

        List<Diagnostic> supervisorDiags = new ArrayList<>();
        long startMs = clock.nowMillis();

        List<String> cmd;
        try {
            cmd = buildPodmanRunCommand(spec);
        } catch (IllegalStateException e) {
            supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED, DiagnosticSeverity.ERROR, e.getMessage()));
            cleanupStagingQuietly(spec.stagedRun().runDir(), supervisorDiags);
            return new ContainerRunOutcome(
                    null,
                    new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.CONTAINMENT_UNAVAILABLE),
                    new Resources(0L, null, 0L),
                    supervisorDiags,
                    true);
        }

        ContainerProcess process = null;
        BoundedRingBuffer stdoutRing = new BoundedRingBuffer(RING_BUFFER_BYTES);
        BoundedRingBuffer stderrRing = new BoundedRingBuffer(RING_BUFFER_BYTES);
        Thread stdoutDrainer = null;
        Thread stderrDrainer = null;
        Path containerCgroupDir = null;
        CgroupMetricsReader.PeakSampler peakSampler = null;
        boolean liveOomKillSeen = false;
        long maxWorkspaceBytes = stagingManager.measureWorkspaceBytes(spec.stagedRun().workDir());
        int exitCode = -1;

        try {
            try {
                process = commandExecutor.startContainer(cmd);
            } catch (IOException e) {
                decisionLock.tryDecide(TerminalDecision.LAUNCH_FAILED);
                supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Failed to launch Podman container: " + e.getMessage()));
                long wall = Math.max(0L, clock.nowMillis() - startMs);
                return new ContainerRunOutcome(
                        null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.CONTAINMENT_UNAVAILABLE),
                        new Resources(wall, null, maxWorkspaceBytes),
                        supervisorDiags,
                        true);
            }

            stdoutDrainer = startDrainer("bai-stdout-" + spec.runId(), process.stdout(), stdoutRing);
            stderrDrainer = startDrainer("bai-stderr-" + spec.runId(), process.stderr(), stderrRing);

            long wallLimitMs = spec.effectiveConfig().limits().wallTimeMs();
            long workspaceLimit = spec.effectiveConfig().limits().workspaceBytes();
            long graceMs = spec.effectiveConfig().limits().terminationGraceMs();

            while (process.isAlive() && decisionLock.get() == null) {
                long elapsed = clock.nowMillis() - startMs;
                if (elapsed >= wallLimitMs) {
                    decisionLock.tryDecide(TerminalDecision.DEADLINE_EXCEEDED);
                    break;
                }

                if (containerCgroupDir == null) {
                    containerCgroupDir = tryResolveContainerCgroupDir(spec.containerName());
                    if (containerCgroupDir != null) {
                        peakSampler = cgroupReader.openPeakSampler(containerCgroupDir);
                    }
                }
                if (containerCgroupDir != null) {
                    if (peakSampler != null) {
                        peakSampler.sample();
                    }
                    if (!liveOomKillSeen && cgroupReader.readOomKillOccurred(containerCgroupDir)) {
                        liveOomKillSeen = true;
                    }
                }

                long wsNow = stagingManager.measureWorkspaceBytes(spec.stagedRun().workDir());
                if (wsNow > maxWorkspaceBytes) {
                    maxWorkspaceBytes = wsNow;
                }
                if (wsNow > workspaceLimit) {
                    decisionLock.tryDecide(TerminalDecision.WORKSPACE_LIMIT_EXCEEDED);
                    break;
                }

                try {
                    if (process.waitFor(pollIntervalMs)) {
                        break;
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    decisionLock.tryDecide(TerminalDecision.CANCELLED);
                    break;
                }
            }

            TerminalDecision currentDecision = decisionLock.get();
            if (currentDecision == TerminalDecision.CANCELLED
                    || currentDecision == TerminalDecision.DEADLINE_EXCEEDED
                    || currentDecision == TerminalDecision.WORKSPACE_LIMIT_EXCEEDED) {
                terminateWithGrace(spec.containerName(), graceMs, process);
            }

            try {
                exitCode = process.waitFor();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                decisionLock.tryDecide(TerminalDecision.CANCELLED);
                terminateWithGrace(spec.containerName(), graceMs, process);
            }

            joinQuietly(stdoutDrainer);
            joinQuietly(stderrDrainer);

            decisionLock.tryDecide(exitCode == 0 ? TerminalDecision.NORMAL_EXIT : TerminalDecision.NON_ZERO_EXIT);
            TerminalDecision finalDecision = decisionLock.get();

            // Capture final cgroup metrics before podman rm -f in finally
            if (containerCgroupDir == null) {
                containerCgroupDir = tryResolveContainerCgroupDir(spec.containerName());
                if (containerCgroupDir != null) {
                    peakSampler = cgroupReader.openPeakSampler(containerCgroupDir);
                }
            }
            Long peakMemoryBytes = null;
            if (peakSampler != null) {
                peakMemoryBytes = peakSampler.sample();
                peakSampler.close();
            } else if (containerCgroupDir != null) {
                peakMemoryBytes = cgroupReader.readMemoryPeak(containerCgroupDir);
            }

            long finalWorkspace = stagingManager.measureWorkspaceBytes(spec.stagedRun().workDir());
            if (finalWorkspace > maxWorkspaceBytes) {
                maxWorkspaceBytes = finalWorkspace;
            }
            long wallTimeMs = Math.max(0L, clock.nowMillis() - startMs);
            Resources resources = new Resources(wallTimeMs, peakMemoryBytes, maxWorkspaceBytes);

            boolean oomOccurred = liveOomKillSeen
                    || (containerCgroupDir != null && cgroupReader.readOomKillOccurred(containerCgroupDir))
                    || queryPodmanOomKilled(spec.containerName());

            String stderrText = stderrRing.toUtf8String();
            String stdoutText = stdoutRing.toUtf8String();
            return classifyOutcome(
                    finalDecision,
                    exitCode,
                    oomOccurred,
                    containerCgroupDir,
                    spec,
                    stderrText,
                    stdoutText,
                    resources,
                    supervisorDiags);
        } finally {
            if (peakSampler != null) {
                peakSampler.close();
            }
            if (process != null) {
                forceRemoveContainerAndVerify(spec.containerName(), supervisorDiags);
            }
            cleanupStagingQuietly(spec.stagedRun().runDir(), supervisorDiags);
        }
    }

    private ContainerRunOutcome classifyOutcome(
            TerminalDecision decision,
            int exitCode,
            boolean oomOccurred,
            Path containerCgroupDir,
            ContainerLaunchSpec spec,
            String stderrText,
            String stdoutText,
            Resources resources,
            List<Diagnostic> supervisorDiags) {
        Path workDir = spec.stagedRun().workDir();
        long maxReportBytes = spec.effectiveConfig().limits().reportBytes();
        switch (decision) {
            case CANCELLED -> {
                supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.EXECUTION_ABORTED,
                        DiagnosticSeverity.ERROR,
                        "Analysis execution cancelled"));
                return new ContainerRunOutcome(
                        null,
                        new ExecutionSummary(ExecutionOutcome.ABORTED, ExecutionReasonCode.CANCELLED),
                        resources,
                        supervisorDiags,
                        false);
            }
            case DEADLINE_EXCEEDED -> {
                supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.EXECUTION_ABORTED,
                        DiagnosticSeverity.ERROR,
                        "Container wall-time deadline exceeded"));
                return new ContainerRunOutcome(
                        null,
                        new ExecutionSummary(ExecutionOutcome.ABORTED, ExecutionReasonCode.DEADLINE_EXCEEDED),
                        resources,
                        supervisorDiags,
                        false);
            }
            case WORKSPACE_LIMIT_EXCEEDED -> {
                supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.RESOURCE_LIMIT_EXCEEDED,
                        DiagnosticSeverity.ERROR,
                        "Workspace byte limit exceeded"));
                return new ContainerRunOutcome(
                        null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.WORKSPACE_LIMIT_EXCEEDED),
                        resources,
                        supervisorDiags,
                        false);
            }
            case NON_ZERO_EXIT -> {
                if (oomOccurred) {
                    supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                            DiagnosticCode.RESOURCE_LIMIT_EXCEEDED,
                            DiagnosticSeverity.ERROR,
                            "Container terminated by OOM killer (exit=" + exitCode + ")"));
                    return new ContainerRunOutcome(
                            null,
                            new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED),
                            resources,
                            supervisorDiags,
                            false);
                }
                boolean prescriptStarted = Files.exists(workDir.resolve(".prescript-started"));
                if (!prescriptStarted && isPodmanContainmentFlagRejection(stderrText)) {
                    supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                            DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                            DiagnosticSeverity.ERROR,
                            "Podman rejected containment flags: " + summarizeTail(stderrText)));
                    return new ContainerRunOutcome(
                            null,
                            new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.CONTAINMENT_UNAVAILABLE),
                            resources,
                            supervisorDiags,
                            true);
                }
                if (!prescriptStarted && isAutoImporterCorruptInput(stderrText + "\n" + stdoutText)) {
                    supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                            DiagnosticCode.INPUT_VALIDATION_FAILED,
                            DiagnosticSeverity.ERROR,
                            "Ghidra AutoImporter rejected corrupt/unrecognized input before pre-analysis"));
                    return new ContainerRunOutcome(
                            null,
                            new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INVALID_INPUT),
                            resources,
                            supervisorDiags,
                            false);
                }
                String detail = summarizeTail(!stderrText.isBlank() ? stderrText : stdoutText);
                supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.WORKER_EXECUTION_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Worker exited with non-zero code " + exitCode
                                + (detail.isEmpty() ? "" : ": " + detail)));
                return new ContainerRunOutcome(
                        null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.WORKER_CRASHED),
                        resources,
                        supervisorDiags,
                        false);
            }
            case NORMAL_EXIT -> {
                Path candidatePath = workDir.resolve("candidate.json");
                boolean prescriptStarted = Files.exists(workDir.resolve(".prescript-started"));
                if (!prescriptStarted
                        && !Files.exists(candidatePath)
                        && !oomOccurred
                        && isAutoImporterCorruptInput(stderrText + "\n" + stdoutText)) {
                    supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                            DiagnosticCode.INPUT_VALIDATION_FAILED,
                            DiagnosticSeverity.ERROR,
                            "Ghidra AutoImporter rejected corrupt/unrecognized input before pre-analysis"));
                    return new ContainerRunOutcome(
                            null,
                            new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INVALID_INPUT),
                            resources,
                            supervisorDiags,
                            false);
                }
                WorkerCandidate candidate;
                try {
                    candidate = reportPublisher.readAndValidateCandidate(candidatePath, maxReportBytes);
                    if (candidate.importSnapshotId() != null && candidate.ghidraRevision() != null) {
                        String expectedSnapshot = StatusEnums.computeImportSnapshotId(
                                spec.stagedRun().artifactSha256(),
                                spec.manifestSha256(),
                                candidate.ghidraRevision());
                        if (!expectedSnapshot.equals(candidate.importSnapshotId())) {
                            throw new MalformedCandidateException(
                                    "Worker import_snapshot_id mismatch: expected "
                                            + expectedSnapshot + ", got " + candidate.importSnapshotId());
                        }
                    }
                } catch (ReportLimitExceededException e) {
                    ExecutionReasonCode reason = oomOccurred
                            ? ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED
                            : ExecutionReasonCode.REPORT_LIMIT_EXCEEDED;
                    supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                            DiagnosticCode.RESOURCE_LIMIT_EXCEEDED, DiagnosticSeverity.ERROR, e.getMessage()));
                    return new ContainerRunOutcome(
                            null,
                            new ExecutionSummary(ExecutionOutcome.FAILED, reason),
                            resources,
                            supervisorDiags,
                            false);
                } catch (MalformedCandidateException e) {
                    if (oomOccurred) {
                        supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                                DiagnosticCode.RESOURCE_LIMIT_EXCEEDED,
                                DiagnosticSeverity.ERROR,
                                "Worker OOM with missing or malformed candidate.json"));
                        return new ContainerRunOutcome(
                                null,
                                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED),
                                resources,
                                supervisorDiags,
                                false);
                    }
                    supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                            DiagnosticCode.WORKER_EXECUTION_FAILED, DiagnosticSeverity.ERROR, e.getMessage()));
                    return new ContainerRunOutcome(
                            null,
                            new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.MALFORMED_CANDIDATE),
                            resources,
                            supervisorDiags,
                            false);
                }

                if (oomOccurred) {
                    boolean hasDecompilerCrash = hasDiagnosticCode(
                            candidate, DiagnosticCode.DECOMPILER_PROCESS_CRASHED);
                    boolean oomGroupZero = isOomGroupZero(containerCgroupDir);
                    if (hasDecompilerCrash && oomGroupZero) {
                        supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                                DiagnosticCode.DECOMPILER_OOM_CONTAINED,
                                DiagnosticSeverity.WARNING,
                                "Sacrificial decompile process OOM contained under memory.oom.group=0; "
                                        + "independent native facts preserved"));
                        return new ContainerRunOutcome(candidate, null, resources, supervisorDiags, false);
                    }
                    supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                            DiagnosticCode.RESOURCE_LIMIT_EXCEEDED,
                            DiagnosticSeverity.ERROR,
                            "Container experienced OOM without contained DECOMPILER_PROCESS_CRASHED "
                                    + "under memory.oom.group=0"));
                    return new ContainerRunOutcome(
                            null,
                            new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED),
                            resources,
                            supervisorDiags,
                            false);
                }
                return new ContainerRunOutcome(candidate, null, resources, supervisorDiags, false);
            }
            default -> {
                supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Container failed to start"));
                return new ContainerRunOutcome(
                        null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.CONTAINMENT_UNAVAILABLE),
                        resources,
                        supervisorDiags,
                        true);
            }
        }
    }

    private boolean isOomGroupZero(Path containerCgroupDir) {
        if (containerCgroupDir != null) {
            Boolean containerVal = cgroupReader.readMemoryOomGroupZero(containerCgroupDir);
            if (containerVal != null) {
                return containerVal;
            }
        }
        var delegation = cgroupReader.checkDelegation();
        return Boolean.TRUE.equals(delegation.memoryOomGroupZero());
    }

    private static boolean hasDiagnosticCode(WorkerCandidate candidate, DiagnosticCode code) {
        for (Diagnostic d : candidate.diagnostics()) {
            if (d.code() == code) {
                return true;
            }
        }
        return false;
    }

    /**
     * Classifies Ghidra {@code AutoImporter} corrupt/unrecognized-input stderr rejections prior to {@code -preScript}.
     */
    static boolean isAutoImporterCorruptInput(String stderrText) {
        if (stderrText == null || stderrText.isBlank()) {
            return false;
        }
        String lower = stderrText.toLowerCase(Locale.ROOT);
        if (lower.contains("could not create the java virtual machine")
                || lower.contains("unrecognized vm option")
                || lower.contains("could not find or load main class")
                || lower.contains("java.lang.outofmemoryerror")
                || lower.contains("java.lang.noclassdeffounderror")
                || lower.contains("java.lang.classnotfoundexception")
                || lower.contains("script compilation failed")
                || lower.contains("could not be compiled")
                || lower.contains("java heap space")) {
            return false;
        }
        return lower.contains("autoimporter")
                || lower.contains("unable to import")
                || lower.contains("failed to import")
                || lower.contains("no loader")
                || lower.contains("no suitable loader")
                || lower.contains("no load spec found")
                || lower.contains("import failed for file")
                || lower.contains("filenotloadedexception")
                || lower.contains("unsupported file format")
                || lower.contains("corrupt")
                || lower.contains("invalid elf")
                || lower.contains("invalid pe")
                || lower.contains("loadexception")
                || lower.contains("unable to load");
    }

    private static boolean isPodmanContainmentFlagRejection(String stderrText) {
        if (stderrText == null || stderrText.isBlank()) {
            return false;
        }
        String lower = stderrText.toLowerCase(Locale.ROOT);
        return lower.contains("unknown flag")
                || lower.contains("userns")
                || lower.contains("cgroups")
                || lower.contains("ulimit")
                || lower.contains("pids-limit")
                || lower.contains("oci runtime error");
    }

    private Path tryResolveContainerCgroupDir(String containerName) {
        try {
            CommandResult res = commandExecutor.runCommand(
                    List.of("podman", "inspect", "--format", "{{.State.CgroupPath}}", containerName),
                    CONTROL_CMD_TIMEOUT_MS);
            if (res.exitCode() == 0) {
                return cgroupReader.resolveContainerCgroupDir(res.stdout());
            }
        } catch (IOException ignored) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
        return null;
    }

    private boolean queryPodmanOomKilled(String containerName) {
        try {
            CommandResult res = commandExecutor.runCommand(
                    List.of("podman", "inspect", "--format", "{{.State.OOMKilled}}", containerName),
                    CONTROL_CMD_TIMEOUT_MS);
            return res.exitCode() == 0 && "true".equalsIgnoreCase(res.stdout().trim());
        } catch (IOException ignored) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private void terminateWithGrace(String containerName, long graceMs, ContainerProcess process) {
        try {
            commandExecutor.runCommand(
                    List.of("podman", "kill", "--signal=SIGTERM", containerName),
                    CONTROL_CMD_TIMEOUT_MS);
        } catch (IOException ignored) {
            // Proceed to grace wait / SIGKILL
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        try {
            if (process.isAlive()) {
                process.waitFor(graceMs);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (process.isAlive()) {
            try {
                commandExecutor.runCommand(
                        List.of("podman", "kill", "--signal=SIGKILL", containerName),
                        CONTROL_CMD_TIMEOUT_MS);
            } catch (IOException ignored) {
                // Fall through to destroyForcibly
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            process.destroyForcibly();
        }
    }

    private void forceRemoveContainerAndVerify(String containerName, List<Diagnostic> supervisorDiags) {
        try {
            CommandResult rm = commandExecutor.runCommand(
                    List.of("podman", "rm", "-f", containerName), CONTROL_CMD_TIMEOUT_MS);
            CommandResult inspect = commandExecutor.runCommand(
                    List.of("podman", "inspect", "--format", "{{.Id}}", containerName), CONTROL_CMD_TIMEOUT_MS);
            if (inspect.exitCode() == 0) {
                supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.WORKER_EXECUTION_FAILED,
                        DiagnosticSeverity.WARNING,
                        "Container " + containerName + " still present after podman rm -f (rm exit="
                                + rm.exitCode() + ")"));
            }
        } catch (IOException e) {
            supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.WORKER_EXECUTION_FAILED,
                    DiagnosticSeverity.WARNING,
                    "Container cleanup check failed for " + containerName + ": " + e.getMessage()));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void cleanupStagingQuietly(Path runDir, List<Diagnostic> supervisorDiags) {
        try {
            stagingManager.cleanupRunDir(runDir);
        } catch (IOException e) {
            supervisorDiags.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.WORKER_EXECUTION_FAILED,
                    DiagnosticSeverity.WARNING,
                    "Staging cleanup failed for " + runDir + ": " + e.getMessage()));
        }
    }

    private static Thread startDrainer(String name, InputStream stream, BoundedRingBuffer sink) {
        Thread thread = new Thread(() -> {
            byte[] buf = new byte[4096];
            try (InputStream in = stream) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    sink.append(buf, 0, read);
                }
            } catch (IOException ignored) {
                // Stream closed on process exit
            }
        }, name);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static void joinQuietly(Thread thread) {
        if (thread != null) {
            try {
                thread.join(2000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static String summarizeTail(String text) {
        if (text == null) {
            return "";
        }
        String trimmed = text.trim();
        if (trimmed.length() <= 300) {
            return trimmed;
        }
        return trimmed.substring(trimmed.length() - 300);
    }

    /**
     * Bounded FIFO byte ring buffer retaining the most recent {@code capacity} bytes.
     */
    static final class BoundedRingBuffer {

        private final byte[] buffer;
        private int writePos;
        private int count;

        BoundedRingBuffer(int capacity) {
            this.buffer = new byte[capacity];
        }

        synchronized void append(byte[] src, int offset, int length) {
            for (int i = 0; i < length; i++) {
                buffer[writePos] = src[offset + i];
                writePos = (writePos + 1) % buffer.length;
                if (count < buffer.length) {
                    count++;
                }
            }
        }

        synchronized String toUtf8String() {
            if (count == 0) {
                return "";
            }
            byte[] out = new byte[count];
            int start = (writePos - count + buffer.length) % buffer.length;
            int firstPart = Math.min(count, buffer.length - start);
            System.arraycopy(buffer, start, out, 0, firstPart);
            if (count > firstPart) {
                System.arraycopy(buffer, 0, out, firstPart, count - firstPart);
            }
            return new String(out, StandardCharsets.UTF_8);
        }
    }

    /**
     * Default {@link CommandExecutor} backed by {@link ProcessBuilder}.
     */
    public static final class DefaultCommandExecutor implements CommandExecutor {

        @Override
        public CommandResult runCommand(List<String> command, long timeoutMs)
                throws IOException, InterruptedException {
            ProcessBuilder pb = new ProcessBuilder(command);
            Process p = pb.start();
            BoundedRingBuffer outRing = new BoundedRingBuffer(RING_BUFFER_BYTES);
            BoundedRingBuffer errRing = new BoundedRingBuffer(RING_BUFFER_BYTES);
            Thread tOut = startDrainer("bai-cmd-out", p.getInputStream(), outRing);
            Thread tErr = startDrainer("bai-cmd-err", p.getErrorStream(), errRing);
            boolean finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!finished) {
                p.destroyForcibly();
                p.waitFor(1000L, TimeUnit.MILLISECONDS);
                joinQuietly(tOut);
                joinQuietly(tErr);
                return new CommandResult(124, outRing.toUtf8String(), errRing.toUtf8String());
            }
            joinQuietly(tOut);
            joinQuietly(tErr);
            return new CommandResult(p.exitValue(), outRing.toUtf8String(), errRing.toUtf8String());
        }

        @Override
        public ContainerProcess startContainer(List<String> command) throws IOException {
            Process p = new ProcessBuilder(command).start();
            return new RealContainerProcess(p);
        }
    }

    private static final class RealContainerProcess implements ContainerProcess {

        private final Process process;
        private final AtomicBoolean closed = new AtomicBoolean(false);

        RealContainerProcess(Process process) {
            this.process = process;
        }

        @Override
        public InputStream stdout() {
            return process.getInputStream();
        }

        @Override
        public InputStream stderr() {
            return process.getErrorStream();
        }

        @Override
        public boolean isAlive() {
            return process.isAlive();
        }

        @Override
        public boolean waitFor(long timeoutMs) throws InterruptedException {
            return process.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
        }

        @Override
        public int waitFor() throws InterruptedException {
            return process.waitFor();
        }

        @Override
        public void destroyForcibly() {
            if (closed.compareAndSet(false, true)) {
                process.destroyForcibly();
            }
        }
    }

    /**
     * Convenience helper reading stdout bytes from an {@link InputStream} up to a cap.
     */
    static String readStreamBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int remaining = maxBytes;
        int read;
        while (remaining > 0 && (read = in.read(buf, 0, Math.min(buf.length, remaining))) != -1) {
            out.write(buf, 0, read);
            remaining -= read;
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}
