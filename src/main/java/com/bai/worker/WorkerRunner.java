package com.bai.worker;

import com.bai.checkers.CheckerExecutionResult;
import com.bai.checkers.CheckerRunner;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.AnalysisConfig.SliceRequestSpec;
import com.bai.contract.AnalysisReport.CapabilityStatus;
import com.bai.contract.AnalysisReport.CheckerResultEntry;
import com.bai.contract.AnalysisReport.DependenciesSection;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.EntryAssumptions;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.NativeSection;
import com.bai.contract.AnalysisReport.ResolvedEntry;
import com.bai.contract.AnalysisReport.ScopeSection;
import com.bai.contract.AnalysisReport.SliceResultEntry;
import com.bai.contract.ContractValidator;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.CallerMemoryAssumption;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EntryRegistersAssumption;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.ScopeKind;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.contract.StatusEnums.StackPointerAssumption;
import com.bai.contract.StatusEnums.WritableGlobalsAssumption;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.WorkerCandidate;
import com.bai.contract.WorkerRequest;
import com.bai.dep.DependencyGraph;
import com.bai.dep.SliceService;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.funcs.FunctionSignatureRegistry;
import com.bai.solver.ConstraintSolver;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.InterSolver;
import com.bai.solver.PcodeSupportInventory;
import com.bai.solver.PcodeSupportInventory.OpcodeClassification;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.DiagnosticCollector;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.ObligationTracker;
import com.bai.util.RunSession;
import com.fasterxml.jackson.databind.JsonNode;
import ghidra.framework.Application;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * Orchestrates the strict headless worker lifecycle (§5):
 * {@code VALIDATING -> IMPORTING -> ANALYZING -> DEPENDENCIES -> CHECKING -> FINALIZING -> TERMINAL},
 * with fail-closed pre-analysis and entry validation short-circuiting to {@code FINALIZING -> TERMINAL},
 * JVM shutdown-hook {@code SIGTERM} cancellation bridging, pluggable Phase 3b/Phase 4 dependency and
 * checker adapters, atomic bounded {@code candidate.json} emission, and {@link GlobalState#resetAll()} cleanup.
 */
public final class WorkerRunner {

    /**
     * Explicit lifecycle states defined by §5.
     */
    public enum WorkerState {
        VALIDATING,
        IMPORTING,
        ANALYZING,
        DEPENDENCIES,
        CHECKING,
        FINALIZING,
        TERMINAL
    }

    /**
     * Result produced by {@link DependencyAdapter} during {@code DEPENDENCIES}.
     *
     * @param dependenciesSection capability status matrix and overall dependency assessment
     * @param slices materialized slice results for user-configured {@code slice_requests[]}
     * @param sharedContext optional cross-phase dependency context passed to {@link CheckerAdapter}
     */
    public record DependencyOutcome(
            DependenciesSection dependenciesSection,
            List<SliceResultEntry> slices,
            Object sharedContext) {

        public DependencyOutcome {
            Objects.requireNonNull(dependenciesSection, "dependenciesSection");
            slices = slices == null ? List.of() : List.copyOf(slices);
        }

        /**
         * Convenience factory when no cross-phase shared context object is needed.
         */
        public static DependencyOutcome of(
                DependenciesSection dependenciesSection, List<SliceResultEntry> slices) {
            return new DependencyOutcome(dependenciesSection, slices, null);
        }
    }

    /**
     * Pluggable {@code DEPENDENCIES} phase adapter (Phase 3b stub default, live {@code SliceService} in Phase 4).
     */
    @FunctionalInterface
    public interface DependencyAdapter {
        DependencyOutcome execute(
                RunSession session,
                FrozenNativeFacts facts,
                ScopeReplayCoordinator replayCoordinator);
    }

    /**
     * Pluggable {@code CHECKING} phase adapter (Phase 3b stub default, live {@code CheckerRunner} in Phase 4).
     */
    @FunctionalInterface
    public interface CheckerAdapter {
        List<CheckerResultEntry> execute(
                RunSession session,
                FrozenNativeFacts facts,
                ScopeReplayCoordinator replayCoordinator,
                DependencyOutcome dependencyOutcome);
    }

    /**
     * Pluggable {@code ANALYZING} solver driver (defaulting to {@link InterSolver}).
     */
    @FunctionalInterface
    public interface SolverDriver {
        FrozenNativeFacts run(Function entryFunction, boolean isMain, RunSession session);
    }

    private static final String DEFAULT_WORK_DIR = "/run/work";
    private static final String DEFAULT_INPUT_DIR = "/run/input";
    private static final String REQUEST_FILE = "request.json";
    private static final String CANDIDATE_FILE = "candidate.json";
    private static final String PREANALYSIS_ERROR_FILE = ".preanalysis-error.json";
    private static final String ENV_WORK_DIR = "BAI_WORK_DIR";
    private static final String ENV_INPUT_DIR = "BAI_INPUT_DIR";
    private static final String PHASE3B_STUB_CHECKER_VERSION = "1.0.0-phase3b";
    private static final long DEFAULT_FALLBACK_REPORT_BYTES = 65536L;
    private static final long DEFAULT_SHUTDOWN_GRACE_WAIT_MS = 2000L;
    private static final long MAX_SHUTDOWN_GRACE_WAIT_MS = 4000L;

    private final Path inputDir;
    private final Path workDir;
    private final DependencyAdapter dependencyAdapter;
    private final CheckerAdapter checkerAdapter;
    private final SolverDriver solverDriver;
    private final Supplier<String> ghidraRevisionSupplier;
    private final boolean registerJvmShutdownHook;
    private final Runnable cancellationCallback;
    private final List<WorkerState> stateHistory = new ArrayList<>();
    private WorkerState currentState = WorkerState.VALIDATING;

    /**
     * Creates a default Phase 4 {@link WorkerRunner} using standard container paths and live
     * {@code DEPENDENCIES}/{@code CHECKING} adapters ({@link SliceService} + {@link CheckerRunner}).
     */
    public WorkerRunner() {
        this(
                resolveInputDir(),
                resolveWorkDir(),
                new LivePhase4DependencyAdapter(),
                new LivePhase4CheckerAdapter(),
                defaultSolverDriver(),
                WorkerRunner::resolveGhidraRevision,
                true,
                null);
    }

    /**
     * Creates a {@link WorkerRunner} with explicit input/work directories and default live Phase 4
     * {@code DEPENDENCIES}/{@code CHECKING} adapters (no JVM shutdown hook, for unit tests).
     */
    public WorkerRunner(Path inputDir, Path workDir) {
        this(
                inputDir,
                workDir,
                new LivePhase4DependencyAdapter(),
                new LivePhase4CheckerAdapter(),
                defaultSolverDriver(),
                WorkerRunner::resolveGhidraRevision,
                false,
                null);
    }

    /**
     * Creates a {@link WorkerRunner} with live Phase 4 {@link DependencyAdapter} and {@link CheckerAdapter}.
     */
    public WorkerRunner(DependencyAdapter dependencyAdapter, CheckerAdapter checkerAdapter) {
        this(
                resolveInputDir(),
                resolveWorkDir(),
                dependencyAdapter,
                checkerAdapter,
                defaultSolverDriver(),
                WorkerRunner::resolveGhidraRevision,
                true,
                null);
    }

    /**
     * Creates a {@link WorkerRunner} with explicit injectable directories, adapters, and drivers for testing.
     */
    public WorkerRunner(
            Path inputDir,
            Path workDir,
            DependencyAdapter dependencyAdapter,
            CheckerAdapter checkerAdapter,
            SolverDriver solverDriver,
            Supplier<String> ghidraRevisionSupplier) {
        this(
                inputDir,
                workDir,
                dependencyAdapter,
                checkerAdapter,
                solverDriver,
                ghidraRevisionSupplier,
                false,
                null);
    }

    /**
     * Full constructor allowing tests to exercise JVM shutdown-hook bridging and cancellation callbacks.
     */
    WorkerRunner(
            Path inputDir,
            Path workDir,
            DependencyAdapter dependencyAdapter,
            CheckerAdapter checkerAdapter,
            SolverDriver solverDriver,
            Supplier<String> ghidraRevisionSupplier,
            boolean registerJvmShutdownHook,
            Runnable cancellationCallback) {
        this.inputDir = Objects.requireNonNull(inputDir, "inputDir").toAbsolutePath().normalize();
        this.workDir = Objects.requireNonNull(workDir, "workDir").toAbsolutePath().normalize();
        this.dependencyAdapter = Objects.requireNonNull(dependencyAdapter, "dependencyAdapter");
        this.checkerAdapter = Objects.requireNonNull(checkerAdapter, "checkerAdapter");
        this.solverDriver = Objects.requireNonNull(solverDriver, "solverDriver");
        this.ghidraRevisionSupplier = Objects.requireNonNull(ghidraRevisionSupplier, "ghidraRevisionSupplier");
        this.registerJvmShutdownHook = registerJvmShutdownHook;
        this.cancellationCallback = cancellationCallback;
    }

    /**
     * Entry point invoked by {@code worker_scripts/BinAbsInspectorWorker.java}.
     */
    public static WorkerCandidate runFromHeadless(Program program, TaskMonitor monitor) {
        return new WorkerRunner().run(program, monitor);
    }

    /**
     * Returns the live Phase 4 {@link DependencyAdapter} backed by {@link CheckerRunner},
     * {@link ScopeReplayCoordinator}, and {@link SliceService}.
     */
    public static DependencyAdapter livePhase4DependencyAdapter() {
        return new LivePhase4DependencyAdapter();
    }

    /**
     * Returns the live Phase 4 {@link CheckerAdapter} backed by {@link CheckerRunner}
     * and {@link ScopeReplayCoordinator}.
     */
    public static CheckerAdapter livePhase4CheckerAdapter() {
        return new LivePhase4CheckerAdapter();
    }

    /**
     * Returns a Phase 3b default {@link DependencyAdapter} stub.
     */
    public static DependencyAdapter phase3bStubDependencyAdapter() {
        return new Phase3bStubDependencyAdapter();
    }

    /**
     * Returns a Phase 3b default {@link CheckerAdapter} stub.
     */
    public static CheckerAdapter phase3bStubCheckerAdapter() {
        return new Phase3bStubCheckerAdapter();
    }

    /**
     * Returns an unmodifiable snapshot of the {@link WorkerState} transitions recorded during {@link #run}.
     */
    public synchronized List<WorkerState> getStateHistory() {
        return List.copyOf(stateHistory);
    }

    /**
     * Returns the current or terminal {@link WorkerState} of the last run.
     */
    public synchronized WorkerState getCurrentState() {
        return currentState;
    }

    /**
     * Executes the complete §5 headless worker state machine and writes {@code candidate.json} atomically.
     */
    public WorkerCandidate run(Program program, TaskMonitor monitor) {
        TaskMonitor effectiveMonitor = monitor != null ? monitor : TaskMonitor.DUMMY;
        CountDownLatch completionLatch = new CountDownLatch(1);
        Thread workerThread = Thread.currentThread();

        resetStateHistory();
        transitionTo(WorkerState.VALIDATING);

        WorkerRequest request = null;
        ProfileManifest manifest = null;
        RunSession session = null;
        ScopeSection scopeSection = null;
        WorkerCandidate candidate = null;
        long maxReportBytes = DEFAULT_FALLBACK_REPORT_BYTES;
        long shutdownGraceWaitMs = DEFAULT_SHUTDOWN_GRACE_WAIT_MS;
        Thread shutdownHook = null;

        try {
            // Best-effort early read of request.json so grace wait and report_bytes are known even on failure.
            RequestLoadResult loadResult = tryLoadRequest();
            request = loadResult.request();
            manifest = loadResult.manifest();
            if (request != null && request.effectiveConfig() != null && request.effectiveConfig().limits() != null) {
                if (request.effectiveConfig().limits().reportBytes() != null) {
                    maxReportBytes = request.effectiveConfig().limits().reportBytes();
                }
                if (request.effectiveConfig().limits().terminationGraceMs() != null) {
                    shutdownGraceWaitMs = computeShutdownWaitMs(
                            request.effectiveConfig().limits().terminationGraceMs());
                }
            }

            if (registerJvmShutdownHook) {
                shutdownHook = createShutdownHook(
                        workerThread, effectiveMonitor, completionLatch, shutdownGraceWaitMs, cancellationCallback);
                try {
                    Runtime.getRuntime().addShutdownHook(shutdownHook);
                } catch (IllegalStateException ignored) {
                    shutdownHook = null;
                }
            }

            session = resolveOrCreateSession(request, manifest, effectiveMonitor);
            if (session != null) {
                GlobalState.runSession = session;
            }
            if (request != null) {
                scopeSection = buildScopeSection(request, null, null);
            }

            // 1. Check pre-analysis failure marker (.preanalysis-error.json) or in-memory RunSession failure.
            PreAnalysisFailure preFailure = checkPreAnalysisFailure(session);
            if (preFailure != null) {
                DiagnosticCollector collector = collectorForFailure(session);
                collector.emit(
                        preFailure.diagnosticCode(),
                        DiagnosticSeverity.ERROR,
                        preFailure.message(),
                        ScopeId.run());
                candidate = buildFailedCandidate(
                        session,
                        scopeSection,
                        sanitizeWorkerFailedReason(preFailure.reasonCode()),
                        collector);
                return candidate;
            }

            // 2. Check request.json load and manifest match.
            if (loadResult.failureMessage() != null) {
                DiagnosticCollector collector = collectorForFailure(session);
                collector.emit(
                        loadResult.diagnosticCode(),
                        DiagnosticSeverity.ERROR,
                        loadResult.failureMessage(),
                        ScopeId.run());
                candidate = buildFailedCandidate(
                        session,
                        scopeSection,
                        sanitizeWorkerFailedReason(loadResult.reasonCode()),
                        collector);
                return candidate;
            }

            // 3. Verify imported Program exists.
            if (program == null) {
                DiagnosticCollector collector = collectorForFailure(session);
                collector.emit(
                        DiagnosticCode.INPUT_VALIDATION_FAILED,
                        DiagnosticSeverity.ERROR,
                        "No Ghidra Program available for worker analysis",
                        ScopeId.run());
                candidate = buildFailedCandidate(
                        session,
                        scopeSection,
                        ExecutionReasonCode.INVALID_INPUT,
                        collector);
                return candidate;
            }

            // 4. Resolve exact entry address to an existing Function entry point (fail closed, no main/e_entry fallback).
            EntryResolution entryResolution = resolveExactEntryFunction(program, request.effectiveConfig().entry());
            if (!entryResolution.ok()) {
                DiagnosticCollector collector = collectorForFailure(session);
                collector.emit(
                        DiagnosticCode.INVALID_ENTRY_TARGET,
                        DiagnosticSeverity.ERROR,
                        entryResolution.errorMessage(),
                        ScopeId.run());
                candidate = buildFailedCandidate(
                        session,
                        scopeSection,
                        ExecutionReasonCode.INVALID_ENTRY,
                        collector);
                return candidate;
            }

            Function entryFunction = entryResolution.function();
            session.setEntryFunction(entryFunction);
            GlobalState.eEntryFunction = entryFunction;
            scopeSection = buildScopeSection(request, program, entryFunction);

            // IMPORTING
            transitionTo(WorkerState.IMPORTING);
            String ghidraRevision = resolveNonBlankRevision(ghidraRevisionSupplier);
            session.stampImportMetadata(ghidraRevision);

            GlobalState.currentProgram = program;
            GlobalState.flatAPI = new FlatProgramAPI(program, effectiveMonitor);
            GlobalState.arch = new Architecture(program);
            GlobalState.config = mapEffectiveConfigToLegacyConfig(request.effectiveConfig());
            GlobalState.eEntryFunction = entryFunction;
            GlobalState.runSession = session;

            GhidraAbiAdapter abiAdapter = GhidraAbiAdapter.create(program, manifest);
            session.setAbiAdapter(abiAdapter);
            FunctionModelManager.initAll();
            FunctionSignatureRegistry.forSession(session, abiAdapter);

            // ANALYZING
            transitionTo(WorkerState.ANALYZING);
            boolean isMainMode = request.effectiveConfig().entryMode() == EntryMode.C_MAIN;
            FrozenNativeFacts facts = solverDriver.run(entryFunction, isMainMode, session);
            Objects.requireNonNull(facts, "solverDriver returned null FrozenNativeFacts");

            ScopeReplayCoordinator replayCoordinator = new ScopeReplayCoordinator(facts);
            NativeSection nativeSection = buildNativeSection(session, replayCoordinator);

            // DEPENDENCIES
            transitionTo(WorkerState.DEPENDENCIES);
            DependencyOutcome depOutcome = dependencyAdapter.execute(session, facts, replayCoordinator);
            Objects.requireNonNull(depOutcome, "dependencyAdapter returned null");

            // CHECKING
            transitionTo(WorkerState.CHECKING);
            List<CheckerResultEntry> checkerResults =
                    checkerAdapter.execute(session, facts, replayCoordinator, depOutcome);
            List<CheckerResultEntry> safeCheckers = checkerResults == null ? List.of() : List.copyOf(checkerResults);

            OverallAssessment overallAssessment = ContractValidator.computeOverallAssessment(
                    ExecutionOutcome.SUCCESS,
                    nativeSection,
                    depOutcome.dependenciesSection(),
                    depOutcome.slices(),
                    safeCheckers);
            ExecutionReasonCode successReason = switch (overallAssessment) {
                case COMPLETE -> ExecutionReasonCode.COMPLETED;
                case INCOMPLETE -> ExecutionReasonCode.INCOMPLETE_ASSESSMENT;
                case NOT_ASSESSED -> ExecutionReasonCode.NOT_ASSESSED;
            };
            candidate = new WorkerCandidate(
                    1,
                    session.getGhidraRevision(),
                    session.getImportSnapshotId(),
                    new ExecutionSummary(ExecutionOutcome.SUCCESS, successReason),
                    scopeSection,
                    nativeSection,
                    depOutcome.dependenciesSection(),
                    depOutcome.slices(),
                    safeCheckers,
                    session.getDiagnosticCollector().getDiagnostics());
            return candidate;
        } catch (Exception e) {
            Msg.error(this, "Unhandled exception during worker execution", e);
            DiagnosticCollector collector = collectorForFailure(session);
            String detail = e.getMessage() != null && !e.getMessage().isBlank()
                    ? e.getMessage()
                    : e.getClass().getSimpleName();
            collector.emit(
                    DiagnosticCode.WORKER_EXECUTION_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Worker execution failed: " + detail,
                    ScopeId.run());
            candidate = buildFailedCandidate(
                    session,
                    scopeSection,
                    ExecutionReasonCode.INTERNAL_ERROR,
                    collector);
            return candidate;
        } finally {
            transitionTo(WorkerState.FINALIZING);
            try {
                if (candidate == null) {
                    DiagnosticCollector collector = collectorForFailure(session);
                    collector.emit(
                            DiagnosticCode.WORKER_EXECUTION_FAILED,
                            DiagnosticSeverity.ERROR,
                            "Worker finalized without candidate result",
                            ScopeId.run());
                    candidate = buildFailedCandidate(
                            session,
                            scopeSection,
                            ExecutionReasonCode.INTERNAL_ERROR,
                            collector);
                }
                writeCandidateSafely(candidate, session, scopeSection, maxReportBytes);
            } finally {
                if (session != null) {
                    session.markFinished();
                }
                if (shutdownHook != null) {
                    try {
                        Runtime.getRuntime().removeShutdownHook(shutdownHook);
                    } catch (IllegalStateException ignored) {
                        // VM shutdown already in progress
                    }
                }
                try {
                    ConstraintSolver.resetRunStates();
                } catch (RuntimeException ignored) {
                    // Best-effort solver state cleanup
                }
                GlobalState.resetAll();
                transitionTo(WorkerState.TERMINAL);
                completionLatch.countDown();
            }
        }
    }

    /**
     * Creates a JVM shutdown hook bridging {@code SIGTERM} to {@link TaskMonitor#cancel()},
     * worker thread interruption, optional Z3/native cancellation callback, and bounded wait on
     * {@code completionLatch} so {@code FINALIZING}'s {@code finally} block finishes cleanup.
     */
    static Thread createShutdownHook(
            Thread workerThread,
            TaskMonitor monitor,
            CountDownLatch completionLatch,
            long graceWaitMs,
            Runnable cancellationCallback) {
        long clampedWaitMs = Math.max(50L, graceWaitMs);
        return new Thread(() -> {
            if (monitor != null) {
                monitor.cancel();
            }
            if (cancellationCallback != null) {
                try {
                    cancellationCallback.run();
                } catch (RuntimeException ignored) {
                    // Best-effort cancellation bridge
                }
            }
            if (workerThread != null) {
                workerThread.interrupt();
            }
            if (completionLatch != null) {
                try {
                    completionLatch.await(clampedWaitMs, TimeUnit.MILLISECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
        }, "bai-worker-shutdown-bridge");
    }

    private static long computeShutdownWaitMs(long terminationGraceMs) {
        if (terminationGraceMs <= 200L) {
            return Math.max(50L, terminationGraceMs / 2L);
        }
        return Math.min(MAX_SHUTDOWN_GRACE_WAIT_MS, terminationGraceMs - 200L);
    }

    private synchronized void resetStateHistory() {
        stateHistory.clear();
        currentState = WorkerState.VALIDATING;
    }

    private synchronized void transitionTo(WorkerState next) {
        currentState = Objects.requireNonNull(next, "next");
        stateHistory.add(next);
    }

    private void writeCandidateSafely(
            WorkerCandidate candidate,
            RunSession session,
            ScopeSection scopeSection,
            long maxReportBytes) {
        try {
            Files.createDirectories(workDir);
            Path target = workDir.resolve(CANDIDATE_FILE);
            String rev = session != null ? session.getGhidraRevision() : null;
            String snap = session != null ? session.getImportSnapshotId() : null;
            BoundedOutputStream.writeCandidateAtomically(
                    target,
                    candidate,
                    maxReportBytes,
                    () -> BoundedOutputStream.createOverflowFallbackCandidate(
                            rev, snap, scopeSection, maxReportBytes));
        } catch (IOException | RuntimeException e) {
            Msg.error(this, "Failed to write worker candidate to " + workDir.resolve(CANDIDATE_FILE), e);
        }
    }

    private NativeSection buildNativeSection(RunSession session, ScopeReplayCoordinator replayCoordinator) {
        Set<NativeOpId> encounteredOpIds = new HashSet<>();
        Set<NativeOpId> supportedOpIds = new HashSet<>();
        Set<String> encounteredMnemonics = new TreeSet<>();
        Set<String> supportedMnemonics = new TreeSet<>();

        replayCoordinator.replayAll(fact -> {
            if (fact == null || fact.opcode() < 0) {
                return;
            }
            OpcodeClassification cls = PcodeSupportInventory.classifyVisitorOp(fact.opcode());
            String mnemonic = cls.mnemonic();
            if (mnemonic == null || mnemonic.isBlank()) {
                return;
            }
            encounteredMnemonics.add(mnemonic);
            if (fact.opId() != null) {
                encounteredOpIds.add(fact.opId());
            }
            if (cls.qualified()) {
                supportedMnemonics.add(mnemonic);
                if (fact.opId() != null) {
                    supportedOpIds.add(fact.opId());
                }
            }
        });

        ObligationTracker tracker = session.getObligationTracker();
        return new NativeSection(
                tracker.computeNativeAssessment(),
                tracker.toNativeObligations(),
                List.copyOf(encounteredMnemonics),
                List.copyOf(supportedMnemonics),
                encounteredOpIds.size(),
                supportedOpIds.size(),
                tracker.getUnresolvedControlFlowCount());
    }

    private RequestLoadResult tryLoadRequest() {
        Path requestPath = resolveRequestPath();
        if (!Files.isRegularFile(requestPath)) {
            return new RequestLoadResult(
                    null,
                    null,
                    ExecutionReasonCode.INTERNAL_ERROR,
                    DiagnosticCode.CONFIG_VALIDATION_FAILED,
                    "Missing worker request file: " + requestPath);
        }
        WorkerRequest request;
        try {
            byte[] bytes = Files.readAllBytes(requestPath);
            request = StrictJsonCodec.readValue(bytes, WorkerRequest.class);
        } catch (IOException | IllegalArgumentException e) {
            return new RequestLoadResult(
                    null,
                    null,
                    ExecutionReasonCode.INTERNAL_ERROR,
                    DiagnosticCode.CONFIG_VALIDATION_FAILED,
                    "Failed to read or parse request.json: " + e.getMessage());
        }

        if (!ProfileManifest.embeddedProfileIds().contains(request.profileId())) {
            return new RequestLoadResult(
                    request,
                    null,
                    ExecutionReasonCode.INTERNAL_ERROR,
                    DiagnosticCode.UNSUPPORTED_PROFILE,
                    "Unsupported profile_id: " + request.profileId());
        }

        ProfileManifest manifest = ProfileManifest.loadEmbedded(request.profileId());
        String expectedManifestSha = ProfileManifest.embeddedManifestSha256(request.profileId());
        if (!expectedManifestSha.equals(request.manifestSha256())) {
            return new RequestLoadResult(
                    request,
                    manifest,
                    ExecutionReasonCode.INTERNAL_ERROR,
                    DiagnosticCode.CONFIG_VALIDATION_FAILED,
                    "Manifest SHA-256 mismatch for profile " + request.profileId());
        }

        return new RequestLoadResult(request, manifest, null, null, null);
    }

    private RunSession resolveOrCreateSession(
            WorkerRequest request, ProfileManifest manifest, TaskMonitor monitor) {
        RunSession existing = GlobalState.runSession;
        if (existing != null) {
            if (request == null || Objects.equals(existing.getRunId(), request.runId())) {
                return existing;
            }
        }
        if (request != null && manifest != null) {
            return RunSession.forStrictRun(request, manifest, monitor);
        }
        return null;
    }

    private PreAnalysisFailure checkPreAnalysisFailure(RunSession session) {
        Path marker = workDir.resolve(PREANALYSIS_ERROR_FILE);
        if (Files.isRegularFile(marker)) {
            try {
                String json = Files.readString(marker, StandardCharsets.UTF_8);
                JsonNode node = StrictJsonCodec.readTree(json);
                ExecutionReasonCode reason = parseEnum(
                        node.path("reason_code").asText(""),
                        ExecutionReasonCode.class,
                        ExecutionReasonCode.INTERNAL_ERROR);
                DiagnosticCode diagCode = parseEnum(
                        node.path("diagnostic_code").asText(""),
                        DiagnosticCode.class,
                        DiagnosticCode.WORKER_EXECUTION_FAILED);
                String msg = node.path("message").asText("Pre-analysis validation failed");
                if (msg.isBlank()) {
                    msg = "Pre-analysis validation failed";
                }
                return new PreAnalysisFailure(reason, diagCode, msg);
            } catch (IOException | IllegalArgumentException e) {
                return new PreAnalysisFailure(
                        ExecutionReasonCode.INTERNAL_ERROR,
                        DiagnosticCode.WORKER_EXECUTION_FAILED,
                        "Malformed pre-analysis error marker: " + e.getMessage());
            }
        }
        if (session != null && session.isPreAnalysisFailed()) {
            ExecutionReasonCode reason = session.getPreAnalysisFailureReason() != null
                    ? session.getPreAnalysisFailureReason()
                    : ExecutionReasonCode.INTERNAL_ERROR;
            DiagnosticCode diagCode = switch (reason) {
                case INVALID_INPUT -> DiagnosticCode.INPUT_VALIDATION_FAILED;
                case PROFILE_MISMATCH -> DiagnosticCode.PROFILE_BINARY_MISMATCH;
                case INVALID_ENTRY -> DiagnosticCode.INVALID_ENTRY_TARGET;
                default -> DiagnosticCode.WORKER_EXECUTION_FAILED;
            };
            String msg = session.getPreAnalysisFailureMessage();
            if (msg == null || msg.isBlank()) {
                msg = "Pre-analysis validation failed";
            }
            return new PreAnalysisFailure(reason, diagCode, msg);
        }
        return null;
    }

    private EntryResolution resolveExactEntryFunction(Program program, EntryPoint entry) {
        if (entry == null) {
            return EntryResolution.fail("Missing entry point in effective_config");
        }
        AddressSpace space = program.getAddressFactory().getAddressSpace(entry.space());
        if (space == null) {
            return EntryResolution.fail("Unknown address space for entry: " + entry.space());
        }
        Address addr;
        try {
            String hex = entry.offset();
            long offsetVal = Long.parseUnsignedLong(hex.substring(2), 16);
            addr = space.getAddress(offsetVal);
        } catch (Exception e) {
            return EntryResolution.fail(
                    "Invalid entry address " + entry.space() + ":" + entry.offset() + ": " + e.getMessage());
        }
        if (addr == null) {
            return EntryResolution.fail("Unable to resolve entry address " + entry.space() + ":" + entry.offset());
        }
        Function fn = program.getFunctionManager().getFunctionAt(addr);
        if (fn == null || fn.getEntryPoint() == null || !fn.getEntryPoint().equals(addr)) {
            return EntryResolution.fail(
                    "Entry address " + entry.space() + ":" + entry.offset()
                            + " does not match an existing Ghidra function entry point");
        }
        return EntryResolution.success(fn);
    }

    private static ScopeSection buildScopeSection(
            WorkerRequest request, Program program, Function entryFunction) {
        AnalysisConfig cfg = request.effectiveConfig();
        EntryMode mode = cfg.entryMode() != null ? cfg.entryMode() : EntryMode.GENERIC;
        EntryAssumptions assumptions = mode == EntryMode.C_MAIN
                ? new EntryAssumptions(
                        EntryMode.C_MAIN,
                        EntryRegistersAssumption.C_MAIN_ARGS,
                        CallerMemoryAssumption.TOP,
                        WritableGlobalsAssumption.IMAGE_BYTES,
                        StackPointerAssumption.LOCAL_BASE)
                : new EntryAssumptions(
                        EntryMode.GENERIC,
                        EntryRegistersAssumption.TOP,
                        CallerMemoryAssumption.TOP,
                        WritableGlobalsAssumption.TOP,
                        StackPointerAssumption.LOCAL_BASE);

        ResolvedEntry resolvedEntry = null;
        if (entryFunction != null && entryFunction.getEntryPoint() != null) {
            Address ep = entryFunction.getEntryPoint();
            FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(entryFunction);
            if (fnId != null) {
                String addressHex = "0x" + Long.toHexString(ep.getOffset());
                Long fileOffset = resolveFileOffset(program, ep);
                resolvedEntry = new ResolvedEntry(fnId, addressHex, fileOffset);
            }
        }
        return new ScopeSection(
                cfg.entry(),
                resolvedEntry,
                request.profileId(),
                assumptions,
                cfg.checkerIds());
    }

    private static Long resolveFileOffset(Program program, Address entryAddr) {
        if (program == null || entryAddr == null || program.getMemory() == null) {
            return null;
        }
        try {
            AddressSourceInfo info = program.getMemory().getAddressSourceInfo(entryAddr);
            if (info != null && info.getFileOffset() >= 0L) {
                return info.getFileOffset();
            }
        } catch (RuntimeException ignored) {
            // Optional diagnostic metadata
        }
        return null;
    }

    private static Config mapEffectiveConfigToLegacyConfig(AnalysisConfig effectiveConfig) {
        Config cfg = new Config();
        cfg.setTimeout(-1);
        if (effectiveConfig.analysis() != null) {
            AnalysisSettings a = effectiveConfig.analysis();
            if (a.k() != null) {
                cfg.setK(a.k());
            }
            if (a.callStringK() != null) {
                cfg.setCallStringK(a.callStringK());
            }
            if (a.enableZ3() != null) {
                cfg.setEnableZ3(a.enableZ3());
            }
        }
        if (effectiveConfig.limits() != null && effectiveConfig.limits().solverQueryMs() != null) {
            long queryMs = effectiveConfig.limits().solverQueryMs();
            cfg.setZ3TimeOut((int) Math.min(Integer.MAX_VALUE, Math.max(1L, queryMs)));
        }
        return cfg;
    }

    private static WorkerCandidate buildFailedCandidate(
            RunSession session,
            ScopeSection scopeSection,
            ExecutionReasonCode reasonCode,
            DiagnosticCollector collector) {
        return new WorkerCandidate(
                1,
                session != null ? session.getGhidraRevision() : null,
                session != null ? session.getImportSnapshotId() : null,
                new ExecutionSummary(ExecutionOutcome.FAILED, sanitizeWorkerFailedReason(reasonCode)),
                scopeSection,
                null,
                null,
                List.of(),
                List.of(),
                collector.getDiagnostics());
    }

    private static ExecutionReasonCode sanitizeWorkerFailedReason(ExecutionReasonCode reasonCode) {
        if (reasonCode != null && StatusEnums.WORKER_ALLOWED_FAILED_REASON_CODES.contains(reasonCode)) {
            return reasonCode;
        }
        return ExecutionReasonCode.INTERNAL_ERROR;
    }

    private static DiagnosticCollector collectorForFailure(RunSession session) {
        return session != null ? session.getDiagnosticCollector() : new DiagnosticCollector();
    }

    private Path resolveRequestPath() {
        Path inputCandidate = inputDir.resolve(REQUEST_FILE);
        if (Files.isRegularFile(inputCandidate)) {
            return inputCandidate;
        }
        Path workFallback = workDir.resolve(REQUEST_FILE);
        if (Files.isRegularFile(workFallback)) {
            return workFallback;
        }
        return inputCandidate;
    }

    private static Path resolveWorkDir() {
        String override = System.getenv(ENV_WORK_DIR);
        if (override != null && !override.isBlank()) {
            return Path.of(override.trim()).toAbsolutePath().normalize();
        }
        return Path.of(DEFAULT_WORK_DIR);
    }

    private static Path resolveInputDir() {
        String override = System.getenv(ENV_INPUT_DIR);
        if (override != null && !override.isBlank()) {
            return Path.of(override.trim()).toAbsolutePath().normalize();
        }
        return Path.of(DEFAULT_INPUT_DIR);
    }

    private static SolverDriver defaultSolverDriver() {
        return (entryFunction, isMain, session) -> {
            InterSolver solver = new InterSolver(entryFunction, isMain, session);
            solver.run();
            return solver.freezeFacts();
        };
    }

    private static String resolveGhidraRevision() {
        if (Application.isInitialized()) {
            String ver = Application.getApplicationVersion();
            String rel = Application.getApplicationReleaseName();
            String buildDate = Application.getApplicationProperty("application.build.date.short");
            if (ver != null && !ver.isBlank()) {
                StringBuilder sb = new StringBuilder(ver.trim());
                if (rel != null && !rel.isBlank()) {
                    sb.append('_').append(rel.trim());
                }
                if (buildDate != null && !buildDate.isBlank()) {
                    sb.append('_').append(buildDate.trim());
                }
                return sb.toString();
            }
        }
        return "12.2_PUBLIC";
    }

    private static String resolveNonBlankRevision(Supplier<String> supplier) {
        String rev = supplier.get();
        if (rev == null || rev.isBlank()) {
            return "12.2_PUBLIC";
        }
        return rev.trim();
    }

    private static <E extends Enum<E>> E parseEnum(String value, Class<E> enumType, E fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            return Enum.valueOf(enumType, value.trim());
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    private record RequestLoadResult(
            WorkerRequest request,
            ProfileManifest manifest,
            ExecutionReasonCode reasonCode,
            DiagnosticCode diagnosticCode,
            String failureMessage) {
    }

    private record PreAnalysisFailure(
            ExecutionReasonCode reasonCode,
            DiagnosticCode diagnosticCode,
            String message) {
    }

    private record EntryResolution(boolean ok, Function function, String errorMessage) {
        static EntryResolution success(Function function) {
            return new EntryResolution(true, function, null);
        }

        static EntryResolution fail(String message) {
            return new EntryResolution(false, null, message);
        }
    }

    private record FrozenDependencyBundle(
            CheckerRunner runner,
            CheckerRunner.SliceCollectionResult slicePrep,
            List<CapabilityStatus> effectiveCapabilities,
            Map<ScopeId, DependencyGraph> frozenGraphs,
            Map<SliceRequest, SliceResultEntry> frozenCheckerSlices) {
    }

    /**
     * Live Phase 4 {@link DependencyAdapter}: runs pre-materialization eligibility & streaming
     * {@code collectSliceRequests} via {@link ScopeReplayCoordinator} only when eligible slice-using
     * checkers are selected, executes CLI {@code slice_requests[]} before checker slice requests
     * through {@link SliceService}, applies zero-trigger capability summaries, and freezes
     * {@link DependenciesSection}, CLI {@link SliceResultEntry}s, materialized graphs, and
     * checker slice results before {@code CHECKING} starts (§5, §7, §8).
     */
    private static final class LivePhase4DependencyAdapter implements DependencyAdapter {

        @Override
        public DependencyOutcome execute(
                RunSession session, FrozenNativeFacts facts, ScopeReplayCoordinator replayCoordinator) {
            AnalysisConfig cfg = session.getEffectiveConfig();
            List<String> selectedCheckerIds = cfg != null && cfg.checkerIds() != null
                    ? cfg.checkerIds()
                    : List.of();
            List<SliceRequestSpec> rawCliSpecs = cfg != null && cfg.sliceRequests() != null
                    ? cfg.sliceRequests()
                    : List.of();

            CheckerRunner runner = new CheckerRunner();
            Set<CapabilityId> qualifiedCaps = EnumSet.allOf(CapabilityId.class);
            CheckerRunner.SliceCollectionResult slicePrep = runner.collectSliceRequests(
                    session,
                    facts,
                    selectedCheckerIds,
                    qualifiedCaps,
                    replayCoordinator::replayAll);

            List<SliceRequest> cliRequests = new ArrayList<>(rawCliSpecs.size());
            Set<CapabilityId> cliRequiredCaps = EnumSet.noneOf(CapabilityId.class);
            for (SliceRequestSpec spec : rawCliSpecs) {
                cliRequiredCaps.addAll(SliceService.requiredCapabilitiesFor(spec.scope(), spec.relations()));
                cliRequests.add(new SliceRequest(
                        spec.requestId(),
                        null,
                        spec.seed(),
                        spec.scope(),
                        spec.direction(),
                        spec.relations(),
                        spec.workBudget()));
            }
            cliRequests.sort(SliceService.CLI_REQUEST_ORDER);

            List<SliceRequest> checkerRequests = new ArrayList<>(slicePrep.sliceRequests());
            checkerRequests.sort(SliceService.CANONICAL_CHECKER_REQUEST_ORDER);

            SliceService sliceService = new SliceService(facts, session.getDiagnosticCollector());
            List<SliceResultEntry> allResults = sliceService.executeAll(cliRequests, checkerRequests);

            int cliCount = cliRequests.size();
            List<SliceResultEntry> cliSliceResults = cliCount == 0
                    ? List.of()
                    : List.copyOf(allResults.subList(0, cliCount));

            Map<SliceRequest, SliceResultEntry> frozenCheckerSlices = new LinkedHashMap<>();
            for (int i = 0; i < checkerRequests.size(); i++) {
                frozenCheckerSlices.put(checkerRequests.get(i), allResults.get(cliCount + i));
            }

            List<CapabilityStatus> effectiveCaps = CheckerRunner.applyZeroTriggerCapabilities(
                    sliceService.capabilityStatuses(), slicePrep, cliRequiredCaps);
            boolean anyRequiredNotComplete = false;
            for (CapabilityStatus cap : effectiveCaps) {
                if (cap.required() && cap.assessment() != ComponentAssessment.COMPLETE) {
                    anyRequiredNotComplete = true;
                    break;
                }
            }
            OverallAssessment depsAssessment = anyRequiredNotComplete
                    ? OverallAssessment.INCOMPLETE
                    : OverallAssessment.COMPLETE;
            DependenciesSection depsSection = new DependenciesSection(depsAssessment, effectiveCaps);

            Map<ScopeId, DependencyGraph> frozenGraphs = sliceService.materializedGraphsSnapshot();
            FrozenDependencyBundle bundle = new FrozenDependencyBundle(
                    runner,
                    slicePrep,
                    effectiveCaps,
                    frozenGraphs,
                    Collections.unmodifiableMap(frozenCheckerSlices));
            return new DependencyOutcome(depsSection, cliSliceResults, bundle);
        }
    }

    /**
     * Live Phase 4 {@link CheckerAdapter}: executes all selected {@code effective_config.checker_ids}
     * via {@link CheckerRunner} against {@link FrozenNativeFacts}, {@link ScopeReplayCoordinator},
     * and the frozen dependency bundle without post-freeze slice or graph construction (§5, §8).
     */
    private static final class LivePhase4CheckerAdapter implements CheckerAdapter {

        @Override
        public List<CheckerResultEntry> execute(
                RunSession session,
                FrozenNativeFacts facts,
                ScopeReplayCoordinator replayCoordinator,
                DependencyOutcome dependencyOutcome) {
            AnalysisConfig cfg = session.getEffectiveConfig();
            List<String> selectedCheckerIds = cfg != null && cfg.checkerIds() != null
                    ? cfg.checkerIds()
                    : List.of();
            if (selectedCheckerIds.isEmpty()) {
                return List.of();
            }

            FrozenDependencyBundle bundle = dependencyOutcome != null
                    && dependencyOutcome.sharedContext() instanceof FrozenDependencyBundle frozen
                    ? frozen
                    : new FrozenDependencyBundle(
                            new CheckerRunner(),
                            CheckerRunner.SliceCollectionResult.empty(),
                            dependencyOutcome != null && dependencyOutcome.dependenciesSection() != null
                                    ? dependencyOutcome.dependenciesSection().capabilities()
                                    : List.of(),
                            Map.of(),
                            Map.of());

            List<CheckerExecutionResult> results = bundle.runner().runCheckers(
                    session,
                    facts,
                    bundle.effectiveCapabilities(),
                    scopeId -> Optional.ofNullable(bundle.frozenGraphs().get(scopeId)),
                    bundle.frozenCheckerSlices(),
                    bundle.slicePrep(),
                    selectedCheckerIds,
                    replayCoordinator::replayAll);
            List<CheckerResultEntry> entries = new ArrayList<>(results.size());
            for (CheckerExecutionResult result : results) {
                entries.add(result.toReportEntry());
            }
            return Collections.unmodifiableList(entries);
        }
    }

    /**
     * Phase 3b stub {@link DependencyAdapter}: marks all 6 capabilities {@code qualified = false} and
     * {@code NOT_EVALUATED}, returning {@code dependencies.assessment = COMPLETE} when neither
     * {@code slice_requests} nor slice-using checkers demand dependency capabilities, or
     * {@code dependencies.assessment = INCOMPLETE} (triggering exit {@code 4}) when requested.
     */
    private static final class Phase3bStubDependencyAdapter implements DependencyAdapter {

        @Override
        public DependencyOutcome execute(
                RunSession session, FrozenNativeFacts facts, ScopeReplayCoordinator replayCoordinator) {
            AnalysisConfig cfg = session.getEffectiveConfig();
            DiagnosticCollector diagnostics = session.getDiagnosticCollector();

            EnumSet<CapabilityId> requiredCaps = collectRequiredCapabilities(cfg);
            List<CapabilityStatus> capabilities = new ArrayList<>(CapabilityId.values().length);
            for (CapabilityId capId : CapabilityId.values()) {
                boolean required = requiredCaps.contains(capId);
                List<String> diagIds = List.of();
                String scopeSummary = "Not requested";
                if (required) {
                    Diagnostic diag = diagnostics.emit(
                            DiagnosticCode.CHECKER_PREREQUISITE_UNMET,
                            DiagnosticSeverity.WARNING,
                            "Dependency capability " + capId + " is not yet wired in Phase 3b build",
                            ScopeId.run());
                    diagIds = List.of(diag.diagnosticId());
                    scopeSummary = "Phase 3b stub (not evaluated)";
                }
                capabilities.add(new CapabilityStatus(
                        capId,
                        false,
                        required,
                        scopeSummary,
                        ComponentAssessment.NOT_EVALUATED,
                        diagIds));
            }

            List<SliceResultEntry> sliceResults = new ArrayList<>();
            if (cfg.sliceRequests() != null) {
                for (SliceRequestSpec req : cfg.sliceRequests()) {
                    Diagnostic diag = diagnostics.emit(
                            DiagnosticCode.CHECKER_PREREQUISITE_UNMET,
                            DiagnosticSeverity.WARNING,
                            "Slice request '" + req.requestId() + "' is not evaluated in Phase 3b build",
                            req.scope());
                    sliceResults.add(new SliceResultEntry(
                            req.requestId(),
                            req.seed(),
                            req.direction(),
                            req.relations(),
                            req.scope(),
                            ComponentAssessment.NOT_EVALUATED,
                            List.of(),
                            List.of(),
                            List.of(diag.diagnosticId())));
                }
            }

            OverallAssessment assessment = requiredCaps.isEmpty()
                    ? OverallAssessment.COMPLETE
                    : OverallAssessment.INCOMPLETE;
            return DependencyOutcome.of(new DependenciesSection(assessment, capabilities), sliceResults);
        }

        private static EnumSet<CapabilityId> collectRequiredCapabilities(AnalysisConfig cfg) {
            EnumSet<CapabilityId> required = EnumSet.noneOf(CapabilityId.class);
            if (cfg.sliceRequests() != null) {
                for (SliceRequestSpec req : cfg.sliceRequests()) {
                    ScopeKind scopeKind = req.scope().kind();
                    SliceRelations relations = req.relations();
                    if (scopeKind == ScopeKind.DECOMPILER_LOCAL) {
                        required.add(CapabilityId.S01);
                        required.add(CapabilityId.S06);
                    } else {
                        if (relations == SliceRelations.DATA || relations == SliceRelations.BOTH) {
                            required.add(CapabilityId.S01);
                            required.add(CapabilityId.S03);
                            required.add(CapabilityId.S04);
                            required.add(CapabilityId.S06);
                        }
                        if (relations == SliceRelations.CONTROL || relations == SliceRelations.BOTH) {
                            required.add(CapabilityId.S02);
                            required.add(CapabilityId.S03);
                            required.add(CapabilityId.S06);
                        }
                        if (scopeKind == ScopeKind.CONTEXT) {
                            required.add(CapabilityId.S05);
                        }
                    }
                }
            }
            if (cfg.checkerIds() != null && cfg.checkerIds().contains("benign_arithmetic_property")) {
                required.add(CapabilityId.S01);
                required.add(CapabilityId.S03);
                required.add(CapabilityId.S04);
                required.add(CapabilityId.S06);
            }
            return required;
        }
    }

    /**
     * Phase 3b stub {@link CheckerAdapter}: returns an empty list when {@code checker_ids} is empty,
     * or emits {@link ComponentAssessment#NOT_EVALUATED} with {@link DiagnosticCode#CHECKER_PREREQUISITE_UNMET}
     * for each requested checker (rolling up to {@code INCOMPLETE_ASSESSMENT} exit {@code 4}).
     */
    private static final class Phase3bStubCheckerAdapter implements CheckerAdapter {

        @Override
        public List<CheckerResultEntry> execute(
                RunSession session,
                FrozenNativeFacts facts,
                ScopeReplayCoordinator replayCoordinator,
                DependencyOutcome dependencyOutcome) {
            List<String> selected = session.getEffectiveConfig().checkerIds();
            if (selected.isEmpty()) {
                return List.of();
            }
            DiagnosticCollector diagnostics = session.getDiagnosticCollector();
            List<CheckerResultEntry> results = new ArrayList<>(selected.size());
            for (String checkerId : selected) {
                Diagnostic diag = diagnostics.emit(
                        DiagnosticCode.CHECKER_PREREQUISITE_UNMET,
                        DiagnosticSeverity.WARNING,
                        "Checker '" + checkerId + "' is not yet wired in Phase 3b build",
                        ScopeId.run());
                results.add(new CheckerResultEntry(
                        checkerId,
                        PHASE3B_STUB_CHECKER_VERSION,
                        ComponentAssessment.NOT_EVALUATED,
                        null,
                        List.of(diag.diagnosticId()),
                        List.of()));
            }
            return results;
        }
    }
}
