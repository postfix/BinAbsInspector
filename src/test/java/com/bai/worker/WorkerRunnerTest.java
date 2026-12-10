package com.bai.worker;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.AnalysisConfig.SliceRequestSpec;
import com.bai.contract.AnalysisReport.CapabilityStatus;
import com.bai.contract.AnalysisReport.CheckerResultEntry;
import com.bai.contract.AnalysisReport.DependenciesSection;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.NativeSection;
import com.bai.contract.AnalysisReport.SliceResultEntry;
import com.bai.contract.ContractValidator;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.SliceSeedSelector.NativeOpSeed;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EntryRegistersAssumption;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.contract.StatusEnums.WritableGlobalsAssumption;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.WorkerCandidate;
import com.bai.contract.WorkerRequest;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.InterSolver;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import com.bai.worker.WorkerRunner.DependencyOutcome;
import com.bai.worker.WorkerRunner.WorkerState;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Unit tests for {@link WorkerRunner} and {@link ScopeReplayCoordinator}.
 */
public class WorkerRunnerTest extends X86ProgramTestBase {

    private static final String ARTIFACT_SHA = "a".repeat(64);
    private static final String GHIDRA_REV = "12.2_PUBLIC_20261016";

    @Rule
    public final TemporaryFolder tempFolder = new TemporaryFolder();

    private Program buildSimpleSysV64Program(String name) throws Exception {
        ProgramBuilder pb = createSysV64Program(name);
        createExecutableMemory(pb, "0x401000", 0x1000);
        int txId = pb.getProgram().startTransaction("Assemble simple x64 function");
        boolean commit = false;
        try {
            // mov eax, 42; add eax, 1; ret (9 bytes)
            pb.setBytes("0x401000", "b8 2a 00 00 00 83 c0 01 c3");
            pb.disassemble("0x401000", 9);
            pb.createEmptyFunction("main", "0x401000", 9, IntegerDataType.dataType);
            commit = true;
        } finally {
            pb.getProgram().endTransaction(txId, commit);
        }
        return pb.getProgram();
    }

    private static WorkerRequest buildRequest(
            String profileId,
            String entryHex,
            EntryMode entryMode,
            List<String> checkerIds,
            List<SliceRequestSpec> sliceRequests,
            boolean enableZ3,
            long reportBytes) {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        LimitsSettings defaultLimits = manifest.defaults().limits();
        LimitsSettings limits = new LimitsSettings(
                defaultLimits.artifactBytes(),
                defaultLimits.wallTimeMs(),
                defaultLimits.solverQueryMs(),
                defaultLimits.solverTotalMs(),
                defaultLimits.dependencyWorkBudget(),
                defaultLimits.workerMemoryBytes(),
                defaultLimits.workerTasks(),
                defaultLimits.workspaceBytes(),
                reportBytes,
                defaultLimits.terminationGraceMs());
        AnalysisConfig raw = new AnalysisConfig(
                1,
                profileId,
                new EntryPoint("ram", entryHex),
                entryMode,
                checkerIds,
                sliceRequests,
                new AnalysisSettings(50, 3, 1024, 100000, enableZ3),
                limits);
        AnalysisConfig effective = ContractValidator.validateAndMaterializeConfig(raw, manifest);
        return new WorkerRequest(
                1,
                "run-test-001",
                ARTIFACT_SHA,
                profileId,
                ProfileManifest.embeddedManifestSha256(profileId),
                effective);
    }

    private static void writeRequest(Path inputDir, WorkerRequest request) throws IOException {
        Files.createDirectories(inputDir);
        Files.writeString(
                inputDir.resolve("request.json"),
                StrictJsonCodec.writeCompactJson(request),
                StandardCharsets.UTF_8);
    }

    private static WorkerCandidate readCandidate(Path workDir) throws IOException {
        byte[] bytes = Files.readAllBytes(workDir.resolve("candidate.json"));
        WorkerCandidate candidate = StrictJsonCodec.readValue(bytes, WorkerCandidate.class);
        ContractValidator.validateWorkerCandidate(candidate);
        return candidate;
    }

    @Test
    public void testHappyPathEmptySlicesAndCheckersTransitionsAndResetsGlobalState() throws Exception {
        Program program = buildSimpleSysV64Program("worker_happy");
        Path inputDir = tempFolder.newFolder("input-happy").toPath();
        Path workDir = tempFolder.newFolder("work-happy").toPath();

        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true,
                16777216L);
        writeRequest(inputDir, request);

        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter(),
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> GHIDRA_REV);

        WorkerCandidate returned = runner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(
                List.of(
                        WorkerState.VALIDATING,
                        WorkerState.IMPORTING,
                        WorkerState.ANALYZING,
                        WorkerState.DEPENDENCIES,
                        WorkerState.CHECKING,
                        WorkerState.FINALIZING,
                        WorkerState.TERMINAL),
                runner.getStateHistory());
        Assert.assertEquals(WorkerState.TERMINAL, runner.getCurrentState());

        WorkerCandidate onDisk = readCandidate(workDir);
        Assert.assertEquals(returned, onDisk);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, onDisk.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.COMPLETED, onDisk.execution().reasonCode());
        Assert.assertEquals(GHIDRA_REV, onDisk.ghidraRevision());
        Assert.assertEquals(
                StatusEnums.computeImportSnapshotId(ARTIFACT_SHA, request.manifestSha256(), GHIDRA_REV),
                onDisk.importSnapshotId());

        Assert.assertNotNull(onDisk.scope());
        Assert.assertNotNull(onDisk.scope().resolvedEntry());
        Assert.assertEquals("0x401000", onDisk.scope().resolvedEntry().addressHex());
        Assert.assertEquals(EntryRegistersAssumption.TOP, onDisk.scope().entryAssumptions().entryRegisters());
        Assert.assertEquals(WritableGlobalsAssumption.TOP, onDisk.scope().entryAssumptions().writableGlobals());

        NativeSection nativeSec = onDisk.nativeSection();
        Assert.assertNotNull(nativeSec);
        Assert.assertEquals(OverallAssessment.COMPLETE, nativeSec.assessment());
        Assert.assertTrue("Expected positive opcode count", nativeSec.encounteredUniqueOpCount() > 0);
        Assert.assertEquals(nativeSec.encounteredUniqueOpCount(), nativeSec.supportedEvaluatedOpCount());
        Assert.assertEquals(nativeSec.encounteredUniqueOpcodes(), nativeSec.supportedEvaluatedOpcodes());

        DependenciesSection deps = onDisk.dependencies();
        Assert.assertNotNull(deps);
        Assert.assertEquals(OverallAssessment.COMPLETE, deps.assessment());
        Assert.assertEquals(6, deps.capabilities().size());
        for (CapabilityStatus cap : deps.capabilities()) {
            Assert.assertFalse(cap.qualified());
            Assert.assertFalse(cap.required());
            Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, cap.assessment());
        }
        Assert.assertTrue(onDisk.slices().isEmpty());
        Assert.assertTrue(onDisk.checkers().isEmpty());

        // GlobalState.resetAll() must have run in FINALIZING's finally
        Assert.assertNull(GlobalState.currentProgram);
        Assert.assertNull(GlobalState.flatAPI);
        Assert.assertNull(GlobalState.arch);
        Assert.assertNull(GlobalState.runSession);
        Assert.assertNull(GlobalState.eEntryFunction);
    }

    @Test
    public void testPhase3bStubMarksRequestedSlicesAndCheckersNotEvaluatedAndIncomplete() throws Exception {
        Program program = buildSimpleSysV64Program("worker_stub_incomplete");
        Path inputDir = tempFolder.newFolder("input-stub").toPath();
        Path workDir = tempFolder.newFolder("work-stub").toPath();

        SliceRequestSpec sliceReq = new SliceRequestSpec(
                "slice-1",
                new NativeOpSeed("ram", "0x401000", 0),
                SliceDirection.BACKWARD,
                SliceRelations.DATA,
                ScopeId.function(new FunctionId("ram", "0x401000")),
                1000);
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.C_MAIN,
                List.of("memory_corruption", "benign_arithmetic_property"),
                List.of(sliceReq),
                false,
                16777216L);
        writeRequest(inputDir, request);

        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter(),
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> GHIDRA_REV);

        runner.run(program, TaskMonitor.DUMMY);
        WorkerCandidate onDisk = readCandidate(workDir);

        Assert.assertEquals(ExecutionOutcome.SUCCESS, onDisk.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INCOMPLETE_ASSESSMENT, onDisk.execution().reasonCode());
        Assert.assertEquals(
                EntryRegistersAssumption.C_MAIN_ARGS,
                onDisk.scope().entryAssumptions().entryRegisters());
        Assert.assertEquals(
                WritableGlobalsAssumption.IMAGE_BYTES,
                onDisk.scope().entryAssumptions().writableGlobals());

        // Z3 disabled => SOLVER is NOT_EVALUATED
        Assert.assertEquals(OverallAssessment.INCOMPLETE, onDisk.nativeSection().assessment());
        Assert.assertTrue(onDisk.nativeSection().obligations().stream()
                .anyMatch(o -> o.id() == NativeObligationId.SOLVER
                        && o.status() == ObligationStatus.NOT_EVALUATED));

        // Requested capabilities (S01, S03, S04, S06) are required=true, qualified=false, NOT_EVALUATED
        DependenciesSection deps = onDisk.dependencies();
        Assert.assertEquals(OverallAssessment.INCOMPLETE, deps.assessment());
        for (CapabilityStatus cap : deps.capabilities()) {
            boolean expectedRequired = cap.id() == CapabilityId.S01
                    || cap.id() == CapabilityId.S03
                    || cap.id() == CapabilityId.S04
                    || cap.id() == CapabilityId.S06;
            Assert.assertEquals("required mismatch for " + cap.id(), expectedRequired, cap.required());
            Assert.assertFalse(cap.qualified());
            Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, cap.assessment());
        }

        Assert.assertEquals(1, onDisk.slices().size());
        SliceResultEntry slice = onDisk.slices().get(0);
        Assert.assertEquals("slice-1", slice.requestId());
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, slice.assessment());
        Assert.assertTrue(slice.seed() instanceof NativeOpSeed);

        Assert.assertEquals(2, onDisk.checkers().size());
        for (CheckerResultEntry checker : onDisk.checkers()) {
            Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, checker.assessment());
            Assert.assertTrue(checker.observations().isEmpty());
            Assert.assertFalse(checker.diagnosticIds().isEmpty());
        }
    }

    @Test
    public void testPluggablePhase4AdaptersAndAdapterExceptionIsolation() throws Exception {
        Program program = buildSimpleSysV64Program("worker_pluggable");
        Path inputDir = tempFolder.newFolder("input-pluggable").toPath();
        Path workDir = tempFolder.newFolder("work-pluggable").toPath();

        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of("memory_corruption"),
                List.of(),
                true,
                16777216L);
        writeRequest(inputDir, request);

        WorkerRunner.DependencyAdapter liveDep = (session, facts, coordinator) -> {
            List<CapabilityStatus> caps = new ArrayList<>();
            for (CapabilityId id : CapabilityId.values()) {
                caps.add(new CapabilityStatus(id, true, false, "Not requested", ComponentAssessment.NOT_EVALUATED,
                        List.of()));
            }
            return DependencyOutcome.of(new DependenciesSection(OverallAssessment.COMPLETE, caps), List.of());
        };
        WorkerRunner.CheckerAdapter liveChecker = (session, facts, coordinator, depOutcome) -> List.of(
                new CheckerResultEntry(
                        "memory_corruption",
                        "1.0.0",
                        ComponentAssessment.COMPLETE,
                        "Frame bounds only",
                        List.of(),
                        List.of()));

        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                liveDep,
                liveChecker,
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> GHIDRA_REV);

        runner.run(program, TaskMonitor.DUMMY);
        WorkerCandidate ok = readCandidate(workDir);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, ok.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.COMPLETED, ok.execution().reasonCode());
        Assert.assertEquals(ComponentAssessment.COMPLETE, ok.checkers().get(0).assessment());

        // Now verify adapter exception routes cleanly to FAILED / INTERNAL_ERROR and resets GlobalState
        WorkerRunner failingRunner = new WorkerRunner(
                inputDir,
                workDir,
                (session, facts, coordinator) -> {
                    throw new IllegalStateException("Injected dependency phase failure");
                },
                liveChecker,
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> GHIDRA_REV);
        failingRunner.run(program, TaskMonitor.DUMMY);
        WorkerCandidate failed = readCandidate(workDir);
        Assert.assertEquals(ExecutionOutcome.FAILED, failed.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, failed.execution().reasonCode());
        Assert.assertNull(failed.nativeSection());
        Assert.assertNull(failed.dependencies());
        Assert.assertNull(GlobalState.runSession);
    }

    @Test
    public void testPreAnalysisFailureShortCircuitsToFinalizingAndTerminal() throws Exception {
        Program program = buildSimpleSysV64Program("worker_preanalysis_fail");
        Path inputDir = tempFolder.newFolder("input-prefail").toPath();
        Path workDir = tempFolder.newFolder("work-prefail").toPath();

        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true,
                16777216L);
        writeRequest(inputDir, request);

        Map<String, Object> errorPayload = new LinkedHashMap<>();
        errorPayload.put("schema_version", 1);
        errorPayload.put("reason_code", ExecutionReasonCode.PROFILE_MISMATCH.name());
        errorPayload.put("diagnostic_code", DiagnosticCode.PROFILE_BINARY_MISMATCH.name());
        errorPayload.put("error_kind", "PROFILE_MISMATCH");
        errorPayload.put("message", "ELF binary cannot run on PE profile");
        Files.writeString(
                workDir.resolve(".preanalysis-error.json"),
                StrictJsonCodec.writeCompactJson(errorPayload),
                StandardCharsets.UTF_8);

        AtomicBoolean solverInvoked = new AtomicBoolean(false);
        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter(),
                (entryFn, isMain, session) -> {
                    solverInvoked.set(true);
                    throw new AssertionError("Solver must not execute after pre-analysis failure");
                },
                () -> GHIDRA_REV);

        runner.run(program, TaskMonitor.DUMMY);
        Assert.assertFalse(solverInvoked.get());
        Assert.assertEquals(
                List.of(WorkerState.VALIDATING, WorkerState.FINALIZING, WorkerState.TERMINAL),
                runner.getStateHistory());

        WorkerCandidate candidate = readCandidate(workDir);
        Assert.assertEquals(ExecutionOutcome.FAILED, candidate.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.PROFILE_MISMATCH, candidate.execution().reasonCode());
        Assert.assertNull(candidate.nativeSection());
        Assert.assertNull(candidate.dependencies());
        Assert.assertTrue(candidate.slices().isEmpty());
        Assert.assertTrue(candidate.checkers().isEmpty());
        Assert.assertFalse(candidate.diagnostics().isEmpty());
        Assert.assertEquals(DiagnosticCode.PROFILE_BINARY_MISMATCH, candidate.diagnostics().get(0).code());
        Assert.assertNull(GlobalState.runSession);
    }

    @Test
    public void testInvalidEntryMidFunctionFailsClosedWithoutFallback() throws Exception {
        Program program = buildSimpleSysV64Program("worker_bad_entry");
        Path inputDir = tempFolder.newFolder("input-badentry").toPath();
        Path workDir = tempFolder.newFolder("work-badentry").toPath();

        // 0x401005 is mid-function inside main (0x401000..0x401008) -> must fail closed!
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401005",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true,
                16777216L);
        writeRequest(inputDir, request);

        AtomicBoolean solverInvoked = new AtomicBoolean(false);
        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter(),
                (entryFn, isMain, session) -> {
                    solverInvoked.set(true);
                    throw new AssertionError("Solver must not execute for invalid entry");
                },
                () -> GHIDRA_REV);

        runner.run(program, TaskMonitor.DUMMY);
        Assert.assertFalse(solverInvoked.get());
        Assert.assertEquals(
                List.of(WorkerState.VALIDATING, WorkerState.FINALIZING, WorkerState.TERMINAL),
                runner.getStateHistory());

        WorkerCandidate candidate = readCandidate(workDir);
        Assert.assertEquals(ExecutionOutcome.FAILED, candidate.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INVALID_ENTRY, candidate.execution().reasonCode());
        Assert.assertTrue(candidate.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.INVALID_ENTRY_TARGET));
        Assert.assertNull(candidate.scope().resolvedEntry());
    }

    @Test
    public void testMissingRequestJsonProducesFailedCandidate() throws Exception {
        Program program = buildSimpleSysV64Program("worker_missing_req");
        Path inputDir = tempFolder.newFolder("input-missing").toPath();
        Path workDir = tempFolder.newFolder("work-missing").toPath();

        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter(),
                (entryFn, isMain, session) -> {
                    throw new AssertionError("Solver must not execute without request.json");
                },
                () -> GHIDRA_REV);

        runner.run(program, TaskMonitor.DUMMY);
        WorkerCandidate candidate = readCandidate(workDir);
        Assert.assertEquals(ExecutionOutcome.FAILED, candidate.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, candidate.execution().reasonCode());
        Assert.assertTrue(candidate.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.CONFIG_VALIDATION_FAILED));
    }

    @Test
    public void testReportLimitOverflowUsesCompactFallbackCandidate() throws Exception {
        Program program = buildSimpleSysV64Program("worker_overflow");
        Path inputDir = tempFolder.newFolder("input-overflow").toPath();
        Path workDir = tempFolder.newFolder("work-overflow").toPath();

        List<String> allCheckers = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64)
                .registeredCheckerIds();
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                allCheckers,
                List.of(),
                true,
                65536L);
        writeRequest(inputDir, request);

        // Inject a checker emitting oversized diagnostic/observation text exceeding report_bytes=65536
        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                (session, facts, coordinator, dep) -> {
                    String bigMsg = "X".repeat(70000);
                    Diagnostic d = session.getDiagnosticCollector().emit(
                            com.bai.contract.StatusEnums.DiagnosticCode.CHECKER_EXCEPTION,
                            com.bai.contract.StatusEnums.DiagnosticSeverity.ERROR,
                            bigMsg,
                            ScopeId.run());
                    return List.of(new CheckerResultEntry(
                            allCheckers.get(0),
                            "1.0.0",
                            ComponentAssessment.ERROR,
                            null,
                            List.of(d.diagnosticId()),
                            List.of()));
                },
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> GHIDRA_REV);

        runner.run(program, TaskMonitor.DUMMY);
        WorkerCandidate candidate = readCandidate(workDir);
        Assert.assertEquals(ExecutionOutcome.FAILED, candidate.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.REPORT_LIMIT_EXCEEDED, candidate.execution().reasonCode());
        Assert.assertNull(candidate.nativeSection());
        Assert.assertNull(candidate.dependencies());
    }

    @Test
    public void testScopeReplayCoordinatorStreamsReadOnlyWithoutMutatingAbsEnv() throws Exception {
        Program program = buildSimpleSysV64Program("replay_readonly");
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true,
                16777216L);
        RunSession session = RunSession.forStrictRun(request, manifest, TaskMonitor.DUMMY);
        Function entryFn = program.getFunctionManager().getFunctionAt(
                program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401000L));
        Assert.assertNotNull(entryFn);

        InterSolver solver = new InterSolver(entryFn, false, session);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();

        // Snapshot all converged AbsEnvs before replay
        Map<Address, AbsEnv> beforeSnapshot = new LinkedHashMap<>();
        for (Context ctx : facts.contexts()) {
            for (Map.Entry<Address, AbsEnv> entry : ctx.getAbsEnvIn().entrySet()) {
                beforeSnapshot.put(entry.getKey(), new AbsEnv(entry.getValue()));
            }
        }
        Assert.assertFalse("Expected converged AbsEnv entries", beforeSnapshot.isEmpty());

        ScopeReplayCoordinator coordinator = new ScopeReplayCoordinator(facts);
        List<FinalizedOpFact> streamedAll = new ArrayList<>();
        long allCount = coordinator.replayAll(streamedAll::add);
        Assert.assertEquals(allCount, streamedAll.size());
        Assert.assertTrue(allCount > 0);

        List<FinalizedOpFact> streamedFn = new ArrayList<>();
        long fnCount = coordinator.replayScope(
                ScopeId.function(new FunctionId("ram", "0x401000")),
                streamedFn::add);
        Assert.assertEquals(allCount, fnCount);

        List<FinalizedOpFact> streamedDecomp = new ArrayList<>();
        long decompCount = coordinator.replayScope(
                ScopeId.decompilerLocal(new FunctionId("ram", "0x401000")),
                streamedDecomp::add);
        Assert.assertEquals(0L, decompCount);
        Assert.assertTrue(streamedDecomp.isEmpty());

        // Verify zero AbsEnv mutation
        for (Context ctx : facts.contexts()) {
            for (Map.Entry<Address, AbsEnv> entry : ctx.getAbsEnvIn().entrySet()) {
                AbsEnv original = beforeSnapshot.get(entry.getKey());
                Assert.assertNotNull(original);
                Assert.assertEquals(original, entry.getValue());
            }
        }
    }

    @Test
    public void testShutdownHookCancelsMonitorInterruptsSolverAndWaitsBoundedly() throws Exception {
        TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
        CountDownLatch workerStarted = new CountDownLatch(1);
        CountDownLatch completionLatch = new CountDownLatch(1);
        AtomicBoolean workerInterrupted = new AtomicBoolean(false);
        AtomicBoolean z3Interrupted = new AtomicBoolean(false);

        Thread workerThread = new Thread(() -> {
            workerStarted.countDown();
            try {
                Thread.sleep(5000L);
            } catch (InterruptedException e) {
                workerInterrupted.set(true);
            } finally {
                completionLatch.countDown();
            }
        }, "test-worker-thread");
        workerThread.start();
        Assert.assertTrue(workerStarted.await(2L, TimeUnit.SECONDS));

        Thread hook = WorkerRunner.createShutdownHook(
                workerThread,
                monitor,
                completionLatch,
                1500L,
                () -> z3Interrupted.set(true));
        hook.start();
        hook.join(3000L);

        Assert.assertTrue("Monitor must be cancelled by shutdown hook", monitor.isCancelled());
        Assert.assertTrue("Z3 cancellation callback must run", z3Interrupted.get());
        Assert.assertTrue("Worker thread must be interrupted", workerInterrupted.get());
        Assert.assertEquals(0L, completionLatch.getCount());

        // Also test bounded wait when completionLatch never counts down
        CountDownLatch stuckLatch = new CountDownLatch(1);
        long startNs = System.nanoTime();
        Thread boundedHook = WorkerRunner.createShutdownHook(
                null, new TaskMonitorAdapter(true), stuckLatch, 120L, null);
        boundedHook.start();
        boundedHook.join(2000L);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        Assert.assertTrue("Shutdown hook wait should remain bounded (< 1500 ms), took " + elapsedMs + " ms",
                elapsedMs < 1500L);
    }
}
