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
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.SliceSeedSelector.DecompilerOpSeed;
import com.bai.contract.SliceSeedSelector.NativeOpSeed;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EntryRegistersAssumption;
import com.bai.contract.StatusEnums.EvidenceKind;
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
import com.bai.solver.CallGraph;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.InterSolver;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.solver.UnresolvedControlFlowLedger;
import com.bai.util.Architecture;
import com.bai.util.DiagnosticCollector;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import com.bai.worker.WorkerRunner.DependencyOutcome;
import com.bai.worker.WorkerRunner.WorkerState;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.mem.AddressSourceInfo;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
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
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.mockito.AdditionalAnswers;
import org.mockito.Mockito;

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

        WorkerRunner runner = new WorkerRunner(inputDir, workDir);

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
        Assert.assertNotNull(onDisk.ghidraRevision());
        Assert.assertFalse(onDisk.ghidraRevision().isBlank());
        Assert.assertEquals(
                StatusEnums.computeImportSnapshotId(
                        ARTIFACT_SHA, request.manifestSha256(), onDisk.ghidraRevision()),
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
            Assert.assertTrue("Phase 4 capability must be qualified: " + cap.id(), cap.qualified());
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
    public void testLivePhase4DefaultWiringExecutesBenignCheckerAndCliSlices() throws Exception {
        Program program = buildSimpleSysV64Program("worker_live_phase4");
        Path inputDir = tempFolder.newFolder("input-live-p4").toPath();
        Path workDir = tempFolder.newFolder("work-live-p4").toPath();

        // Request forward DATA slice from mov eax, 0x2a (0x401000 op 0) -> reaches add eax, 1
        SliceRequestSpec cliSliceB = new SliceRequestSpec(
                "cli-b",
                new NativeOpSeed("ram", "0x401000", 0),
                SliceDirection.FORWARD,
                SliceRelations.DATA,
                ScopeId.function(new FunctionId("ram", "0x401000")),
                1000);
        SliceRequestSpec cliSliceA = new SliceRequestSpec(
                "cli-a",
                new NativeOpSeed("ram", "0x401005", 0),
                SliceDirection.BACKWARD,
                SliceRelations.DATA,
                ScopeId.function(new FunctionId("ram", "0x401000")),
                1000);
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.C_MAIN,
                List.of("memory_corruption", "benign_arithmetic_property"),
                List.of(cliSliceB, cliSliceA),
                false,
                16777216L);
        writeRequest(inputDir, request);

        WorkerRunner runner = new WorkerRunner(inputDir, workDir);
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

        // Z3 disabled => SOLVER is NOT_EVALUATED (other obligations SATISFIED)
        Assert.assertEquals(OverallAssessment.INCOMPLETE, onDisk.nativeSection().assessment());
        Assert.assertTrue(onDisk.nativeSection().obligations().stream()
                .anyMatch(o -> o.id() == NativeObligationId.SOLVER
                        && o.status() == ObligationStatus.NOT_EVALUATED));

        // Requested capabilities (S01, S03, S04, S06) are required=true, qualified=true, COMPLETE
        DependenciesSection deps = onDisk.dependencies();
        Assert.assertEquals(OverallAssessment.COMPLETE, deps.assessment());
        for (CapabilityStatus cap : deps.capabilities()) {
            boolean expectedRequired = cap.id() == CapabilityId.S01
                    || cap.id() == CapabilityId.S03
                    || cap.id() == CapabilityId.S04
                    || cap.id() == CapabilityId.S06;
            Assert.assertEquals("required mismatch for " + cap.id(), expectedRequired, cap.required());
            Assert.assertTrue("qualified mismatch for " + cap.id(), cap.qualified());
            Assert.assertEquals(
                    "assessment mismatch for " + cap.id(),
                    expectedRequired ? ComponentAssessment.COMPLETE : ComponentAssessment.NOT_EVALUATED,
                    cap.assessment());
        }

        // Only CLI slice_requests[] appear in candidate.slices() (sorted by request_id); checker slices stay internal
        Assert.assertEquals(2, onDisk.slices().size());
        SliceResultEntry sliceA = onDisk.slices().get(0);
        SliceResultEntry sliceB = onDisk.slices().get(1);
        Assert.assertEquals("cli-a", sliceA.requestId());
        Assert.assertEquals("cli-b", sliceB.requestId());
        Assert.assertEquals(ComponentAssessment.COMPLETE, sliceA.assessment());
        Assert.assertEquals(ComponentAssessment.COMPLETE, sliceB.assessment());
        Assert.assertEquals(new NativeOpId("ram", "0x401000", 0), sliceB.seed());
        Assert.assertTrue("Forward DATA slice from mov eax, 0x2a should have >= 2 members",
                sliceB.members().size() >= 2);
        Assert.assertFalse("Forward DATA slice should include edges", sliceB.edges().isEmpty());

        Assert.assertEquals(2, onDisk.checkers().size());
        CheckerResultEntry benignRes = onDisk.checkers().stream()
                .filter(c -> "benign_arithmetic_property".equals(c.checkerId()))
                .findFirst()
                .orElseThrow();
        CheckerResultEntry memRes = onDisk.checkers().stream()
                .filter(c -> "memory_corruption".equals(c.checkerId()))
                .findFirst()
                .orElseThrow();
        Assert.assertEquals(ComponentAssessment.COMPLETE, benignRes.assessment());
        Assert.assertFalse("benign_arithmetic_property must emit observation for 0x2b constant INT_ADD",
                benignRes.observations().isEmpty());
        Assert.assertTrue(benignRes.observations().stream().anyMatch(
                o -> o.evidenceKind() == EvidenceKind.OBSERVATION
                        && o.canonicalEvidenceKey().contains("BENIGN_ARITH_CONST|0x2b")));
        Assert.assertEquals(ComponentAssessment.COMPLETE, memRes.assessment());
        Assert.assertTrue(memRes.observations().isEmpty());
    }

    @Test
    public void testLivePhase4ZeroTriggerCleanBinaryAndExplicitPhase3bStubs() throws Exception {
        ProgramBuilder pb = createSysV64Program("worker_zero_trigger");
        createExecutableMemory(pb, "0x401000", 0x1000);
        int txId = pb.getProgram().startTransaction("Assemble nop ret");
        boolean commit = false;
        try {
            pb.setBytes("0x401000", "90 c3");
            pb.disassemble("0x401000", 2);
            pb.createEmptyFunction("main", "0x401000", 2, IntegerDataType.dataType);
            commit = true;
        } finally {
            pb.getProgram().endTransaction(txId, commit);
        }
        Program cleanProgram = pb.getProgram();

        Path inputDir = tempFolder.newFolder("input-zero").toPath();
        Path workDir = tempFolder.newFolder("work-zero").toPath();
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of("benign_arithmetic_property"),
                List.of(),
                false,
                16777216L);
        writeRequest(inputDir, request);

        WorkerRunner liveRunner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.livePhase4DependencyAdapter(),
                WorkerRunner.livePhase4CheckerAdapter(),
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> GHIDRA_REV);
        liveRunner.run(cleanProgram, TaskMonitor.DUMMY);
        WorkerCandidate liveCandidate = readCandidate(workDir);
        Assert.assertEquals(OverallAssessment.COMPLETE, liveCandidate.dependencies().assessment());
        for (CapabilityStatus cap : liveCandidate.dependencies().capabilities()) {
            boolean expectedReq = cap.id() == CapabilityId.S01
                    || cap.id() == CapabilityId.S03
                    || cap.id() == CapabilityId.S04
                    || cap.id() == CapabilityId.S06;
            Assert.assertEquals(expectedReq, cap.required());
            if (expectedReq) {
                Assert.assertEquals(ComponentAssessment.COMPLETE, cap.assessment());
                Assert.assertEquals("0 slice triggers matched across analyzed scope", cap.scopeSummary());
            }
        }
        Assert.assertEquals(1, liveCandidate.checkers().size());
        Assert.assertEquals(ComponentAssessment.COMPLETE, liveCandidate.checkers().get(0).assessment());
        Assert.assertTrue(liveCandidate.checkers().get(0).observations().isEmpty());

        // Also confirm explicit Phase 3b stub adapters remain callable when injected
        WorkerRunner stubRunner = new WorkerRunner(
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
        stubRunner.run(cleanProgram, TaskMonitor.DUMMY);
        WorkerCandidate stubCandidate = readCandidate(workDir);
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, stubCandidate.checkers().get(0).assessment());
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

    @Test
    public void testRequestFallbackToWorkDirWhenMissingInInputDir() throws Exception {
        Program program = buildSimpleSysV64Program("worker_workdir_req");
        Path inputDir = tempFolder.newFolder("input-empty-req").toPath();
        Path workDir = tempFolder.newFolder("work-fallback-req").toPath();

        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                false,
                16777216L);
        Files.writeString(
                workDir.resolve("request.json"),
                StrictJsonCodec.writeCompactJson(request),
                StandardCharsets.UTF_8);

        WorkerRunner runner = new WorkerRunner(inputDir, workDir);
        WorkerCandidate returned = runner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, returned.execution().outcome());
        Assert.assertEquals(readCandidate(workDir), returned);
    }

    @Test
    public void testMalformedUnsupportedProfileAndShaMismatchRequestsFailClosed() throws Exception {
        Program program = buildSimpleSysV64Program("worker_bad_requests");

        // 1. Malformed request.json
        Path inputMalformed = tempFolder.newFolder("input-malformed").toPath();
        Path workMalformed = tempFolder.newFolder("work-malformed").toPath();
        Files.writeString(inputMalformed.resolve("request.json"), "{not-valid-json", StandardCharsets.UTF_8);
        new WorkerRunner(inputMalformed, workMalformed).run(program, TaskMonitor.DUMMY);
        WorkerCandidate malformedCand = readCandidate(workMalformed);
        Assert.assertEquals(ExecutionOutcome.FAILED, malformedCand.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, malformedCand.execution().reasonCode());
        Assert.assertTrue(malformedCand.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.CONFIG_VALIDATION_FAILED));

        // 2. Unsupported profile_id
        Path inputBadProfile = tempFolder.newFolder("input-bad-prof").toPath();
        Path workBadProfile = tempFolder.newFolder("work-bad-prof").toPath();
        AnalysisConfig badProfCfg = new AnalysisConfig(
                1,
                "unsupported-profile-v9",
                new EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                null,
                null);
        WorkerRequest badProfReq = new WorkerRequest(
                1, "run-bad-prof", ARTIFACT_SHA, "unsupported-profile-v9", "0".repeat(64), badProfCfg);
        writeRequest(inputBadProfile, badProfReq);
        new WorkerRunner(inputBadProfile, workBadProfile).run(program, TaskMonitor.DUMMY);
        WorkerCandidate badProfCand = readCandidate(workBadProfile);
        Assert.assertEquals(ExecutionOutcome.FAILED, badProfCand.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, badProfCand.execution().reasonCode());
        Assert.assertTrue(badProfCand.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNSUPPORTED_PROFILE));

        // 3. Manifest SHA-256 mismatch
        Path inputBadSha = tempFolder.newFolder("input-bad-sha").toPath();
        Path workBadSha = tempFolder.newFolder("work-bad-sha").toPath();
        WorkerRequest validReq = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                false,
                16777216L);
        WorkerRequest badShaReq = new WorkerRequest(
                1,
                validReq.runId(),
                validReq.artifactSha256(),
                validReq.profileId(),
                "0".repeat(64),
                validReq.effectiveConfig());
        writeRequest(inputBadSha, badShaReq);
        new WorkerRunner(inputBadSha, workBadSha).run(program, TaskMonitor.DUMMY);
        WorkerCandidate badShaCand = readCandidate(workBadSha);
        Assert.assertEquals(ExecutionOutcome.FAILED, badShaCand.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, badShaCand.execution().reasonCode());
        Assert.assertTrue(badShaCand.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.CONFIG_VALIDATION_FAILED));
    }

    @Test
    public void testPreAnalysisErrorMarkerMalformedBlankAndInvalidEnums() throws Exception {
        Program program = buildSimpleSysV64Program("worker_marker_edges");
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                false,
                16777216L);

        // 1. Malformed .preanalysis-error.json
        Path input1 = tempFolder.newFolder("input-pre-malformed").toPath();
        Path work1 = tempFolder.newFolder("work-pre-malformed").toPath();
        writeRequest(input1, request);
        Files.writeString(work1.resolve(".preanalysis-error.json"), "{broken", StandardCharsets.UTF_8);
        new WorkerRunner(input1, work1).run(program, TaskMonitor.DUMMY);
        WorkerCandidate cand1 = readCandidate(work1);
        Assert.assertEquals(ExecutionOutcome.FAILED, cand1.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, cand1.execution().reasonCode());
        Assert.assertTrue(cand1.diagnostics().get(0).message().contains("Malformed pre-analysis error marker"));

        // 2. Disallowed FAILED reason_code (COMPLETED -> sanitized to INTERNAL_ERROR), blank diagnostic_code, blank message
        Path input2 = tempFolder.newFolder("input-pre-blank").toPath();
        Path work2 = tempFolder.newFolder("work-pre-blank").toPath();
        writeRequest(input2, request);
        Map<String, Object> blankPayload = new LinkedHashMap<>();
        blankPayload.put("reason_code", ExecutionReasonCode.COMPLETED.name());
        blankPayload.put("diagnostic_code", "   ");
        blankPayload.put("message", "   ");
        Files.writeString(
                work2.resolve(".preanalysis-error.json"),
                StrictJsonCodec.writeCompactJson(blankPayload),
                StandardCharsets.UTF_8);
        new WorkerRunner(input2, work2).run(program, TaskMonitor.DUMMY);
        WorkerCandidate cand2 = readCandidate(work2);
        Assert.assertEquals(ExecutionOutcome.FAILED, cand2.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, cand2.execution().reasonCode());
        Assert.assertEquals(DiagnosticCode.WORKER_EXECUTION_FAILED, cand2.diagnostics().get(0).code());
        Assert.assertEquals("Pre-analysis validation failed", cand2.diagnostics().get(0).message());

        // 3. Unknown enum names in marker fall back cleanly
        Path input3 = tempFolder.newFolder("input-pre-enum").toPath();
        Path work3 = tempFolder.newFolder("work-pre-enum").toPath();
        writeRequest(input3, request);
        Map<String, Object> badEnumPayload = new LinkedHashMap<>();
        badEnumPayload.put("reason_code", "NON_EXISTENT_REASON");
        badEnumPayload.put("diagnostic_code", "NON_EXISTENT_DIAG");
        badEnumPayload.put("message", "Explicit error text");
        Files.writeString(
                work3.resolve(".preanalysis-error.json"),
                StrictJsonCodec.writeCompactJson(badEnumPayload),
                StandardCharsets.UTF_8);
        new WorkerRunner(input3, work3).run(program, TaskMonitor.DUMMY);
        WorkerCandidate cand3 = readCandidate(work3);
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, cand3.execution().reasonCode());
        Assert.assertEquals(DiagnosticCode.WORKER_EXECUTION_FAILED, cand3.diagnostics().get(0).code());
        Assert.assertEquals("Explicit error text", cand3.diagnostics().get(0).message());
    }

    @Test
    public void testInMemoryRunSessionPreAnalysisFailuresAndSessionResolution() throws Exception {
        Program program = buildSimpleSysV64Program("worker_inmem_prefail");
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                false,
                16777216L);

        ExecutionReasonCode[] inputReasons = {
            ExecutionReasonCode.INVALID_INPUT,
            ExecutionReasonCode.PROFILE_MISMATCH,
            ExecutionReasonCode.INVALID_ENTRY,
            ExecutionReasonCode.DEADLINE_EXCEEDED
        };
        ExecutionReasonCode[] expectedReasons = {
            ExecutionReasonCode.INVALID_INPUT,
            ExecutionReasonCode.PROFILE_MISMATCH,
            ExecutionReasonCode.INVALID_ENTRY,
            ExecutionReasonCode.INTERNAL_ERROR
        };
        DiagnosticCode[] expectedDiags = {
            DiagnosticCode.INPUT_VALIDATION_FAILED,
            DiagnosticCode.PROFILE_BINARY_MISMATCH,
            DiagnosticCode.INVALID_ENTRY_TARGET,
            DiagnosticCode.WORKER_EXECUTION_FAILED
        };
        String[] messages = {"Bad binary input", null, "   ", "Timed out"};

        for (int i = 0; i < inputReasons.length; i++) {
            Path inDir = tempFolder.newFolder("inmem-in-" + i).toPath();
            Path wkDir = tempFolder.newFolder("inmem-wk-" + i).toPath();
            writeRequest(inDir, request);

            RunSession preSession = RunSession.forStrictRun(request, manifest, TaskMonitor.DUMMY);
            preSession.recordPreAnalysisFailure(inputReasons[i], messages[i]);
            GlobalState.runSession = preSession;

            new WorkerRunner(inDir, wkDir).run(program, TaskMonitor.DUMMY);
            WorkerCandidate cand = readCandidate(wkDir);
            Assert.assertEquals(ExecutionOutcome.FAILED, cand.execution().outcome());
            Assert.assertEquals(expectedReasons[i], cand.execution().reasonCode());
            Assert.assertEquals(expectedDiags[i], cand.diagnostics().get(0).code());
            if (messages[i] == null || messages[i].isBlank()) {
                Assert.assertEquals("Pre-analysis validation failed", cand.diagnostics().get(0).message());
            } else {
                Assert.assertEquals(messages[i], cand.diagnostics().get(0).message());
            }
            Assert.assertNull(GlobalState.runSession);
        }

        // Existing GlobalState.runSession reused when request.json is missing (request == null)
        Path missingReqIn = tempFolder.newFolder("inmem-missing-in").toPath();
        Path missingReqWk = tempFolder.newFolder("inmem-missing-wk").toPath();
        RunSession existingForMissing = RunSession.forStrictRun(request, manifest, TaskMonitor.DUMMY);
        existingForMissing.recordPreAnalysisFailure(ExecutionReasonCode.INVALID_INPUT, "From pre-session");
        GlobalState.runSession = existingForMissing;
        new WorkerRunner(missingReqIn, missingReqWk).run(program, TaskMonitor.DUMMY);
        WorkerCandidate missingCand = readCandidate(missingReqWk);
        Assert.assertEquals(ExecutionReasonCode.INVALID_INPUT, missingCand.execution().reasonCode());
        Assert.assertNull(GlobalState.runSession);

        // Existing GlobalState.runSession with DIFFERENT runId is NOT reused for a valid request
        Path mismatchIn = tempFolder.newFolder("inmem-mismatch-in").toPath();
        Path mismatchWk = tempFolder.newFolder("inmem-mismatch-wk").toPath();
        writeRequest(mismatchIn, request);
        WorkerRequest otherRunReq = new WorkerRequest(
                1,
                "other-run-id-999",
                request.artifactSha256(),
                request.profileId(),
                request.manifestSha256(),
                request.effectiveConfig());
        RunSession mismatchedSession = RunSession.forStrictRun(otherRunReq, manifest, TaskMonitor.DUMMY);
        mismatchedSession.recordPreAnalysisFailure(ExecutionReasonCode.INVALID_INPUT, "Stale run failure");
        GlobalState.runSession = mismatchedSession;
        new WorkerRunner(mismatchIn, mismatchWk).run(program, TaskMonitor.DUMMY);
        WorkerCandidate okCand = readCandidate(mismatchWk);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, okCand.execution().outcome());
    }

    @Test
    public void testNullProgramAndNullMonitorFailsClosed() throws Exception {
        Path inputDir = tempFolder.newFolder("input-null-prog").toPath();
        Path workDir = tempFolder.newFolder("work-null-prog").toPath();
        WorkerRequest request = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                false,
                16777216L);
        writeRequest(inputDir, request);

        WorkerCandidate returned = new WorkerRunner(inputDir, workDir).run(null, null);
        Assert.assertEquals(ExecutionOutcome.FAILED, returned.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INVALID_INPUT, returned.execution().reasonCode());
        Assert.assertTrue(returned.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.INPUT_VALIDATION_FAILED));
        Assert.assertEquals(readCandidate(workDir), returned);
    }

    @Test
    public void testEntryResolutionEdgeCasesUnknownSpaceOverflowNullAddrAndMismatchedFunction() throws Exception {
        Program program = buildSimpleSysV64Program("worker_entry_edges");

        // 1. Unknown address space
        Path in1 = tempFolder.newFolder("in-bad-space").toPath();
        Path wk1 = tempFolder.newFolder("wk-bad-space").toPath();
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig badSpaceCfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("nonexistent_space", "0x401000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                manifest.defaults().analysis(),
                manifest.defaults().limits());
        writeRequest(in1, new WorkerRequest(
                1, "run-bad-space", ARTIFACT_SHA, ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64), badSpaceCfg));
        new WorkerRunner(in1, wk1).run(program, TaskMonitor.DUMMY);
        WorkerCandidate c1 = readCandidate(wk1);
        Assert.assertEquals(ExecutionReasonCode.INVALID_ENTRY, c1.execution().reasonCode());
        Assert.assertTrue(c1.diagnostics().get(0).message().contains("Unknown address space"));

        // 2. 64-bit unsigned overflow hex offset triggers parse exception
        Path in2 = tempFolder.newFolder("in-overflow-hex").toPath();
        Path wk2 = tempFolder.newFolder("wk-overflow-hex").toPath();
        AnalysisConfig overflowHexCfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x10000000000000000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                manifest.defaults().analysis(),
                manifest.defaults().limits());
        writeRequest(in2, new WorkerRequest(
                1, "run-overflow-hex", ARTIFACT_SHA, ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64), overflowHexCfg));
        new WorkerRunner(in2, wk2).run(program, TaskMonitor.DUMMY);
        WorkerCandidate c2 = readCandidate(wk2);
        Assert.assertEquals(ExecutionReasonCode.INVALID_ENTRY, c2.execution().reasonCode());
        Assert.assertTrue(c2.diagnostics().get(0).message().contains("Invalid entry address"));

        // 3. AddressSpace.getAddress(long) returns null
        Path in3 = tempFolder.newFolder("in-null-addr").toPath();
        Path wk3 = tempFolder.newFolder("wk-null-addr").toPath();
        writeRequest(in3, buildRequest(
                ProfileManifest.PROFILE_ELF64, "0x401000", EntryMode.GENERIC,
                List.of(), List.of(), false, 16777216L));
        AddressSpace mockSpace = Mockito.mock(
                AddressSpace.class,
                AdditionalAnswers.delegatesTo(program.getAddressFactory().getDefaultAddressSpace()));
        Mockito.doReturn(null).when(mockSpace).getAddress(0x401000L);
        AddressFactory mockAddrFactory = Mockito.mock(
                AddressFactory.class, AdditionalAnswers.delegatesTo(program.getAddressFactory()));
        Mockito.doReturn(mockSpace).when(mockAddrFactory).getAddressSpace("ram");
        Program nullAddrProgram = Mockito.mock(Program.class, AdditionalAnswers.delegatesTo(program));
        Mockito.doReturn(mockAddrFactory).when(nullAddrProgram).getAddressFactory();
        new WorkerRunner(in3, wk3).run(nullAddrProgram, TaskMonitor.DUMMY);
        WorkerCandidate c3 = readCandidate(wk3);
        Assert.assertEquals(ExecutionReasonCode.INVALID_ENTRY, c3.execution().reasonCode());
        Assert.assertTrue(c3.diagnostics().get(0).message().contains("Unable to resolve entry address"));

        // 4. Function returned by getFunctionAt has null entryPoint or non-matching entryPoint
        Path in4 = tempFolder.newFolder("in-mismatch-fn").toPath();
        Path wk4 = tempFolder.newFolder("wk-mismatch-fn").toPath();
        writeRequest(in4, buildRequest(
                ProfileManifest.PROFILE_ELF64, "0x401000", EntryMode.GENERIC,
                List.of(), List.of(), false, 16777216L));
        Address targetAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401000L);
        Address otherAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x402000L);
        Function badFn = Mockito.mock(Function.class);
        Mockito.when(badFn.getEntryPoint()).thenReturn(null).thenReturn(otherAddr);
        FunctionManager mockFnMgr = Mockito.mock(
                FunctionManager.class, AdditionalAnswers.delegatesTo(program.getFunctionManager()));
        Mockito.doReturn(badFn).when(mockFnMgr).getFunctionAt(targetAddr);
        Program badFnProgram = Mockito.mock(Program.class, AdditionalAnswers.delegatesTo(program));
        Mockito.doReturn(mockFnMgr).when(badFnProgram).getFunctionManager();

        new WorkerRunner(in4, wk4).run(badFnProgram, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionReasonCode.INVALID_ENTRY, readCandidate(wk4).execution().reasonCode());
        new WorkerRunner(in4, wk4).run(badFnProgram, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionReasonCode.INVALID_ENTRY, readCandidate(wk4).execution().reasonCode());
    }

    @Test
    public void testBuildScopeSectionResolvesFileOffsetAndHandlesMemoryException() throws Exception {
        Program program = buildSimpleSysV64Program("worker_file_offset");
        Path inputDir = tempFolder.newFolder("in-file-off").toPath();
        Path workDir = tempFolder.newFolder("wk-file-off").toPath();
        writeRequest(inputDir, buildRequest(
                ProfileManifest.PROFILE_ELF64, "0x401000", EntryMode.GENERIC,
                List.of(), List.of(), false, 16777216L));

        Address entryAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401000L);
        AddressSourceInfo mockInfo = Mockito.mock(AddressSourceInfo.class);
        Mockito.when(mockInfo.getFileOffset()).thenReturn(512L);
        Memory mockMem = Mockito.mock(Memory.class, AdditionalAnswers.delegatesTo(program.getMemory()));
        Mockito.doReturn(mockInfo).when(mockMem).getAddressSourceInfo(entryAddr);
        Program wrappedProg = Mockito.mock(Program.class, AdditionalAnswers.delegatesTo(program));
        Mockito.doReturn(mockMem).when(wrappedProg).getMemory();

        WorkerCandidate withOffset = new WorkerRunner(inputDir, workDir).run(wrappedProg, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, withOffset.execution().outcome());
        Assert.assertEquals(Long.valueOf(512L), withOffset.scope().resolvedEntry().fileOffset());

        // Memory.getAddressSourceInfo throwing RuntimeException must degrade fileOffset to null cleanly
        Mockito.doThrow(new IllegalStateException("simulated memory error"))
                .when(mockMem).getAddressSourceInfo(entryAddr);
        WorkerCandidate withoutOffset = new WorkerRunner(inputDir, workDir).run(wrappedProg, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, withoutOffset.execution().outcome());
        Assert.assertNull(withoutOffset.scope().resolvedEntry().fileOffset());
    }

    @Test
    public void testNullableConfigFieldsAndBlankGhidraRevisionFallback() throws Exception {
        Program program = buildSimpleSysV64Program("worker_null_cfg_fields");
        Path inputDir = tempFolder.newFolder("in-null-cfg").toPath();
        Path workDir = tempFolder.newFolder("wk-null-cfg").toPath();

        // 1. entryMode == null, sliceRequests == null, analysis == null, limits == null
        AnalysisConfig allNullsCfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x401000"),
                null,
                List.of(),
                null,
                null,
                null);
        WorkerRequest allNullsReq = new WorkerRequest(
                1,
                "run-null-fields",
                ARTIFACT_SHA,
                ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64),
                allNullsCfg);
        writeRequest(inputDir, allNullsReq);

        WorkerRunner nullRevRunner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.livePhase4DependencyAdapter(),
                WorkerRunner.livePhase4CheckerAdapter(),
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> null);
        WorkerCandidate cand1 = nullRevRunner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, cand1.execution().outcome());
        Assert.assertEquals("12.2_PUBLIC", cand1.ghidraRevision());
        Assert.assertEquals(EntryMode.GENERIC, cand1.scope().entryAssumptions().entryMode());

        // 2. Non-null analysis/limits with null inner fields and blank ghidraRevisionSupplier
        AnalysisConfig partialNullsCfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                new AnalysisSettings(null, null, null, null, null),
                new LimitsSettings(null, null, null, null, null, null, null, null, null, null));
        writeRequest(inputDir, new WorkerRequest(
                1,
                "run-partial-nulls",
                ARTIFACT_SHA,
                ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64),
                partialNullsCfg));
        WorkerRunner blankRevRunner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.livePhase4DependencyAdapter(),
                WorkerRunner.livePhase4CheckerAdapter(),
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> "   ");
        WorkerCandidate cand2 = blankRevRunner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, cand2.execution().outcome());
        Assert.assertEquals("12.2_PUBLIC", cand2.ghidraRevision());
    }

    @Test
    public void testNullCheckerResultsAndNotAssessedOverallOutcome() throws Exception {
        Program program = buildSimpleSysV64Program("worker_not_assessed");
        Path inputDir = tempFolder.newFolder("in-not-assessed").toPath();
        Path workDir = tempFolder.newFolder("wk-not-assessed").toPath();
        writeRequest(inputDir, buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true,
                16777216L));

        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                (session, facts, coordinator) -> {
                    List<CapabilityStatus> caps = new ArrayList<>();
                    for (CapabilityId id : CapabilityId.values()) {
                        caps.add(new CapabilityStatus(
                                id, false, false, "Not evaluated", ComponentAssessment.NOT_EVALUATED, List.of()));
                    }
                    return DependencyOutcome.of(
                            new DependenciesSection(OverallAssessment.NOT_ASSESSED, caps), null);
                },
                (session, facts, coordinator, depOutcome) -> null,
                (entryFn, isMain, session) -> {
                    session.getObligationTracker().markAnalyzingNotStarted();
                    Architecture arch = new Architecture(program);
                    FlatProgramAPI flatApi = new FlatProgramAPI(program);
                    GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, session.getProfileManifest());
                    FrozenPcodeView pcodeView = new FrozenPcodeView(program);
                    ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                            program, flatApi, arch, abi, pcodeView, session, 50, 3, true, false);
                    Context entryCtx = Context.getEntryContext(entryFn);
                    return FrozenNativeFacts.freeze(
                            session,
                            pcodeView,
                            CallGraph.fromNativeTransitions(entryFn, Map.of(entryFn, Set.of())),
                            entryFn,
                            entryCtx,
                            new ResolvedCallSiteIndex(),
                            new UnresolvedControlFlowLedger(),
                            runCtx);
                },
                () -> GHIDRA_REV);

        WorkerCandidate cand = runner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, cand.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.NOT_ASSESSED, cand.execution().reasonCode());
        Assert.assertTrue(cand.checkers().isEmpty());
        Assert.assertTrue(cand.slices().isEmpty());
        Assert.assertEquals(cand, readCandidate(workDir));
    }

    @Test
    public void testUnhandledExceptionsWithNullOrBlankMessagesAndErrorInFinally() throws Exception {
        Program program = buildSimpleSysV64Program("worker_exceptions");
        Path inputDir = tempFolder.newFolder("in-ex").toPath();
        Path workDir = tempFolder.newFolder("wk-ex").toPath();
        writeRequest(inputDir, buildRequest(
                ProfileManifest.PROFILE_ELF64, "0x401000", EntryMode.GENERIC,
                List.of(), List.of(), false, 16777216L));

        // 1. Exception with null message -> uses exception class simple name
        WorkerRunner nullMsgRunner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter(),
                (entryFn, isMain, session) -> {
                    throw new RuntimeException();
                },
                () -> GHIDRA_REV);
        WorkerCandidate c1 = nullMsgRunner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.FAILED, c1.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, c1.execution().reasonCode());
        Assert.assertTrue(c1.diagnostics().get(0).message().contains("RuntimeException"));

        // 2. Exception with blank message -> uses exception class simple name
        WorkerRunner blankMsgRunner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter(),
                (entryFn, isMain, session) -> {
                    throw new IllegalStateException("   ");
                },
                () -> GHIDRA_REV);
        WorkerCandidate c2 = blankMsgRunner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.FAILED, c2.execution().outcome());
        Assert.assertTrue(c2.diagnostics().get(0).message().contains("IllegalStateException"));

        // 3. Fatal Error bypasses catch(Exception) -> finally builds fallback candidate, writes it, resets state
        WorkerRunner fatalErrorRunner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter(),
                (entryFn, isMain, session) -> {
                    throw new Error("simulated fatal error");
                },
                () -> GHIDRA_REV);
        Error expected = Assert.assertThrows(
                Error.class, () -> fatalErrorRunner.run(program, TaskMonitor.DUMMY));
        Assert.assertEquals("simulated fatal error", expected.getMessage());
        Assert.assertEquals(WorkerState.TERMINAL, fatalErrorRunner.getCurrentState());
        Assert.assertNull(GlobalState.runSession);
        WorkerCandidate c3 = readCandidate(workDir);
        Assert.assertEquals(ExecutionOutcome.FAILED, c3.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INTERNAL_ERROR, c3.execution().reasonCode());
        Assert.assertTrue(c3.diagnostics().stream()
                .anyMatch(d -> d.message().contains("Worker finalized without candidate result")));
    }

    @Test
    public void testWriteCandidateSafelySwallowsIoFailureWhenReportBytesTooSmallForFallback() throws Exception {
        Program program = buildSimpleSysV64Program("worker_tiny_cap");
        Path inputDir = tempFolder.newFolder("in-tiny-cap").toPath();
        Path workDir = tempFolder.newFolder("wk-tiny-cap").toPath();

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        LimitsSettings defLimits = manifest.defaults().limits();
        LimitsSettings tinyLimits = new LimitsSettings(
                defLimits.artifactBytes(),
                defLimits.wallTimeMs(),
                defLimits.solverQueryMs(),
                defLimits.solverTotalMs(),
                defLimits.dependencyWorkBudget(),
                defLimits.workerMemoryBytes(),
                defLimits.workerTasks(),
                defLimits.workspaceBytes(),
                10L,
                defLimits.terminationGraceMs());
        AnalysisConfig cfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                manifest.defaults().analysis(),
                tinyLimits);
        writeRequest(inputDir, new WorkerRequest(
                1, "run-tiny-cap", ARTIFACT_SHA, ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64), cfg));

        WorkerRunner runner = new WorkerRunner(inputDir, workDir);
        WorkerCandidate result = runner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, result.execution().outcome());
        Assert.assertEquals(WorkerState.TERMINAL, runner.getCurrentState());
        Assert.assertFalse("candidate.json must not exist when even fallback exceeds 10 bytes",
                Files.exists(workDir.resolve("candidate.json")));
    }

    @Test
    public void testUnsupportedPcodeOpRecordsUnqualifiedOpcodeInNativeSection() throws Exception {
        ProgramBuilder pb = createSysV64Program("worker_float_op");
        createExecutableMemory(pb, "0x401000", 0x1000);
        int txId = pb.getProgram().startTransaction("Assemble addsd xmm0, xmm1; ret");
        boolean commit = false;
        try {
            // addsd xmm0, xmm1 (FLOAT_ADD); ret (RETURN)
            pb.setBytes("0x401000", "f2 0f 58 c1 c3");
            pb.disassemble("0x401000", 5);
            pb.createEmptyFunction("main", "0x401000", 5, IntegerDataType.dataType);
            commit = true;
        } finally {
            pb.getProgram().endTransaction(txId, commit);
        }

        Path inputDir = tempFolder.newFolder("in-float").toPath();
        Path workDir = tempFolder.newFolder("wk-float").toPath();
        writeRequest(inputDir, buildRequest(
                ProfileManifest.PROFILE_ELF64, "0x401000", EntryMode.GENERIC,
                List.of(), List.of(), false, 16777216L));

        new WorkerRunner(inputDir, workDir).run(pb.getProgram(), TaskMonitor.DUMMY);
        WorkerCandidate cand = readCandidate(workDir);
        NativeSection nativeSec = cand.nativeSection();
        Assert.assertNotNull(nativeSec);
        Assert.assertTrue(nativeSec.encounteredUniqueOpCount() > nativeSec.supportedEvaluatedOpCount());
        Assert.assertTrue(nativeSec.encounteredUniqueOpcodes().contains("FLOAT_ADD"));
        Assert.assertFalse(nativeSec.supportedEvaluatedOpcodes().contains("FLOAT_ADD"));
    }

    @Test
    public void testRunnerWithShutdownHookRegistrationAndSmallTerminationGraceMs() throws Exception {
        Program program = buildSimpleSysV64Program("worker_hook_reg");
        Path inputDir = tempFolder.newFolder("in-hook-reg").toPath();
        Path workDir = tempFolder.newFolder("wk-hook-reg").toPath();

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        LimitsSettings defLimits = manifest.defaults().limits();
        LimitsSettings smallGrace = new LimitsSettings(
                defLimits.artifactBytes(),
                defLimits.wallTimeMs(),
                defLimits.solverQueryMs(),
                defLimits.solverTotalMs(),
                defLimits.dependencyWorkBudget(),
                defLimits.workerMemoryBytes(),
                defLimits.workerTasks(),
                defLimits.workspaceBytes(),
                defLimits.reportBytes(),
                100L);
        AnalysisConfig cfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                manifest.defaults().analysis(),
                smallGrace);
        writeRequest(inputDir, new WorkerRequest(
                1, "run-small-grace", ARTIFACT_SHA, ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64), cfg));

        WorkerRunner runner = new WorkerRunner(
                inputDir,
                workDir,
                WorkerRunner.livePhase4DependencyAdapter(),
                WorkerRunner.livePhase4CheckerAdapter(),
                (entryFn, isMain, session) -> {
                    InterSolver solver = new InterSolver(entryFn, isMain, session);
                    solver.run();
                    return solver.freezeFacts();
                },
                () -> GHIDRA_REV,
                true,
                () -> { });

        WorkerCandidate cand = runner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, cand.execution().outcome());
        Assert.assertEquals(WorkerState.TERMINAL, runner.getCurrentState());
    }

    @Test
    public void testCreateShutdownHookEdgeCasesAndInterruptedWait() throws Exception {
        // Null thread, null monitor, null latch, and callback throwing RuntimeException
        Thread hook1 = WorkerRunner.createShutdownHook(
                null,
                null,
                null,
                50L,
                () -> {
                    throw new RuntimeException("best-effort callback failure");
                });
        hook1.start();
        hook1.join(2000L);
        Assert.assertFalse(hook1.isAlive());

        // Interrupting shutdown hook while awaiting completionLatch restores interrupt flag and exits cleanly
        CountDownLatch neverCounted = new CountDownLatch(1);
        Thread hook2 = WorkerRunner.createShutdownHook(null, null, neverCounted, 3000L, null);
        hook2.start();
        hook2.interrupt();
        hook2.join(2000L);
        Assert.assertFalse(hook2.isAlive());
    }

    @Test
    public void testAlternativeConstructorsAndDependencyOutcomeNullSlices() {
        WorkerRunner defaultRunner = new WorkerRunner();
        Assert.assertEquals(WorkerState.VALIDATING, defaultRunner.getCurrentState());
        Assert.assertTrue(defaultRunner.getStateHistory().isEmpty());

        WorkerRunner adapterRunner = new WorkerRunner(
                WorkerRunner.phase3bStubDependencyAdapter(),
                WorkerRunner.phase3bStubCheckerAdapter());
        Assert.assertEquals(WorkerState.VALIDATING, adapterRunner.getCurrentState());

        List<CapabilityStatus> caps = new ArrayList<>();
        for (CapabilityId id : CapabilityId.values()) {
            caps.add(new CapabilityStatus(
                    id, true, false, "unused", ComponentAssessment.NOT_EVALUATED, List.of()));
        }
        DependenciesSection deps = new DependenciesSection(OverallAssessment.NOT_ASSESSED, caps);
        DependencyOutcome outcomeNullSlices = DependencyOutcome.of(deps, null);
        Assert.assertTrue(outcomeNullSlices.slices().isEmpty());
        Assert.assertNull(outcomeNullSlices.sharedContext());

        DependencyOutcome fullNullSlices = new DependencyOutcome(deps, null, "ctx");
        Assert.assertTrue(fullNullSlices.slices().isEmpty());
        Assert.assertEquals("ctx", fullNullSlices.sharedContext());
    }

    @Test
    public void testLivePhase4DependencyAdapterBudgetExhaustedProducesIncompleteDeps() throws Exception {
        Program program = buildSimpleSysV64Program("worker_dep_budget");
        Path inputDir = tempFolder.newFolder("in-dep-budget").toPath();
        Path workDir = tempFolder.newFolder("wk-dep-budget").toPath();

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        LimitsSettings defLimits = manifest.defaults().limits();
        LimitsSettings tinyDepBudget = new LimitsSettings(
                defLimits.artifactBytes(),
                defLimits.wallTimeMs(),
                defLimits.solverQueryMs(),
                defLimits.solverTotalMs(),
                1,
                defLimits.workerMemoryBytes(),
                defLimits.workerTasks(),
                defLimits.workspaceBytes(),
                defLimits.reportBytes(),
                defLimits.terminationGraceMs());
        SliceRequestSpec sliceReq = new SliceRequestSpec(
                "cli-budget-1",
                new NativeOpSeed("ram", "0x401000", 0),
                SliceDirection.FORWARD,
                SliceRelations.DATA,
                ScopeId.function(new FunctionId("ram", "0x401000")),
                1);
        AnalysisConfig cfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(sliceReq),
                new AnalysisSettings(50, 3, 1024, 100000, false),
                tinyDepBudget);
        writeRequest(inputDir, new WorkerRequest(
                1, "run-dep-budget", ARTIFACT_SHA, ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64), cfg));

        new WorkerRunner(inputDir, workDir).run(program, TaskMonitor.DUMMY);
        WorkerCandidate cand = readCandidate(workDir);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, cand.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.INCOMPLETE_ASSESSMENT, cand.execution().reasonCode());
        Assert.assertEquals(OverallAssessment.INCOMPLETE, cand.dependencies().assessment());
        Assert.assertEquals(1, cand.slices().size());
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, cand.slices().get(0).assessment());
    }

    @Test
    public void testLivePhase4AdaptersWithNullConfigNullOutcomeAndNonBundleContext() throws Exception {
        Program program = buildSimpleSysV64Program("worker_live_adapter_edges");
        bindGlobalState(program);
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        Function entryFn = program.getFunctionManager().getFunctionAt(
                program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401000L));
        Assert.assertNotNull(entryFn);

        WorkerRequest reqWithChecker = buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of("memory_corruption"),
                List.of(),
                false,
                16777216L);
        RunSession realSession = RunSession.forStrictRun(reqWithChecker, manifest, TaskMonitor.DUMMY);
        InterSolver solver = new InterSolver(entryFn, false, realSession);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();
        ScopeReplayCoordinator coordinator = new ScopeReplayCoordinator(facts);

        // 1. LivePhase4DependencyAdapter & LivePhase4CheckerAdapter with null effectiveConfig
        RunSession nullCfgSession = Mockito.mock(RunSession.class);
        Mockito.when(nullCfgSession.getEffectiveConfig()).thenReturn(null);
        Mockito.when(nullCfgSession.getProfileManifest()).thenReturn(manifest);
        Mockito.when(nullCfgSession.getDiagnosticCollector()).thenReturn(new DiagnosticCollector());

        DependencyOutcome nullCfgDep = WorkerRunner.livePhase4DependencyAdapter()
                .execute(nullCfgSession, facts, coordinator);
        Assert.assertEquals(OverallAssessment.COMPLETE, nullCfgDep.dependenciesSection().assessment());
        Assert.assertTrue(nullCfgDep.slices().isEmpty());

        List<CheckerResultEntry> nullCfgCheckers = WorkerRunner.livePhase4CheckerAdapter()
                .execute(nullCfgSession, facts, coordinator, null);
        Assert.assertTrue(nullCfgCheckers.isEmpty());

        // 2. LivePhase4CheckerAdapter with null dependencyOutcome
        List<CheckerResultEntry> nullOutcomeCheckers = WorkerRunner.livePhase4CheckerAdapter()
                .execute(realSession, facts, coordinator, null);
        Assert.assertEquals(1, nullOutcomeCheckers.size());

        // 3. LivePhase4CheckerAdapter with non-FrozenDependencyBundle sharedContext
        List<CapabilityStatus> caps = new ArrayList<>();
        for (CapabilityId id : CapabilityId.values()) {
            caps.add(new CapabilityStatus(
                    id, true, false, "ready", ComponentAssessment.NOT_EVALUATED, List.of()));
        }
        DependencyOutcome nonBundleOutcome = new DependencyOutcome(
                new DependenciesSection(OverallAssessment.NOT_ASSESSED, caps),
                List.of(),
                "non-bundle-context");
        List<CheckerResultEntry> nonBundleCheckers = WorkerRunner.livePhase4CheckerAdapter()
                .execute(realSession, facts, coordinator, nonBundleOutcome);
        Assert.assertEquals(1, nonBundleCheckers.size());
    }

    @Test
    public void testPhase3bStubAdaptersAllScopeKindsRelationsAndEmptyCheckers() throws Exception {
        Program program = buildSimpleSysV64Program("worker_stub_edges");
        Path inputDir = tempFolder.newFolder("in-stub-edges").toPath();
        Path workDir = tempFolder.newFolder("wk-stub-edges").toPath();

        // Case A: empty checkerIds and null sliceRequests -> COMPLETE deps and empty checkers
        AnalysisConfig emptyStubCfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                List.of(),
                null,
                null,
                null);
        writeRequest(inputDir, new WorkerRequest(
                1, "run-stub-empty", ARTIFACT_SHA, ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64), emptyStubCfg));

        WorkerRunner stubRunner = new WorkerRunner(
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
        WorkerCandidate emptyCand = stubRunner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(OverallAssessment.COMPLETE, emptyCand.dependencies().assessment());
        Assert.assertTrue(emptyCand.slices().isEmpty());
        Assert.assertTrue(emptyCand.checkers().isEmpty());

        // Case B: non-slice checker + all slice scope kinds (DECOMPILER_LOCAL, FUNCTION, CONTEXT) and relations
        FunctionId fnId = new FunctionId("ram", "0x401000");
        List<SliceRequestSpec> allKindSlices = List.of(
                new SliceRequestSpec(
                        "stub-decomp",
                        new DecompilerOpSeed(fnId, "0x401000", 1, 0),
                        SliceDirection.BACKWARD,
                        SliceRelations.DATA,
                        ScopeId.decompilerLocal(fnId),
                        100),
                new SliceRequestSpec(
                        "stub-fn-data",
                        new NativeOpSeed("ram", "0x401000", 0),
                        SliceDirection.FORWARD,
                        SliceRelations.DATA,
                        ScopeId.function(fnId),
                        100),
                new SliceRequestSpec(
                        "stub-fn-ctrl",
                        new NativeOpSeed("ram", "0x401000", 0),
                        SliceDirection.BACKWARD,
                        SliceRelations.CONTROL,
                        ScopeId.function(fnId),
                        100),
                new SliceRequestSpec(
                        "stub-ctx-both",
                        new NativeOpSeed("ram", "0x401000", 0),
                        SliceDirection.FORWARD,
                        SliceRelations.BOTH,
                        ScopeId.context(new ContextId(fnId, List.of())),
                        100));
        writeRequest(inputDir, buildRequest(
                ProfileManifest.PROFILE_ELF64,
                "0x401000",
                EntryMode.GENERIC,
                List.of("memory_corruption"),
                allKindSlices,
                false,
                16777216L));

        WorkerCandidate richCand = stubRunner.run(program, TaskMonitor.DUMMY);
        Assert.assertEquals(OverallAssessment.INCOMPLETE, richCand.dependencies().assessment());
        for (CapabilityStatus cap : richCand.dependencies().capabilities()) {
            Assert.assertTrue("Expected all capabilities S01..S06 required: " + cap.id(), cap.required());
            Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, cap.assessment());
        }
        Assert.assertEquals(4, richCand.slices().size());
        for (SliceResultEntry slice : richCand.slices()) {
            Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, slice.assessment());
        }
        Assert.assertEquals(1, richCand.checkers().size());
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, richCand.checkers().get(0).assessment());
    }
}
