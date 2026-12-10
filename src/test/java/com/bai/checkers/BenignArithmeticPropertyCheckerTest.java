package com.bai.checkers;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.dep.DependencyGraph;
import com.bai.dep.SliceService;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.region.Global;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.solver.CallGraph;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FinalizedOpFact.FactKind;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.InterSolver;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.solver.UnresolvedControlFlowLedger;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.Assert;
import org.junit.Test;

/**
 * Verifies {@link BenignArithmeticPropertyChecker} trigger matching, deterministic
 * {@link SliceRequest} sorting, zero-trigger {@code COMPLETE} handling, slice consumption
 * in {@code CHECKING}, and unchanged normalized native results when enabled vs disabled (§8).
 */
public class BenignArithmeticPropertyCheckerTest extends X86ProgramTestBase {

    private static AnalysisConfig configFor(String profileId, List<String> checkerIds) {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        return new AnalysisConfig(
                1,
                profileId,
                new AnalysisConfig.EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                checkerIds,
                List.of(),
                manifest.defaults().analysis(),
                manifest.defaults().limits());
    }

    @Test
    public void testTriggerMatchingFiltersSpPcNonSingletonAndNonGlobal() throws Exception {
        ProgramBuilder pb = createSysV64Program("benign_trigger_filter");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fn;
        int tx = program.startTransaction("fn");
        try {
            fn = pb.createEmptyFunction("arith_fn", "0x401000", 32, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        Architecture arch = new Architecture(program);
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                manifest,
                configFor(ProfileManifest.PROFILE_ELF64, List.of(BenignArithmeticPropertyChecker.CHECKER_ID)),
                true,
                TaskMonitor.DUMMY);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program,
                new FlatProgramAPI(program),
                arch,
                GhidraAbiAdapter.create(program, manifest),
                new FrozenPcodeView(program),
                session,
                50,
                3,
                false,
                false);

        Address addr0 = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401000L);
        Address addr1 = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401004L);
        Address regSpace = program.getAddressFactory().getRegisterSpace().getAddress(0L);
        Address rspSpace = program.getAddressFactory().getRegisterSpace().getAddress(arch.getSpIndex());
        Address ripSpace = program.getAddressFactory().getRegisterSpace().getAddress(arch.getPcIndex());

        // 1. Valid non-SP/non-PC INT_ADD yielding singleton Global constant 0x30
        PcodeOp validOp = new PcodeOp(
                new SequenceNumber(addr0, 0),
                PcodeOp.INT_ADD,
                new Varnode[] {new Varnode(regSpace, 8), new Varnode(regSpace, 8)},
                new Varnode(regSpace, 8));
        FinalizedOpFact validFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(new NativeOpId("ram", "0x401000", 0))
                .instructionAddress(addr0)
                .opIndex(0)
                .pcodeOp(validOp)
                .opcode(PcodeOp.INT_ADD)
                .function(fn)
                .outputValue(new KSet(64).insert(new AbsVal(Global.getInstance(), 0x30L)))
                .build();

        // 2. SP-modifying INT_ADD must be skipped even with singleton Global output
        PcodeOp spOp = new PcodeOp(
                new SequenceNumber(addr1, 0),
                PcodeOp.INT_ADD,
                new Varnode[] {new Varnode(rspSpace, 8), new Varnode(regSpace, 8)},
                new Varnode(rspSpace, 8));
        FinalizedOpFact spFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(new NativeOpId("ram", "0x401004", 0))
                .instructionAddress(addr1)
                .opIndex(0)
                .pcodeOp(spOp)
                .opcode(PcodeOp.INT_ADD)
                .function(fn)
                .outputValue(new KSet(64).insert(new AbsVal(Global.getInstance(), 0x401000L)))
                .build();

        // 3. PC-modifying INT_ADD must be skipped
        PcodeOp pcOp = new PcodeOp(
                new SequenceNumber(addr1, 1),
                PcodeOp.INT_ADD,
                new Varnode[] {new Varnode(ripSpace, 8), new Varnode(regSpace, 8)},
                new Varnode(ripSpace, 8));
        FinalizedOpFact pcFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(new NativeOpId("ram", "0x401004", 1))
                .instructionAddress(addr1)
                .opIndex(1)
                .pcodeOp(pcOp)
                .opcode(PcodeOp.INT_ADD)
                .function(fn)
                .outputValue(new KSet(64).insert(new AbsVal(Global.getInstance(), 0x401010L)))
                .build();

        // 4. Local-region pointer output must be skipped
        FinalizedOpFact localFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(new NativeOpId("ram", "0x401000", 1))
                .instructionAddress(addr0)
                .opIndex(1)
                .pcodeOp(validOp)
                .opcode(PcodeOp.INT_ADD)
                .function(fn)
                .outputValue(new KSet(64).insert(new AbsVal(Local.getLocal(fn), -8L)))
                .build();

        // 5. Non-singleton output must be skipped
        FinalizedOpFact multiFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(new NativeOpId("ram", "0x401000", 2))
                .instructionAddress(addr0)
                .opIndex(2)
                .pcodeOp(validOp)
                .opcode(PcodeOp.INT_ADD)
                .function(fn)
                .outputValue(new KSet(64)
                        .insert(new AbsVal(Global.getInstance(), 1L))
                        .insert(new AbsVal(Global.getInstance(), 2L)))
                .build();

        // 6. INT_SUB must be skipped
        FinalizedOpFact subFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(new NativeOpId("ram", "0x401000", 3))
                .instructionAddress(addr0)
                .opIndex(3)
                .opcode(PcodeOp.INT_SUB)
                .function(fn)
                .outputValue(new KSet(64).insert(new AbsVal(Global.getInstance(), 5L)))
                .build();

        BenignArithmeticPropertyChecker checker = new BenignArithmeticPropertyChecker();
        List<SliceRequest> validReqs = checker.collectSliceRequests(validFact, runCtx);
        Assert.assertEquals(1, validReqs.size());
        SliceRequest req = validReqs.get(0);
        Assert.assertEquals(BenignArithmeticPropertyChecker.CHECKER_ID, req.checkerId());
        Assert.assertEquals(validFact.opId(), req.seed());
        Assert.assertEquals(ScopeId.function(ResolvedCallSiteIndex.toFunctionId(fn)), req.scope());
        Assert.assertEquals(SliceDirection.BACKWARD, req.direction());
        Assert.assertEquals(SliceRelations.DATA, req.relations());

        Assert.assertTrue(checker.collectSliceRequests(spFact, runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(pcFact, runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(localFact, runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(multiFact, runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(subFact, runCtx).isEmpty());
    }

    @Test
    public void testZeroTriggerCleanBinaryMarksRequiredCapabilitiesComplete() throws Exception {
        ProgramBuilder pb = createSysV64Program("benign_zero_trigger");
        createExecutableMemory(pb, "0x401000", 0x1000);
        // Clean NOP + RET sequence (zero constant INT_ADD ops)
        pb.setBytes("0x401000", "90 c3");
        pb.disassemble("0x401000", 2);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fnMain;
        int tx = program.startTransaction("fn");
        try {
            fnMain = pb.createEmptyFunction("main", "0x401000", 2, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        ProfileManifest elf64 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        GlobalState.config = new Config();
        GlobalState.config.setEnableZ3(false);
        RunSession session = RunSession.create(
                elf64,
                configFor(ProfileManifest.PROFILE_ELF64, List.of(BenignArithmeticPropertyChecker.CHECKER_ID)),
                true,
                TaskMonitor.DUMMY);

        InterSolver solver = new InterSolver(fnMain, true, session);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();

        CheckerRunner runner = new CheckerRunner();
        CheckerRunner.SliceCollectionResult prep = runner.collectSliceRequests(
                session,
                facts,
                List.of(BenignArithmeticPropertyChecker.CHECKER_ID),
                EnumSet.allOf(CapabilityId.class));

        Assert.assertTrue("Clean binary must yield 0 slice requests", prep.sliceRequests().isEmpty());
        Assert.assertTrue(prep.matchedTriggers(BenignArithmeticPropertyChecker.CHECKER_ID).isEmpty());
        Assert.assertEquals(
                EnumSet.of(CapabilityId.S01, CapabilityId.S03, CapabilityId.S04, CapabilityId.S06),
                prep.zeroTriggerCapabilities());

        List<AnalysisReport.CapabilityStatus> initialCaps = new ArrayList<>();
        for (CapabilityId cap : CapabilityId.values()) {
            initialCaps.add(new AnalysisReport.CapabilityStatus(
                    cap, true, false, "unrequested", ComponentAssessment.NOT_EVALUATED, List.of()));
        }
        List<AnalysisReport.CapabilityStatus> updatedCaps =
                CheckerRunner.applyZeroTriggerCapabilities(initialCaps, prep, Set.of());

        for (CapabilityId reqCap : Set.of(CapabilityId.S01, CapabilityId.S03, CapabilityId.S04, CapabilityId.S06)) {
            AnalysisReport.CapabilityStatus st = updatedCaps.stream()
                    .filter(c -> c.id() == reqCap)
                    .findFirst()
                    .orElseThrow();
            Assert.assertTrue(st.required());
            Assert.assertEquals(ComponentAssessment.COMPLETE, st.assessment());
            Assert.assertEquals(CheckerRunner.ZERO_TRIGGER_SCOPE_SUMMARY, st.scopeSummary());
        }

        StubSliceService sliceService = new StubSliceService(updatedCaps, Map.of());
        List<CheckerExecutionResult> results = runner.runCheckers(
                session, facts, sliceService, prep, List.of(BenignArithmeticPropertyChecker.CHECKER_ID));
        Assert.assertEquals(1, results.size());
        CheckerExecutionResult res = results.get(0);
        Assert.assertEquals(ComponentAssessment.COMPLETE, res.assessment());
        Assert.assertTrue(res.observations().isEmpty());
    }

    @Test
    public void testRealX86ConstantIntAddSortingSliceConsumptionAndUnchangedNativeFacts() throws Exception {
        // Real x86-64 machine code:
        //   401000: b8 10 00 00 00   mov eax, 0x10
        //   401005: 83 c0 20         add eax, 0x20   (INT_ADD producing 0x30)
        //   401008: 83 c0 05         add eax, 0x05   (INT_ADD producing 0x35)
        //   40100b: c3               ret
        ProgramBuilder pb = createSysV64Program("benign_real_x86");
        createExecutableMemory(pb, "0x401000", 0x1000);
        pb.setBytes("0x401000", "b8 10 00 00 00 83 c0 20 83 c0 05 c3");
        pb.disassemble("0x401000", 12);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fnMain;
        int tx = program.startTransaction("fn");
        try {
            fnMain = pb.createEmptyFunction("main", "0x401000", 12, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        // Run 1: native solver WITHOUT checkers
        ProfileManifest elf64 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        GlobalState.config = new Config();
        GlobalState.config.setEnableZ3(false);
        RunSession sessionDisabled = RunSession.create(
                elf64,
                configFor(ProfileManifest.PROFILE_ELF64, List.of()),
                true,
                TaskMonitor.DUMMY);
        InterSolver solverDisabled = new InterSolver(fnMain, true, sessionDisabled);
        solverDisabled.run();
        FrozenNativeFacts factsDisabled = solverDisabled.freezeFacts();
        Map<Address, AbsEnv> baselineEnvs = snapshotAllEnvs(factsDisabled);
        List<AnalysisReport.NativeObligation> baselineObligations =
                sessionDisabled.getObligationTracker().toNativeObligations();

        // Reset pools for independent Run 2 WITH benign_arithmetic_property enabled
        GlobalState.reset();
        bindGlobalState(program);
        GlobalState.config = new Config();
        GlobalState.config.setEnableZ3(false);
        RunSession sessionEnabled = RunSession.create(
                elf64,
                configFor(ProfileManifest.PROFILE_ELF64, List.of(BenignArithmeticPropertyChecker.CHECKER_ID)),
                true,
                TaskMonitor.DUMMY);
        InterSolver solverEnabled = new InterSolver(fnMain, true, sessionEnabled);
        solverEnabled.run();
        FrozenNativeFacts factsEnabled = solverEnabled.freezeFacts();

        CheckerRunner runner = new CheckerRunner();
        CheckerRunner.SliceCollectionResult prep = runner.collectSliceRequests(
                sessionEnabled,
                factsEnabled,
                List.of(BenignArithmeticPropertyChecker.CHECKER_ID),
                EnumSet.allOf(CapabilityId.class));

        Assert.assertEquals(
                "Two constant INT_ADD ops (0x30 and 0x35) should emit 2 SliceRequests",
                2,
                prep.sliceRequests().size());
        List<SliceRequest> reqs = prep.sliceRequests();
        // Verify deterministic sorting by (checker_id, seed, scope, direction, relations)
        Assert.assertTrue(
                ((NativeOpId) reqs.get(0).seed()).canonicalKey()
                        .compareTo(((NativeOpId) reqs.get(1).seed()).canonicalKey()) <= 0);

        NativeOpId movSeed = new NativeOpId("ram", "0x401000", 0);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fnMain);
        ScopeId fnScope = ScopeId.function(fnId);

        // Make req0 COMPLETE and req1 INCOMPLETE to verify both paths
        Map<SliceRequest, AnalysisReport.SliceResultEntry> sliceResults = new LinkedHashMap<>();
        SliceRequest req0 = reqs.get(0);
        SliceRequest req1 = reqs.get(1);
        sliceResults.put(req0, new AnalysisReport.SliceResultEntry(
                req0.requestId(), req0.seed(), SliceDirection.BACKWARD, SliceRelations.DATA,
                fnScope, ComponentAssessment.COMPLETE,
                List.of((NativeOpId) req0.seed(), movSeed), List.of(), List.of()));
        AnalysisReport.Diagnostic depDiag = sessionEnabled.getDiagnosticCollector().emit(
                DiagnosticCode.DEPENDENCY_BUDGET_EXCEEDED,
                DiagnosticSeverity.WARNING,
                "Dependency slice budget reached",
                fnScope,
                (NativeOpId) req1.seed());
        sliceResults.put(req1, new AnalysisReport.SliceResultEntry(
                req1.requestId(), req1.seed(), SliceDirection.BACKWARD, SliceRelations.DATA,
                fnScope, ComponentAssessment.INCOMPLETE,
                List.of((NativeOpId) req1.seed(), (NativeOpId) req0.seed()),
                List.of(),
                List.of(depDiag.diagnosticId())));

        List<AnalysisReport.CapabilityStatus> completeCaps = new ArrayList<>();
        for (CapabilityId cap : CapabilityId.values()) {
            boolean reqd = EnumSet.of(CapabilityId.S01, CapabilityId.S03, CapabilityId.S04, CapabilityId.S06)
                    .contains(cap);
            completeCaps.add(new AnalysisReport.CapabilityStatus(
                    cap, true, reqd, reqd ? "materialized" : "unused",
                    reqd ? ComponentAssessment.COMPLETE : ComponentAssessment.NOT_EVALUATED, List.of()));
        }

        List<CheckerExecutionResult> results = runner.runCheckers(
                sessionEnabled,
                factsEnabled,
                new StubSliceService(completeCaps, sliceResults),
                prep,
                List.of(BenignArithmeticPropertyChecker.CHECKER_ID));

        Assert.assertEquals(1, results.size());
        CheckerExecutionResult res = results.get(0);
        Assert.assertEquals(BenignArithmeticPropertyChecker.CHECKER_ID, res.checkerId());
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, res.assessment());
        Assert.assertEquals(2, res.observations().size());
        Assert.assertTrue(res.diagnosticIds().contains(depDiag.diagnosticId()));
        Assert.assertTrue(res.observations().stream().anyMatch(
                o -> o.evidenceKind() == EvidenceKind.OBSERVATION
                        && o.cwe() == null
                        && o.canonicalEvidenceKey().contains("BENIGN_ARITH_CONST|0x30")
                        && o.message().contains("backward DATA slice members (2)")));
        Assert.assertTrue(res.observations().stream().anyMatch(
                o -> o.evidenceKind() == EvidenceKind.OBSERVATION
                        && o.canonicalEvidenceKey().contains("BENIGN_ARITH_CONST|0x35")
                        && o.diagnosticIds().contains(depDiag.diagnosticId())));

        // Verify normalized native facts and obligations remain identical when enabled vs disabled
        Map<Address, AbsEnv> enabledEnvs = snapshotAllEnvs(factsEnabled);
        Assert.assertEquals(baselineEnvs, enabledEnvs);
        Assert.assertEquals(baselineObligations, sessionEnabled.getObligationTracker().toNativeObligations());
        Assert.assertEquals(factsDisabled.contexts().size(), factsEnabled.contexts().size());
        Assert.assertEquals(factsDisabled.resolvedCallSiteIndex().entries(),
                factsEnabled.resolvedCallSiteIndex().entries());
    }

    @Test
    public void testCollectSliceRequestsEdgeCasesSpPcALocsAndFunctionResolutionFallbacks() throws Exception {
        ProgramBuilder pb = createSysV64Program("benign_edge_cases");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fn;
        int tx = program.startTransaction("fn");
        try {
            fn = pb.createEmptyFunction("edge_fn", "0x401000", 32, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        Architecture arch = new Architecture(program);
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                manifest,
                configFor(ProfileManifest.PROFILE_ELF64, List.of(BenignArithmeticPropertyChecker.CHECKER_ID)),
                true,
                TaskMonitor.DUMMY);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program,
                new FlatProgramAPI(program),
                arch,
                GhidraAbiAdapter.create(program, manifest),
                new FrozenPcodeView(program),
                session,
                50,
                3,
                false,
                false);

        Context realCtx = Context.getEntryContext(fn);
        realCtx.initContext(new AbsEnv(), false);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(realCtx);
        NativeOpId opId = new NativeOpId("ram", "0x401000", 0);
        Address addr0 = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401000L);
        Address regSpace = program.getAddressFactory().getRegisterSpace().getAddress(0L);
        Address rspSpace = program.getAddressFactory().getRegisterSpace().getAddress(arch.getSpIndex());
        Address ripSpace = program.getAddressFactory().getRegisterSpace().getAddress(arch.getPcIndex());
        Address constAddr = program.getAddressFactory().getConstantSpace().getAddress(4L);

        BenignArithmeticPropertyChecker checker = new BenignArithmeticPropertyChecker();
        Assert.assertFalse(checker.check());
        Assert.assertEquals(BenignArithmeticPropertyChecker.CHECKER_ID, checker.descriptor().checkerId());

        KSet globalConst = new KSet(64).insert(new AbsVal(Global.getInstance(), 0x10L));

        // Null fact, CALL_BOUNDARY kind, null opId, null output, TOP output, bigVal output
        Assert.assertTrue(checker.collectSliceRequests(null, runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.CALL_BOUNDARY)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(globalConst).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opcode(PcodeOp.INT_ADD).function(fn).outputValue(globalConst).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(null).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(KSet.getTop(64)).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(KSet.getBot(64)).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(new KSet(64).insert(
                                new AbsVal(Global.getInstance(), BigInteger.ONE.shiftLeft(70))))
                        .build(),
                runCtx).isEmpty());

        // PcodeOp with non-SP/PC output but SP input or PC input is filtered
        PcodeOp spInputOp = new PcodeOp(
                new SequenceNumber(addr0, 0),
                PcodeOp.INT_ADD,
                new Varnode[] {new Varnode(rspSpace, 8), new Varnode(constAddr, 8)},
                new Varnode(regSpace, 8));
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).pcodeOp(spInputOp).opcode(PcodeOp.INT_ADD)
                        .function(fn).outputValue(globalConst).build(),
                runCtx).isEmpty());

        PcodeOp pcInputOp = new PcodeOp(
                new SequenceNumber(addr0, 1),
                PcodeOp.INT_ADD,
                new Varnode[] {new Varnode(regSpace, 8), new Varnode(ripSpace, 8)},
                new Varnode(regSpace, 8));
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).pcodeOp(pcInputOp).opcode(PcodeOp.INT_ADD)
                        .function(fn).outputValue(globalConst).build(),
                runCtx).isEmpty());

        // PcodeOp with null output & constant input (not register) passes touchesSpOrPc
        PcodeOp nullOutConstInOp = new PcodeOp(
                new SequenceNumber(addr0, 2),
                PcodeOp.INT_ADD,
                new Varnode[] {new Varnode(constAddr, 8), new Varnode(regSpace, 8)},
                null);
        Assert.assertEquals(1, checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).pcodeOp(nullOutConstInOp).opcode(PcodeOp.INT_ADD)
                        .function(fn).outputValue(globalConst).build(),
                runCtx).size());

        // pcodeOp == null with ALocs: written SP, written PC, read SP, read PC, and benign Global/RAX/high-offset ALocs
        ALoc globalALoc = ALoc.getALoc(Global.getInstance(), 0x100L, 8);
        ALoc raxALoc = ALoc.getALoc(Reg.getInstance(), 0L, 8);
        ALoc highRegALoc = ALoc.getALoc(Reg.getInstance(), 0x1000L, 8);
        ALoc spALoc = ALoc.getALoc(Reg.getInstance(), arch.getSpIndex(), 8);
        ALoc pcALoc = ALoc.getALoc(Reg.getInstance(), arch.getPcIndex(), 8);

        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(globalConst)
                        .writtenALocs(List.of(spALoc)).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(globalConst)
                        .writtenALocs(List.of(pcALoc)).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(globalConst)
                        .readALocs(List.of(spALoc)).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(globalConst)
                        .readALocs(List.of(pcALoc)).build(),
                runCtx).isEmpty());

        // Trigger with non-SP/PC ALocs (below SP and above PC) under non-null runCtx, plus null runCtx
        Assert.assertEquals(1, checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(globalConst)
                        .writtenALocs(List.of(globalALoc, raxALoc, highRegALoc))
                        .readALocs(List.of(globalALoc, raxALoc, highRegALoc))
                        .build(),
                runCtx).size());
        Assert.assertEquals(1, checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).function(fn).outputValue(globalConst)
                        .writtenALocs(List.of(globalALoc, raxALoc))
                        .readALocs(List.of(globalALoc, raxALoc))
                        .build(),
                null).size());

        // resolveFunctionId fallbacks when fact.function() == null
        List<SliceRequest> viaContext = checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD).context(realCtx).outputValue(globalConst).build(),
                runCtx);
        Assert.assertEquals(1, viaContext.size());
        Assert.assertTrue(viaContext.get(0).requestId().contains(ctxId.canonicalKey()));

        List<SliceRequest> viaScopeFn = checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD)
                        .scopeId(ScopeId.function(fnId))
                        .outputValue(globalConst).build(),
                runCtx);
        Assert.assertEquals(1, viaScopeFn.size());
        Assert.assertEquals(ScopeId.function(fnId), viaScopeFn.get(0).scope());

        List<SliceRequest> viaScopeCtx = checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD)
                        .scopeId(ScopeId.context(ctxId))
                        .outputValue(globalConst).build(),
                runCtx);
        Assert.assertEquals(1, viaScopeCtx.size());
        Assert.assertEquals(ScopeId.function(fnId), viaScopeCtx.get(0).scope());

        // Unresolvable function (null scopeId or RUN scopeId) returns empty
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD)
                        .scopeId(ScopeId.run())
                        .outputValue(globalConst).build(),
                runCtx).isEmpty());
        Assert.assertTrue(checker.collectSliceRequests(
                FinalizedOpFact.builder(FactKind.PCODE_OP)
                        .opId(opId).opcode(PcodeOp.INT_ADD)
                        .outputValue(globalConst).build(),
                runCtx).isEmpty());
    }

    @Test
    public void testEvaluateFilteringFallbackCollectionAndMissingSliceIndeterminate() throws Exception {
        ProgramBuilder pb = createSysV64Program("benign_eval_edges");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fn;
        int tx = program.startTransaction("fn");
        try {
            fn = pb.createEmptyFunction("eval_fn", "0x401000", 32, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        BenignArithmeticPropertyChecker checker = new BenignArithmeticPropertyChecker();
        Assert.assertThrows(NullPointerException.class, () -> checker.evaluate(null));

        NativeOpId opMissing = new NativeOpId("ram", "0x401000", 0);
        NativeOpId opPresent = new NativeOpId("ram", "0x401004", 0);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
        ScopeId fnScope = ScopeId.function(fnId);

        KSet global0x20 = new KSet(64).insert(new AbsVal(Global.getInstance(), 0x20L));
        KSet global0x24 = new KSet(64).insert(new AbsVal(Global.getInstance(), 0x24L));
        KSet multi = new KSet(64)
                .insert(new AbsVal(Global.getInstance(), 1L))
                .insert(new AbsVal(Global.getInstance(), 2L));
        KSet localKSet = new KSet(64).insert(new AbsVal(Local.getLocal(fn), -8L));
        KSet bigKSet = new KSet(64).insert(new AbsVal(Global.getInstance(), BigInteger.ONE.shiftLeft(70)));

        List<FinalizedOpFact> triggers = List.of(
                FinalizedOpFact.builder(FactKind.PCODE_OP).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(global0x20).build(),
                FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opMissing).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(null).build(),
                FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opMissing).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(KSet.getTop(64)).build(),
                FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opMissing).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(multi).build(),
                FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opMissing).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(localKSet).build(),
                FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opMissing).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(bigKSet).build(),
                FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opMissing).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(global0x20).build(),
                FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opPresent).opcode(PcodeOp.INT_ADD).function(fn)
                        .outputValue(global0x24).build());

        // Fallback collection when triggerRequestsByOpId is empty and nativeFacts is null
        SliceRequest reqPresent = checker.collectSliceRequests(triggers.get(7), null).get(0);
        AnalysisReport.SliceResultEntry presentEntry = new AnalysisReport.SliceResultEntry(
                reqPresent.requestId(),
                opPresent,
                SliceDirection.BACKWARD,
                SliceRelations.DATA,
                fnScope,
                ComponentAssessment.COMPLETE,
                List.of(opPresent, opMissing, opPresent),
                List.of(),
                List.of());

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                manifest,
                configFor(ProfileManifest.PROFILE_ELF64, List.of(BenignArithmeticPropertyChecker.CHECKER_ID)),
                true,
                TaskMonitor.DUMMY);
        CheckerContext ctx = new CheckerContext(
                checker.descriptor(),
                null,
                session,
                ignored -> Optional.empty(),
                Map.of(reqPresent, presentEntry),
                triggers,
                Map.of());

        CheckerExecutionResult result = checker.evaluate(ctx);
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, result.assessment());
        Assert.assertEquals(2, result.observations().size());
        Assert.assertTrue(result.observations().stream()
                .anyMatch(o -> o.evidenceKind() == EvidenceKind.INDETERMINATE
                        && o.locationId().equals(opMissing)
                        && o.message().contains("missing backward DATA slice result")));
        Assert.assertTrue(result.observations().stream()
                .anyMatch(o -> o.evidenceKind() == EvidenceKind.OBSERVATION
                        && o.locationId().equals(opPresent)
                        && o.message().contains("backward DATA slice members (2)")));
    }

    private static Map<Address, AbsEnv> snapshotAllEnvs(FrozenNativeFacts facts) {
        Map<Address, AbsEnv> snap = new LinkedHashMap<>();
        for (Context ctx : facts.contexts()) {
            for (Map.Entry<Address, AbsEnv> e : ctx.getAbsEnvIn().entrySet()) {
                snap.put(e.getKey(), new AbsEnv(e.getValue()));
            }
        }
        return snap;
    }

    private static final class StubSliceService extends SliceService {
        private final List<AnalysisReport.CapabilityStatus> caps;
        private final Map<SliceRequest, AnalysisReport.SliceResultEntry> slices;

        private StubSliceService(
                List<AnalysisReport.CapabilityStatus> caps,
                Map<SliceRequest, AnalysisReport.SliceResultEntry> slices) {
            this.caps = List.copyOf(caps);
            this.slices = Map.copyOf(slices);
        }

        @Override
        public AnalysisReport.SliceResultEntry slice(SliceRequest req) {
            return slices.get(req);
        }

        @Override
        public Optional<DependencyGraph> dependencyGraph(ScopeId scopeId) {
            return Optional.empty();
        }

        @Override
        public List<AnalysisReport.CapabilityStatus> capabilityStatuses() {
            return caps;
        }

        @Override
        public AnalysisReport.DependenciesSection dependenciesSection() {
            return new AnalysisReport.DependenciesSection(OverallAssessment.COMPLETE, caps);
        }
    }
}
