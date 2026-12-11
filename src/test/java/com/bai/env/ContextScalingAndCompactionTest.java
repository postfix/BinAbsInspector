package com.bai.env;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.ContractValidator;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.dep.DependencyGraph;
import com.bai.dep.NativeDependencyExtractor;
import com.bai.solver.CFG;
import com.bai.solver.ConstraintSolver;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.InterSolver;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import com.bai.worker.ScopeReplayCoordinator;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Tests for {@link Context} lazy {@code outValues}, {@code maxContexts} 0-CFA fallback,
 * basic-block compaction + replay/slicing/solver reconstruction, and {@link Config} headless scaling.
 */
public class ContextScalingAndCompactionTest extends X86ProgramTestBase {

    private Program buildCompactionAndCallProgram(String name) throws Exception {
        ProgramBuilder pb = createSysV64Program(name);
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        int txId = program.startTransaction("Assemble compaction program");
        boolean commit = false;
        try {
            // main @ 0x401000:
            // 0x401000: mov eax, 1        (5 bytes) -> 0x401005
            // 0x401005: add eax, 2        (3 bytes) -> 0x401008 (interior straight-line!)
            // 0x401008: mov ecx, eax      (2 bytes) -> 0x40100a (interior straight-line!)
            // 0x40100a: call 0x401030     (5 bytes) -> 0x40100f (CALL retained!)
            // 0x40100f: add eax, 3        (3 bytes) -> 0x401012 (post-CALL retained!)
            // 0x401012: cmp eax, 10       (3 bytes) -> 0x401015 (interior straight-line!)
            // 0x401015: jz 0x40101f       (2 bytes) -> 0x401017 / 0x40101f
            // 0x401017: mov edx, 7        (5 bytes) -> 0x40101c (branch target retained!)
            // 0x40101c: ret               (1 byte)
            // 0x40101f: mov edx, 9        (5 bytes) -> 0x401024 (branch target retained!)
            // 0x401024: ret               (1 byte)
            pb.setBytes("0x401000",
                    "b8 01 00 00 00 "
                    + "83 c0 02 "
                    + "89 c1 "
                    + "e8 21 00 00 00 "
                    + "83 c0 03 "
                    + "83 f8 0a "
                    + "74 08 "
                    + "ba 07 00 00 00 "
                    + "c3 "
                    + "90 90 "
                    + "ba 09 00 00 00 "
                    + "c3");

            // callee @ 0x401030:
            // 0x401030: add eax, 1        (3 bytes)
            // 0x401033: add eax, 1        (3 bytes) (interior!)
            // 0x401036: ret               (1 byte)  (interior!)
            pb.setBytes("0x401030", "83 c0 01 83 c0 01 c3");

            Address aMain = pb.addr("0x401000");
            Address aCallee = pb.addr("0x401030");
            program.getFunctionManager().createFunction(
                    "main", aMain, new AddressSet(aMain, aMain.add(0x24)), SourceType.USER_DEFINED);
            program.getFunctionManager().createFunction(
                    "callee", aCallee, new AddressSet(aCallee, aCallee.add(6)), SourceType.USER_DEFINED);

            pb.disassemble("0x401000", 0x25);
            pb.disassemble("0x401030", 7);
            commit = true;
        } finally {
            program.endTransaction(txId, commit);
        }
        return program;
    }

    private static RunSession createSession() {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig raw = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                new AnalysisSettings(50, 3, 1024, 100000, false),
                manifest.defaults().limits());
        AnalysisConfig effective = ContractValidator.validateAndMaterializeConfig(raw, manifest);
        return RunSession.create(manifest, effective, true, TaskMonitor.DUMMY);
    }

    @Test
    public void testLazyOutValuesAllocation() {
        GlobalState.arch = Mockito.mock(Architecture.class);
        Mockito.when(GlobalState.arch.getDefaultPointerSize()).thenReturn(8);
        com.bai.Utils.mockCfgForContext();
        try {
            Function fn = Mockito.mock(Function.class);
            Context ctx = Context.getEntryContext(fn);
            Address addr = Mockito.mock(Address.class);

            Assert.assertTrue(ctx.getAbsEnvOut().isEmpty());
            Assert.assertNull(ctx.getValueAfter(addr));

            AbsEnv env = new AbsEnv();
            ctx.setValueAfter(addr, env);
            Assert.assertEquals(1, ctx.getAbsEnvOut().size());
            Assert.assertSame(env, ctx.getValueAfter(addr));
        } finally {
            com.bai.Utils.closeMockedCfg();
        }
    }

    @Test
    public void testMaxContextsDeterministicZeroCfaFallback() throws Exception {
        Program program = buildCompactionAndCallProgram("ctx_max_contexts");
        bindGlobalState(program);
        RunSession session = createSession();
        GlobalState.runSession = session;
        GlobalState.config.setCallStringK(3);
        GlobalState.config.setMaxContexts(2);

        Function mainFn = program.getFunctionManager().getFunctionAt(pbAddr(program, 0x401000L));
        Function calleeFn = program.getFunctionManager().getFunctionAt(pbAddr(program, 0x401030L));
        Context entryCtx = Context.getEntryContext(mainFn);

        // Second distinct context stays within maxContexts=2
        Context c1 = Context.getContext(entryCtx, pbAddr(program, 0x40100aL), calleeFn);
        Assert.assertFalse(c1.isCallStringTruncated());
        Assert.assertEquals(2, Context.getPool().size());

        // Third distinct context triggers deterministic 0-CFA fallback (pool.size() <= maxContexts + #functions)
        Context overflow1 = Context.getContext(entryCtx, pbAddr(program, 0x40100fL), calleeFn);
        Assert.assertTrue(overflow1.isCallStringTruncated());
        for (long v : overflow1.getCallString()) {
            Assert.assertEquals(0L, v);
        }
        int poolAfterFirstOverflow = Context.getPool().size();
        Assert.assertEquals(3, poolAfterFirstOverflow);

        // Subsequent overflow calls to same function reuse the single 0-CFA context
        Context overflow2 = Context.getContext(entryCtx, pbAddr(program, 0x401015L), calleeFn);
        Assert.assertSame(overflow1, overflow2);
        Assert.assertEquals(poolAfterFirstOverflow, Context.getPool().size());

        // Diagnostic emitted and deduplicated via DiagnosticCollector
        long diagCount = session.getDiagnosticCollector().getDiagnostics().stream()
                .filter(d -> d.code() == DiagnosticCode.CONVERGENCE_BUDGET_EXCEEDED)
                .count();
        Assert.assertEquals(1L, diagCount);
    }

    @Test
    public void testHeadlessParserMaxContextsAndLargeBinaryAutoScaling() {
        Config small = Config.HeadlessParser.parseConfig("@@-json");
        Assert.assertEquals(Config.DEFAULT_MAX_CONTEXTS, small.getMaxContexts());
        small.applyHeadlessLargeBinaryDefaults(150);
        Assert.assertEquals(3, small.getCallStringK());
        Assert.assertEquals(50, small.getK());
        Assert.assertEquals(Config.DEFAULT_HEADLESS_TIMEOUT, small.getTimeout());

        Config medium = new Config();
        medium.applyHeadlessLargeBinaryDefaults(350);
        Assert.assertEquals(2, medium.getCallStringK());
        Assert.assertEquals(50, medium.getK());
        Assert.assertEquals(Config.DEFAULT_HEADLESS_TIMEOUT, medium.getTimeout());

        Config large = new Config();
        large.applyHeadlessLargeBinaryDefaults(790);
        Assert.assertEquals(1, large.getCallStringK());
        Assert.assertEquals(16, large.getK());
        Assert.assertEquals(Config.DEFAULT_HEADLESS_TIMEOUT, large.getTimeout());

        // Explicit flags are never overridden by auto-scaling
        Config explicit = Config.HeadlessParser.parseConfig(
                "@@-callStringK 2 -K 32 -timeout -1 -maxContexts 512");
        Assert.assertEquals(512, explicit.getMaxContexts());
        Assert.assertTrue(explicit.isCallStringKExplicit());
        Assert.assertTrue(explicit.isKExplicit());
        Assert.assertTrue(explicit.isTimeoutExplicit());
        explicit.applyHeadlessLargeBinaryDefaults(900);
        Assert.assertEquals(2, explicit.getCallStringK());
        Assert.assertEquals(32, explicit.getK());
        Assert.assertEquals(-1, explicit.getTimeout());

        // Fresh Config() preserves legacy defaults for non-headless/strict runs
        Config raw = new Config();
        Assert.assertEquals(3, raw.getCallStringK());
        Assert.assertEquals(50, raw.getK());
        Assert.assertEquals(-1, raw.getTimeout());
        Assert.assertEquals(Config.DEFAULT_MAX_CONTEXTS, raw.getMaxContexts());
    }

    @Test
    public void testBasicBlockCompactionReplaySlicingAndConstraintSolverReconstruction() throws Exception {
        Program program = buildCompactionAndCallProgram("compaction_replay");
        bindGlobalState(program);
        RunSession session = createSession();
        Function mainFn = program.getFunctionManager().getFunctionAt(pbAddr(program, 0x401000L));
        Function calleeFn = program.getFunctionManager().getFunctionAt(pbAddr(program, 0x401030L));

        InterSolver solver = new InterSolver(mainFn, false, session);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();

        Context mainCtx = facts.entryContext();
        CFG mainCfg = facts.cfg(mainFn);
        FrozenPcodeView pcodeView = facts.pcodeView();

        Address aEntry = pbAddr(program, 0x401000L);
        Address aInterior1 = pbAddr(program, 0x401005L);
        Address aInterior2 = pbAddr(program, 0x401008L);
        Address aCall = pbAddr(program, 0x40100aL);
        Address aPostCall = pbAddr(program, 0x40100fL);
        Address aInteriorCmp = pbAddr(program, 0x401012L);

        // Verify retained vs compacted addresses
        Assert.assertTrue(Context.isRetainedAddress(mainCfg, mainFn, aEntry, pcodeView));
        Assert.assertFalse(Context.isRetainedAddress(mainCfg, mainFn, aInterior1, pcodeView));
        Assert.assertFalse(Context.isRetainedAddress(mainCfg, mainFn, aInterior2, pcodeView));
        Assert.assertTrue(Context.isRetainedAddress(mainCfg, mainFn, aCall, pcodeView));
        Assert.assertTrue(Context.isRetainedAddress(mainCfg, mainFn, aPostCall, pcodeView));
        Assert.assertFalse(Context.isRetainedAddress(mainCfg, mainFn, aInteriorCmp, pcodeView));

        Assert.assertNotNull(mainCtx.getValueBeforeOrNull(aEntry));
        Assert.assertNull(mainCtx.getValueBeforeOrNull(aInterior1));
        Assert.assertNull(mainCtx.getValueBeforeOrNull(aInterior2));
        Assert.assertNotNull(mainCtx.getValueBeforeOrNull(aCall));
        Assert.assertNotNull(mainCtx.getValueBeforeOrNull(aPostCall));
        Assert.assertNull(mainCtx.getValueBeforeOrNull(aInteriorCmp));

        // On-demand reconstruction recovers exact interior AbsEnvs (EAX=1 before 0x401005, EAX=3 before 0x401008)
        ALoc eax = ALoc.getALoc(
                com.bai.env.region.Reg.getInstance(),
                program.getRegister("EAX").getOffset(),
                4);
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(1L)),
                mainCtx.getValueBefore(aInterior1).get(eax));
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(3L)),
                mainCtx.getValueBefore(aInterior2).get(eax));
        // Callee ran: 3 + 1 + 1 = 5, post-call + 3 = 8 before cmp @ 0x401012
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(8L)),
                mainCtx.getValueBefore(aInteriorCmp).get(eax));

        // ScopeReplayCoordinator replays all instructions including compacted interior ones
        ScopeReplayCoordinator coordinator = new ScopeReplayCoordinator(facts);
        List<FinalizedOpFact> replayedMain = new ArrayList<>();
        coordinator.replayContext(mainCtx, replayedMain::add);
        Assert.assertTrue(replayedMain.stream()
                .anyMatch(f -> f.instructionAddress().equals(aInterior1)));
        Assert.assertTrue(replayedMain.stream()
                .anyMatch(f -> f.instructionAddress().equals(aInterior2)));
        Assert.assertTrue(replayedMain.stream()
                .anyMatch(f -> f.instructionAddress().equals(aInteriorCmp)));

        // NativeDependencyExtractor produces non-empty graph covering interior instructions
        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        DependencyGraph.LocalContextDependencyGraph mainGraph = extractor.extractContext(mainCtx);
        Assert.assertFalse(mainGraph.edges().isEmpty());
        List<Context> calleeCtxs = facts.contextsForFunction(calleeFn);
        Assert.assertEquals(1, calleeCtxs.size());
        Assert.assertNull(calleeCtxs.get(0).getValueBeforeOrNull(pbAddr(program, 0x401033L)));

        // ConstraintSolver reconstructs blocks starting at either retained or compacted interior addresses
        try (ConstraintSolver cs = new ConstraintSolver(session, pcodeView)) {
            cs.initialize(new AddressRangeImpl(aPostCall, pbAddr(program, 0x401015L)), mainCtx);
        }
        try (ConstraintSolver csMid = new ConstraintSolver(session, pcodeView)) {
            csMid.initialize(new AddressRangeImpl(aInteriorCmp, pbAddr(program, 0x401015L)), mainCtx);
        }
    }

    private static Address pbAddr(Program program, long offset) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }
}
