package com.bai.worker;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.ContractValidator;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.StatusEnums.EntryMode;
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
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Branch-targeted unit tests for {@link ScopeReplayCoordinator}.
 */
public class ScopeReplayCoordinatorTest extends X86ProgramTestBase {

    private Program buildCallerCalleeProgram(String name) throws Exception {
        ProgramBuilder pb = createSysV64Program(name);
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        int txId = program.startTransaction("Assemble caller and callee");
        boolean commit = false;
        try {
            // main @ 0x401000: call 0x401020; call 0x401020; ret (11 bytes)
            pb.setBytes("0x401000", "e8 1b 00 00 00 e8 16 00 00 00 c3");
            // callee @ 0x401020: mov eax, 1; ret (6 bytes)
            pb.setBytes("0x401020", "b8 01 00 00 00 c3");
            // uncalled @ 0x401040: nop; ret (2 bytes)
            pb.setBytes("0x401040", "90 c3");

            Address aMain = pb.addr("0x401000");
            Address aCallee = pb.addr("0x401020");
            Address aUncalled = pb.addr("0x401040");
            program.getFunctionManager().createFunction(
                    "main", aMain, new AddressSet(aMain, aMain.add(10)), SourceType.USER_DEFINED);
            program.getFunctionManager().createFunction(
                    "callee", aCallee, new AddressSet(aCallee, aCallee.add(5)), SourceType.USER_DEFINED);
            program.getFunctionManager().createFunction(
                    "uncalled", aUncalled, new AddressSet(aUncalled, aUncalled.add(1)), SourceType.USER_DEFINED);

            pb.disassemble("0x401000", 11);
            pb.disassemble("0x401020", 6);
            pb.disassemble("0x401040", 2);
            commit = true;
        } finally {
            program.endTransaction(txId, commit);
        }
        return program;
    }

    private static RunSession createSession(TaskMonitor monitor) {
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
        return RunSession.create(manifest, effective, true, monitor);
    }

    private static Function functionAt(Program program, long offset) {
        Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
        Function fn = program.getFunctionManager().getFunctionAt(addr);
        Assert.assertNotNull("Expected function at 0x" + Long.toHexString(offset), fn);
        return fn;
    }

    @Test
    public void testConstructorRejectsNullAndFactsAccessorReturnsSnapshot() throws Exception {
        try {
            new ScopeReplayCoordinator(null);
            Assert.fail("Expected NullPointerException for null facts");
        } catch (NullPointerException expected) {
            Assert.assertTrue(expected.getMessage().contains("facts"));
        }

        Program program = buildCallerCalleeProgram("replay_ctor");
        bindGlobalState(program);
        RunSession session = createSession(TaskMonitor.DUMMY);
        Function mainFn = functionAt(program, 0x401000L);
        InterSolver solver = new InterSolver(mainFn, false, session);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();

        ScopeReplayCoordinator coordinator = new ScopeReplayCoordinator(facts);
        Assert.assertSame(facts, coordinator.facts());
    }

    @Test
    public void testReplayScopeCoversAllKindsAndRejectsNullArguments() throws Exception {
        Program program = buildCallerCalleeProgram("replay_scopes");
        bindGlobalState(program);
        RunSession session = createSession(TaskMonitor.DUMMY);
        Function mainFn = functionAt(program, 0x401000L);
        Function calleeFn = functionAt(program, 0x401020L);
        InterSolver solver = new InterSolver(mainFn, false, session);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();

        ScopeReplayCoordinator coordinator = new ScopeReplayCoordinator(facts);

        try {
            coordinator.replayAll(null);
            Assert.fail("Expected NullPointerException for null observer");
        } catch (NullPointerException expected) {
            Assert.assertTrue(expected.getMessage().contains("observer"));
        }
        try {
            coordinator.replayScope(null, fact -> { });
            Assert.fail("Expected NullPointerException for null scopeId");
        } catch (NullPointerException expected) {
            Assert.assertTrue(expected.getMessage().contains("scopeId"));
        }

        List<FinalizedOpFact> allFacts = new ArrayList<>();
        long allCount = coordinator.replayAll(allFacts::add);
        Assert.assertTrue(allCount > 0L);
        Assert.assertEquals(allCount, allFacts.size());

        List<FinalizedOpFact> runFacts = new ArrayList<>();
        long runCount = coordinator.replayScope(ScopeId.run(), runFacts::add);
        Assert.assertEquals(allCount, runCount);
        Assert.assertEquals(allFacts.size(), runFacts.size());

        FunctionId calleeId = ResolvedCallSiteIndex.toFunctionId(calleeFn);
        Assert.assertNotNull(calleeId);
        List<FinalizedOpFact> calleeByScopeFacts = new ArrayList<>();
        long calleeScopeCount = coordinator.replayScope(ScopeId.function(calleeId), calleeByScopeFacts::add);
        Assert.assertTrue(calleeScopeCount > 0L);
        Assert.assertTrue(calleeScopeCount < allCount);

        ContextId entryCtxId = ResolvedCallSiteIndex.toContextId(facts.entryContext());
        Assert.assertNotNull(entryCtxId);
        List<FinalizedOpFact> ctxScopeFacts = new ArrayList<>();
        long ctxScopeCount = coordinator.replayScope(ScopeId.context(entryCtxId), ctxScopeFacts::add);
        Assert.assertTrue(ctxScopeCount > 0L);
        Assert.assertEquals(ctxScopeCount, ctxScopeFacts.size());

        List<FinalizedOpFact> decompFacts = new ArrayList<>();
        long decompCount = coordinator.replayScope(ScopeId.decompilerLocal(calleeId), decompFacts::add);
        Assert.assertEquals(0L, decompCount);
        Assert.assertTrue(decompFacts.isEmpty());
    }

    @Test
    public void testReplayFunctionByIdAndFunctionAndNullOrUnknownInputs() throws Exception {
        Program program = buildCallerCalleeProgram("replay_fn");
        bindGlobalState(program);
        RunSession session = createSession(TaskMonitor.DUMMY);
        Function mainFn = functionAt(program, 0x401000L);
        Function calleeFn = functionAt(program, 0x401020L);
        Function uncalledFn = functionAt(program, 0x401040L);

        InterSolver solver = new InterSolver(mainFn, false, session);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();
        ScopeReplayCoordinator coordinator = new ScopeReplayCoordinator(facts);

        List<FinalizedOpFact> ignored = new ArrayList<>();
        Assert.assertEquals(0L, coordinator.replayFunction((FunctionId) null, ignored::add));
        Assert.assertEquals(0L, coordinator.replayFunction(new FunctionId("ram", "0x999000"), ignored::add));
        Assert.assertEquals(0L, coordinator.replayFunction((Function) null, ignored::add));
        Assert.assertEquals(0L, coordinator.replayFunction(uncalledFn, ignored::add));
        Assert.assertTrue(ignored.isEmpty());

        List<FinalizedOpFact> byFn = new ArrayList<>();
        long byFnCount = coordinator.replayFunction(calleeFn, byFn::add);
        List<FinalizedOpFact> byId = new ArrayList<>();
        long byIdCount = coordinator.replayFunction(ResolvedCallSiteIndex.toFunctionId(calleeFn), byId::add);
        Assert.assertTrue(byFnCount > 0L);
        Assert.assertEquals(byFnCount, byIdCount);
        Assert.assertEquals(byFn.size(), byId.size());
    }

    @Test
    public void testReplayContextNullEmptyAndNullAbsEnvEntries() throws Exception {
        Program program = buildCallerCalleeProgram("replay_ctx_edges");
        bindGlobalState(program);
        RunSession session = createSession(TaskMonitor.DUMMY);
        Function mainFn = functionAt(program, 0x401000L);
        Function uncalledFn = functionAt(program, 0x401040L);

        InterSolver solver = new InterSolver(mainFn, false, session);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();
        ScopeReplayCoordinator coordinator = new ScopeReplayCoordinator(facts);

        List<FinalizedOpFact> sink = new ArrayList<>();
        Assert.assertEquals(0L, coordinator.replayContext((ContextId) null, sink::add));
        Assert.assertEquals(
                0L,
                coordinator.replayContext(
                        new ContextId(ResolvedCallSiteIndex.toFunctionId(mainFn), List.of("0xdeadbeef")),
                        sink::add));
        Assert.assertEquals(0L, coordinator.replayContext((Context) null, sink::add));

        Context emptyCtx = Context.getEntryContext(uncalledFn);
        Assert.assertEquals(0L, coordinator.replayContext(emptyCtx, sink::add));

        Context nullEnvMapCtx = Mockito.mock(Context.class);
        Mockito.when(nullEnvMapCtx.getAbsEnvIn()).thenReturn(null);
        Assert.assertEquals(0L, coordinator.replayContext(nullEnvMapCtx, sink::add));
        Assert.assertTrue(sink.isEmpty());

        // Valid ContextId lookup
        ContextId mainCtxId = ResolvedCallSiteIndex.toContextId(facts.entryContext());
        long validCount = coordinator.replayContext(mainCtxId, sink::add);
        Assert.assertTrue(validCount > 0L);

        // Insert null key and null AbsEnv value into a converged context to verify null-entry guard
        Context entryCtx = facts.entryContext();
        Address unmappedAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x409000L);
        entryCtx.getAbsEnvIn().put(null, new AbsEnv());
        entryCtx.getAbsEnvIn().put(unmappedAddr, null);

        List<FinalizedOpFact> afterNullEntries = new ArrayList<>();
        long skippedCount = coordinator.replayContext(entryCtx, afterNullEntries::add);
        Assert.assertEquals(validCount, skippedCount);
        Assert.assertEquals(sink.size(), afterNullEntries.size());
    }

    @Test
    public void testCancellationStopsReplayAllReplayFunctionAndReplayContext() throws Exception {
        Program program = buildCallerCalleeProgram("replay_cancel");
        bindGlobalState(program);
        TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
        RunSession session = createSession(monitor);
        Function mainFn = functionAt(program, 0x401000L);
        Function calleeFn = functionAt(program, 0x401020L);

        InterSolver solver = new InterSolver(mainFn, false, session);
        solver.run();
        FrozenNativeFacts facts = solver.freezeFacts();
        ScopeReplayCoordinator coordinator = new ScopeReplayCoordinator(facts);

        // Confirm callee has 2 distinct call-string contexts so outer loops can observe mid-stream cancellation
        List<Context> calleeContexts = facts.contextsForFunction(calleeFn);
        Assert.assertTrue("Expected >= 2 callee contexts, got " + calleeContexts.size(), calleeContexts.size() >= 2);
        long fullCalleeCount = coordinator.replayFunction(calleeFn, fact -> { });
        Assert.assertTrue(fullCalleeCount >= 2L);

        // Cancel during the first emitted fact while replaying callee by Function
        List<FinalizedOpFact> partialByFn = new ArrayList<>();
        long partialCount = coordinator.replayFunction(calleeFn, fact -> {
            partialByFn.add(fact);
            monitor.cancel();
        });
        Assert.assertTrue("Cancelled replay should stop early (< " + fullCalleeCount + ")",
                partialCount < fullCalleeCount);
        Assert.assertEquals(partialCount, partialByFn.size());

        // Pre-cancelled monitor short-circuits all replay entry points to 0
        List<FinalizedOpFact> none = new ArrayList<>();
        Assert.assertEquals(0L, coordinator.replayAll(none::add));
        Assert.assertEquals(0L, coordinator.replayFunction(calleeFn, none::add));
        Assert.assertEquals(0L, coordinator.replayFunction(ResolvedCallSiteIndex.toFunctionId(calleeFn), none::add));
        Assert.assertEquals(0L, coordinator.replayContext(facts.entryContext(), none::add));
        Assert.assertTrue(none.isEmpty());
    }

    @Test
    public void testNullRunSessionAndNullTaskMonitorAreTreatedAsNotCancelled() throws Exception {
        Program program = buildCallerCalleeProgram("replay_null_session");
        bindGlobalState(program);
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession realSession = createSession(TaskMonitor.DUMMY);
        Function mainFn = functionAt(program, 0x401000L);

        InterSolver solver = new InterSolver(mainFn, false, realSession);
        solver.run();
        FrozenNativeFacts realFacts = solver.freezeFacts();

        Architecture arch = new Architecture(program);
        FlatProgramAPI flatApi = new FlatProgramAPI(program);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        FrozenPcodeView pcodeView = realFacts.pcodeView();
        ReadOnlyRunContext readOnlyCtx = new ReadOnlyRunContext(
                program, flatApi, arch, abi, pcodeView, null, 50, 3, false, false);

        // 1. FrozenNativeFacts with runSession == null
        FrozenNativeFacts nullSessionFacts = FrozenNativeFacts.freeze(
                null,
                pcodeView,
                CallGraph.fromNativeTransitions(mainFn, Map.of(mainFn, Set.of())),
                mainFn,
                realFacts.entryContext(),
                new ResolvedCallSiteIndex(),
                new UnresolvedControlFlowLedger(),
                readOnlyCtx);
        ScopeReplayCoordinator nullSessionCoord = new ScopeReplayCoordinator(nullSessionFacts);
        List<FinalizedOpFact> nullSessionOut = new ArrayList<>();
        Assert.assertTrue(nullSessionCoord.replayAll(nullSessionOut::add) > 0L);

        // 2. FrozenNativeFacts with RunSession whose getTaskMonitor() returns null
        RunSession mockSession = Mockito.mock(RunSession.class);
        Mockito.when(mockSession.getTaskMonitor()).thenReturn(null);
        Mockito.when(mockSession.getProfileManifest()).thenReturn(manifest);
        ReadOnlyRunContext mockRunCtx = new ReadOnlyRunContext(
                program, flatApi, arch, abi, pcodeView, mockSession, 50, 3, false, false);
        FrozenNativeFacts nullMonitorFacts = FrozenNativeFacts.freeze(
                mockSession,
                pcodeView,
                CallGraph.fromNativeTransitions(mainFn, Map.of(mainFn, Set.of())),
                mainFn,
                realFacts.entryContext(),
                new ResolvedCallSiteIndex(),
                new UnresolvedControlFlowLedger(),
                mockRunCtx);
        ScopeReplayCoordinator nullMonitorCoord = new ScopeReplayCoordinator(nullMonitorFacts);
        List<FinalizedOpFact> nullMonitorOut = new ArrayList<>();
        Assert.assertTrue(nullMonitorCoord.replayAll(nullMonitorOut::add) > 0L);
    }
}
