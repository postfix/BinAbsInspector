package com.bai.checkers;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.ContractValidator;
import com.bai.contract.Identities;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DependencyKind;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.FactOrigin;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.QualificationStatus;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.contract.WorkerCandidate;
import com.bai.dep.DependencyEdge;
import com.bai.dep.DependencyGraph;
import com.bai.dep.SliceService;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.region.Global;
import com.bai.solver.CallGraph;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FinalizedOpFact.FactKind;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.solver.UnresolvedControlFlowLedger;
import com.bai.util.Architecture;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.junit.Assert;
import org.junit.Test;

/**
 * Verifies STRICT_CHECKER_MAP parity, pre/post-materialization gating,
 * instrumented-CheckerContext scoped completeness, exception isolation,
 * canonical observation_id deduplication, and zero native-fact mutation.
 */
public class CheckerRunnerIsolationTest extends X86ProgramTestBase {

    private static AnalysisConfig defaultConfigFor(String profileId, List<String> checkerIds) {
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

    private FrozenNativeFacts buildMinimalFrozenFacts(
            Program program,
            RunSession session,
            Function fnA,
            Function fnB,
            Context ctxA) {
        Architecture arch = new Architecture(program);
        FlatProgramAPI flatApi = new FlatProgramAPI(program);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, session.getProfileManifest());
        FrozenPcodeView pcodeView = new FrozenPcodeView(program);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, flatApi, arch, abi, pcodeView, session, 50, 3, false, false);
        CallGraph callGraph = CallGraph.fromNativeTransitions(fnA, Map.of(fnA, Set.of(fnB)));
        return FrozenNativeFacts.freeze(
                session,
                pcodeView,
                callGraph,
                fnA,
                ctxA,
                new ResolvedCallSiteIndex(),
                new UnresolvedControlFlowLedger(),
                runCtx);
    }

    private static StubSliceService newCleanSliceService() {
        List<AnalysisReport.CapabilityStatus> caps = new ArrayList<>();
        for (CapabilityId cap : CapabilityId.values()) {
            caps.add(new AnalysisReport.CapabilityStatus(
                    cap, true, false, "ready", ComponentAssessment.NOT_EVALUATED, List.of()));
        }
        return new StubSliceService(caps, Map.of(), Map.of());
    }

    @Test
    public void testStrictCheckerMapParityWithAllEmbeddedProfilesAndFreshInstances() {
        Set<String> strictIds = CheckerManager.STRICT_CHECKER_MAP.keySet();
        Assert.assertEquals(11, strictIds.size());
        for (String profileId : ProfileManifest.embeddedProfileIds()) {
            ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
            Set<String> manifestIds = new LinkedHashSet<>(manifest.registeredCheckerIds());
            Assert.assertEquals(
                    "STRICT_CHECKER_MAP must match registered_checker_ids[] 1:1 for " + profileId,
                    manifestIds,
                    strictIds);
        }
        for (Map.Entry<String, Supplier<CheckerBase>> entry : CheckerManager.STRICT_CHECKER_MAP.entrySet()) {
            CheckerBase first = entry.getValue().get();
            CheckerBase second = entry.getValue().get();
            Assert.assertNotNull(first);
            Assert.assertNotNull(second);
            Assert.assertNotSame("Supplier must yield fresh instance for " + entry.getKey(), first, second);
            Assert.assertEquals(entry.getKey(), first.descriptor().checkerId());
            Assert.assertFalse(first.descriptor().supportedProfiles().isEmpty());
        }
        // STRICT_CHECKER_MAP and LEGACY_CHECKER_MAP remain disjoint in key naming
        for (String strictKey : CheckerManager.STRICT_CHECKER_MAP.keySet()) {
            Assert.assertFalse(CheckerManager.LEGACY_CHECKER_MAP.containsKey(strictKey));
        }
    }

    @Test
    public void testPreMaterializationEligibilityAndPostMaterializationGating() throws Exception {
        ProgramBuilder pb = createWin64Program("iso_gating");
        createExecutableMemory(pb, "0x140001000", 0x1000);
        pb.setBytes("0x140001000", "90 90 90 c3");
        pb.disassemble("0x140001000", 4);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fnMain;
        int tx = program.startTransaction("fn");
        try {
            fnMain = pb.createEmptyFunction("main", "0x140001000", 16, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        ProfileManifest win64 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE64);
        RunSession session = RunSession.create(
                win64,
                defaultConfigFor(ProfileManifest.PROFILE_PE64, List.of("cwe78", "slice_unqual", "slice_post_fail")),
                true,
                TaskMonitor.DUMMY);
        session.markAnalyzingStarted();

        Context ctx = Context.getEntryContext(fnMain);
        ctx.initContext(new AbsEnv(), false);
        FrozenNativeFacts facts = buildMinimalFrozenFacts(program, session, fnMain, fnMain, ctx);

        AtomicBoolean unqualCollectCalled = new AtomicBoolean(false);
        AtomicBoolean postFailEvalCalled = new AtomicBoolean(false);

        CheckerDescriptor unqualDesc = new CheckerDescriptor(
                "slice_unqual", "1.0", "unqualified cap",
                CheckerDescriptor.ALL_PROFILES,
                Set.of(CapabilityId.S04),
                true, null);
        CheckerDescriptor postFailDesc = new CheckerDescriptor(
                "slice_post_fail", "1.0", "post fail cap",
                CheckerDescriptor.ALL_PROFILES,
                Set.of(CapabilityId.S01),
                true, null);

        Map<String, Supplier<CheckerBase>> customRegistry = Map.of(
                "cwe78", CWE78::new,
                "slice_unqual", () -> new CheckerBase("RULE", "1.0") {
                    @Override
                    public CheckerDescriptor descriptor() {
                        return unqualDesc;
                    }

                    @Override
                    public List<SliceRequest> collectSliceRequests(CheckerContext c) {
                        unqualCollectCalled.set(true);
                        return List.of();
                    }

                    @Override
                    public boolean check() {
                        return false;
                    }
                },
                "slice_post_fail", () -> new CheckerBase("RULE", "1.0") {
                    @Override
                    public CheckerDescriptor descriptor() {
                        return postFailDesc;
                    }

                    @Override
                    public List<SliceRequest> collectSliceRequests(CheckerContext c) {
                        NativeOpId seed = new NativeOpId("ram", "0x140001000", 0);
                        return List.of(new SliceRequest(
                                "req-post-fail", "slice_post_fail", seed,
                                ScopeId.function(ResolvedCallSiteIndex.toFunctionId(fnMain)),
                                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
                    }

                    @Override
                    public CheckerExecutionResult evaluate(CheckerContext c) {
                        postFailEvalCalled.set(true);
                        return c.toResult(postFailDesc);
                    }

                    @Override
                    public boolean check() {
                        return false;
                    }
                });

        CheckerRunner runner = new CheckerRunner(customRegistry);
        // S01 qualified=true (so Step 1 eligible), S04 qualified=false (Step 1 ineligible)
        Set<CapabilityId> qualifiedStep1 = EnumSet.of(CapabilityId.S01, CapabilityId.S03, CapabilityId.S06);
        CheckerRunner.SliceCollectionResult prep = runner.collectSliceRequests(
                session, facts, List.of("cwe78", "slice_unqual", "slice_post_fail"), qualifiedStep1);

        Assert.assertFalse("Unqualified capability checker must skip collectSliceRequests", unqualCollectCalled.get());
        Assert.assertEquals(1, prep.sliceRequests().size());
        Assert.assertEquals("req-post-fail", prep.sliceRequests().get(0).requestId());

        // Now in CHECKING, S01 finished NOT_EVALUATED (post-materialization failure)
        List<AnalysisReport.CapabilityStatus> postCaps = List.of(
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S01, true, true, "not materialized", ComponentAssessment.NOT_EVALUATED, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S04, false, false, "unqualified", ComponentAssessment.NOT_EVALUATED, List.of()));
        StubSliceService sliceService = new StubSliceService(postCaps, Map.of(), Map.of());

        List<CheckerExecutionResult> results = runner.runCheckers(
                session, facts, sliceService, prep, List.of("cwe78", "slice_unqual", "slice_post_fail"));

        Assert.assertFalse("Post-materialization NOT_EVALUATED cap must skip evaluate()", postFailEvalCalled.get());
        Assert.assertEquals(3, results.size());
        for (CheckerExecutionResult r : results) {
            Assert.assertEquals(r.checkerId() + " must be NOT_EVALUATED",
                    ComponentAssessment.NOT_EVALUATED, r.assessment());
            Assert.assertTrue(r.observations().isEmpty());
            Assert.assertTrue(r.diagnostics().stream()
                    .anyMatch(d -> d.code() == DiagnosticCode.CHECKER_PREREQUISITE_UNMET));
        }

        // Also verify ANALYZING never started gates out non-analyzing run
        RunSession unanalyzedSession = RunSession.create(
                win64, defaultConfigFor(ProfileManifest.PROFILE_PE64, List.of("memory_corruption")),
                true, TaskMonitor.DUMMY);
        CheckerRunner defaultRunner = new CheckerRunner();
        CheckerRunner.SliceCollectionResult unanalyzedPrep = defaultRunner.collectSliceRequests(
                unanalyzedSession, null, List.of("memory_corruption"), EnumSet.allOf(CapabilityId.class));
        List<CheckerExecutionResult> unanalyzedResults = defaultRunner.runCheckers(
                unanalyzedSession, null, newCleanSliceService(), unanalyzedPrep, List.of("memory_corruption"));
        Assert.assertEquals(1, unanalyzedResults.size());
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, unanalyzedResults.get(0).assessment());
    }

    @Test
    public void testInstrumentedCheckerContextScopedCompleteness() throws Exception {
        ProgramBuilder pb = createSysV64Program("iso_scoped");
        createExecutableMemory(pb, "0x401000", 0x1000);
        pb.setBytes("0x401000", "90 90 90 c3");
        pb.disassemble("0x401000", 4);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fnA;
        Function fnB;
        int tx = program.startTransaction("fns");
        try {
            fnA = pb.createEmptyFunction("fnA", "0x401000", 16, IntegerDataType.dataType);
            fnB = pb.createEmptyFunction("fnB", "0x401100", 16, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        ProfileManifest elf64 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                elf64,
                defaultConfigFor(ProfileManifest.PROFILE_ELF64,
                        List.of("clean_scope_checker", "dirty_scope_checker", "incomplete_graph_checker")),
                true,
                TaskMonitor.DUMMY);
        session.markAnalyzingStarted();

        Context ctxA = Context.getEntryContext(fnA);
        ctxA.initContext(new AbsEnv(), false);
        Context ctxB = Context.getEntryContext(fnB);
        ctxB.initContext(new AbsEnv(), false);

        ScopeId scopeA = ScopeId.context(ResolvedCallSiteIndex.toContextId(ctxA));
        ScopeId scopeB = ScopeId.context(ResolvedCallSiteIndex.toContextId(ctxB));
        NativeOpId opA = new NativeOpId("ram", "0x401000", 0);
        NativeOpId opB = new NativeOpId("ram", "0x401100", 0);

        // Degrade DOMAIN strictly in scopeB (UNINITIALIZED_READ)
        AnalysisReport.Diagnostic domainDiagB = session.getDiagnosticCollector().emit(
                DiagnosticCode.UNINITIALIZED_READ,
                DiagnosticSeverity.WARNING,
                "Uninitialized read in fnB",
                scopeB,
                opB);
        AnalysisReport.Diagnostic graphDiag = session.getDiagnosticCollector().emit(
                DiagnosticCode.UNCERTAIN_MEMORY_ALIAS,
                DiagnosticSeverity.WARNING,
                "Uncertain alias in fnB dep graph",
                scopeB,
                opB);

        DependencyGraph cleanGraphA = new DependencyGraph(scopeA, List.of(), Set.of(opA), true, List.of());
        DependencyGraph incompleteGraphB = new DependencyGraph(
                scopeB, List.of(), Set.of(opB), false, List.of(graphDiag));
        StubSliceService sliceService = new StubSliceService(
                newCleanSliceService().capabilityStatuses(),
                Map.of(scopeA, cleanGraphA, scopeB, incompleteGraphB),
                Map.of());

        FrozenNativeFacts facts = buildMinimalFrozenFacts(program, session, fnA, fnB, ctxA);

        CheckerDescriptor descClean = new CheckerDescriptor(
                "clean_scope_checker", "1.0", "clean", CheckerDescriptor.ALL_PROFILES,
                Set.of(), EnumSet.of(NativeObligationId.SCOPE, NativeObligationId.DOMAIN), false, null);
        CheckerDescriptor descDirty = new CheckerDescriptor(
                "dirty_scope_checker", "1.0", "dirty", CheckerDescriptor.ALL_PROFILES,
                Set.of(), EnumSet.of(NativeObligationId.SCOPE, NativeObligationId.DOMAIN), false, null);
        CheckerDescriptor descGraph = new CheckerDescriptor(
                "incomplete_graph_checker", "1.0", "graph", CheckerDescriptor.ALL_PROFILES,
                Set.of(), EnumSet.of(NativeObligationId.SCOPE), false, null);

        Map<String, Supplier<CheckerBase>> registry = Map.of(
                "clean_scope_checker", () -> new CheckerBase("RULE", "1.0") {
                    @Override
                    public CheckerDescriptor descriptor() {
                        return descClean;
                    }

                    @Override
                    public CheckerExecutionResult evaluate(CheckerContext c) {
                        Assert.assertTrue(c.dependencyGraph(scopeA).isPresent());
                        c.emitObservation(c.buildObservation(
                                EvidenceKind.OBSERVATION, null, "CLEAN_RULE",
                                opA, ResolvedCallSiteIndex.toContextId(ctxA), "TARGET_A", "Clean finding", List.of()));
                        return c.toResult(descClean);
                    }

                    @Override
                    public boolean check() {
                        return false;
                    }
                },
                "dirty_scope_checker", () -> new CheckerBase("RULE", "1.0") {
                    @Override
                    public CheckerDescriptor descriptor() {
                        return descDirty;
                    }

                    @Override
                    public CheckerExecutionResult evaluate(CheckerContext c) {
                        c.recordAccessedScope(scopeB);
                        c.emitObservation(c.buildObservation(
                                EvidenceKind.OBSERVATION, null, "DIRTY_RULE",
                                opB, ResolvedCallSiteIndex.toContextId(ctxB), "TARGET_B", "Local finding", List.of()));
                        return c.toResult(descDirty);
                    }

                    @Override
                    public boolean check() {
                        return false;
                    }
                },
                "incomplete_graph_checker", () -> new CheckerBase("RULE", "1.0") {
                    @Override
                    public CheckerDescriptor descriptor() {
                        return descGraph;
                    }

                    @Override
                    public CheckerExecutionResult evaluate(CheckerContext c) {
                        Assert.assertTrue(c.dependencyGraph(scopeB).isPresent());
                        return c.toResult(descGraph);
                    }

                    @Override
                    public boolean check() {
                        return false;
                    }
                });

        CheckerRunner runner = new CheckerRunner(registry);
        List<String> selected = List.of("clean_scope_checker", "dirty_scope_checker", "incomplete_graph_checker");
        CheckerRunner.SliceCollectionResult prep = runner.collectSliceRequests(
                session, facts, selected, EnumSet.allOf(CapabilityId.class));
        List<CheckerExecutionResult> results = runner.runCheckers(session, facts, sliceService, prep, selected);

        Map<String, CheckerExecutionResult> byId = new HashMap<>();
        for (CheckerExecutionResult r : results) {
            byId.put(r.checkerId(), r);
        }

        // Clean checker only touched scopeA -> COMPLETE despite scopeB DOMAIN failure
        Assert.assertEquals(ComponentAssessment.COMPLETE, byId.get("clean_scope_checker").assessment());
        Assert.assertEquals(1, byId.get("clean_scope_checker").observations().size());

        // Dirty checker touched scopeB -> INCOMPLETE with scopeB DOMAIN diagnostic attached and observation retained
        CheckerExecutionResult dirtyRes = byId.get("dirty_scope_checker");
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, dirtyRes.assessment());
        Assert.assertEquals(1, dirtyRes.observations().size());
        Assert.assertTrue(dirtyRes.diagnosticIds().contains(domainDiagB.diagnosticId()));

        // Incomplete graph checker -> INCOMPLETE with graph diagnostic attached
        CheckerExecutionResult graphRes = byId.get("incomplete_graph_checker");
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, graphRes.assessment());
        Assert.assertTrue(graphRes.diagnosticIds().contains(graphDiag.diagnosticId()));
    }

    @Test
    public void testExceptionIsolationInBothPhasesDeduplicationAndZeroNativeMutation() throws Exception {
        ProgramBuilder pb = createSysV64Program("iso_exceptions");
        createExecutableMemory(pb, "0x401000", 0x1000);
        pb.setBytes("0x401000", "90 90 90 c3");
        pb.disassemble("0x401000", 4);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fnMain;
        int tx = program.startTransaction("fn");
        try {
            fnMain = pb.createEmptyFunction("main", "0x401000", 16, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        ProfileManifest elf64 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                elf64,
                defaultConfigFor(ProfileManifest.PROFILE_ELF64,
                        List.of("boom_collect", "boom_evaluate", "healthy_dedup")),
                true,
                TaskMonitor.DUMMY);
        session.markAnalyzingStarted();

        Context ctx = Context.getEntryContext(fnMain);
        AbsEnv initialEnv = new AbsEnv();
        ALoc rax = ALoc.getALoc(com.bai.env.region.Reg.getInstance(), 0L, 8);
        initialEnv.set(rax, new KSet(64).insert(new AbsVal(Global.getInstance(), 42L)), true);
        ctx.initContext(initialEnv, false);

        Address entryAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401000L);
        AbsEnv beforeSnap = new AbsEnv(ctx.getAbsEnvIn().get(entryAddr));
        FrozenNativeFacts facts = buildMinimalFrozenFacts(program, session, fnMain, fnMain, ctx);
        int origCtxCount = facts.contexts().size();

        NativeOpId opId = new NativeOpId("ram", "0x401000", 0);
        ScopeId fnScope = ScopeId.function(ResolvedCallSiteIndex.toFunctionId(fnMain));

        CheckerDescriptor boomCollectDesc = new CheckerDescriptor(
                "boom_collect", "1.0", "boom collect", CheckerDescriptor.ALL_PROFILES,
                Set.of(CapabilityId.S01), true, null);
        CheckerDescriptor boomEvalDesc = new CheckerDescriptor(
                "boom_evaluate", "1.0", "boom eval", CheckerDescriptor.ALL_PROFILES,
                Set.of(), false, null);
        CheckerDescriptor healthyDesc = new CheckerDescriptor(
                "healthy_dedup", "1.0", "healthy", CheckerDescriptor.ALL_PROFILES,
                Set.of(CapabilityId.S01), true, "healthy note");

        AtomicInteger healthyEvalCount = new AtomicInteger(0);
        Map<String, Supplier<CheckerBase>> registry = Map.of(
                "boom_collect", () -> new CheckerBase("RULE", "1.0") {
                    @Override
                    public CheckerDescriptor descriptor() {
                        return boomCollectDesc;
                    }

                    @Override
                    public List<SliceRequest> collectSliceRequests(CheckerContext c) {
                        throw new IllegalStateException("collect explosion");
                    }

                    @Override
                    public boolean check() {
                        return false;
                    }
                },
                "boom_evaluate", () -> new CheckerBase("RULE", "1.0") {
                    @Override
                    public CheckerDescriptor descriptor() {
                        return boomEvalDesc;
                    }

                    @Override
                    public CheckerExecutionResult evaluate(CheckerContext c) {
                        c.emitObservation(c.buildObservation(
                                EvidenceKind.OBSERVATION, "CWE-476", null,
                                opId, null, "PARTIAL", "Must be discarded", List.of()));
                        throw new RuntimeException("evaluate explosion");
                    }

                    @Override
                    public boolean check() {
                        return false;
                    }
                },
                "healthy_dedup", () -> new CheckerBase("RULE", "1.0") {
                    @Override
                    public CheckerDescriptor descriptor() {
                        return healthyDesc;
                    }

                    @Override
                    public List<SliceRequest> collectSliceRequests(CheckerContext c) {
                        return List.of(new SliceRequest(
                                "healthy-req", "healthy_dedup", opId, fnScope,
                                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
                    }

                    @Override
                    public CheckerExecutionResult evaluate(CheckerContext c) {
                        healthyEvalCount.incrementAndGet();
                        // Emit duplicate observations sharing identical observation_id
                        AnalysisReport.Observation o1 = c.buildObservation(
                                EvidenceKind.OBSERVATION, null, "HEALTHY_TAG",
                                opId, null, "DUP_KEY", "Healthy obs", List.of());
                        AnalysisReport.Observation o2 = c.buildObservation(
                                EvidenceKind.OBSERVATION, null, "HEALTHY_TAG",
                                opId, null, "DUP_KEY", "Healthy obs", List.of());
                        c.emitObservation(o1);
                        c.emitObservation(o2);
                        return c.toResult(healthyDesc);
                    }

                    @Override
                    public boolean check() {
                        return false;
                    }
                });

        CheckerRunner runner = new CheckerRunner(registry);
        List<String> selected = List.of("boom_collect", "boom_evaluate", "healthy_dedup");
        CheckerRunner.SliceCollectionResult prep = runner.collectSliceRequests(
                session, facts, selected, EnumSet.allOf(CapabilityId.class));

        // Only healthy_dedup's slice request survives
        Assert.assertEquals(1, prep.sliceRequests().size());
        Assert.assertEquals("healthy-req", prep.sliceRequests().get(0).requestId());

        SliceRequest healthyReq = prep.sliceRequests().get(0);
        AnalysisReport.SliceResultEntry healthySlice = new AnalysisReport.SliceResultEntry(
                healthyReq.requestId(), opId, SliceDirection.BACKWARD, SliceRelations.DATA,
                fnScope, ComponentAssessment.COMPLETE, List.of(opId), List.of(), List.of());
        List<AnalysisReport.CapabilityStatus> completeCaps = new ArrayList<>();
        for (CapabilityId cap : CapabilityId.values()) {
            completeCaps.add(new AnalysisReport.CapabilityStatus(
                    cap, true, cap == CapabilityId.S01, "materialized", ComponentAssessment.COMPLETE, List.of()));
        }
        StubSliceService sliceService = new StubSliceService(
                completeCaps,
                Map.of(),
                Map.of(healthyReq, healthySlice));

        List<CheckerExecutionResult> results = runner.runCheckers(session, facts, sliceService, prep, selected);
        Map<String, CheckerExecutionResult> byId = new HashMap<>();
        for (CheckerExecutionResult r : results) {
            byId.put(r.checkerId(), r);
        }

        Assert.assertEquals(ComponentAssessment.ERROR, byId.get("boom_collect").assessment());
        Assert.assertTrue(byId.get("boom_collect").observations().isEmpty());
        Assert.assertTrue(byId.get("boom_collect").diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.CHECKER_EXCEPTION));

        Assert.assertEquals(ComponentAssessment.ERROR, byId.get("boom_evaluate").assessment());
        Assert.assertTrue("Partial observations must be discarded on ERROR",
                byId.get("boom_evaluate").observations().isEmpty());
        Assert.assertTrue(byId.get("boom_evaluate").diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.CHECKER_EXCEPTION));

        CheckerExecutionResult healthyRes = byId.get("healthy_dedup");
        Assert.assertEquals(1, healthyEvalCount.get());
        Assert.assertEquals(ComponentAssessment.COMPLETE, healthyRes.assessment());
        Assert.assertEquals("Canonical deduplication by observation_id must leave 1 observation",
                1, healthyRes.observations().size());
        Assert.assertEquals("healthy note", healthyRes.scopeNote());
        Assert.assertTrue(healthyRes.observations().get(0).observationId().matches("^OBS-[0-9a-f]{16}$"));

        // Verify zero native-fact mutation
        Assert.assertEquals(origCtxCount, facts.contexts().size());
        Assert.assertEquals(beforeSnap, ctx.getAbsEnvIn().get(entryAddr));
        Assert.assertFalse(program.isChanged());
    }

    @Test
    public void testStreamingOnOpFactIsolationAndRealStrictCheckersContractCompliance() throws Exception {
        // 401000: mov rdi, 0x0; call [0x401100] (strcpy/__imp_strcpy)
        ProgramBuilder pb = createSysV64Program("iso_streaming_all");
        createExecutableMemory(pb, "0x401000", 0x1000);
        // 401000: 48 31 ff (xor rdi, rdi), ff 15 f5 00 00 00 (call [rip+0xf5] -> 0x401100), c3 (ret)
        pb.setBytes("0x401000", "48 31 ff 90 c3");
        pb.disassemble("0x401000", 5);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fnMain;
        Function fnStrcpy;
        int tx = program.startTransaction("setup");
        try {
            fnMain = pb.createEmptyFunction("main", "0x401000", 5, IntegerDataType.dataType);
            fnStrcpy = pb.createEmptyFunction("__imp_strcpy", "0x401100", 8, PointerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        ProfileManifest elf64 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        List<String> all11 = elf64.registeredCheckerIds();
        RunSession session = RunSession.create(
                elf64,
                defaultConfigFor(ProfileManifest.PROFILE_ELF64, all11),
                true,
                TaskMonitor.DUMMY);
        session.markAnalyzingStarted();

        Context ctx = Context.getEntryContext(fnMain);
        AbsEnv env = new AbsEnv();
        Register rdi = program.getRegister("RDI");
        env.set(ALoc.getALoc(com.bai.env.region.Reg.getInstance(), rdi.getOffset(), 8),
                new KSet(64).insert(new AbsVal(Global.getInstance(), 0L)), true);
        ctx.initContext(env, false);

        NativeOpId callOpId = new NativeOpId("ram", "0x401003", 0);
        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        callIndex.record(
                ctx,
                callOpId,
                fnStrcpy,
                null,
                "__imp_strcpy@PLT",
                true,
                false,
                true);

        Architecture arch = new Architecture(program);
        FlatProgramAPI flatApi = new FlatProgramAPI(program);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, elf64);
        FrozenPcodeView pcodeView = new FrozenPcodeView(program);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, flatApi, arch, abi, pcodeView, session, 50, 3, false, false);
        FrozenNativeFacts facts = FrozenNativeFacts.freeze(
                session,
                pcodeView,
                CallGraph.fromNativeTransitions(fnMain, Map.of(fnMain, Set.of(fnStrcpy))),
                fnMain,
                ctx,
                callIndex,
                new UnresolvedControlFlowLedger(),
                runCtx);

        // 1. Test streaming onOpFact exception isolation
        Map<String, Supplier<CheckerBase>> streamIsoRegistry = new HashMap<>(CheckerManager.STRICT_CHECKER_MAP);
        CheckerDescriptor badStreamDesc = new CheckerDescriptor(
                "bad_stream_checker", "1.0", "throws in onOpFact",
                CheckerDescriptor.ALL_PROFILES, Set.of(), false, null);
        streamIsoRegistry.put("bad_stream_checker", () -> new CheckerBase("RULE", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return badStreamDesc;
            }

            @Override
            public boolean usesOpFactStream() {
                return true;
            }

            @Override
            public void onOpFact(FinalizedOpFact fact, CheckerContext c) {
                c.emitObservation(c.buildObservation(
                        EvidenceKind.OBSERVATION, null, "PARTIAL",
                        new NativeOpId("ram", "0x401000", 0), null, "K", "partial", List.of()));
                throw new IllegalStateException("stream boom");
            }

            @Override
            public boolean check() {
                return false;
            }
        });

        List<String> selectedWithBadStream = new ArrayList<>(all11);
        selectedWithBadStream.add("bad_stream_checker");
        CheckerRunner isoRunner = new CheckerRunner(streamIsoRegistry);
        CheckerRunner.SliceCollectionResult prep = isoRunner.collectSliceRequests(
                session, facts, selectedWithBadStream, EnumSet.allOf(CapabilityId.class));
        List<AnalysisReport.CapabilityStatus> readyCaps = CheckerRunner.applyZeroTriggerCapabilities(
                newCleanSliceService().capabilityStatuses(), prep, Set.of());
        StubSliceService sliceService = new StubSliceService(readyCaps, Map.of(), Map.of());
        List<CheckerExecutionResult> results = isoRunner.runCheckers(
                session, facts, sliceService, prep, selectedWithBadStream);

        Map<String, CheckerExecutionResult> byId = new HashMap<>();
        for (CheckerExecutionResult r : results) {
            byId.put(r.checkerId(), r);
        }
        Assert.assertEquals(ComponentAssessment.ERROR, byId.get("bad_stream_checker").assessment());
        Assert.assertTrue(byId.get("bad_stream_checker").observations().isEmpty());
        Assert.assertEquals(ComponentAssessment.COMPLETE, byId.get("cwe676").assessment());
        Assert.assertEquals(
                "cwe676 must detect normalized __imp_strcpy@PLT indirect call",
                1,
                byId.get("cwe676").observations().size());
        Assert.assertEquals(ComponentAssessment.COMPLETE, byId.get("benign_arithmetic_property").assessment());

        // Verify all 11 strict checker results validate cleanly against ContractValidator
        List<AnalysisReport.CheckerResultEntry> entries = all11.stream()
                .sorted()
                .map(id -> byId.get(id).toReportEntry())
                .toList();
        AnalysisReport.DependenciesSection deps = new AnalysisReport.DependenciesSection(
                OverallAssessment.COMPLETE, readyCaps);
        AnalysisReport.NativeSection nativeSec = new AnalysisReport.NativeSection(
                OverallAssessment.COMPLETE,
                session.getObligationTracker().toNativeObligations(),
                List.of(),
                List.of(),
                0,
                0,
                0);
        WorkerCandidate candidate = new WorkerCandidate(
                1,
                "12.2_PUBLIC_20261016",
                "a".repeat(64),
                new AnalysisReport.ExecutionSummary(
                        ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED),
                null,
                nativeSec,
                deps,
                List.of(),
                entries,
                session.getDiagnosticCollector().getDiagnostics());
        ContractValidator.validateWorkerCandidate(candidate);
    }

    private static final class StubSliceService extends SliceService {
        private final List<AnalysisReport.CapabilityStatus> caps;
        private final Map<ScopeId, DependencyGraph> graphs;
        private final Map<SliceRequest, AnalysisReport.SliceResultEntry> slices;

        private StubSliceService(
                List<AnalysisReport.CapabilityStatus> caps,
                Map<ScopeId, DependencyGraph> graphs,
                Map<SliceRequest, AnalysisReport.SliceResultEntry> slices) {
            this.caps = List.copyOf(caps);
            this.graphs = Map.copyOf(graphs);
            this.slices = Map.copyOf(slices);
        }

        @Override
        public AnalysisReport.SliceResultEntry slice(SliceRequest req) {
            return slices.get(req);
        }

        @Override
        public Optional<DependencyGraph> dependencyGraph(ScopeId scopeId) {
            return Optional.ofNullable(graphs.get(scopeId));
        }

        @Override
        public List<AnalysisReport.CapabilityStatus> capabilityStatuses() {
            return caps;
        }

        @Override
        public AnalysisReport.DependenciesSection dependenciesSection() {
            return new AnalysisReport.DependenciesSection(StatusEnums.OverallAssessment.COMPLETE, caps);
        }
    }
}
