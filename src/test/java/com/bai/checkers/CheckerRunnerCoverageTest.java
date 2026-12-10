package com.bai.checkers;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.HighPcodeOpId;
import com.bai.contract.Identities.HighVarnodeId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.SliceSeedSelector;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.CorrespondenceStatus;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.dep.DependencyGraph;
import com.bai.dep.SliceService;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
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
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import org.junit.Assert;
import org.junit.Test;

/**
 * Exhaustive unit tests covering remaining branches of {@link CheckerRunner}:
 * Step 1 failure isolation, descriptor/supplier failures, unsupported profiles,
 * seed sorting across all seed kinds, {@code applyZeroTriggerCapabilities},
 * post-materialization gating variants, streaming op-fact replay, {@code rawResult} merging,
 * scope-note precedence, and scoped obligation rollups.
 */
public class CheckerRunnerCoverageTest extends X86ProgramTestBase {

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

    private static FrozenNativeFacts freezeFacts(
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

    private static List<AnalysisReport.CapabilityStatus> completeCaps(CapabilityId... requiredCaps) {
        Set<CapabilityId> reqSet = requiredCaps.length == 0
                ? EnumSet.noneOf(CapabilityId.class)
                : EnumSet.copyOf(Arrays.asList(requiredCaps));
        List<AnalysisReport.CapabilityStatus> list = new ArrayList<>();
        for (CapabilityId cap : CapabilityId.values()) {
            boolean req = reqSet.contains(cap);
            list.add(new AnalysisReport.CapabilityStatus(
                    cap, true, req, "ok",
                    req ? ComponentAssessment.COMPLETE : ComponentAssessment.NOT_EVALUATED,
                    List.of()));
        }
        return list;
    }

    @Test
    public void testConstructorEmptyResultAndApplyZeroTriggerCapabilitiesVariants() {
        Assert.assertThrows(NullPointerException.class, () -> new CheckerRunner(null));

        CheckerRunner.SliceCollectionResult empty = CheckerRunner.SliceCollectionResult.empty();
        Assert.assertTrue(empty.sliceRequests().isEmpty());
        Assert.assertTrue(empty.matchedTriggers("any").isEmpty());
        Assert.assertTrue(empty.triggerRequestsFor("any").isEmpty());
        Assert.assertTrue(empty.zeroTriggerCapabilities().isEmpty());
        Assert.assertTrue(empty.zeroTriggerCheckerIds().isEmpty());
        Assert.assertTrue(empty.preFailureAssessment("any").isEmpty());
        Assert.assertTrue(empty.preFailureDiagnostic("any").isEmpty());

        Assert.assertTrue(CheckerRunner.applyZeroTriggerCapabilities(null, null, null).isEmpty());

        List<AnalysisReport.CapabilityStatus> rawCaps = List.of(
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S01, true, false, "s01-init", ComponentAssessment.NOT_EVALUATED, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S02, false, false, "s02-unqual", ComponentAssessment.NOT_EVALUATED, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S03, true, false, "s03-init", ComponentAssessment.NOT_EVALUATED, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S04, true, true, "s04-done", ComponentAssessment.COMPLETE, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S05, true, false, "s05-other", ComponentAssessment.NOT_EVALUATED, List.of()));

        // When prep is null, statuses stay unchanged
        List<AnalysisReport.CapabilityStatus> unchanged =
                CheckerRunner.applyZeroTriggerCapabilities(rawCaps, null, null);
        Assert.assertEquals(rawCaps, unchanged);
    }

    @Test
    public void testCollectSliceRequestsFailuresPreEligibilitySeedsAndApplyZeroTrigger() throws Exception {
        ProgramBuilder pb = createWin64Program("runner_step1_edges");
        createExecutableMemory(pb, "0x140001000", 0x1000);
        pb.setBytes("0x140001000", "90 c3");
        pb.disassemble("0x140001000", 2);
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
        RunSession notStartedSession = RunSession.create(
                win64, configFor(ProfileManifest.PROFILE_PE64, List.of("ok")), true, TaskMonitor.DUMMY);

        RunSession session = RunSession.create(
                win64, configFor(ProfileManifest.PROFILE_PE64, List.of("ok")), true, TaskMonitor.DUMMY);
        session.markAnalyzingStarted();

        Context ctx = Context.getEntryContext(fnMain);
        ctx.initContext(new AbsEnv(), false);
        FrozenNativeFacts facts = freezeFacts(program, session, fnMain, fnMain, ctx);

        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fnMain);
        ScopeId fnScope = ScopeId.function(fnId);
        NativeOpId opId = new NativeOpId("ram", "0x140001000", 0);

        CheckerDescriptor elf64OnlyDesc = new CheckerDescriptor(
                "elf64_only", "1.0", "linux only",
                CheckerDescriptor.LINUX_ELF64_ONLY, Set.of(), false, null);
        CheckerDescriptor nonSliceDesc = new CheckerDescriptor(
                "non_slice", "1.0", "no slices",
                CheckerDescriptor.ALL_PROFILES, Set.of(), false, null);
        CheckerDescriptor zeroNoNoteDesc = new CheckerDescriptor(
                "zero_no_note", "1.0", "zero",
                CheckerDescriptor.ALL_PROFILES,
                EnumSet.of(CapabilityId.S01, CapabilityId.S02, CapabilityId.S03, CapabilityId.S04),
                true, null);
        CheckerDescriptor factBoomDesc = new CheckerDescriptor(
                "fact_boom", "1.0", "fact boom",
                CheckerDescriptor.ALL_PROFILES, Set.of(CapabilityId.S01), true, "fact-boom-note");
        CheckerDescriptor ctxBoomDesc = new CheckerDescriptor(
                "ctx_boom", "1.0", "ctx boom",
                CheckerDescriptor.ALL_PROFILES, Set.of(CapabilityId.S01), true, "ctx-boom-note");
        CheckerDescriptor seedSorterDesc = new CheckerDescriptor(
                "seed_sorter", "1.0", "seed sorter",
                CheckerDescriptor.ALL_PROFILES, Set.of(CapabilityId.S01), true, "sorter-note");

        AtomicInteger okFactsSeen = new AtomicInteger(0);
        Map<String, Supplier<CheckerBase>> registry = new LinkedHashMap<>();
        registry.put("null_supplier", () -> null);
        registry.put("null_desc", () -> new CheckerBase("ND", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return null;
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("throw_supplier_blank", () -> {
            throw new IllegalStateException("   ");
        });
        registry.put("elf64_only", () -> new CheckerBase("EO", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return elf64OnlyDesc;
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("non_slice", () -> new CheckerBase("NS", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return nonSliceDesc;
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("zero_no_note", () -> new CheckerBase("ZN", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return zeroNoNoteDesc;
            }

            @Override
            public List<SliceRequest> collectSliceRequests(FinalizedOpFact fact, ReadOnlyRunContext rc) {
                return null;
            }

            @Override
            public List<SliceRequest> collectSliceRequests(CheckerContext c) {
                return null;
            }

            @Override
            public CheckerExecutionResult evaluate(CheckerContext c) {
                // Returning scopeNote here should be overridden by customScopeNote ZERO_TRIGGER_SCOPE_SUMMARY
                return new CheckerExecutionResult(
                        zeroNoNoteDesc, ComponentAssessment.COMPLETE, List.of(), List.of(), "raw-ignored", 0L);
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("fact_boom", () -> new CheckerBase("FB", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return factBoomDesc;
            }

            @Override
            public List<SliceRequest> collectSliceRequests(FinalizedOpFact fact, ReadOnlyRunContext rc) {
                throw new IllegalArgumentException("fact collect boom");
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("ctx_boom", () -> new CheckerBase("CB", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return ctxBoomDesc;
            }

            @Override
            public List<SliceRequest> collectSliceRequests(CheckerContext c) {
                throw new IllegalStateException("ctx collect boom");
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("seed_sorter", () -> new CheckerBase("SS", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return seedSorterDesc;
            }

            @Override
            public List<SliceRequest> collectSliceRequests(FinalizedOpFact fact, ReadOnlyRunContext rc) {
                okFactsSeen.incrementAndGet();
                return List.of(new SliceRequest(
                        null, null,
                        new SliceSeedSelector.DecompilerVarnodeSeed(fnId, "register", "0x0", 8, 1),
                        fnScope, SliceDirection.BACKWARD, SliceRelations.DATA, null));
            }

            @Override
            public List<SliceRequest> collectSliceRequests(CheckerContext c) {
                return List.of(
                        new SliceRequest(
                                "r-dec-op", "seed_sorter",
                                new SliceSeedSelector.DecompilerOpSeed(fnId, "0x140001000", 0, 1),
                                fnScope, SliceDirection.FORWARD, SliceRelations.CONTROL, null),
                        new SliceRequest(
                                "r-nat-seed", "seed_sorter",
                                new SliceSeedSelector.NativeOpSeed("ram", "0x140001000", 0),
                                fnScope, SliceDirection.BACKWARD, SliceRelations.BOTH, null),
                        new SliceRequest(
                                "r-high-op", "seed_sorter",
                                new HighPcodeOpId(fnId, "0x140001000", 0, 2,
                                        CorrespondenceStatus.VERIFIED_EXACT, List.of()),
                                fnScope, SliceDirection.BACKWARD, SliceRelations.DATA, null),
                        new SliceRequest(
                                "r-high-vn", "seed_sorter",
                                new HighVarnodeId(fnId, "register", "0x0", 8, null, 2),
                                fnScope, SliceDirection.BACKWARD, SliceRelations.DATA, null),
                        new SliceRequest(
                                "r-nat-op-b", "seed_sorter", opId,
                                fnScope, SliceDirection.BACKWARD, SliceRelations.DATA, null),
                        new SliceRequest(
                                "r-nat-op-a", "seed_sorter", opId,
                                fnScope, SliceDirection.BACKWARD, SliceRelations.DATA, null));
            }

            @Override
            public boolean check() {
                return false;
            }
        });

        CheckerRunner runner = new CheckerRunner(registry);

        // Null runSession check & empty/null selectedIds
        List<String> emptySel = List.of();
        EnumSet<CapabilityId> allCaps = EnumSet.allOf(CapabilityId.class);
        Assert.assertThrows(NullPointerException.class,
                () -> runner.collectSliceRequests(null, facts, emptySel, allCaps));
        CheckerRunner.SliceCollectionResult emptyIdsPrep = runner.collectSliceRequests(
                session, facts, null, null, null);
        Assert.assertTrue(emptyIdsPrep.sliceRequests().isEmpty());

        // Not-started analyzing session with non-null facts
        CheckerRunner.SliceCollectionResult notStartedPrep = runner.collectSliceRequests(
                notStartedSession, facts, List.of("seed_sorter"), EnumSet.allOf(CapabilityId.class));
        Assert.assertEquals(
                Optional.of(ComponentAssessment.NOT_EVALUATED),
                notStartedPrep.preFailureAssessment("seed_sorter"));

        List<String> selected = Arrays.asList(
                null,
                "unregistered_step1",
                "null_supplier",
                "null_desc",
                "throw_supplier_blank",
                "elf64_only",
                "non_slice",
                "zero_no_note",
                "fact_boom",
                "ctx_boom",
                "seed_sorter",
                "seed_sorter");

        FinalizedOpFact factWithNullOpId = FinalizedOpFact.builder(FactKind.PCODE_OP).build();
        FinalizedOpFact factWithOpId = FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opId).build();

        CheckerRunner.SliceCollectionResult prep = runner.collectSliceRequests(
                session,
                facts,
                selected,
                EnumSet.allOf(CapabilityId.class),
                observer -> {
                    observer.onOpFact(factWithNullOpId);
                    observer.onOpFact(factWithOpId);
                });

        Assert.assertEquals(2, okFactsSeen.get());
        Assert.assertEquals(7, prep.sliceRequests().size());
        Assert.assertEquals(Set.of("zero_no_note"), prep.zeroTriggerCheckerIds());
        Assert.assertEquals(
                EnumSet.of(CapabilityId.S01, CapabilityId.S02, CapabilityId.S03, CapabilityId.S04),
                prep.zeroTriggerCapabilities());
        Assert.assertEquals(
                Optional.of(ComponentAssessment.NOT_EVALUATED),
                prep.preFailureAssessment("unregistered_step1"));
        Assert.assertEquals(Optional.of(ComponentAssessment.ERROR), prep.preFailureAssessment("null_supplier"));
        Assert.assertEquals(Optional.of(ComponentAssessment.ERROR), prep.preFailureAssessment("null_desc"));
        Assert.assertEquals(
                Optional.of(ComponentAssessment.ERROR),
                prep.preFailureAssessment("throw_supplier_blank"));
        Assert.assertEquals(
                Optional.of(ComponentAssessment.NOT_EVALUATED),
                prep.preFailureAssessment("elf64_only"));
        Assert.assertEquals(Optional.of(ComponentAssessment.ERROR), prep.preFailureAssessment("fact_boom"));
        Assert.assertEquals(Optional.of(ComponentAssessment.ERROR), prep.preFailureAssessment("ctx_boom"));
        Assert.assertTrue(prep.preFailureDiagnostic("fact_boom").isPresent());

        // Exercise applyZeroTriggerCapabilities with CLI override on S01
        List<AnalysisReport.CapabilityStatus> rawCaps = List.of(
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S01, true, false, "s01-cli", ComponentAssessment.NOT_EVALUATED, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S02, false, false, "s02-unqual", ComponentAssessment.NOT_EVALUATED, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S03, true, false, "s03-init", ComponentAssessment.NOT_EVALUATED, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S04, true, true, "s04-done", ComponentAssessment.COMPLETE, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S05, true, false, "s05-other", ComponentAssessment.NOT_EVALUATED, List.of()));
        List<AnalysisReport.CapabilityStatus> updatedCaps = CheckerRunner.applyZeroTriggerCapabilities(
                rawCaps, prep, EnumSet.of(CapabilityId.S01));
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, updatedCaps.get(0).assessment());
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, updatedCaps.get(1).assessment());
        Assert.assertEquals(ComponentAssessment.COMPLETE, updatedCaps.get(2).assessment());
        Assert.assertEquals(CheckerRunner.ZERO_TRIGGER_SCOPE_SUMMARY, updatedCaps.get(2).scopeSummary());
        Assert.assertEquals("s04-done", updatedCaps.get(3).scopeSummary());
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, updatedCaps.get(4).assessment());

        // Now runCheckers consuming prep (exercises preFailStatus branch & resolveFailureDescriptor variants,
        // plus zero_no_note customScopeNote = ZERO_TRIGGER_SCOPE_SUMMARY)
        List<AnalysisReport.CapabilityStatus> readyCaps = completeCaps(
                CapabilityId.S01, CapabilityId.S02, CapabilityId.S03, CapabilityId.S04);
        Map<SliceRequest, AnalysisReport.SliceResultEntry> sliceResults = new LinkedHashMap<>();
        for (SliceRequest req : prep.sliceRequests()) {
            sliceResults.put(req, new AnalysisReport.SliceResultEntry(
                    req.requestId() != null ? req.requestId() : "anon",
                    req.seed(), req.direction(), req.relations(), req.scope(),
                    ComponentAssessment.COMPLETE, List.of(), List.of(), List.of()));
        }

        List<CheckerExecutionResult> results = runner.runCheckers(
                session,
                facts,
                readyCaps,
                ignored -> Optional.empty(),
                sliceResults,
                prep,
                selected,
                null);

        Map<String, CheckerExecutionResult> byId = new HashMap<>();
        for (CheckerExecutionResult r : results) {
            byId.put(r.checkerId(), r);
        }

        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, byId.get("unregistered_step1").assessment());
        Assert.assertEquals(ComponentAssessment.ERROR, byId.get("throw_supplier_blank").assessment());
        Assert.assertTrue(byId.get("throw_supplier_blank").diagnostics().get(0).message()
                .endsWith("IllegalStateException"));
        Assert.assertEquals(ComponentAssessment.ERROR, byId.get("null_desc").assessment());
        Assert.assertEquals(ComponentAssessment.ERROR, byId.get("fact_boom").assessment());
        Assert.assertEquals("fact-boom-note", byId.get("fact_boom").scopeNote());
        Assert.assertEquals(ComponentAssessment.COMPLETE, byId.get("zero_no_note").assessment());
        Assert.assertEquals(CheckerRunner.ZERO_TRIGGER_SCOPE_SUMMARY, byId.get("zero_no_note").scopeNote());
        Assert.assertEquals(ComponentAssessment.COMPLETE, byId.get("seed_sorter").assessment());
    }

    @Test
    public void testRunCheckersWithoutPrepPostMaterializationGatingAndNullArguments() throws Exception {
        ProgramBuilder pb = createWin64Program("runner_gating_variants");
        createExecutableMemory(pb, "0x140001000", 0x1000);
        pb.setBytes("0x140001000", "90 c3");
        pb.disassemble("0x140001000", 2);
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
                win64, configFor(ProfileManifest.PROFILE_PE64, List.of("a")), true, TaskMonitor.DUMMY);
        session.markAnalyzingStarted();

        Context ctx = Context.getEntryContext(fnMain);
        ctx.initContext(new AbsEnv(), false);
        FrozenNativeFacts facts = freezeFacts(program, session, fnMain, fnMain, ctx);

        CheckerDescriptor capS02Desc = new CheckerDescriptor(
                "cap_s02_missing", "1.0", "missing", CheckerDescriptor.ALL_PROFILES,
                EnumSet.of(CapabilityId.S02), false, null);
        CheckerDescriptor capS03Desc = new CheckerDescriptor(
                "cap_s03_unqual", "1.0", "unqual", CheckerDescriptor.ALL_PROFILES,
                EnumSet.of(CapabilityId.S03), false, null);
        CheckerDescriptor capS04Desc = new CheckerDescriptor(
                "cap_s04_err", "1.0", "err", CheckerDescriptor.ALL_PROFILES,
                EnumSet.of(CapabilityId.S04), false, null);
        CheckerDescriptor capS05Desc = new CheckerDescriptor(
                "cap_s05_incomp", "1.0", "incomp", CheckerDescriptor.ALL_PROFILES,
                EnumSet.of(CapabilityId.S05), false, "s05-note");
        CheckerDescriptor elf64OnlyDesc = new CheckerDescriptor(
                "elf64_direct", "1.0", "linux", CheckerDescriptor.LINUX_ELF64_ONLY,
                Set.of(), false, null);

        Map<String, Supplier<CheckerBase>> registry = new LinkedHashMap<>();
        registry.put("null_sup", () -> null);
        registry.put("throw_sup", () -> {
            throw new IllegalStateException("init boom");
        });
        registry.put("elf64_direct", () -> new CheckerBase("E", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return elf64OnlyDesc;
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("cap_s02_missing", () -> new CheckerBase("M", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return capS02Desc;
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("cap_s03_unqual", () -> new CheckerBase("U", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return capS03Desc;
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("cap_s04_err", () -> new CheckerBase("ER", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return capS04Desc;
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("cap_s05_incomp", () -> new CheckerBase("IN", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return capS05Desc;
            }

            @Override
            public boolean check() {
                return false;
            }
        });

        CheckerRunner runner = new CheckerRunner(registry);
        List<String> emptyList = List.of();
        List<AnalysisReport.CapabilityStatus> emptyCapList = List.of();
        Assert.assertThrows(NullPointerException.class,
                () -> runner.runCheckers(null, facts, null, null, emptyList));
        Assert.assertThrows(NullPointerException.class,
                () -> runner.runCheckers(null, facts, emptyCapList, null, null, null, emptyList, null));

        // 5-arg overload with null sliceService and null slicePrep
        List<CheckerExecutionResult> nullServiceRes = runner.runCheckers(
                session, facts, null, null, List.of("unreg_direct", "null_sup", "throw_sup", "elf64_direct"));
        Map<String, CheckerExecutionResult> nullMap = new HashMap<>();
        for (CheckerExecutionResult r : nullServiceRes) {
            nullMap.put(r.checkerId(), r);
        }
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, nullMap.get("unreg_direct").assessment());
        Assert.assertEquals(ComponentAssessment.ERROR, nullMap.get("null_sup").assessment());
        Assert.assertEquals(ComponentAssessment.ERROR, nullMap.get("throw_sup").assessment());
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, nullMap.get("elf64_direct").assessment());

        // 5-arg overload with SliceService returning null for slice(req)
        NativeOpId op = new NativeOpId("ram", "0x140001000", 0);
        ScopeId fnScope = ScopeId.function(ResolvedCallSiteIndex.toFunctionId(fnMain));
        SliceRequest req = new SliceRequest(
                "req-null-slice", "cap_s05_incomp", op, fnScope,
                SliceDirection.BACKWARD, SliceRelations.DATA, null);
        CheckerRunner prepRunner = new CheckerRunner(Map.of("cap_s05_incomp", () -> new CheckerBase("IN", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return new CheckerDescriptor(
                        "cap_s05_incomp", "1.0", "incomp", CheckerDescriptor.ALL_PROFILES,
                        EnumSet.of(CapabilityId.S05), true, null);
            }

            @Override
            public List<SliceRequest> collectSliceRequests(CheckerContext c) {
                return List.of(req);
            }

            @Override
            public boolean check() {
                return false;
            }
        }));
        CheckerRunner.SliceCollectionResult prepWithReq = prepRunner.collectSliceRequests(
                session, facts, List.of("cap_s05_incomp"), EnumSet.allOf(CapabilityId.class));
        SliceService nullReturningSliceService = new SliceService() {
            @Override
            public AnalysisReport.SliceResultEntry slice(SliceRequest r) {
                return null;
            }

            @Override
            public Optional<DependencyGraph> dependencyGraph(ScopeId scopeId) {
                return Optional.empty();
            }

            @Override
            public List<AnalysisReport.CapabilityStatus> capabilityStatuses() {
                return completeCaps(CapabilityId.S05);
            }

            @Override
            public AnalysisReport.DependenciesSection dependenciesSection() {
                return new AnalysisReport.DependenciesSection(OverallAssessment.COMPLETE, capabilityStatuses());
            }
        };
        List<CheckerExecutionResult> nullSliceRes = prepRunner.runCheckers(
                session, facts, nullReturningSliceService, prepWithReq, List.of("cap_s05_incomp"));
        Assert.assertEquals(ComponentAssessment.COMPLETE, nullSliceRes.get(0).assessment());

        // 8-arg overload testing S02 missing, S03 unqualified, S04 ERROR, S05 INCOMPLETE
        AnalysisReport.Diagnostic capDiag = session.getDiagnosticCollector().emit(
                DiagnosticCode.DEPENDENCY_BUDGET_EXCEEDED, DiagnosticSeverity.WARNING, "S05 partial");
        List<AnalysisReport.CapabilityStatus> mixedCaps = List.of(
                // S02 intentionally omitted -> status == null -> pre-materialization misses qualified S02 too,
                // while S03 qualified=false fails pre-materialization and S04/S05 qualified=true hit post-gating
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S03, false, true, "unqual", ComponentAssessment.NOT_EVALUATED, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S04, true, true, "err", ComponentAssessment.ERROR, List.of()),
                new AnalysisReport.CapabilityStatus(
                        CapabilityId.S05, true, true, "incomp", ComponentAssessment.INCOMPLETE,
                        List.of(capDiag.diagnosticId(), "DIAG-NONEXISTENT")));

        List<CheckerExecutionResult> gatedRes = runner.runCheckers(
                session,
                facts,
                mixedCaps,
                null,
                null,
                null,
                List.of("cap_s02_missing", "cap_s03_unqual", "cap_s04_err", "cap_s05_incomp"),
                null);
        Map<String, CheckerExecutionResult> gatedMap = new HashMap<>();
        for (CheckerExecutionResult r : gatedRes) {
            gatedMap.put(r.checkerId(), r);
        }
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, gatedMap.get("cap_s02_missing").assessment());
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, gatedMap.get("cap_s03_unqual").assessment());
        Assert.assertEquals(ComponentAssessment.NOT_EVALUATED, gatedMap.get("cap_s04_err").assessment());
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, gatedMap.get("cap_s05_incomp").assessment());
        Assert.assertTrue(gatedMap.get("cap_s05_incomp").diagnosticIds().contains(capDiag.diagnosticId()));
        Assert.assertEquals("s05-note", gatedMap.get("cap_s05_incomp").scopeNote());

        // Also test post-materialization status == null directly via S02 missing from mixedCaps when
        // S02 was NOT required? No: if capById has S03 with qualified=true in pre-check? Actually
        // checkPostMaterializationGating status == null is guarded by qualifiedCapsFrom(capById), so S02
        // missing in capById triggers pre-materialization first. That's covered!
    }

    @Test
    public void testStreamingOpFactsRawResultMergingScopeNotePrecedenceAndObligations() throws Exception {
        // Test streamReplayAllContexts edge cases directly
        CheckerRunner.streamReplayAllContexts(null, fact -> { });

        ProgramBuilder pb = createSysV64Program("runner_finalize_edges");
        createExecutableMemory(pb, "0x401000", 0x1000);
        pb.setBytes("0x401000", "90 c3");
        pb.disassemble("0x401000", 2);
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
                elf64, configFor(ProfileManifest.PROFILE_ELF64, List.of("a")), true, TaskMonitor.DUMMY);
        session.markAnalyzingStarted();

        Context emptyCtx = Context.getEntryContext(fnMain);
        FrozenNativeFacts factsWithEmptyEnv = freezeFacts(program, session, fnMain, fnMain, emptyCtx);
        // Empty absEnvIn in context is skipped cleanly during streamReplayAllContexts
        CheckerRunner.streamReplayAllContexts(factsWithEmptyEnv, fact -> { });

        // Degrade DOMAIN obligation in fnMain's context scope
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(emptyCtx);
        ScopeId ctxScope = ScopeId.context(ctxId);
        NativeOpId opId = new NativeOpId("ram", "0x401000", 0);
        AnalysisReport.Diagnostic domainDiag = session.getDiagnosticCollector().emit(
                DiagnosticCode.UNINITIALIZED_READ, DiagnosticSeverity.WARNING, "uninit read", ctxScope, opId);

        CheckerDescriptor streamOkDesc = new CheckerDescriptor(
                "stream_ok", "1.0", "ok", CheckerDescriptor.ALL_PROFILES,
                Set.of(), EnumSet.of(NativeObligationId.SCOPE), false, "stream-ok-note");
        CheckerDescriptor streamBoomDesc = new CheckerDescriptor(
                "stream_boom_null_msg", "1.0", "boom", CheckerDescriptor.ALL_PROFILES,
                Set.of(), Set.of(), false, null);
        CheckerDescriptor rawNullDesc = new CheckerDescriptor(
                "raw_null", "1.0", "null raw", CheckerDescriptor.ALL_PROFILES,
                Set.of(), Set.of(), false, "raw-null-note");
        CheckerDescriptor rawMergeDesc = new CheckerDescriptor(
                "raw_merge", "1.0", "merge", CheckerDescriptor.ALL_PROFILES,
                Set.of(), Set.of(), false, "desc-note-overridden");
        CheckerDescriptor missingSliceDesc = new CheckerDescriptor(
                "missing_slice", "1.0", "missing slice", CheckerDescriptor.ALL_PROFILES,
                Set.of(), Set.of(), false, null);
        CheckerDescriptor incompleteSliceOnlyDesc = new CheckerDescriptor(
                "incomplete_slice_only", "1.0", "incomp slice", CheckerDescriptor.ALL_PROFILES,
                Set.of(), Set.of(), false, null);
        CheckerDescriptor runWideUnmetDesc = new CheckerDescriptor(
                "run_wide_unmet", "1.0", "run wide", CheckerDescriptor.ALL_PROFILES,
                Set.of(), EnumSet.of(NativeObligationId.DOMAIN), false, null);
        CheckerDescriptor evalBoomNullMsgDesc = new CheckerDescriptor(
                "eval_boom_null_msg", "1.0", "eval boom", CheckerDescriptor.ALL_PROFILES,
                Set.of(), Set.of(), false, null);

        AnalysisReport.Diagnostic knownObsDiag = session.getDiagnosticCollector().emit(
                DiagnosticCode.CHECKER_PREREQUISITE_UNMET, DiagnosticSeverity.INFO, "obs ref");
        SliceRequest incompSliceReq = new SliceRequest(
                "incomp-slice-id", "incomplete_slice_only", opId, ctxScope,
                SliceDirection.BACKWARD, SliceRelations.DATA, null);
        AnalysisReport.SliceResultEntry incompSliceEntry = new AnalysisReport.SliceResultEntry(
                "incomp-slice-id", opId, SliceDirection.BACKWARD, SliceRelations.DATA,
                ctxScope, ComponentAssessment.INCOMPLETE, List.of(opId), List.of(),
                List.of(knownObsDiag.diagnosticId(), "DIAG-NONEXISTENT-SLICE"));

        Map<String, Supplier<CheckerBase>> registry = new LinkedHashMap<>();
        registry.put("stream_ok", () -> new CheckerBase("SO", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return streamOkDesc;
            }

            @Override
            public boolean usesOpFactStream() {
                return true;
            }

            @Override
            public void onOpFact(FinalizedOpFact fact, CheckerContext c) {
                c.emitObservation(c.buildObservation(
                        EvidenceKind.OBSERVATION, null, "STREAM", opId, null, "STREAM_K", "streamed", List.of()));
            }

            @Override
            public CheckerExecutionResult evaluate(CheckerContext c) {
                Assert.assertTrue(c.opFactsStreamed());
                return c.toResult(streamOkDesc);
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("stream_boom_null_msg", () -> new CheckerBase("SB", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return streamBoomDesc;
            }

            @Override
            public boolean usesOpFactStream() {
                return true;
            }

            @Override
            public void onOpFact(FinalizedOpFact fact, CheckerContext c) {
                throw new RuntimeException((String) null);
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("raw_null", () -> new CheckerBase("RN", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return rawNullDesc;
            }

            @Override
            public CheckerExecutionResult evaluate(CheckerContext c) {
                return null;
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("raw_merge", () -> new CheckerBase("RM", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return rawMergeDesc;
            }

            @Override
            public CheckerExecutionResult evaluate(CheckerContext c) {
                AnalysisReport.Observation sharedObs = c.buildObservation(
                        EvidenceKind.OBSERVATION, null, "RM", opId, null, "SHARED", "shared", List.of());
                AnalysisReport.Observation extraObs = c.buildObservation(
                        EvidenceKind.OBSERVATION, null, "RM", opId, null, "EXTRA", "extra", List.of());
                AnalysisReport.Diagnostic sharedDiag = c.emitDiagnostic(
                        DiagnosticCode.CHECKER_PREREQUISITE_UNMET, DiagnosticSeverity.INFO,
                        "shared diag", ScopeId.function(ctxId.functionId()), opId);
                AnalysisReport.Diagnostic extraDiag = new AnalysisReport.Diagnostic(
                        "DIAG-EXTRA-999", DiagnosticCode.CHECKER_PREREQUISITE_UNMET, DiagnosticSeverity.INFO,
                        "extra diag", ScopeId.function(ctxId.functionId()), opId);
                c.emitObservation(sharedObs);
                return new CheckerExecutionResult(
                        rawMergeDesc,
                        ComponentAssessment.COMPLETE,
                        List.of(sharedObs, extraObs),
                        List.of(sharedDiag, extraDiag),
                        "raw-result-note",
                        1L);
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("missing_slice", () -> new CheckerBase("MS", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return missingSliceDesc;
            }

            @Override
            public CheckerExecutionResult evaluate(CheckerContext c) {
                c.frozenSliceResult(new SliceRequest(
                        "missing-id", "missing_slice", opId, ctxScope,
                        SliceDirection.BACKWARD, SliceRelations.DATA, null));
                c.emitObservation(c.buildObservation(
                        EvidenceKind.INDETERMINATE, null, "MS", opId, ctxId, "MISS",
                        "indet", List.of(knownObsDiag.diagnosticId(), "DIAG-MISSING-OBS")));
                return c.toResult(missingSliceDesc);
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("incomplete_slice_only", () -> new CheckerBase("IS", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return incompleteSliceOnlyDesc;
            }

            @Override
            public CheckerExecutionResult evaluate(CheckerContext c) {
                Assert.assertTrue(c.frozenSliceResult(incompSliceReq).isPresent());
                return c.toResult(incompleteSliceOnlyDesc);
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("run_wide_unmet", () -> new CheckerBase("RW", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return runWideUnmetDesc;
            }

            @Override
            public CheckerExecutionResult evaluate(CheckerContext c) {
                c.recordAccessedScope(ScopeId.run());
                return c.toResult(runWideUnmetDesc);
            }

            @Override
            public boolean check() {
                return false;
            }
        });
        registry.put("eval_boom_null_msg", () -> new CheckerBase("EB", "1.0") {
            @Override
            public CheckerDescriptor descriptor() {
                return evalBoomNullMsgDesc;
            }

            @Override
            public CheckerExecutionResult evaluate(CheckerContext c) {
                throw new IllegalArgumentException((String) null);
            }

            @Override
            public boolean check() {
                return false;
            }
        });

        CheckerRunner runner = new CheckerRunner(registry);
        List<String> selected = List.of(
                "stream_ok",
                "stream_boom_null_msg",
                "raw_null",
                "raw_merge",
                "missing_slice",
                "incomplete_slice_only",
                "run_wide_unmet",
                "eval_boom_null_msg");

        FinalizedOpFact dummyFact = FinalizedOpFact.builder(FactKind.PCODE_OP).opId(opId).build();
        List<CheckerExecutionResult> results = runner.runCheckers(
                session,
                factsWithEmptyEnv,
                completeCaps(),
                ignored -> Optional.empty(),
                Map.of(incompSliceReq, incompSliceEntry),
                CheckerRunner.SliceCollectionResult.empty(),
                selected,
                observer -> observer.onOpFact(dummyFact));

        Map<String, CheckerExecutionResult> byId = new HashMap<>();
        for (CheckerExecutionResult r : results) {
            byId.put(r.checkerId(), r);
        }

        Assert.assertEquals(ComponentAssessment.COMPLETE, byId.get("stream_ok").assessment());
        Assert.assertEquals(1, byId.get("stream_ok").observations().size());
        Assert.assertEquals(ComponentAssessment.ERROR, byId.get("stream_boom_null_msg").assessment());
        Assert.assertTrue(byId.get("stream_boom_null_msg").diagnostics().get(0).message()
                .endsWith("RuntimeException"));

        Assert.assertEquals(ComponentAssessment.COMPLETE, byId.get("raw_null").assessment());
        Assert.assertEquals("raw-null-note", byId.get("raw_null").scopeNote());

        CheckerExecutionResult merged = byId.get("raw_merge");
        Assert.assertEquals(ComponentAssessment.COMPLETE, merged.assessment());
        Assert.assertEquals(2, merged.observations().size());
        Assert.assertEquals(2, merged.diagnostics().size());
        Assert.assertEquals("raw-result-note", merged.scopeNote());

        CheckerExecutionResult miss = byId.get("missing_slice");
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, miss.assessment());
        Assert.assertTrue(miss.diagnosticIds().contains(knownObsDiag.diagnosticId()));

        CheckerExecutionResult incompSlice = byId.get("incomplete_slice_only");
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, incompSlice.assessment());
        Assert.assertTrue(incompSlice.diagnosticIds().contains(knownObsDiag.diagnosticId()));

        CheckerExecutionResult runWide = byId.get("run_wide_unmet");
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, runWide.assessment());
        Assert.assertTrue(runWide.diagnosticIds().contains(domainDiag.diagnosticId()));

        CheckerExecutionResult evalBoom = byId.get("eval_boom_null_msg");
        Assert.assertEquals(ComponentAssessment.ERROR, evalBoom.assessment());
        Assert.assertTrue(evalBoom.diagnostics().get(0).message().endsWith("IllegalArgumentException"));
    }
}
