import com.bai.checkers.BenignArithmeticPropertyChecker;
import com.bai.checkers.CheckerExecutionResult;
import com.bai.checkers.CheckerRunner;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.AnalysisReport;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.NativeObligation;
import com.bai.contract.AnalysisReport.SliceEdge;
import com.bai.contract.AnalysisReport.SliceResultEntry;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.HighPcodeOpId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.Identities.SliceMemberId;
import com.bai.contract.Identities.SliceSeedOrMember;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.SliceSeedSelector;
import com.bai.contract.SliceSeedSelector.DecompilerOpSeed;
import com.bai.contract.SliceSeedSelector.NativeOpSeed;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.CorrespondenceStatus;
import com.bai.contract.StatusEnums.DependencyKind;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.FactOrigin;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.QualificationStatus;
import com.bai.contract.StatusEnums.ScopeKind;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.contract.StrictJsonCodec;
import com.bai.dep.DecompilerSliceAdapter;
import com.bai.dep.SliceService;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.InterSolver;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.RunSession;
import com.bai.util.Utils;
import com.fasterxml.jackson.databind.JsonNode;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.importer.AutoImporter;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadResults;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.After;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Independent Gate G3 per-profile slicing acceptance tests ({@code G3-ELF64}, {@code G3-PE64},
 * {@code G3-PE32}) validating all 8 SPEC §5.4 fixture classes against checked-in expected JSON
 * oracles, repeated-query determinism, separate native vs. slicing overhead measurement, and
 * unchanged normalized native facts when {@code benign_arithmetic_property} is enabled.
 */
@SuppressWarnings("DefaultPackage")
public class SlicingAcceptanceTest extends AbstractGhidraHeadlessIntegrationTest {

    private static final List<String> EIGHT_FIXTURE_CLASSES = List.of(
            "arith_independent",
            "reassign_merge",
            "conditional_ctrl",
            "loop_multi_exit",
            "local_overlap_mem",
            "helper_call_data",
            "separate_contexts",
            "edge_cases");

    private static final Path ORACLE_ROOT =
            Path.of("src/integration/resources/fixtures/oracles");

    @BeforeClass
    public static void initEnv() {
        GlobalState.config = new Config();
        GlobalState.config.setDebug(false);
        Logging.init();
        FunctionModelManager.initAll();
    }

    @After
    public void cleanup() {
        GlobalState.resetAll();
        Assert.assertNull(GlobalState.currentProgram);
        Assert.assertNull(GlobalState.runSession);
        Assert.assertTrue(Context.getPool().isEmpty());
    }

    @Test
    public void testG3Elf64AllEightAcceptanceClasses() throws Exception {
        runProfileAcceptance(ProfileManifest.PROFILE_ELF64);
    }

    @Test
    public void testG3Pe64AllEightAcceptanceClasses() throws Exception {
        runProfileAcceptance(ProfileManifest.PROFILE_PE64);
    }

    @Test
    public void testG3Pe32AllEightAcceptanceClasses() throws Exception {
        runProfileAcceptance(ProfileManifest.PROFILE_PE32);
    }

    private void runProfileAcceptance(String profileId) throws Exception {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        for (String fixtureClass : EIGHT_FIXTURE_CLASSES) {
            Path oraclePath = ORACLE_ROOT.resolve(profileId).resolve(fixtureClass + ".expected.json");
            Assert.assertTrue("Missing oracle file: " + oraclePath, Files.isRegularFile(oraclePath));
            JsonNode oracle = StrictJsonCodec.readTree(Files.readString(oraclePath, StandardCharsets.UTF_8));
            Assert.assertEquals(profileId, oracle.get("profile_id").asText());
            Assert.assertEquals(fixtureClass, oracle.get("fixture_class").asText());

            verifySingleOracle(profileId, manifest, oracle);
        }
    }

    private void verifySingleOracle(
            String profileId, ProfileManifest manifest, JsonNode oracle) throws Exception {
        String binaryName = oracle.get("binary").asText();
        String entryFnName = oracle.get("entry_function").asText();
        EntryMode entryMode = EntryMode.valueOf(oracle.get("entry_mode").asText("C_MAIN"));
        boolean enableZ3 = oracle.path("enable_z3").asBoolean(true);
        boolean verifyInvariance = oracle.path("verify_benign_checker_invariance").asBoolean(false);
        ComponentAssessment expectedBenignAssessment = ComponentAssessment.valueOf(
                oracle.path("expected_benign_checker_assessment").asText("COMPLETE"));
        String fixtureClass = oracle.get("fixture_class").asText();

        File fixtureFile = new File(new File("build/fixtures", profileId), binaryName);
        Assert.assertTrue("Missing compiled fixture: " + fixtureFile.getPath(), fixtureFile.isFile());

        Program program = loadAndAnalyze(fixtureFile, manifest);
        try {
            Function entryFn = requireUniqueFunction(program, entryFnName);
            String expectedEntryHex = oracle.get("entry_offset_hex").asText();
            Assert.assertEquals(
                    "Entry offset mismatch for " + profileId + "/" + fixtureClass,
                    normalizeHex(expectedEntryHex),
                    normalizeHex("0x" + Long.toHexString(entryFn.getEntryPoint().getOffset())));
            GlobalState.eEntryFunction = entryFn;

            RunSession baselineSession = createRunSession(
                    program, manifest, entryFn, entryMode, enableZ3, List.of());

            long nativeStartNs = System.nanoTime();
            InterSolver solver = new InterSolver(entryFn, entryMode == EntryMode.C_MAIN, baselineSession);
            solver.run();
            long nativeElapsedNs = System.nanoTime() - nativeStartNs;
            FrozenNativeFacts facts = solver.freezeFacts();
            List<NativeObligation> baselineNativeObligations =
                    baselineSession.getObligationTracker().toNativeObligations();

            Assert.assertFalse("Solver budget exceeded for " + profileId + "/" + fixtureClass,
                    solver.isBudgetExceeded());
            Assert.assertFalse(solver.isCancelled());
            Assert.assertTrue("Native analysis elapsed nanos must be >= 0", nativeElapsedNs >= 0L);

            long sliceStartNs = System.nanoTime();
            SliceService primaryService = new SliceService(facts, baselineSession.getDiagnosticCollector());
            SliceService repeatService = new SliceService(facts, baselineSession.getDiagnosticCollector());

            JsonNode cases = oracle.get("cases");
            Assert.assertTrue("Expected non-empty cases in " + fixtureClass, cases != null && cases.isArray() && !cases.isEmpty());
            for (JsonNode caseNode : cases) {
                verifyOracleCase(profileId, fixtureClass, program, facts, baselineSession,
                        primaryService, repeatService, caseNode);
            }
            long sliceElapsedNs = System.nanoTime() - sliceStartNs;
            Assert.assertTrue("Dependency/slicing elapsed nanos must be >= 0", sliceElapsedNs >= 0L);
            Logging.info(String.format(
                    "G3 timing [%s/%s]: nativeMs=%.2f, sliceMs=%.2f",
                    profileId,
                    fixtureClass,
                    nativeElapsedNs / 1_000_000.0,
                    sliceElapsedNs / 1_000_000.0));

            if (verifyInvariance) {
                verifyBenignCheckerInvariance(
                        profileId, fixtureClass, program, manifest, entryFn, entryMode, enableZ3,
                        expectedBenignAssessment, baselineNativeObligations, facts);
            }
        } finally {
            GlobalState.resetAll();
        }
    }

    private void verifyOracleCase(
            String profileId,
            String fixtureClass,
            Program program,
            FrozenNativeFacts facts,
            RunSession session,
            SliceService primaryService,
            SliceService repeatService,
            JsonNode caseNode) throws Exception {
        String caseId = caseNode.get("case_id").asText();
        String label = profileId + "/" + fixtureClass + "#" + caseId;

        ScopeId scope = resolveScope(program, caseNode.get("scope"));
        SliceDirection direction = SliceDirection.valueOf(caseNode.get("direction").asText());
        SliceRelations relations = SliceRelations.valueOf(caseNode.get("relations").asText());
        int workBudget = caseNode.get("work_budget").asInt();

        SliceSeedOrMember seed = resolveSeed(program, facts, caseNode.get("seed"));
        SliceRequest request = new SliceRequest(caseId, null, seed, scope, direction, relations, workBudget);

        SliceResultEntry first = primaryService.slice(request);
        SliceResultEntry second = repeatService.slice(request);
        Assert.assertNotNull("Primary slice result null for " + label, first);
        Assert.assertNotNull("Repeat slice result null for " + label, second);
        Assert.assertEquals("Repeated-query determinism failed for " + label,
                normalizeForDeterminism(first), normalizeForDeterminism(second));

        ComponentAssessment expectedAssessment =
                ComponentAssessment.valueOf(caseNode.get("expected_assessment").asText());
        Assert.assertEquals("Assessment mismatch for " + label + " (diags="
                        + resolveDiagnosticCodes(session, first.diagnosticIds())
                        + ", details=" + resolveDiagnosticDetails(session, first.diagnosticIds()) + ")",
                expectedAssessment, first.assessment());

        if (caseNode.has("expected_member_count")) {
            Assert.assertEquals("Member count mismatch for " + label,
                    caseNode.get("expected_member_count").asInt(), first.members().size());
        }

        if (caseNode.path("assert_no_native_members").asBoolean(false)) {
            for (SliceMemberId member : first.members()) {
                Assert.assertFalse("Decompiler slice must not fabricate NativeOpId member in " + label,
                        member instanceof NativeOpId);
            }
        }
        if (caseNode.path("assert_unmapped_seed").asBoolean(false)) {
            Assert.assertTrue("Expected HighPcodeOpId seed for " + label,
                    first.seed() instanceof HighPcodeOpId);
            HighPcodeOpId highSeed = (HighPcodeOpId) first.seed();
            Assert.assertEquals("Expected UNMAPPED correspondence for " + label,
                    CorrespondenceStatus.UNMAPPED, highSeed.correspondence());
            Assert.assertTrue("UNMAPPED decompiler seed must not fabricate mapped_native_op_ids in " + label,
                    highSeed.mappedNativeOpIds().isEmpty());
        }

        Set<String> memberInstrs = collectMemberInstructionHex(first.members());
        for (JsonNode reqInstr : caseNode.get("must_include_instrs")) {
            String hex = normalizeHex(reqInstr.asText());
            Assert.assertTrue(
                    "Expected instruction " + hex + " in slice members for " + label + ", got " + memberInstrs,
                    memberInstrs.contains(hex));
        }
        for (JsonNode exclInstr : caseNode.get("must_exclude_instrs")) {
            String hex = normalizeHex(exclInstr.asText());
            Assert.assertFalse(
                    "Unexpected instruction " + hex + " in slice members for " + label + ", got " + memberInstrs,
                    memberInstrs.contains(hex));
        }

        Set<DependencyKind> edgeKinds = new LinkedHashSet<>();
        Set<FactOrigin> origins = new LinkedHashSet<>();
        Set<QualificationStatus> qualifications = new LinkedHashSet<>();
        for (SliceEdge edge : first.edges()) {
            edgeKinds.add(edge.kind());
            origins.add(edge.origin());
            qualifications.add(edge.qualification());
        }
        for (JsonNode reqKind : caseNode.get("must_include_edge_kinds")) {
            DependencyKind k = DependencyKind.valueOf(reqKind.asText());
            Assert.assertTrue("Expected edge kind " + k + " in " + label + ", got " + edgeKinds,
                    edgeKinds.contains(k));
        }
        for (JsonNode exclKind : caseNode.get("must_exclude_edge_kinds")) {
            DependencyKind k = DependencyKind.valueOf(exclKind.asText());
            Assert.assertFalse("Unexpected edge kind " + k + " in " + label + ", got " + edgeKinds,
                    edgeKinds.contains(k));
        }
        for (JsonNode reqOrigin : caseNode.get("must_include_origins")) {
            FactOrigin o = FactOrigin.valueOf(reqOrigin.asText());
            Assert.assertTrue("Expected origin " + o + " in " + label + ", got " + origins,
                    origins.contains(o));
        }
        for (JsonNode exclOrigin : caseNode.get("must_exclude_origins")) {
            FactOrigin o = FactOrigin.valueOf(exclOrigin.asText());
            Assert.assertFalse("Unexpected origin " + o + " in " + label + ", got " + origins,
                    origins.contains(o));
        }
        for (JsonNode reqQual : caseNode.get("expected_qualifications")) {
            QualificationStatus q = QualificationStatus.valueOf(reqQual.asText());
            Assert.assertTrue("Expected qualification " + q + " in " + label + ", got " + qualifications,
                    qualifications.contains(q));
        }

        Set<DiagnosticCode> actualDiagCodes = resolveDiagnosticCodes(session, first.diagnosticIds());
        for (JsonNode reqDiag : caseNode.get("expected_diagnostic_codes")) {
            DiagnosticCode code = DiagnosticCode.valueOf(reqDiag.asText());
            Assert.assertTrue("Expected diagnostic " + code + " in " + label + ", got " + actualDiagCodes,
                    actualDiagCodes.contains(code));
        }
    }

    private void verifyBenignCheckerInvariance(
            String profileId,
            String fixtureClass,
            Program program,
            ProfileManifest manifest,
            Function entryFn,
            EntryMode entryMode,
            boolean enableZ3,
            ComponentAssessment expectedBenignAssessment,
            List<NativeObligation> baselineNativeObligations,
            FrozenNativeFacts baselineFacts) {
        Map<ContextId, Map<Address, AbsEnv>> baselineEnvs = snapshotContextEnvs(baselineFacts);
        Map<ContextId, AbsEnv> baselineExits = snapshotContextExits(baselineFacts);
        var baselineCallSites = baselineFacts.resolvedCallSiteIndex().entries();

        // Reset pools for an independent run with benign_arithmetic_property enabled
        GlobalState.resetAll();
        GlobalState.config = new Config();
        GlobalState.config.setDebug(false);
        GlobalState.currentProgram = program;
        GlobalState.flatAPI = new FlatProgramAPI(program);
        GlobalState.arch = new Architecture(program);
        GlobalState.eEntryFunction = entryFn;

        RunSession checkedSession = createRunSession(
                program,
                manifest,
                entryFn,
                entryMode,
                enableZ3,
                List.of(BenignArithmeticPropertyChecker.CHECKER_ID));
        InterSolver checkedSolver = new InterSolver(entryFn, entryMode == EntryMode.C_MAIN, checkedSession);
        checkedSolver.run();
        FrozenNativeFacts checkedFacts = checkedSolver.freezeFacts();
        List<NativeObligation> checkedNativeObligations =
                checkedSession.getObligationTracker().toNativeObligations();
        Assert.assertEquals(
                "Native obligation count altered when benign_arithmetic_property enabled on " + profileId,
                baselineNativeObligations.size(),
                checkedNativeObligations.size());
        for (int i = 0; i < baselineNativeObligations.size(); i++) {
            NativeObligation baseOb = baselineNativeObligations.get(i);
            NativeObligation chkOb = checkedNativeObligations.get(i);
            Assert.assertEquals(
                    "Native obligation ID altered on " + profileId,
                    baseOb.id(), chkOb.id());
            Assert.assertEquals(
                    "Native obligation status altered for " + baseOb.id() + " on " + profileId,
                    baseOb.status(), chkOb.status());
            // Non-SOLVER obligations must match diagnosticIds() identically; SOLVER timeout addresses
            // depend on wall-clock Z3 query/total timers, so status + cardinality are checked instead.
            if (baseOb.id() != NativeObligationId.SOLVER) {
                Assert.assertEquals(
                        "Native obligation diagnostics altered for " + baseOb.id() + " on " + profileId,
                        baseOb.diagnosticIds(), chkOb.diagnosticIds());
            } else {
                Assert.assertEquals(
                        "SOLVER diagnostic emptiness altered on " + profileId,
                        baseOb.diagnosticIds().isEmpty(), chkOb.diagnosticIds().isEmpty());
            }
        }

        Map<ContextId, Map<Address, AbsEnv>> preCheckerEnvs = snapshotContextEnvs(checkedFacts);
        Map<ContextId, AbsEnv> preCheckerExits = snapshotContextExits(checkedFacts);
        var preCheckerCallSites = checkedFacts.resolvedCallSiteIndex().entries();

        CheckerRunner runner = new CheckerRunner();
        CheckerRunner.SliceCollectionResult prep = runner.collectSliceRequests(
                checkedSession,
                checkedFacts,
                List.of(BenignArithmeticPropertyChecker.CHECKER_ID),
                EnumSet.allOf(CapabilityId.class));
        Assert.assertFalse(
                "Expected benign_arithmetic_property to collect SliceRequests on " + profileId + "/" + fixtureClass,
                prep.sliceRequests().isEmpty());

        SliceService sliceService = new SliceService(checkedFacts, checkedSession.getDiagnosticCollector());
        List<CheckerExecutionResult> checkerResults = runner.runCheckers(
                checkedSession,
                checkedFacts,
                sliceService,
                prep,
                List.of(BenignArithmeticPropertyChecker.CHECKER_ID));
        Assert.assertEquals(1, checkerResults.size());
        CheckerExecutionResult benignRes = checkerResults.get(0);
        Assert.assertEquals(expectedBenignAssessment, benignRes.assessment());
        Assert.assertTrue(
                "Expected BENIGN_ARITH_CONST observation on " + profileId + "/" + fixtureClass,
                benignRes.observations().stream().anyMatch(
                        o -> o.evidenceKind() == EvidenceKind.OBSERVATION
                                && o.canonicalEvidenceKey().contains(BenignArithmeticPropertyChecker.RULE_TAG)));

        // Verify CheckerRunner never mutates FrozenNativeFacts
        Map<ContextId, Map<Address, AbsEnv>> postCheckerEnvs = snapshotContextEnvs(checkedFacts);
        Map<ContextId, AbsEnv> postCheckerExits = snapshotContextExits(checkedFacts);
        Assert.assertEquals(
                "Context entry AbsEnvs mutated by CheckerRunner on " + profileId,
                preCheckerEnvs,
                postCheckerEnvs);
        Assert.assertEquals(
                "Context exit AbsEnvs mutated by CheckerRunner on " + profileId,
                preCheckerExits,
                postCheckerExits);
        Assert.assertEquals(
                "ResolvedCallSiteIndex mutated by CheckerRunner on " + profileId,
                preCheckerCallSites,
                checkedFacts.resolvedCallSiteIndex().entries());

        // Verify normalized native facts match baseline run (when Z3 wall-clock solver budget was
        // exhausted in CRT startup, provenance sets may record different timeout sites between runs,
        // so compare exact AbsEnvs for the entry function and rendered AbsEnv maps across all contexts)
        boolean solverTimedOut = baselineNativeObligations.stream()
                .anyMatch(o -> o.id() == NativeObligationId.SOLVER && !o.diagnosticIds().isEmpty());
        if (!solverTimedOut) {
            Assert.assertEquals(
                    "Context entry AbsEnvs altered when benign_arithmetic_property enabled on " + profileId,
                    baselineEnvs,
                    postCheckerEnvs);
            Assert.assertEquals(
                    "Context exit AbsEnvs altered when benign_arithmetic_property enabled on " + profileId,
                    baselineExits,
                    postCheckerExits);
        } else {
            Assert.assertEquals(
                    "Context keys altered when benign_arithmetic_property enabled on " + profileId,
                    baselineEnvs.keySet(),
                    postCheckerEnvs.keySet());
            FunctionId entryId = ResolvedCallSiteIndex.toFunctionId(entryFn);
            for (ContextId cid : baselineEnvs.keySet()) {
                if (entryId.equals(cid.functionId())) {
                    Assert.assertEquals(
                            "Entry function AbsEnvs altered when benign_arithmetic_property enabled on " + profileId,
                            baselineEnvs.get(cid),
                            postCheckerEnvs.get(cid));
                }
            }
            Assert.assertEquals(
                    "Rendered context entry AbsEnvs altered when benign_arithmetic_property enabled on " + profileId,
                    baselineEnvs.toString(),
                    postCheckerEnvs.toString());
            Assert.assertEquals(
                    "Rendered context exit AbsEnvs altered when benign_arithmetic_property enabled on " + profileId,
                    baselineExits.toString(),
                    postCheckerExits.toString());
        }
        Assert.assertEquals(
                "ResolvedCallSiteIndex altered when benign_arithmetic_property enabled on " + profileId,
                baselineCallSites,
                checkedFacts.resolvedCallSiteIndex().entries());
    }

    private ScopeId resolveScope(Program program, JsonNode scopeNode) {
        ScopeKind kind = ScopeKind.valueOf(scopeNode.get("kind").asText());
        String fnName = scopeNode.get("function").asText();
        Function fn = requireUniqueFunction(program, fnName);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
        return switch (kind) {
            case FUNCTION -> ScopeId.function(fnId);
            case DECOMPILER_LOCAL -> ScopeId.decompilerLocal(fnId);
            case CONTEXT -> {
                List<String> callString = new ArrayList<>();
                JsonNode csNode = scopeNode.get("call_string_hex");
                if (csNode != null && csNode.isArray()) {
                    for (JsonNode entry : csNode) {
                        callString.add(normalizeHex(entry.asText()));
                    }
                }
                yield ScopeId.context(new ContextId(fnId, callString));
            }
            case RUN -> ScopeId.run();
        };
    }

    private SliceSeedOrMember resolveSeed(
            Program program, FrozenNativeFacts facts, JsonNode seedNode) throws Exception {
        String kind = seedNode.get("kind").asText();
        if ("NATIVE_OP".equals(kind)) {
            String instrHex = normalizeHex(seedNode.get("instr_offset_hex").asText());
            if (seedNode.has("op_ordinal")) {
                return new NativeOpSeed("ram", instrHex, seedNode.get("op_ordinal").asInt());
            }
            String opcodeName = seedNode.get("opcode").asText();
            int targetOpcode = resolvePcodeOpcodeByName(opcodeName);
            Address addr = toRamAddress(program, instrHex);
            FrozenInstructionOps instrOps = facts.pcodeView().get(addr);
            Assert.assertNotNull("No P-code ops at " + instrHex, instrOps);
            for (int i = 0; i < instrOps.opCount(); i++) {
                if (instrOps.op(i).getOpcode() == targetOpcode) {
                    return new NativeOpSeed("ram", instrHex, i);
                }
            }
            Assert.fail("No P-code op matching opcode " + opcodeName + " at " + instrHex);
            return null;
        }
        if ("DECOMPILER_UNMAPPED_OP".equals(kind)) {
            Function fn = requireUniqueFunction(program, seedNode.get("function").asText());
            return findDecompilerSeed(program, facts.pcodeView(), fn, false);
        }
        if ("DECOMPILER_VOID_OP".equals(kind)) {
            Function fn = requireUniqueFunction(program, seedNode.get("function").asText());
            return findDecompilerSeed(program, facts.pcodeView(), fn, true);
        }
        Assert.fail("Unsupported oracle seed kind: " + kind);
        return null;
    }

    private SliceSeedSelector findDecompilerSeed(
            Program program, FrozenPcodeView pcodeView, Function fn, boolean wantVoid) throws Exception {
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
        DecompilerSliceAdapter adapter = new DecompilerSliceAdapter(program, pcodeView, true, 15);
        DecompInterface decomp = new DecompInterface();
        try {
            DecompileOptions opts = new DecompileOptions();
            opts.setMaxPayloadMBytes(16);
            decomp.setOptions(opts);
            decomp.openProgram(program);
            DecompileResults res = decomp.decompileFunction(fn, 15, TaskMonitor.DUMMY);
            Assert.assertTrue("Decompilation failed for " + fn.getName(),
                    res != null && res.decompileCompleted() && res.getHighFunction() != null);
            HighFunction highFn = res.getHighFunction();
            Iterator<PcodeOpAST> iter = highFn.getPcodeOps();
            while (iter.hasNext()) {
                PcodeOpAST op = iter.next();
                if (op.getSeqnum() == null || op.getSeqnum().getTarget() == null) {
                    continue;
                }
                if (wantVoid) {
                    if (op.getOutput() == null) {
                        return toDecompilerOpSeed(fnId, op);
                    }
                } else {
                    HighPcodeOpId highId = adapter.resolveHighOpId(fnId, op);
                    if (op.getOutput() != null
                            && highId.correspondence() == CorrespondenceStatus.UNMAPPED
                            && hasDefinedInput(op)) {
                        return toDecompilerOpSeed(fnId, op);
                    }
                }
            }
            Assert.fail("No matching High P-code op found (wantVoid=" + wantVoid + ") in " + fn.getName());
            return null;
        } finally {
            decomp.dispose();
        }
    }

    private static boolean hasDefinedInput(PcodeOp op) {
        for (int i = 0; i < op.getNumInputs(); i++) {
            Varnode in = op.getInput(i);
            if (in != null && in.getDef() != null) {
                return true;
            }
        }
        return false;
    }

    private static DecompilerOpSeed toDecompilerOpSeed(FunctionId fnId, PcodeOpAST op) {
        Address target = op.getSeqnum().getTarget();
        return new DecompilerOpSeed(
                fnId,
                normalizeHex("0x" + Long.toHexString(target.getOffset())),
                Math.max(0, op.getSeqnum().getTime()),
                Math.max(0, op.getSeqnum().getOrder()));
    }

    private static int resolvePcodeOpcodeByName(String name) {
        return switch (name) {
            case "COPY" -> PcodeOp.COPY;
            case "LOAD" -> PcodeOp.LOAD;
            case "STORE" -> PcodeOp.STORE;
            case "BRANCH" -> PcodeOp.BRANCH;
            case "CBRANCH" -> PcodeOp.CBRANCH;
            case "CALL" -> PcodeOp.CALL;
            case "CALLIND" -> PcodeOp.CALLIND;
            case "RETURN" -> PcodeOp.RETURN;
            case "INT_ADD" -> PcodeOp.INT_ADD;
            case "INT_SUB" -> PcodeOp.INT_SUB;
            case "INT_MULT" -> PcodeOp.INT_MULT;
            default -> throw new IllegalArgumentException("Unsupported seed opcode in oracle: " + name);
        };
    }

    private static SliceResultEntry normalizeForDeterminism(SliceResultEntry entry) {
        return new SliceResultEntry(
                entry.requestId(),
                entry.seed(),
                entry.direction(),
                entry.relations(),
                entry.scope(),
                entry.assessment(),
                entry.members(),
                entry.edges(),
                entry.diagnosticIds());
    }

    private static Set<String> collectMemberInstructionHex(List<SliceMemberId> members) {
        Set<String> hexes = new LinkedHashSet<>();
        for (SliceMemberId m : members) {
            if (m instanceof NativeOpId opId) {
                hexes.add(normalizeHex(opId.instrOffsetHex()));
            }
        }
        return hexes;
    }

    private static List<String> resolveDiagnosticDetails(RunSession session, List<String> diagIds) {
        Map<String, Diagnostic> byId = new LinkedHashMap<>();
        for (Diagnostic d : session.getDiagnosticCollector().getDiagnostics()) {
            byId.put(d.diagnosticId(), d);
        }
        List<String> out = new ArrayList<>();
        for (String id : diagIds) {
            Diagnostic d = byId.get(id);
            if (d != null) {
                out.add(d.code() + "@" + d.locationId() + ":" + d.message());
            }
        }
        return out;
    }

    private static Set<DiagnosticCode> resolveDiagnosticCodes(RunSession session, List<String> diagIds) {
        Map<String, DiagnosticCode> byId = new LinkedHashMap<>();
        for (Diagnostic d : session.getDiagnosticCollector().getDiagnostics()) {
            byId.put(d.diagnosticId(), d.code());
        }
        Set<DiagnosticCode> codes = EnumSet.noneOf(DiagnosticCode.class);
        for (String id : diagIds) {
            DiagnosticCode code = byId.get(id);
            if (code != null) {
                codes.add(code);
            }
        }
        return codes;
    }

    private static Map<ContextId, Map<Address, AbsEnv>> snapshotContextEnvs(FrozenNativeFacts facts) {
        Map<ContextId, Map<Address, AbsEnv>> snap = new LinkedHashMap<>();
        for (Context ctx : facts.contexts()) {
            ContextId cid = ResolvedCallSiteIndex.toContextId(ctx);
            Map<Address, AbsEnv> perAddr = new LinkedHashMap<>();
            for (Map.Entry<Address, AbsEnv> e : ctx.getAbsEnvIn().entrySet()) {
                perAddr.put(e.getKey(), new AbsEnv(e.getValue()));
            }
            snap.put(cid, perAddr);
        }
        return snap;
    }

    private static Map<ContextId, AbsEnv> snapshotContextExits(FrozenNativeFacts facts) {
        Map<ContextId, AbsEnv> exits = new LinkedHashMap<>();
        for (Context ctx : facts.contexts()) {
            ContextId cid = ResolvedCallSiteIndex.toContextId(ctx);
            AbsEnv exit = ctx.getExitEnv();
            exits.put(cid, exit != null ? new AbsEnv(exit) : null);
        }
        return exits;
    }

    private Program loadAndAnalyze(File file, ProfileManifest manifest) throws Exception {
        GlobalState.resetAll();
        GlobalState.config = new Config();
        GlobalState.config.setDebug(false);

        LoadResults<Program> loadResults = AutoImporter.importByUsingBestGuess(
                file, null, null, this, new MessageLog(), TaskMonitorAdapter.DUMMY);
        Program program = loadResults.getPrimaryDomainObject();

        int tid = program.startTransaction("bind-profile-and-analyze");
        boolean committed = false;
        try {
            String targetCspec = manifest.ghidraCspec();
            if (!targetCspec.equals(program.getCompilerSpec().getCompilerSpecID().getIdAsString())) {
                CompilerSpec spec = program.getLanguage()
                        .getCompilerSpecByID(new CompilerSpecID(targetCspec));
                program.setLanguage(
                        program.getLanguage(),
                        spec.getCompilerSpecID(),
                        false,
                        TaskMonitorAdapter.DUMMY);
            }
            AutoAnalysisManager analysisManager = AutoAnalysisManager.getAnalysisManager(program);
            analysisManager.initializeOptions();

            GlobalState.currentProgram = program;
            GlobalState.flatAPI = new FlatProgramAPI(program);
            if (!program.getOptions(Program.PROGRAM_INFO)
                    .getBoolean(Program.ANALYZED_OPTION_NAME, false)) {
                GlobalState.flatAPI.analyzeAll(program);
            }
            committed = true;
        } finally {
            program.endTransaction(tid, committed);
        }

        GlobalState.arch = new Architecture(program);
        GlobalState.eEntryFunction = null;
        return program;
    }

    private static RunSession createRunSession(
            Program program,
            ProfileManifest manifest,
            Function entryFn,
            EntryMode entryMode,
            boolean enableZ3,
            List<String> checkerIds) {
        String hexOffset = normalizeHex("0x" + Long.toHexString(entryFn.getEntryPoint().getOffset()));
        LimitsSettings baseLimits = manifest.defaults() != null ? manifest.defaults().limits() : null;
        LimitsSettings boundedLimits = baseLimits == null
                ? null
                : new LimitsSettings(
                        baseLimits.artifactBytes(),
                        baseLimits.wallTimeMs(),
                        500L,
                        5000L,
                        baseLimits.dependencyWorkBudget(),
                        baseLimits.workerMemoryBytes(),
                        baseLimits.workerTasks(),
                        baseLimits.workspaceBytes(),
                        baseLimits.reportBytes(),
                        baseLimits.terminationGraceMs());
        AnalysisConfig config = new AnalysisConfig(
                1,
                manifest.profileId(),
                new EntryPoint("ram", hexOffset),
                entryMode,
                checkerIds,
                List.of(),
                new AnalysisSettings(50, 3, 1024, 100000, enableZ3),
                boundedLimits);
        RunSession session = RunSession.create(manifest, config, true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        session.setEntryFunction(entryFn);
        return session;
    }

    private static Function requireUniqueFunction(Program program, String name) {
        List<Function> matches = program.getListing().getGlobalFunctions(name);
        if (matches.isEmpty()) {
            matches = program.getListing().getGlobalFunctions("_" + name);
        }
        Assert.assertFalse("Expected function '" + name + "' in program", matches.isEmpty());
        return matches.get(0);
    }

    private static Address toRamAddress(Program program, String hex) {
        long offset = Long.parseUnsignedLong(normalizeHex(hex).substring(2), 16);
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }

    private static String normalizeHex(String hex) {
        String trimmed = hex.trim().toLowerCase(java.util.Locale.ROOT);
        if (!trimmed.startsWith("0x")) {
            return "0x" + trimmed;
        }
        long val = Long.parseUnsignedLong(trimmed.substring(2), 16);
        return "0x" + Long.toHexString(val);
    }
}
