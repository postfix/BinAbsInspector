import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.env.Context;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.InterSolver;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.RunSession;
import com.bai.util.Utils;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.importer.AutoImporter;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadResults;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import java.io.File;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.junit.After;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Independent per-profile Gate G1 qualification tests exercising ELF64 SysV,
 * PE64 Win64, and PE32 Win32 fixtures with {@link RunSession}, {@link ProfileManifest},
 * {@link GhidraAbiAdapter}, {@link InterSolver}, and {@link FrozenNativeFacts}.
 */
public class MultiProfileQualificationTest extends AbstractGhidraHeadlessIntegrationTest {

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
    public void testQualifyElf64HelperCallData() throws Exception {
        String profileId = ProfileManifest.PROFILE_ELF64;
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        File fixture = requireFixture(profileId, "helper_call_data.elf");

        Program program = loadAndAnalyze(fixture, manifest);
        try {
            RunSession session = createRunSession(program, manifest);
            Function mainFn = requireUniqueFunction(program, "main");
            Function helperFn = requireUniqueFunction(program, "helper");

            InterSolver solver = new InterSolver(mainFn, true, session);
            solver.run();
            FrozenNativeFacts facts = solver.freezeFacts();

            Assert.assertFalse(solver.isBudgetExceeded());
            Assert.assertFalse(solver.isCancelled());
            Assert.assertEquals(mainFn, facts.entryFunction());
            Assert.assertNotNull(facts.entryContext());
            Assert.assertNotNull(facts.entryContext().getExitEnv());

            List<Context> mainCtxs = facts.contextsForFunction(mainFn);
            List<Context> helperCtxs = facts.contextsForFunction(helperFn);
            Assert.assertFalse("Expected converged main context", mainCtxs.isEmpty());
            Assert.assertFalse("Expected converged helper context", helperCtxs.isEmpty());
            for (Context helperCtx : helperCtxs) {
                Assert.assertNotNull("Expected helper exitEnv", helperCtx.getExitEnv());
                Assert.assertTrue(
                        "Expected explicit return edge back to main",
                        facts.callersOf(helperCtx).contains(facts.entryContext()));
            }

            boolean sawHelperCall = false;
            for (var targets : facts.resolvedCallSiteIndex().entries().values()) {
                for (ResolvedCallTarget target : targets) {
                    if (helperFn.equals(target.callee())) {
                        sawHelperCall = true;
                        Assert.assertNotNull(target.calleeContextId());
                        Assert.assertFalse(target.indirect());
                    }
                }
            }
            Assert.assertTrue("Expected resolved call site to helper", sawHelperCall);
            assertNoBlockingEngineErrors(session);
        } finally {
            GlobalState.resetAll();
        }
    }

    @Test
    public void testQualifyPe64Win32Models() throws Exception {
        verifyWin32Profile(ProfileManifest.PROFILE_PE64, 8);
    }

    @Test
    public void testQualifyPe32Win32Models() throws Exception {
        verifyWin32Profile(ProfileManifest.PROFILE_PE32, 4);
    }

    private void verifyWin32Profile(String profileId, int expectedPointerBytes) throws Exception {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        File fixture = requireFixture(profileId, "win32_models.exe");

        Program program = loadAndAnalyze(fixture, manifest);
        try {
            Assert.assertEquals(
                    "windows",
                    program.getCompilerSpec().getCompilerSpecID().getIdAsString());

            RunSession session = createRunSession(program, manifest);
            Assert.assertEquals(expectedPointerBytes, session.getAbiAdapter().getPointerBytes());

            Function mainFn = requireUniqueFunction(program, "main");
            Function stackProbeFn = requireUniqueFunction(program, "large_stack_probe");
            Function allocsFn = requireUniqueFunction(program, "exercise_win32_allocs");
            Function crtEnvFn = requireUniqueFunction(program, "exercise_win32_crt_and_env");

            InterSolver solver = new InterSolver(mainFn, true, session);
            solver.run();
            FrozenNativeFacts facts = solver.freezeFacts();

            Assert.assertFalse(solver.isBudgetExceeded());
            Assert.assertFalse(solver.isCancelled());
            Assert.assertNotNull(facts.entryContext());
            Assert.assertNotNull(facts.entryContext().getExitEnv());
            Assert.assertFalse(facts.contextsForFunction(stackProbeFn).isEmpty());
            Assert.assertFalse(facts.contextsForFunction(allocsFn).isEmpty());
            Assert.assertFalse(facts.contextsForFunction(crtEnvFn).isEmpty());

            Set<String> modeledExternalSymbols = new LinkedHashSet<>();
            boolean sawChkstk = false;
            boolean chkstkModeled = false;
            for (var targets : facts.resolvedCallSiteIndex().entries().values()) {
                for (ResolvedCallTarget target : targets) {
                    String sym = target.externalSymbol();
                    if (sym == null || sym.isBlank()) {
                        continue;
                    }
                    if (target.modeled()) {
                        modeledExternalSymbols.add(sym);
                    }
                    String lower = sym.toLowerCase();
                    if (lower.contains("chkstk")) {
                        sawChkstk = true;
                        chkstkModeled |= target.modeled();
                    }
                }
            }
            Assert.assertFalse(
                    "Expected modeled Win32/IAT calls in " + profileId,
                    modeledExternalSymbols.isEmpty());
            if (sawChkstk) {
                Assert.assertTrue("Expected chkstk call to resolve via ChkstkFunction", chkstkModeled);
            }
            assertNoBlockingEngineErrors(session);
        } finally {
            GlobalState.resetAll();
        }
    }

    private File requireFixture(String profileId, String fileName) {
        File fixture = new File(new File("build/fixtures", profileId), fileName);
        Assert.assertTrue("Missing compiled fixture: " + fixture.getPath(), fixture.isFile());
        return fixture;
    }

    private Program loadAndAnalyze(File file, ProfileManifest manifest) throws Exception {
        GlobalState.resetAll();
        GlobalState.config = new Config();
        GlobalState.config.setDebug(false);

        LoadResults<Program> loadResults = AutoImporter.importByUsingBestGuess(
                file, null, null, this, new MessageLog(), TaskMonitorAdapter.DUMMY);
        Program program = loadResults.getPrimaryDomainObject();

        final int tid = program.startTransaction("bind-profile-and-analyze");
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
        GlobalState.eEntryFunction = Utils.getEntryFunction();
        return program;
    }

    private static RunSession createRunSession(Program program, ProfileManifest manifest) {
        Function mainFn = requireUniqueFunction(program, "main");
        String hexOffset = "0x" + Long.toHexString(mainFn.getEntryPoint().getOffset());
        LimitsSettings baseLimits = manifest.defaults() != null ? manifest.defaults().limits() : null;
        LimitsSettings boundedLimits = baseLimits == null
                ? null
                : new LimitsSettings(
                        baseLimits.artifactBytes(),
                        baseLimits.wallTimeMs(),
                        250L,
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
                EntryMode.C_MAIN,
                List.of(),
                List.of(),
                new AnalysisSettings(50, 3, 1024, 100000, true),
                boundedLimits);
        RunSession session = RunSession.create(manifest, config, true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        session.setEntryFunction(mainFn);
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

    private static void assertNoBlockingEngineErrors(RunSession session) {
        for (var diag : session.getDiagnosticCollector().getDiagnostics()) {
            Assert.assertNotEquals(
                    "Unexpected budget exceedance: " + diag,
                    DiagnosticCode.CONVERGENCE_BUDGET_EXCEEDED,
                    diag.code());
            Assert.assertNotEquals(
                    "Unexpected execution abort: " + diag,
                    DiagnosticCode.EXECUTION_ABORTED,
                    diag.code());
            Assert.assertNotEquals(
                    "Unexpected unsupported pcode op: " + diag,
                    DiagnosticCode.UNSUPPORTED_PCODE_OP,
                    diag.code());
        }
    }
}
