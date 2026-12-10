import com.bai.checkers.CheckerManager;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.util.Utils;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.importer.AutoImporter;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadResults;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.TaskMonitorAdapter;
import com.bai.env.Context;
import com.bai.solver.InterSolver;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import org.junit.Assert;
import org.junit.BeforeClass;

public abstract class IntegrationTestBase extends AbstractGhidraHeadlessIntegrationTest {

    @BeforeClass
    public static void initEnv() {
        GlobalState.config = new Config();
        GlobalState.config.setDebug(false);
        Logging.init();
        FunctionModelManager.initAll();
    }

    protected Program prepareProgram(File file) throws Exception {
        GlobalState.reset();
        LoadResults<Program> loadResults = AutoImporter.importByUsingBestGuess(file, null, null, this, new MessageLog(),
                TaskMonitorAdapter.DUMMY);
        Program program = loadResults.getPrimaryDomainObject();
        AutoAnalysisManager analysisManager = AutoAnalysisManager.getAnalysisManager(program);
        analysisManager.initializeOptions();
        final int tid = program.startTransaction("analysis");
        GlobalState.currentProgram = program;
        GlobalState.flatAPI = new FlatProgramAPI(program);
        if (!program.getOptions(Program.PROGRAM_INFO).getBoolean(Program.ANALYZED_OPTION_NAME, false)) {
            GlobalState.flatAPI.analyzeAll(program);
        }
        program.endTransaction(tid, true);
        GlobalState.arch = new Architecture(program);
        GlobalState.eEntryFunction = Utils.getEntryFunction();
        return program;
    }

    protected void analyzeFromMain(Program program) {
        List<Function> functions = program.getListing().getGlobalFunctions("main");
        Assert.assertEquals("Multiple functions with the name \"main\"", 1, functions.size());
        Function mainFunction = functions.get(0);
        InterSolver solver = new InterSolver(mainFunction, true);
        solver.run();
        CheckerManager.runLegacyPostConvergenceCheckers();
    }

    protected void analyzeFromAddress(Program program, Address address) {
        Function startFunction = GlobalState.flatAPI.getFunctionAt(address);
        InterSolver solver = new InterSolver(startFunction, false);
        solver.run();
        CheckerManager.runLegacyPostConvergenceCheckers();
    }

    protected List<Context> getAllContexts() {
        return new ArrayList<>(Context.getPool().keySet());
    }

}
