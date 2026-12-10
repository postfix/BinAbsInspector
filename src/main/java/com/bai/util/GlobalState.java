package com.bai.util;

import com.bai.env.ALoc;
import com.bai.env.Context;
import com.bai.env.ContextTransitionTable;
import com.bai.env.TaintMap;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.region.External;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.RegionBase;
import com.bai.solver.CFG;
import com.bai.solver.CallGraph;
import ghidra.app.script.GhidraScript;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

/**
 * Global state of current analysis.
 */
public class GlobalState {

    public static Program currentProgram;

    public static FlatProgramAPI flatAPI;

    public static Config config;

    public static GhidraScript ghidraScript;

    public static Architecture arch;

    /** e_entry from ELF header **/
    public static Function eEntryFunction;

    /** Active strict/scoped run session when executing via worker lifecycle. */
    public static RunSession runSession;

    /**
     * Resets subsystem pools and report state while preserving program/config bindings
     * for backward compatibility with existing tests.
     *
     * @hidden
     */
    public static void reset() {
        ALoc.resetPool();
        Context.resetPool();
        Heap.resetPool();
        Local.resetPool();
        External.resetPool();
        RegionBase.resetAccumulator();
        CFG.resetPool();
        CallGraph.resetPool();
        TaintMap.reset();
        Logging.resetReports();
        FunctionModelManager.resetConfig();
        FunctionModelManager.resetStdContainers();
        ContextTransitionTable.reset();
        System.gc();
    }

    /**
     * Resets all subsystem pools and clears run-scoped global references.
     */
    public static void resetAll() {
        reset();
        runSession = null;
        currentProgram = null;
        flatAPI = null;
        arch = null;
        eEntryFunction = null;
    }
}
