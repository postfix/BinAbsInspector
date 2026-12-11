package com.bai.env;

import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.env.TaintMap.OriginKind;
import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.region.Local;
import com.bai.solver.CFG;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.OpFactObserver;
import com.bai.solver.PcodeVisitor;
import com.bai.solver.PurePcodeTransfer;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.Worklist;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.RunSession;
import com.bai.util.Utils;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.Stack;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.javimmutable.collections.JImmutableSet;
import org.javimmutable.collections.tree.JImmutableTreeMap;

/**
 * Call-string-sensitive interprocedural analysis context carrying entry environments,
 * nullable {@link AbsEnv} {@code exitEnv}, active call-stack {@link Local} tracking,
 * {@code callStringTruncated} status, and cooperative {@link TaskMonitor} cancellation.
 */
public class Context {

    private static final Map<Context, Context> pool = new HashMap<>();

    private static Context current;

    private static final Stack<Context> active = new Stack<>();

    private static final Stack<Context> pending = new Stack<>();

    private static volatile boolean timedOut;

    private static volatile boolean cancelled;

    private Function function;

    private long[] callstring = new long[GlobalState.config.getCallStringK()];

    private Function[] funcs = new Function[GlobalState.config.getCallStringK()];

    private final Map<Address, AbsEnv> inValues = new HashMap<>();

    private Map<Address, AbsEnv> outValues;

    private KSet oldSpKSet = new KSet(GlobalState.arch.getDefaultPointerSize() * 8);

    private AbsEnv exitEnv = null;

    private boolean callStringTruncated;

    private final Set<Local> activeCallStackLocals = new LinkedHashSet<>();

    private Worklist worklist;

    private Context(Function function) {
        this.function = function;
        this.worklist = new Worklist(CFG.getCFG(function));
    }

    private Context(Function function, long[] callString) {
        this.function = function;
        this.callstring = callString;
        this.worklist = new Worklist(CFG.getCFG(function));
    }

    /**
     * Get a map with addresses and their "before" abstract environments under this context.
     */
    public Map<Address, AbsEnv> getAbsEnvIn() {
        return inValues;
    }

    /**
     * Get a map with addresses and their "after" abstract environments under this context.
     */
    public Map<Address, AbsEnv> getAbsEnvOut() {
        return outValues != null ? outValues : Collections.emptyMap();
    }

    /**
     * Getter for function field in Context.
     */
    public Function getFunction() {
        return function;
    }

    /**
     * Getter for call string field in Context.
     */
    public long[] getCallString() {
        return callstring;
    }

    /**
     * Returns {@code true} if call-string truncation dropped at least one caller frame reaching this context.
     */
    public boolean isCallStringTruncated() {
        return callStringTruncated;
    }

    /**
     * Marks this context as call-string truncated (monotonic).
     */
    public void markCallStringTruncated() {
        this.callStringTruncated = true;
    }

    /**
     * Returns {@code true} if invoking another call from {@code prev} will truncate its oldest call site.
     */
    public static boolean willTruncateOnCall(Context prev) {
        if (prev == null) {
            return false;
        }
        if (prev.isCallStringTruncated()) {
            return true;
        }
        long[] cs = prev.getCallString();
        return cs == null || cs.length == 0 || cs[0] != 0L;
    }

    /**
     * Records an active caller {@link Local} frame on this context's call stack.
     */
    public void recordActiveLocal(Local local) {
        if (local != null) {
            activeCallStackLocals.add(local);
        }
    }

    /**
     * Returns all active call-stack {@link Local} frames reaching this context (including current {@link Local}).
     */
    public Set<Local> getActiveCallStackLocals() {
        Set<Local> locals = new LinkedHashSet<>(activeCallStackLocals);
        if (function != null) {
            locals.add(Local.getLocal(function));
        }
        if (funcs != null) {
            for (Function callerFn : funcs) {
                if (callerFn != null) {
                    locals.add(Local.getLocal(callerFn));
                }
            }
        }
        if (oldSpKSet != null && oldSpKSet.isNormal()) {
            for (AbsVal val : oldSpKSet) {
                if (val.getRegion() instanceof Local local) {
                    locals.add(local);
                }
            }
        }
        return Collections.unmodifiableSet(locals);
    }

    /**
     * Returns {@code true} if {@code local} is currently active along this context's call stack.
     */
    public boolean isActiveLocalInCallStack(Local local) {
        return local != null && getActiveCallStackLocals().contains(local);
    }

    /**
     * Returns {@code true} if calling {@code callee} constitutes direct or mutual recursion on this call stack.
     */
    public boolean isRecursiveCallee(Function callee) {
        if (callee == null) {
            return false;
        }
        if (callee.equals(this.function)) {
            return true;
        }
        if (funcs != null) {
            for (Function callerFn : funcs) {
                if (callee.equals(callerFn)) {
                    return true;
                }
            }
        }
        return activeCallStackLocals.contains(Local.getLocal(callee));
    }

    /**
     * @hidden
     * @deprecated Not recommended to use. To be removed
     */
    @Deprecated
    public Function[] getFuncs() {
        return funcs;
    }

    /**
     * @hidden
     */
    public static Map<Context, Context> getPool() {
        return pool;
    }

    /**
     * Returns the nullable converged return {@link AbsEnv} ({@code null} when never returned).
     */
    public AbsEnv getExitEnv() {
        return exitEnv;
    }

    /**
     * Updates the converged return {@link AbsEnv}.
     */
    public void setExitEnv(AbsEnv exitEnv) {
        this.exitEnv = exitEnv;
    }

    /**
     * Legacy exit map accessor bridged to {@link #getExitEnv()}.
     *
     * @deprecated Use {@link #getExitEnv()} instead.
     */
    @Deprecated
    public JImmutableTreeMap<ALoc, KSet> getExitValue() {
        return exitEnv == null ? JImmutableTreeMap.of() : exitEnv.getEnvMap();
    }

    /**
     * Legacy exit map setter bridged to {@link #setExitEnv(AbsEnv)}.
     *
     * @deprecated Use {@link #setExitEnv(AbsEnv)} instead.
     */
    @Deprecated
    public void setExitValue(JImmutableTreeMap<ALoc, KSet> exitValue) {
        this.exitEnv = exitValue == null ? null : new AbsEnv(exitValue);
    }

    /**
     * Set the "before" abstract environment for an address under this context.
     */
    public void setValueBefore(Address addr, AbsEnv env) {
        Objects.requireNonNull(env, "env");
        inValues.put(addr, env);
    }

    /**
     * Set the "after" abstract environment for an address under this context.
     */
    public void setValueAfter(Address addr, AbsEnv env) {
        Objects.requireNonNull(env, "env");
        if (outValues == null) {
            outValues = new HashMap<>();
        }
        outValues.put(addr, env);
    }

    /**
     * Returns {@code true} if at least one entry is stored in {@code inValues}.
     */
    public boolean hasAnyInValues() {
        return !inValues.isEmpty();
    }

    /**
     * Get the abstract environment before an address under this context,
     * or {@code null} ({@code ⊥_env}) if the address is not stored directly in {@code inValues}.
     */
    public AbsEnv getValueBeforeOrNull(Address addr) {
        return inValues.get(addr);
    }

    /**
     * Get the abstract environment before an address under this context, reconstructing
     * straight-line compacted interior addresses from their enclosing block leader.
     */
    public AbsEnv getValueBefore(Address addr) {
        AbsEnv existing = inValues.get(addr);
        if (existing != null) {
            return existing;
        }
        AbsEnv reconstructed = reconstructValueBeforeOrNull(addr, null, null);
        return reconstructed != null ? reconstructed : new AbsEnv();
    }

    /**
     * Returns the stored or reconstructed "before" {@link AbsEnv} for {@code addr} using the
     * supplied {@link FrozenPcodeView} and {@link ReadOnlyRunContext}, or {@code null} if unreachable.
     */
    public AbsEnv getValueBeforeOrReconstruct(
            Address addr, FrozenPcodeView pcodeView, ReadOnlyRunContext runCtx) {
        AbsEnv existing = inValues.get(addr);
        if (existing != null) {
            return existing;
        }
        return reconstructValueBeforeOrNull(addr, pcodeView, runCtx);
    }

    /**
     * Get the abstract environment after an address under this context.
     */
    public AbsEnv getValueAfter(Address addr) {
        return outValues != null ? outValues.get(addr) : null;
    }

    /**
     * Returns {@code true} if {@code addr} must be retained in {@code inValues} (function entry,
     * CFG merge/split boundary, predecessor with {@code succs.size() != 1} or control/call op,
     * or a {@code CALL}/{@code CALLIND} instruction itself).
     */
    public static boolean isRetainedAddress(
            CFG cfg, Function fn, Address addr, FrozenPcodeView pcodeView) {
        if (addr == null || cfg == null) {
            return true;
        }
        if (fn != null && addr.equals(fn.getEntryPoint())) {
            return true;
        }
        List<Address> preds = cfg.getPreds(addr);
        if (preds == null || preds.size() != 1) {
            return true;
        }
        Address pred = preds.get(0);
        if (pred == null) {
            return true;
        }
        List<Address> predSuccs = cfg.getSuccs(pred);
        if (predSuccs == null || predSuccs.size() != 1) {
            return true;
        }
        if (hasCallOp(addr, pcodeView, fn)) {
            return true;
        }
        return hasBoundaryControlOp(pred, pcodeView, fn);
    }

    /**
     * Returns the unique straight-line non-retained CFG successor of {@code addr} within the
     * current function, or {@code null} when {@code addr} ends a compacted straight-line run.
     */
    public Address nextNonRetainedSuccessor(CFG cfg, Address addr, FrozenPcodeView pcodeView) {
        if (cfg == null || addr == null || function == null) {
            return null;
        }
        if (hasBoundaryControlOp(addr, pcodeView, function)) {
            return null;
        }
        List<Address> succs = cfg.getSuccs(addr);
        if (succs == null || succs.size() != 1) {
            return null;
        }
        Address succ = succs.get(0);
        if (succ == null || succ.equals(addr)) {
            return null;
        }
        if (function.getBody() != null && !function.getBody().contains(succ)) {
            return null;
        }
        if (inValues.containsKey(succ)) {
            return null;
        }
        return isRetainedAddress(cfg, function, succ, pcodeView) ? null : succ;
    }

    private AbsEnv reconstructValueBeforeOrNull(
            Address addr, FrozenPcodeView pcodeView, ReadOnlyRunContext runCtx) {
        if (addr == null || function == null || inValues.isEmpty()) {
            return null;
        }
        Program program = function.getProgram();
        if (program == null || program.getListing() == null) {
            return null;
        }
        CFG cfg = CFG.getCFG(function);
        if (cfg == null || !cfg.containsNode(addr)) {
            return null;
        }

        List<Address> chain = new ArrayList<>();
        Set<Address> visited = new HashSet<>();
        visited.add(addr);
        Address cur = addr;
        AbsEnv leaderEnv = null;

        while (true) {
            List<Address> preds = cfg.getPreds(cur);
            if (preds == null || preds.size() != 1) {
                break;
            }
            Address pred = preds.get(0);
            if (pred == null || !visited.add(pred)) {
                break;
            }
            List<Address> predSuccs = cfg.getSuccs(pred);
            if (predSuccs == null || predSuccs.size() != 1) {
                break;
            }
            if (hasBoundaryControlOp(pred, pcodeView, function)) {
                break;
            }
            chain.add(pred);
            AbsEnv predEnv = inValues.get(pred);
            if (predEnv != null) {
                leaderEnv = predEnv;
                break;
            }
            cur = pred;
        }
        if (leaderEnv == null) {
            return null;
        }

        FlatProgramAPI flatApi = GlobalState.flatAPI != null
                ? GlobalState.flatAPI
                : new FlatProgramAPI(program);
        FrozenPcodeView effectiveView = pcodeView != null ? pcodeView : new FrozenPcodeView(flatApi);
        ReadOnlyRunContext effectiveRunCtx = runCtx;
        if (effectiveRunCtx == null) {
            Architecture arch = GlobalState.arch != null ? GlobalState.arch : new Architecture(program);
            Config cfgObj = GlobalState.config != null ? GlobalState.config : new Config();
            GhidraAbiAdapter abi = GlobalState.runSession != null
                    && GlobalState.runSession.getAbiAdapter() != null
                    ? GlobalState.runSession.getAbiAdapter()
                    : GhidraAbiAdapter.createLegacy(program);
            boolean writableGlobals = GlobalState.runSession == null
                    || GlobalState.runSession.isWritableGlobalsImageBytes();
            boolean z3Enabled = GlobalState.runSession != null
                    ? GlobalState.runSession.isZ3Enabled()
                    : cfgObj.isEnableZ3();
            effectiveRunCtx = new ReadOnlyRunContext(
                    program,
                    flatApi,
                    arch,
                    abi,
                    effectiveView,
                    GlobalState.runSession,
                    cfgObj.getK(),
                    cfgObj.getCallStringK(),
                    z3Enabled,
                    writableGlobals);
        }

        PurePcodeTransfer transfer = PurePcodeTransfer.forReplay(
                this, effectiveRunCtx, effectiveView, null, OpFactObserver.NOOP);
        AbsEnv env = new AbsEnv(leaderEnv);
        for (int i = chain.size() - 1; i >= 0; i--) {
            env = transfer.executeInstruction(chain.get(i), env).outEnv();
        }
        return env;
    }

    private static boolean hasCallOp(Address addr, FrozenPcodeView pcodeView, Function fn) {
        if (addr == null) {
            return false;
        }
        if (pcodeView != null) {
            FrozenInstructionOps frozen = pcodeView.get(addr);
            if (frozen == null) {
                return false;
            }
            for (int i = 0; i < frozen.opCount(); i++) {
                int opcode = frozen.op(i).getOpcode();
                if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND) {
                    return true;
                }
            }
            return false;
        }
        PcodeOp[] ops = fetchOpsFallback(addr, fn);
        if (ops == null) {
            return false;
        }
        for (PcodeOp op : ops) {
            if (op == null) {
                continue;
            }
            int opcode = op.getOpcode();
            if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasBoundaryControlOp(Address addr, FrozenPcodeView pcodeView, Function fn) {
        if (addr == null) {
            return true;
        }
        if (pcodeView != null) {
            FrozenInstructionOps frozen = pcodeView.get(addr);
            if (frozen == null) {
                return true;
            }
            for (int i = 0; i < frozen.opCount(); i++) {
                if (isBoundaryControlPcodeOp(frozen.op(i), addr)) {
                    return true;
                }
            }
            return false;
        }
        PcodeOp[] ops = fetchOpsFallback(addr, fn);
        if (ops == null) {
            return true;
        }
        for (PcodeOp op : ops) {
            if (op != null && isBoundaryControlPcodeOp(op, addr)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBoundaryControlPcodeOp(PcodeOp op, Address addr) {
        int opcode = op.getOpcode();
        if (opcode == PcodeOp.CALL
                || opcode == PcodeOp.CALLIND
                || opcode == PcodeOp.BRANCHIND
                || opcode == PcodeOp.RETURN) {
            return true;
        }
        if (opcode == PcodeOp.BRANCH || opcode == PcodeOp.CBRANCH) {
            Varnode target = op.getNumInputs() > 0 ? op.getInput(0) : null;
            return target == null
                    || (!target.isConstant()
                            && !(target.isAddress() && addr.equals(target.getAddress())));
        }
        return false;
    }

    private static PcodeOp[] fetchOpsFallback(Address addr, Function fn) {
        if (fn != null && fn.getProgram() != null && fn.getProgram().getListing() != null) {
            Instruction inst = fn.getProgram().getListing().getInstructionAt(addr);
            return inst != null ? inst.getPcode(true) : null;
        }
        if (GlobalState.flatAPI != null) {
            Instruction inst = GlobalState.flatAPI.getInstructionAt(addr);
            return inst != null ? inst.getPcode(true) : null;
        }
        return null;
    }

    /**
     * @hidden
     */
    public KSet getOldSpKSet() {
        return oldSpKSet;
    }

    private void updateOldSp(KSet kSet) {
        KSet union = oldSpKSet.join(kSet);
        oldSpKSet = (union == null) ? oldSpKSet : union;
        if (oldSpKSet.isTop()) {
            Logging.warn("K is too small to hold old stack frames, please consider increase K value: Context("
                    + this + ")");
        }
    }

    private void updateSP(AbsEnv inOutEnv) {
        ALoc spALoc = ALoc.getSPALoc();
        KSet prevSpKSet = inOutEnv.get(spALoc);
        if (prevSpKSet.isNormal()) {
            JImmutableSet<AbsVal> filteredSet = prevSpKSet.getInnerSet();
            for (AbsVal absVal : filteredSet) {
                if (!absVal.getRegion().isLocal()) {
                    filteredSet = filteredSet.delete(absVal);
                } else {
                    recordActiveLocal((Local) absVal.getRegion());
                }
            }
            prevSpKSet = new KSet(filteredSet, prevSpKSet.getBits());
            updateOldSp(prevSpKSet);
        }
        Local local = Local.getLocal(getFunction());
        recordActiveLocal(local);
        KSet spKSet = new KSet(GlobalState.arch.getDefaultPointerSize() * 8)
                .insert(AbsVal.of(local, local.getBase()));
        inOutEnv.set(spALoc, spKSet, true);
    }

    /**
     * Get partial call string from the original one after popping the latest call site.
     */
    public long[] popLast() {
        long[] cs = this.callstring;
        int k = GlobalState.config.getCallStringK();
        long[] res = new long[k];
        if (k > 1) {
            System.arraycopy(cs, 0, res, 1, k - 1);
        }
        return res;
    }

    /**
     * Taint {@code argc} and {@code argv} for {@code main} function (Appendix A null-safe
     * {@code GlobalState.eEntryFunction} and pointer-width {@code argvALoc}).
     */
    public void prepareMainAbsEnv(AbsEnv absEnv, Function mainFunction) {
        final long TAINT_ARGV_COUNT = 5;
        Objects.requireNonNull(absEnv, "absEnv");
        Objects.requireNonNull(mainFunction, "mainFunction");
        Utils.defineMainFunctionSignature(mainFunction);

        Function entryTarget = GlobalState.eEntryFunction != null ? GlobalState.eEntryFunction : mainFunction;
        Local entryLocal = Local.getLocal(entryTarget);
        recordActiveLocal(entryLocal);

        oldSpKSet = oldSpKSet.insert(AbsVal.of(entryLocal, entryLocal.getBase()));
        // Temporarily set sp point to start
        ALoc spALoc = ALoc.getSPALoc();
        final KSet mainSP = absEnv.get(spALoc);
        KSet tmpSP = new KSet(GlobalState.arch.getDefaultPointerSize() * 8)
                .insert(AbsVal.of(entryLocal, entryLocal.getBase()));
        absEnv.set(spALoc, tmpSP, true);

        // Set argc to TOP
        List<ALoc> argcALocs = ExternalFunctionBase.getParamALocs(mainFunction, 0, absEnv);
        if (argcALocs.size() != 1) {
            Logging.error("Multiple ALoc for argc.");
            absEnv.set(spALoc, mainSP, true);
            return;
        }
        ALoc argcALoc = argcALocs.get(0);
        if (argcALoc.getRegion().isLocal()) {
            argcALoc = ALoc.getALoc(entryLocal, argcALoc.getBegin(), argcALoc.getLen());
        }
        absEnv.set(argcALoc, KSet.getTop(), true);

        // Set argv to TOP with ENTRY_ARG provenance and pointer-width ALoc
        List<ALoc> argvALocs = ExternalFunctionBase.getParamALocs(mainFunction, 1, absEnv);
        if (argvALocs.size() != 1) {
            Logging.error("Multiple ALoc for argv.");
            absEnv.set(spALoc, mainSP, true);
            return;
        }
        ALoc argvALoc = argvALocs.get(0);
        long offset;
        if (argvALoc.getRegion().isLocal()) {
            argvALoc = ALoc.getALoc(entryLocal, argvALoc.getBegin(), argvALoc.getLen());
            offset = argvALoc.getBegin() + argvALoc.getLen();
        } else {
            offset = entryLocal.getBase();
        }
        long taints = TaintMap.getTaints(null, this, entryTarget);
        ProvenanceSet entryProv = TaintMap.getProvenance(null, this, entryTarget);
        if (entryProv.isEmpty()) {
            entryProv = TaintMap.registerOriginSet(OriginKind.ENTRY_ARG, null, null, entryTarget.getName());
        }
        KSet argvElemTop = KSet.getTop(entryProv).setTaints(taints).addProvenance(entryProv);
        int unit = GlobalState.arch.getDefaultPointerSize();
        for (int i = 0; i < TAINT_ARGV_COUNT; i++) {
            absEnv.set(ALoc.getALoc(entryLocal, offset + ((long) i * unit), unit), argvElemTop, true);
        }

        KSet argvPtrKSet = new KSet(argvALoc.getLen() * 8)
                .insert(AbsVal.of(entryLocal, offset));
        absEnv.set(argvALoc, argvPtrKSet, true);
        // reset sp
        absEnv.set(spALoc, mainSP, true);
    }

    /**
     * Initialize necessary dataflow facts inside a created context.
     * @param caller New abstract environment before entrance into this context
     * @param isMain Indicate whether this is a context for conventional "main" functions
     * @return True if the abstract environment before the context entry has been changed, false otherwise
     */
    public boolean initContext(AbsEnv caller, boolean isMain) {
        Function callee = getFunction();
        Address entry = callee.getEntryPoint();
        AbsEnv env = new AbsEnv(caller);
        updateSP(env);
        if (isMain) {
            prepareMainAbsEnv(env, callee);
        }
        AbsEnv oldInit = getValueBeforeOrNull(entry);
        AbsEnv.JoinResult jr = AbsEnv.joinWithChange(oldInit, env);
        if (jr.changed() && jr.merged() != null) {
            setValueBefore(entry, jr.merged());
            insertToWorklist(entry);
            return true;
        }
        return false;
    }

    /**
     * @hidden
     * Clears pending items from this context's intraprocedural worklist.
     */
    public void clearWorklist() {
        worklist.clear();
    }

    /**
     * @hidden
     * Insert an address into the worklist of this context.
     */
    public void insertToWorklist(Address addr) {
        Logging.debug("Add inst  @ " + Integer.toHexString((int) addr.getOffset()) + " in " + function);
        worklist.push(addr);
    }

    /**
     * Checks cooperative cancellation via {@link TaskMonitor} or thread interruption.
     */
    public static boolean isTaskCancelled() {
        if (cancelled || Thread.currentThread().isInterrupted()) {
            cancelled = true;
            return true;
        }
        if (GlobalState.runSession != null && GlobalState.runSession.getTaskMonitor().isCancelled()) {
            cancelled = true;
            return true;
        }
        return false;
    }

    /**
     * Returns {@code true} if the last run observed cooperative cancellation.
     */
    public static boolean isCancelled() {
        return cancelled;
    }

    /**
     * @hidden
     * Iterative process for each address inside worklist of this context.
     */
    public void loop() {
        PcodeVisitor visitor = new PcodeVisitor(this);
        while (!worklist.isEmpty()) {
            if (isTaskCancelled()) {
                return;
            }
            Address addr = worklist.pop();
            if (visitor.visit(addr)) {
                return;
            }
        }
    }

    /**
     * @hidden
     */
    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }

        if (obj instanceof Context tmp) {
            return this.function == tmp.function && Arrays.equals(this.callstring, tmp.callstring);
        }
        return false;
    }

    /**
     * @hidden
     */
    @Override
    public int hashCode() {
        return Objects.hashCode(function) * 31 + Arrays.hashCode(this.callstring);
    }

    /**
     * @hidden
     */
    @Override
    public String toString() {
        return function + "["
                + Arrays.stream(callstring).mapToObj(Long::toHexString)
                .collect(Collectors.joining(", ")) + "]";
    }

    /**
     * @hidden
     */
    public static void resetPool() {
        pool.clear();
        active.clear();
        pending.clear();
        current = null;
        timedOut = false;
        cancelled = false;
    }

    /**
     * @hidden
     */
    public static Context getEntryContext(Function entryFunction) {
        Context tmp = new Context(entryFunction);
        if (entryFunction != null) {
            tmp.recordActiveLocal(Local.getLocal(entryFunction));
        }
        Context ctx = pool.get(tmp);
        if (ctx != null) {
            return ctx;
        }
        pool.put(tmp, tmp);
        return tmp;
    }

    /**
     * @hidden
     */
    public static Context getContext(Context prev, Address callSite, Function tf) {
        Context newCtx = new Context(tf);
        int k = GlobalState.config.getCallStringK();
        boolean truncated = prev.isCallStringTruncated() || k == 0 || (k > 0 && prev.callstring[0] != 0L);
        if (k > 1) {
            System.arraycopy(prev.callstring, 1, newCtx.callstring, 0, k - 1);
            System.arraycopy(prev.funcs, 1, newCtx.funcs, 0, k - 1);
        }
        if (k > 0) {
            newCtx.callstring[k - 1] = callSite.getOffset();
            newCtx.funcs[k - 1] = prev.getFunction();
        }
        newCtx.callStringTruncated = truncated;
        newCtx.activeCallStackLocals.addAll(prev.getActiveCallStackLocals());
        if (prev.getFunction() != null) {
            newCtx.activeCallStackLocals.add(Local.getLocal(prev.getFunction()));
        }
        if (tf != null) {
            newCtx.activeCallStackLocals.add(Local.getLocal(tf));
        }

        Context ctx = pool.get(newCtx);
        if (ctx != null) {
            if (truncated) {
                ctx.markCallStringTruncated();
            }
            ctx.activeCallStackLocals.addAll(newCtx.activeCallStackLocals);
            return ctx;
        }

        int maxContexts = GlobalState.config != null
                ? GlobalState.config.getMaxContexts()
                : Config.DEFAULT_MAX_CONTEXTS;
        if (maxContexts > 0 && pool.size() >= maxContexts) {
            Context zeroCfaKey = new Context(tf);
            Context overflowCtx = pool.get(zeroCfaKey);
            if (overflowCtx == null) {
                overflowCtx = zeroCfaKey;
                pool.put(overflowCtx, overflowCtx);
            }
            overflowCtx.markCallStringTruncated();
            overflowCtx.activeCallStackLocals.addAll(newCtx.activeCallStackLocals);
            RunSession session = GlobalState.runSession;
            if (session != null) {
                session.getDiagnosticCollector().emit(
                        DiagnosticCode.CONVERGENCE_BUDGET_EXCEEDED,
                        DiagnosticSeverity.WARNING,
                        "Context pool limit reached (maxContexts=" + maxContexts
                                + "); falling back to 0-CFA merged context",
                        ScopeId.run());
            }
            return overflowCtx;
        }

        pool.put(newCtx, newCtx);
        return newCtx;
    }

    /**
     * @hidden
     */
    public static Context getContext(Function tf, long[] callstring) { // only for return use
        Context newCtx = new Context(tf, callstring);
        return pool.get(newCtx);
    }

    /**
     * @hidden
     * @deprecated Improper method for Context class, to be changed
     */
    @Deprecated
    public static List<Context> getContext(Function function) {
        List<Context> res = new ArrayList<>();
        for (Context context : pool.keySet()) {
            if (context.getFunction().equals(function)) {
                res.add(context);
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public static void pushActive(Context ctx) {
        if (!active.contains(ctx)) {
            active.push(ctx);
        }
    }

    /**
     * @hidden
     */
    public static void pushPending(Context ctx) {
        if (!pending.contains(ctx)) {
            pending.push(ctx);
        }
    }

    private static Context popActive() {
        if (active.isEmpty()) {
            return null;
        }
        return active.pop();
    }

    private static Context popPending() {
        if (pending.isEmpty()) {
            return null;
        }
        return pending.pop();
    }

    /**
     * @hidden
     */
    public static Context popContext() {
        Context ctx = popActive();
        if (ctx == null) {
            ctx = popPending();
        }
        return ctx;
    }

    /**
     * @hidden
     */
    public static boolean isWait(Context ctx) {
        return active.contains(ctx) || pending.contains(ctx);
    }

    /**
     * @hidden
     * Main entry to drive interprocedural analysis with an entry context.
     */
    public static void mainLoop(Context entryCtx) {
        cancelled = false;
        current = entryCtx;
        while (current != null) {
            if (isTaskCancelled()) {
                return;
            }
            current.loop();
            if (isTaskCancelled()) {
                return;
            }
            current = popContext();
            if (current != null) {
                Logging.debug("Switch context: " + current);
            }
        }
    }

    public static boolean isTimedOut() {
        return timedOut;
    }

    /**
     * @hidden
     * Main entry to drive interprocedural analysis with an entry context and a timer.
     */
    public static void mainLoopTimeout(Context entryCtx, long timeout) {
        timedOut = false;
        cancelled = false;
        Logging.info("Analyze started at " + java.time.LocalTime.now() + " with timout " + timeout + "s");
        Runnable task = () -> mainLoop(entryCtx);
        ExecutorService executor = Executors.newSingleThreadExecutor();
        Future<?> future = executor.submit(task);
        try {
            future.get(timeout, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            cancelled = true;
            future.cancel(true);
            Logging.error(ExceptionUtils.getStackTrace(e));
        } catch (ExecutionException e) {
            Logging.error(ExceptionUtils.getStackTrace(e));
        } catch (TimeoutException e) {
            Logging.error("Timeout at " + java.time.LocalTime.now() + ". Analysis terminated...");
            timedOut = true;
            cancelled = true;
            future.cancel(true);
        } finally {
            executor.shutdownNow();
            try {
                if (!executor.awaitTermination(5, TimeUnit.SECONDS)) {
                    Logging.warn("Solver worker thread did not terminate within 5s after cancellation");
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
    }

}
