package com.bai.env;

import com.bai.env.TaintMap.OriginKind;
import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.region.Local;
import com.bai.solver.CFG;
import com.bai.solver.PcodeVisitor;
import com.bai.solver.Worklist;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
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

    private final Map<Address, AbsEnv> outValues = new HashMap<>();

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
        return outValues;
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
        outValues.put(addr, env);
    }

    /**
     * Get the abstract environment before an address under this context,
     * or {@code null} ({@code ⊥_env}) if the address has not yet been reached.
     */
    public AbsEnv getValueBeforeOrNull(Address addr) {
        return inValues.get(addr);
    }

    /**
     * Get the abstract environment before an address under this context.
     */
    public AbsEnv getValueBefore(Address addr) {
        AbsEnv existing = inValues.get(addr);
        return existing != null ? existing : new AbsEnv();
    }

    /**
     * Get the abstract environment after an address under this context.
     */
    public AbsEnv getValueAfter(Address addr) {
        return outValues.get(addr);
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
        } catch (InterruptedException | ExecutionException e) {
            Logging.error(ExceptionUtils.getStackTrace(e));
        } catch (TimeoutException e) {
            Logging.error("Timeout at " + java.time.LocalTime.now() + ". Analysis terminated...");
            timedOut = true;
            future.cancel(true);
        }
        executor.shutdown();
    }

}
