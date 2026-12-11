package com.bai.solver;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.region.Global;
import com.bai.env.region.Reg;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pure interprocedural abstract-interpretation driver (§6, §8).
 * Enforces {@code max_worklist_steps}, cooperative {@link ghidra.util.task.TaskMonitor}
 * cancellation, and builds immutable {@link FrozenNativeFacts} after convergence without
 * invoking any {@code com.bai.checkers} logic inline.
 */
public class InterSolver {

    /**
     * Per-run mutable engine state shared across {@link InterSolver} and {@link PcodeVisitor},
     * including cross-thread visibility when {@link Context#mainLoopTimeout} uses a worker thread.
     */
    static final class EngineRunState {

        private static final ThreadLocal<EngineRunState> THREAD_STATE = new ThreadLocal<>();
        private static volatile EngineRunState activeState;

        final RunSession runSession;
        final ReadOnlyRunContext runCtx;
        final FrozenPcodeView pcodeView;
        final ResolvedCallSiteIndex resolvedCallSiteIndex = new ResolvedCallSiteIndex();
        final UnresolvedControlFlowLedger unresolvedLedger = new UnresolvedControlFlowLedger();
        final int maxWorklistSteps;
        final AtomicLong worklistSteps = new AtomicLong(0L);
        volatile boolean budgetExceeded;
        volatile Context entryContext;

        EngineRunState(
                RunSession runSession,
                ReadOnlyRunContext runCtx,
                FrozenPcodeView pcodeView,
                int maxWorklistSteps) {
            this.runSession = runSession;
            this.runCtx = Objects.requireNonNull(runCtx, "runCtx");
            this.pcodeView = pcodeView;
            this.maxWorklistSteps = Math.max(0, maxWorklistSteps);
        }

        static EngineRunState current() {
            EngineRunState local = THREAD_STATE.get();
            return local != null ? local : activeState;
        }

        static EngineRunState bind(EngineRunState state) {
            EngineRunState prev = THREAD_STATE.get();
            THREAD_STATE.set(state);
            activeState = state;
            return prev;
        }

        static void unbind(EngineRunState previous, EngineRunState expected) {
            if (previous == null) {
                THREAD_STATE.remove();
            } else {
                THREAD_STATE.set(previous);
            }
            if (activeState == expected) {
                activeState = previous;
            }
        }

        boolean tryConsumeWorklistStep(Context context) {
            long step = worklistSteps.incrementAndGet();
            if (maxWorklistSteps > 0 && step > maxWorklistSteps) {
                if (!budgetExceeded) {
                    budgetExceeded = true;
                    emitBudgetExceededDiagnostic(context);
                }
                return false;
            }
            return true;
        }

        boolean isBudgetExceeded() {
            return budgetExceeded;
        }

        private void emitBudgetExceededDiagnostic(Context context) {
            if (runSession == null) {
                return;
            }
            ScopeId scope = buildScopeId(context);
            runSession.getDiagnosticCollector().emit(
                    DiagnosticCode.CONVERGENCE_BUDGET_EXCEEDED,
                    DiagnosticSeverity.WARNING,
                    "Worklist step budget exceeded (" + maxWorklistSteps + " steps)",
                    scope);
        }

        static ScopeId buildScopeId(Context context) {
            if (context == null) {
                return ScopeId.run();
            }
            var ctxId = ResolvedCallSiteIndex.toContextId(context);
            if (ctxId != null) {
                return ScopeId.context(ctxId);
            }
            var fnId = ResolvedCallSiteIndex.toFunctionId(context.getFunction());
            return fnId != null ? ScopeId.function(fnId) : ScopeId.run();
        }
    }

    private final Function entry;
    private final boolean isMain;
    private final RunSession explicitRunSession;
    private EngineRunState lastRunState;
    private FrozenNativeFacts frozenFacts;

    public InterSolver(Function entry, boolean isMain) {
        this(entry, isMain, null);
    }

    public InterSolver(Function entry, boolean isMain, RunSession runSession) {
        this.entry = entry;
        this.isMain = isMain;
        this.explicitRunSession = runSession;
    }

    /**
     * Executes interprocedural fixed-point convergence from {@link #entry}.
     */
    public void run() {
        if (GlobalState.config == null) {
            GlobalState.config = new Config();
        }
        Program program = entry != null ? entry.getProgram() : GlobalState.currentProgram;
        if (GlobalState.currentProgram == null && program != null) {
            GlobalState.currentProgram = program;
        }
        if (GlobalState.arch == null && program != null) {
            GlobalState.arch = new Architecture(program);
        }
        Architecture arch = GlobalState.arch != null
                ? GlobalState.arch
                : (program != null ? new Architecture(program) : null);
        FlatProgramAPI flatApi = GlobalState.flatAPI != null
                ? GlobalState.flatAPI
                : (program != null ? new FlatProgramAPI(program) : null);

        RunSession effectiveSession = explicitRunSession != null
                ? explicitRunSession
                : GlobalState.runSession;
        int maxWorklistSteps = resolveMaxWorklistSteps(effectiveSession);
        applyAnalysisConfig(effectiveSession);

        GhidraAbiAdapter abiAdapter = resolveAbiAdapter(effectiveSession, program);
        if (effectiveSession != null) {
            if (entry != null && effectiveSession.getEntryFunction() == null) {
                effectiveSession.setEntryFunction(entry);
            }
            if (abiAdapter != null && effectiveSession.getAbiAdapter() == null) {
                effectiveSession.setAbiAdapter(abiAdapter);
            }
            effectiveSession.markAnalyzingStarted();
        }

        FrozenPcodeView pcodeView = program != null ? new FrozenPcodeView(program) : new FrozenPcodeView();
        boolean writableGlobalsImageBytes = effectiveSession == null || effectiveSession.isWritableGlobalsImageBytes();
        boolean z3Enabled = effectiveSession != null
                ? effectiveSession.isZ3Enabled()
                : GlobalState.config.isEnableZ3();
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program,
                flatApi,
                arch,
                abiAdapter,
                pcodeView,
                effectiveSession,
                GlobalState.config.getK(),
                GlobalState.config.getCallStringK(),
                z3Enabled,
                writableGlobalsImageBytes);

        EngineRunState state = new EngineRunState(effectiveSession, runCtx, pcodeView, maxWorklistSteps);
        this.lastRunState = state;
        this.frozenFacts = null;

        Context mainContext = Context.getEntryContext(entry);
        state.entryContext = mainContext;
        AbsEnv entryEnv = new AbsEnv();
        if (program != null && program.getLanguage() != null) {
            // System V / Windows x86 ABI guarantees DF == 0 at entry (REP* assumes DF=0).
            Register dfReg = program.getLanguage().getRegister("DF");
            if (dfReg != null) {
                entryEnv.set(
                        ALoc.getALoc(Reg.getInstance(), dfReg.getOffset(), dfReg.getNumBytes()),
                        new KSet(dfReg.getNumBytes() * 8).insert(new AbsVal(Global.getInstance(), 0L)),
                        true);
            }
        }
        mainContext.initContext(entryEnv, isMain);

        RunSession previousGlobalSession = GlobalState.runSession;
        if (effectiveSession != null && GlobalState.runSession != effectiveSession) {
            GlobalState.runSession = effectiveSession;
        }

        EngineRunState previousState = EngineRunState.bind(state);
        try {
            int timeout = GlobalState.config.getTimeout();
            if (timeout < 0) {
                Context.mainLoop(mainContext);
            } else {
                Context.mainLoopTimeout(mainContext, timeout);
            }
        } finally {
            EngineRunState.unbind(previousState, state);
            if (effectiveSession != null && previousGlobalSession != effectiveSession) {
                GlobalState.runSession = previousGlobalSession;
            }
        }

        if (effectiveSession != null) {
            if (Context.isTimedOut()) {
                if (!state.isBudgetExceeded()) {
                    effectiveSession.getDiagnosticCollector().emit(
                            DiagnosticCode.CONVERGENCE_BUDGET_EXCEEDED,
                            DiagnosticSeverity.WARNING,
                            "Analysis wall-clock timeout reached (" + GlobalState.config.getTimeout() + "s)",
                            EngineRunState.buildScopeId(mainContext));
                }
            } else if (Context.isCancelled()) {
                effectiveSession.getDiagnosticCollector().emit(
                        DiagnosticCode.EXECUTION_ABORTED,
                        DiagnosticSeverity.WARNING,
                        "Analysis cancelled via TaskMonitor or thread interruption",
                        EngineRunState.buildScopeId(mainContext));
            }
        }
    }

    /**
     * Freezes and caches the post-convergence {@link FrozenNativeFacts} snapshot for this run.
     */
    public FrozenNativeFacts freezeFacts() {
        if (frozenFacts != null) {
            return frozenFacts;
        }
        if (lastRunState == null) {
            throw new IllegalStateException("InterSolver.run() must be called before freezeFacts()");
        }
        Function effectiveEntry = entry != null
                ? entry
                : (lastRunState.entryContext != null ? lastRunState.entryContext.getFunction() : null);
        Map<Function, Set<Function>> transitions = buildNativeCallTransitions(
                lastRunState.resolvedCallSiteIndex);
        CallGraph callGraph = effectiveEntry != null
                ? CallGraph.fromNativeTransitions(effectiveEntry, transitions)
                : null;
        FrozenPcodeView view = lastRunState.pcodeView != null
                ? lastRunState.pcodeView
                : new FrozenPcodeView();
        frozenFacts = FrozenNativeFacts.freeze(
                lastRunState.runSession,
                view,
                callGraph,
                effectiveEntry,
                lastRunState.entryContext,
                lastRunState.resolvedCallSiteIndex,
                lastRunState.unresolvedLedger,
                lastRunState.runCtx);
        return frozenFacts;
    }

    public RunSession getRunSession() {
        return lastRunState != null ? lastRunState.runSession : explicitRunSession;
    }

    public ReadOnlyRunContext getReadOnlyRunContext() {
        return lastRunState != null ? lastRunState.runCtx : null;
    }

    public FrozenPcodeView getPcodeView() {
        return lastRunState != null ? lastRunState.pcodeView : null;
    }

    public ResolvedCallSiteIndex getResolvedCallSiteIndex() {
        return lastRunState != null ? lastRunState.resolvedCallSiteIndex : ResolvedCallSiteIndex.empty();
    }

    public UnresolvedControlFlowLedger getUnresolvedControlFlowLedger() {
        return lastRunState != null ? lastRunState.unresolvedLedger : new UnresolvedControlFlowLedger();
    }

    public boolean isBudgetExceeded() {
        return lastRunState != null && lastRunState.isBudgetExceeded();
    }

    public boolean isCancelled() {
        return Context.isCancelled()
                || (explicitRunSession != null && explicitRunSession.getTaskMonitor().isCancelled());
    }

    public long getWorklistSteps() {
        return lastRunState != null ? lastRunState.worklistSteps.get() : 0L;
    }

    public Context getEntryContext() {
        return lastRunState != null ? lastRunState.entryContext : null;
    }

    private static Map<Function, Set<Function>> buildNativeCallTransitions(
            ResolvedCallSiteIndex index) {
        Map<Function, Set<Function>> transitions = new LinkedHashMap<>();
        Map<com.bai.contract.Identities.ContextId, Function> fnByCtxId = new LinkedHashMap<>();
        for (Context ctx : Context.getPool().keySet()) {
            if (ctx != null && ctx.getFunction() != null) {
                var id = ResolvedCallSiteIndex.toContextId(ctx);
                if (id != null) {
                    fnByCtxId.put(id, ctx.getFunction());
                }
            }
        }
        for (var entry : index.entries().entrySet()) {
            Function caller = fnByCtxId.get(entry.getKey().callerContextId());
            if (caller == null) {
                continue;
            }
            for (var target : entry.getValue()) {
                if (target.callee() != null) {
                    transitions.computeIfAbsent(caller, ignored -> new LinkedHashSet<>())
                            .add(target.callee());
                }
            }
        }
        return transitions;
    }

    private static int resolveMaxWorklistSteps(RunSession session) {
        if (session == null) {
            return 0;
        }
        AnalysisSettings override = session.getEffectiveConfig() != null
                ? session.getEffectiveConfig().analysis()
                : null;
        if (override != null && override.maxWorklistSteps() != null) {
            return Math.max(1, override.maxWorklistSteps());
        }
        ProfileManifest manifest = session.getProfileManifest();
        if (manifest != null && manifest.defaults() != null && manifest.defaults().analysis() != null
                && manifest.defaults().analysis().maxWorklistSteps() != null) {
            return Math.max(1, manifest.defaults().analysis().maxWorklistSteps());
        }
        return 0;
    }

    private static void applyAnalysisConfig(RunSession session) {
        if (session == null || GlobalState.config == null) {
            return;
        }
        AnalysisConfig cfg = session.getEffectiveConfig();
        AnalysisSettings override = cfg != null ? cfg.analysis() : null;
        AnalysisSettings base = session.getProfileManifest() != null
                && session.getProfileManifest().defaults() != null
                ? session.getProfileManifest().defaults().analysis()
                : null;

        Integer k = override != null && override.k() != null
                ? override.k()
                : (base != null ? base.k() : null);
        if (k != null && k > 0) {
            GlobalState.config.setK(k);
        }

        Integer callStringK = override != null && override.callStringK() != null
                ? override.callStringK()
                : (base != null ? base.callStringK() : null);
        if (callStringK != null && callStringK >= 0) {
            GlobalState.config.setCallStringK(callStringK);
        }

        Boolean enableZ3 = override != null && override.enableZ3() != null
                ? override.enableZ3()
                : (base != null ? base.enableZ3() : null);
        if (enableZ3 != null) {
            GlobalState.config.setEnableZ3(enableZ3);
        }
    }

    private static GhidraAbiAdapter resolveAbiAdapter(RunSession session, Program program) {
        if (session != null && session.getAbiAdapter() != null) {
            return session.getAbiAdapter();
        }
        if (program == null) {
            return null;
        }
        if (session != null && session.getProfileManifest() != null) {
            try {
                return GhidraAbiAdapter.create(program, session.getProfileManifest());
            } catch (RuntimeException ignored) {
                // Fall back to legacy adapter when manifest/program spec mismatch is not fatal here.
            }
        }
        return GhidraAbiAdapter.createLegacy(program);
    }
}
