package com.bai.solver;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.env.Context;
import com.bai.env.ContextTransitionTable;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.RunSession;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable frozen post-convergence container holding all native analysis artifacts
 * required by downstream {@code com.bai.dep} slicing and {@code com.bai.checkers}
 * evaluation (§5, §7, §8).
 */
public final class FrozenNativeFacts {

    private static final Comparator<Function> FUNCTION_ORDER = Comparator
            .comparing((Function f) -> f != null ? f.getEntryPoint() : null,
                    Comparator.nullsLast(Address::compareTo))
            .thenComparing((Function f) -> f != null ? f.getName() : null,
                    Comparator.nullsLast(String::compareTo));

    private static final Comparator<Context> CONTEXT_ORDER = Comparator
            .comparing(ResolvedCallSiteIndex::toContextId, Comparator.nullsLast(ContextId::compareTo))
            .thenComparing((Context c) -> c != null ? c.getFunction() : null,
                    Comparator.nullsLast(FUNCTION_ORDER));

    private final RunSession runSession;
    private final FrozenPcodeView pcodeView;
    private final CallGraph callGraph;
    private final Function entryFunction;
    private final Context entryContext;
    private final Map<Function, CFG> cfgs;
    private final List<Context> contexts;
    private final Map<ContextId, Context> contextsById;
    private final Map<Function, List<Context>> contextsByFunction;
    private final Map<FunctionId, List<Context>> contextsByFunctionId;
    private final Map<Context, Set<Context>> returnEdges;
    private final ResolvedCallSiteIndex resolvedCallSiteIndex;
    private final UnresolvedControlFlowLedger unresolvedControlFlowLedger;
    private final ReadOnlyRunContext readOnlyRunContext;

    private FrozenNativeFacts(
            RunSession runSession,
            FrozenPcodeView pcodeView,
            CallGraph callGraph,
            Function entryFunction,
            Context entryContext,
            Map<Function, CFG> cfgs,
            List<Context> contexts,
            Map<ContextId, Context> contextsById,
            Map<Function, List<Context>> contextsByFunction,
            Map<FunctionId, List<Context>> contextsByFunctionId,
            Map<Context, Set<Context>> returnEdges,
            ResolvedCallSiteIndex resolvedCallSiteIndex,
            UnresolvedControlFlowLedger unresolvedControlFlowLedger,
            ReadOnlyRunContext readOnlyRunContext) {
        this.runSession = runSession;
        this.pcodeView = pcodeView;
        this.callGraph = callGraph;
        this.entryFunction = entryFunction;
        this.entryContext = entryContext;
        this.cfgs = cfgs;
        this.contexts = contexts;
        this.contextsById = contextsById;
        this.contextsByFunction = contextsByFunction;
        this.contextsByFunctionId = contextsByFunctionId;
        this.returnEdges = returnEdges;
        this.resolvedCallSiteIndex = resolvedCallSiteIndex;
        this.unresolvedControlFlowLedger = unresolvedControlFlowLedger;
        this.readOnlyRunContext = readOnlyRunContext;
    }

    /**
     * Freezes post-convergence solver artifacts into an immutable {@link FrozenNativeFacts} snapshot,
     * automatically collecting {@link CFG}s for all converged functions.
     */
    public static FrozenNativeFacts freeze(
            RunSession runSession,
            FrozenPcodeView pcodeView,
            CallGraph callGraph,
            Function entryFunction,
            Context entryContext,
            ResolvedCallSiteIndex resolvedCallSiteIndex,
            UnresolvedControlFlowLedger unresolvedControlFlowLedger,
            ReadOnlyRunContext readOnlyRunContext) {
        return freeze(
                runSession,
                pcodeView,
                callGraph,
                entryFunction,
                entryContext,
                null,
                resolvedCallSiteIndex,
                unresolvedControlFlowLedger,
                readOnlyRunContext);
    }

    /**
     * Freezes post-convergence solver artifacts into an immutable {@link FrozenNativeFacts} snapshot.
     */
    public static FrozenNativeFacts freeze(
            RunSession runSession,
            FrozenPcodeView pcodeView,
            CallGraph callGraph,
            Function entryFunction,
            Context entryContext,
            Map<Function, CFG> explicitCfgs,
            ResolvedCallSiteIndex resolvedCallSiteIndex,
            UnresolvedControlFlowLedger unresolvedControlFlowLedger,
            ReadOnlyRunContext readOnlyRunContext) {
        Objects.requireNonNull(pcodeView, "pcodeView");
        Objects.requireNonNull(callGraph, "callGraph");
        Objects.requireNonNull(entryFunction, "entryFunction");
        Objects.requireNonNull(entryContext, "entryContext");
        Objects.requireNonNull(resolvedCallSiteIndex, "resolvedCallSiteIndex");
        Objects.requireNonNull(unresolvedControlFlowLedger, "unresolvedControlFlowLedger");
        Objects.requireNonNull(readOnlyRunContext, "readOnlyRunContext");

        ResolvedCallSiteIndex frozenCalls = resolvedCallSiteIndex.frozenCopy();
        UnresolvedControlFlowLedger frozenLedger = unresolvedControlFlowLedger.frozenCopy();

        List<Context> sortedContexts = new ArrayList<>();
        for (Context ctx : Context.getPool().keySet()) {
            if (ctx != null) {
                sortedContexts.add(ctx);
            }
        }
        if (!sortedContexts.contains(entryContext)) {
            sortedContexts.add(entryContext);
        }
        sortedContexts.sort(CONTEXT_ORDER);

        Map<ContextId, Context> byId = new LinkedHashMap<>();
        Map<Function, List<Context>> byFn = new LinkedHashMap<>();
        Map<FunctionId, List<Context>> byFnId = new LinkedHashMap<>();
        Set<Function> cfgFunctions = new LinkedHashSet<>();
        cfgFunctions.add(entryFunction);

        for (Context ctx : sortedContexts) {
            ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
            if (ctxId != null) {
                byId.put(ctxId, ctx);
            }
            Function fn = ctx.getFunction();
            if (fn != null) {
                cfgFunctions.add(fn);
                byFn.computeIfAbsent(fn, ignored -> new ArrayList<>()).add(ctx);
                FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
                if (fnId != null) {
                    byFnId.computeIfAbsent(fnId, ignored -> new ArrayList<>()).add(ctx);
                }
            }
        }
        for (Set<ResolvedCallTarget> targets : frozenCalls.entries().values()) {
            for (ResolvedCallTarget target : targets) {
                if (target.callee() != null && !target.callee().isExternal()) {
                    cfgFunctions.add(target.callee());
                }
            }
        }

        Map<Function, CFG> cfgSnapshot = new LinkedHashMap<>();
        if (explicitCfgs != null) {
            List<Function> explicitKeys = new ArrayList<>(explicitCfgs.keySet());
            explicitKeys.sort(FUNCTION_ORDER);
            for (Function fn : explicitKeys) {
                CFG cfg = explicitCfgs.get(fn);
                if (fn != null && cfg != null) {
                    cfgSnapshot.put(fn, cfg);
                }
            }
        } else {
            List<Function> sortedCfgFns = new ArrayList<>(cfgFunctions);
            sortedCfgFns.sort(FUNCTION_ORDER);
            for (Function fn : sortedCfgFns) {
                if (fn != null) {
                    cfgSnapshot.put(fn, CFG.getCFG(fn));
                }
            }
        }

        Map<Function, List<Context>> frozenByFn = new LinkedHashMap<>();
        for (Map.Entry<Function, List<Context>> e : byFn.entrySet()) {
            frozenByFn.put(e.getKey(), Collections.unmodifiableList(e.getValue()));
        }
        Map<FunctionId, List<Context>> frozenByFnId = new LinkedHashMap<>();
        for (Map.Entry<FunctionId, List<Context>> e : byFnId.entrySet()) {
            frozenByFnId.put(e.getKey(), Collections.unmodifiableList(e.getValue()));
        }

        ContextTransitionTable transitionTable = ContextTransitionTable.getInstance();
        Map<Context, Set<Context>> returnEdgeSnapshot = new LinkedHashMap<>();
        List<Context> calleeKeys = new ArrayList<>(transitionTable.getCalleeContexts());
        calleeKeys.sort(CONTEXT_ORDER);
        for (Context calleeCtx : calleeKeys) {
            Set<Context> callers = transitionTable.getCallers(calleeCtx);
            if (callers != null && !callers.isEmpty()) {
                List<Context> sortedCallers = new ArrayList<>(callers);
                sortedCallers.sort(CONTEXT_ORDER);
                returnEdgeSnapshot.put(calleeCtx, Collections.unmodifiableSet(new LinkedHashSet<>(sortedCallers)));
            }
        }

        return new FrozenNativeFacts(
                runSession,
                pcodeView,
                callGraph,
                entryFunction,
                entryContext,
                Collections.unmodifiableMap(cfgSnapshot),
                Collections.unmodifiableList(sortedContexts),
                Collections.unmodifiableMap(byId),
                Collections.unmodifiableMap(frozenByFn),
                Collections.unmodifiableMap(frozenByFnId),
                Collections.unmodifiableMap(returnEdgeSnapshot),
                frozenCalls,
                frozenLedger,
                readOnlyRunContext);
    }

    public RunSession runSession() {
        return runSession;
    }

    public FrozenPcodeView pcodeView() {
        return pcodeView;
    }

    public CallGraph callGraph() {
        return callGraph;
    }

    public Function entryFunction() {
        return entryFunction;
    }

    public Context entryContext() {
        return entryContext;
    }

    public Map<Function, CFG> cfgs() {
        return cfgs;
    }

    public CFG cfg(Function function) {
        return function == null ? null : cfgs.get(function);
    }

    public List<Context> contexts() {
        return contexts;
    }

    public Context context(ContextId contextId) {
        return contextId == null ? null : contextsById.get(contextId);
    }

    public List<Context> contextsForFunction(Function function) {
        if (function == null) {
            return List.of();
        }
        return contextsByFunction.getOrDefault(function, List.of());
    }

    public List<Context> contextsForFunctionId(FunctionId functionId) {
        if (functionId == null) {
            return List.of();
        }
        return contextsByFunctionId.getOrDefault(functionId, List.of());
    }

    public Map<Context, Set<Context>> returnEdges() {
        return returnEdges;
    }

    public Set<Context> callersOf(Context calleeContext) {
        if (calleeContext == null) {
            return Collections.emptySet();
        }
        return returnEdges.getOrDefault(calleeContext, Collections.emptySet());
    }

    public ResolvedCallSiteIndex resolvedCallSiteIndex() {
        return resolvedCallSiteIndex;
    }

    public UnresolvedControlFlowLedger unresolvedControlFlowLedger() {
        return unresolvedControlFlowLedger;
    }

    public ReadOnlyRunContext readOnlyRunContext() {
        return readOnlyRunContext;
    }
}
