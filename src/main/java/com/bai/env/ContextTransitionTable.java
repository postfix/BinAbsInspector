package com.bai.env;

import com.bai.util.GlobalState;
import ghidra.program.model.address.Address;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * Maintains explicit {@code (calleeContext -> Set<callerContext>)} interprocedural return edges
 * (§6.3), replacing legacy slot-0 wildcard call-string matching while bridging legacy callers
 * until Wave 2C migrates {@code PcodeVisitor}.
 */
public class ContextTransitionTable {

    /**
     * Legacy call-string comparator retained solely for deprecated {@code add(Address, Context)} /
     * {@code get(Address, long[])} callers prior to Wave 2C migration.
     */
    @Deprecated
    protected class CallStringComparator implements Comparator<long[]> {

        @Override
        public int compare(long[] callString1, long[] callString2) {
            int k = GlobalState.config != null ? GlobalState.config.getCallStringK() : callString1.length;
            for (int i = k - 1; i >= 0; i--) {
                if (callString1[i] > callString2[i]) {
                    return 1;
                } else if (callString1[i] < callString2[i]) {
                    return -1;
                }
            }
            return 0;
        }
    }

    private final Map<Context, Set<Context>> returnEdges = new LinkedHashMap<>();
    private final Map<Address, TreeSet<long[]>> legacyTransitionMap = new HashMap<>();

    /**
     * Records an explicit return edge from {@code calleeContext} back to {@code callerContext}.
     */
    public void addEdge(Context calleeContext, Context callerContext) {
        Objects.requireNonNull(calleeContext, "calleeContext");
        Objects.requireNonNull(callerContext, "callerContext");
        returnEdges.computeIfAbsent(calleeContext, ignored -> new LinkedHashSet<>()).add(callerContext);
    }

    /**
     * Returns an unmodifiable set of explicit caller contexts registered for {@code calleeContext}.
     */
    public Set<Context> getCallers(Context calleeContext) {
        if (calleeContext == null) {
            return Collections.emptySet();
        }
        Set<Context> callers = returnEdges.get(calleeContext);
        if (callers == null || callers.isEmpty()) {
            return Collections.emptySet();
        }
        return Collections.unmodifiableSet(callers);
    }

    /**
     * Returns {@code true} if an explicit return edge {@code calleeContext -> callerContext} exists.
     */
    public boolean hasEdge(Context calleeContext, Context callerContext) {
        if (calleeContext == null || callerContext == null) {
            return false;
        }
        Set<Context> callers = returnEdges.get(calleeContext);
        return callers != null && callers.contains(callerContext);
    }

    /**
     * Returns an unmodifiable view of all callee contexts with recorded return edges.
     */
    public Set<Context> getCalleeContexts() {
        return Collections.unmodifiableSet(returnEdges.keySet());
    }

    /**
     * Legacy call-site registration bridge retained for unmigrated {@code PcodeVisitor} callers.
     *
     * @deprecated Use {@link #addEdge(Context, Context)} instead.
     */
    @Deprecated
    public void add(Address callSite, Context currentContext) {
        long[] currentCallString = currentContext.getCallString();
        TreeSet<long[]> callStringSet = legacyTransitionMap.get(callSite);
        if (callStringSet == null) {
            callStringSet = new TreeSet<>(new CallStringComparator());
            legacyTransitionMap.put(callSite, callStringSet);
        }
        callStringSet.add(currentCallString);
    }

    /**
     * Legacy call-string lookup bridge retained for unmigrated {@code PcodeVisitor} callers.
     *
     * @deprecated Use {@link #getCallers(Context)} instead.
     */
    @Deprecated
    public Set<long[]> get(Address callSite, long[] callString) {
        int k = GlobalState.config != null ? GlobalState.config.getCallStringK() : callString.length;
        long[] lower = callString;
        long[] upper = new long[k];
        for (int i = k - 1; i >= 0; i--) {
            upper[i] = (callString[i] == 0) ? Long.MAX_VALUE : callString[i];
        }
        TreeSet<long[]> callStringSet = legacyTransitionMap.get(callSite);
        if (callStringSet != null) {
            Set<long[]> res = callStringSet.subSet(lower, true, upper, true);
            if (!res.isEmpty()) {
                return res;
            }
        }
        return null;
    }

    protected static ContextTransitionTable ctxTrans = new ContextTransitionTable();

    /**
     * Accessor for the singleton context transition record.
     */
    public static ContextTransitionTable getInstance() {
        return ctxTrans;
    }

    /**
     * Clears all recorded context return edges.
     *
     * @hidden
     */
    public static void reset() {
        ctxTrans.returnEdges.clear();
        ctxTrans.legacyTransitionMap.clear();
    }
}
