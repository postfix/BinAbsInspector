package com.bai.solver;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Call graph rooted at an entry {@link Function} with deterministic edge ordering.
 */
public class CallGraph extends GraphBase<Function> {

    private static final Comparator<Function> FUNCTION_ORDER = Comparator
            .comparing((Function f) -> f.getEntryPoint(), Comparator.nullsLast(Address::compareTo))
            .thenComparing(Function::getName, Comparator.nullsLast(String::compareTo));

    private final Function entryFunction;

    private static final Map<Function, CallGraph> pool = new HashMap<>();

    /**
     * @hidden
     * Reset the CallGraph pool.
     */
    public static void resetPool() {
        pool.clear();
    }

    /**
     * Returns the CallGraph for the given function built from Ghidra call references.
     * If the CallGraph does not exist, a new one will be created.
     *
     * @param f The function to get the CallGraph for.
     * @return The CallGraph for the given function f.
     */
    public static CallGraph getCallGraph(Function f) {
        Objects.requireNonNull(f, "entryFunction");
        CallGraph existing = pool.get(f);
        if (existing != null) {
            return existing;
        }
        CallGraph callGraph = new CallGraph(f);
        pool.put(f, callGraph);
        return callGraph;
    }

    /**
     * Explicit factory for Ghidra reference-derived call graphs.
     */
    public static CallGraph fromGhidraReferences(Function entryFunction) {
        return getCallGraph(entryFunction);
    }

    /**
     * Constructs an unpooled CallGraph from resolved native call transitions using deterministic edge ordering.
     */
    public static CallGraph fromNativeTransitions(
            Function entryFunction,
            Map<Function, ? extends Collection<Function>> transitions) {
        Objects.requireNonNull(entryFunction, "entryFunction");
        Objects.requireNonNull(transitions, "transitions");
        return new CallGraph(entryFunction, transitions);
    }

    /**
     * Initialize a CallGraph from Ghidra called-function references rooted at {@code entryFunction}.
     */
    private CallGraph(Function entryFunction) {
        this.entryFunction = Objects.requireNonNull(entryFunction, "entryFunction");
        Deque<Function> workList = new ArrayDeque<>();
        Set<Function> visited = new HashSet<>();
        workList.add(entryFunction);
        visited.add(entryFunction);
        while (!workList.isEmpty()) {
            Function front = workList.remove();
            Set<Function> rawSuccs = front.getCalledFunctions(TaskMonitor.DUMMY);
            if (rawSuccs == null || rawSuccs.isEmpty()) {
                continue;
            }
            List<Function> sortedSuccs = new ArrayList<>();
            for (Function succ : rawSuccs) {
                if (succ != null) {
                    sortedSuccs.add(succ);
                }
            }
            sortedSuccs.sort(FUNCTION_ORDER);
            for (Function succ : sortedSuccs) {
                addEdge(front, succ);
                if (visited.add(succ)) {
                    workList.add(succ);
                }
            }
        }
    }

    /**
     * Initialize a CallGraph from an explicit native transition adjacency map.
     */
    private CallGraph(Function entryFunction, Map<Function, ? extends Collection<Function>> transitions) {
        this.entryFunction = entryFunction;
        addNode(entryFunction);
        List<Function> callers = new ArrayList<>();
        for (Function caller : transitions.keySet()) {
            if (caller != null) {
                callers.add(caller);
            }
        }
        callers.sort(FUNCTION_ORDER);
        for (Function caller : callers) {
            Collection<Function> rawCallees = transitions.get(caller);
            if (rawCallees == null || rawCallees.isEmpty()) {
                continue;
            }
            List<Function> sortedCallees = new ArrayList<>();
            for (Function callee : rawCallees) {
                if (callee != null) {
                    sortedCallees.add(callee);
                }
            }
            sortedCallees.sort(FUNCTION_ORDER);
            for (Function callee : sortedCallees) {
                addEdge(caller, callee);
            }
        }
    }

    /**
     * Returns the entry function for this call graph.
     */
    public Function getEntryFunction() {
        return entryFunction;
    }

    /**
     * @hidden
     */
    @Override
    public boolean equals(Object obj) {
        return super.equals(obj);
    }

    /**
     * @hidden
     */
    @Override
    public int hashCode() {
        return entryFunction.hashCode();
    }
}
