package com.bai.solver;

import com.bai.util.GlobalState;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.FlowType;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The intraprocedural control-flow graph of a function with generation-tracked Weak Topological Ordering (WTO).
 */
public class CFG extends GraphBase<Address> {

    private final Function f;

    private static final Map<Function, CFG> pool = new HashMap<>();

    private final Map<Address, Integer> wtoMap = new LinkedHashMap<>();

    private final Set<Integer> isInLoopSet = new LinkedHashSet<>();

    private int order;

    private long wtoGeneration = -1L;

    /**
     * Initialize a CFG of the given function {@code f}.
     */
    private CFG(Function f) {
        this.f = Objects.requireNonNull(f, "function");
        Address entry = f.getEntryPoint();
        if (entry != null) {
            addNode(entry);
            Deque<Address> worklist = new ArrayDeque<>();
            Set<Address> queuedOrVisited = new HashSet<>();
            worklist.add(entry);
            queuedOrVisited.add(entry);
            while (!worklist.isEmpty()) {
                Address cur = worklist.remove();
                Address[] succ = getFlowTargets(f, cur);
                if (succ.length != 0) {
                    for (Address elem : succ) {
                        addEdge(cur, elem);
                        if (queuedOrVisited.add(elem)) {
                            worklist.add(elem);
                        }
                    }
                } else {
                    getNode(cur);
                }
            }
        }
        if (idToNodeMap.isEmpty()) {
            wtoMap.clear();
            isInLoopSet.clear();
            order = 0;
            depthFirstNums = new int[0];
        } else {
            computeWTO();
        }
        wtoGeneration = getGeneration();
        changed = false;
    }

    /**
     * Compute Weak Topological Ordering over all currently active nodes in the graph.
     */
    private void computeWTO() {
        wtoMap.clear();
        isInLoopSet.clear();
        num = 0;
        if (idToNodeMap.isEmpty()) {
            order = 0;
            depthFirstNums = new int[0];
            return;
        }
        order = idToNodeMap.size();
        depthFirstNums = new int[sum];
        Deque<Integer> stack = new ArrayDeque<>();
        Address entry = f.getEntryPoint();
        Integer entryId = entry != null ? nodeToIdMap.get(entry) : null;
        if (entryId != null) {
            visit(entryId, stack);
        }
        for (Integer id : idToNodeMap.keySet()) {
            if (depthFirstNums[id] == 0) {
                visit(id, stack);
            }
        }
    }

    private int visit(int id, Deque<Integer> stack) {
        stack.push(id);
        num++;
        depthFirstNums[id] = num;
        int head = depthFirstNums[id];
        boolean loop = false;
        int[] succs = getSuccs(id);
        for (int e : succs) {
            int min;
            if (depthFirstNums[e] == 0) {
                min = visit(e, stack);
            } else {
                min = depthFirstNums[e];
            }
            if (min != -1 && min <= head) {
                head = min;
                loop = true;
            }
        }

        if (head == depthFirstNums[id]) {
            depthFirstNums[id] = -1;
            int elem = stack.pop();
            if (loop) {
                isInLoopSet.add(elem);
                while (elem != id) {
                    depthFirstNums[elem] = 0;
                    elem = stack.pop();
                    isInLoopSet.add(elem);
                }
                component(id, stack);
            }
            Address addr = idToNodeMap.get(id);
            if (addr != null) {
                wtoMap.put(addr, order);
            }
            order--;
            if (order < 0) {
                throw new IllegalStateException("WTO order underflow");
            }
        }
        return head;
    }

    private void component(int id, Deque<Integer> stack) {
        int[] succs = getSuccs(id);
        for (int e : succs) {
            if (depthFirstNums[e] != -1) {
                visit(e, stack);
            }
        }
    }

    /**
     * Return deterministic intraprocedural flow targets within {@code f.getBody()}.
     */
    private static Address[] getFlowTargets(Function f, Address cur) {
        if (cur == null || GlobalState.flatAPI == null) {
            return new Address[0];
        }
        Instruction inst = GlobalState.flatAPI.getInstructionAt(cur);
        if (inst == null) {
            return new Address[0];
        }
        FlowType flowType = inst.getFlowType();
        if (flowType == null) {
            return new Address[0];
        }
        AddressSetView body = f.getBody();
        Set<Address> flowTargets = new LinkedHashSet<>();

        if (flowType.isConditional() && (flowType.hasFallthrough() || !flowType.isTerminal())) {
            addValidFallthrough(flowTargets, inst, body);
        }

        if (flowType.isTerminal()) {
            return flowTargets.toArray(Address[]::new);
        }

        if (flowType.isJump()) {
            Address[] flows = inst.getFlows();
            if (flows != null) {
                for (Address flow : flows) {
                    if (flow != null && isWithinBody(body, flow)) {
                        flowTargets.add(flow);
                    }
                }
            }
        } else {
            addValidFallthrough(flowTargets, inst, body);
        }
        return flowTargets.toArray(Address[]::new);
    }

    private static void addValidFallthrough(Set<Address> flowTargets, Instruction inst, AddressSetView body) {
        Address fallThrough = inst.getFallThrough();
        if (fallThrough != null
                && isWithinBody(body, fallThrough)
                && GlobalState.flatAPI.getInstructionAt(fallThrough) != null) {
            flowTargets.add(fallThrough);
        }
    }

    private static boolean isWithinBody(AddressSetView body, Address target) {
        return body == null || body.contains(target);
    }

    /**
     * Re-compute the Weak Topological Ordering (WTO) if the graph structure or generation changed.
     */
    protected void refresh() {
        if (!changed && getGeneration() == wtoGeneration) {
            return;
        }
        computeWTO();
        wtoGeneration = getGeneration();
        changed = false;
    }

    /**
     * Get an unmodifiable Weak Topological Ordering (WTO) map for each address in this CFG.
     *
     * @return Unmodifiable WTO map for each address of this CFG
     */
    public Map<Address, Integer> getWTOMap() {
        refresh();
        return Collections.unmodifiableMap(wtoMap);
    }

    /**
     * Return the CFG for the given function. If the CFG does not exist, a new one is created and returned.
     *
     * @param f The function to get the CFG for.
     * @return The CFG for the given function f.
     */
    public static CFG getCFG(Function f) {
        Objects.requireNonNull(f, "function");
        CFG cfg = pool.get(f);
        if (cfg != null) {
            return cfg;
        }
        cfg = new CFG(f);
        pool.put(f, cfg);
        return cfg;
    }

    /**
     * @hidden
     */
    public static void resetPool() {
        pool.clear();
    }

    /**
     * Check if the given node is in a loop.
     *
     * @param node The address to check
     * @return True if the given node belongs to a loop component
     */
    public boolean isInLoop(Address node) {
        if (node == null) {
            return false;
        }
        refresh();
        Integer id = nodeToIdMap.get(node);
        return id != null && isInLoopSet.contains(id);
    }

    /**
     * Returns the function associated with this CFG.
     */
    public Function getFunction() {
        return f;
    }

    /**
     * @hidden
     */
    public int getSum() {
        return sum;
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
        return f.hashCode();
    }
}
