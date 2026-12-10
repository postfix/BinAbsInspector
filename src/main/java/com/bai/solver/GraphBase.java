package com.bai.solver;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Directed graph base storing sequential node IDs, deterministic adjacency, and structural generation.
 */
public abstract class GraphBase<T> {

    /**
     * Whether the graph has unconsumed structural changes.
     */
    protected boolean changed = false;

    /**
     * Map node's value to Node.
     */
    private final Map<T, Node> nodeMap = new LinkedHashMap<>();

    /**
     * Nodes explicitly registered via {@link #addNode(Object)} or {@link #getNode(Object)}.
     */
    private final Set<T> explicitNodes = new LinkedHashSet<>();

    /**
     * Map id to node.
     */
    protected final Map<Integer, T> idToNodeMap = new LinkedHashMap<>();

    /**
     * Map node to id.
     */
    protected final Map<T, Integer> nodeToIdMap = new LinkedHashMap<>();

    /**
     * Used for depth-first numbering.
     */
    protected int num = 0;

    /**
     * Monotonically increasing node-ID allocator / high-water mark.
     */
    protected int sum = 0;

    /**
     * Monotonic counter incremented on every structural mutation.
     */
    private long generation = 0L;

    /**
     * Array indexed by node ID holding depth-first numbering during WTO traversal.
     */
    protected int[] depthFirstNums = null;

    protected class Node {

        private final T value;

        /**
         * The predecessors of this node.
         */
        private final Set<T> in = new LinkedHashSet<>();

        /**
         * The successors of this node.
         */
        private final Set<T> out = new LinkedHashSet<>();

        /**
         * Create a node from the given parameter.
         */
        public Node(T value) {
            this.value = value;
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof GraphBase<?>.Node)) {
                return false;
            }
            GraphBase<?>.Node other = (GraphBase<?>.Node) obj;
            return Objects.equals(value, other.value);
        }

        @Override
        public int hashCode() {
            return value != null ? value.hashCode() : 0;
        }
    }

    /**
     * Returns the monotonic structural generation counter.
     */
    public long getGeneration() {
        return generation;
    }

    /**
     * Returns {@code true} if {@code value} is currently present in this graph without mutating it.
     */
    public boolean containsNode(T value) {
        return value != null && nodeMap.containsKey(value);
    }

    /**
     * Explicitly registers {@code value} as a node in the graph so it survives edge deletion when isolated.
     *
     * @return {@code true} if the node was newly added to the graph
     */
    public boolean addNode(T value) {
        if (value == null) {
            return false;
        }
        explicitNodes.add(value);
        if (nodeMap.containsKey(value)) {
            return false;
        }
        createNode(value);
        return true;
    }

    /**
     * Get an explicitly registered {@link Node} for the given value, creating it if needed.
     *
     * @param value The node's value
     * @return the graph node, or {@code null} if {@code value} is {@code null}
     */
    public Node getNode(T value) {
        if (value == null) {
            return null;
        }
        explicitNodes.add(value);
        Node existing = nodeMap.get(value);
        if (existing != null) {
            return existing;
        }
        return createNode(value);
    }

    private Node ensureNode(T value) {
        Node existing = nodeMap.get(value);
        if (existing != null) {
            return existing;
        }
        return createNode(value);
    }

    private Node createNode(T value) {
        Node res = new Node(value);
        nodeMap.put(value, res);
        idToNodeMap.put(sum, value);
        nodeToIdMap.put(value, sum);
        sum++;
        changed = true;
        generation++;
        return res;
    }

    /**
     * Create a graph edge with source and destination.
     * Implicitly creates absent endpoints without adding them to {@code explicitNodes}.
     * Leaves {@link #changed} unchanged if the edge already exists.
     *
     * @param from the source node's value
     * @param to the destination node's value
     */
    public void addEdge(T from, T to) {
        if (from == null || to == null) {
            return;
        }
        Node src = ensureNode(from);
        Node dst = ensureNode(to);
        if (src.out.contains(to)) {
            return;
        }
        src.out.add(to);
        dst.in.add(from);
        changed = true;
        generation++;
    }

    /**
     * Delete a graph edge with source and destination.
     * Prunes isolated endpoints only if they were not explicitly registered via {@link #addNode} or {@link #getNode}.
     *
     * @param from the source node's value
     * @param to the destination node's value
     */
    public void deleteEdge(T from, T to) {
        if (from == null || to == null) {
            return;
        }
        Node src = nodeMap.get(from);
        Node dst = nodeMap.get(to);
        if (src == null || dst == null) {
            return;
        }
        boolean removedOut = src.out.remove(to);
        boolean removedIn = dst.in.remove(from);
        if (!removedOut && !removedIn) {
            return;
        }
        changed = true;
        generation++;
        pruneIfImplicitAndIsolated(from, src);
        if (!Objects.equals(from, to)) {
            pruneIfImplicitAndIsolated(to, dst);
        }
    }

    /**
     * Removes {@code value} and all of its incident edges from the graph.
     * Implicit neighbors that become isolated are pruned.
     *
     * @return {@code true} if {@code value} was present and removed
     */
    public boolean removeNode(T value) {
        if (value == null) {
            return false;
        }
        Node target = nodeMap.get(value);
        if (target == null) {
            explicitNodes.remove(value);
            return false;
        }
        for (T pred : new ArrayList<>(target.in)) {
            Node predNode = nodeMap.get(pred);
            if (predNode != null) {
                predNode.out.remove(value);
                if (!Objects.equals(pred, value)) {
                    pruneIfImplicitAndIsolated(pred, predNode);
                }
            }
        }
        for (T succ : new ArrayList<>(target.out)) {
            Node succNode = nodeMap.get(succ);
            if (succNode != null) {
                succNode.in.remove(value);
                if (!Objects.equals(succ, value)) {
                    pruneIfImplicitAndIsolated(succ, succNode);
                }
            }
        }
        target.in.clear();
        target.out.clear();
        explicitNodes.remove(value);
        Integer id = nodeToIdMap.remove(value);
        if (id != null) {
            idToNodeMap.remove(id);
        }
        nodeMap.remove(value);
        changed = true;
        generation++;
        return true;
    }

    private void pruneIfImplicitAndIsolated(T value, Node node) {
        if (!explicitNodes.contains(value) && node.out.isEmpty() && node.in.isEmpty()) {
            Integer id = nodeToIdMap.remove(value);
            if (id != null) {
                idToNodeMap.remove(id);
            }
            nodeMap.remove(value);
        }
    }

    /**
     * Reset predecessor relationships of a node.
     *
     * @param node The node to be processed
     */
    public void resetPreds(T node) {
        for (T t : getPreds(node)) {
            deleteEdge(t, node);
        }
    }

    /**
     * Reset successor relationships of a node.
     *
     * @param node The node to be processed
     */
    public void resetSuccs(T node) {
        for (T t : getSuccs(node)) {
            deleteEdge(node, t);
        }
    }

    /**
     * Return a list of the node's successors without mutating the graph.
     *
     * @param value the node value
     * @return list of the node's successors (empty if absent)
     */
    public List<T> getSuccs(T value) {
        if (value == null) {
            return new ArrayList<>();
        }
        Node tmp = nodeMap.get(value);
        if (tmp == null) {
            return new ArrayList<>();
        }
        return new ArrayList<>(tmp.out);
    }

    /**
     * Return an array of the node's successors without mutating the graph.
     *
     * @param id the node's id
     * @return array of successor node IDs
     */
    protected int[] getSuccs(int id) {
        T nodeVal = idToNodeMap.get(id);
        Node tmp = nodeVal != null ? nodeMap.get(nodeVal) : null;
        if (tmp == null || tmp.out.isEmpty()) {
            return new int[0];
        }
        int[] res = new int[tmp.out.size()];
        int i = 0;
        for (T t : tmp.out) {
            Integer succId = nodeToIdMap.get(t);
            if (succId != null) {
                res[i++] = succId;
            }
        }
        if (i == res.length) {
            return res;
        }
        int[] trimmed = new int[i];
        System.arraycopy(res, 0, trimmed, 0, i);
        return trimmed;
    }

    /**
     * Return a list of the node's predecessors without mutating the graph.
     *
     * @param value the node value
     * @return list of the node's predecessors (empty if absent)
     */
    public List<T> getPreds(T value) {
        if (value == null) {
            return new ArrayList<>();
        }
        Node tmp = nodeMap.get(value);
        if (tmp == null) {
            return new ArrayList<>();
        }
        return new ArrayList<>(tmp.in);
    }

    /**
     * Return an array of the node's predecessors without mutating the graph.
     *
     * @param id the node's id
     * @return array of predecessor node IDs
     */
    protected int[] getPreds(int id) {
        T nodeVal = idToNodeMap.get(id);
        Node tmp = nodeVal != null ? nodeMap.get(nodeVal) : null;
        if (tmp == null || tmp.in.isEmpty()) {
            return new int[0];
        }
        int[] res = new int[tmp.in.size()];
        int i = 0;
        for (T t : tmp.in) {
            Integer predId = nodeToIdMap.get(t);
            if (predId != null) {
                res[i++] = predId;
            }
        }
        if (i == res.length) {
            return res;
        }
        int[] trimmed = new int[i];
        System.arraycopy(res, 0, trimmed, 0, i);
        return trimmed;
    }

    /**
     * Check reachability from {@code from} to {@code to}.
     *
     * @param from the source node
     * @param to the destination node
     * @param allowZeroLength when {@code true}, {@code isReachable(x, x, true)} is {@code true} for any node in the graph;
     *                        when {@code false}, requires a path of at least one edge (matching {@link #hasPath})
     * @return {@code true} if {@code to} is reachable from {@code from}
     */
    public boolean isReachable(T from, T to, boolean allowZeroLength) {
        if (from == null || to == null) {
            return false;
        }
        Integer src = nodeToIdMap.get(from);
        Integer dst = nodeToIdMap.get(to);
        if (src == null || dst == null) {
            return false;
        }
        if (allowZeroLength && src.equals(dst)) {
            return true;
        }
        ArrayDeque<Integer> workList = new ArrayDeque<>();
        Set<Integer> visited = new HashSet<>();
        workList.add(src);
        visited.add(src);
        while (!workList.isEmpty()) {
            int now = workList.remove();
            for (int succ : getSuccs(now)) {
                if (succ == dst) {
                    return true;
                }
                if (visited.add(succ)) {
                    workList.add(succ);
                }
            }
        }
        return false;
    }

    /**
     * Check if the graph has a non-empty directed path (length {@code >= 1}) from {@code from} to {@code to}.
     *
     * @param from The src node
     * @param to The dst node
     * @return True if it has a path from src to dst
     */
    public boolean hasPath(T from, T to) {
        return isReachable(from, to, false);
    }
}
