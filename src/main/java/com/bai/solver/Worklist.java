package com.bai.solver;

import ghidra.program.model.address.Address;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.PriorityQueue;

/**
 * WTO-ordered intraprocedural address priority queue that tracks CFG generation changes.
 */
public class Worklist extends PriorityQueue<Address> {

    private static final long serialVersionUID = 1L;

    /**
     * Comparator for WTO order in intraprocedural worklist with deterministic {@link Address} tie-breaking.
     */
    private static final class WtoComparator implements Comparator<Address> {
        private final CFG cfg;

        private WtoComparator(CFG cfg) {
            this.cfg = cfg;
        }

        @Override
        public int compare(Address addr0, Address addr1) {
            if (Objects.equals(addr0, addr1)) {
                return 0;
            }
            if (addr0 == null) {
                return -1;
            }
            if (addr1 == null) {
                return 1;
            }
            Map<Address, Integer> wtoMap = cfg.getWTOMap();
            Integer order0 = wtoMap != null ? wtoMap.get(addr0) : null;
            Integer order1 = wtoMap != null ? wtoMap.get(addr1) : null;
            if (order0 != null && order1 != null) {
                int cmp = Integer.compare(order0, order1);
                if (cmp != 0) {
                    return cmp;
                }
                return addr0.compareTo(addr1);
            }
            if (order0 != null) {
                return -1;
            }
            if (order1 != null) {
                return 1;
            }
            return addr0.compareTo(addr1);
        }
    }

    private final CFG cfg;
    private long lastSeenGeneration;

    /**
     * Creates a worklist backed by {@code cfg}, safely supporting empty CFGs.
     */
    public Worklist(CFG cfg) {
        super(Math.max(1, Objects.requireNonNull(cfg, "cfg").getSum()), new WtoComparator(cfg));
        this.cfg = cfg;
        this.lastSeenGeneration = cfg.getGeneration();
    }

    private void refreshIfNeeded() {
        long currentGeneration = cfg.getGeneration();
        if (currentGeneration != lastSeenGeneration) {
            cfg.getWTOMap();
            if (!isEmpty()) {
                List<Address> snapshot = new ArrayList<>(this);
                super.clear();
                super.addAll(snapshot);
            }
            lastSeenGeneration = currentGeneration;
        }
    }

    /**
     * Push a non-duplicate address.
     */
    public void push(Address addr) {
        Objects.requireNonNull(addr, "addr");
        refreshIfNeeded();
        if (!super.contains(addr)) {
            super.add(addr);
        }
    }

    /**
     * Pop the minimum-WTO head element, or {@code null} if empty.
     */
    public Address pop() {
        refreshIfNeeded();
        return super.poll();
    }

    @Override
    public Address peek() {
        refreshIfNeeded();
        return super.peek();
    }
}
