package com.bai.env;

import com.bai.env.region.Heap;
import com.bai.env.region.Heap.HeapRegionId;
import ghidra.program.model.address.Address;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable per-{@link AbsEnv} heap lifetime and byte-size map decoupling mutable allocation
 * state from {@link Heap} region identity (§6.2).
 */
public final class HeapStateMap {

    /**
     * Path-sensitive heap chunk lifetime lattice: {@code ALLOCATED ⊔ FREED = MAY_BE_FREED}.
     */
    public enum LifetimeState {
        ALLOCATED,
        FREED,
        MAY_BE_FREED,
        UNKNOWN;

        /**
         * Monotonic lattice join of two {@link LifetimeState} values.
         */
        public LifetimeState join(LifetimeState other) {
            Objects.requireNonNull(other, "other");
            if (this == other) {
                return this;
            }
            if (this == UNKNOWN || other == UNKNOWN) {
                return UNKNOWN;
            }
            if (this == MAY_BE_FREED || other == MAY_BE_FREED) {
                return MAY_BE_FREED;
            }
            return MAY_BE_FREED;
        }
    }

    /**
     * Alias for {@link LifetimeState#ALLOCATED}.
     */
    public static final LifetimeState ALIVE = LifetimeState.ALLOCATED;

    /**
     * Immutable per-chunk lifetime and known allocation size descriptor.
     */
    public record HeapDescriptor(LifetimeState state, long knownSize, Address freeSite) {

        /**
         * Sentinel indicating unknown heap chunk byte size.
         */
        public static final long UNKNOWN_SIZE = Heap.UNKNOWN_SIZE;

        public HeapDescriptor {
            Objects.requireNonNull(state, "state");
            if (knownSize < UNKNOWN_SIZE) {
                knownSize = UNKNOWN_SIZE;
            }
        }

        public boolean isAlive() {
            return state == LifetimeState.ALLOCATED;
        }

        public boolean isAllocated() {
            return state == LifetimeState.ALLOCATED;
        }

        public boolean isFreed() {
            return state == LifetimeState.FREED;
        }

        public boolean mayBeFreed() {
            return state == LifetimeState.FREED || state == LifetimeState.MAY_BE_FREED;
        }

        public boolean hasKnownSize() {
            return knownSize >= 0L;
        }

        /**
         * Joins two descriptors monotonically across state, known size, and free site.
         */
        public HeapDescriptor join(HeapDescriptor other) {
            Objects.requireNonNull(other, "other");
            LifetimeState joinedState = this.state.join(other.state);
            long joinedSize = (this.knownSize >= 0L && this.knownSize == other.knownSize)
                    ? this.knownSize
                    : UNKNOWN_SIZE;
            Address joinedFreeSite = Objects.equals(this.freeSite, other.freeSite)
                    ? this.freeSite
                    : null;
            return new HeapDescriptor(joinedState, joinedSize, joinedFreeSite);
        }
    }

    /**
     * Empty {@link HeapStateMap}.
     */
    public static final HeapStateMap EMPTY = new HeapStateMap(Collections.emptyMap());

    private final Map<HeapRegionId, HeapDescriptor> descriptors;

    private HeapStateMap(Map<HeapRegionId, HeapDescriptor> descriptors) {
        this.descriptors = descriptors;
    }

    public boolean isEmpty() {
        return descriptors.isEmpty();
    }

    public int size() {
        return descriptors.size();
    }

    /**
     * Records a live allocation for {@code heap} with {@code knownSize} (or {@link HeapDescriptor#UNKNOWN_SIZE}).
     */
    public HeapStateMap allocate(Heap heap, long knownSize) {
        Objects.requireNonNull(heap, "heap");
        long normalizedSize = knownSize >= 0L ? knownSize : HeapDescriptor.UNKNOWN_SIZE;
        return put(heap.getRegionId(), new HeapDescriptor(LifetimeState.ALLOCATED, normalizedSize, null));
    }

    /**
     * Transitions {@code heap} to {@link LifetimeState#FREED}, preserving any previously known allocation size.
     */
    public HeapStateMap markFreed(Heap heap, Address freeSite) {
        Objects.requireNonNull(heap, "heap");
        HeapRegionId id = heap.getRegionId();
        HeapDescriptor existing = descriptors.get(id);
        long knownSize = existing != null ? existing.knownSize() : HeapDescriptor.UNKNOWN_SIZE;
        return put(id, new HeapDescriptor(LifetimeState.FREED, knownSize, freeSite));
    }

    /**
     * Returns an updated {@link HeapStateMap} binding {@code id} to {@code descriptor}.
     */
    public HeapStateMap put(HeapRegionId id, HeapDescriptor descriptor) {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(descriptor, "descriptor");
        HeapDescriptor current = descriptors.get(id);
        if (descriptor.equals(current)) {
            return this;
        }
        Map<HeapRegionId, HeapDescriptor> next = new LinkedHashMap<>(descriptors);
        next.put(id, descriptor);
        return new HeapStateMap(Collections.unmodifiableMap(next));
    }

    public HeapStateMap put(Heap heap, HeapDescriptor descriptor) {
        Objects.requireNonNull(heap, "heap");
        return put(heap.getRegionId(), descriptor);
    }

    public HeapDescriptor get(Heap heap) {
        return heap == null ? null : descriptors.get(heap.getRegionId());
    }

    public HeapDescriptor get(HeapRegionId id) {
        return id == null ? null : descriptors.get(id);
    }

    public boolean contains(Heap heap) {
        return heap != null && descriptors.containsKey(heap.getRegionId());
    }

    public Set<HeapRegionId> keySet() {
        return descriptors.keySet();
    }

    public Map<HeapRegionId, HeapDescriptor> asMap() {
        return descriptors;
    }

    /**
     * Monotonically joins this {@link HeapStateMap} with {@code other}.
     */
    public HeapStateMap join(HeapStateMap other) {
        Objects.requireNonNull(other, "other");
        if (this == other || other.isEmpty()) {
            return this;
        }
        if (this.isEmpty()) {
            return other;
        }
        Map<HeapRegionId, HeapDescriptor> merged = new LinkedHashMap<>(this.descriptors);
        boolean changed = false;
        for (Map.Entry<HeapRegionId, HeapDescriptor> entry : other.descriptors.entrySet()) {
            HeapRegionId key = entry.getKey();
            HeapDescriptor rhsDesc = entry.getValue();
            HeapDescriptor lhsDesc = merged.get(key);
            if (lhsDesc == null) {
                merged.put(key, rhsDesc);
                changed = true;
            } else {
                HeapDescriptor joinedDesc = lhsDesc.join(rhsDesc);
                if (!joinedDesc.equals(lhsDesc)) {
                    merged.put(key, joinedDesc);
                    changed = true;
                }
            }
        }
        return changed ? new HeapStateMap(Collections.unmodifiableMap(merged)) : this;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof HeapStateMap other)) {
            return false;
        }
        return descriptors.equals(other.descriptors);
    }

    @Override
    public int hashCode() {
        return descriptors.hashCode();
    }

    @Override
    public String toString() {
        return descriptors.toString();
    }
}
