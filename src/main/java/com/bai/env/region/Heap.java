package com.bai.env.region;

import com.bai.env.Context;
import ghidra.program.model.address.Address;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import org.apache.commons.lang3.tuple.ImmutableTriple;

/**
 * Heap region.
 * Allocation site sensitive with malloc context; mutable lifetime/size is tracked per-AbsEnv in
 * {@code HeapStateMap} while legacy size/validity accessors remain bridged for unmigrated callers.
 */
public class Heap extends RegionBase {

    /**
     * Sentinel indicating unknown allocation byte extent.
     */
    public static final long UNKNOWN_SIZE = -1L;

    /**
     * Immutable allocation-site and context identity key decoupled from mutable lifetime/size.
     */
    public record HeapRegionId(Address siteAddress, Context context) {

        public HeapRegionId {
            Objects.requireNonNull(siteAddress, "siteAddress");
        }
    }

    private final Address allocAddress;

    private final Context context;

    private final HeapRegionId regionId;

    private boolean valid;

    private Address freeSite = null;

    private static final Map<ImmutableTriple<Address, Context, Boolean>, Heap> pool = new HashMap<>();

    /**
     * @hidden
     */
    public static final int DEFAULT_SIZE = 0x6400000;

    private Heap(Address allocAddress, Context context, boolean valid) {
        super(TYPE_HEAP, DEFAULT_SIZE); // 100MB default
        this.allocAddress = Objects.requireNonNull(allocAddress, "allocAddress");
        this.context = context;
        this.regionId = new HeapRegionId(this.allocAddress, this.context);
        this.valid = valid;
    }

    /**
     * Returns the immutable {@link HeapRegionId} decoupling site/context identity from lifetime and size.
     */
    public HeapRegionId getRegionId() {
        return regionId;
    }

    /**
     * Returns the allocation-site address for this heap region.
     */
    public Address getSiteAddress() {
        return allocAddress;
    }

    /**
     * Getter for heap context of this Heap region
     */
    public Context getContext() {
        return context;
    }

    /**
     * Getter for allocation site of this Heap region
     */
    public Address getAllocAddress() {
        return allocAddress;
    }

    /**
     * Getter for deallocation site for a freed Heap region
     */
    public Address getFreeSite() {
        if (valid) {
            throw new IllegalStateException("Cannot read freeSite of valid Heap region: " + this);
        }
        return freeSite;
    }

    private void setFreeSite(Address addr) {
        Objects.requireNonNull(addr, "addr");
        if (valid) {
            throw new IllegalStateException("Cannot set freeSite on valid Heap region: " + this);
        }
        freeSite = addr;
    }

    /**
     * Getter for the legacy validity of this Heap region.
     * Prefer {@code HeapStateMap} in {@code AbsEnv} for path-sensitive lifetime state.
     */
    public boolean isValid() {
        return valid;
    }

    /**
     * Convert this Heap region into a corresponding freed Heap region with a deallocation address provided.
     * Legacy bridge method retained for unmigrated function models; new code tracks freed state in {@code HeapStateMap}.
     */
    public Heap toInvalid(Address addr) {
        if (valid) {
            Heap invalidHeap = getHeap(allocAddress, context, 0, false);
            invalidHeap.setFreeSite(addr);
            return invalidHeap;
        }
        return this;
    }

    /**
     * @hidden
     */
    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }

        if (other instanceof Heap heap) {
            return Objects.equals(this.allocAddress, heap.allocAddress)
                    && Objects.equals(this.context, heap.context)
                    && this.valid == heap.valid;
        }

        return false;
    }

    /**
     * @hidden
     */
    @Override
    public int hashCode() {
        return Objects.hash(allocAddress, context, valid);
    }

    /**
     * @hidden
     */
    public static void resetPool() {
        pool.clear();
    }

    /**
     * Returns the canonical {@link Heap} region for the given allocation site and context.
     */
    public static Heap getHeap(Address allocSite, Context context) {
        return getHeap(allocSite, context, true);
    }

    /**
     * Factory method to create a Heap region
     * @param allocSite Allocation site for this Heap region
     * @param context Heap context for this Heap region
     * @param valid Flag to indicate if this Heap region is allocated or freed
     * @return Created Heap region
     */
    public static Heap getHeap(Address allocSite, Context context, boolean valid) {
        ImmutableTriple<Address, Context, Boolean> key = new ImmutableTriple<>(allocSite, context, valid);
        Heap oldHeap = pool.get(key);
        if (oldHeap != null) {
            return oldHeap;
        }
        Heap newHeap = new Heap(allocSite, context, valid);
        pool.put(key, newHeap);
        return newHeap;
    }

    /**
     * Factory method to create a Heap region
     * @param allocSite Allocation site for this Heap region
     * @param context Heap context for this Heap region
     * @param size Length for this Heap region
     * @param valid Flag to indicate if this Heap region is allocated or freed
     * @return Created Heap region
     */
    public static Heap getHeap(Address allocSite, Context context, long size, boolean valid) {
        Heap res = getHeap(allocSite, context, valid);
        if (size < DEFAULT_SIZE) {
            res.setSize(size);
        } else {
            res.setSize(DEFAULT_SIZE);
        }
        return res;
    }

}
