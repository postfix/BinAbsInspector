package com.bai.env.region;

import ghidra.program.model.listing.Function;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Local (stack) region.
 * Represent stack memory for each function.
 */
public class Local extends RegionBase {

    /**
     * Sentinel indicating intra-frame sub-object extents are unknown for {@code Local} slots.
     */
    public static final long UNKNOWN_OBJECT_EXTENT = -1L;

    private final Function function;

    private static final Map<Function, Local> pool = new HashMap<>();

    /**
     * @hidden
     */
    public static final int DEFAULT_SIZE = 0x2800;

    private Local(Function function) {
        super(TYPE_LOCAL, DEFAULT_SIZE);
        this.function = Objects.requireNonNull(function, "function");
    }

    /**
     * Getter for the function of this Local region
     */
    public Function getFunction() {
        return function;
    }

    /**
     * Returns the tracked stack frame extent in bytes.
     */
    public long getFrameExtent() {
        return getSize();
    }

    /**
     * Updates the tracked stack frame extent in bytes.
     */
    public void setFrameExtent(long frameExtent) {
        setSize(frameExtent);
    }

    /**
     * Returns {@link #UNKNOWN_OBJECT_EXTENT} because Raw P-code stack slots lack intra-frame object bounds.
     */
    public long getKnownObjectExtent() {
        return UNKNOWN_OBJECT_EXTENT;
    }

    @Override
    public void setSize(long size) {
        if (size < 0) {
            throw new IllegalArgumentException("Local frame size must be >= 0, got: " + size);
        }
        super.setSize(size);
    }

    /**
     * @hidden
     */
    @Override
    public boolean equals(Object rhs) {
        if (this == rhs) {
            return true;
        }

        if (rhs instanceof Local other) {
            return this.function == other.function || Objects.equals(this.function, other.function);
        }

        return false;
    }

    /**
     * @hidden
     */
    @Override
    public int hashCode() {
        return Objects.hashCode(function);
    }

    /**
     * @hidden
     */
    public static void resetPool() {
        pool.clear();
    }

    /**
     * Create a Local region for a given function
     */
    public static Local getLocal(Function function) {
        Objects.requireNonNull(function, "function");
        Local oldLocal = pool.get(function);
        if (oldLocal != null) {
            return oldLocal;
        }
        Local newLocal = new Local(function);
        pool.put(function, newLocal);
        return newLocal;
    }

}
