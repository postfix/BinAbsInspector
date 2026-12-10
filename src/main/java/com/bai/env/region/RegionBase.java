package com.bai.env.region;

import com.bai.util.GlobalState;

/**
 * The base class of all regions.
 */
public abstract class RegionBase {

    protected int kind;
    protected long size;
    protected long base;

    protected static final int TYPE_GLOBAL = 0; // valid global && const
    protected static final int TYPE_REG = 1;
    protected static final int TYPE_LOCAL = 2; // valid
    protected static final int TYPE_HEAP = 3; // valid
    protected static final int TYPE_UNIQUE = 4;
    protected static final int TYPE_EXTERNAL = 5;

    private static long accumulator = 0x10000L;
    private static long nextInstanceId = 0L;

    protected final long instanceId;

    protected RegionBase(int type, long size) {
        this.kind = type;
        this.size = size;
        this.instanceId = nextInstanceId++;
        switch (type) {
            case TYPE_GLOBAL:
            case TYPE_REG:
            case TYPE_UNIQUE:
            case TYPE_EXTERNAL:
                this.base = 0;
                break;
            case TYPE_LOCAL:
                this.base = (getBase(size) + size) & getWordBitsMask();
                break;
            case TYPE_HEAP:
                this.base = getBase(size);
                break;
            default:
                throw new IllegalArgumentException("Unknown region type: " + type);
        }
    }

    /**
     * Check if this is a Global region
     */
    public boolean isGlobal() {
        return kind == TYPE_GLOBAL;
    }

    /**
     * Check if this is a Register region
     */
    public boolean isReg() {
        return kind == TYPE_REG;
    }

    /**
     * Check if this is a Local region
     */
    public boolean isLocal() {
        return kind == TYPE_LOCAL;
    }

    /**
     * Check if this is a Heap region
     */
    public boolean isHeap() {
        return kind == TYPE_HEAP;
    }

    /**
     * Check if this is a Unique region
     */
    public boolean isUnique() {
        return kind == TYPE_UNIQUE;
    }

    /**
     * Check if this is an External symbol region.
     */
    public boolean isExternal() {
        return kind == TYPE_EXTERNAL;
    }

    /**
     * Setter for the size of this region.
     * Rejected with {@link UnsupportedOperationException} for singleton/immutable regions.
     */
    public void setSize(long size) {
        if (isGlobal() || isReg() || isUnique() || isExternal()) {
            throw new UnsupportedOperationException("Cannot resize singleton/immutable region: " + this);
        }
        this.size = size;
    }

    /**
     * Returns the monotonic per-run region instance ID.
     */
    public long getInstanceId() {
        return instanceId;
    }

    /**
     * Getter for the size of this region
     */
    public long getSize() {
        return size;
    }

    /**
     * Getter for the region kind
     */
    public int getKind() {
        return kind;
    }

    /**
     * Getter for the base of this region
     */
    public long getBase() {
        return base;
    }

    private static long getWordBitsMask() {
        int bits = GlobalState.arch != null ? GlobalState.arch.getWordBits() : 64;
        return (bits >= 64) ? -1L : (1L << bits) - 1;
    }

    // thread-unsafe
    protected static long getBase(long increment) {
        long res = accumulator;
        accumulator += increment;
        accumulator &= getWordBitsMask();
        return res;
    }

    /**
     * Resets the synthetic region base bump allocator between runs.
     */
    public static void resetAccumulator() {
        accumulator = 0x10000L;
        nextInstanceId = 0L;
    }

    /**
     * @hidden
     */
    public abstract boolean equals(Object obj);

    /**
     * @hidden
     */
    public abstract int hashCode();

    /**
     * @hidden
     */
    @Override
    public String toString() {
        switch (kind) {
            case TYPE_GLOBAL:
                return "GLOBAL";
            case TYPE_LOCAL:
                Local local = (Local) this;
                return local.getFunction().getName() + "@Local";
            case TYPE_HEAP:
                Heap heap = (Heap) this;
                return heap.getAllocAddress().toString() + "@Heap" + ":" + Long.toHexString(heap.getSize()) + "h";
            case TYPE_REG:
                return "REG";
            case TYPE_UNIQUE:
                return "UNIQUE";
            case TYPE_EXTERNAL:
                External external = (External) this;
                return external.getSymbolName() + "@External";
            default:
                return null;
        }
    }

}
