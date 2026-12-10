package com.bai.env;

import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.RegionBase;
import java.util.Objects;

/**
 * Immutable byte-extent descriptor for a memory read, write, or modeled buffer operation (§6.2).
 */
public final class AccessExtent {

    /**
     * Sentinel indicating unknown object byte extent.
     */
    public static final long UNKNOWN_EXTENT = -1L;

    /**
     * Granular classification for accesses targeting a {@link Local} stack frame (§6.2, §8).
     */
    public enum LocalAccessKind {
        FIXED_SCALAR_SLOT,
        INDEXED_OR_MULTI_LOCAL,
        MODELED_BUFFER_API
    }

    /**
     * Bounds classification relative to frame or heap allocation extents.
     */
    public enum ExtentClassification {
        IN_FRAME,
        EXCEEDS_FRAME,
        UNKNOWN_OBJECT_EXTENT,
        WITHIN_KNOWN_EXTENT,
        EXCEEDS_KNOWN_EXTENT
    }

    private final RegionBase region;
    private final long startOffset;
    private final int accessWidthBytes;
    private final long knownObjectExtent;
    private final long frameExtent;
    private final LifetimeState lifetimeState;
    private final LocalAccessKind localAccessKind;

    public AccessExtent(
            RegionBase region,
            long startOffset,
            int accessWidthBytes,
            long knownObjectExtent,
            long frameExtent,
            LifetimeState lifetimeState,
            LocalAccessKind localAccessKind) {
        this.region = Objects.requireNonNull(region, "region");
        if (accessWidthBytes <= 0) {
            throw new IllegalArgumentException("accessWidthBytes must be > 0, got: " + accessWidthBytes);
        }
        this.startOffset = startOffset;
        this.accessWidthBytes = accessWidthBytes;
        this.knownObjectExtent = knownObjectExtent;
        this.frameExtent = frameExtent;
        this.lifetimeState = lifetimeState;
        this.localAccessKind = localAccessKind;
    }

    /**
     * Creates an {@link AccessExtent} targeting a {@link Local} region (with {@code knownObjectExtent = UNKNOWN}).
     */
    public static AccessExtent forLocal(
            Local local, long startOffset, int accessWidthBytes, LocalAccessKind localAccessKind) {
        Objects.requireNonNull(local, "local");
        Objects.requireNonNull(localAccessKind, "localAccessKind");
        return new AccessExtent(
                local,
                startOffset,
                accessWidthBytes,
                Local.UNKNOWN_OBJECT_EXTENT,
                local.getFrameExtent(),
                null,
                localAccessKind);
    }

    /**
     * Creates an {@link AccessExtent} targeting a {@link Heap} region using its {@link HeapDescriptor}.
     */
    public static AccessExtent forHeap(
            Heap heap, long startOffset, int accessWidthBytes, HeapDescriptor descriptor) {
        Objects.requireNonNull(heap, "heap");
        long knownSize = descriptor != null ? descriptor.knownSize() : HeapDescriptor.UNKNOWN_SIZE;
        LifetimeState state = descriptor != null ? descriptor.state() : LifetimeState.UNKNOWN;
        return new AccessExtent(
                heap,
                startOffset,
                accessWidthBytes,
                knownSize,
                UNKNOWN_EXTENT,
                state,
                null);
    }

    /**
     * Creates a general {@link AccessExtent} for {@link com.bai.env.region.Global} or other regions.
     */
    public static AccessExtent forRegion(RegionBase region, long startOffset, int accessWidthBytes) {
        return new AccessExtent(
                region,
                startOffset,
                accessWidthBytes,
                UNKNOWN_EXTENT,
                UNKNOWN_EXTENT,
                null,
                null);
    }

    public RegionBase getRegion() {
        return region;
    }

    public long getStartOffset() {
        return startOffset;
    }

    public int getAccessWidthBytes() {
        return accessWidthBytes;
    }

    /**
     * Returns exclusive end offset {@code startOffset + accessWidthBytes}, saturating on overflow.
     */
    public long getEndOffset() {
        try {
            return Math.addExact(startOffset, (long) accessWidthBytes);
        } catch (ArithmeticException overflow) {
            return Long.MAX_VALUE;
        }
    }

    public long getKnownObjectExtent() {
        return knownObjectExtent;
    }

    public long getFrameExtent() {
        return frameExtent;
    }

    public LifetimeState getLifetimeState() {
        return lifetimeState;
    }

    public LocalAccessKind getLocalAccessKind() {
        return localAccessKind;
    }

    public boolean hasKnownObjectExtent() {
        return knownObjectExtent >= 0L;
    }

    /**
     * Returns {@code true} iff {@code [startOffset, startOffset + accessWidthBytes)} fits entirely in {@code [0, knownObjectExtent)}.
     */
    public boolean isWithinKnownExtent() {
        if (knownObjectExtent < 0L || startOffset < 0L) {
            return false;
        }
        return knownObjectExtent >= accessWidthBytes
                && startOffset <= knownObjectExtent - accessWidthBytes;
    }

    /**
     * Returns {@code true} iff {@code knownObjectExtent} is known and the access falls outside {@code [0, knownObjectExtent)}.
     */
    public boolean exceedsKnownExtent() {
        return knownObjectExtent >= 0L && !isWithinKnownExtent();
    }

    /**
     * Returns {@code true} if this {@link Local} access lies within {@code [-frameExtent, +inf)}.
     */
    public boolean isWithinFrame() {
        if (frameExtent < 0L) {
            return false;
        }
        if (startOffset >= 0L) {
            return true;
        }
        if (startOffset == Long.MIN_VALUE) {
            return false;
        }
        return -startOffset <= frameExtent;
    }

    /**
     * Returns {@code true} if this {@link Local} access extends below {@code -frameExtent}.
     */
    public boolean exceedsFrame() {
        return frameExtent >= 0L && startOffset < 0L && !isWithinFrame();
    }

    /**
     * Returns {@code true} if this {@link Local} access targets an unknown intra-frame sub-object extent.
     */
    public boolean isUnknownSubobjectExtent() {
        return localAccessKind == LocalAccessKind.INDEXED_OR_MULTI_LOCAL
                || localAccessKind == LocalAccessKind.MODELED_BUFFER_API;
    }

    /**
     * Computes the overall bounds classification for this access extent.
     */
    public ExtentClassification getExtentClassification() {
        if (hasKnownObjectExtent()) {
            return isWithinKnownExtent()
                    ? ExtentClassification.WITHIN_KNOWN_EXTENT
                    : ExtentClassification.EXCEEDS_KNOWN_EXTENT;
        }
        if (region.isLocal() && frameExtent >= 0L) {
            return exceedsFrame() ? ExtentClassification.EXCEEDS_FRAME : ExtentClassification.IN_FRAME;
        }
        return ExtentClassification.UNKNOWN_OBJECT_EXTENT;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof AccessExtent other)) {
            return false;
        }
        return startOffset == other.startOffset
                && accessWidthBytes == other.accessWidthBytes
                && knownObjectExtent == other.knownObjectExtent
                && frameExtent == other.frameExtent
                && region.equals(other.region)
                && lifetimeState == other.lifetimeState
                && localAccessKind == other.localAccessKind;
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                region,
                startOffset,
                accessWidthBytes,
                knownObjectExtent,
                frameExtent,
                lifetimeState,
                localAccessKind);
    }

    @Override
    public String toString() {
        return "AccessExtent{"
                + region
                + "[" + startOffset + ".." + getEndOffset() + ")"
                + ", known=" + knownObjectExtent
                + ", frame=" + frameExtent
                + ", lifetime=" + lifetimeState
                + ", localKind=" + localAccessKind
                + "}";
    }
}
