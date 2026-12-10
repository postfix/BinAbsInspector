package com.bai.env;

import com.bai.env.region.Global;
import com.bai.env.region.RegionBase;
import com.bai.util.GlobalState;
import java.math.BigInteger;
import java.util.Objects;

/** Abstract Value */
public class AbsVal {

    protected RegionBase region;

    protected BigInteger bigVal;

    protected long value;

    protected static AbsVal True;

    protected static AbsVal False;

    static {
        True = new AbsVal(Global.getInstance(), 1);
        False = new AbsVal(Global.getInstance(), 0);
    }

    /**
     * Creates an abstract value for a region and {@code long} value/offset.
     */
    public static AbsVal of(RegionBase region, long value) {
        return new AbsVal(region, value);
    }

    /**
     * Creates a global constant abstract value from a {@code long}.
     */
    public static AbsVal of(long value) {
        return new AbsVal(value);
    }

    /**
     * Creates an abstract value for a region and unsigned {@link BigInteger}.
     */
    public static AbsVal of(RegionBase region, BigInteger bigVal) {
        return new AbsVal(region, bigVal);
    }

    /**
     * @hidden
     * @deprecated Redundant method, to be removed
     * Get a pointer AbsVal which points to the beginning of region.
     * @param region Accepts only Global, Local, Heap region
     * @return AbsVal
     */
    @Deprecated
    public static AbsVal getPtr(RegionBase region) {
        return AbsVal.getPtr(region, region.getBase());
    }

    /**
     * @hidden
     * @deprecated Redundant method, to be removed
     * Get a pointer AbsVal which points to the region with offset.
     * @param region Accepts only Global, Local, Heap region
     * @param offset offset to the beginning off region.
     * @return AbsVal
     */
    @Deprecated
    public static AbsVal getPtr(RegionBase region, long offset) {
        Objects.requireNonNull(region, "region");
        if (!region.isGlobal() && !region.isHeap() && !region.isLocal()) {
            throw new IllegalArgumentException("Pointer region must be Global, Heap, or Local, got: " + region);
        }
        return new AbsVal(region, offset);
    }

    /**
     * Create an abstract value for a constant inside global region with a long
     */
    public AbsVal(long value) {
        this(Global.getInstance(), value);
    }

    /**
     * Create an abstract value for a constant inside global region with a BigInteger
     */
    public AbsVal(BigInteger bigVal) {
        this(Global.getInstance(), bigVal);
    }

    /**
     * Create an abstract value with a region and a long as inner value
     */
    public AbsVal(RegionBase region, long value) {
        this.region = Objects.requireNonNull(region, "region");
        this.value = value;
    }

    /**
     * Create an abstract value with a region and a BigInteger as inner value
     */
    public AbsVal(RegionBase region, BigInteger bigVal) {
        this.region = Objects.requireNonNull(region, "region");
        if (bigVal == null || bigVal.signum() < 0) {
            throw new IllegalArgumentException("bigVal must be non-null and non-negative, got: " + bigVal);
        }
        if (isReducible(bigVal)) {
            this.value = reduce(bigVal);
        } else {
            this.bigVal = bigVal;
        }
    }

    /**
     * Check if this abstract value is stored as a BigInteger
     */
    public boolean isBigVal() {
        return bigVal != null;
    }

    /**
     * Getter for the region of this abstract value
     */
    public RegionBase getRegion() {
        return region;
    }

    /**
     * Getter for the long value of this abstract value, if it is stored as a long
     */
    public long getValue() {
        return value;
    }

    /**
     * Get the offset starting from the region of this abstract value
     */
    public long getOffset() {
        return value - region.getBase();
    }

    /**
     * Returns {@code true} if this value represents numeric zero (constant {@code 0} in Global region or 0 value).
     *
     * @hidden
     * @deprecated Method with ambiguous semantics, to be changed
     */
    @Deprecated
    public boolean isZero() {
        if (bigVal != null) {
            return bigVal.signum() == 0;
        } else {
            return value == 0;
        }
    }

    /**
     * Returns {@code true} if this abstract value is the concrete constant {@code 0} in the {@link Global} region.
     */
    public boolean isGlobalZero() {
        return region.isGlobal() && bigVal == null && value == 0L;
    }

    protected boolean isNegative(int bits) {
        if (!region.isGlobal()) {
            throw new IllegalStateException("Can only apply isNegative on global AbsVal, got: " + this);
        }
        if (bits < 1) {
            throw new IllegalArgumentException("bits must be >= 1, got: " + bits);
        }
        if (bits <= 64) {
            return ((value >>> (bits - 1)) & 1) == 1;
        } else {
            if (bigVal == null) {
                return false;
            } else {
                return bigVal.testBit(bits - 1);
            }
        }
    }

    protected static boolean isReducible(BigInteger bigValue) {
        return bigValue.bitLength() <= Long.SIZE;
    }

    protected static long reduce(BigInteger bigValue) {
        if (!isReducible(bigValue)) {
            throw new IllegalArgumentException("BigInteger exceeds 64 bits: bitLength=" + bigValue.bitLength());
        }
        return bigValue.longValue();
    }

    /**
     * @hidden
     */
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }

        if (obj instanceof AbsVal) {
            AbsVal rhs = (AbsVal) obj;
            if (this.region.equals(rhs.region)) {
                if (this.bigVal != null && rhs.bigVal != null) {
                    return this.bigVal.equals(rhs.bigVal);
                }
                if (this.bigVal == null && rhs.bigVal == null) {
                    return this.value == rhs.value;
                }
            }
        }

        return false;
    }

    /**
     * @hidden
     */
    @Override
    public int hashCode() {
        if (this.bigVal != null) {
            return Objects.hash(region, bigVal);
        }
        return Objects.hash(region, value);
    }

    /**
     * Convert this abstract value into a BigInteger
     * @param bits The bit width of this abstract value
     * @param signed the signedness for this abstract value
     * @return Converted BigInteger
     */
    public BigInteger toBigInteger(int bits, boolean signed) {
        if (signed) {
            return bigVal != null ? toSigned(bigVal, bits) : toSigned(value, bits);
        } else {
            return bigVal != null ? bigVal : toUnsigned(value);
        }
    }

    /**
     * @hidden
     */
    public static BigInteger toSigned(BigInteger bigValue, int bits) {
        boolean msb = bigValue.testBit(bits - 1);
        if (msb) {
            BigInteger complement = BigInteger.ONE.shiftLeft(bits);
            return bigValue.subtract(complement);
        }
        return bigValue;
    }

    /**
     * @hidden
     */
    public static BigInteger toSigned(long value, int bits) {
        if (bits <= Long.SIZE) {
            long sValue = signExtendToLong(value, bits);
            return BigInteger.valueOf(sValue);
        }
        return toUnsigned(value);
    }

    /**
     * @hidden
     */
    public static BigInteger toUnsigned(BigInteger bigValue, int bits) {
        if (bigValue.signum() == -1) {
            return BigInteger.ONE.shiftLeft(bits).add(bigValue);
        }
        return bigValue;
    }

    /**
     * @hidden
     */
    public static BigInteger toUnsigned(long value) {
        if (value < 0) {
            return BigInteger.ONE.shiftLeft(Long.SIZE).add(BigInteger.valueOf(value));
        }
        return BigInteger.valueOf(value);
    }

    /**
     * @hidden
     */
    public static long bytesTolong(byte[] bytes) {
        if (bytes == null || bytes.length > 8) {
            throw new IllegalArgumentException("bytes length must be <= 8");
        }
        int len = bytes.length;

        long res = 0;
        if (GlobalState.arch.isLittleEndian()) {
            for (int i = 0; i < len; i++) {
                res |= (bytes[i] & 0xFFL) << (i * 8);
            }
        } else {
            for (int i = len - 1; i >= 0; i--) {
                res |= (bytes[i] & 0xFFL) << ((len - i - 1) * 8);
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public static BigInteger bytesToBigInteger(byte[] bytes) {
        if (bytes == null || bytes.length <= 8) {
            throw new IllegalArgumentException("bytes length must be > 8");
        }
        BigInteger res = null;
        if (GlobalState.arch.isLittleEndian()) {
            byte[] tmp = new byte[bytes.length];
            for (int i = 0; i < bytes.length; i++) {
                tmp[bytes.length - i - 1] = bytes[i];
            }
            res = new BigInteger(1, tmp);
        } else {
            res = new BigInteger(1, bytes);
        }
        return res;
    }

    protected static AbsVal bytesToAbsVal(RegionBase region, byte[] bytes) {
        if (bytes.length <= 8) {
            return new AbsVal(region, bytesTolong(bytes));
        } else {
            return new AbsVal(region, bytesToBigInteger(bytes));
        }
    }

    /**
     * @hidden
     */
    public static long signExtendToLong(long value, int bits) {
        if (bits < 1 || bits > 64) {
            throw new IllegalArgumentException("bits must be in [1, 64], got: " + bits);
        }

        if (bits < 64) {
            long sMask = 1L << (bits - 1);
            long sign = value & sMask;
            if (sign != 0) {
                long ext = -(1L << bits);
                value = ext | value;
            }
        }
        return value;
    }

    /**
     * @hidden
     */
    @Override
    public String toString() {
        if (bigVal == null) {
            return "<" + region.toString() + ", " + Long.toHexString(value) + "h>";
        } else {
            return "<" + region.toString() + ", " + bigVal.toString(16) + "h>";
        }
    }

}
