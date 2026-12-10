package com.bai.env;

import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.env.region.Global;
import com.bai.env.region.RegionBase;
import com.bai.util.GlobalState;
import com.google.errorprone.annotations.CheckReturnValue;
import java.math.BigInteger;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import org.javimmutable.collections.JImmutableSet;
import org.javimmutable.collections.util.JImmutables;

/**
 * Bounded K-set abstract domain with {@code VALUE_BOT}, {@code UNINITIALIZED}, finite normal sets,
 * {@code TOP}, orthogonal {@code mayUninit} tracking, and collision-free {@link ProvenanceSet}.
 */
public class KSet implements Iterable<AbsVal> {

    private static JImmutableSet<AbsVal> TrueSet = JImmutables.set();
    private static JImmutableSet<AbsVal> FalseSet = JImmutables.set();
    private static JImmutableSet<AbsVal> UnknownSet = JImmutables.set();

    private static final Map<Long, KSet> topMap = new HashMap<>();
    private static final Map<Long, KSet> trueMap = new HashMap<>();
    private static final Map<Long, KSet> falseMap = new HashMap<>();
    private static final Map<Long, KSet> unknownMap = new HashMap<>();

    static {
        TrueSet = TrueSet.insert(AbsVal.True);
        FalseSet = FalseSet.insert(AbsVal.False);
        UnknownSet = UnknownSet.insert(AbsVal.True).insert(AbsVal.False);
    }

    private JImmutableSet<AbsVal> kSet;

    private final int bits;

    private final boolean uninitialized;

    private final boolean mayUninit;

    private final ProvenanceSet provenance;

    protected long taints;

    /**
     * Constructor for an empty (BOTTOM) KSet.
     * @param bits Bit width for this KSet
     */
    public KSet(int bits) {
        this(bits, 0L);
    }

    /**
     * Constructor for an empty (BOTTOM) KSet with legacy taint information.
     * @param bits Bit width for this KSet
     * @param taints Taint bitmap for this KSet
     */
    public KSet(int bits, long taints) {
        this(JImmutables.set(), bits, false, false, ProvenanceSet.fromLegacyMask(taints), taints);
    }

    /**
     * Shallow copy constructor.
     * @param obj The other KSet to be copied
     */
    public KSet(KSet obj) {
        this(obj.kSet, obj.bits, obj.uninitialized, obj.mayUninit, obj.provenance, obj.taints);
    }

    /**
     * Constructor with a specific set.
     * @param kSet The underlying immutable set (null for TOP)
     * @param bits Bit width for this KSet
     */
    public KSet(JImmutableSet<AbsVal> kSet, int bits) {
        this(kSet, bits, 0L);
    }

    /**
     * Constructor with a specific set and legacy taint information.
     * @param kSet The underlying immutable set (null for TOP)
     * @param bits Bit width for this KSet
     * @param taints Taint bitmap for this KSet
     */
    public KSet(JImmutableSet<AbsVal> kSet, int bits, long taints) {
        this(kSet, bits, false, false, ProvenanceSet.fromLegacyMask(taints), taints);
    }

    /**
     * Full constructor with {@code mayUninit} and {@link ProvenanceSet}.
     */
    public KSet(
            JImmutableSet<AbsVal> kSet,
            int bits,
            boolean mayUninit,
            ProvenanceSet provenance) {
        this(kSet, bits, false, mayUninit,
                provenance == null ? ProvenanceSet.empty() : provenance,
                provenance == null ? 0L : provenance.toLegacyMask());
    }

    private KSet(
            JImmutableSet<AbsVal> kSet,
            int bits,
            boolean uninitialized,
            boolean mayUninit,
            ProvenanceSet provenance,
            long taints) {
        if (uninitialized && (kSet == null || !kSet.isEmpty())) {
            throw new IllegalArgumentException("UNINITIALIZED KSet must have empty inner set");
        }
        this.kSet = kSet;
        this.bits = bits;
        this.uninitialized = uninitialized;
        this.mayUninit = uninitialized || mayUninit;
        this.provenance = provenance == null ? ProvenanceSet.empty() : provenance;
        this.taints = taints | this.provenance.toLegacyMask();
    }

    /**
     * Get the bit width of this KSet object.
     * @return Bit width
     */
    public int getBits() {
        return bits;
    }

    /**
     * Get the underlying immutable set.
     * @return Inner immutable set (null for TOP)
     */
    public JImmutableSet<AbsVal> getInnerSet() {
        return kSet;
    }

    /**
     * Returns the immutable {@link ProvenanceSet} attached to this {@code KSet}.
     */
    public ProvenanceSet getProvenance() {
        return provenance;
    }

    /**
     * Get a clean Top KSet object.
     * @return Top object without taint information
     */
    public static KSet getTop() {
        return getTop(0L);
    }

    /**
     * Get a Top KSet with legacy taint information.
     * @param taints Taint bitmap for this Top
     * @return Top object with taint bitmap
     */
    public static KSet getTop(long taints) {
        KSet res = topMap.get(taints);
        if (res == null) {
            res = new KSet(null, 0, false, false, ProvenanceSet.fromLegacyMask(taints), taints);
            topMap.put(taints, res);
        }
        return res;
    }

    /**
     * Returns a {@code TOP} {@link KSet} carrying {@code provenance} and {@code mayUninit = false}.
     */
    public static KSet getTop(ProvenanceSet provenance) {
        return getTop(provenance, false);
    }

    /**
     * Returns a {@code TOP} {@link KSet} carrying {@code provenance} and explicit {@code mayUninit}.
     */
    public static KSet getTop(ProvenanceSet provenance, boolean mayUninit) {
        ProvenanceSet safeProv = provenance == null ? ProvenanceSet.empty() : provenance;
        return getTop(safeProv, mayUninit, safeProv.toLegacyMask());
    }

    private static KSet getTop(ProvenanceSet provenance, boolean mayUninit, long taints) {
        ProvenanceSet safeProv = provenance == null ? ProvenanceSet.empty() : provenance;
        if (!mayUninit && !safeProv.isIncomplete()
                && safeProv.equals(ProvenanceSet.fromLegacyMask(taints))) {
            return getTop(taints);
        }
        return new KSet(null, 0, false, mayUninit, safeProv, taints);
    }

    /**
     * Get a Bottom KSet object.
     * @param bits bit width for Bottom object
     * @return Bottom KSet object
     */
    public static KSet getBot(int bits) {
        return new KSet(bits, 0L);
    }

    /**
     * Returns the {@code UNINITIALIZED} lattice value for {@code bits}.
     */
    public static KSet getUninitialized(int bits) {
        return getUninitialized(bits, ProvenanceSet.empty());
    }

    /**
     * Returns the {@code UNINITIALIZED} lattice value for {@code bits} with provenance.
     */
    public static KSet getUninitialized(int bits, ProvenanceSet provenance) {
        ProvenanceSet safeProv = provenance == null ? ProvenanceSet.empty() : provenance;
        return new KSet(JImmutables.set(), bits, true, true, safeProv, safeProv.toLegacyMask());
    }

    private static KSet getUninitialized(int bits, ProvenanceSet provenance, long taints) {
        ProvenanceSet safeProv = provenance == null ? ProvenanceSet.empty() : provenance;
        return new KSet(JImmutables.set(), bits, true, true, safeProv, taints);
    }

    /**
     * Get a True KSet with taint information.
     * @param taints Taint bitmap
     * @return True object with taint bitmap
     */
    public static KSet getTrue(long taints) {
        KSet res = trueMap.get(taints);
        if (res == null) {
            res = new KSet(TrueSet, 8, false, false, ProvenanceSet.fromLegacyMask(taints), taints);
            trueMap.put(taints, res);
        }
        return res;
    }

    /**
     * Get a False KSet with taint information.
     * @param taints Taint bitmap
     * @return False object with taint bitmap
     */
    public static KSet getFalse(long taints) {
        KSet res = falseMap.get(taints);
        if (res == null) {
            res = new KSet(FalseSet, 8, false, false, ProvenanceSet.fromLegacyMask(taints), taints);
            falseMap.put(taints, res);
        }
        return res;
    }

    /**
     * Get an Unknown KSet with taint information.
     * @param taints Taint bitmap
     * @return Unknown object with taint bitmap
     */
    public static KSet getUnknown(long taints) {
        KSet res = unknownMap.get(taints);
        if (res == null) {
            res = new KSet(UnknownSet, 8, false, false, ProvenanceSet.fromLegacyMask(taints), taints);
            unknownMap.put(taints, res);
        }
        return res;
    }

    private static KSet getTrue(ProvenanceSet provenance, boolean mayUninit, long taints) {
        ProvenanceSet safeProv = provenance == null ? ProvenanceSet.empty() : provenance;
        if (!mayUninit && !safeProv.isIncomplete() && safeProv.equals(ProvenanceSet.fromLegacyMask(taints))) {
            return getTrue(taints);
        }
        return new KSet(TrueSet, 8, false, mayUninit, safeProv, taints);
    }

    private static KSet getFalse(ProvenanceSet provenance, boolean mayUninit, long taints) {
        ProvenanceSet safeProv = provenance == null ? ProvenanceSet.empty() : provenance;
        if (!mayUninit && !safeProv.isIncomplete() && safeProv.equals(ProvenanceSet.fromLegacyMask(taints))) {
            return getFalse(taints);
        }
        return new KSet(FalseSet, 8, false, mayUninit, safeProv, taints);
    }

    private static KSet getUnknown(ProvenanceSet provenance, boolean mayUninit, long taints) {
        ProvenanceSet safeProv = provenance == null ? ProvenanceSet.empty() : provenance;
        if (!mayUninit && !safeProv.isIncomplete() && safeProv.equals(ProvenanceSet.fromLegacyMask(taints))) {
            return getUnknown(taints);
        }
        return new KSet(UnknownSet, 8, false, mayUninit, safeProv, taints);
    }

    /**
     * Check whether the corresponding origin/taint id is set.
     * @param sourceId Origin or taint id
     * @return Check result
     */
    public boolean checkTaints(int sourceId) {
        if (sourceId < 0) {
            throw new IllegalArgumentException("sourceId must be >= 0, got: " + sourceId);
        }
        if (isBot()) {
            return false;
        }
        if (sourceId < 64 && (((taints >>> sourceId) & 1L) == 1L)) {
            return true;
        }
        return provenance.contains(sourceId) == ProvenanceSet.Membership.PRESENT;
    }

    /**
     * Get legacy 64-bit taint bitmap.
     * @return Taint bitmap as a long
     */
    public long getTaints() {
        return taints;
    }

    /**
     * Test whether taint/provenance information is present or incomplete.
     * @return true if tainted or provenance is non-empty/incomplete
     */
    public boolean isTaint() {
        return taints != 0L || provenance.hasAnyOrIncomplete();
    }

    /**
     * Set new legacy taint information for an existing KSet.
     * @param newTaints new taint bitmap to be set
     * @return A new KSet object with new taint bitmap
     */
    @CheckReturnValue
    public KSet setTaints(long newTaints) {
        ProvenanceSet newProv = ProvenanceSet.fromLegacyMask(newTaints);
        if (isTop()) {
            return getTop(newProv, mayUninit, newTaints);
        }
        if (isUninitialized()) {
            return getUninitialized(bits, newProv, newTaints);
        }
        if (isBot()) {
            return getTop(newProv, false, newTaints);
        }
        return new KSet(kSet, bits, false, mayUninit, newProv, newTaints);
    }

    /**
     * Returns a copy of this {@code KSet} carrying {@code newProvenance}.
     */
    @CheckReturnValue
    public KSet withProvenance(ProvenanceSet newProvenance) {
        ProvenanceSet safeProv = newProvenance == null ? ProvenanceSet.empty() : newProvenance;
        long mask = safeProv.toLegacyMask();
        if (isTop()) {
            return getTop(safeProv, mayUninit, mask);
        }
        if (isUninitialized()) {
            return getUninitialized(bits, safeProv, mask);
        }
        return new KSet(kSet, bits, false, mayUninit, safeProv, mask);
    }

    /**
     * Returns a copy of this {@code KSet} with provenance unioned with {@code extraProvenance}.
     */
    @CheckReturnValue
    public KSet addProvenance(ProvenanceSet extraProvenance) {
        if (extraProvenance == null || (extraProvenance.isEmpty() && !extraProvenance.isIncomplete())) {
            return this;
        }
        ProvenanceSet unionProv = this.provenance.union(extraProvenance);
        long combinedMask = this.taints | unionProv.toLegacyMask();
        if (isTop()) {
            return getTop(unionProv, mayUninit, combinedMask);
        }
        if (isUninitialized()) {
            return getUninitialized(bits, unionProv, combinedMask);
        }
        return new KSet(kSet, bits, false, mayUninit, unionProv, combinedMask);
    }

    /**
     * Returns a copy of this {@code KSet} with updated {@code mayUninit} attribute.
     */
    @CheckReturnValue
    public KSet withMayUninit(boolean mayUninit) {
        if (this.mayUninit == mayUninit || this.uninitialized) {
            return this;
        }
        if (isTop()) {
            return getTop(provenance, mayUninit, taints);
        }
        return new KSet(kSet, bits, false, mayUninit, provenance, taints);
    }

    /**
     * Test whether this is a Top object.
     * @return Test result
     */
    public boolean isTop() {
        return kSet == null;
    }

    /**
     * Test whether this is a Bottom object (excluding {@code UNINITIALIZED}).
     * @return Test result
     */
    public boolean isBot() {
        return kSet != null && kSet.isEmpty() && !uninitialized;
    }

    /**
     * Test whether this KSet represents the {@code UNINITIALIZED} lattice value.
     */
    public boolean isUninitialized() {
        return uninitialized;
    }

    /**
     * Test whether this KSet is {@code UNINITIALIZED} or may carry an uninitialized path.
     */
    public boolean mayBeUninitialized() {
        return uninitialized || mayUninit;
    }

    /**
     * Test whether this is a normal KSet (i.e., KSet with a nonempty underlying set).
     * @return Test result
     */
    public boolean isNormal() {
        return kSet != null && !kSet.isEmpty();
    }

    /**
     * Test whether this is a True KSet.
     * @return Test result
     */
    public boolean isTrue() {
        if (kSet != null && kSet.size() == 1) {
            AbsVal val = kSet.iterator().next();
            return val.equals(AbsVal.True);
        }
        return false;
    }

    /**
     * Test whether this is a False KSet.
     * @return Test result
     */
    public boolean isFalse() {
        if (kSet != null && kSet.size() == 1) {
            AbsVal val = kSet.iterator().next();
            return val.equals(AbsVal.False);
        }
        return false;
    }

    /**
     * Test whether this is an Unknown KSet.
     * @return Test result
     */
    public boolean isUnknown() {
        return !isFalse() && !isTrue();
    }

    /**
     * Test whether this is a KSet with only one element.
     * @return Test result
     */
    public boolean isSingleton() {
        return kSet != null && kSet.size() == 1;
    }

    private static int kLimit() {
        return GlobalState.config != null ? GlobalState.config.getK() : 50;
    }

    /**
     * Abstract union operation on KSet.
     * @param rhs KSet object to be joined with the old one
     * @return If join result is different from the old one, a reference to the new KSet object. Otherwise, null
     */
    public KSet join(KSet rhs) {
        Objects.requireNonNull(rhs, "rhs");
        if (!isTop() && !rhs.isTop() && this.bits != rhs.bits) {
            throw new IllegalArgumentException(
                    "Cannot join KSets of differing bit widths: " + this.bits + " vs " + rhs.bits);
        }

        if (rhs.isBot()) {
            return null;
        }
        if (isBot()) {
            return rhs;
        }

        ProvenanceSet newProv = this.provenance.union(rhs.provenance);
        long newTaints = this.taints | rhs.taints;
        boolean newMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();

        if (this.isUninitialized() && rhs.isUninitialized()) {
            if (newProv.equals(this.provenance) && newTaints == this.taints) {
                return null;
            }
            return getUninitialized(bits, newProv, newTaints);
        }

        if (this.isUninitialized() || rhs.isUninitialized()) {
            KSet widened = getTop(newProv, true, newTaints);
            return widened.equals(this) ? null : widened;
        }

        if (isTop()) {
            KSet tmp = getTop(newProv, newMayUninit, newTaints);
            return tmp.equals(this) ? null : tmp;
        }
        if (rhs.isTop()) {
            return getTop(newProv, newMayUninit, newTaints);
        }

        JImmutableSet<AbsVal> res = this.kSet.insertAll(rhs.kSet);
        if (res.size() > kLimit()) {
            return getTop(newProv, newMayUninit, newTaints);
        }
        if (res.equals(this.kSet)
                && newMayUninit == this.mayUninit
                && newTaints == this.taints
                && newProv.equals(this.provenance)) {
            return null;
        }
        return new KSet(res, bits, false, newMayUninit, newProv, newTaints);
    }

    /**
     * Insert an abstract value into this KSet. Widens strictly when distinct cardinality exceeds {@code K}.
     * @param val Abstract value to be inserted
     * @return Result KSet object, may be Top or Normal KSet object
     */
    @CheckReturnValue
    public KSet insert(AbsVal val) {
        Objects.requireNonNull(val, "val");
        if (isTop()) {
            return this;
        }
        if (isUninitialized()) {
            return getTop(provenance, true, taints);
        }
        if (kSet.contains(val)) {
            return this;
        }
        if (kSet.size() >= kLimit()) {
            return getTop(provenance, mayUninit, taints);
        }
        return new KSet(kSet.insert(val), bits, false, mayUninit, provenance, taints);
    }

    /**
     * Remove an abstract value from this KSet object.
     * @param val Abstract value to be removed
     * @return Result KSet object, may be Top, Normal or Bottom KSet
     */
    @CheckReturnValue
    public KSet remove(AbsVal val) {
        if (isTop() || isUninitialized()) {
            return this;
        }
        return new KSet(kSet.delete(val), bits, false, mayUninit, provenance, taints);
    }

    protected static long getMask(int bits) {
        if (bits <= 0) {
            return 0L;
        }
        return bits >= 64 ? -1L : (1L << bits) - 1;
    }

    protected static BigInteger getBigMask(int bits) {
        return BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE);
    }

    protected boolean isShiftExceedBits(AbsVal op) {
        return op.bigVal != null || (op.value >= bits || op.value < 0);
    }

    /**
     * Computes region of addition and multiplication operation.
     */
    protected static RegionBase getRegionAddMult(AbsVal op1, AbsVal op2) {
        if (op1.region.isGlobal()) {
            return op2.region;
        }
        if (op2.region.isGlobal()) {
            return op1.region;
        }
        return null;
    }

    /**
     * Computes region of subtraction operation.
     */
    protected static RegionBase getRegionSub(AbsVal op1, AbsVal op2) {
        if (op1.region.equals(op2.region)) {
            return Global.getInstance();
        }
        if (op2.region.isGlobal()) {
            return op1.region;
        }
        return null;
    }

    /**
     * Computes region of division and remainder operation.
     */
    protected static RegionBase getRegionDivRem(AbsVal op1, AbsVal op2) {
        if (op2.region.isGlobal()) {
            return op1.region;
        }
        return null;
    }

    /**
     * Computes region of binary logic operation.
     */
    protected static RegionBase getRegionBinaryLogic(AbsVal op1, AbsVal op2) {
        if (op1.region.equals(op2.region)) {
            return Global.getInstance();
        }
        if (op1.region.isGlobal()) {
            return op2.region;
        }
        if (op2.region.isGlobal()) {
            return op1.region;
        }
        return null;
    }

    protected long getBinaryTaintResult(KSet rhs) {
        return this.taints | rhs.taints;
    }

    private ProvenanceSet getBinaryProvenance(KSet rhs) {
        return this.provenance.union(rhs.provenance);
    }

    private static void requireSameWidth(KSet lhs, KSet rhs) {
        if (!lhs.isTop() && !rhs.isTop() && lhs.bits != rhs.bits) {
            throw new IllegalArgumentException(
                    "KSet width mismatch: " + lhs.bits + " vs " + rhs.bits);
        }
    }

    private static boolean isNumericZero(AbsVal val) {
        return val.bigVal == null && val.value == 0L;
    }

    private KSet insertWithWidening(KSet acc, AbsVal val) {
        if (acc.kSet.contains(val)) {
            return acc;
        }
        if (acc.kSet.size() >= kLimit()) {
            return getTop(acc.provenance, acc.mayUninit, acc.taints);
        }
        return new KSet(acc.kSet.insert(val), acc.bits, false, acc.mayUninit, acc.provenance, acc.taints);
    }

    /**
     * @hidden
     */
    public KSet add(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                RegionBase region = getRegionAddMult(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(region, (op1.value + op2.value) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, false);
                        BigInteger bigOp2 = op2.toBigInteger(bits, false);
                        BigInteger tmp = bigOp1.add(bigOp2).and(getBigMask(bits));
                        val = new AbsVal(region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet sub(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                RegionBase region = getRegionSub(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(region, (op1.value - op2.value) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, true);
                        BigInteger bigOp2 = op2.toBigInteger(bits, true);
                        BigInteger tmp = bigOp1.subtract(bigOp2).and(getBigMask(bits));
                        tmp = AbsVal.toUnsigned(tmp, bits);
                        val = new AbsVal(region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet mult(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                RegionBase region = getRegionAddMult(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(region, (op1.value * op2.value) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, false);
                        BigInteger bigOp2 = op2.toBigInteger(bits, false);
                        BigInteger tmp = bigOp1.multiply(bigOp2).and(getBigMask(bits));
                        val = new AbsVal(region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet div(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                if (isNumericZero(op2)) {
                    continue;
                }
                RegionBase region = getRegionDivRem(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(region, Long.divideUnsigned(op1.value, op2.value) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, false);
                        BigInteger bigOp2 = op2.toBigInteger(bits, false);
                        BigInteger tmp = bigOp1.divide(bigOp2).and(getBigMask(bits));
                        val = new AbsVal(region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet sdiv(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                if (isNumericZero(op2)) {
                    continue;
                }
                RegionBase region = getRegionDivRem(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(region,
                                (AbsVal.signExtendToLong(op1.value, bits)
                                        / AbsVal.signExtendToLong(op2.value, bits)) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, true);
                        BigInteger bigOp2 = op2.toBigInteger(bits, true);
                        BigInteger tmp = AbsVal.toUnsigned(bigOp1.divide(bigOp2).and(getBigMask(bits)), bits);
                        val = new AbsVal(region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet rem(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                if (isNumericZero(op2)) {
                    continue;
                }
                RegionBase region = getRegionDivRem(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(op1.region,
                                Long.remainderUnsigned(op1.value, op2.value) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, false);
                        BigInteger bigOp2 = op2.toBigInteger(bits, false);
                        BigInteger tmp = bigOp1.remainder(bigOp2).and(getBigMask(bits));
                        val = new AbsVal(op1.region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet srem(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                if (isNumericZero(op2)) {
                    continue;
                }
                RegionBase region = getRegionDivRem(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(op1.region,
                                (AbsVal.signExtendToLong(op1.value, bits)
                                        % AbsVal.signExtendToLong(op2.value, bits))
                                        & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, true);
                        BigInteger bigOp2 = op2.toBigInteger(bits, true);
                        BigInteger tmp = AbsVal.toUnsigned(bigOp1.remainder(bigOp2).and(getBigMask(bits)), bits);
                        val = new AbsVal(op1.region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet lshift(KSet rhs) {
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op2 : rhs.kSet) {
            if (op2.region.isGlobal()) {
                if (isShiftExceedBits(op2)) {
                    for (AbsVal op1 : kSet) {
                        res = insertWithWidening(res, new AbsVal(op1.region, 0L));
                        if (res.isTop()) {
                            return res;
                        }
                    }
                } else {
                    for (AbsVal op1 : kSet) {
                        AbsVal val;
                        if (bits <= 64) {
                            val = new AbsVal(op1.region, (op1.value << op2.value) & getMask(bits));
                        } else {
                            BigInteger bigOp1 = op1.toBigInteger(bits, false);
                            BigInteger tmp = bigOp1.shiftLeft((int) op2.value).and(getBigMask(bits));
                            val = new AbsVal(op1.region, tmp);
                        }
                        res = insertWithWidening(res, val);
                        if (res.isTop()) {
                            return res;
                        }
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet rshift(KSet rhs) {
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op2 : rhs.kSet) {
            if (op2.region.isGlobal()) {
                if (isShiftExceedBits(op2)) {
                    for (AbsVal op1 : kSet) {
                        res = insertWithWidening(res, new AbsVal(op1.region, 0L));
                        if (res.isTop()) {
                            return res;
                        }
                    }
                } else {
                    for (AbsVal op1 : kSet) {
                        AbsVal val;
                        if (bits <= 64) {
                            val = new AbsVal(op1.region, (op1.value >>> op2.value) & getMask(bits));
                        } else {
                            BigInteger bigOp1 = op1.toBigInteger(bits, false);
                            BigInteger tmp = bigOp1.shiftRight((int) op2.value).and(getBigMask(bits));
                            val = new AbsVal(op1.region, tmp);
                        }
                        res = insertWithWidening(res, val);
                        if (res.isTop()) {
                            return res;
                        }
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet srshift(KSet rhs) {
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op2 : rhs.kSet) {
            if (op2.region.isGlobal()) {
                if (isShiftExceedBits(op2)) {
                    for (AbsVal op1 : kSet) {
                        AbsVal tmp;
                        if (op1.isNegative(bits)) {
                            if (bits <= 64) {
                                tmp = new AbsVal(op1.region, getMask(bits));
                            } else {
                                tmp = new AbsVal(op1.region, getBigMask(bits));
                            }
                        } else {
                            tmp = new AbsVal(op1.region, 0L);
                        }
                        res = insertWithWidening(res, tmp);
                        if (res.isTop()) {
                            return res;
                        }
                    }
                } else {
                    for (AbsVal op1 : kSet) {
                        AbsVal val;
                        if (bits <= 64) {
                            long signedVal = AbsVal.signExtendToLong(op1.value, bits);
                            val = new AbsVal(op1.region, (signedVal >> op2.value) & getMask(bits));
                        } else {
                            BigInteger bigOp1 = op1.toBigInteger(bits, true);
                            BigInteger tmp = AbsVal.toUnsigned(
                                    bigOp1.shiftRight((int) op2.value).and(getBigMask(bits)), bits);
                            val = new AbsVal(op1.region, tmp);
                        }
                        res = insertWithWidening(res, val);
                        if (res.isTop()) {
                            return res;
                        }
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet int_xor(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                RegionBase region = getRegionBinaryLogic(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(region, (op1.value ^ op2.value) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, false);
                        BigInteger bigOp2 = op2.toBigInteger(bits, false);
                        BigInteger tmp = bigOp1.xor(bigOp2).and(getBigMask(bits));
                        val = new AbsVal(region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet int_and(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                RegionBase region = getRegionBinaryLogic(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(region, (op1.value & op2.value) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, false);
                        BigInteger bigOp2 = op2.toBigInteger(bits, false);
                        BigInteger tmp = bigOp1.and(bigOp2).and(getBigMask(bits));
                        val = new AbsVal(region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet int_or(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(JImmutables.set(), bits, false, resMayUninit, provRes, taintRes);
        for (AbsVal op1 : kSet) {
            for (AbsVal op2 : rhs.kSet) {
                RegionBase region = getRegionBinaryLogic(op1, op2);
                if (region != null) {
                    AbsVal val;
                    if (bits <= 64) {
                        val = new AbsVal(region, (op1.value | op2.value) & getMask(bits));
                    } else {
                        BigInteger bigOp1 = op1.toBigInteger(bits, false);
                        BigInteger bigOp2 = op2.toBigInteger(bits, false);
                        BigInteger tmp = bigOp1.or(bigOp2).and(getBigMask(bits));
                        val = new AbsVal(region, tmp);
                    }
                    res = insertWithWidening(res, val);
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet int_2comp() {
        if (isUninitialized()) {
            return getTop(provenance.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taints);
        }
        if (isTop()) {
            return this;
        }

        KSet res = new KSet(JImmutables.set(), bits, false, mayUninit, provenance, taints);
        for (AbsVal op : kSet) {
            if (bits <= 64) {
                res = insertWithWidening(res, new AbsVal(op.region, (-op.value) & getMask(bits)));
            } else {
                BigInteger bigOp = op.toBigInteger(bits, true);
                BigInteger tmp = bigOp.negate().and(getBigMask(bits));
                tmp = AbsVal.toUnsigned(tmp, bits);
                res = insertWithWidening(res, new AbsVal(op.region, tmp));
            }
            if (res.isTop()) {
                return res;
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet int_negate() {
        if (isUninitialized()) {
            return getTop(provenance.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taints);
        }
        if (isTop()) {
            return this;
        }

        KSet res = new KSet(JImmutables.set(), bits, false, mayUninit, provenance, taints);
        for (AbsVal op : kSet) {
            if (bits <= 64) {
                res = insertWithWidening(res, new AbsVal(op.region, (~op.value) & getMask(bits)));
            } else {
                BigInteger tmp = op.toBigInteger(bits, false);
                for (int i = 0; i < bits; i++) {
                    tmp = tmp.flipBit(i);
                }
                res = insertWithWidening(res, new AbsVal(op.region, tmp));
            }
            if (res.isTop()) {
                return res;
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet int_zext(int newBits) {
        if (newBits <= bits) {
            throw new IllegalArgumentException("int_zext requires newBits > bits: " + newBits + " <= " + bits);
        }
        if (isUninitialized()) {
            return getTop(provenance.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taints);
        }
        if (isTop()) {
            return this;
        }
        return new KSet(this.kSet, newBits, false, mayUninit, provenance, taints);
    }

    /**
     * @hidden
     */
    public KSet int_sext(int newBits) {
        if (newBits <= bits) {
            throw new IllegalArgumentException("int_sext requires newBits > bits: " + newBits + " <= " + bits);
        }
        if (isUninitialized()) {
            return getTop(provenance.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taints);
        }
        if (isTop()) {
            return this;
        }

        KSet res = new KSet(JImmutables.set(), newBits, false, mayUninit, provenance, taints);
        for (AbsVal op : kSet) {
            BigInteger bigOp = op.toBigInteger(bits, true);
            BigInteger tmp = AbsVal.toUnsigned(bigOp, newBits);
            res = insertWithWidening(res, new AbsVal(op.region, tmp));
            if (res.isTop()) {
                return res;
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet int_carry(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getUnknown(provRes, resMayUninit, taintRes);
        }

        boolean hasTrue = false;
        boolean hasFalse = false;
        for (AbsVal op1 : kSet) {
            if (op1.region.isGlobal()) {
                for (AbsVal op2 : rhs.kSet) {
                    if (op2.region.isGlobal()) {
                        if (bits <= 64) {
                            if (Long.compareUnsigned((op1.value + op2.value) & getMask(bits), op1.value) >= 0) {
                                hasFalse = true;
                            } else {
                                hasTrue = true;
                            }
                        } else {
                            BigInteger bigOp1 = op1.toBigInteger(bits, false);
                            BigInteger bigOp2 = op2.toBigInteger(bits, false);
                            if (bigOp1.add(bigOp2).and(getBigMask(bits)).compareTo(bigOp1) >= 0) {
                                hasFalse = true;
                            } else {
                                hasTrue = true;
                            }
                        }
                        if (hasTrue && hasFalse) {
                            return getUnknown(provRes, resMayUninit, taintRes);
                        }
                    }
                }
            }
        }
        if (hasTrue) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        if (hasFalse) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet int_scarry(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getUnknown(provRes, resMayUninit, taintRes);
        }

        boolean hasTrue = false;
        boolean hasFalse = false;
        for (AbsVal op1 : kSet) {
            if (op1.region.isGlobal()) {
                for (AbsVal op2 : rhs.kSet) {
                    if (op2.region.isGlobal()) {
                        boolean sBit1;
                        boolean sBit2;
                        boolean sBitR;
                        if (bits <= 64) {
                            AbsVal r = new AbsVal(op1.value + op2.value);
                            sBit1 = op1.isNegative(bits);
                            sBit2 = op2.isNegative(bits);
                            sBitR = r.isNegative(bits);
                        } else {
                            BigInteger bigOp1 = op1.toBigInteger(bits, false);
                            BigInteger bigOp2 = op2.toBigInteger(bits, false);
                            BigInteger bigRes = bigOp1.add(bigOp2).and(getBigMask(bits));
                            sBit1 = bigOp1.testBit(bits - 1);
                            sBit2 = bigOp2.testBit(bits - 1);
                            sBitR = bigRes.testBit(bits - 1);
                        }
                        if (sBit1 != sBit2) {
                            hasFalse = true;
                        } else if (sBitR != sBit1) {
                            hasTrue = true;
                        } else {
                            hasFalse = true;
                        }
                        if (hasTrue && hasFalse) {
                            return getUnknown(provRes, resMayUninit, taintRes);
                        }
                    }
                }
            }
        }
        if (hasTrue) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        if (hasFalse) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet int_sborrow(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getUnknown(provRes, resMayUninit, taintRes);
        }

        boolean hasTrue = false;
        boolean hasFalse = false;
        for (AbsVal op1 : kSet) {
            if (op1.region.isGlobal()) {
                for (AbsVal op2 : rhs.kSet) {
                    if (op2.region.isGlobal()) {
                        BigInteger bigOp1 = op1.toBigInteger(bits, true);
                        BigInteger bigOp2 = op2.toBigInteger(bits, true);
                        BigInteger bigRes = bigOp1.subtract(bigOp2);
                        if (bigRes.bitLength() > (bits - 1)) {
                            hasTrue = true;
                        } else {
                            hasFalse = true;
                        }
                        if (hasTrue && hasFalse) {
                            return getUnknown(provRes, resMayUninit, taintRes);
                        }
                    }
                }
            }
        }
        if (hasTrue) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        if (hasFalse) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet int_less(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getUnknown(provRes, resMayUninit, taintRes);
        }

        boolean hasTrue = false;
        boolean hasFalse = false;
        for (AbsVal op1 : kSet) {
            if (op1.region.isGlobal()) {
                for (AbsVal op2 : rhs.kSet) {
                    if (op2.region.isGlobal()) {
                        if (bits <= 64) {
                            if (Long.compareUnsigned(op1.value, op2.value) < 0) {
                                hasTrue = true;
                            } else {
                                hasFalse = true;
                            }
                        } else {
                            BigInteger bigOp1 = op1.toBigInteger(bits, false);
                            BigInteger bigOp2 = op2.toBigInteger(bits, false);
                            if (bigOp1.compareTo(bigOp2) < 0) {
                                hasTrue = true;
                            } else {
                                hasFalse = true;
                            }
                        }
                        if (hasTrue && hasFalse) {
                            return getUnknown(provRes, resMayUninit, taintRes);
                        }
                    }
                }
            }
        }
        if (hasTrue) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        if (hasFalse) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet int_sless(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getUnknown(provRes, resMayUninit, taintRes);
        }

        boolean hasTrue = false;
        boolean hasFalse = false;
        for (AbsVal op1 : kSet) {
            if (op1.region.isGlobal()) {
                for (AbsVal op2 : rhs.kSet) {
                    if (op2.region.isGlobal()) {
                        if (bits <= 64) {
                            long signed1 = AbsVal.signExtendToLong(op1.value, bits);
                            long signed2 = AbsVal.signExtendToLong(op2.value, bits);
                            if (signed1 < signed2) {
                                hasTrue = true;
                            } else {
                                hasFalse = true;
                            }
                        } else {
                            BigInteger bigOp1 = op1.toBigInteger(bits, true);
                            BigInteger bigOp2 = op2.toBigInteger(bits, true);
                            if (bigOp1.compareTo(bigOp2) < 0) {
                                hasTrue = true;
                            } else {
                                hasFalse = true;
                            }
                        }
                        if (hasTrue && hasFalse) {
                            return getUnknown(provRes, resMayUninit, taintRes);
                        }
                    }
                }
            }
        }
        if (hasTrue) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        if (hasFalse) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet int_equal(KSet rhs) {
        requireSameWidth(this, rhs);
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getUnknown(provRes, resMayUninit, taintRes);
        }

        if (kSet.size() == 1 && rhs.kSet.size() == 1) {
            if (kSet.equals(rhs.kSet)) {
                return getTrue(provRes, resMayUninit, taintRes);
            }
            return getFalse(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet bool_xor(KSet rhs) {
        if (bits != 8 || rhs.bits != 8) {
            throw new IllegalArgumentException("bool_xor requires 8-bit operands, got " + bits + " and " + rhs.bits);
        }
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTrue() && rhs.isTrue()) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        if (isTrue() && rhs.isFalse()) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        if (isFalse() && rhs.isTrue()) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        if (isFalse() && rhs.isFalse()) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet bool_or(KSet rhs) {
        if (bits != 8 || rhs.bits != 8) {
            throw new IllegalArgumentException("bool_or requires 8-bit operands, got " + bits + " and " + rhs.bits);
        }
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTrue() || rhs.isTrue()) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        if (isFalse() && rhs.isFalse()) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet bool_and(KSet rhs) {
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getUnknown(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isFalse() || rhs.isFalse()) {
            return getFalse(provRes, resMayUninit, taintRes);
        }
        if (isTrue() && rhs.isTrue()) {
            return getTrue(provRes, resMayUninit, taintRes);
        }
        return getUnknown(provRes, resMayUninit, taintRes);
    }

    /**
     * @hidden
     */
    public KSet bool_not() {
        if (isUninitialized()) {
            return getUnknown(provenance.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taints);
        }
        if (isTrue()) {
            return getFalse(provenance, mayUninit, taints);
        } else if (isFalse()) {
            return getTrue(provenance, mayUninit, taints);
        } else {
            return getUnknown(provenance, mayUninit, taints);
        }
    }

    /**
     * @hidden
     * Concatenation operation that understands the endianess of the data.
     * this KSet contains the most significant part, rhs is least significant part.
     */
    public KSet piece(KSet rhs) {
        int resBits = bits + rhs.bits;
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();

        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || rhs.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }
        KSet res = new KSet(JImmutables.set(), resBits, false, resMayUninit, provRes, taintRes);
        if (isBot() || rhs.isBot()) {
            return res;
        }
        for (AbsVal mostPart : kSet) {
            if (mostPart.region.isGlobal()) {
                for (AbsVal leastPart : rhs.kSet) {
                    if (leastPart.region.isGlobal()) {
                        AbsVal val;
                        if (resBits <= 64) {
                            long tmp = (mostPart.value << rhs.bits) | leastPart.value;
                            val = new AbsVal(Global.getInstance(), tmp);
                        } else {
                            BigInteger bigMostPart = mostPart.toBigInteger(bits, false);
                            BigInteger bigLeastPart = leastPart.toBigInteger(rhs.bits, false);
                            BigInteger bigTmp = bigMostPart.shiftLeft(rhs.bits).or(bigLeastPart);
                            val = new AbsVal(Global.getInstance(), bigTmp);
                        }
                        res = insertWithWidening(res, val);
                        if (res.isTop()) {
                            return res;
                        }
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     * Truncate operator that understands the endianess of the data.
     */
    public KSet subPiece(KSet rhs, int resBits) {
        if (rhs.isTop()) {
            throw new IllegalArgumentException("subPiece byteCount operand cannot be TOP");
        }
        long taintRes = getBinaryTaintResult(rhs);
        ProvenanceSet provRes = getBinaryProvenance(rhs);
        boolean resMayUninit = this.mayBeUninitialized() || rhs.mayBeUninitialized();
        if (this.isUninitialized() || rhs.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }
        KSet res = new KSet(JImmutables.set(), resBits, false, resMayUninit, provRes, taintRes);
        if (isBot() || rhs.isBot()) {
            return res;
        }
        for (AbsVal op : kSet) {
            if (op.region.isGlobal()) {
                for (AbsVal byteCount : rhs.kSet) {
                    if (byteCount.region.isGlobal() && !byteCount.isBigVal()) {
                        long shiftBytes = byteCount.value;
                        if (shiftBytes < 0) {
                            continue;
                        }
                        AbsVal val;
                        if (bits <= 64) {
                            long shiftBits = shiftBytes > 8 ? 64L : shiftBytes * 8L;
                            long tmp = (shiftBits >= 64 || shiftBits >= bits)
                                    ? 0L
                                    : (op.value >>> shiftBits) & getMask(resBits);
                            val = new AbsVal(Global.getInstance(), tmp);
                        } else {
                            BigInteger bigTmp;
                            if (shiftBytes * 8L >= bits) {
                                bigTmp = BigInteger.ZERO;
                            } else {
                                bigTmp = op.toBigInteger(bits, false)
                                        .shiftRight((int) (shiftBytes * 8L))
                                        .and(getBigMask(resBits));
                            }
                            val = new AbsVal(Global.getInstance(), bigTmp);
                        }
                        res = insertWithWidening(res, val);
                        if (res.isTop()) {
                            return res;
                        }
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet truncate(int begin, long bytes) {
        return this.truncate(begin, (int) bytes);
    }

    /**
     * @hidden
     */
    public KSet truncate(long begin, long bytes) {
        return this.truncate((int) begin, (int) bytes);
    }

    /**
     * @hidden
     */
    public KSet truncate(int begin, int bytes) {
        if (isUninitialized()) {
            return getTop(provenance.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taints);
        }
        if (isTop()) {
            return this;
        }
        if (begin < 0 || bytes < 0 || ((long) begin * 8L + (long) bytes * 8L) > this.bits) {
            throw new IllegalArgumentException(
                    "Invalid truncate range [" + begin + ", +" + bytes + "] for bits=" + this.bits);
        }

        KSet res = new KSet(JImmutables.set(), bytes * 8, false, mayUninit, provenance, taints);
        if (isBot()) {
            return res;
        }
        boolean littleEndian = GlobalState.arch == null || GlobalState.arch.isLittleEndian();
        BigInteger mask;
        if (littleEndian) {
            mask = getBigMask((begin + bytes) * 8);
            for (AbsVal val : this.kSet) {
                BigInteger bigOp = val.toBigInteger(bits, false);
                res = insertWithWidening(
                        res, new AbsVal(val.region, bigOp.and(mask).shiftRight(begin * 8)));
                if (res.isTop()) {
                    return res;
                }
            }
        } else {
            mask = getBigMask(bits - begin * 8);
            for (AbsVal val : this.kSet) {
                BigInteger bigOp = val.toBigInteger(bits, false);
                res = insertWithWidening(
                        res, new AbsVal(val.region, bigOp.and(mask).shiftRight(bits - (begin + bytes) * 8)));
                if (res.isTop()) {
                    return res;
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet concat(KSet following) {
        long taintRes = getBinaryTaintResult(following);
        ProvenanceSet provRes = getBinaryProvenance(following);
        boolean resMayUninit = this.mayBeUninitialized() || following.mayBeUninitialized();

        if (this.isUninitialized() || following.isUninitialized()) {
            return getTop(provRes.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taintRes);
        }
        if (isTop() || following.isTop()) {
            return getTop(provRes, resMayUninit, taintRes);
        }

        KSet res = new KSet(
                JImmutables.set(), this.bits + following.bits, false, resMayUninit, provRes, taintRes);
        if (isBot() || following.isBot()) {
            return res;
        }

        boolean littleEndian = GlobalState.arch == null || GlobalState.arch.isLittleEndian();
        KSet higher = littleEndian ? following : this;
        KSet lower = littleEndian ? this : following;

        for (AbsVal higherOp : higher.kSet) {
            for (AbsVal lowerOp : lower.kSet) {
                if (lowerOp.region.equals(higherOp.region)) {
                    BigInteger bigHigherOp = higherOp.toBigInteger(higher.bits, false);
                    BigInteger bigLowerOp = lowerOp.toBigInteger(lower.bits, false);
                    bigHigherOp = bigHigherOp.shiftLeft(lower.bits);
                    res = insertWithWidening(
                            res, new AbsVal(lowerOp.region, bigHigherOp.add(bigLowerOp)));
                    if (res.isTop()) {
                        return res;
                    }
                }
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    public KSet count_bits(int outBits) {
        if (isUninitialized()) {
            return getTop(provenance.markIncomplete(DiagnosticCode.UNINITIALIZED_READ), true, taints);
        }
        if (isTop()) {
            return this;
        }

        KSet res = new KSet(JImmutables.set(), outBits, false, mayUninit, provenance, taints);
        for (AbsVal op : kSet) {
            int bitsCount;
            if (!op.isBigVal()) {
                long masked = this.bits <= 64 ? (op.value & getMask(this.bits)) : op.value;
                bitsCount = Long.bitCount(masked);
            } else {
                BigInteger bigOp = op.toBigInteger(this.bits, false).and(getBigMask(this.bits));
                bitsCount = bigOp.bitCount();
            }
            res = insertWithWidening(res, new AbsVal(op.region, bitsCount & getMask(outBits)));
            if (res.isTop()) {
                return res;
            }
        }
        return res;
    }

    /**
     * @hidden
     */
    @Override
    public String toString() {
        if (isTop()) {
            return (mayUninit ? "TOP(uninit)#" : "TOP#") + taints;
        }
        if (isUninitialized()) {
            return "UNINITIALIZED#" + taints;
        }
        if (kSet.isEmpty()) {
            return "BOT#" + taints;
        }
        return kSet.toString() + (mayUninit ? "(uninit)#" : "#") + taints;
    }

    /**
     * @hidden
     */
    @Override
    public boolean equals(Object rhs) {
        if (this == rhs) {
            return true;
        }
        if (!(rhs instanceof KSet other)) {
            return false;
        }
        if (this.isTop() || other.isTop()) {
            return this.isTop() && other.isTop()
                    && this.mayUninit == other.mayUninit
                    && this.taints == other.taints
                    && Objects.equals(this.provenance, other.provenance);
        }
        if (this.isUninitialized() || other.isUninitialized()) {
            return this.isUninitialized() && other.isUninitialized()
                    && this.bits == other.bits
                    && this.taints == other.taints
                    && Objects.equals(this.provenance, other.provenance);
        }
        if (this.isBot() || other.isBot()) {
            return this.isBot() && other.isBot()
                    && this.bits == other.bits
                    && this.mayUninit == other.mayUninit
                    && this.taints == other.taints
                    && Objects.equals(this.provenance, other.provenance);
        }
        return this.bits == other.bits
                && this.mayUninit == other.mayUninit
                && this.taints == other.taints
                && Objects.equals(this.provenance, other.provenance)
                && kSet.equals(other.kSet);
    }

    /**
     * @hidden
     */
    @Override
    public int hashCode() {
        int stateTag = isTop() ? 1 : (isUninitialized() ? 2 : (isBot() ? 3 : 4));
        int effectiveBits = isTop() ? 0 : bits;
        return Objects.hash(stateTag, effectiveBits, mayUninit, taints, provenance, kSet);
    }

    /**
     * @hidden
     */
    @Override
    public Iterator<AbsVal> iterator() {
        return kSet.iterator();
    }
}
