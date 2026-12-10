package com.bai.env;

import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.env.TaintMap.OriginRecord;
import java.util.BitSet;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.NavigableSet;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Predicate;

/**
 * Immutable bounded provenance set tracking collision-free {@code originId}s beyond 64 origins
 * and propagating explicit {@code INCOMPLETE} uncertainty with {@link DiagnosticCode} reasons (§6.4).
 */
public final class ProvenanceSet {

    /**
     * Three-valued membership outcome for a queried provenance origin.
     */
    public enum Membership {
        PRESENT,
        ABSENT,
        UNKNOWN
    }

    private static final ProvenanceSet EMPTY = new ProvenanceSet(
            new BitSet(), false, EnumSet.noneOf(DiagnosticCode.class));

    private final BitSet originIds;
    private final boolean incomplete;
    private final EnumSet<DiagnosticCode> diagnosticCodes;

    private ProvenanceSet(
            BitSet originIds, boolean incomplete, EnumSet<DiagnosticCode> diagnosticCodes) {
        this.originIds = (BitSet) originIds.clone();
        this.incomplete = incomplete;
        this.diagnosticCodes = diagnosticCodes.isEmpty()
                ? EnumSet.noneOf(DiagnosticCode.class)
                : EnumSet.copyOf(diagnosticCodes);
    }

    /**
     * Returns the exact empty provenance set.
     */
    public static ProvenanceSet empty() {
        return EMPTY;
    }

    /**
     * Returns an exact singleton provenance set containing {@code originId}.
     */
    public static ProvenanceSet of(int originId) {
        if (originId < 0) {
            throw new IllegalArgumentException("originId must be >= 0, got: " + originId);
        }
        BitSet bits = new BitSet();
        bits.set(originId);
        return new ProvenanceSet(bits, false, EnumSet.noneOf(DiagnosticCode.class));
    }

    /**
     * Returns an exact (or overflowed {@code INCOMPLETE}) provenance set from {@code originIds}.
     */
    public static ProvenanceSet of(Collection<Integer> originIds) {
        return of(originIds, TaintMap.getMaxOrigins());
    }

    /**
     * Returns a provenance set from {@code originIds}, capping at {@code maxOrigins}.
     */
    public static ProvenanceSet of(Collection<Integer> originIds, int maxOrigins) {
        Objects.requireNonNull(originIds, "originIds");
        if (originIds.isEmpty()) {
            return EMPTY;
        }
        BitSet bits = new BitSet();
        for (Integer id : originIds) {
            if (id == null || id < 0) {
                throw new IllegalArgumentException("Invalid originId: " + id);
            }
            bits.set(id);
        }
        return normalize(bits, false, EnumSet.noneOf(DiagnosticCode.class), maxOrigins);
    }

    /**
     * Returns an {@code INCOMPLETE} provenance set with no known origin IDs and the given diagnostic codes.
     */
    public static ProvenanceSet incomplete(DiagnosticCode... codes) {
        EnumSet<DiagnosticCode> codeSet = EnumSet.noneOf(DiagnosticCode.class);
        if (codes != null) {
            for (DiagnosticCode code : codes) {
                if (code != null) {
                    codeSet.add(code);
                }
            }
        }
        return new ProvenanceSet(new BitSet(), true, codeSet);
    }

    /**
     * Returns an {@code INCOMPLETE} provenance set preserving {@code knownIds} and {@code codes}.
     */
    public static ProvenanceSet incomplete(
            Collection<Integer> knownIds, EnumSet<DiagnosticCode> codes) {
        return incomplete(knownIds, codes, TaintMap.getMaxOrigins());
    }

    /**
     * Returns an {@code INCOMPLETE} provenance set preserving up to {@code maxOrigins} {@code knownIds}.
     */
    public static ProvenanceSet incomplete(
            Collection<Integer> knownIds, EnumSet<DiagnosticCode> codes, int maxOrigins) {
        BitSet bits = new BitSet();
        if (knownIds != null) {
            for (Integer id : knownIds) {
                if (id == null || id < 0) {
                    throw new IllegalArgumentException("Invalid originId: " + id);
                }
                bits.set(id);
            }
        }
        EnumSet<DiagnosticCode> copy = codes == null || codes.isEmpty()
                ? EnumSet.noneOf(DiagnosticCode.class)
                : EnumSet.copyOf(codes);
        return normalize(bits, true, copy, maxOrigins);
    }

    /**
     * Converts a legacy 64-bit taint bitmap into a {@link ProvenanceSet}.
     */
    public static ProvenanceSet fromLegacyMask(long taints) {
        if (taints == 0L) {
            return EMPTY;
        }
        BitSet bits = new BitSet(64);
        for (int i = 0; i < 64; i++) {
            if (((taints >>> i) & 1L) != 0L) {
                bits.set(i);
            }
        }
        return new ProvenanceSet(bits, false, EnumSet.noneOf(DiagnosticCode.class));
    }

    /**
     * Converts known origin IDs below 64 into a legacy 64-bit bitmap.
     */
    public long toLegacyMask() {
        long mask = 0L;
        for (int i = originIds.nextSetBit(0); i >= 0 && i < 64; i = originIds.nextSetBit(i + 1)) {
            mask |= (1L << i);
        }
        return mask;
    }

    /**
     * Commutative, associative, idempotent lattice union using {@link TaintMap#getMaxOrigins()}.
     */
    public ProvenanceSet union(ProvenanceSet other) {
        return union(other, TaintMap.getMaxOrigins());
    }

    /**
     * Commutative, associative, idempotent lattice union bounded by {@code maxOrigins}.
     */
    public ProvenanceSet union(ProvenanceSet other, int maxOrigins) {
        Objects.requireNonNull(other, "other");
        if (maxOrigins < 1) {
            throw new IllegalArgumentException("maxOrigins must be >= 1, got: " + maxOrigins);
        }
        if (this == other) {
            return this;
        }
        if (this.isEmpty() && !this.incomplete && other.originIds.cardinality() <= maxOrigins) {
            return other;
        }
        if (other.isEmpty() && !other.incomplete && this.originIds.cardinality() <= maxOrigins) {
            return this;
        }

        BitSet mergedBits = (BitSet) this.originIds.clone();
        mergedBits.or(other.originIds);
        boolean mergedIncomplete = this.incomplete || other.incomplete;
        EnumSet<DiagnosticCode> mergedCodes = EnumSet.noneOf(DiagnosticCode.class);
        mergedCodes.addAll(this.diagnosticCodes);
        mergedCodes.addAll(other.diagnosticCodes);
        return normalize(mergedBits, mergedIncomplete, mergedCodes, maxOrigins);
    }

    /**
     * Returns an {@code INCOMPLETE} copy of this provenance set adding {@code code}.
     */
    public ProvenanceSet markIncomplete(DiagnosticCode code) {
        Objects.requireNonNull(code, "code");
        if (this.incomplete && this.diagnosticCodes.contains(code)) {
            return this;
        }
        EnumSet<DiagnosticCode> codes = this.diagnosticCodes.isEmpty()
                ? EnumSet.of(code)
                : EnumSet.copyOf(this.diagnosticCodes);
        codes.add(code);
        return new ProvenanceSet(this.originIds, true, codes);
    }

    /**
     * Returns {@code true} if uncertainty has degraded this set to {@code INCOMPLETE}.
     */
    public boolean isIncomplete() {
        return incomplete;
    }

    /**
     * Returns {@code true} if no known origin IDs are recorded (even if {@code INCOMPLETE}).
     */
    public boolean isEmpty() {
        return originIds.isEmpty();
    }

    /**
     * Returns {@code true} if any known origin ID is present or the set is {@code INCOMPLETE}.
     */
    public boolean hasAnyOrIncomplete() {
        return !originIds.isEmpty() || incomplete;
    }

    /**
     * Returns the number of known origin IDs.
     */
    public int size() {
        return originIds.cardinality();
    }

    /**
     * Returns an unmodifiable sorted set of known {@code originId}s.
     */
    public Set<Integer> knownOriginIds() {
        if (originIds.isEmpty()) {
            return Collections.emptySet();
        }
        NavigableSet<Integer> ids = new TreeSet<>();
        for (int i = originIds.nextSetBit(0); i >= 0; i = originIds.nextSetBit(i + 1)) {
            ids.add(i);
        }
        return Collections.unmodifiableNavigableSet(ids);
    }

    /**
     * Returns an unmodifiable set of diagnostic codes explaining incompleteness.
     */
    public Set<DiagnosticCode> getDiagnosticCodes() {
        if (diagnosticCodes.isEmpty()) {
            return Collections.emptySet();
        }
        return Collections.unmodifiableSet(EnumSet.copyOf(diagnosticCodes));
    }

    /**
     * Three-valued membership test for {@code originId}.
     */
    public Membership contains(int originId) {
        if (originId < 0) {
            return Membership.ABSENT;
        }
        if (originIds.get(originId)) {
            return Membership.PRESENT;
        }
        return incomplete ? Membership.UNKNOWN : Membership.ABSENT;
    }

    /**
     * Returns {@code true} if any known {@link OriginRecord} in this set satisfies {@code predicate}.
     */
    public boolean matches(Predicate<OriginRecord> predicate) {
        return matchesMembership(predicate) == Membership.PRESENT;
    }

    /**
     * Three-valued predicate check across known {@link OriginRecord}s and completeness state.
     */
    public Membership matchesMembership(Predicate<OriginRecord> predicate) {
        Objects.requireNonNull(predicate, "predicate");
        for (int i = originIds.nextSetBit(0); i >= 0; i = originIds.nextSetBit(i + 1)) {
            OriginRecord record = TaintMap.getOrigin(i);
            if (record != null && predicate.test(record)) {
                return Membership.PRESENT;
            }
        }
        return incomplete ? Membership.UNKNOWN : Membership.ABSENT;
    }

    private static ProvenanceSet normalize(
            BitSet bits, boolean incomplete, EnumSet<DiagnosticCode> codes, int maxOrigins) {
        if (maxOrigins < 1) {
            throw new IllegalArgumentException("maxOrigins must be >= 1, got: " + maxOrigins);
        }
        if (bits.cardinality() > maxOrigins) {
            BitSet capped = new BitSet();
            int kept = 0;
            for (int i = bits.nextSetBit(0); i >= 0 && kept < maxOrigins; i = bits.nextSetBit(i + 1)) {
                capped.set(i);
                kept++;
            }
            bits = capped;
            incomplete = true;
            codes.add(DiagnosticCode.PROVENANCE_BOUND_EXCEEDED);
        }
        if (bits.isEmpty() && !incomplete && codes.isEmpty()) {
            return EMPTY;
        }
        return new ProvenanceSet(bits, incomplete, codes);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof ProvenanceSet other)) {
            return false;
        }
        return this.incomplete == other.incomplete
                && this.originIds.equals(other.originIds)
                && this.diagnosticCodes.equals(other.diagnosticCodes);
    }

    @Override
    public int hashCode() {
        return Objects.hash(originIds, incomplete, diagnosticCodes);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append(incomplete ? "INCOMPLETE" : "EXACT");
        sb.append(knownOriginIds());
        if (!diagnosticCodes.isEmpty()) {
            sb.append(diagnosticCodes);
        }
        return sb.toString();
    }
}
