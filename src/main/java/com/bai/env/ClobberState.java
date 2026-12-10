package com.bai.env;

import com.bai.env.region.Local;
import com.bai.env.region.RegionBase;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Immutable per-{@link AbsEnv} clobbered byte-span tracker maintaining disjointness with
 * {@code envMap} ({@code envMap ∩ ClobberState = ∅}) and preserving per-span {@code mayUninit}
 * and uncertain-store provenance (§6.2).
 */
public final class ClobberState {

    /**
     * Half-open clobbered byte interval {@code [begin, end)} with {@code mayUninit} and provenance.
     */
    public record ClobberSpan(long begin, long end, boolean mayUninit, ProvenanceSet provenance) {

        public ClobberSpan {
            if (begin >= end) {
                throw new IllegalArgumentException("ClobberSpan requires begin < end, got [" + begin + ", " + end + ")");
            }
            Objects.requireNonNull(provenance, "provenance");
        }

        public boolean overlaps(long otherBegin, long otherEnd) {
            return this.begin < otherEnd && otherBegin < this.end;
        }

        public long length() {
            return end - begin;
        }
    }

    /**
     * Empty {@link ClobberState}.
     */
    public static final ClobberState EMPTY = new ClobberState(Collections.emptyMap());

    private final Map<RegionBase, List<ClobberSpan>> regionSpans;

    private ClobberState(Map<RegionBase, List<ClobberSpan>> regionSpans) {
        this.regionSpans = regionSpans;
    }

    public boolean isEmpty() {
        return regionSpans.isEmpty();
    }

    /**
     * Adds clobbered byte span {@code [begin, end)} on {@code region}, splitting/merging overlapping spans.
     */
    public ClobberState addSpan(
            RegionBase region, long begin, long end, boolean mayUninit, ProvenanceSet provenance) {
        Objects.requireNonNull(region, "region");
        if (begin >= end) {
            return this;
        }
        ProvenanceSet safeProv = provenance == null ? ProvenanceSet.empty() : provenance;
        List<ClobberSpan> existing = regionSpans.getOrDefault(region, Collections.emptyList());
        List<ClobberSpan> updated = mergeSpan(existing, begin, end, mayUninit, safeProv);
        if (updated.equals(existing)) {
            return this;
        }
        NavigableMap<RegionBase, List<ClobberSpan>> next = copySortedMap();
        next.put(region, Collections.unmodifiableList(updated));
        return new ClobberState(Collections.unmodifiableNavigableMap(next));
    }

    /**
     * Subtracts {@code [begin, end)} from {@code region} (called on strong-update writes to preserve disjointness).
     */
    public ClobberState carveOut(RegionBase region, long begin, long end) {
        if (region == null || begin >= end || isEmpty()) {
            return this;
        }
        List<ClobberSpan> existing = regionSpans.get(region);
        if (existing == null || existing.isEmpty()) {
            return this;
        }
        List<ClobberSpan> remaining = new ArrayList<>(existing.size());
        boolean changed = false;
        for (ClobberSpan sp : existing) {
            if (!sp.overlaps(begin, end)) {
                remaining.add(sp);
                continue;
            }
            changed = true;
            if (sp.begin() < begin) {
                remaining.add(new ClobberSpan(sp.begin(), begin, sp.mayUninit(), sp.provenance()));
            }
            if (sp.end() > end) {
                remaining.add(new ClobberSpan(end, sp.end(), sp.mayUninit(), sp.provenance()));
            }
        }
        if (!changed) {
            return this;
        }
        NavigableMap<RegionBase, List<ClobberSpan>> next = copySortedMap();
        if (remaining.isEmpty()) {
            next.remove(region);
        } else {
            next.put(region, Collections.unmodifiableList(remaining));
        }
        return next.isEmpty() ? EMPTY : new ClobberState(Collections.unmodifiableNavigableMap(next));
    }

    /**
     * Removes all clobbered spans associated with {@code region}.
     */
    public ClobberState stripRegion(RegionBase region) {
        if (region == null || !regionSpans.containsKey(region)) {
            return this;
        }
        NavigableMap<RegionBase, List<ClobberSpan>> next = copySortedMap();
        next.remove(region);
        return next.isEmpty() ? EMPTY : new ClobberState(Collections.unmodifiableNavigableMap(next));
    }

    /**
     * Returns all disjoint sorted spans recorded for {@code region}.
     */
    public List<ClobberSpan> getSpans(RegionBase region) {
        return regionSpans.getOrDefault(region, Collections.emptyList());
    }

    /**
     * Returns sorted spans on {@code region} clipped to {@code [begin, end)}.
     */
    public List<ClobberSpan> getOverlappingSpans(RegionBase region, long begin, long end) {
        if (region == null || begin >= end) {
            return Collections.emptyList();
        }
        List<ClobberSpan> spans = regionSpans.get(region);
        if (spans == null || spans.isEmpty()) {
            return Collections.emptyList();
        }
        List<ClobberSpan> result = new ArrayList<>();
        for (ClobberSpan sp : spans) {
            if (sp.end() <= begin) {
                continue;
            }
            if (sp.begin() >= end) {
                break;
            }
            long subBegin = Math.max(sp.begin(), begin);
            long subEnd = Math.min(sp.end(), end);
            result.add(new ClobberSpan(subBegin, subEnd, sp.mayUninit(), sp.provenance()));
        }
        return Collections.unmodifiableList(result);
    }

    /**
     * Returns {@code true} if any clobbered span on {@code region} overlaps {@code [begin, end)}.
     */
    public boolean hasOverlap(RegionBase region, long begin, long end) {
        if (region == null || begin >= end) {
            return false;
        }
        List<ClobberSpan> spans = regionSpans.get(region);
        if (spans == null || spans.isEmpty()) {
            return false;
        }
        for (ClobberSpan sp : spans) {
            if (sp.end() <= begin) {
                continue;
            }
            if (sp.begin() >= end) {
                break;
            }
            return true;
        }
        return false;
    }

    /**
     * Returns all {@link Local} regions present in this {@link ClobberState}.
     */
    public Set<Local> getLocalRegions() {
        if (regionSpans.isEmpty()) {
            return Collections.emptySet();
        }
        Set<Local> locals = new LinkedHashSet<>();
        for (RegionBase region : regionSpans.keySet()) {
            if (region instanceof Local local) {
                locals.add(local);
            }
        }
        return Collections.unmodifiableSet(locals);
    }

    /**
     * Returns an unmodifiable set of regions tracked by this {@link ClobberState}.
     */
    public Set<RegionBase> getRegions() {
        return regionSpans.keySet();
    }

    /**
     * Returns the full immutable region-to-spans map.
     */
    public Map<RegionBase, List<ClobberSpan>> asMap() {
        return regionSpans;
    }

    /**
     * Monotonically joins two {@link ClobberState}s, splitting overlaps and ORing {@code mayUninit}.
     */
    public ClobberState join(ClobberState other) {
        Objects.requireNonNull(other, "other");
        if (this == other || other.isEmpty()) {
            return this;
        }
        if (this.isEmpty()) {
            return other;
        }
        NavigableMap<RegionBase, List<ClobberSpan>> merged = copySortedMap();
        boolean changed = false;
        for (Map.Entry<RegionBase, List<ClobberSpan>> entry : other.regionSpans.entrySet()) {
            RegionBase region = entry.getKey();
            List<ClobberSpan> existing = merged.getOrDefault(region, Collections.emptyList());
            List<ClobberSpan> updated = existing;
            for (ClobberSpan sp : entry.getValue()) {
                updated = mergeSpan(updated, sp.begin(), sp.end(), sp.mayUninit(), sp.provenance());
            }
            if (!updated.equals(existing)) {
                merged.put(region, Collections.unmodifiableList(updated));
                changed = true;
            }
        }
        return changed ? new ClobberState(Collections.unmodifiableNavigableMap(merged)) : this;
    }

    private NavigableMap<RegionBase, List<ClobberSpan>> copySortedMap() {
        TreeMap<RegionBase, List<ClobberSpan>> map = new TreeMap<>(ALoc.REGION_COMPARATOR);
        map.putAll(regionSpans);
        return map;
    }

    private static List<ClobberSpan> mergeSpan(
            List<ClobberSpan> existing,
            long begin,
            long end,
            boolean mayUninit,
            ProvenanceSet provenance) {
        List<ClobberSpan> raw = new ArrayList<>(existing.size() + 2);
        long cur = begin;
        for (ClobberSpan sp : existing) {
            if (sp.end() <= cur) {
                raw.add(sp);
                continue;
            }
            if (sp.begin() >= end) {
                if (cur < end) {
                    raw.add(new ClobberSpan(cur, end, mayUninit, provenance));
                    cur = end;
                }
                raw.add(sp);
                continue;
            }
            if (sp.begin() < cur) {
                raw.add(new ClobberSpan(sp.begin(), cur, sp.mayUninit(), sp.provenance()));
            }
            if (cur < sp.begin()) {
                raw.add(new ClobberSpan(cur, sp.begin(), mayUninit, provenance));
                cur = sp.begin();
            }
            long overlapEnd = Math.min(sp.end(), end);
            raw.add(new ClobberSpan(
                    cur,
                    overlapEnd,
                    sp.mayUninit() || mayUninit,
                    sp.provenance().union(provenance)));
            cur = overlapEnd;
            if (sp.end() > end) {
                raw.add(new ClobberSpan(end, sp.end(), sp.mayUninit(), sp.provenance()));
            }
        }
        if (cur < end) {
            raw.add(new ClobberSpan(cur, end, mayUninit, provenance));
        }

        List<ClobberSpan> coalesced = new ArrayList<>(raw.size());
        for (ClobberSpan sp : raw) {
            if (!coalesced.isEmpty()) {
                ClobberSpan prev = coalesced.get(coalesced.size() - 1);
                if (prev.end() == sp.begin()
                        && prev.mayUninit() == sp.mayUninit()
                        && prev.provenance().equals(sp.provenance())) {
                    coalesced.set(
                            coalesced.size() - 1,
                            new ClobberSpan(prev.begin(), sp.end(), prev.mayUninit(), prev.provenance()));
                    continue;
                }
            }
            coalesced.add(sp);
        }
        return coalesced;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof ClobberState other)) {
            return false;
        }
        return regionSpans.equals(other.regionSpans);
    }

    @Override
    public int hashCode() {
        return regionSpans.hashCode();
    }

    @Override
    public String toString() {
        return regionSpans.toString();
    }
}
