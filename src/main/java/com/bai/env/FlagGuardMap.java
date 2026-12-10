package com.bai.env;

import com.bai.env.region.RegionBase;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable cross-instruction flag provenance and bounded copy-alias map embedded in {@link AbsEnv}
 * for {@code TEST}/{@code CMP} ({@code INT_SUB}) conditional branch zero/non-zero pruning (§6.2).
 */
public final class FlagGuardMap {

    /**
     * Maximum number of aliased {@link ALoc}s retained per equivalence group.
     */
    public static final int MAX_ALIAS_GROUP_SIZE = 16;

    /**
     * Immutable guard mapping a flag/condition {@link ALoc} to the aliased locations it constrains.
     */
    public record GuardEntry(Set<ALoc> testedALocs, boolean zeroWhenTrue) {

        public GuardEntry {
            Objects.requireNonNull(testedALocs, "testedALocs");
            testedALocs = Collections.unmodifiableSet(new LinkedHashSet<>(testedALocs));
        }
    }

    /**
     * Empty {@link FlagGuardMap}.
     */
    public static final FlagGuardMap EMPTY = new FlagGuardMap(Collections.emptyMap(), Collections.emptyMap());

    private final Map<ALoc, GuardEntry> guards;
    private final Map<ALoc, Set<ALoc>> aliases;

    private FlagGuardMap(Map<ALoc, GuardEntry> guards, Map<ALoc, Set<ALoc>> aliases) {
        this.guards = guards;
        this.aliases = aliases;
    }

    public boolean isEmpty() {
        return guards.isEmpty() && aliases.isEmpty();
    }

    /**
     * Records a singleton {@code COPY} or {@code LOAD} alias {@code dst <-> src}, first invalidating
     * any prior alias or guard membership of {@code dst}.
     */
    public FlagGuardMap recordCopyAlias(ALoc dst, ALoc src) {
        Objects.requireNonNull(dst, "dst");
        FlagGuardMap base = this.invalidateALoc(dst);
        if (src == null || dst.equals(src)) {
            return base;
        }
        Set<ALoc> srcGroup = base.aliases.get(src);
        Set<ALoc> merged = new LinkedHashSet<>();
        merged.add(dst);
        merged.add(src);
        if (srcGroup != null) {
            for (ALoc member : srcGroup) {
                if (merged.size() >= MAX_ALIAS_GROUP_SIZE) {
                    break;
                }
                merged.add(member);
            }
        }
        Set<ALoc> immutableGroup = Collections.unmodifiableSet(merged);
        Map<ALoc, Set<ALoc>> nextAliases = new LinkedHashMap<>(base.aliases);
        for (ALoc member : immutableGroup) {
            nextAliases.put(member, immutableGroup);
        }
        return new FlagGuardMap(base.guards, Collections.unmodifiableMap(nextAliases));
    }

    /**
     * Associates {@code flagALoc} with {@code testedALoc} and all of its surviving copy-aliases.
     */
    public FlagGuardMap recordZeroTest(ALoc flagALoc, ALoc testedALoc, boolean zeroWhenTrue) {
        Objects.requireNonNull(flagALoc, "flagALoc");
        Objects.requireNonNull(testedALoc, "testedALoc");
        return recordZeroTest(flagALoc, getAliases(testedALoc), zeroWhenTrue);
    }

    /**
     * Associates {@code flagALoc} directly with an explicit set of tested {@link ALoc}s.
     */
    public FlagGuardMap recordZeroTest(ALoc flagALoc, Set<ALoc> testedALocs, boolean zeroWhenTrue) {
        Objects.requireNonNull(flagALoc, "flagALoc");
        Objects.requireNonNull(testedALocs, "testedALocs");
        if (testedALocs.isEmpty()) {
            return removeGuard(flagALoc);
        }
        GuardEntry entry = new GuardEntry(testedALocs, zeroWhenTrue);
        if (entry.equals(guards.get(flagALoc))) {
            return this;
        }
        Map<ALoc, GuardEntry> nextGuards = new LinkedHashMap<>(guards);
        nextGuards.put(flagALoc, entry);
        return new FlagGuardMap(Collections.unmodifiableMap(nextGuards), aliases);
    }

    /**
     * Removes any guard keyed by {@code flagALoc}.
     */
    public FlagGuardMap removeGuard(ALoc flagALoc) {
        if (flagALoc == null || !guards.containsKey(flagALoc)) {
            return this;
        }
        Map<ALoc, GuardEntry> nextGuards = new LinkedHashMap<>(guards);
        nextGuards.remove(flagALoc);
        return nextGuards.isEmpty() && aliases.isEmpty()
                ? EMPTY
                : new FlagGuardMap(Collections.unmodifiableMap(nextGuards), aliases);
    }

    /**
     * Invalidates all guards and alias entries overlapping {@code written}.
     */
    public FlagGuardMap invalidateALoc(ALoc written) {
        if (written == null || isEmpty()) {
            return this;
        }
        return invalidateSpan(written.getRegion(), written.getBegin(), written.getBegin() + written.getLen());
    }

    /**
     * Invalidates all guards and alias entries overlapping {@code region[begin, end)}.
     */
    public FlagGuardMap invalidateSpan(RegionBase region, long begin, long end) {
        if (region == null || begin >= end || isEmpty()) {
            return this;
        }
        boolean guardsChanged = false;
        Map<ALoc, GuardEntry> nextGuards = new LinkedHashMap<>();
        for (Map.Entry<ALoc, GuardEntry> entry : guards.entrySet()) {
            ALoc flagLoc = entry.getKey();
            if (overlaps(flagLoc, region, begin, end)) {
                guardsChanged = true;
                continue;
            }
            GuardEntry guard = entry.getValue();
            Set<ALoc> surviving = new LinkedHashSet<>();
            boolean memberRemoved = false;
            for (ALoc tested : guard.testedALocs()) {
                if (overlaps(tested, region, begin, end)) {
                    memberRemoved = true;
                } else {
                    surviving.add(tested);
                }
            }
            if (memberRemoved) {
                guardsChanged = true;
                if (!surviving.isEmpty()) {
                    nextGuards.put(flagLoc, new GuardEntry(surviving, guard.zeroWhenTrue()));
                }
            } else {
                nextGuards.put(flagLoc, guard);
            }
        }

        boolean aliasesChanged = false;
        Map<ALoc, Set<ALoc>> nextAliases = new LinkedHashMap<>();
        for (Map.Entry<ALoc, Set<ALoc>> entry : aliases.entrySet()) {
            ALoc key = entry.getKey();
            if (overlaps(key, region, begin, end)) {
                aliasesChanged = true;
                continue;
            }
            Set<ALoc> group = entry.getValue();
            Set<ALoc> surviving = new LinkedHashSet<>();
            boolean memberRemoved = false;
            for (ALoc member : group) {
                if (overlaps(member, region, begin, end)) {
                    memberRemoved = true;
                } else {
                    surviving.add(member);
                }
            }
            if (memberRemoved) {
                aliasesChanged = true;
            }
            if (surviving.size() >= 2) {
                nextAliases.put(key, Collections.unmodifiableSet(surviving));
            } else if (!memberRemoved && group.size() >= 2) {
                nextAliases.put(key, group);
            } else {
                aliasesChanged = true;
            }
        }

        if (!guardsChanged && !aliasesChanged) {
            return this;
        }
        if (nextGuards.isEmpty() && nextAliases.isEmpty()) {
            return EMPTY;
        }
        return new FlagGuardMap(
                guardsChanged ? Collections.unmodifiableMap(nextGuards) : guards,
                aliasesChanged ? Collections.unmodifiableMap(nextAliases) : aliases);
    }

    /**
     * Removes all guards and alias entries belonging to {@code region}.
     */
    public FlagGuardMap invalidateRegion(RegionBase region) {
        if (region == null || isEmpty()) {
            return this;
        }
        boolean guardsChanged = false;
        Map<ALoc, GuardEntry> nextGuards = new LinkedHashMap<>();
        for (Map.Entry<ALoc, GuardEntry> entry : guards.entrySet()) {
            ALoc flagLoc = entry.getKey();
            if (region.equals(flagLoc.getRegion())) {
                guardsChanged = true;
                continue;
            }
            GuardEntry guard = entry.getValue();
            Set<ALoc> surviving = new LinkedHashSet<>();
            boolean removed = false;
            for (ALoc tested : guard.testedALocs()) {
                if (region.equals(tested.getRegion())) {
                    removed = true;
                } else {
                    surviving.add(tested);
                }
            }
            if (removed) {
                guardsChanged = true;
                if (!surviving.isEmpty()) {
                    nextGuards.put(flagLoc, new GuardEntry(surviving, guard.zeroWhenTrue()));
                }
            } else {
                nextGuards.put(flagLoc, guard);
            }
        }

        boolean aliasesChanged = false;
        Map<ALoc, Set<ALoc>> nextAliases = new LinkedHashMap<>();
        for (Map.Entry<ALoc, Set<ALoc>> entry : aliases.entrySet()) {
            ALoc key = entry.getKey();
            if (region.equals(key.getRegion())) {
                aliasesChanged = true;
                continue;
            }
            Set<ALoc> surviving = new LinkedHashSet<>();
            boolean removed = false;
            for (ALoc member : entry.getValue()) {
                if (region.equals(member.getRegion())) {
                    removed = true;
                } else {
                    surviving.add(member);
                }
            }
            if (removed) {
                aliasesChanged = true;
            }
            if (surviving.size() >= 2) {
                nextAliases.put(key, Collections.unmodifiableSet(surviving));
            } else {
                aliasesChanged = true;
            }
        }

        if (!guardsChanged && !aliasesChanged) {
            return this;
        }
        if (nextGuards.isEmpty() && nextAliases.isEmpty()) {
            return EMPTY;
        }
        return new FlagGuardMap(
                guardsChanged ? Collections.unmodifiableMap(nextGuards) : guards,
                aliasesChanged ? Collections.unmodifiableMap(nextAliases) : aliases);
    }

    /**
     * Returns the guard entry for {@code flagALoc}, or {@code null} if none.
     */
    public GuardEntry getGuard(ALoc flagALoc) {
        return flagALoc == null ? null : guards.get(flagALoc);
    }

    /**
     * Returns all surviving copy-aliases of {@code aLoc} (always including {@code aLoc} itself).
     */
    public Set<ALoc> getAliases(ALoc aLoc) {
        if (aLoc == null) {
            return Collections.emptySet();
        }
        Set<ALoc> group = aliases.get(aLoc);
        if (group == null) {
            return Set.of(aLoc);
        }
        return group;
    }

    public Map<ALoc, GuardEntry> getGuards() {
        return guards;
    }

    public Map<ALoc, Set<ALoc>> getAliasMap() {
        return aliases;
    }

    /**
     * Joins two {@link FlagGuardMap}s by intersecting guards and alias groups.
     */
    public FlagGuardMap join(FlagGuardMap other) {
        Objects.requireNonNull(other, "other");
        if (this == other) {
            return this;
        }
        if (this.isEmpty() || other.isEmpty()) {
            return EMPTY;
        }

        Map<ALoc, GuardEntry> joinedGuards = new LinkedHashMap<>();
        for (Map.Entry<ALoc, GuardEntry> entry : this.guards.entrySet()) {
            ALoc flagLoc = entry.getKey();
            GuardEntry rhsGuard = other.guards.get(flagLoc);
            if (rhsGuard == null || rhsGuard.zeroWhenTrue() != entry.getValue().zeroWhenTrue()) {
                continue;
            }
            Set<ALoc> intersection = new LinkedHashSet<>(entry.getValue().testedALocs());
            intersection.retainAll(rhsGuard.testedALocs());
            if (!intersection.isEmpty()) {
                joinedGuards.put(flagLoc, new GuardEntry(intersection, entry.getValue().zeroWhenTrue()));
            }
        }

        Map<ALoc, Set<ALoc>> joinedAliases = new LinkedHashMap<>();
        for (Map.Entry<ALoc, Set<ALoc>> entry : this.aliases.entrySet()) {
            ALoc key = entry.getKey();
            Set<ALoc> rhsGroup = other.aliases.get(key);
            if (rhsGroup == null) {
                continue;
            }
            Set<ALoc> intersection = new LinkedHashSet<>(entry.getValue());
            intersection.retainAll(rhsGroup);
            if (intersection.size() >= 2) {
                joinedAliases.put(key, Collections.unmodifiableSet(intersection));
            }
        }

        if (joinedGuards.isEmpty() && joinedAliases.isEmpty()) {
            return EMPTY;
        }
        return new FlagGuardMap(
                Collections.unmodifiableMap(joinedGuards),
                Collections.unmodifiableMap(joinedAliases));
    }

    private static boolean overlaps(ALoc aLoc, RegionBase region, long begin, long end) {
        if (!region.equals(aLoc.getRegion())) {
            return false;
        }
        long aBegin = aLoc.getBegin();
        long aEnd = aBegin + aLoc.getLen();
        return aBegin < end && begin < aEnd;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof FlagGuardMap other)) {
            return false;
        }
        return guards.equals(other.guards) && aliases.equals(other.aliases);
    }

    @Override
    public int hashCode() {
        return Objects.hash(guards, aliases);
    }

    @Override
    public String toString() {
        return "FlagGuardMap{guards=" + guards + ", aliases=" + aliases + "}";
    }
}
