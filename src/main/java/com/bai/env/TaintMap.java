package com.bai.env;

import com.bai.contract.Identities;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Run-scoped provenance registry mapping deduplicated origin keys to collision-free
 * monotonic {@code OriginId}s while preserving legacy 64-bit taint bridge methods.
 */
public class TaintMap {

    /**
     * Default per-set origin bound when no {@link RunSession} override is active.
     */
    public static final int DEFAULT_MAX_ORIGINS = 1024;

    /**
     * Classification of an abstract value's provenance origin (§6.4).
     */
    public enum OriginKind {
        INPUT_MODEL,
        ENV_MODEL,
        ENTRY_ARG,
        UNKNOWN_CLOBBER
    }

    /**
     * Immutable provenance origin descriptor assigned a monotonic run-scoped {@code originId}.
     */
    public record OriginRecord(
            int originId,
            OriginKind kind,
            Identities.LocationId locationId,
            Identities.ContextId contextId,
            String symbolName) {

        public OriginRecord {
            if (originId < 0) {
                throw new IllegalArgumentException("originId must be >= 0, got: " + originId);
            }
            Objects.requireNonNull(kind, "kind");
        }
    }

    private record OriginKey(
            OriginKind kind,
            Identities.LocationId locationId,
            Identities.ContextId contextId,
            String symbolName) {
    }

    /**
     * Legacy description for a taint source consisting of call site, context, and callee function.
     */
    public static class Source {

        private final Address callSite;
        private final Context context;
        private final Function function;

        public Source(Address callSite, Context context, Function function) {
            this.callSite = callSite;
            this.context = context;
            this.function = function;
        }

        public Address getCallSite() {
            return callSite;
        }

        public Context getContext() {
            return context;
        }

        public Function getFunction() {
            return function;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (o == null || getClass() != o.getClass()) {
                return false;
            }
            Source source = (Source) o;
            return Objects.equals(callSite, source.callSite)
                    && Objects.equals(context, source.context)
                    && Objects.equals(function, source.function);
        }

        @Override
        public int hashCode() {
            return Objects.hash(callSite, context, function);
        }
    }

    private static int nextOriginId = 0;
    private static final Map<OriginKey, Integer> originKeyToIdMap = new HashMap<>();
    private static final List<OriginRecord> originRecordsById = new ArrayList<>();
    private static final Map<Source, Integer> taintSourceToIdMap = new HashMap<>();

    /**
     * Resets all origin registrations and legacy taint mappings for a new run.
     */
    public static synchronized void reset() {
        nextOriginId = 0;
        originKeyToIdMap.clear();
        originRecordsById.clear();
        taintSourceToIdMap.clear();
    }

    /**
     * Returns the effective {@code analysis.max_origins} cap from {@link RunSession} or {@link #DEFAULT_MAX_ORIGINS}.
     */
    public static int getMaxOrigins() {
        RunSession session = GlobalState.runSession;
        if (session != null
                && session.getEffectiveConfig() != null
                && session.getEffectiveConfig().analysis() != null
                && session.getEffectiveConfig().analysis().maxOrigins() != null) {
            int configured = session.getEffectiveConfig().analysis().maxOrigins();
            if (configured > 0) {
                return configured;
            }
        }
        return DEFAULT_MAX_ORIGINS;
    }

    /**
     * Registers or looks up a deduplicated {@link OriginRecord} by {@code (kind, locationId, contextId, symbolName)},
     * returning its collision-free monotonic {@code originId}.
     */
    public static synchronized int registerOrigin(
            OriginKind kind,
            Identities.LocationId locationId,
            Identities.ContextId contextId,
            String symbolName) {
        Objects.requireNonNull(kind, "kind");
        OriginKey key = new OriginKey(kind, locationId, contextId, symbolName);
        Integer existing = originKeyToIdMap.get(key);
        if (existing != null) {
            return existing;
        }
        int id = nextOriginId++;
        OriginRecord record = new OriginRecord(id, kind, locationId, contextId, symbolName);
        originKeyToIdMap.put(key, id);
        originRecordsById.add(record);
        return id;
    }

    /**
     * Registers or looks up a deduplicated origin and returns a {@link ProvenanceSet} bounded by {@link #getMaxOrigins()}.
     */
    public static synchronized ProvenanceSet registerOriginSet(
            OriginKind kind,
            Identities.LocationId locationId,
            Identities.ContextId contextId,
            String symbolName) {
        Objects.requireNonNull(kind, "kind");
        int maxOrigins = getMaxOrigins();
        OriginKey key = new OriginKey(kind, locationId, contextId, symbolName);
        Integer existing = originKeyToIdMap.get(key);
        if (existing != null) {
            return ProvenanceSet.of(existing);
        }
        if (nextOriginId >= maxOrigins) {
            return ProvenanceSet.incomplete(DiagnosticCode.PROVENANCE_BOUND_EXCEEDED);
        }
        int id = registerOrigin(kind, locationId, contextId, symbolName);
        return ProvenanceSet.of(id);
    }

    /**
     * Returns the {@link OriginRecord} for {@code originId}, or {@code null} if unknown.
     */
    public static synchronized OriginRecord getOrigin(int originId) {
        if (originId < 0 || originId >= originRecordsById.size()) {
            return null;
        }
        return originRecordsById.get(originId);
    }

    /**
     * Returns an unmodifiable snapshot of all registered {@link OriginRecord}s ordered by {@code originId}.
     */
    public static synchronized List<OriginRecord> getAllOrigins() {
        return Collections.unmodifiableList(new ArrayList<>(originRecordsById));
    }

    /**
     * Returns the number of registered distinct provenance origins.
     */
    public static synchronized int getOriginCount() {
        return originRecordsById.size();
    }

    /**
     * Registers or looks up a legacy {@link Source} without wrapping at 64.
     */
    protected static synchronized int getTaintId(Address callSite, Context context, Function function) {
        Source src = new Source(callSite, context, function);
        Integer id = taintSourceToIdMap.get(src);
        if (id != null) {
            return id;
        }
        OriginKind kind = callSite == null ? OriginKind.ENTRY_ARG : OriginKind.INPUT_MODEL;
        Identities.LocationId locationId = toLocationId(callSite, function);
        Identities.ContextId contextId = toContextId(context);
        String symbolName = function != null ? function.getName() : null;
        int assigned = registerOrigin(kind, locationId, contextId, symbolName);
        taintSourceToIdMap.put(src, assigned);
        return assigned;
    }

    /**
     * Returns a {@link ProvenanceSet} for a legacy {@code (callSite, context, function)} taint source.
     */
    public static synchronized ProvenanceSet getProvenance(Address callSite, Context context, Function function) {
        int id = getTaintId(callSite, context, function);
        return ProvenanceSet.of(id);
    }

    /**
     * Get the corresponding taint sources for a given legacy 64-bit taint bitmap.
     */
    public static synchronized List<Source> getTaintSourceList(long taints) {
        ArrayList<Source> res = new ArrayList<>();
        if (taints == 0L) {
            return res;
        }
        for (Map.Entry<Source, Integer> entry : taintSourceToIdMap.entrySet()) {
            int id = entry.getValue();
            if (id >= 0 && id < 64 && (((taints >>> id) & 1L) == 1L)) {
                res.add(entry.getKey());
            }
        }
        return res;
    }

    /**
     * Legacy 64-bit taint mask for {@code (callSite, context, function)}.
     * Returns {@code 0L} for {@code originId >= 64} to avoid mod-64 alias collisions.
     */
    public static long getTaints(Address callSite, Context context, Function function) {
        int id = getTaintId(callSite, context, function);
        return getTaints(id);
    }

    /**
     * Legacy 64-bit taint mask for a given taint id in {@code [0, 64)}.
     */
    public static long getTaints(int taintId) {
        if (taintId < 0 || taintId >= 64) {
            return 0L;
        }
        return 1L << taintId;
    }

    private static Identities.LocationId toLocationId(Address callSite, Function function) {
        if (callSite != null && callSite.getAddressSpace() != null) {
            String space = callSite.getAddressSpace().getName();
            if (space != null && !space.isBlank()) {
                return new Identities.NativeInstrId(space, formatHexOffset(callSite.getOffset()));
            }
        }
        if (function != null) {
            Address entry = function.getEntryPoint();
            if (entry != null && entry.getAddressSpace() != null) {
                String space = entry.getAddressSpace().getName();
                if (space != null && !space.isBlank()) {
                    return new Identities.FunctionId(space, formatHexOffset(entry.getOffset()));
                }
            }
        }
        return null;
    }

    private static Identities.ContextId toContextId(Context context) {
        if (context == null || context.getFunction() == null) {
            return null;
        }
        Address entry = context.getFunction().getEntryPoint();
        if (entry == null || entry.getAddressSpace() == null) {
            return null;
        }
        String space = entry.getAddressSpace().getName();
        if (space == null || space.isBlank()) {
            return null;
        }
        Identities.FunctionId fnId = new Identities.FunctionId(space, formatHexOffset(entry.getOffset()));
        long[] cs = context.getCallString();
        List<String> hexList = new ArrayList<>();
        if (cs != null) {
            for (long addr : cs) {
                if (addr != 0L) {
                    hexList.add(formatHexOffset(addr));
                }
            }
        }
        return new Identities.ContextId(fnId, hexList);
    }

    private static String formatHexOffset(long offset) {
        return "0x" + Long.toHexString(offset);
    }
}
