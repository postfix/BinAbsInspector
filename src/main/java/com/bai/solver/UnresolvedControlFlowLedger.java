package com.bai.solver;

import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.TreeSet;

/**
 * Structured per-run/per-context ledger recording unresolved indirect control flow, missing disassembly,
 * and external/tail-call fallbacks without inserting impossible edges into {@link CFG}.
 */
public final class UnresolvedControlFlowLedger {

    /**
     * Classification of unresolved control-flow sites recorded during analysis.
     */
    public enum Kind {
        UNRESOLVED_BRANCHIND(DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH),
        UNRESOLVED_CALLIND(DiagnosticCode.UNRESOLVED_INDIRECT_CALL),
        MISSING_DISASSEMBLY(DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH),
        EXTERNAL_OR_TAIL_CALL_FALLBACK(DiagnosticCode.UNMODELED_EXTERNAL_CALL);

        private final DiagnosticCode defaultDiagnosticCode;

        Kind(DiagnosticCode defaultDiagnosticCode) {
            this.defaultDiagnosticCode = defaultDiagnosticCode;
        }

        /**
         * Returns the default {@link DiagnosticCode} associated with this kind.
         */
        public DiagnosticCode defaultDiagnosticCode() {
            return defaultDiagnosticCode;
        }
    }

    /**
     * Immutable canonical ledger entry.
     */
    public record Entry(
            ScopeId scopeId,
            NativeOpId nativeOpId,
            Kind kind,
            String detail,
            DiagnosticCode diagnosticCode) implements Comparable<Entry> {

        private static final Comparator<Entry> ORDER = Comparator
                .comparing(Entry::scopeId)
                .thenComparing(Entry::nativeOpId, Comparator.nullsLast(NativeOpId::compareTo))
                .thenComparing(Entry::kind)
                .thenComparing(Entry::detail)
                .thenComparing(Entry::diagnosticCode);

        public Entry {
            Objects.requireNonNull(scopeId, "scopeId");
            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(detail, "detail");
            Objects.requireNonNull(diagnosticCode, "diagnosticCode");
        }

        @Override
        public int compareTo(Entry other) {
            return ORDER.compare(this, other);
        }
    }

    private final TreeSet<Entry> entries;
    private final boolean frozen;

    /**
     * Creates a new mutable per-run ledger.
     */
    public UnresolvedControlFlowLedger() {
        this.entries = new TreeSet<>();
        this.frozen = false;
    }

    private UnresolvedControlFlowLedger(TreeSet<Entry> entries, boolean frozen) {
        this.entries = new TreeSet<>(entries);
        this.frozen = frozen;
    }

    /**
     * Records an unresolved control-flow site using {@code kind.defaultDiagnosticCode()}.
     *
     * @return {@code true} if the entry was newly added (deduplicates repeated fixpoint visits)
     */
    public boolean record(ScopeId scopeId, NativeOpId nativeOpId, Kind kind, String detail) {
        Objects.requireNonNull(kind, "kind");
        return record(scopeId, nativeOpId, kind, detail, kind.defaultDiagnosticCode());
    }

    /**
     * Records an unresolved control-flow site with an explicit {@link DiagnosticCode}.
     *
     * @return {@code true} if the entry was newly added (deduplicates repeated fixpoint visits)
     */
    public synchronized boolean record(
            ScopeId scopeId,
            NativeOpId nativeOpId,
            Kind kind,
            String detail,
            DiagnosticCode diagnosticCode) {
        if (frozen) {
            throw new UnsupportedOperationException("UnresolvedControlFlowLedger is frozen");
        }
        return entries.add(new Entry(scopeId, nativeOpId, kind, detail, diagnosticCode));
    }

    /**
     * Returns an immutable canonically sorted list of all recorded entries.
     */
    public synchronized List<Entry> entries() {
        return List.copyOf(entries);
    }

    /**
     * Returns an immutable canonically sorted list of entries matching {@code scopeId}.
     */
    public synchronized List<Entry> entriesForScope(ScopeId scopeId) {
        Objects.requireNonNull(scopeId, "scopeId");
        List<Entry> filtered = new ArrayList<>();
        for (Entry entry : entries) {
            if (scopeId.equals(entry.scopeId())) {
                filtered.add(entry);
            }
        }
        return List.copyOf(filtered);
    }

    /**
     * Returns the number of unique recorded entries.
     */
    public synchronized int size() {
        return entries.size();
    }

    /**
     * Returns {@code true} if no unresolved control-flow entries have been recorded.
     */
    public synchronized boolean isEmpty() {
        return entries.isEmpty();
    }

    /**
     * Returns {@code true} if this ledger is frozen against further mutations.
     */
    public boolean isFrozen() {
        return frozen;
    }

    /**
     * Returns an immutable frozen copy of this ledger suitable for {@code FrozenNativeFacts}.
     */
    public synchronized UnresolvedControlFlowLedger frozenCopy() {
        return new UnresolvedControlFlowLedger(this.entries, true);
    }
}
