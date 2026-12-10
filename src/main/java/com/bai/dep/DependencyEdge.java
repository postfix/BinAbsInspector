package com.bai.dep;

import com.bai.contract.Identities;
import com.bai.contract.StatusEnums;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/**
 * Immutable typed dependency edge between two slice members within a {@link DependencyGraph}.
 */
public record DependencyEdge(
        Identities.SliceMemberId from,
        Identities.SliceMemberId to,
        StatusEnums.DependencyKind kind,
        StatusEnums.FactOrigin origin,
        Identities.ScopeId scopeId,
        StatusEnums.QualificationStatus qualification,
        List<String> diagnosticIds) implements Comparable<DependencyEdge> {

    private static final Comparator<DependencyEdge> CANONICAL_ORDER = Comparator
            .comparing(DependencyEdge::from)
            .thenComparing(DependencyEdge::to)
            .thenComparing(e -> e.kind().name())
            .thenComparing(e -> e.origin().name())
            .thenComparing(DependencyEdge::scopeId)
            .thenComparing(e -> e.qualification().name())
            .thenComparing(DependencyEdge::compareDiagnosticLists);

    /**
     * Validates non-null components and normalizes {@code diagnosticIds} to a sorted distinct immutable list.
     */
    public DependencyEdge {
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(to, "to");
        Objects.requireNonNull(kind, "kind");
        Objects.requireNonNull(origin, "origin");
        Objects.requireNonNull(scopeId, "scopeId");
        Objects.requireNonNull(qualification, "qualification");
        diagnosticIds = (diagnosticIds == null || diagnosticIds.isEmpty())
                ? List.of()
                : diagnosticIds.stream()
                        .filter(Objects::nonNull)
                        .distinct()
                        .sorted()
                        .toList();
    }

    /**
     * Returns a copy of this edge with updated {@code qualification} and {@code diagnosticIds}.
     */
    public DependencyEdge withQualification(
            StatusEnums.QualificationStatus nextQualification,
            List<String> extraDiagnosticIds) {
        List<String> merged = new java.util.ArrayList<>(diagnosticIds);
        if (extraDiagnosticIds != null) {
            merged.addAll(extraDiagnosticIds);
        }
        return new DependencyEdge(from, to, kind, origin, scopeId, nextQualification, merged);
    }

    /**
     * Returns a copy of this edge stamped with {@code nextScopeId} and {@code nextOrigin}.
     */
    public DependencyEdge withScopeAndOrigin(
            Identities.ScopeId nextScopeId,
            StatusEnums.FactOrigin nextOrigin,
            StatusEnums.DependencyKind nextKind) {
        return new DependencyEdge(from, to, nextKind, nextOrigin, nextScopeId, qualification, diagnosticIds);
    }

    @Override
    public int compareTo(DependencyEdge other) {
        return CANONICAL_ORDER.compare(this, other);
    }

    private static int compareDiagnosticLists(DependencyEdge a, DependencyEdge b) {
        List<String> left = a.diagnosticIds();
        List<String> right = b.diagnosticIds();
        int min = Math.min(left.size(), right.size());
        for (int i = 0; i < min; i++) {
            int cmp = left.get(i).compareTo(right.get(i));
            if (cmp != 0) {
                return cmp;
            }
        }
        return Integer.compare(left.size(), right.size());
    }
}
