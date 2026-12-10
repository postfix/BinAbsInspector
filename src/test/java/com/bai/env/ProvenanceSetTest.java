package com.bai.env;

import com.bai.contract.Identities;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.env.ProvenanceSet.Membership;
import com.bai.env.TaintMap.OriginKind;
import com.bai.env.TaintMap.OriginRecord;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

public class ProvenanceSetTest {

    @Before
    public void setUp() {
        TaintMap.reset();
    }

    @Test
    public void testHundredDistinctOriginsZeroCollisions() {
        Identities.FunctionId fnId = new Identities.FunctionId("ram", "0x1000");
        Identities.ContextId ctxId = new Identities.ContextId(fnId, List.of());

        Set<Integer> seenIds = new HashSet<>();
        ProvenanceSet combined = ProvenanceSet.empty();
        for (int i = 0; i < 100; i++) {
            Identities.NativeOpId loc = new Identities.NativeOpId(
                    "ram", "0x" + Integer.toHexString(0x2000 + i * 4), 0);
            int id = TaintMap.registerOrigin(OriginKind.INPUT_MODEL, loc, ctxId, "read_" + i);
            Assert.assertTrue("Duplicate originId at index " + i, seenIds.add(id));
            combined = combined.union(ProvenanceSet.of(id));
        }

        Assert.assertEquals(100, seenIds.size());
        Assert.assertFalse(combined.isIncomplete());
        Assert.assertEquals(100, combined.knownOriginIds().size());
        for (int id : seenIds) {
            Assert.assertEquals(Membership.PRESENT, combined.contains(id));
        }
        Assert.assertEquals(Membership.ABSENT, combined.contains(9999));
        OriginRecord rec99 = TaintMap.getOrigin(99);
        Assert.assertNotNull(rec99);
        Assert.assertEquals("read_99", rec99.symbolName());
        Assert.assertEquals(OriginKind.INPUT_MODEL, rec99.kind());
    }

    @Test
    public void testLoopCallSiteDeduplicationReusesSameOriginId() {
        Identities.FunctionId fnId = new Identities.FunctionId("ram", "0x1000");
        Identities.ContextId ctxId = new Identities.ContextId(fnId, List.of("0x1050"));
        Identities.NativeOpId callSite = new Identities.NativeOpId("ram", "0x1100", 2);

        int first = TaintMap.registerOrigin(OriginKind.INPUT_MODEL, callSite, ctxId, "fgets");
        int second = TaintMap.registerOrigin(OriginKind.INPUT_MODEL, callSite, ctxId, "fgets");
        int third = TaintMap.registerOrigin(OriginKind.INPUT_MODEL, callSite, ctxId, "fgets");

        Assert.assertEquals(first, second);
        Assert.assertEquals(second, third);
        Assert.assertEquals(1, TaintMap.getOriginCount());

        int distinctKind = TaintMap.registerOrigin(OriginKind.ENV_MODEL, callSite, ctxId, "fgets");
        Assert.assertNotEquals(first, distinctKind);
        Assert.assertEquals(2, TaintMap.getOriginCount());
    }

    @Test
    public void testMaxOriginsOverflowProducesIncompleteWithDiagnostics() {
        ProvenanceSet set = ProvenanceSet.empty();
        for (int i = 0; i < 4; i++) {
            set = set.union(ProvenanceSet.of(i), 4);
            Assert.assertFalse(set.isIncomplete());
        }

        ProvenanceSet overflowed = set.union(ProvenanceSet.of(4), 4);
        Assert.assertTrue(overflowed.isIncomplete());
        Assert.assertEquals(
                EnumSet.of(DiagnosticCode.PROVENANCE_BOUND_EXCEEDED),
                overflowed.getDiagnosticCodes());
        Assert.assertEquals(4, overflowed.knownOriginIds().size());
        Assert.assertEquals(Membership.PRESENT, overflowed.contains(0));
        Assert.assertEquals(Membership.UNKNOWN, overflowed.contains(4));
        Assert.assertEquals(Membership.UNKNOWN, overflowed.contains(999));
    }

    @Test
    public void testUnionCommutativeAssociativeIdempotentWithIncomplete() {
        ProvenanceSet a = ProvenanceSet.of(0).union(ProvenanceSet.of(1), 10);
        ProvenanceSet b = ProvenanceSet.incomplete(
                Set.of(2), EnumSet.of(DiagnosticCode.UNCERTAIN_MEMORY_ALIAS));
        ProvenanceSet c = ProvenanceSet.of(3).union(ProvenanceSet.of(4), 10);

        // Commutativity: INCOMPLETE union X == X union INCOMPLETE == INCOMPLETE
        ProvenanceSet ab = a.union(b, 10);
        ProvenanceSet ba = b.union(a, 10);
        Assert.assertEquals(ab, ba);
        Assert.assertTrue(ab.isIncomplete());
        Assert.assertEquals(Set.of(0, 1, 2), ab.knownOriginIds());
        Assert.assertEquals(EnumSet.of(DiagnosticCode.UNCERTAIN_MEMORY_ALIAS), ab.getDiagnosticCodes());

        // Associativity even across max_origins overflow
        ProvenanceSet leftAssoc = a.union(b, 3).union(c, 3);
        ProvenanceSet rightAssoc = a.union(b.union(c, 3), 3);
        Assert.assertEquals(leftAssoc, rightAssoc);
        Assert.assertTrue(leftAssoc.isIncomplete());
        Assert.assertTrue(leftAssoc.getDiagnosticCodes().contains(DiagnosticCode.UNCERTAIN_MEMORY_ALIAS));
        Assert.assertTrue(leftAssoc.getDiagnosticCodes().contains(DiagnosticCode.PROVENANCE_BOUND_EXCEEDED));

        // Idempotence
        Assert.assertEquals(ab, ab.union(ab, 10));
        Assert.assertEquals(leftAssoc, leftAssoc.union(leftAssoc, 3));
    }

    @Test
    public void testThreeValuedMembershipAndMatchesPredicate() {
        Identities.FunctionId fnId = new Identities.FunctionId("ram", "0x1000");
        Identities.ContextId ctxId = new Identities.ContextId(fnId, List.of());
        int inputId = TaintMap.registerOrigin(
                OriginKind.INPUT_MODEL, new Identities.NativeOpId("ram", "0x1020", 0), ctxId, "read");
        int envId = TaintMap.registerOrigin(
                OriginKind.ENV_MODEL, new Identities.NativeOpId("ram", "0x1040", 0), ctxId, "getenv");

        ProvenanceSet exact = ProvenanceSet.of(inputId);
        Assert.assertEquals(Membership.PRESENT, exact.contains(inputId));
        Assert.assertEquals(Membership.ABSENT, exact.contains(envId));
        Assert.assertTrue(exact.matches(rec -> rec.kind() == OriginKind.INPUT_MODEL));
        Assert.assertFalse(exact.matches(rec -> rec.kind() == OriginKind.ENV_MODEL));
        Assert.assertEquals(
                Membership.ABSENT,
                exact.matchesMembership(rec -> rec.kind() == OriginKind.ENV_MODEL));

        ProvenanceSet incomplete = exact.markIncomplete(DiagnosticCode.UNMODELED_EXTERNAL_CALL);
        Assert.assertEquals(Membership.PRESENT, incomplete.contains(inputId));
        Assert.assertEquals(Membership.UNKNOWN, incomplete.contains(envId));
        Assert.assertEquals(
                Membership.PRESENT,
                incomplete.matchesMembership(rec -> rec.kind() == OriginKind.INPUT_MODEL));
        Assert.assertEquals(
                Membership.UNKNOWN,
                incomplete.matchesMembership(rec -> rec.kind() == OriginKind.ENV_MODEL));
    }
}
