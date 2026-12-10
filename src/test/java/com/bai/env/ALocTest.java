package com.bai.env;

import static org.mockito.Mockito.when;

import com.bai.env.region.External;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.Unique;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import com.bai.Utils;
import java.util.List;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class ALocTest {

    Function mockFunction = Mockito.mock(Function.class);
    Address mockAddress = Mockito.mock(Address.class);

    @Before
    public void setUp() {
        when(mockFunction.getName()).thenReturn("mockFunction");
        when(mockAddress.toString()).thenReturn("0xdeadbeef");
        Utils.mockArchitecture(true);
    }

    @Test
    public void testCompareTo() {
        ALoc a1 = ALoc.getALoc(Global.getInstance(), 0, 4);
        ALoc a2 = ALoc.getALoc(Global.getInstance(), 4, 8);
        Assert.assertTrue(a1.compareTo(a2) < 0);

        a1 = ALoc.getALoc(Global.getInstance(), 0, 4);
        a2 = ALoc.getALoc(Global.getInstance(), 0,2);
        Assert.assertEquals(0, a1.compareTo(a2));

        a1 = ALoc.getALoc(Local.getLocal(mockFunction), 0, 4);
        a2 = ALoc.getALoc(Local.getLocal(mockFunction), 8, 12);
        Assert.assertTrue(a1.compareTo(a2) < 0);
    }

    @Test
    public void testCompareToAntisymmetryAndTransitivityAcrossDistinctRegions() {
        Function fnA = Mockito.mock(Function.class);
        Function fnB = Mockito.mock(Function.class);
        // Deliberately force identical mock names and null entryPoints to stress tie-breaking
        when(fnA.getName()).thenReturn("sameName");
        when(fnB.getName()).thenReturn("sameName");

        Address addrA = Mockito.mock(Address.class);
        Address addrB = Mockito.mock(Address.class);
        Context ctxA = Mockito.mock(Context.class);
        Context ctxB = Mockito.mock(Context.class);

        List<ALoc> distinct = List.of(
                ALoc.getALoc(Global.getInstance(), 0, 4),
                ALoc.getALoc(Reg.getInstance(), 0, 4),
                ALoc.getALoc(Unique.getInstance(), 0, 4),
                ALoc.getALoc(Local.getLocal(fnA), 0, 4),
                ALoc.getALoc(Local.getLocal(fnB), 0, 4),
                ALoc.getALoc(Heap.getHeap(addrA, ctxA), 0, 4),
                ALoc.getALoc(Heap.getHeap(addrB, ctxB), 0, 4),
                ALoc.getALoc(External.getExternal("alpha"), 0, 4),
                ALoc.getALoc(External.getExternal("beta"), 0, 4)
        );

        for (int i = 0; i < distinct.size(); i++) {
            ALoc a = distinct.get(i);
            ALoc same = distinct.get(i);
            Assert.assertEquals(0, a.compareTo(same));
            for (int j = 0; j < distinct.size(); j++) {
                ALoc b = distinct.get(j);
                int ab = Integer.signum(a.compareTo(b));
                int ba = Integer.signum(b.compareTo(a));
                Assert.assertEquals("Antisymmetry violated for " + a + " vs " + b, -ab, ba);
                if (i != j) {
                    Assert.assertNotEquals("Distinct regions must not compare equal: " + a + " vs " + b, 0, ab);
                }
                for (ALoc c : distinct) {
                    int bc = Integer.signum(b.compareTo(c));
                    int ac = Integer.signum(a.compareTo(c));
                    if (ab < 0 && bc < 0) {
                        Assert.assertEquals("Transitivity violated", -1, ac);
                    } else if (ab > 0 && bc > 0) {
                        Assert.assertEquals("Transitivity violated", 1, ac);
                    }
                }
            }
        }
    }

    @Test
    public void testZeroLengthRejected() {
        boolean threw = false;
        try {
            ALoc.getALoc(Global.getInstance(), 0, 0);
        } catch (IllegalArgumentException expected) {
            threw = true;
        }
        Assert.assertTrue(threw);
    }

}