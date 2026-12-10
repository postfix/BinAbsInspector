package com.bai.env;

import static org.mockito.Mockito.when;

import com.bai.Utils;
import com.bai.util.Config;
import com.bai.util.GlobalState;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.util.Set;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

public class ContextTransitionTableTest {

    @Test
    public void testTransitionTable() {
        Utils.mockArchitecture(true);
        Utils.mockCfgForContext();
        GlobalState.config = new Config();

        ContextTransitionTable transitionTable = new ContextTransitionTable();
        Function f1 = Mockito.mock(Function.class);
        Context c = Context.getEntryContext(f1);

        Address callSite1 = Mockito.mock(Address.class);
        when(callSite1.getOffset()).thenReturn(0x1010L);
        transitionTable.add(callSite1, c);
        Context c1 = Context.getContext(c, callSite1, f1);
        transitionTable.add(callSite1, c1);

        Function f2 = Mockito.mock(Function.class);
        Address callSite2 = Mockito.mock(Address.class);
        when(callSite2.getOffset()).thenReturn(0x2010L);
        Context c2 = Context.getContext(c1, callSite2, f2);
        transitionTable.add(callSite2, c2);

        long[] target = {0L, 0L, 0x2010L};
        long[] expect = {0L, 0x1010L, 0x2010L};
        Assert.assertTrue(transitionTable.get(callSite2, target).contains(expect));
    }

    @Test
    public void testExactMatchWithoutWildcards() {
        GlobalState.config = new Config();

        ContextTransitionTable transitionTable = new ContextTransitionTable();
        Address callSite = Mockito.mock(Address.class);

        long[] callString1 = {0x3000L, 0x1010L, 0x2010L};
        Context c1 = Mockito.mock(Context.class);
        when(c1.getCallString()).thenReturn(callString1);
        transitionTable.add(callSite, c1);

        long[] callString2 = {0x4000L, 0x1010L, 0x2010L};
        Context c2 = Mockito.mock(Context.class);
        when(c2.getCallString()).thenReturn(callString2);
        transitionTable.add(callSite, c2);

        long[] maxEntry = {Long.MAX_VALUE, 0x1010L, 0x2010L};
        Context cMax = Mockito.mock(Context.class);
        when(cMax.getCallString()).thenReturn(maxEntry);
        transitionTable.add(callSite, cMax);

        long[] exactQuery = {0x3000L, 0x1010L, 0x2010L};
        Set<long[]> exactResult = transitionTable.get(callSite, exactQuery);
        Assert.assertNotNull(exactResult);
        Assert.assertEquals(1, exactResult.size());
        Assert.assertTrue(exactResult.contains(callString1));
        Assert.assertFalse(exactResult.contains(callString2));

        long[] missingQuery = {0x5000L, 0x1010L, 0x2010L};
        Assert.assertNull(transitionTable.get(callSite, missingQuery));

        long[] wildcardQuery = {0L, 0x1010L, 0x2010L};
        Set<long[]> wildcardResult = transitionTable.get(callSite, wildcardQuery);
        Assert.assertNotNull(wildcardResult);
        Assert.assertEquals(3, wildcardResult.size());
        Assert.assertTrue(wildcardResult.contains(maxEntry));
    }

}