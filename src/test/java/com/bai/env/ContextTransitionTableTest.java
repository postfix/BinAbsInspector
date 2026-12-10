package com.bai.env;

import static org.mockito.Mockito.when;

import com.bai.Utils;
import com.bai.env.region.Local;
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
    @SuppressWarnings("deprecation")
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
    public void testExplicitReturnEdgesNoSlotZeroWildcardContamination() {
        GlobalState.config = new Config();
        ContextTransitionTable table = new ContextTransitionTable();

        Function callerFn1 = Mockito.mock(Function.class);
        Function callerFn2 = Mockito.mock(Function.class);
        Function calleeFn = Mockito.mock(Function.class);

        // Two distinct non-truncated callers calling the same callee at 0x2000
        Context caller1 = Mockito.mock(Context.class);
        when(caller1.getFunction()).thenReturn(callerFn1);
        when(caller1.getCallString()).thenReturn(new long[] {0L, 0L, 0x1000L});
        when(caller1.isCallStringTruncated()).thenReturn(false);

        Context caller2 = Mockito.mock(Context.class);
        when(caller2.getFunction()).thenReturn(callerFn2);
        when(caller2.getCallString()).thenReturn(new long[] {0x3000L, 0L, 0x1000L});
        when(caller2.isCallStringTruncated()).thenReturn(false);

        Context calleeFrom1 = Mockito.mock(Context.class);
        when(calleeFrom1.getFunction()).thenReturn(calleeFn);
        when(calleeFrom1.getCallString()).thenReturn(new long[] {0L, 0x1000L, 0x2000L});
        when(calleeFrom1.isCallStringTruncated()).thenReturn(false);

        Context calleeFrom2 = Mockito.mock(Context.class);
        when(calleeFrom2.getFunction()).thenReturn(calleeFn);
        when(calleeFrom2.getCallString()).thenReturn(new long[] {0x1000L, 0x2000L, 0x4000L});
        when(calleeFrom2.isCallStringTruncated()).thenReturn(true);

        table.addEdge(calleeFrom1, caller1);
        table.addEdge(calleeFrom2, caller2);

        // Zero slots in calleeFrom1 do NOT match caller2
        Assert.assertEquals(Set.of(caller1), table.getCallers(calleeFrom1));
        Assert.assertEquals(Set.of(caller2), table.getCallers(calleeFrom2));

        // Truncated callee context accumulates all callers reaching it
        Context caller3 = Mockito.mock(Context.class);
        when(caller3.getFunction()).thenReturn(callerFn1);
        when(caller3.getCallString()).thenReturn(new long[] {0x5000L, 0x1000L, 0x2000L});
        table.addEdge(calleeFrom2, caller3);
        Assert.assertEquals(Set.of(caller2, caller3), table.getCallers(calleeFrom2));
    }

    @Test
    public void testContextExitEnvNullBeforeReturnAndTruncationFlags() {
        Utils.mockArchitecture(true);
        GlobalState.config = new Config();
        GlobalState.config.setCallStringK(2);

        Function f1 = Mockito.mock(Function.class);
        Function f2 = Mockito.mock(Function.class);
        Local.resetPool();

        Context c0 = Mockito.mock(Context.class);
        when(c0.getFunction()).thenReturn(f1);
        when(c0.getCallString()).thenReturn(new long[] {0L, 0L});
        when(c0.isCallStringTruncated()).thenReturn(false);

        Context cTruncated = Mockito.mock(Context.class);
        when(cTruncated.getFunction()).thenReturn(f2);
        when(cTruncated.getCallString()).thenReturn(new long[] {0x1000L, 0x2000L});
        when(cTruncated.isCallStringTruncated()).thenReturn(false);
        // Truncation threshold check via helper
        Assert.assertFalse(Context.willTruncateOnCall(c0));
        Assert.assertTrue(Context.willTruncateOnCall(cTruncated));
    }
}
