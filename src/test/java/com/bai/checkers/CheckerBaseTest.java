package com.bai.checkers;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.KSet;
import com.bai.env.region.Global;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GlobalState;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.pcode.Varnode;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class CheckerBaseTest {

    private Architecture origArch;
    private Config origConfig;

    @Before
    public void setUp() {
        origArch = GlobalState.arch;
        origConfig = GlobalState.config;
        GlobalState.config = new Config();
        Architecture mockArch = Mockito.mock(Architecture.class);
        when(mockArch.isX86()).thenReturn(false);
        when(mockArch.getDefaultPointerSize()).thenReturn(4);
        when(mockArch.getSpIndex()).thenReturn(0x54);
        GlobalState.arch = mockArch;
    }

    @After
    public void tearDown() {
        GlobalState.arch = origArch;
        GlobalState.config = origConfig;
    }

    private Function mockStackParamFunction() {
        Function mockFunction = Mockito.mock(Function.class);
        Parameter mockParam = Mockito.mock(Parameter.class);
        Varnode mockVarnode = Mockito.mock(Varnode.class);
        Address mockStackAddr = Mockito.mock(Address.class);

        when(mockStackAddr.isStackAddress()).thenReturn(true);
        when(mockVarnode.getAddress()).thenReturn(mockStackAddr);
        when(mockVarnode.getOffset()).thenReturn(0L);
        when(mockVarnode.getSize()).thenReturn(4);
        when(mockParam.getLastStorageVarnode()).thenReturn(mockVarnode);
        when(mockFunction.getParameter(0)).thenReturn(mockParam);
        return mockFunction;
    }

    private AbsEnv mockAbsEnvWithSequence(KSet... sequence) {
        ALoc spALoc = ALoc.getSPALoc();
        KSet spKSet = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0x1000L))
                .insert(new AbsVal(Global.getInstance(), 0x2000L))
                .insert(new AbsVal(Global.getInstance(), 0x3000L));
        AbsEnv mockEnv = Mockito.mock(AbsEnv.class);
        AtomicInteger idx = new AtomicInteger(0);
        when(mockEnv.get(any(ALoc.class))).thenAnswer(invocation -> {
            ALoc arg = invocation.getArgument(0);
            if (arg.equals(spALoc)) {
                return spKSet;
            }
            return sequence[idx.getAndIncrement()];
        });
        return mockEnv;
    }

    @Test
    public void testGetParamKSetSkipsNullEntriesBeforeAndAfterNonNull() {
        Function func = mockStackParamFunction();
        KSet expected = new KSet(32).insert(new AbsVal(0x1111L));
        AbsEnv mockEnv = mockAbsEnvWithSequence(null, expected, null);

        KSet actual = CheckerBase.getParamKSet(func, 0, mockEnv);
        Assert.assertEquals(expected, actual);
    }

    @Test
    public void testGetParamKSetJoinsAcrossMiddleNullEntry() {
        Function func = mockStackParamFunction();
        KSet first = new KSet(32).insert(new AbsVal(0x1111L));
        KSet second = new KSet(32).insert(new AbsVal(0x2222L));
        AbsEnv mockEnv = mockAbsEnvWithSequence(first, null, second);

        KSet actual = CheckerBase.getParamKSet(func, 0, mockEnv);
        Assert.assertEquals(first.join(second), actual);
    }

    @Test
    public void testGetParamKSetAllNullReturnsBot() {
        Function func = mockStackParamFunction();
        AbsEnv mockEnv = mockAbsEnvWithSequence(null, null, null);

        KSet actual = CheckerBase.getParamKSet(func, 0, mockEnv);
        Assert.assertEquals(KSet.getBot(32), actual);
    }
}
