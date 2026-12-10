package com.bai.env.region;

import com.bai.Utils;
import com.bai.util.Config;
import com.bai.util.GlobalState;
import ghidra.program.model.listing.Function;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class LocalTest {

    @Before
    public void setUp() {
        Utils.mockArchitecture(true);
        Config config = Mockito.mock(Config.class);
        GlobalState.config = config;
    }

    @Test
    public void testGetLocal() {
       Function func1 = Mockito.mock(Function.class);

       Local local1 = Local.getLocal(func1);
       Local local2 = Local.getLocal(func1);
       Assert.assertSame(local1, local2);

        Local.resetPool();
        Local local3 = Local.getLocal(func1);
        Assert.assertNotSame(local1, local3);
        Assert.assertEquals(local1, local3);
        Assert.assertSame(func1, local3.getFunction());
    }

    @Test
    public void testLocalMasksBaseToWordBitsAndResetAccumulator() {
        Utils.mockArchitecture(true, 2);
        RegionBase.resetAccumulator();
        Local.resetPool();

        Function func1 = Mockito.mock(Function.class);
        Local local1 = Local.getLocal(func1);
        Assert.assertEquals(0x2800L, local1.getBase());

        RegionBase.resetAccumulator();
        Local.resetPool();
        Utils.mockArchitecture(true, 4);
        Local local2 = Local.getLocal(func1);
        Assert.assertEquals(0x12800L, local2.getBase());
    }

    @Test
    public void testLocalDistinguishesFrameExtentFromUnknownObjectExtent() {
        Function func = Mockito.mock(Function.class);
        Local local = Local.getLocal(func);
        Assert.assertEquals(Local.DEFAULT_SIZE, local.getFrameExtent());
        Assert.assertEquals(Local.UNKNOWN_OBJECT_EXTENT, local.getKnownObjectExtent());

        local.setFrameExtent(0x40L);
        Assert.assertEquals(0x40L, local.getFrameExtent());
        Assert.assertEquals(0x40L, local.getSize());
        Assert.assertEquals(Local.UNKNOWN_OBJECT_EXTENT, local.getKnownObjectExtent());
    }

    @Test
    public void testSingletonSetSizeRejected() {
        for (RegionBase singleton : new RegionBase[] {
            Global.getInstance(),
            Reg.getInstance(),
            Unique.getInstance(),
            External.getExternal("malloc")
        }) {
            boolean threw = false;
            try {
                singleton.setSize(16L);
            } catch (UnsupportedOperationException expected) {
                threw = true;
            }
            Assert.assertTrue("Expected UnsupportedOperationException for " + singleton, threw);
        }
    }

    @Test
    public void testExternalRegionPoolAndReset() {
        External.resetPool();
        External e1 = External.getExternal("CreateFileA");
        External e2 = External.getExternal("CreateFileA");
        External e3 = External.getExternal("ReadFile");
        Assert.assertSame(e1, e2);
        Assert.assertNotEquals(e1, e3);
        Assert.assertTrue(e1.isExternal());
        Assert.assertEquals("CreateFileA", e1.getSymbolName());

        External.resetPool();
        External e4 = External.getExternal("CreateFileA");
        Assert.assertNotSame(e1, e4);
        Assert.assertEquals(e1, e4);
    }
}