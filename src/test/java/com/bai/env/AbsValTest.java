package com.bai.env;

import com.bai.Utils;
import com.bai.env.region.External;
import java.math.BigInteger;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

public class AbsValTest {
    @Before
    public void setUp() {
       Utils.mockArchitecture(true);
    }

    @Test
    public void testBytesToLong() {
        byte[] b = Utils.fromHexString("0000112233445566");
        Assert.assertEquals(0x6655443322110000L, AbsVal.bytesTolong(b));

        Utils.mockArchitecture(false);
        Assert.assertEquals(0x0000112233445566L, AbsVal.bytesTolong(b));
    }

    @Test
    public void testBytesToBigInteger() {
        byte[] b = Utils.fromHexString("1122334455667788AABBCCDD");
        Assert.assertEquals(new BigInteger("DDCCBBAA8877665544332211", 16), AbsVal.bytesToBigInteger(b));

        Utils.mockArchitecture(false);
        Assert.assertEquals(new BigInteger("1122334455667788AABBCCDD", 16), AbsVal.bytesToBigInteger(b));
    }

    @Test
    public void testRuntimeValidationAndExternalRegionValue() {
        External ext = External.getExternal("malloc");
        AbsVal extVal = AbsVal.of(ext, 0L);
        Assert.assertSame(ext, extVal.getRegion());
        Assert.assertEquals(0L, extVal.getOffset());

        boolean threwNegative = false;
        try {
            new AbsVal(BigInteger.valueOf(-1));
        } catch (IllegalArgumentException expected) {
            threwNegative = true;
        }
        Assert.assertTrue(threwNegative);

        boolean threwSignExt = false;
        try {
            AbsVal.signExtendToLong(1L, 128);
        } catch (IllegalArgumentException expected) {
            threwSignExt = true;
        }
        Assert.assertTrue(threwSignExt);
    }

}
