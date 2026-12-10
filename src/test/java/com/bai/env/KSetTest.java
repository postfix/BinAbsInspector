package com.bai.env;

import static org.mockito.Mockito.when;

import com.bai.contract.Identities;
import com.bai.env.TaintMap.OriginKind;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.util.Config;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import com.bai.Utils;
import java.math.BigInteger;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.mockito.Mockito;

public class KSetTest {

    Function mockFunction = Mockito.mock(Function.class);
    Address mockAddress = Mockito.mock(Address.class);
    Context mockContext = Mockito.mock(Context.class);

    @BeforeClass
    public static void initClass() {
        GlobalState.config = new Config();
        Logging.init();
    }

    @Before
    public void setUp() {
        when(mockFunction.getName()).thenReturn("mockFunction");
        when(mockAddress.toString()).thenReturn("0xdeadbeef");
    }

    @Test
    public void testAdd() {
        KSet k1 = new KSet(32)
                .insert(new AbsVal(1));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(2));
        KSet expect = new KSet(32)
                .insert(new AbsVal(3));
        Assert.assertEquals(expect, k1.add(k2));

        Local local = Local.getLocal(mockFunction);
        k2 = k2.insert(new AbsVal(local, 0x100L));
        expect = expect.insert(new AbsVal(local, 0x101L));
        Assert.assertEquals(expect, k1.add(k2));

        Heap heap = Heap.getHeap(mockAddress, mockContext, true);
        k1 = k1.insert(new AbsVal(heap, 0x200));
        expect = expect.insert(new AbsVal(heap, 0x202L));
        Assert.assertEquals(expect, k1.add(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.valueOf(1)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.valueOf(2)));
        expect = new KSet(128)
                .insert(new AbsVal(3));
        Assert.assertEquals(expect, k1.add(k2));

        // taint
        k1 = new KSet(64).insert(new AbsVal(0)).setTaints(TaintMap.getTaints(0));
        k2 = new KSet(64).insert(new AbsVal(1)).setTaints(TaintMap.getTaints(63));
        KSet res = k1.add(k2);
        Assert.assertTrue(res.checkTaints(0));
        Assert.assertTrue(res.checkTaints(63));
    }

    @Test
    public void testSub() {
        KSet k1 = new KSet(32)
                .insert(new AbsVal(2));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(1));
        KSet expect = new KSet(32)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.sub(k2));

        Local local = Local.getLocal(mockFunction);
        Heap heap = Heap.getHeap(mockAddress, mockContext, true);

        k1 = new KSet(32)
                .insert(new AbsVal(1))
                .insert(new AbsVal(heap, 0x101L))
                .insert(new AbsVal(local, 0x201L));
        expect = new KSet(32)
                .insert(new AbsVal(0))
                .insert(new AbsVal(heap, 0x100L))
                .insert(new AbsVal(local, 0x200));
        Assert.assertEquals(expect, k1.sub(k2));

        k2 = new KSet(32)
                .insert(new AbsVal(heap, 0x100L));
        expect = new KSet(32)
                .insert(new AbsVal(0x1));
        Assert.assertEquals(expect, k1.sub(k2));
    }

    @Test
    public void testMult() {
        KSet k1 = new KSet(32)
                .insert(new AbsVal(2));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(3));
        KSet expect = new KSet(32)
                .insert(new AbsVal(6));
        Assert.assertEquals(expect, k1.mult(k2));
    }

    @Test
    public void testDiv() {
        KSet k1 = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 100));

        KSet k2 = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0xFFFFFFFEL));

        KSet expect = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0));
        Assert.assertEquals(expect, k1.div(k2));

        k1 = new KSet(32).insert(new AbsVal(Global.getInstance(), 2));
        expect = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0x7FFFFFFFL));
        Assert.assertEquals(expect, k2.div(k1));

        k1 = new KSet(64)
                .insert(new AbsVal(100));
        k2 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFEL));
        expect = new KSet(64)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.div(k2));

        k1 = new KSet(64)
                .insert(new AbsVal(-2));
        k2 = new KSet(64)
                .insert(new AbsVal(2));
        expect = new KSet(64)
                .insert(new AbsVal(0x7FFFFFFFFFFFFFFFL));
        Assert.assertEquals(expect, k1.div(k2));

        k1 = new KSet(64)
                .insert(new AbsVal(1))
                .insert(new AbsVal(2));
        k2 = new KSet(64)
                .insert(new AbsVal(0));
        Assert.assertTrue(k1.div(k2).isBot());
    }

    @Test
    public void testSdiv() {
        // smaller bitWidth, one negative
        KSet k1 = new KSet(32)
                .insert(new AbsVal(100));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFEL));
        KSet expect = new KSet(32)
                .insert(new AbsVal((1L << 32) - 50L));
        Assert.assertEquals(expect, k1.sdiv(k2));

        k1 = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFEL));
        k2 = new KSet(32)
                .insert(new AbsVal(2));
        expect = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFFL));
        Assert.assertEquals(expect, k1.sdiv(k2));

        k1 = new KSet(8)
                .insert(new AbsVal(0xFE));
        k2 = new KSet(8)
                .insert(new AbsVal(2));
        expect = new KSet(8)
                .insert(new AbsVal(0xFF));
        Assert.assertEquals(expect, k1.sdiv(k2));

        // long bitWidth, one negative
        k1 = new KSet(64)
                .insert(new AbsVal(100));
        k2 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFEL));
        expect = new KSet(64)
                .insert(new AbsVal(-50));
        Assert.assertEquals(expect, k1.sdiv(k2));

        k1 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFEL));
        k2 = new KSet(64)
                .insert(new AbsVal(2));
        expect = new KSet(64)
                .insert(new AbsVal(-1L));
        Assert.assertEquals(expect, k1.sdiv(k2));

        // big bitWidth, one negative
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.valueOf(100)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.TWO)));
        expect = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.valueOf(50))));
        Assert.assertEquals(expect, k1.sdiv(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(2));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.TWO)));
        expect = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        Assert.assertEquals(expect, k1.sdiv(k2));
    }

    @Test
    public void testRem() {
        // smaller bitWidth
        KSet k1 = new KSet(32)
                .insert(new AbsVal(100));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(3));
        KSet expect = new KSet(32)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.rem(k2));

        k1 = new KSet(32)
                .insert(new AbsVal(100));
        k2 = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFD)); // -3
        expect = new KSet(32)
                .insert(new AbsVal(100));
        Assert.assertEquals(expect, k1.rem(k2));

        // long bitWidth
        k1 = new KSet(32)
                .insert(new AbsVal(100));
        k2 = new KSet(32)
                .insert(new AbsVal(3));
        expect = new KSet(32)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.rem(k2));

        k1 = new KSet(32)
                .insert(new AbsVal(100));
        k2 = new KSet(32)
                .insert(new AbsVal(-3));
        expect = new KSet(32)
                .insert(new AbsVal(100));
        Assert.assertEquals(expect, k1.rem(k2));

        // big bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.valueOf(100)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.valueOf(3)));
        expect = new KSet(128)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.rem(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.valueOf(100)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.valueOf(3))));
        expect = new KSet(128)
                .insert(new AbsVal(100));
        Assert.assertEquals(expect, k1.rem(k2));
    }

    @Test
    public void testSrem() {
        // smaller bitWidth
        KSet k1 = new KSet(32)
                .insert(new AbsVal(100));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(3));
        KSet expect = new KSet(32)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.srem(k2));

        k1 = new KSet(32)
                .insert(new AbsVal(100));
        k2 = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFD)); // -3
        expect = new KSet(32)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.srem(k2));

        // long bitWidth
        k1 = new KSet(32)
                .insert(new AbsVal(100));
        k2 = new KSet(32)
                .insert(new AbsVal(3));
        expect = new KSet(32)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.srem(k2));

        k1 = new KSet(32)
                .insert(new AbsVal(100));
        k2 = new KSet(32)
                .insert(new AbsVal(-3));
        expect = new KSet(32)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.srem(k2));

        // big bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.valueOf(3)));
        expect = new KSet(128)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.srem(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128))); // -1
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.valueOf(3)))); // -3
        expect = new KSet(128)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.srem(k2));
    }

    @Test
    public void testLShift() {
        KSet k1 = new KSet(16)
                .insert(new AbsVal(1));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(8));
        KSet expect = new KSet(16)
                .insert(new AbsVal(0x100));
        Assert.assertEquals(expect, k1.lshift(k2));

        k2 = new KSet(64)
                .insert(new AbsVal(16));
        expect = new KSet(16)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.lshift(k2));

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(1));
        k2 = new KSet(64)
                .insert(new AbsVal(64));
        expect = new KSet(64)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.lshift(k2));

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(1));
        k2 = new KSet(16)
                .insert(new AbsVal(128));
        expect = new KSet(128)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.lshift(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(1));
        k2 = new KSet(8)
                .insert(new AbsVal(2));
        expect = new KSet(128)
                .insert(new AbsVal(4));
        Assert.assertEquals(expect, k1.lshift(k2));

        k1 = KSet.getTop(TaintMap.getTaints(2));
        k2 = new KSet(32).insert(new AbsVal(2));
        KSet res = k1.lshift(k2);
        Assert.assertTrue(res.checkTaints(2));
        Assert.assertTrue(res.isTop());
    }

    @Test
    public void testRShift() {
        // smaller bitWidth
        KSet k1 = new KSet(16)
                .insert(new AbsVal(0x100));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(8));
        KSet expect = new KSet(16)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.rshift(k2));

        k1 = new KSet(32)
                .insert(new AbsVal(1L << 32));
        k2 = new KSet(8)
                .insert(new AbsVal(32));
        expect = new KSet(32)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.rshift(k2));

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(-1L));
        k2 = new KSet(64)
                .insert(new AbsVal(32));
        expect = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFL));
        Assert.assertEquals(expect, k1.rshift(k2));

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127)));
        k2 = new KSet(8)
                .insert(new AbsVal(127));
        expect = new KSet(128)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.rshift(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(8));
        k2 = new KSet(8)
                .insert(new AbsVal(2));
        expect = new KSet(128)
                .insert(new AbsVal(2));
        Assert.assertEquals(expect, k1.rshift(k2));
    }

    @Test
    public void testSRShift() {
        // smaller bitWidth, shift bit >= bitWidth
        // old sign bit is 0
        KSet k1 = new KSet(16)
                .insert(new AbsVal(0x7FFFL));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(16));
        KSet expect = new KSet(16)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.srshift(k2));

        k1 = new KSet(64)
                .insert(new AbsVal(0x100));
        k2 = new KSet(64)
                .insert(new AbsVal(64));
        expect = new KSet(64)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.srshift(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127).subtract(BigInteger.ONE)));
        k2 = new KSet(64)
                .insert(new AbsVal(130));
        expect = new KSet(128)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.srshift(k2));

        // old sign bit is 1
        k1 = new KSet(16)
                .insert(new AbsVal(0x8000));
        k2 = new KSet(32)
                .insert(new AbsVal(16));
        expect = new KSet(16)
                .insert(new AbsVal(0xFFFF));
        Assert.assertEquals(expect, k1.srshift(k2));

        k1 = new KSet(64)
                .insert(new AbsVal(Long.MIN_VALUE));
        k2 = new KSet(64)
                .insert(new AbsVal(64));
        expect = new KSet(64)
                .insert(new AbsVal(-1L));
        Assert.assertEquals(expect, k1.srshift(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        k2 = new KSet(64)
                .insert(new AbsVal(130));
        expect = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        Assert.assertEquals(expect, k1.srshift(k2));

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(Long.MAX_VALUE));
        k2 = new KSet(64)
                .insert(new AbsVal(32));
        expect = new KSet(64)
                .insert(new AbsVal(Integer.MAX_VALUE));
        Assert.assertEquals(expect, k1.srshift(k2));

        k1 = new KSet(64)
                .insert(new AbsVal(-1));
        k2 = new KSet(64)
                .insert(new AbsVal(32));
        expect = new KSet(64)
                .insert(new AbsVal(-1));
        Assert.assertEquals(expect, k1.srshift(k2));

        // large bitWidth
        // old sign bit is 0
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127).subtract(BigInteger.ONE)));
        k2 = new KSet(64)
                .insert(new AbsVal(128 - 16));
        expect = new KSet(128)
                .insert(new AbsVal(0x7FFF));
        Assert.assertEquals(expect, k1.srshift(k2));

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127)));
        k2 = new KSet(64)
                .insert(new AbsVal(128 - 16));
        expect = new KSet(128)
                .insert(new AbsVal(new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFF8000", 16)));
        Assert.assertEquals(expect, k1.srshift(k2));
    }

    @Test
    public void testXor() {
        // smaller bitWidth
        KSet k1 = new KSet(8)
                .insert(new AbsVal(0xaa));
        KSet k2 = new KSet(8)
                .insert(new AbsVal(0xaa));
        KSet expect = new KSet(8)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.int_xor(k2));

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(0x5555555555555555L));
        k2 = new KSet(64)
                .insert(new AbsVal(0xAAAAAAAAAAAAAAAAL));
        expect = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        Assert.assertEquals(expect, k1.int_xor(k2));

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.TEN));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.TEN));
        expect = new KSet(128)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.int_xor(k2));
    }

    @Test
    public void testAnd() {
        // smaller bitWidth
        KSet k1 = new KSet(16)
                .insert(new AbsVal(0xAAAA));
        KSet k2 = new KSet(16)
                .insert(new AbsVal(0xFF));
        KSet expect = new KSet(16)
                .insert(new AbsVal(0xAA));
        Assert.assertEquals(expect, k1.int_and(k2));

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(0x5555555555555555L));
        k2 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFL));
        expect = new KSet(64)
                .insert(new AbsVal(0x55555555L));
        Assert.assertEquals(expect, k1.int_and(k2));

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(new BigInteger("00555555555555555555555555555555", 16)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)));
        expect = new KSet(128)
                .insert(new AbsVal(0x5555555555555555L));
        Assert.assertEquals(expect, k1.int_and(k2));
    }

    @Test
    public void testOr() {
        // smaller bitWidth
        KSet k1 = new KSet(16)
                .insert(new AbsVal(0xAAAA));
        KSet k2 = new KSet(16)
                .insert(new AbsVal(0xFF));
        KSet expect = new KSet(16)
                .insert(new AbsVal(0xAAFF));
        Assert.assertEquals(expect, k1.int_or(k2));

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(0x5555555555555555L));
        k2 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFL));
        expect = new KSet(64)
                .insert(new AbsVal(0x55555555FFFFFFFFL));
        Assert.assertEquals(expect, k1.int_or(k2));

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(new BigInteger("00555555555555555555555555555555", 16)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)));
        expect = new KSet(128)
                .insert(new AbsVal(new BigInteger("55555555555555FFFFFFFFFFFFFFFF", 16)));
        Assert.assertEquals(expect, k1.int_or(k2));
    }

    @Test
    public void testSext() {
        // smaller bitWidth to long
        KSet k1 = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFFL));
        KSet expect = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        Assert.assertEquals(expect, k1.int_sext(64));

        // smaller bitWidth to large bitWidth
        k1 = new KSet(8)
                .insert(new AbsVal(0xff));
        expect = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        Assert.assertEquals(expect, k1.int_sext(128));

        // long to large bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(-1L));
        expect = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        Assert.assertEquals(expect, k1.int_sext(128));

        // large bitWidth to larger bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        expect = new KSet(256)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)));
        Assert.assertEquals(expect, k1.int_sext(256));

        k1 = new KSet(64)
                .insert(new AbsVal(Long.MIN_VALUE));
        expect = new KSet(128)
                .insert(new AbsVal(new BigInteger("FFFFFFFFFFFFFFFF8000000000000000", 16)));
        Assert.assertEquals(expect, k1.int_sext(128));

        k1 = new KSet(128)
                .insert(new AbsVal(100));
        expect = new KSet(256)
                .insert(new AbsVal(100));
        Assert.assertEquals(expect, k1.int_sext(256));

    }

    @Test
    public void testCarry() {
        KSet k1 = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFFL));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(2));
        Assert.assertTrue(k1.int_carry(k2).isTrue());

        k1 = new KSet(64)
                .insert(new AbsVal(1));
        k2 = new KSet(64)
                .insert(new AbsVal(1));
        Assert.assertTrue(k1.int_carry(k2).isFalse());

        k1 = new KSet(8)
                .insert(new AbsVal(0x80));
        k2 = new KSet(8)
                .insert(new AbsVal(0x81));
        Assert.assertTrue(k1.int_carry(k2).isTrue());

        k1 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        k2 = new KSet(64)
                .insert(new AbsVal(1));
        Assert.assertTrue(k1.int_carry(k2).isTrue());

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE));
        Assert.assertTrue(k1.int_carry(k2).isTrue());
    }

    @Test
    public void testSCarry() {
        // smaller bitWidth
        KSet k1 = new KSet(8)
                .insert(new AbsVal(0x7f));
        KSet k2 = new KSet(8)
                .insert(new AbsVal(1));
        Assert.assertTrue(k1.int_scarry(k2).isTrue());

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(Long.MAX_VALUE));
        k2 = new KSet(64)
                .insert(new AbsVal(2));
        Assert.assertTrue(k1.int_scarry(k2).isTrue());

        k1 = new KSet(64)
                .insert(new AbsVal(Long.MIN_VALUE));
        k2 = new KSet(64)
                .insert(new AbsVal(-1L));
        Assert.assertTrue(k1.int_scarry(k2).isTrue());

        k1 = new KSet(64)
                .insert(new AbsVal(-1L));
        k2 = new KSet(64)
                .insert(new AbsVal(2));
        Assert.assertTrue(k1.int_scarry(k2).isFalse());

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127).subtract(BigInteger.ONE)));
        k2 = new KSet(128)
                .insert(new AbsVal(1));
        Assert.assertTrue(k1.int_scarry(k2).isTrue());

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        Assert.assertTrue(k1.int_scarry(k2).isTrue());

        k1 = new KSet(128)
                .insert(new AbsVal(1));
        k2 = new KSet(128)
                .insert(new AbsVal(2));
        Assert.assertTrue(k1.int_scarry(k2).isFalse());
    }

    @Test
    public void testSBorrow() {
        KSet k1 = new KSet(8)
                .insert(new AbsVal(0x80));
        KSet k2 = new KSet(8)
                .insert(new AbsVal(1));
        Assert.assertTrue(k1.int_sborrow(k2).isTrue());

        k1 = new KSet(8)
                .insert(new AbsVal(0x7f));
        k2 = new KSet(8)
                .insert(new AbsVal(0x80));
        Assert.assertTrue(k1.int_sborrow(k2).isTrue());

        k1 = new KSet(64)
                .insert(new AbsVal(Long.MIN_VALUE));
        k2 = new KSet(64)
                .insert(new AbsVal(2));
        Assert.assertTrue(k1.int_sborrow(k2).isTrue());

        k1 = new KSet(64)
                .insert(new AbsVal(-1L));
        k2 = new KSet(64)
                .insert(new AbsVal(2));
        Assert.assertTrue(k1.int_sborrow(k2).isFalse());

        k1 = new KSet(64)
                .insert(new AbsVal(Long.MAX_VALUE));
        k2 = new KSet(64)
                .insert(new AbsVal(Long.MIN_VALUE));
        Assert.assertTrue(k1.int_sborrow(k2).isTrue());

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127)));
        k2 = new KSet(128)
                .insert(new AbsVal(1));
        Assert.assertTrue(k1.int_sborrow(k2).isTrue());

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127).subtract(BigInteger.ONE)));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(127)));
        Assert.assertTrue(k1.int_sborrow(k2).isTrue());
    }

    @Test
    public void testLess() {
        // smaller bitWidth
        KSet k1 = new KSet(32)
                .insert(new AbsVal(0));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFFFL));
        Assert.assertTrue(k1.int_less(k2).isTrue());

        k1 = new KSet(8)
                .insert(new AbsVal(1));
        k2 = new KSet(8)
                .insert(new AbsVal(0xFF));
        Assert.assertTrue(k1.int_less(k2).isTrue());

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(0));
        k2 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFFL)); // -1
        Assert.assertTrue(k1.int_less(k2).isTrue());

        k1 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFEL));
        k2 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        Assert.assertTrue(k1.int_less(k2).isTrue());

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(0));
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        Assert.assertTrue(k1.int_less(k2).isTrue());
    }

    @Test
    public void testSLess() {
        // smaller bitWidth
        KSet k1 = new KSet(32)
                .insert(new AbsVal(0xFFFFFFFFL));
        KSet k2 = new KSet(32)
                .insert(new AbsVal(0));
        Assert.assertTrue(k1.int_sless(k2).isTrue());

        k1 = new KSet(16)
                .insert(new AbsVal(0));
        k2 = new KSet(16)
                .insert(new AbsVal(100));
        Assert.assertTrue(k1.int_sless(k2).isTrue());

        k1 = new KSet(8)
                .insert(new AbsVal(0xFF));
        k2 = new KSet(8)
                .insert(new AbsVal(0xFE));
        Assert.assertTrue(k1.int_sless(k2).isFalse());

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(0xFFFFFFFFFFFFFFFFL)); // -1
        k2 = new KSet(64)
                .insert(new AbsVal(0));
        Assert.assertTrue(k1.int_sless(k2).isTrue());

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE))); // -1
        k2 = new KSet(128)
                .insert(new AbsVal(0));
        Assert.assertTrue(k1.int_sless(k2).isTrue());

        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.TWO))); // -2
        k2 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE))); // -1
        Assert.assertTrue(k1.int_sless(k2).isTrue());
    }

    @Test
    public void test2Comp() {
        // smaller bitWidth
        KSet k1 = new KSet(8)
                .insert(new AbsVal(0xff));
        KSet expect = new KSet(8)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.int_2comp());

        k1 = new KSet(8)
                .insert(new AbsVal(2));
        expect = new KSet(8)
                .insert(new AbsVal(0xfe));
        Assert.assertEquals(expect, k1.int_2comp());

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(-1));
        expect = new KSet(64)
                .insert(new AbsVal(1));
        Assert.assertEquals(expect, k1.int_2comp());

        k1 = new KSet(64)
                .insert(new AbsVal(2));
        expect = new KSet(64)
                .insert(new AbsVal(-2));
        Assert.assertEquals(expect, k1.int_2comp());

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE));
        expect = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        Assert.assertEquals(expect, k1.int_2comp());
    }

    @Test
    public void testNegate() {
        // samller bitWidth
        KSet k1 = new KSet(8)
                .insert(new AbsVal(0xff));
        KSet expect = new KSet(8)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.int_negate());

        k1 = new KSet(8)
                .insert(new AbsVal(0x55));
        expect = new KSet(8)
                .insert(new AbsVal(0xAA));
        Assert.assertEquals(expect, k1.int_negate());

        // long bitWidth
        k1 = new KSet(64)
                .insert(new AbsVal(-1));
        expect = new KSet(64)
                .insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.int_negate());

        k1 = new KSet(64)
                .insert(new AbsVal(0x5555555555555555L));
        expect = new KSet(64)
                .insert(new AbsVal(0xAAAAAAAAAAAAAAAAL));
        Assert.assertEquals(expect, k1.int_negate());

        // large bitWidth
        k1 = new KSet(128)
                .insert(new AbsVal(0));
        expect = new KSet(128)
                .insert(new AbsVal(BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)));
        Assert.assertEquals(expect, k1.int_negate());

        k1 = new KSet(128)
                .insert(new AbsVal(new BigInteger("00555555555555555555555555555555", 16)));
        expect = new KSet(128)
                .insert(new AbsVal(new BigInteger("FFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 16)));
        Assert.assertEquals(expect, k1.int_negate());
    }

    @Test
    public void testTruncate() {
        Utils.mockArchitecture(true);
        KSet k1 = new KSet(32)
                .insert(new AbsVal(0x11223344));

        KSet expect = new KSet(16).insert(new AbsVal(0x3344));
        Assert.assertEquals(expect, k1.truncate(0, 2));

        expect = new KSet(0).insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.truncate(0, 0));

        Assert.assertEquals(k1, k1.truncate(0, 4));

        k1 = new KSet(128).insert(new AbsVal(new BigInteger("1122334455667788AABBCCDDEEFF0000", 16)));

        expect = new KSet(64).insert(new AbsVal(0xAABBCCDDEEFF0000L));
        Assert.assertEquals(expect, k1.truncate(0, 8));

        Utils.mockArchitecture(false);
        expect = new KSet(64).insert(new AbsVal(0x1122334455667788L));
        Assert.assertEquals(expect, k1.truncate(0, 8));
    }

    @Test
    public void testConcat() {
        Utils.mockArchitecture(true);
        KSet k1 = new KSet(32).insert(new AbsVal(0x11223344L));
        KSet k2 = new KSet(32).insert(new AbsVal(0x55667788L));

        KSet expect = new KSet(64).insert(new AbsVal(0x5566778811223344L));
        Assert.assertEquals(expect, k1.concat(k2));

        k1 = new KSet(8).insert(new AbsVal(0xAA));
        k2 = new KSet(8).insert(new AbsVal(0xBB));
        expect = new KSet(16).insert(new AbsVal(0xBBAA));
        Assert.assertEquals(expect, k1.concat(k2));

        Utils.mockArchitecture(false);

        k1 = new KSet(32).insert(new AbsVal(0x11223344L));
        k2 = new KSet(32).insert(new AbsVal(0x55667788L));

        expect = new KSet(64).insert(new AbsVal(0x1122334455667788L));
        Assert.assertEquals(expect, k1.concat(k2));

        k1 = new KSet(8).insert(new AbsVal(0xAA));
        k2 = new KSet(8).insert(new AbsVal(0xBB));
        expect = new KSet(16).insert(new AbsVal(0xAABB));
        Assert.assertEquals(expect, k1.concat(k2));
    }

    @Test
    public void testPiece() {
        // with Top
        KSet k1 = new KSet(null, 32);
        KSet k2 = new KSet(32).insert(new AbsVal(0x11223344));

        KSet expect = new KSet(null, 64);
        Assert.assertEquals(expect, k1.piece(k2));

        // with bot
        k1 = new KSet(32);
        k2 = new KSet(16);
        expect = new KSet(48);
        Assert.assertEquals(expect, k1.piece(k2));

        // smaller bitwidth
        k1 = new KSet(16).insert(new AbsVal(0x1122));
        k2 = new KSet(16).insert(new AbsVal(0x3344));
        expect = new KSet(32).insert(new AbsVal(0x11223344));
        Assert.assertEquals(expect, k1.piece(k2));

        // long bitwidth
        k1 = new KSet(32).insert(new AbsVal(0xFFEEDDCCL));
        k2 = new KSet(32).insert(new AbsVal(0x44332211L));
        expect = new KSet(64).insert(new AbsVal(0xFFEEDDCC44332211L));
        Assert.assertEquals(expect, k1.piece(k2));

        // large bitwidth
        k1 = new KSet(64).insert(new AbsVal(0x1122));
        k2 = new KSet(64).insert(new AbsVal(0x3344));
        expect = new KSet(128).insert(new AbsVal(new BigInteger("11220000000000003344", 16)));
        Assert.assertEquals(expect, k1.piece(k2));
    }

    @Test
    public void testSubPiece() {
        // with Top
        KSet k1 = new KSet(null, 32);
        KSet k2 = new KSet(32).insert(new AbsVal(16));

        KSet expect = new KSet(null, 16);
        Assert.assertEquals(expect, k1.subPiece(k2, 16));

        // with bot
        k1 = new KSet(32);
        k2 = new KSet(32).insert(new AbsVal(16));

        expect = new KSet(16);
        Assert.assertEquals(expect, k1.subPiece(k2, 16));

        // smaller bitWidth
        k1 = new KSet(32).insert(new AbsVal(0x11223344L));
        k2 = new KSet(16).insert(new AbsVal(2));
        expect = new KSet(16).insert(new AbsVal(0x1122));
        Assert.assertEquals(expect, k1.subPiece(k2, 16));

        k2 = new KSet(32).insert(new AbsVal(0));
        expect = new KSet(8).insert(new AbsVal(0x44));
        Assert.assertEquals(expect, k1.subPiece(k2, 8));

        // large bitWith
        k1 = new KSet(128).insert(new AbsVal(new BigInteger("1122334455667788AABBCCDDEEFF0000", 16)));
        k2 = new KSet(32).insert(new AbsVal(2));
        expect = new KSet(112).insert(new AbsVal(new BigInteger("1122334455667788AABBCCDDEEFF", 16)));
        Assert.assertEquals(expect, k1.subPiece(k2, 112));

        expect = new KSet(32).insert(new AbsVal(0xEEFF0000L));
        k2 = new KSet(32).insert(new AbsVal(0));
        Assert.assertEquals(expect, k1.subPiece(k2, 32));

        k1 = new KSet(128).insert(new AbsVal(new BigInteger("FFFFFFFFFFFFFFFF1122334455667788", 16)));
        k2 = new KSet(32).insert(new AbsVal(8));
        expect = new KSet(64).insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        Assert.assertEquals(expect, k1.subPiece(k2, 64));

        k2 = new KSet(32).insert(new AbsVal(0));
        expect = new KSet(64).insert(new AbsVal(0x1122334455667788L));
        Assert.assertEquals(expect, k1.subPiece(k2, 64));

    }

    @Test
    public void testBotAndTopEqualsHashCodeContract() {
        KSet bot32 = KSet.getBot(32);
        KSet bot64 = KSet.getBot(64);
        KSet bot32Tainted = new KSet(32, TaintMap.getTaints(0));

        Assert.assertNotEquals(bot32, bot64);
        Assert.assertNotEquals(bot32, bot32Tainted);
        Assert.assertEquals(bot32, new KSet(32));
        Assert.assertEquals(bot32.hashCode(), new KSet(32).hashCode());

        KSet top0 = KSet.getTop();
        KSet top32 = new KSet(null, 32);
        Assert.assertEquals(top0, top32);
        Assert.assertEquals(top0.hashCode(), top32.hashCode());
    }

    @Test
    public void testSLessZeroVsNegativeSub64Bits() {
        KSet zero32 = new KSet(32).insert(new AbsVal(0));
        KSet minusOne32 = new KSet(32).insert(new AbsVal(0xFFFFFFFFL));
        Assert.assertTrue(zero32.int_sless(minusOne32).isFalse());

        KSet zero16 = new KSet(16).insert(new AbsVal(0));
        KSet minusOne16 = new KSet(16).insert(new AbsVal(0xFFFFL));
        Assert.assertTrue(zero16.int_sless(minusOne16).isFalse());

        KSet zero8 = new KSet(8).insert(new AbsVal(0));
        KSet minusOne8 = new KSet(8).insert(new AbsVal(0xFFL));
        Assert.assertTrue(zero8.int_sless(minusOne8).isFalse());
    }

    @Test
    public void testSRShiftSignExtensionSub64Bits() {
        KSet min32 = new KSet(32).insert(new AbsVal(0x80000000L));
        KSet shift1 = new KSet(32).insert(new AbsVal(1));
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(0xC0000000L)),
                min32.srshift(shift1));

        KSet min16 = new KSet(16).insert(new AbsVal(0x8000L));
        KSet shift4 = new KSet(16).insert(new AbsVal(4));
        Assert.assertEquals(
                new KSet(16).insert(new AbsVal(0xF800L)),
                min16.srshift(shift4));
    }

    @Test
    public void testSBorrowIntMinMinusZero() {
        KSet min32 = new KSet(32).insert(new AbsVal(0x80000000L));
        KSet zero32 = new KSet(32).insert(new AbsVal(0L));
        Assert.assertTrue(min32.int_sborrow(zero32).isFalse());

        KSet min8 = new KSet(8).insert(new AbsVal(0x80L));
        KSet zero8 = new KSet(8).insert(new AbsVal(0L));
        Assert.assertTrue(min8.int_sborrow(zero8).isFalse());
    }

    @Test
    public void testSubPieceByteCountRegionAndShiftOver64() {
        KSet val64 = new KSet(64).insert(new AbsVal(0x1122334455667788L));
        KSet shift8Bytes = new KSet(32).insert(new AbsVal(8));
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(0L)),
                val64.subPiece(shift8Bytes, 32));

        KSet nonGlobalCount = new KSet(32).insert(new AbsVal(Local.getLocal(mockFunction), 0L));
        Assert.assertTrue(val64.subPiece(nonGlobalCount, 32).isBot());
    }

    @Test
    public void testCountBitsMasksInputAndUsesInputBits() {
        KSet val8 = new KSet(8).insert(new AbsVal(0x1FFL));
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(8L)),
                val8.count_bits(32));

        BigInteger big = BigInteger.ONE.shiftLeft(127).or(BigInteger.ONE.shiftLeft(64)).or(BigInteger.ONE);
        KSet val128 = new KSet(128).insert(new AbsVal(big));
        Assert.assertEquals(
                new KSet(8).insert(new AbsVal(3L)),
                val128.count_bits(8));
    }

    @Test
    public void testUninitializedLatticeAndProvenanceBeyond64() {
        TaintMap.reset();
        KSet uninit = KSet.getUninitialized(32);
        Assert.assertTrue(uninit.isUninitialized());
        Assert.assertTrue(uninit.mayBeUninitialized());
        Assert.assertFalse(uninit.isBot());
        Assert.assertFalse(uninit.isNormal());
        Assert.assertFalse(uninit.isTop());

        KSet finite = new KSet(32).insert(new AbsVal(42L));
        KSet joined = uninit.join(finite);
        Assert.assertNotNull(joined);
        Assert.assertTrue(joined.isTop());
        Assert.assertTrue(joined.mayBeUninitialized());

        KSet cleanTop = KSet.getTop();
        Assert.assertFalse(cleanTop.mayBeUninitialized());
        KSet topJoinedUninit = cleanTop.join(uninit);
        Assert.assertNotNull(topJoinedUninit);
        Assert.assertTrue(topJoinedUninit.isTop());
        Assert.assertTrue(topJoinedUninit.mayBeUninitialized());

        // Strict > K widening preserves exact K cardinality and idempotence
        GlobalState.config.setK(2);
        KSet atK = new KSet(32).insert(new AbsVal(1)).insert(new AbsVal(2));
        Assert.assertFalse(atK.isTop());
        Assert.assertEquals(atK, atK.insert(new AbsVal(1)));
        Assert.assertNull(atK.join(atK));
        Assert.assertTrue(atK.insert(new AbsVal(3)).isTop());
        GlobalState.config.setK(50);

        // Provenance > 64 origins across piece/subPiece/concat
        int highOrigin = 0;
        for (int i = 0; i < 80; i++) {
            highOrigin = TaintMap.registerOrigin(
                    OriginKind.INPUT_MODEL,
                    new Identities.NativeOpId("ram", "0x" + Integer.toHexString(0x3000 + i * 4), 0),
                    null,
                    "read");
        }
        Assert.assertTrue(highOrigin >= 64);
        KSet p1 = new KSet(16).insert(new AbsVal(0x1122)).withProvenance(ProvenanceSet.of(highOrigin));
        KSet p2 = new KSet(16).insert(new AbsVal(0x3344));
        KSet pieced = p1.piece(p2);
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT, pieced.getProvenance().contains(highOrigin));
        KSet sub = pieced.subPiece(new KSet(32).insert(new AbsVal(0)), 16);
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT, sub.getProvenance().contains(highOrigin));
        Utils.mockArchitecture(true);
        KSet concatted = p2.concat(p1);
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT, concatted.getProvenance().contains(highOrigin));
    }

}