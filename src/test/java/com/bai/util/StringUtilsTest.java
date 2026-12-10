package com.bai.util;

import com.bai.Utils;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import java.math.BigInteger;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

public class StringUtilsTest extends ARMProgramTestBase {

    @Test
    public void testStrlen() {
        int txId = program.startTransaction("set str");
        MemoryBlock mem = programBuilder.createMemory(".data", "0x2000", 0x1000);
        mem.setRead(true);
        try {
            mem.putBytes(com.bai.Utils.getDefaultAddress(0x2000), com.bai.Utils.fromHexString("4142434445"));
        } catch (MemoryAccessException e) {
            Logging.error(e.toString());
        }
        program.endTransaction(txId, true);

        AbsVal ptrAbsVal = new AbsVal(Global.getInstance(), 0x2000);
        AbsEnv inOutEnv = new AbsEnv();

        int res = StringUtils.strlen(ptrAbsVal, inOutEnv);
        Assert.assertEquals(5, res);

        inOutEnv = new AbsEnv();
        Context mockContext = Mockito.mock(Context.class);
        Heap heap = Heap.getHeap(GlobalState.flatAPI.toAddr(0x1122), mockContext, true);
        ALoc ptrALoc = ALoc.getALoc(heap, 0x3000, 4);
        inOutEnv.set(ptrALoc, new KSet(32).insert(new AbsVal(0x44434241)), true);
        ptrALoc = ALoc.getALoc(heap, 0x3004, 4);
        inOutEnv.set(ptrALoc, new KSet(32).insert(new AbsVal(0x4645)), true);
        ptrAbsVal = new AbsVal(heap, 0x3000);
        res = StringUtils.strlen(ptrAbsVal, inOutEnv);
        Assert.assertEquals(6, res);

        ptrALoc = ALoc.getALoc(heap, 0x3008, 8);
        inOutEnv.set(ptrALoc, new KSet(64).insert(new AbsVal(BigInteger.valueOf(0xCCBBAAL))), true);
        ptrAbsVal = new AbsVal(heap, 0x3008);
        res = StringUtils.strlen(ptrAbsVal, inOutEnv);
        Assert.assertEquals(3, res);
    }

    @Test
    public void testStrchr() {
        int txId = program.startTransaction("set str");
        MemoryBlock mem = programBuilder.createMemory(".data", "0x2000", 0x1000);
        mem.setRead(true);
        try {
            mem.putBytes(com.bai.Utils.getDefaultAddress(0x2000), com.bai.Utils.fromHexString("4142434445"));
        } catch (MemoryAccessException e) {
            Logging.error(e.toString());
        }
        program.endTransaction(txId, true);

        AbsVal ptrAbsVal = new AbsVal(Global.getInstance(), 0x2000);
        AbsEnv inOutEnv = new AbsEnv();

        int res = StringUtils.indexOf(ptrAbsVal, 'C', inOutEnv);
        Assert.assertEquals(2, res);

        inOutEnv = new AbsEnv();
        Context mockContext = Mockito.mock(Context.class);
        Heap heap = Heap.getHeap(GlobalState.flatAPI.toAddr(0x1122), mockContext, true);
        ALoc ptrALoc = ALoc.getALoc(heap, 0x3000, 4);
        inOutEnv.set(ptrALoc, new KSet(32).insert(new AbsVal(0x44434241)), true);
        ptrALoc = ALoc.getALoc(heap, 0x3004, 4);
        inOutEnv.set(ptrALoc, new KSet(32).insert(new AbsVal(0x4645)), true);
        ptrAbsVal = new AbsVal(heap, 0x3000);
        res = StringUtils.indexOf(ptrAbsVal, 'F', inOutEnv);
        Assert.assertEquals(5, res);

        ptrALoc = ALoc.getALoc(heap, 0x3008, 8);
        inOutEnv.set(ptrALoc, new KSet(64).insert(new AbsVal(BigInteger.valueOf(0xCCBBAAL))), true);
        ptrAbsVal = new AbsVal(heap, 0x3008);
        res = StringUtils.indexOf(ptrAbsVal, 'A', inOutEnv);
        Assert.assertEquals(-1, res);
    }

    @Test
    public void testGetString() {
        int txId = program.startTransaction("set str");
        MemoryBlock mem = programBuilder.createMemory(".data", "0x2000", 0x1000);
        mem.setRead(true);
        try {
            mem.putBytes(com.bai.Utils.getDefaultAddress(0x2000), Utils.fromHexString("4142434445"));
        } catch (MemoryAccessException e) {
            Logging.error(e.toString());
        }
        program.endTransaction(txId, true);

        AbsVal ptrAbsVal = new AbsVal(Global.getInstance(), 0x2000);
        AbsEnv inOutEnv = new AbsEnv();

        String res = StringUtils.getString(ptrAbsVal, inOutEnv);
        Assert.assertEquals(res, "ABCDE");

        inOutEnv = new AbsEnv();
        Context mockContext = Mockito.mock(Context.class);
        Heap heap = Heap.getHeap(GlobalState.flatAPI.toAddr(0x1122), mockContext, true);
        ALoc ptrALoc = ALoc.getALoc(heap, 0x3000, 4);
        inOutEnv.set(ptrALoc, new KSet(32).insert(new AbsVal(0x44434241)), true);
        ptrALoc = ALoc.getALoc(heap, 0x3004, 4);
        inOutEnv.set(ptrALoc, new KSet(32).insert(new AbsVal(0x4645)), true);
        ptrAbsVal = new AbsVal(heap, 0x3000);
        res = StringUtils.getString(ptrAbsVal, inOutEnv);
        Assert.assertEquals(res, "ABCDEF");

        ptrALoc = ALoc.getALoc(heap, 0x3008, 8);
        inOutEnv.set(ptrALoc, new KSet(64).insert(new AbsVal(BigInteger.valueOf(0x636261L))), true);
        ptrAbsVal = new AbsVal(heap, 0x3008);
        res = StringUtils.getString(ptrAbsVal, inOutEnv);
        Assert.assertEquals(res, "abc");
    }

    @Test
    public void testAbsEnvCheckedBeforeGlobalReadable() {
        int txId = program.startTransaction("set global strings");
        MemoryBlock mem = programBuilder.createMemory(".data", "0x2000", 0x1000);
        mem.setRead(true);
        try {
            mem.putBytes(Utils.getDefaultAddress(0x2000), Utils.fromHexString("5354414c4500")); // "STALE"
            mem.putBytes(Utils.getDefaultAddress(0x2100), Utils.fromHexString("5354414c4500")); // "STALE"
            mem.putBytes(Utils.getDefaultAddress(0x2200), Utils.fromHexString("5354414c4500")); // "STALE"
        } catch (MemoryAccessException e) {
            Assert.fail(e.toString());
        }
        program.endTransaction(txId, true);

        AbsEnv env = new AbsEnv();
        // Overwrite 0x2000 in absEnv with "NEW!" (little-endian: 0x002157454eL)
        ALoc aLoc2000 = ALoc.getALoc(Global.getInstance(), 0x2000, 8);
        env.set(aLoc2000, new KSet(64).insert(new AbsVal(0x002157454eL)), true);
        AbsVal ptr2000 = new AbsVal(Global.getInstance(), 0x2000);
        Assert.assertEquals(4, StringUtils.strlen(ptr2000, env));
        Assert.assertEquals("NEW!", StringUtils.getString(ptr2000, env));

        // Overwrite 0x2100 in absEnv with empty string ""
        ALoc aLoc2100 = ALoc.getALoc(Global.getInstance(), 0x2100, 1);
        env.set(aLoc2100, new KSet(8).insert(new AbsVal(0)), true);
        AbsVal ptr2100 = new AbsVal(Global.getInstance(), 0x2100);
        Assert.assertEquals(0, StringUtils.strlen(ptr2100, env));
        Assert.assertEquals("", StringUtils.getString(ptr2100, env));

        // Clobber 0x2200 in absEnv with TOP -> must not fall back to stale .data
        ALoc aLoc2200 = ALoc.getALoc(Global.getInstance(), 0x2200, 4);
        env.set(aLoc2200, KSet.getTop(), true);
        AbsVal ptr2200 = new AbsVal(Global.getInstance(), 0x2200);
        Assert.assertEquals(0x10, StringUtils.strlen(ptr2200, env));
        Assert.assertNull(StringUtils.getString(ptr2200, env));
    }

    @Test
    public void testCopyStringUnsignedBigIntegerAndUtf8() {
        AbsEnv env = new AbsEnv();
        Context mockContext = Mockito.mock(Context.class);
        Heap heap = Heap.getHeap(GlobalState.flatAPI.toAddr(0x1122), mockContext, true);

        // Place 13 UTF-8 bytes ("héllo_world\0") in absEnv so non-ASCII bytes are tested end-to-end
        // "héll" = 68 c3 a9 6c, "lo_w" = 6c 6f 5f 77, "orld" = 6f 72 6c 64, "\0" = 00
        env.set(ALoc.getALoc(heap, 0x5000, 4), new KSet(32).insert(new AbsVal(0x6ca9c368L)), true);
        env.set(ALoc.getALoc(heap, 0x5004, 4), new KSet(32).insert(new AbsVal(0x775f6f6cL)), true);
        env.set(ALoc.getALoc(heap, 0x5008, 4), new KSet(32).insert(new AbsVal(0x646c726fL)), true);
        env.set(ALoc.getALoc(heap, 0x500c, 1), new KSet(8).insert(new AbsVal(0)), true);

        AbsVal utf8Dst = new AbsVal(heap, 0x5100);
        AbsVal utf8Src = new AbsVal(heap, 0x5000);
        Assert.assertTrue(StringUtils.copyString(utf8Dst, utf8Src, env, 32));
        Assert.assertEquals("héllo_world", StringUtils.getString(utf8Dst, env));

        // Big-endian >8-byte chunk with MSB bit 7 set (0x80): new BigInteger(1, bytes) must stay unsigned (>= 0)
        Architecture origArch = GlobalState.arch;
        try {
            com.bai.Utils.mockArchitecture(false);
            byte[] highBitChunk = Utils.fromHexString("8081828384858687888900");
            env.set(ALoc.getALoc(heap, 0x6000, highBitChunk.length),
                    new KSet(highBitChunk.length * 8).insert(new AbsVal(new BigInteger(1, highBitChunk))), true);
            AbsVal beDst = new AbsVal(heap, 0x6100);
            AbsVal beSrc = new AbsVal(heap, 0x6000);
            Assert.assertTrue(StringUtils.copyString(beDst, beSrc, env, 16));
            KSet copied = env.get(ALoc.getALoc(heap, 0x6100, 11));
            Assert.assertTrue(copied.isNormal() && copied.isSingleton());
        } finally {
            GlobalState.arch = origArch;
        }
    }
}