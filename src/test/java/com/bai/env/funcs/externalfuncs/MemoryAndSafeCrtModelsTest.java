package com.bai.env.funcs.externalfuncs;

import com.bai.Utils;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Reg;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.Architecture;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.RunSession;
import com.bai.util.StringUtils;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.util.task.TaskMonitor;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Unit tests for memory, safe CRT, and Appendix A C string/stdlib models.
 */
public class MemoryAndSafeCrtModelsTest extends X86ProgramTestBase {

    private record Harness(
            ProgramBuilder builder,
            Program program,
            ReadOnlyRunContext runCtx,
            Context context,
            ALoc rdi,
            ALoc rsi,
            ALoc rdx,
            ALoc rcx,
            ALoc rax) {}

    private Harness createSysV64Harness(String name) throws Exception {
        ProgramBuilder pb = createSysV64Program(name);
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig cfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new AnalysisConfig.EntryPoint("ram", "0x401000"),
                StatusEnums.EntryMode.GENERIC,
                List.of(),
                List.of(),
                new ProfileManifest.AnalysisSettings(50, 3, 1024, 100000, false),
                manifest.defaults().limits());
        RunSession session = RunSession.create(manifest, cfg, true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, new FlatProgramAPI(program), new Architecture(program), abi, null,
                session, 50, 3, false, false);
        Context mockCtx = Mockito.mock(Context.class);

        ALoc rdi = ALoc.getALoc(Reg.getInstance(), program.getRegister("RDI").getOffset(), 8);
        ALoc rsi = ALoc.getALoc(Reg.getInstance(), program.getRegister("RSI").getOffset(), 8);
        ALoc rdx = ALoc.getALoc(Reg.getInstance(), program.getRegister("RDX").getOffset(), 8);
        ALoc rcx = ALoc.getALoc(Reg.getInstance(), program.getRegister("RCX").getOffset(), 8);
        ALoc rax = ALoc.getALoc(Reg.getInstance(), program.getRegister("RAX").getOffset(), 8);
        return new Harness(pb, program, runCtx, mockCtx, rdi, rsi, rdx, rcx, rax);
    }

    private static PcodeOp callTo(Function callee, long callSite) {
        return new PcodeOp(
                new SequenceNumber(Utils.getDefaultAddress(callSite), 0),
                PcodeOp.CALL,
                new Varnode[]{new Varnode(callee.getEntryPoint(), 8)},
                null);
    }

    private static long readByte(AbsEnv env, com.bai.env.region.RegionBase region, long offset) {
        KSet kSet = env.get(ALoc.getALoc(region, offset, 1));
        Assert.assertTrue("Expected normal byte at " + region + "+" + offset + " got " + kSet, kSet.isNormal());
        Assert.assertTrue(kSet.isSingleton());
        return kSet.iterator().next().getValue() & 0xffL;
    }

    @Test
    public void testMemcpyPreservesEmbeddedNulsReturnsDstAndClobbersOnTop() throws Exception {
        Harness h = createSysV64Harness("memcpy_test");
        ExternalLocation ext = h.builder().createExternalFunction("0x402000", "libc.so.6", "memcpy");
        Function fn = ext.getFunction();

        Heap dstHeap = Heap.getHeap(Utils.getDefaultAddress(0x401000), h.context());
        Heap srcHeap = Heap.getHeap(Utils.getDefaultAddress(0x401008), h.context());
        Address taintAddr = Utils.getDefaultAddress(0x401008);
        ProvenanceSet prov = TaintMap.getProvenance(taintAddr, h.context(), fn);

        // Little-endian bytes: [0x41 ('A'), 0x00 (NUL), 0x42 ('B'), 0x43 ('C')]
        AbsEnv preEnv = new AbsEnv();
        preEnv.set(ALoc.getALoc(srcHeap, 0L, 4),
                new KSet(32).insert(AbsVal.of(0x43420041L)).withProvenance(prov), true);
        preEnv.set(ALoc.getALoc(dstHeap, 0L, 4), new KSet(32).insert(AbsVal.of(0x11111111L)), true);
        preEnv.set(h.rdi(), new KSet(64).insert(AbsVal.of(dstHeap, 0L)), true);
        preEnv.set(h.rsi(), new KSet(64).insert(AbsVal.of(srcHeap, 0L)), true);
        preEnv.set(h.rdx(), new KSet(64).insert(AbsVal.of(4L)), true);

        MemcpyFunction model = new MemcpyFunction();
        Assert.assertTrue(model.resolveDefaultParametersForProgram(h.program())
                .get(2).getDataType() instanceof AbstractIntegerDataType);
        Assert.assertEquals(8,
                model.resolveDefaultParametersForProgram(h.program()).get(2).getDataType().getLength());

        ModelTransferResult res = model.evaluate(
                callTo(fn, 0x401020), preEnv, new AbsEnv(), h.context(), fn, h.runCtx());
        AbsEnv out = res.outEnv();

        Assert.assertEquals(new KSet(64).insert(AbsVal.of(dstHeap, 0L)), out.get(h.rax()));
        Assert.assertEquals(0x41L, readByte(out, dstHeap, 0L));
        Assert.assertEquals(0x00L, readByte(out, dstHeap, 1L));
        Assert.assertEquals(0x42L, readByte(out, dstHeap, 2L));
        Assert.assertEquals(0x43L, readByte(out, dstHeap, 3L));
        Assert.assertFalse("Write extent must be recorded", res.writeExtents().isEmpty());
        Assert.assertFalse("Read extent must be recorded", res.readExtents().isEmpty());
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT,
                out.get(ALoc.getALoc(dstHeap, 2L, 1)).getProvenance()
                        .contains(prov.knownOriginIds().iterator().next()));

        // TOP size must clobber dst while still setting return ALoc to dst
        AbsEnv topSizePre = new AbsEnv(preEnv);
        topSizePre.set(h.rdx(), KSet.getTop(), true);
        ModelTransferResult topSizeRes = model.evaluate(
                callTo(fn, 0x401030), topSizePre, new AbsEnv(), h.context(), fn, h.runCtx());
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(dstHeap, 0L)), topSizeRes.outEnv().get(h.rax()));
        Assert.assertTrue("TOP size must clobber dst", topSizeRes.outEnv().get(ALoc.getALoc(dstHeap, 0L, 4)).isTop());
    }

    @Test
    public void testMemmoveHandlesForwardAndBackwardOverlappingRegions() throws Exception {
        Harness h = createSysV64Harness("memmove_test");
        ExternalLocation ext = h.builder().createExternalFunction("0x402010", "libc.so.6", "memmove");
        Function fn = ext.getFunction();
        Heap buf = Heap.getHeap(Utils.getDefaultAddress(0x401000), h.context());
        MemmoveFunction model = new MemmoveFunction();

        // Buffer bytes [0x10, 0x20, 0x30, 0x00, 0x50, 0x60] -> copy [0..4) to [2..6) (dst > src overlap)
        AbsEnv pre1 = new AbsEnv();
        pre1.set(ALoc.getALoc(buf, 0L, 4), new KSet(32).insert(AbsVal.of(0x00302010L)), true);
        pre1.set(ALoc.getALoc(buf, 4L, 2), new KSet(16).insert(AbsVal.of(0x6050L)), true);
        pre1.set(h.rdi(), new KSet(64).insert(AbsVal.of(buf, 2L)), true);
        pre1.set(h.rsi(), new KSet(64).insert(AbsVal.of(buf, 0L)), true);
        pre1.set(h.rdx(), new KSet(64).insert(AbsVal.of(4L)), true);

        ModelTransferResult res1 = model.evaluate(
                callTo(fn, 0x401020), pre1, new AbsEnv(), h.context(), fn, h.runCtx());
        AbsEnv out1 = res1.outEnv();
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(buf, 2L)), out1.get(h.rax()));
        Assert.assertEquals(0x10L, readByte(out1, buf, 2L));
        Assert.assertEquals(0x20L, readByte(out1, buf, 3L));
        Assert.assertEquals(0x30L, readByte(out1, buf, 4L));
        Assert.assertEquals(0x00L, readByte(out1, buf, 5L));

        // Backward overlap: copy [2..6) to [0..4)
        AbsEnv pre2 = new AbsEnv(out1);
        pre2.set(h.rdi(), new KSet(64).insert(AbsVal.of(buf, 0L)), true);
        pre2.set(h.rsi(), new KSet(64).insert(AbsVal.of(buf, 2L)), true);
        pre2.set(h.rdx(), new KSet(64).insert(AbsVal.of(4L)), true);

        ModelTransferResult res2 = model.evaluate(
                callTo(fn, 0x401030), pre2, new AbsEnv(), h.context(), fn, h.runCtx());
        AbsEnv out2 = res2.outEnv();
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(buf, 0L)), out2.get(h.rax()));
        Assert.assertEquals(0x10L, readByte(out2, buf, 0L));
        Assert.assertEquals(0x20L, readByte(out2, buf, 1L));
        Assert.assertEquals(0x30L, readByte(out2, buf, 2L));
        Assert.assertEquals(0x00L, readByte(out2, buf, 3L));
    }

    @Test
    public void testMemsetFillsExactBytesReturnsDstAndClobbersUncertainLength() throws Exception {
        Harness h = createSysV64Harness("memset_test");
        ExternalLocation ext = h.builder().createExternalFunction("0x402020", "libc.so.6", "memset");
        Function fn = ext.getFunction();
        Heap buf = Heap.getHeap(Utils.getDefaultAddress(0x401000), h.context());
        MemsetFunction model = new MemsetFunction();

        AbsEnv pre = new AbsEnv();
        pre.set(ALoc.getALoc(buf, 0L, 8), new KSet(64).insert(AbsVal.of(0x1122334455667788L)), true);
        pre.set(h.rdi(), new KSet(64).insert(AbsVal.of(buf, 0L)), true);
        pre.set(ALoc.getALoc(Reg.getInstance(), h.rsi().getBegin(), 4),
                new KSet(32).insert(AbsVal.of(0x1aL)), true);
        pre.set(h.rdx(), new KSet(64).insert(AbsVal.of(5L)), true);

        ModelTransferResult res = model.evaluate(
                callTo(fn, 0x401020), pre, new AbsEnv(), h.context(), fn, h.runCtx());
        AbsEnv out = res.outEnv();
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(buf, 0L)), out.get(h.rax()));
        for (int i = 0; i < 5; i++) {
            Assert.assertEquals(0x1aL, readByte(out, buf, i));
        }
        Assert.assertEquals(0x33L, readByte(out, buf, 5L));

        // TOP size clobbers writable memory and still returns dst
        AbsEnv topN = new AbsEnv(pre);
        topN.set(h.rdx(), KSet.getTop(), true);
        ModelTransferResult topRes = model.evaluate(
                callTo(fn, 0x401030), topN, new AbsEnv(), h.context(), fn, h.runCtx());
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(buf, 0L)), topRes.outEnv().get(h.rax()));
        Assert.assertTrue(topRes.clobberedWritable());
        Assert.assertTrue(topRes.outEnv().get(ALoc.getALoc(buf, 0L, 4)).isTop());
    }

    @Test
    public void testStrcpySAndMemcpySBehavior() throws Exception {
        Harness h = createSysV64Harness("safe_crt_test");
        ExternalLocation extStrcpyS = h.builder().createExternalFunction("0x402030", "msvcrt.dll", "strcpy_s");
        ExternalLocation extMemcpyS = h.builder().createExternalFunction("0x402040", "msvcrt.dll", "memcpy_s");
        Function strcpySFn = extStrcpyS.getFunction();
        Function memcpySFn = extMemcpyS.getFunction();

        Heap dst = Heap.getHeap(Utils.getDefaultAddress(0x401000), h.context());
        Heap src = Heap.getHeap(Utils.getDefaultAddress(0x401008), h.context());

        // strcpy_s success: "hi\0" (3 bytes) fits into destsz = 4
        AbsEnv pre1 = new AbsEnv();
        pre1.set(ALoc.getALoc(src, 0L, 4), new KSet(32).insert(AbsVal.of(0x006968L)), true);
        pre1.set(h.rdi(), new KSet(64).insert(AbsVal.of(dst, 0L)), true);
        pre1.set(h.rsi(), new KSet(64).insert(AbsVal.of(4L)), true);
        pre1.set(h.rdx(), new KSet(64).insert(AbsVal.of(src, 0L)), true);

        StrcpySFunction strcpyS = new StrcpySFunction();
        ModelTransferResult res1 = strcpyS.evaluate(
                callTo(strcpySFn, 0x401020), pre1, new AbsEnv(), h.context(), strcpySFn, h.runCtx());
        Assert.assertEquals("hi", StringUtils.getString(AbsVal.of(dst, 0L), res1.outEnv()));
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(0L)), res1.outEnv().get(
                ALoc.getALoc(Reg.getInstance(), h.rax().getBegin(), 4)));

        // strcpy_s constraint violation: destsz = 2 too small for "hi\0" (needs 3) -> clears dst[0]=0, non-zero err
        AbsEnv preOverflow = new AbsEnv(pre1);
        preOverflow.set(ALoc.getALoc(dst, 0L, 4), new KSet(32).insert(AbsVal.of(0x44434241L)), true);
        preOverflow.set(h.rsi(), new KSet(64).insert(AbsVal.of(2L)), true);
        ModelTransferResult resOv = strcpyS.evaluate(
                callTo(strcpySFn, 0x401030), preOverflow, new AbsEnv(), h.context(), strcpySFn, h.runCtx());
        Assert.assertEquals(0x00L, readByte(resOv.outEnv(), dst, 0L));
        KSet errRet = resOv.outEnv().get(ALoc.getALoc(Reg.getInstance(), h.rax().getBegin(), 4));
        Assert.assertFalse(errRet.isBot());
        Assert.assertFalse(new KSet(32).insert(AbsVal.of(0L)).equals(errRet));

        // memcpy_s success with embedded NUL
        AbsEnv preM1 = new AbsEnv();
        preM1.set(ALoc.getALoc(src, 0L, 4), new KSet(32).insert(AbsVal.of(0x43004241L)), true);
        preM1.set(h.rdi(), new KSet(64).insert(AbsVal.of(dst, 0L)), true);
        preM1.set(h.rsi(), new KSet(64).insert(AbsVal.of(4L)), true);
        preM1.set(h.rdx(), new KSet(64).insert(AbsVal.of(src, 0L)), true);
        preM1.set(h.rcx(), new KSet(64).insert(AbsVal.of(4L)), true);

        MemcpySFunction memcpyS = new MemcpySFunction();
        ModelTransferResult mRes1 = memcpyS.evaluate(
                callTo(memcpySFn, 0x401040), preM1, new AbsEnv(), h.context(), memcpySFn, h.runCtx());
        Assert.assertEquals(0x41L, readByte(mRes1.outEnv(), dst, 0L));
        Assert.assertEquals(0x42L, readByte(mRes1.outEnv(), dst, 1L));
        Assert.assertEquals(0x00L, readByte(mRes1.outEnv(), dst, 2L));
        Assert.assertEquals(0x43L, readByte(mRes1.outEnv(), dst, 3L));
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(0L)), mRes1.outEnv().get(
                ALoc.getALoc(Reg.getInstance(), h.rax().getBegin(), 4)));

        // memcpy_s violation: count (8) > destsz (4) -> zeros dst, returns non-zero
        AbsEnv preMOv = new AbsEnv(preM1);
        preMOv.set(ALoc.getALoc(dst, 0L, 4), new KSet(32).insert(AbsVal.of(0x44434241L)), true);
        preMOv.set(h.rcx(), new KSet(64).insert(AbsVal.of(8L)), true);
        ModelTransferResult mOv = memcpyS.evaluate(
                callTo(memcpySFn, 0x401050), preMOv, new AbsEnv(), h.context(), memcpySFn, h.runCtx());
        Assert.assertEquals(0x00L, readByte(mOv.outEnv(), dst, 0L));
        KSet mErr = mOv.outEnv().get(ALoc.getALoc(Reg.getInstance(), h.rax().getBegin(), 4));
        Assert.assertFalse(new KSet(32).insert(AbsVal.of(0L)).equals(mErr));
    }

    @Test
    public void testAppendixACStringAndAtoiFixes() throws Exception {
        Harness h = createSysV64Harness("appendix_a_string");
        Heap buf = Heap.getHeap(Utils.getDefaultAddress(0x401000), h.context());

        // StrncpyFunction: size == 0 must be a no-op (not StringUtils.MAX_LEN), and TOP size sets retALoc
        ExternalLocation extStrncpy = h.builder().createExternalFunction("0x402050", "libc.so.6", "strncpy");
        Function strncpyFn = extStrncpy.getFunction();
        StrncpyFunction strncpy = new StrncpyFunction();

        AbsEnv preZero = new AbsEnv();
        preZero.set(ALoc.getALoc(buf, 0L, 4), new KSet(32).insert(AbsVal.of(0x44434241L)), true);
        preZero.set(ALoc.getALoc(buf, 16L, 4), new KSet(32).insert(AbsVal.of(0x005a5958L)), true);
        preZero.set(h.rdi(), new KSet(64).insert(AbsVal.of(buf, 0L)), true);
        preZero.set(h.rsi(), new KSet(64).insert(AbsVal.of(buf, 16L)), true);
        preZero.set(h.rdx(), new KSet(64).insert(AbsVal.of(0L)), true);

        ModelTransferResult zeroRes = strncpy.evaluate(
                callTo(strncpyFn, 0x401020), preZero, new AbsEnv(), h.context(), strncpyFn, h.runCtx());
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(0x44434241L)),
                zeroRes.outEnv().get(ALoc.getALoc(buf, 0L, 4)));
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(buf, 0L)), zeroRes.outEnv().get(h.rax()));

        AbsEnv preTopN = new AbsEnv(preZero);
        preTopN.set(h.rdx(), KSet.getTop(), true);
        ModelTransferResult topNRes = strncpy.evaluate(
                callTo(strncpyFn, 0x401028), preTopN, new AbsEnv(), h.context(), strncpyFn, h.runCtx());
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(buf, 0L)), topNRes.outEnv().get(h.rax()));

        // StrlenFunction: non-normal strPtr sets retALoc to TOP with provenance; wcslen not mapped
        FunctionModelManager.initAll();
        Assert.assertNull("wcslen must not be mis-modeled by StrlenFunction",
                FunctionModelManager.getExternalFunction("wcslen"));
        ExternalLocation extStrlen = h.builder().createExternalFunction("0x402060", "libc.so.6", "strlen");
        Function strlenFn = extStrlen.getFunction();
        StrlenFunction strlen = new StrlenFunction();
        ProvenanceSet strProv = TaintMap.getProvenance(Utils.getDefaultAddress(0x401030), h.context(), strlenFn);
        AbsEnv preLenTop = new AbsEnv();
        preLenTop.set(h.rdi(), KSet.getTop(strProv), true);
        ModelTransferResult lenTopRes = strlen.evaluate(
                callTo(strlenFn, 0x401030), preLenTop, new AbsEnv(), h.context(), strlenFn, h.runCtx());
        KSet lenRet = lenTopRes.outEnv().get(h.rax());
        Assert.assertTrue("Non-normal strlen argument must set return register to TOP", lenRet.isTop());
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT,
                lenRet.getProvenance().contains(strProv.knownOriginIds().iterator().next()));

        // StrchrFunction: returns POINTER preserving Heap region; inserts Global@0 when not found
        ExternalLocation extStrchr = h.builder().createExternalFunction("0x402070", "libc.so.6", "strchr");
        Function strchrFn = extStrchr.getFunction();
        StrchrFunction strchr = new StrchrFunction();
        AbsEnv preChr = new AbsEnv();
        preChr.set(ALoc.getALoc(buf, 0L, 4), new KSet(32).insert(AbsVal.of(0x00636261L)), true); // "abc\0"
        ALoc esi = ALoc.getALoc(Reg.getInstance(), h.rsi().getBegin(), 4);
        preChr.set(h.rdi(), new KSet(64).insert(AbsVal.of(buf, 0L)), true);
        preChr.set(esi, new KSet(32).insert(AbsVal.of('b')), true);
        ModelTransferResult chrFound = strchr.evaluate(
                callTo(strchrFn, 0x401040), preChr, new AbsEnv(), h.context(), strchrFn, h.runCtx());
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(buf, 1L)), chrFound.outEnv().get(h.rax()));

        preChr.set(esi, new KSet(32).insert(AbsVal.of('z')), true);
        ModelTransferResult chrMissing = strchr.evaluate(
                callTo(strchrFn, 0x401048), preChr, new AbsEnv(), h.context(), strchrFn, h.runCtx());
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(Global.getInstance(), 0L)),
                chrMissing.outEnv().get(h.rax()));

        // FunctionModelManager: strncat has 3 params (dest, src, size_t n), strcat has 2 params
        ExternalFunctionBase strncatModel = FunctionModelManager.getExternalFunction("strncat");
        ExternalFunctionBase strcatModel = FunctionModelManager.getExternalFunction("strcat");
        Assert.assertNotNull(strncatModel);
        Assert.assertNotNull(strcatModel);
        Assert.assertEquals(3, strncatModel.getDefaultParameters().size());
        Assert.assertEquals(2, strcatModel.getDefaultParameters().size());

        // AtoiFunction: propagates provenance from non-TOP multi-byte string bytes
        ExternalLocation extAtoi = h.builder().createExternalFunction("0x402080", "libc.so.6", "atoi");
        Function atoiFn = extAtoi.getFunction();
        AtoiFunction atoi = new AtoiFunction();
        ProvenanceSet numProv = TaintMap.getProvenance(Utils.getDefaultAddress(0x401050), h.context(), atoiFn);
        AbsEnv preAtoi = new AbsEnv();
        preAtoi.set(ALoc.getALoc(buf, 0L, 4),
                new KSet(32).insert(AbsVal.of(0x003234L)).withProvenance(numProv), true);
        preAtoi.set(h.rdi(), new KSet(64).insert(AbsVal.of(buf, 0L)), true);
        ModelTransferResult atoiRes = atoi.evaluate(
                callTo(atoiFn, 0x401050), preAtoi, new AbsEnv(), h.context(), atoiFn, h.runCtx());
        KSet atoiRet = atoiRes.outEnv().get(ALoc.getALoc(Reg.getInstance(), h.rax().getBegin(), 4));
        Assert.assertTrue(atoiRet.isTop());
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT,
                atoiRet.getProvenance().contains(numProv.knownOriginIds().iterator().next()));

        Assert.assertFalse(h.program().isChanged());
    }
}
