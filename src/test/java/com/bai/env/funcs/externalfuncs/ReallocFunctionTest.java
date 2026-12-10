package com.bai.env.funcs.externalfuncs;

import com.bai.Utils;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.KSet;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.ARMProgramTestBase;
import com.bai.util.Architecture;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.RunSession;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.task.TaskMonitor;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

public class ReallocFunctionTest extends ARMProgramTestBase {

    @Test
    public void testInvoke() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockRealloc = Utils.getMockFunction("realloc",
                new DataType[]{PointerDataType.dataType, IntegerDataType.dataType}, PointerDataType.dataType);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        Heap heap1 = Heap.getHeap(Utils.getDefaultAddress(0x1010), mockContext, true);
        Heap heap2 = Heap.getHeap(Utils.getDefaultAddress(0x1020), mockContext, true);
        inOutEnv.setHeapStateMap(inOutEnv.getHeapStateMap().allocate(heap1, 64L).allocate(heap2, 64L));

        ALoc arg0ALoc = ALoc.getALoc(mockRealloc.getParameter(0).getFirstStorageVarnode());
        KSet argKSet = new KSet(32)
                .insert(AbsVal.of(heap1, 0L))
                .insert(AbsVal.of(heap2, 0L));
        inOutEnv.set(arg0ALoc, argKSet, true);

        ALoc r1ALoc = ALoc.getALoc(mockRealloc.getParameter(1).getFirstStorageVarnode());
        KSet sizeKSet = new KSet(32).insert(new AbsVal(0x400));
        inOutEnv.set(r1ALoc, sizeKSet, true);

        ExternalFunctionBase reallocFunc = new ReallocFunction();
        reallocFunc.invoke(pcode, inOutEnv, tmpEnv, mockContext, mockRealloc);

        Assert.assertTrue(inOutEnv.get(arg0ALoc).isSingleton());
        KSet ptrKSet = inOutEnv.get(arg0ALoc);
        for (AbsVal ptr : ptrKSet) {
            Heap heap = (Heap) ptr.getRegion();
            Assert.assertEquals(0x400L, heap.getSize());
            Assert.assertEquals(LifetimeState.ALLOCATED, inOutEnv.getHeapStateMap().get(heap).state());
        }
        Assert.assertEquals(LifetimeState.MAY_BE_FREED, inOutEnv.getHeapStateMap().get(heap1).state());
        Assert.assertEquals(LifetimeState.MAY_BE_FREED, inOutEnv.getHeapStateMap().get(heap2).state());
    }

    @Test
    public void testReallocNonNormalPtrStillSetsReturnALocAndStrictReturnsZeroFailure() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockRealloc = Utils.getMockFunction("realloc",
                new DataType[]{PointerDataType.dataType, IntegerDataType.dataType}, PointerDataType.dataType);
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig cfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new AnalysisConfig.EntryPoint("ram", "0x1000"),
                StatusEnums.EntryMode.GENERIC,
                List.of(),
                List.of(),
                new ProfileManifest.AnalysisSettings(50, 3, 1024, 100000, false),
                manifest.defaults().limits());
        RunSession strictSession = RunSession.create(manifest, cfg, true, TaskMonitor.DUMMY);
        ReadOnlyRunContext strictCtx = new ReadOnlyRunContext(
                program, new FlatProgramAPI(program), new Architecture(program),
                GhidraAbiAdapter.createLegacy(program), null, strictSession, 50, 3, false, false);

        ALoc arg0ALoc = ALoc.getALoc(mockRealloc.getParameter(0).getFirstStorageVarnode());
        ALoc arg1ALoc = ALoc.getALoc(mockRealloc.getParameter(1).getFirstStorageVarnode());

        AbsEnv preEnv = new AbsEnv();
        preEnv.set(arg0ALoc, KSet.getTop(), true);
        preEnv.set(arg1ALoc, new KSet(32).insert(AbsVal.of(0x80L)), true);

        ReallocFunction model = new ReallocFunction();
        ModelTransferResult res = model.evaluate(pcode, preEnv, new AbsEnv(), mockContext, mockRealloc, strictCtx);
        KSet ret = res.outEnv().get(arg0ALoc);
        Assert.assertTrue("realloc(TOP, 0x80) must update retALoc rather than leaving TOP/early-returning",
                ret.isNormal());
        Assert.assertTrue(ret.getInnerSet().contains(AbsVal.of(Global.getInstance(), 0L)));
    }
}
