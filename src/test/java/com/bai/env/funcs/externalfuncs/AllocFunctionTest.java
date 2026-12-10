package com.bai.env.funcs.externalfuncs;

import com.bai.Utils;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.KSet;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Reg;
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
import java.util.Iterator;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

public class AllocFunctionTest extends ARMProgramTestBase {

    @Test
    public void testInvokeMalloc() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockMalloc = Utils.getMockFunction("malloc", new DataType[]{IntegerDataType.dataType},
                PointerDataType.dataType);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        ALoc r0ALoc = ALoc.getALoc(mockMalloc.getParameter(0).getFirstStorageVarnode());
        KSet argKSet = new KSet(32)
                .insert(new AbsVal(0x10))
                .insert(new AbsVal(0x20))
                .insert(new AbsVal(0x1000));

        inOutEnv.set(r0ALoc, argKSet, true);
        ExternalFunctionBase allocFunc = new MallocFunction();
        allocFunc.invoke(pcode, inOutEnv, tmpEnv, mockContext, mockMalloc);

        Assert.assertTrue(inOutEnv.get(r0ALoc).isSingleton());
        Iterator<AbsVal> iterator = inOutEnv.get(r0ALoc).getInnerSet().iterator();
        AbsVal absVal = iterator.next();
        Assert.assertTrue(absVal.getRegion().isHeap());
        Heap heap = (Heap) absVal.getRegion();
        Assert.assertEquals(0x1000L, heap.getSize());
        HeapDescriptor desc = inOutEnv.getHeapStateMap().get(heap);
        Assert.assertNotNull(desc);
        Assert.assertEquals(LifetimeState.ALLOCATED, desc.state());
        Assert.assertEquals(0x1000L, desc.knownSize());
    }

    @Test
    public void testInvokeCalloc() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();

        Context mockContext = Mockito.mock(Context.class);
        Function mockCalloc = Utils.getMockFunction("calloc",
                new DataType[]{IntegerDataType.dataType, IntegerDataType.dataType}, PointerDataType.dataType);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        ALoc arg0ALoc = ALoc.getALoc(mockCalloc.getParameter(0).getFirstStorageVarnode());
        ALoc arg1ALoc = ALoc.getALoc(mockCalloc.getParameter(1).getFirstStorageVarnode());
        KSet nKset = new KSet(32).insert(new AbsVal(4));
        KSet sizeKSet = new KSet(32)
                .insert(new AbsVal(0x10))
                .insert(new AbsVal(0x20))
                .insert(new AbsVal(0x1000));

        inOutEnv.set(arg0ALoc, nKset, true);
        inOutEnv.set(arg1ALoc, sizeKSet, true);
        ExternalFunctionBase allocFunc = new CallocFunction();
        allocFunc.invoke(pcode, inOutEnv, tmpEnv, mockContext, mockCalloc);

        Assert.assertTrue(inOutEnv.get(arg0ALoc).isSingleton());
        Iterator<AbsVal> iterator = inOutEnv.get(arg0ALoc).getInnerSet().iterator();
        AbsVal absVal = iterator.next();
        Assert.assertTrue(absVal.getRegion().isHeap());
        Heap heap = (Heap) absVal.getRegion();
        Assert.assertEquals(0x4000L, heap.getSize());
        HeapDescriptor desc = inOutEnv.getHeapStateMap().get(heap);
        Assert.assertNotNull(desc);
        Assert.assertEquals(LifetimeState.ALLOCATED, desc.state());
        Assert.assertEquals(0x4000L, desc.knownSize());
    }

    @Test
    public void testStrictModeReturnsHeapPtrAndZeroAndMallocUsableSizeReadsHeapStateMap() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockMalloc = Utils.getMockFunction("malloc", new DataType[]{IntegerDataType.dataType},
                PointerDataType.dataType);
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

        ALoc r0ALoc = ALoc.getALoc(mockMalloc.getParameter(0).getFirstStorageVarnode());
        AbsEnv preEnv = new AbsEnv();
        preEnv.set(r0ALoc, new KSet(32).insert(AbsVal.of(0x40L)), true);

        MallocFunction mallocModel = new MallocFunction();
        ModelTransferResult result = mallocModel.evaluate(pcode, preEnv, new AbsEnv(), mockContext, mockMalloc, strictCtx);
        KSet ret = result.outEnv().get(r0ALoc);
        Assert.assertEquals(2, ret.getInnerSet().size());
        Assert.assertTrue("Strict malloc must return Global@0 for allocation failure",
                ret.getInnerSet().contains(AbsVal.of(Global.getInstance(), 0L)));

        // Non-normal ptr to malloc_usable_size must set retALoc to TOP rather than returning early
        Function mockUsable = Utils.getMockFunction("malloc_usable_size",
                new DataType[]{PointerDataType.dataType}, IntegerDataType.dataType);
        AbsEnv usableEnv = new AbsEnv();
        usableEnv.set(r0ALoc, KSet.getTop(), true);
        ModelTransferResult usableRes = new MallocUsableSizeFunction().evaluate(
                pcode, usableEnv, new AbsEnv(), mockContext, mockUsable, strictCtx);
        Assert.assertTrue(usableRes.outEnv().get(ALoc.getALoc(Reg.getInstance(), 0L, 4)).isTop());
    }
}
