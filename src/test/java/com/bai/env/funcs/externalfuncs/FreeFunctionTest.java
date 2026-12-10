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
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.task.TaskMonitor;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

public class FreeFunctionTest extends ARMProgramTestBase {

    @Test
    public void testInvokeLegacyMultiTarget() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockFree = Utils.getMockFunction("free", new DataType[]{PointerDataType.dataType},
                PointerDataType.dataType);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        Heap h1 = Heap.getHeap(Utils.getDefaultAddress(0x1010), mockContext, true);
        Heap h2 = Heap.getHeap(Utils.getDefaultAddress(0x1020), mockContext, 0, false);
        ALoc h1Data = ALoc.getALoc(h1, 0L, 4);
        inOutEnv.set(h1Data, new KSet(32).insert(AbsVal.of(0x1234L)), true);
        inOutEnv.setHeapStateMap(inOutEnv.getHeapStateMap().allocate(h1, 16L).markFreed(h2, Utils.getDefaultAddress(0x900)));

        ALoc arg0ALoc = ALoc.getALoc(mockFree.getParameter(0).getFirstStorageVarnode());
        KSet argKSet = new KSet(32)
                .insert(AbsVal.of(h1, 0L))
                .insert(AbsVal.of(h2, 0L));

        inOutEnv.set(arg0ALoc, argKSet, true);
        ExternalFunctionBase freeFunc = new FreeFunction();
        freeFunc.invoke(pcode, inOutEnv, tmpEnv, mockContext, mockFree);
        KSet ptrKSet = inOutEnv.get(arg0ALoc);
        for (AbsVal ptr : ptrKSet) {
            Heap heap = (Heap) ptr.getRegion();
            Assert.assertFalse(heap.isValid());
        }
        Assert.assertEquals(LifetimeState.MAY_BE_FREED, inOutEnv.getHeapStateMap().get(h1).state());
    }

    @Test
    public void testStrictFreeSingleTargetWithNullAndFreeNullNoOpAndNoValueBot() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockFree = Utils.getMockFunction("free", new DataType[]{PointerDataType.dataType},
                VoidDataType.dataType);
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

        ALoc arg0ALoc = ALoc.getALoc(mockFree.getParameter(0).getFirstStorageVarnode());
        Heap h1 = Heap.getHeap(Utils.getDefaultAddress(0x1010), mockContext);
        ALoc h1Data = ALoc.getALoc(h1, 0L, 4);

        // 1. {HeapPtr, 0} transitions single Heap target to FREED and strips heap ALocs without VALUE_BOT
        AbsEnv preSingleWithNull = new AbsEnv();
        preSingleWithNull.setHeapStateMap(preSingleWithNull.getHeapStateMap().allocate(h1, 32L));
        preSingleWithNull.set(h1Data, new KSet(32).insert(AbsVal.of(0x41414141L)), true);
        preSingleWithNull.set(arg0ALoc,
                new KSet(32).insert(AbsVal.of(h1, 0L)).insert(AbsVal.of(Global.getInstance(), 0L)), true);

        FreeFunction freeModel = new FreeFunction();
        ModelTransferResult singleRes = freeModel.evaluate(
                pcode, preSingleWithNull, new AbsEnv(), mockContext, mockFree, strictCtx);
        Assert.assertEquals(LifetimeState.FREED, singleRes.outEnv().getHeapStateMap().get(h1).state());
        Assert.assertTrue("Stripped heap ALoc must become UNINITIALIZED, never VALUE_BOT",
                singleRes.outEnv().get(h1Data).isUninitialized());
        Assert.assertFalse(singleRes.outEnv().get(h1Data).isBot());

        // 2. free(NULL) is a pure no-op
        AbsEnv preNullOnly = new AbsEnv();
        preNullOnly.setHeapStateMap(preNullOnly.getHeapStateMap().allocate(h1, 32L));
        preNullOnly.set(arg0ALoc, new KSet(32).insert(AbsVal.of(Global.getInstance(), 0L)), true);
        ModelTransferResult nullRes = freeModel.evaluate(
                pcode, preNullOnly, new AbsEnv(), mockContext, mockFree, strictCtx);
        Assert.assertEquals(LifetimeState.ALLOCATED, nullRes.outEnv().getHeapStateMap().get(h1).state());
    }
}
