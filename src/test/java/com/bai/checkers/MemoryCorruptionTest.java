package com.bai.checkers;

import static org.mockito.Mockito.when;

import com.bai.Utils;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.util.ARMProgramTestBase;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.mockito.Mockito;

public class MemoryCorruptionTest extends ARMProgramTestBase {

    @BeforeClass
    public static void initModels() {
        FunctionModelManager.initAll();
    }

    private Function mockExternalFunction(String name, int paramCount) {
        DataType[] argTypes = new DataType[paramCount];
        for (int i = 0; i < paramCount; i++) {
            argTypes[i] = PointerDataType.dataType;
        }
        Function mockFunc = Utils.getMockFunction(name, argTypes, PointerDataType.dataType);
        when(mockFunc.getName(false)).thenReturn(name);
        when(mockFunc.getParameterCount()).thenReturn(paramCount);
        return mockFunc;
    }

    @Test
    public void testCheckExternalCallParametersDoubleFreeReturnsFalse() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockFree = mockExternalFunction("free", 1);

        Heap freedHeap = Heap.getHeap(Utils.getDefaultAddress(0x1020), mockContext, 0, false);
        ALoc arg0 = ALoc.getALoc(mockFree.getParameter(0).getFirstStorageVarnode());
        AbsEnv inOutEnv = new AbsEnv();
        inOutEnv.set(arg0, new KSet(32).insert(new AbsVal(freedHeap, freedHeap.getBase())), true);

        Assert.assertFalse(MemoryCorruption.checkExternalCallParameters(
                pcode, inOutEnv, new AbsEnv(), mockContext, mockFree));
    }

    @Test
    public void testCheckExternalCallParametersNullPointerReturnsFalse() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockStrcpy = mockExternalFunction("strcpy", 2);

        ALoc arg0 = ALoc.getALoc(mockStrcpy.getParameter(0).getFirstStorageVarnode());
        ALoc arg1 = ALoc.getALoc(mockStrcpy.getParameter(1).getFirstStorageVarnode());
        Heap validHeap = Heap.getHeap(Utils.getDefaultAddress(0x1030), mockContext, 16, true);

        AbsEnv inOutEnv = new AbsEnv();
        inOutEnv.set(arg0, new KSet(32).insert(new AbsVal(Global.getInstance(), 0L)), true);
        inOutEnv.set(arg1, new KSet(32).insert(new AbsVal(validHeap, validHeap.getBase())), true);

        Assert.assertFalse(MemoryCorruption.checkExternalCallParameters(
                pcode, inOutEnv, new AbsEnv(), mockContext, mockStrcpy));
    }

    @Test
    public void testCheckExternalCallParametersUseAfterFreeReturnsFalse() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockStrcpy = mockExternalFunction("strcpy", 2);

        ALoc arg0 = ALoc.getALoc(mockStrcpy.getParameter(0).getFirstStorageVarnode());
        ALoc arg1 = ALoc.getALoc(mockStrcpy.getParameter(1).getFirstStorageVarnode());
        Heap freedHeap = Heap.getHeap(Utils.getDefaultAddress(0x1040), mockContext, 0, false);
        Heap validHeap = Heap.getHeap(Utils.getDefaultAddress(0x1050), mockContext, 16, true);

        AbsEnv inOutEnv = new AbsEnv();
        inOutEnv.set(arg0, new KSet(32).insert(new AbsVal(freedHeap, freedHeap.getBase())), true);
        inOutEnv.set(arg1, new KSet(32).insert(new AbsVal(validHeap, validHeap.getBase())), true);

        Assert.assertFalse(MemoryCorruption.checkExternalCallParameters(
                pcode, inOutEnv, new AbsEnv(), mockContext, mockStrcpy));
    }

    @Test
    public void testCheckExternalCallParametersOutOfBoundsReturnsFalse() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockStrcpy = mockExternalFunction("strcpy", 2);

        ALoc arg0 = ALoc.getALoc(mockStrcpy.getParameter(0).getFirstStorageVarnode());
        ALoc arg1 = ALoc.getALoc(mockStrcpy.getParameter(1).getFirstStorageVarnode());
        Heap smallHeap = Heap.getHeap(Utils.getDefaultAddress(0x1060), mockContext, 8, true);
        Heap validHeap = Heap.getHeap(Utils.getDefaultAddress(0x1070), mockContext, 16, true);

        AbsEnv inOutEnv = new AbsEnv();
        inOutEnv.set(arg0, new KSet(32).insert(new AbsVal(smallHeap, smallHeap.getBase() + 16L)), true);
        inOutEnv.set(arg1, new KSet(32).insert(new AbsVal(validHeap, validHeap.getBase())), true);

        Assert.assertFalse(MemoryCorruption.checkExternalCallParameters(
                pcode, inOutEnv, new AbsEnv(), mockContext, mockStrcpy));
    }

    @Test
    public void testCheckExternalCallParametersPassesWhenValid() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockStrcpy = mockExternalFunction("strcpy", 2);

        ALoc arg0 = ALoc.getALoc(mockStrcpy.getParameter(0).getFirstStorageVarnode());
        ALoc arg1 = ALoc.getALoc(mockStrcpy.getParameter(1).getFirstStorageVarnode());
        Heap heap0 = Heap.getHeap(Utils.getDefaultAddress(0x1080), mockContext, 16, true);
        Heap heap1 = Heap.getHeap(Utils.getDefaultAddress(0x1090), mockContext, 16, true);

        AbsEnv inOutEnv = new AbsEnv();
        inOutEnv.set(arg0, new KSet(32).insert(new AbsVal(heap0, heap0.getBase())), true);
        inOutEnv.set(arg1, new KSet(32).insert(new AbsVal(heap1, heap1.getBase())), true);

        Assert.assertTrue(MemoryCorruption.checkExternalCallParameters(
                pcode, inOutEnv, new AbsEnv(), mockContext, mockStrcpy));
    }
}
