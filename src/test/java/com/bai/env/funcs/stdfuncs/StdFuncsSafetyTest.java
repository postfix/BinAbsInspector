package com.bai.env.funcs.stdfuncs;

import com.bai.Utils;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.region.Heap;
import com.bai.util.ARMProgramTestBase;
import com.bai.util.GlobalState;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import java.util.List;
import java.util.Set;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Safety & regression tests for {@code stdfuncs} Appendix A / §6.2 fixes.
 */
public class StdFuncsSafetyTest extends ARMProgramTestBase {

    @Test
    public void testVectorSubscriptOnEmptyVectorWidensToTopWithoutValueBot() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockCtx = Mockito.mock(Context.class);
        Function fn = Utils.getMockFunction("operator[]",
                new DataType[]{PointerDataType.dataType, IntegerDataType.dataType},
                PointerDataType.dataType);
        Mockito.when(fn.getParameterCount()).thenReturn(2);
        ALoc thisALoc = ALoc.getALoc(fn.getParameter(0).getFirstStorageVarnode());
        ALoc idxALoc = ALoc.getALoc(fn.getParameter(1).getFirstStorageVarnode());
        ALoc retALoc = ALoc.getALoc(fn.getReturn().getFirstStorageVarnode());

        Heap vecHeap = Heap.getHeap(GlobalState.flatAPI.toAddr(0x2000), mockCtx, true);
        AbsEnv inOutEnv = new AbsEnv();
        inOutEnv.set(thisALoc, new KSet(32).insert(AbsVal.of(vecHeap, 0L)), true);
        inOutEnv.set(idxALoc, new KSet(32).insert(AbsVal.of(0L)), true);

        VectorModel vectorModel = new VectorModel();
        vectorModel.resetPool();
        vectorModel.invoke(pcode, inOutEnv, new AbsEnv(), mockCtx, fn);

        KSet ret = inOutEnv.get(retALoc);
        Assert.assertFalse("VectorModel.subscript must never store VALUE_BOT", ret.isBot());
        Assert.assertTrue("Empty vector subscript must widen to TOP", ret.isTop());
    }

    @Test
    public void testListBackOnEmptyListWidensToTopWithoutNull() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockCtx = Mockito.mock(Context.class);
        Function fn = Utils.getMockFunction("back",
                new DataType[]{PointerDataType.dataType},
                PointerDataType.dataType);
        Mockito.when(fn.getParameterCount()).thenReturn(1);
        ALoc thisALoc = ALoc.getALoc(fn.getParameter(0).getFirstStorageVarnode());
        ALoc retALoc = ALoc.getALoc(fn.getReturn().getFirstStorageVarnode());

        Heap listHeap = Heap.getHeap(GlobalState.flatAPI.toAddr(0x2100), mockCtx, true);
        AbsEnv inOutEnv = new AbsEnv();
        inOutEnv.set(thisALoc, new KSet(32).insert(AbsVal.of(listHeap, 0L)), true);

        ListModel listModel = new ListModel();
        listModel.resetPool();
        listModel.invoke(pcode, inOutEnv, new AbsEnv(), mockCtx, fn);

        KSet ret = inOutEnv.get(retALoc);
        Assert.assertNotNull(ret);
        Assert.assertFalse(ret.isBot());
        Assert.assertTrue("Empty list back() must widen to TOP", ret.isTop());
    }

    @Test
    public void testDefineDefaultSignatureRollsBackTransactionInFinallyOnFailure() {
        Program savedProgram = GlobalState.currentProgram;
        try {
            Program mockProgram = Mockito.mock(Program.class);
            Mockito.when(mockProgram.startTransaction(Mockito.anyString())).thenReturn(77);
            GlobalState.currentProgram = mockProgram;

            Function mockCallee = Mockito.mock(Function.class);
            Mockito.when(mockCallee.getName()).thenReturn("test_method");
            Mockito.when(mockCallee.getParameterCount()).thenReturn(0);
            Mockito.when(mockCallee.getEntryPoint()).thenThrow(new IllegalStateException("boom"));

            CppStdModelBase<List<KSet>> testModel = new CppStdModelBase<>(Set.of("test")) {
                {
                    addDefaultSignature("test_method",
                            List.of(new ParameterDefinitionImpl("this", PointerDataType.dataType, "this")),
                            PointerDataType.dataType);
                }

                @Override
                protected List<KSet> getNewContainer() {
                    return List.of();
                }

                @Override
                protected List<KSet> getNewContainer(List<KSet> other) {
                    return other;
                }

                @Override
                public void invoke(
                        PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
                    // Not used in this test.
                }
            };

            testModel.defineDefaultSignature(mockCallee);
            Mockito.verify(mockProgram).endTransaction(77, false);
        } finally {
            GlobalState.currentProgram = savedProgram;
        }
    }
}
