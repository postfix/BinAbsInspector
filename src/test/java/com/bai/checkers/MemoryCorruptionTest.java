package com.bai.checkers;

import static org.mockito.Mockito.when;

import com.bai.Utils;
import com.bai.contract.Identities;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.AccessExtent;
import com.bai.env.AccessExtent.LocalAccessKind;
import com.bai.env.Context;
import com.bai.env.HeapStateMap;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.TaintMap.OriginKind;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FinalizedOpFact.FactKind;
import com.bai.util.ARMProgramTestBase;
import com.bai.util.CWEReport;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import java.util.List;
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

    @Test
    public void testCheckExternalCallParametersConsultsHeapStateMap() {
        PcodeOp pcode = Utils.getMockCallPcodeOp();
        Context mockContext = Mockito.mock(Context.class);
        Function mockFree = mockExternalFunction("free", 1);

        // Heap object itself has valid=true, but HeapStateMap marks it FREED
        Heap heap = Heap.getHeap(Utils.getDefaultAddress(0x10a0), mockContext, true);
        ALoc arg0 = ALoc.getALoc(mockFree.getParameter(0).getFirstStorageVarnode());
        AbsEnv inOutEnv = new AbsEnv();
        inOutEnv.set(arg0, new KSet(32).insert(new AbsVal(heap, heap.getBase())), true);
        inOutEnv.setHeapStateMap(HeapStateMap.EMPTY.allocate(heap, 16)
                .markFreed(heap, Utils.getDefaultAddress(0x10b0)));

        Logging.resetReports();
        Assert.assertFalse(MemoryCorruption.checkExternalCallParameters(
                pcode, inOutEnv, new AbsEnv(), mockContext, mockFree));
        Assert.assertEquals(1, Logging.getCWEReports().size());
    }

    @Test
    public void testHeapStateMapFreedWithNullSubsetEmitsDefiniteCwe415And416AndMayBeNull() {
        Context mockContext = Mockito.mock(Context.class);
        Address allocSite = Utils.getDefaultAddress(0x1100);
        Address freeSite = Utils.getDefaultAddress(0x1110);
        Address useSite = Utils.getDefaultAddress(0x1120);
        Function mockFree = mockExternalFunction("free", 1);

        Heap heap = Heap.getHeap(allocSite, mockContext, true);
        AbsEnv env = new AbsEnv();
        env.setHeapStateMap(HeapStateMap.EMPTY.allocate(heap, 16).markFreed(heap, freeSite));

        KSet freedOrNull = new KSet(32)
                .insert(new AbsVal(heap, heap.getBase()))
                .insert(new AbsVal(Global.getInstance(), 0L));

        // free({HeapPtr(FREED), 0}): definite CWE-415 OBSERVATION, never CWE-476 on free
        List<MemoryCorruption.MemoryFinding> freeFindings = MemoryCorruption.evaluatePointerAccess(
                freedOrNull, 4, env, useSite, mockContext, mockFree, MemoryCorruption.TYPE_ARGS, 0, null);
        Assert.assertEquals(1, freeFindings.size());
        Assert.assertEquals(MemoryCorruption.CWE415, freeFindings.get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, freeFindings.get(0).evidenceKind());

        // free(NULL): safe C no-op
        KSet pureNull = new KSet(32).insert(new AbsVal(Global.getInstance(), 0L));
        List<MemoryCorruption.MemoryFinding> freeNullFindings = MemoryCorruption.evaluatePointerAccess(
                pureNull, 4, env, useSite, mockContext, mockFree, MemoryCorruption.TYPE_ARGS, 0, null);
        Assert.assertTrue(freeNullFindings.isEmpty());

        // Dereference {HeapPtr(FREED), 0}: definite CWE-416 OBSERVATION + MAY_BE_NULL CWE-476 INDETERMINATE
        List<MemoryCorruption.MemoryFinding> loadFindings = MemoryCorruption.evaluatePointerAccess(
                freedOrNull, 4, env, useSite, mockContext, null, MemoryCorruption.TYPE_READ, 0, null);
        Assert.assertEquals(2, loadFindings.size());
        Assert.assertTrue(loadFindings.stream().anyMatch(
                f -> MemoryCorruption.CWE416.equals(f.cwe()) && f.evidenceKind() == EvidenceKind.OBSERVATION));
        Assert.assertTrue(loadFindings.stream().anyMatch(
                f -> MemoryCorruption.CWE476.equals(f.cwe())
                        && f.evidenceKind() == EvidenceKind.INDETERMINATE
                        && f.details().contains("MAY_BE_NULL")));

        // Singleton NULL dereference: definite CWE-476 OBSERVATION
        List<MemoryCorruption.MemoryFinding> nullDeref = MemoryCorruption.evaluatePointerAccess(
                pureNull, 4, env, useSite, mockContext, null, MemoryCorruption.TYPE_READ, 0, null);
        Assert.assertEquals(1, nullDeref.size());
        Assert.assertEquals(MemoryCorruption.CWE476, nullDeref.get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, nullDeref.get(0).evidenceKind());
    }

    @Test
    public void testHeapStateMapMayBeFreedEmitsIndeterminate() {
        Context mockContext = Mockito.mock(Context.class);
        Address allocSite = Utils.getDefaultAddress(0x1140);
        Address freeSite = Utils.getDefaultAddress(0x1150);
        Address useSite = Utils.getDefaultAddress(0x1160);
        Function mockFree = mockExternalFunction("free", 1);

        Heap heap = Heap.getHeap(allocSite, mockContext, true);
        HeapStateMap allocState = HeapStateMap.EMPTY.allocate(heap, 16);
        HeapStateMap freedState = allocState.markFreed(heap, freeSite);
        HeapStateMap mayBeFreedState = allocState.join(freedState);
        Assert.assertEquals(LifetimeState.MAY_BE_FREED, mayBeFreedState.get(heap).state());

        AbsEnv env = new AbsEnv();
        env.setHeapStateMap(mayBeFreedState);
        KSet ptr = new KSet(32).insert(new AbsVal(heap, heap.getBase()));

        List<MemoryCorruption.MemoryFinding> uafIndet = MemoryCorruption.evaluatePointerAccess(
                ptr, 4, env, useSite, mockContext, null, MemoryCorruption.TYPE_WRITE, 0, null);
        Assert.assertEquals(1, uafIndet.size());
        Assert.assertEquals(MemoryCorruption.CWE416, uafIndet.get(0).cwe());
        Assert.assertEquals(EvidenceKind.INDETERMINATE, uafIndet.get(0).evidenceKind());
        Assert.assertTrue(uafIndet.get(0).details().contains("MAY_BE_FREED"));

        List<MemoryCorruption.MemoryFinding> dblFreeIndet = MemoryCorruption.evaluatePointerAccess(
                ptr, 4, env, useSite, mockContext, mockFree, MemoryCorruption.TYPE_ARGS, 0, null);
        Assert.assertEquals(1, dblFreeIndet.size());
        Assert.assertEquals(MemoryCorruption.CWE415, dblFreeIndet.get(0).cwe());
        Assert.assertEquals(EvidenceKind.INDETERMINATE, dblFreeIndet.get(0).evidenceKind());
    }

    @Test
    public void testAccessExtentFullWidthHeapAndLocalAccessKindsAndScopeNote() {
        Context mockContext = Mockito.mock(Context.class);
        Address addr = Utils.getDefaultAddress(0x1200);

        // Heap [6, 10) exceeds knownObjectExtent=8 even though startOffset=6 < 8
        Heap heap = Heap.getHeap(Utils.getDefaultAddress(0x1210), mockContext, true);
        AccessExtent heapSpanOob = AccessExtent.forHeap(
                heap, 6L, 4, new HeapDescriptor(LifetimeState.ALLOCATED, 8L, null));
        List<MemoryCorruption.MemoryFinding> readFindings = MemoryCorruption.evaluateAccessExtent(
                heapSpanOob, addr, mockContext, null, MemoryCorruption.TYPE_READ);
        Assert.assertEquals(1, readFindings.size());
        Assert.assertEquals(MemoryCorruption.CWE125, readFindings.get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, readFindings.get(0).evidenceKind());

        List<MemoryCorruption.MemoryFinding> writeFindings = MemoryCorruption.evaluateAccessExtent(
                heapSpanOob, addr, mockContext, null, MemoryCorruption.TYPE_WRITE);
        Assert.assertEquals(1, writeFindings.size());
        Assert.assertEquals(MemoryCorruption.CWE787, writeFindings.get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, writeFindings.get(0).evidenceKind());

        // Local frameExtent=64 vs UNKNOWN_OBJECT_EXTENT by LocalAccessKind
        Function fn = mockExternalFunction("local_fn", 0);
        Local local = Local.getLocal(fn);
        local.setFrameExtent(64L);

        // FIXED_SCALAR_SLOT within frame passes cleanly
        AccessExtent fixedInFrame = AccessExtent.forLocal(local, -32L, 8, LocalAccessKind.FIXED_SCALAR_SLOT);
        Assert.assertTrue(MemoryCorruption.evaluateAccessExtent(
                fixedInFrame, addr, mockContext, null, MemoryCorruption.TYPE_READ).isEmpty());

        // Frame OOB read -> CWE125 OBSERVATION (not CWE787!), Long.MIN_VALUE safe
        AccessExtent frameOobRead = AccessExtent.forLocal(local, -72L, 4, LocalAccessKind.FIXED_SCALAR_SLOT);
        List<MemoryCorruption.MemoryFinding> stackOobRead = MemoryCorruption.evaluateAccessExtent(
                frameOobRead, addr, mockContext, null, MemoryCorruption.TYPE_READ);
        Assert.assertEquals(1, stackOobRead.size());
        Assert.assertEquals(MemoryCorruption.CWE125, stackOobRead.get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, stackOobRead.get(0).evidenceKind());

        AccessExtent minValueOob = AccessExtent.forLocal(local, Long.MIN_VALUE, 4, LocalAccessKind.FIXED_SCALAR_SLOT);
        List<MemoryCorruption.MemoryFinding> minOobWrite = MemoryCorruption.evaluateAccessExtent(
                minValueOob, addr, mockContext, null, MemoryCorruption.TYPE_WRITE);
        Assert.assertEquals(1, minOobWrite.size());
        Assert.assertEquals(MemoryCorruption.CWE787, minOobWrite.get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, minOobWrite.get(0).evidenceKind());

        // INDEXED_OR_MULTI_LOCAL & MODELED_BUFFER_API within frame -> UNKNOWN_SUBOBJECT_EXTENT INDETERMINATE
        AccessExtent indexedLocal = AccessExtent.forLocal(local, -32L, 4, LocalAccessKind.INDEXED_OR_MULTI_LOCAL);
        List<MemoryCorruption.MemoryFinding> indexedFindings = MemoryCorruption.evaluateAccessExtent(
                indexedLocal, addr, mockContext, null, MemoryCorruption.TYPE_WRITE);
        Assert.assertEquals(1, indexedFindings.size());
        Assert.assertEquals(EvidenceKind.INDETERMINATE, indexedFindings.get(0).evidenceKind());
        Assert.assertEquals(DiagnosticCode.UNKNOWN_SUBOBJECT_EXTENT, indexedFindings.get(0).diagnosticCode());

        AccessExtent modeledBufLocal = AccessExtent.forLocal(local, -32L, 16, LocalAccessKind.MODELED_BUFFER_API);
        FinalizedOpFact fact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .instructionAddress(addr)
                .opcode(PcodeOp.STORE)
                .context(mockContext)
                .accessExtents(List.of(modeledBufLocal))
                .build();
        MemoryCorruption.EvaluationSummary summary = MemoryCorruption.evaluateOpFact(fact);
        Assert.assertTrue(summary.incomplete());
        Assert.assertEquals(1, summary.findings().size());
        Assert.assertEquals(DiagnosticCode.UNKNOWN_SUBOBJECT_EXTENT, summary.findings().get(0).diagnosticCode());
        Assert.assertNotNull(summary.scopeNote());
        Assert.assertTrue(summary.scopeNote().contains("FIXED_SCALAR_SLOT"));
        Assert.assertTrue(summary.scopeNote().contains("UNKNOWN_OBJECT_EXTENT"));
    }

    @Test
    public void testFinalizedOpFactLoadAndCallBoundaryEvaluation() {
        Context mockContext = Mockito.mock(Context.class);
        Address loadAddr = Utils.getDefaultAddress(0x1300);
        Address callAddr = Utils.getDefaultAddress(0x1310);
        Function mockFree = mockExternalFunction("free", 1);

        Heap heap = Heap.getHeap(Utils.getDefaultAddress(0x1320), mockContext, true);
        AbsEnv preEnv = new AbsEnv();
        preEnv.setHeapStateMap(HeapStateMap.EMPTY.allocate(heap, 4).markFreed(heap, Utils.getDefaultAddress(0x1308)));
        ALoc arg0 = ALoc.getALoc(mockFree.getParameter(0).getFirstStorageVarnode());
        preEnv.set(arg0, new KSet(32).insert(new AbsVal(heap, heap.getBase())), true);

        Varnode space = new Varnode(Utils.getConstantAddress(0), 4);
        Varnode ptrVn = new Varnode(Utils.getRegisterAddress(0), 4);
        Varnode outVn = new Varnode(Utils.getRegisterAddress(4), 4);
        PcodeOp loadOp = new PcodeOp(new SequenceNumber(loadAddr, 0), PcodeOp.LOAD, new Varnode[]{space, ptrVn}, outVn);

        FinalizedOpFact loadFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .instructionAddress(loadAddr)
                .pcodeOp(loadOp)
                .opcode(PcodeOp.LOAD)
                .context(mockContext)
                .preEnv(preEnv)
                .inputValues(List.of(new KSet(32), new KSet(32).insert(new AbsVal(heap, heap.getBase()))))
                .build();
        MemoryCorruption.EvaluationSummary loadSummary = MemoryCorruption.evaluateOpFact(loadFact);
        Assert.assertEquals(1, loadSummary.findings().size());
        Assert.assertEquals(MemoryCorruption.CWE416, loadSummary.findings().get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, loadSummary.findings().get(0).evidenceKind());

        FinalizedOpFact callFact = FinalizedOpFact.builder(FactKind.CALL_BOUNDARY)
                .instructionAddress(callAddr)
                .opcode(PcodeOp.CALL)
                .context(mockContext)
                .resolvedCallee(mockFree)
                .resolvedCalleeSymbol("free")
                .preEnv(preEnv)
                .build();
        MemoryCorruption.EvaluationSummary callSummary = MemoryCorruption.evaluateOpFact(callFact);
        Assert.assertEquals(1, callSummary.findings().size());
        Assert.assertEquals(MemoryCorruption.CWE415, callSummary.findings().get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, callSummary.findings().get(0).evidenceKind());
    }

    @Test
    public void testIntegerOverflowUnderflowEvaluateOpFactAndUnaryGuard() throws Exception {
        Address addr = Utils.getDefaultAddress(0x1400);
        Context mockContext = Mockito.mock(Context.class);

        // Register >64 origins to verify collision-free ProvenanceSet beyond 64 bits
        for (int i = 0; i < 66; i++) {
            TaintMap.registerOriginSet(
                    OriginKind.INPUT_MODEL,
                    new Identities.NativeInstrId("ram", "0x20" + Integer.toHexString(i)),
                    null,
                    "read");
        }
        ProvenanceSet readProv = TaintMap.registerOriginSet(
                OriginKind.INPUT_MODEL,
                new Identities.NativeInstrId("ram", "0x1404"),
                null,
                "read");
        ProvenanceSet getenvProv = TaintMap.registerOriginSet(
                OriginKind.ENV_MODEL,
                new Identities.NativeInstrId("ram", "0x1408"),
                null,
                "getenv");

        KSet readTop = KSet.getTop(readProv);
        KSet constOne = new KSet(32).insert(new AbsVal(Global.getInstance(), 1L));

        FinalizedOpFact addFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .instructionAddress(addr)
                .opcode(PcodeOp.INT_ADD)
                .context(mockContext)
                .inputValues(List.of(readTop, constOne))
                .build();
        List<IntegerOverflowUnderflow.OverflowFinding> addFindings =
                IntegerOverflowUnderflow.evaluateOpFact(addFact);
        Assert.assertEquals(1, addFindings.size());
        Assert.assertEquals(IntegerOverflowUnderflow.CWE190, addFindings.get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, addFindings.get(0).evidenceKind());

        FinalizedOpFact subFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .instructionAddress(addr)
                .opcode(PcodeOp.INT_SUB)
                .context(mockContext)
                .inputValues(List.of(constOne, KSet.getTop(getenvProv)))
                .build();
        List<IntegerOverflowUnderflow.OverflowFinding> subFindings =
                IntegerOverflowUnderflow.evaluateOpFact(subFact);
        Assert.assertEquals(1, subFindings.size());
        Assert.assertEquals(IntegerOverflowUnderflow.CWE191, subFindings.get(0).cwe());
        Assert.assertEquals(EvidenceKind.OBSERVATION, subFindings.get(0).evidenceKind());

        // Unary INT_2COMP must not NPE on absent op2
        Varnode inVn = new Varnode(Utils.getRegisterAddress(0), 4);
        Varnode outVn = new Varnode(Utils.getRegisterAddress(0), 4);
        PcodeOp negOp = new PcodeOp(new SequenceNumber(addr, 0), PcodeOp.INT_2COMP, new Varnode[]{inVn}, outVn);
        FinalizedOpFact negFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .instructionAddress(addr)
                .pcodeOp(negOp)
                .opcode(PcodeOp.INT_2COMP)
                .context(mockContext)
                .inputValues(List.of(readTop))
                .build();
        List<IntegerOverflowUnderflow.OverflowFinding> negFindings =
                IntegerOverflowUnderflow.evaluateOpFact(negFact);
        Assert.assertEquals(1, negFindings.size());
        Assert.assertEquals(IntegerOverflowUnderflow.CWE191, negFindings.get(0).cwe());

        // Incomplete provenance without known matching origin -> INDETERMINATE
        KSet incompleteTop = KSet.getTop(ProvenanceSet.incomplete(DiagnosticCode.PROVENANCE_BOUND_EXCEEDED));
        FinalizedOpFact indetFact = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .instructionAddress(addr)
                .opcode(PcodeOp.INT_MULT)
                .context(mockContext)
                .inputValues(List.of(incompleteTop, constOne))
                .build();
        List<IntegerOverflowUnderflow.OverflowFinding> indetFindings =
                IntegerOverflowUnderflow.evaluateOpFact(indetFact);
        Assert.assertEquals(1, indetFindings.size());
        Assert.assertEquals(EvidenceKind.INDETERMINATE, indetFindings.get(0).evidenceKind());

        // Legacy checkTaint must be unary-safe (op2 == null) and accept qualified input models
        int txId = program.startTransaction("Create caller fn");
        try {
            programBuilder.createEmptyFunction("caller_fn", "0x1000", 32, PointerDataType.dataType);
        } finally {
            program.endTransaction(txId, true);
        }
        PcodeOp addrOp = new PcodeOp(
                new SequenceNumber(Utils.getDefaultAddress(0x1004), 0),
                PcodeOp.INT_2COMP,
                new Varnode[]{inVn},
                outVn);
        Logging.resetReports();
        Assert.assertTrue(IntegerOverflowUnderflow.checkTaint(readTop, null, addrOp, false));
        Assert.assertEquals(1, Logging.getCWEReports().size());
    }

    @Test
    public void testCheckerManagerRunLegacyPostConvergenceCheckersForwardsOnlyDefiniteObservations()
            throws Exception {
        int txId = program.startTransaction("Add ARM instructions for replay");
        boolean commit = false;
        try {
            // ARM: 0x1000: ldr r0, [r1] (e5910000), 0x1004: add r0, r0, #1 (e2800001), 0x1008: bx lr (e12fff1e)
            programBuilder.setBytes("0x1000", "00 00 91 e5 01 00 80 e2 1e ff 2f e1");
            programBuilder.disassemble("0x1000", 12);
            programBuilder.createEmptyFunction("replay_fn", "0x1000", 12, PointerDataType.dataType);
            commit = true;
        } finally {
            program.endTransaction(txId, commit);
        }

        Function fn = GlobalState.flatAPI.getFunctionAt(Utils.getDefaultAddress(0x1000));
        Utils.mockCfgForContext();
        try {
            Context ctx = Context.getEntryContext(fn);
            Address loadAddr = Utils.getDefaultAddress(0x1000);
            Address addAddr = Utils.getDefaultAddress(0x1004);

            Heap freedHeap = Heap.getHeap(Utils.getDefaultAddress(0x2000), ctx, true);
            Heap uncertainHeap = Heap.getHeap(Utils.getDefaultAddress(0x2010), ctx, true);
            HeapStateMap hsm = HeapStateMap.EMPTY
                    .allocate(freedHeap, 8)
                    .markFreed(freedHeap, Utils.getDefaultAddress(0x1ff0))
                    .allocate(uncertainHeap, 8);
            HeapStateMap mayBeFreed = hsm.join(hsm.markFreed(uncertainHeap, Utils.getDefaultAddress(0x1ff4)));

            Register r0 = program.getRegister("r0");
            Register r1 = program.getRegister("r1");

            // Instruction 0x1000: definite FREED heap pointer -> definite CWE-416 OBSERVATION
            AbsEnv loadInEnv = new AbsEnv();
            loadInEnv.setHeapStateMap(mayBeFreed);
            loadInEnv.set(ALoc.getALoc(Reg.getInstance(), r1.getOffset(), 4),
                    new KSet(32).insert(new AbsVal(freedHeap, freedHeap.getBase())), true);
            ctx.setValueBefore(loadAddr, loadInEnv);

            // Instruction 0x1004: MAY_BE_FREED heap pointer -> INDETERMINATE only (must NOT enter Logging),
            // plus tainted TOP from getc -> definite CWE-190 OBSERVATION
            ProvenanceSet getcProv = TaintMap.registerOriginSet(
                    OriginKind.INPUT_MODEL,
                    new Identities.NativeInstrId("ram", "0x1ff8"),
                    null,
                    "getc");
            AbsEnv addInEnv = new AbsEnv();
            addInEnv.setHeapStateMap(mayBeFreed);
            addInEnv.set(ALoc.getALoc(Reg.getInstance(), r0.getOffset(), 4), KSet.getTop(getcProv), true);
            ctx.setValueBefore(addAddr, addInEnv);

            // Also check an address where only MAY_BE_NULL INDETERMINATE would arise (0x1008 unused for load,
            // test via another context with {uncertainHeap, 0} at 0x1000)
            Context indetCtx = Context.getContext(ctx, Utils.getDefaultAddress(0x1800), fn);
            AbsEnv indetLoadEnv = new AbsEnv();
            indetLoadEnv.setHeapStateMap(mayBeFreed);
            indetLoadEnv.set(ALoc.getALoc(Reg.getInstance(), r1.getOffset(), 4),
                    new KSet(32)
                            .insert(new AbsVal(uncertainHeap, uncertainHeap.getBase()))
                            .insert(new AbsVal(Global.getInstance(), 0L)),
                    true);
            indetCtx.setValueBefore(loadAddr, indetLoadEnv);

            Logging.resetReports();
            CheckerManager.runLegacyPostConvergenceCheckers(List.of(ctx, indetCtx));

            // Only 2 definite reports (CWE416 at 0x1000 for ctx, CWE190 at 0x1004 for ctx);
            // INDETERMINATE findings for indetCtx (MAY_BE_NULL + MAY_BE_FREED) are NOT forwarded!
            Assert.assertEquals(2, Logging.getCWEReports().size());
            Assert.assertTrue(Logging.getCWEReports().containsKey(
                    new CWEReport(MemoryCorruption.CWE416, MemoryCorruption.VERSION, "")
                            .setAddress(loadAddr).setContext(ctx)));
            Assert.assertTrue(Logging.getCWEReports().containsKey(
                    new CWEReport(IntegerOverflowUnderflow.CWE190, IntegerOverflowUnderflow.VERSION, "")
                            .setAddress(addAddr)));
            Assert.assertFalse(Logging.getCWEReports().containsKey(
                    new CWEReport(MemoryCorruption.CWE476, MemoryCorruption.VERSION, "")
                            .setAddress(loadAddr).setContext(indetCtx)));
            Assert.assertFalse(Logging.getCWEReports().containsKey(
                    new CWEReport(MemoryCorruption.CWE416, MemoryCorruption.VERSION, "")
                            .setAddress(loadAddr).setContext(indetCtx)));
        } finally {
            Utils.closeMockedCfg();
        }
    }
}
