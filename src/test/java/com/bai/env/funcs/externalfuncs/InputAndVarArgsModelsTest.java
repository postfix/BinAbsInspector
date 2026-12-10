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
import com.bai.env.TaintMap;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.Architecture;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.util.task.TaskMonitor;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Unit tests for Appendix A fixes in {@link InputFunctionBase}, {@link VarArgsFunctionBase},
 * {@link InputVarArgsFunctionBase}, and concrete input/varargs models.
 */
public class InputAndVarArgsModelsTest extends X86ProgramTestBase {

    private static AnalysisConfig minimalConfig(String profileId) {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        return new AnalysisConfig(
                1,
                profileId,
                new AnalysisConfig.EntryPoint("ram", "0x401000"),
                StatusEnums.EntryMode.GENERIC,
                List.of(),
                List.of(),
                new ProfileManifest.AnalysisSettings(50, 3, 1024, 100000, false),
                manifest.defaults().limits());
    }

    @Test
    public void testInputFunctionTopBufClobbersWritableAndTaintsSsizeTReturn() throws Exception {
        ProgramBuilder pb = createSysV64Program("input_sysv64");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        int tx = program.startTransaction("Add .data");
        MemoryBlock data = pb.createMemory(".data", "0x600000", 0x1000);
        data.setRead(true);
        data.setWrite(true);
        program.endTransaction(tx, true);

        bindGlobalState(program);
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                manifest, minimalConfig(ProfileManifest.PROFILE_ELF64), true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, new FlatProgramAPI(program), new Architecture(program), abi, null,
                session, 50, 3, false, false);

        // 1. fgets with TOP s argument must clobber writable memory instead of overwriting RDI with tainted TOP
        ExternalLocation extFgets = pb.createExternalFunction("0x402000", "libc.so.6", "fgets");
        Function fgetsFn = extFgets.getFunction();
        ALoc rdiALoc = ALoc.getALoc(Reg.getInstance(), program.getRegister("RDI").getOffset(), 8);
        ALoc raxALoc = ALoc.getALoc(Reg.getInstance(), program.getRegister("RAX").getOffset(), 8);
        ALoc dataALoc = ALoc.getALoc(Global.getInstance(), 0x600000L, 4);

        AbsEnv preFgets = new AbsEnv();
        preFgets.set(rdiALoc, KSet.getTop(), true);
        preFgets.set(dataALoc, new KSet(32).insert(AbsVal.of(0x55L)), true);

        Address callAddr1 = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401010);
        PcodeOp callFgets = new PcodeOp(new SequenceNumber(callAddr1, 0), PcodeOp.CALL,
                new Varnode[]{new Varnode(fgetsFn.getEntryPoint(), 8)}, null);
        Context mockCtx = Mockito.mock(Context.class);

        FgetsFunction fgetsModel = new FgetsFunction();
        ModelTransferResult fgetsResult = fgetsModel.evaluate(callFgets, preFgets, new AbsEnv(), mockCtx, fgetsFn, runCtx);
        Assert.assertTrue("Non-normal bufPtr must clobber writable memory", fgetsResult.clobberedWritable());
        Assert.assertTrue(fgetsResult.outEnv().get(dataALoc).isTop());
        Assert.assertFalse("RDI input register must NOT be assigned input taint directly",
                fgetsResult.outEnv().get(rdiALoc).isTaint());

        // 2. read(fd, buf, count) must taint both *buf AND the ssize_t return register
        ExternalLocation extRead = pb.createExternalFunction("0x402008", "libc.so.6", "read");
        Function readFn = extRead.getFunction();
        ALoc rsiALoc = ALoc.getALoc(Reg.getInstance(), program.getRegister("RSI").getOffset(), 8);
        Heap heapBuf = Heap.getHeap(callAddr1, mockCtx);
        AbsEnv preRead = new AbsEnv();
        preRead.setHeapStateMap(preRead.getHeapStateMap().allocate(heapBuf, 64));
        preRead.set(rsiALoc, new KSet(64).insert(AbsVal.of(heapBuf, 0L)), true);

        Address callAddr2 = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401020);
        PcodeOp callRead = new PcodeOp(new SequenceNumber(callAddr2, 0), PcodeOp.CALL,
                new Varnode[]{new Varnode(readFn.getEntryPoint(), 8)}, null);

        ReadFunction readModel = new ReadFunction();
        ModelTransferResult readResult = readModel.evaluate(callRead, preRead, new AbsEnv(), mockCtx, readFn, runCtx);
        Assert.assertTrue("read() buffer must be tainted TOP",
                readResult.outEnv().get(ALoc.getALoc(heapBuf, 0L, 1)).isTaint());
        Assert.assertTrue("read() ssize_t return must carry input taint",
                readResult.outEnv().get(raxALoc).isTaint());
        Assert.assertFalse("evaluate() must not mutate Program", program.isChanged());
    }

    @Test
    public void testInputVarArgsDereferencesPe32CdeclStackPtrsWithoutOverwritingStackSlot() throws Exception {
        ProgramBuilder pb = createWin32Program("scanf_pe32");
        createExecutableMemory(pb, "0x00401000", 0x1000);
        Program program = pb.getProgram();
        int tx = program.startTransaction("Add .rodata");
        MemoryBlock rodata = pb.createMemory(".rdata", "0x00405000", 0x100);
        rodata.setRead(true);
        rodata.setWrite(false);
        byte[] fmtBytes = "%d\0".getBytes(StandardCharsets.US_ASCII);
        rodata.putBytes(program.getAddressFactory().getDefaultAddressSpace().getAddress(0x00405000), fmtBytes);
        program.endTransaction(tx, true);

        bindGlobalState(program);
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE32);
        RunSession session = RunSession.create(
                manifest, minimalConfig(ProfileManifest.PROFILE_PE32), true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, new FlatProgramAPI(program), new Architecture(program), abi, null,
                session, 50, 3, false, false);

        Function caller = pb.createEmptyFunction("caller", "0x00401000", 0x40, null);
        Local callerLocal = Local.getLocal(caller);
        Function mockScanf = Utils.getMockFunction(
                "scanf", new DataType[]{PointerDataType.dataType}, IntegerDataType.dataType);
        Mockito.when(mockScanf.getCallingConventionName()).thenReturn("__cdecl");
        Mockito.when(mockScanf.getCallingConvention())
                .thenReturn(abi.resolvePrototypeModel("__cdecl"));

        ALoc espALoc = ALoc.getALoc(Reg.getInstance(), program.getRegister("ESP").getOffset(), 4);
        ALoc arg0Slot = ALoc.getALoc(callerLocal, -0x20L + 4L, 4);
        ALoc arg1Slot = ALoc.getALoc(callerLocal, -0x20L + 8L, 4);
        ALoc localOutVar = ALoc.getALoc(callerLocal, -0x10L, 4);

        AbsEnv preEnv = new AbsEnv();
        preEnv.set(espALoc, new KSet(32).insert(AbsVal.of(callerLocal, -0x20L)), true);
        preEnv.set(arg0Slot, new KSet(32).insert(AbsVal.of(0x00405000L)), true);
        preEnv.set(arg1Slot, new KSet(32).insert(AbsVal.of(callerLocal, -0x10L)), true);
        preEnv.set(localOutVar, new KSet(32).insert(AbsVal.of(42L)), true);

        Address callAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x00401010);
        PcodeOp callOp = new PcodeOp(new SequenceNumber(callAddr, 0), PcodeOp.CALL,
                new Varnode[]{new Varnode(Utils.getDefaultAddress(0x00402000), 4)}, null);
        Context mockCtx = Mockito.mock(Context.class);

        ScanfFunction scanfModel = new ScanfFunction();
        ModelTransferResult result = scanfModel.evaluate(callOp, preEnv, new AbsEnv(), mockCtx, mockScanf, runCtx);
        AbsEnv outEnv = result.outEnv();

        // Stack slot arg1Slot itself must still hold pointer &localOutVar, NOT tainted TOP
        Assert.assertEquals(
                new KSet(32).insert(AbsVal.of(callerLocal, -0x10L)),
                outEnv.get(arg1Slot));
        // Dereferenced target localOutVar MUST be TOP with input taint!
        KSet outVarVal = outEnv.get(localOutVar);
        Assert.assertTrue("Dereferenced out-param must be TOP", outVarVal.isTop());
        Assert.assertTrue("Dereferenced out-param must carry input taint", outVarVal.isTaint());
        Assert.assertFalse("evaluate() must not mutate Program", program.isChanged());
    }

    @Test
    public void testSscanfDoesNotShadowDefaultParamsOrHoldMutableSingletonState() throws Exception {
        ProgramBuilder pb = createSysV64Program("sscanf_sysv64");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        int tx = program.startTransaction("Add .rodata");
        MemoryBlock rodata = pb.createMemory(".rodata", "0x500000", 0x100);
        rodata.setRead(true);
        rodata.setWrite(false);
        rodata.putBytes(program.getAddressFactory().getDefaultAddressSpace().getAddress(0x500000),
                "%d\0".getBytes(StandardCharsets.US_ASCII));
        rodata.putBytes(program.getAddressFactory().getDefaultAddressSpace().getAddress(0x500020),
                "%d %d\0".getBytes(StandardCharsets.US_ASCII));
        program.endTransaction(tx, true);

        bindGlobalState(program);
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                manifest, minimalConfig(ProfileManifest.PROFILE_ELF64), true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, new FlatProgramAPI(program), new Architecture(program), abi, null,
                session, 50, 3, false, false);

        Function caller = pb.createEmptyFunction("caller", "0x401000", 0x40, null);
        Local callerLocal = Local.getLocal(caller);
        ExternalLocation extSscanf = pb.createExternalFunction("0x402000", "libc.so.6", "__isoc99_sscanf");
        Function sscanfFn = extSscanf.getFunction();

        ALoc rdi = ALoc.getALoc(Reg.getInstance(), program.getRegister("RDI").getOffset(), 8);
        ALoc rsi = ALoc.getALoc(Reg.getInstance(), program.getRegister("RSI").getOffset(), 8);
        ALoc rdx = ALoc.getALoc(Reg.getInstance(), program.getRegister("RDX").getOffset(), 8);
        ALoc rcx = ALoc.getALoc(Reg.getInstance(), program.getRegister("RCX").getOffset(), 8);
        ALoc outA = ALoc.getALoc(callerLocal, -0x10L, 4);
        ALoc outB = ALoc.getALoc(callerLocal, -0x14L, 4);

        // Call site 1: "%d" -> taints RDX (arg 2 -> outA), does NOT taint RCX (arg 3 -> outB)
        AbsEnv pre1 = new AbsEnv();
        pre1.set(rdi, new KSet(64).insert(AbsVal.of(callerLocal, -0x40L)), true);
        pre1.set(rsi, new KSet(64).insert(AbsVal.of(0x500000L)), true);
        pre1.set(rdx, new KSet(64).insert(AbsVal.of(callerLocal, -0x10L)), true);
        pre1.set(rcx, new KSet(64).insert(AbsVal.of(callerLocal, -0x14L)), true);
        pre1.set(outA, new KSet(32).insert(AbsVal.of(1L)), true);
        pre1.set(outB, new KSet(32).insert(AbsVal.of(2L)), true);

        Address site1 = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401010);
        PcodeOp op1 = new PcodeOp(new SequenceNumber(site1, 0), PcodeOp.CALL,
                new Varnode[]{new Varnode(sscanfFn.getEntryPoint(), 8)}, null);
        Context mockCtx = Mockito.mock(Context.class);

        SscanfFunction model = new SscanfFunction();
        ModelTransferResult res1 = model.evaluate(op1, pre1, new AbsEnv(), mockCtx, sscanfFn, runCtx);
        Assert.assertTrue("outA (arg 2) must be tainted by %d", res1.outEnv().get(outA).isTaint());
        Assert.assertEquals("outB (arg 3) must remain untouched at site1",
                new KSet(32).insert(AbsVal.of(2L)), res1.outEnv().get(outB));

        // Call site 2: "%d %d" -> taints both outA and outB; re-evaluating site1 still only taints outA
        AbsEnv pre2 = new AbsEnv(pre1);
        pre2.set(rsi, new KSet(64).insert(AbsVal.of(0x500020L)), true);
        Address site2 = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401030);
        PcodeOp op2 = new PcodeOp(new SequenceNumber(site2, 0), PcodeOp.CALL,
                new Varnode[]{new Varnode(sscanfFn.getEntryPoint(), 8)}, null);

        ModelTransferResult res2 = model.evaluate(op2, pre2, new AbsEnv(), mockCtx, sscanfFn, runCtx);
        Assert.assertTrue(res2.outEnv().get(outA).isTaint());
        Assert.assertTrue(res2.outEnv().get(outB).isTaint());

        ModelTransferResult res1Again = model.evaluate(op1, pre1, new AbsEnv(), mockCtx, sscanfFn, runCtx);
        Assert.assertEquals("Site 1 must not be contaminated by site 2 singleton state",
                new KSet(32).insert(AbsVal.of(2L)), res1Again.outEnv().get(outB));
        Assert.assertFalse("evaluate() must not mutate Program", program.isChanged());
    }
}
