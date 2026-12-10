package com.bai.env.funcs;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.region.Global;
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
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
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
 * Unit tests for {@link ConservativeUnknownCallModel} verifying caller-saved register clobbering,
 * return register widening, writable memory clobbering, {@code UNMODELED_EXTERNAL_CALL} diagnostic
 * emission, {@code MODELS} obligation degradation, and PE32 {@code UnqualifiedCallingConvention}
 * stack pointer widening.
 */
public class ConservativeUnknownCallModelTest extends X86ProgramTestBase {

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
    public void testSysV64UnknownCallClobbersKilledRegsAndWritableMemoryAndDegradesModels() throws Exception {
        ProgramBuilder pb = createSysV64Program("unknown_sysv64");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        int tx = program.startTransaction("Create writable .data");
        MemoryBlock dataBlock = pb.createMemory(".data", "0x600000", 0x1000);
        dataBlock.setRead(true);
        dataBlock.setWrite(true);
        program.endTransaction(tx, true);

        ExternalLocation extLoc = pb.createExternalFunction("0x402000", "libfoo.so", "unknown_vendor_api");
        Function unknownCallee = extLoc.getFunction();
        bindGlobalState(program);

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                manifest, minimalConfig(ProfileManifest.PROFILE_ELF64), true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program,
                new FlatProgramAPI(program),
                new Architecture(program),
                abi,
                null,
                session,
                50,
                3,
                false,
                false);

        AbsEnv preEnv = new AbsEnv();
        Register rdi = program.getRegister("RDI");
        Register rbx = program.getRegister("RBX");
        Register rax = program.getRegister("RAX");
        Register rsp = program.getRegister("RSP");
        ALoc rdiALoc = ALoc.getALoc(Reg.getInstance(), rdi.getOffset(), 8);
        ALoc rbxALoc = ALoc.getALoc(Reg.getInstance(), rbx.getOffset(), 8);
        ALoc raxALoc = ALoc.getALoc(Reg.getInstance(), rax.getOffset(), 8);
        ALoc rspALoc = ALoc.getALoc(Reg.getInstance(), rsp.getOffset(), 8);
        ALoc dataALoc = ALoc.getALoc(Global.getInstance(), 0x600000L, 4);

        Function caller = pb.createEmptyFunction("caller", "0x401000", 0x40, null);
        Local callerLocal = Local.getLocal(caller);
        preEnv.set(rdiALoc, new KSet(64).insert(AbsVal.of(10L)), true);
        preEnv.set(rbxALoc, new KSet(64).insert(AbsVal.of(99L)), true);
        preEnv.set(raxALoc, new KSet(64).insert(AbsVal.of(7L)), true);
        preEnv.set(rspALoc, new KSet(64).insert(AbsVal.of(callerLocal, -0x20L)), true);
        preEnv.set(dataALoc, new KSet(32).insert(AbsVal.of(0x1234L)), true);
        AbsEnv preSnapshot = new AbsEnv(preEnv);

        Address callAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x401010);
        PcodeOp callOp = new PcodeOp(
                new SequenceNumber(callAddr, 0),
                PcodeOp.CALL,
                new Varnode[]{new Varnode(unknownCallee.getEntryPoint(), 8)},
                null);
        Context mockContext = Mockito.mock(Context.class);
        Mockito.when(mockContext.getFunction()).thenReturn(caller);

        ConservativeUnknownCallModel model = new ConservativeUnknownCallModel();
        ModelTransferResult result = model.evaluate(callOp, preEnv, new AbsEnv(), mockContext, unknownCallee, runCtx);

        // preEnv must remain untouched (pure evaluate)
        Assert.assertEquals(preSnapshot, preEnv);

        AbsEnv outEnv = result.outEnv();
        Assert.assertTrue("Caller-saved RDI must be TOP", outEnv.get(rdiALoc).isTop());
        Assert.assertTrue("Return register RAX must be TOP", outEnv.get(raxALoc).isTop());
        Assert.assertEquals("Callee-saved RBX must be preserved",
                new KSet(64).insert(AbsVal.of(99L)), outEnv.get(rbxALoc));
        Assert.assertEquals("RSP must remain qualified on SysV64",
                new KSet(64).insert(AbsVal.of(callerLocal, -0x20L)), outEnv.get(rspALoc));
        Assert.assertTrue("Writable .data must be clobbered to TOP", outEnv.get(dataALoc).isTop());
        Assert.assertTrue(result.clobberedWritable());

        Assert.assertTrue(result.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNMODELED_EXTERNAL_CALL));
        Assert.assertEquals(ObligationStatus.UNSATISFIED,
                session.getObligationTracker().getStatus(NativeObligationId.MODELS));
        Assert.assertTrue(session.getDiagnosticCollector().getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNMODELED_EXTERNAL_CALL));
        Assert.assertFalse(program.isChanged());
    }

    @Test
    public void testPe32UnqualifiedCallingConventionWidensStackPointer() throws Exception {
        ProgramBuilder pb = createWin32Program("unknown_pe32");
        createExecutableMemory(pb, "0x00401000", 0x1000);
        Program program = pb.getProgram();
        ExternalLocation extLoc = pb.createExternalFunction("0x00402000", "VENDOR.dll", "MysteryApi");
        Function mystery = extLoc.getFunction();
        bindGlobalState(program);

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE32);
        RunSession session = RunSession.create(
                manifest, minimalConfig(ProfileManifest.PROFILE_PE32), true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program,
                new FlatProgramAPI(program),
                new Architecture(program),
                abi,
                null,
                session,
                50,
                3,
                false,
                false);

        AbsEnv preEnv = new AbsEnv();
        Function caller = pb.createEmptyFunction("caller", "0x00401000", 0x40, null);
        Local callerLocal = Local.getLocal(caller);
        ALoc espALoc = ALoc.getALoc(Reg.getInstance(), program.getRegister("ESP").getOffset(), 4);
        preEnv.set(espALoc, new KSet(32).insert(AbsVal.of(callerLocal, -0x10L)), true);

        Address callAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x00401010);
        PcodeOp callOp = new PcodeOp(
                new SequenceNumber(callAddr, 0),
                PcodeOp.CALL,
                new Varnode[]{new Varnode(mystery.getEntryPoint(), 4)},
                null);
        Context mockContext = Mockito.mock(Context.class);
        Mockito.when(mockContext.getFunction()).thenReturn(caller);

        ConservativeUnknownCallModel model = new ConservativeUnknownCallModel();
        ModelTransferResult result = model.evaluate(callOp, preEnv, new AbsEnv(), mockContext, mystery, runCtx);

        Assert.assertTrue("PE32 unqualified external call must widen ESP to TOP",
                result.outEnv().get(espALoc).isTop());
        Assert.assertEquals(ObligationStatus.UNSATISFIED,
                session.getObligationTracker().getStatus(NativeObligationId.MODELS));
        Assert.assertEquals(ObligationStatus.UNSATISFIED,
                session.getObligationTracker().getStatus(NativeObligationId.SEMANTICS));
    }
}
