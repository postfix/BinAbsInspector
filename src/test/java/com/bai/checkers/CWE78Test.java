package com.bai.checkers;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import com.bai.contract.Identities;
import com.bai.contract.ProfileManifest;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.TaintMap.OriginKind;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.AdditionalAnswers;
import org.mockito.Mockito;

public class CWE78Test extends X86ProgramTestBase {

    private static Program spyProgramInterface(Program realProgram) {
        return Mockito.mock(Program.class, AdditionalAnswers.delegatesTo(realProgram));
    }

    @Test
    public void testElf64ExeclReadOnlyBeyondDeclaredParamsAndProvenanceOver64Origins() throws Exception {
        ProgramBuilder pb = createSysV64Program("cwe78_elf64");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program realProgram = pb.getProgram();

        Function caller;
        Function execl;
        Function sourceFn;
        int txId = realProgram.startTransaction("Setup ELF64 execl");
        boolean commit = false;
        try {
            caller = pb.createEmptyFunction("caller", "0x401000", 32, IntegerDataType.dataType);
            sourceFn = pb.createEmptyFunction("getenv", "0x401080", 16, PointerDataType.dataType);
            execl = pb.createEmptyFunction("execl", "0x401100", 16, IntegerDataType.dataType);
            // Declare only 2 parameters (path, arg0) while CWE78 inspects indices 1..5
            execl.updateFunction(
                    null,
                    new ParameterImpl(null, IntegerDataType.dataType, realProgram),
                    List.of(
                            new ParameterImpl("path", PointerDataType.dataType, realProgram),
                            new ParameterImpl("arg0", PointerDataType.dataType, realProgram)),
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.USER_DEFINED);
            commit = true;
        } finally {
            realProgram.endTransaction(txId, commit);
        }
        realProgram.clearUndo();

        Program programProxy = spyProgramInterface(realProgram);
        bindGlobalState(programProxy);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(
                programProxy, ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64));

        // Register >64 origins so originId exceeds 64-bit legacy taint mask
        for (int i = 0; i < 70; i++) {
            TaintMap.registerOriginSet(
                    OriginKind.ENV_MODEL,
                    new Identities.NativeInstrId("ram", "0x4020" + Integer.toHexString(i)),
                    null,
                    "getenv_" + i);
        }
        ProvenanceSet highOriginProv = TaintMap.registerOriginSet(
                OriginKind.ENV_MODEL,
                new Identities.NativeInstrId("ram", "0x401020"),
                null,
                sourceFn.getName());

        AbsEnv env = new AbsEnv();
        Local local = Local.getLocal(caller);
        env.set(ALoc.getSPALoc(), new KSet(64).insert(new AbsVal(local, 0x200L)), true);

        // Place tainted heap buffer pointer in R9 (6th argument, index 5)
        Heap strHeap = Heap.getHeap(realProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x401020),
                null, 16, true);
        env.set(ALoc.getALoc(strHeap, strHeap.getBase(), 4),
                new KSet(32).insert(new AbsVal(Global.getInstance(), 0x00414141L)).withProvenance(highOriginProv),
                true);

        Register r9 = realProgram.getRegister("R9");
        env.set(ALoc.getALoc(Reg.getInstance(), r9.getOffset(), 8),
                new KSet(64).insert(new AbsVal(strHeap, strHeap.getBase())), true);

        Address callSite = realProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x401010);
        Logging.resetReports();
        boolean reported = new CWE78().checkFunctionParameters(env, execl, callSite, abi);

        Assert.assertTrue("CWE78 must detect ProvenanceSet taint on execl arg 5", reported);
        Assert.assertEquals(1, Logging.getCWEReports().size());
        verify(programProxy, never()).startTransaction(any());
        Assert.assertFalse("CWE78 must never dirty Program", realProgram.isChanged());
        Assert.assertNull(realProgram.getCurrentTransactionInfo());
    }

    @Test
    public void testPe64ExeclReadOnlyHomeSpaceStackArgWithZeroTransactions() throws Exception {
        ProgramBuilder pb = createWin64Program("cwe78_pe64");
        createExecutableMemory(pb, "0x140001000", 0x1000);
        Program realProgram = pb.getProgram();

        Function caller;
        Function execl;
        Function getenvFn;
        int txId = realProgram.startTransaction("Setup PE64 execl");
        boolean commit = false;
        try {
            caller = pb.createEmptyFunction("caller", "0x140001000", 32, IntegerDataType.dataType);
            getenvFn = pb.createEmptyFunction("getenv", "0x140001080", 16, PointerDataType.dataType);
            execl = pb.createEmptyFunction("execl", "0x140001100", 16, IntegerDataType.dataType);
            commit = true;
        } finally {
            realProgram.endTransaction(txId, commit);
        }
        realProgram.clearUndo();

        Program programProxy = spyProgramInterface(realProgram);
        bindGlobalState(programProxy);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(
                programProxy, ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE64));

        AbsEnv env = new AbsEnv();
        Local local = Local.getLocal(caller);
        env.set(ALoc.getSPALoc(), new KSet(64).insert(new AbsVal(local, 0x300L)), true);

        Address srcCall = realProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x140001010L);
        long legacyTaint = TaintMap.getTaints(srcCall, null, getenvFn);

        // Arg index 4 (5th arg) on Win64: PRE_CALL Stack[+32] => local + 0x320
        env.set(ALoc.getALoc(local, 0x320L, 8), KSet.getTop(legacyTaint), true);

        Address callSite = realProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x140001020L);
        Logging.resetReports();
        boolean reported = new CWE78().checkFunctionParameters(env, execl, callSite, abi);

        Assert.assertTrue("CWE78 must detect tainted TOP arg at Win64 home-space stack offset", reported);
        Assert.assertEquals(1, Logging.getCWEReports().size());
        verify(programProxy, never()).startTransaction(any());
        Assert.assertFalse(realProgram.isChanged());
    }

    @Test
    public void testPe32SystemAndExeclReadOnlyStackArgsWithZeroTransactions() throws Exception {
        ProgramBuilder pb = createWin32Program("cwe78_pe32");
        createExecutableMemory(pb, "0x00401000", 0x1000);
        Program realProgram = pb.getProgram();

        Function caller;
        Function systemFn;
        Function getsFn;
        int txId = realProgram.startTransaction("Setup PE32 system");
        boolean commit = false;
        try {
            caller = pb.createEmptyFunction("caller", "0x00401000", 32, IntegerDataType.dataType);
            getsFn = pb.createEmptyFunction("gets", "0x00401080", 16, PointerDataType.dataType);
            systemFn = pb.createEmptyFunction("system", "0x00401100", 16, IntegerDataType.dataType);
            systemFn.setCallingConvention("__cdecl");
            commit = true;
        } finally {
            realProgram.endTransaction(txId, commit);
        }
        realProgram.clearUndo();

        Program programProxy = spyProgramInterface(realProgram);
        bindGlobalState(programProxy);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(
                programProxy, ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE32));

        AbsEnv env = new AbsEnv();
        Local local = Local.getLocal(caller);
        env.set(ALoc.getSPALoc(), new KSet(32).insert(new AbsVal(local, 0x100L)), true);

        Address srcCall = realProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x00401010L);
        long legacyTaint = TaintMap.getTaints(srcCall, null, getsFn);

        // Arg 0 on x86-32 cdecl: PRE_CALL Stack[+0] => local + 0x100
        env.set(ALoc.getALoc(local, 0x100L, 4), KSet.getTop(legacyTaint), true);

        Address callSite = realProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x00401020L);
        Logging.resetReports();
        boolean reported = new CWE78().checkFunctionParameters(env, systemFn, callSite, abi);

        Assert.assertTrue("CWE78 must detect tainted arg 0 on PE32 cdecl stack", reported);
        Assert.assertEquals(1, Logging.getCWEReports().size());
        verify(programProxy, never()).startTransaction(any());
        Assert.assertFalse(realProgram.isChanged());
    }

    @Test
    public void testUnknownSymbolInCheckFunctionParametersReturnsFalseSafely() throws Exception {
        ProgramBuilder pb = createSysV64Program("cwe78_unknown");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program realProgram = pb.getProgram();

        Function otherFn;
        int txId = realProgram.startTransaction("Setup non-sink");
        boolean commit = false;
        try {
            otherFn = pb.createEmptyFunction("puts", "0x401100", 16, IntegerDataType.dataType);
            commit = true;
        } finally {
            realProgram.endTransaction(txId, commit);
        }
        realProgram.clearUndo();

        bindGlobalState(realProgram);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(
                realProgram, ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64));
        Address callSite = realProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x401010);

        Assert.assertFalse(new CWE78().checkFunctionParameters(new AbsEnv(), otherFn, callSite, abi));
    }
}
