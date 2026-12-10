package com.bai.checkers;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import com.bai.contract.ProfileManifest;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.KSet;
import com.bai.env.region.Global;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class CheckerBaseTest extends X86ProgramTestBase {

    private Architecture origArch;
    private Config origConfig;

    @Before
    public void setUp() {
        origArch = GlobalState.arch;
        origConfig = GlobalState.config;
        GlobalState.config = new Config();
        Architecture mockArch = Mockito.mock(Architecture.class);
        when(mockArch.isX86()).thenReturn(false);
        when(mockArch.getDefaultPointerSize()).thenReturn(4);
        when(mockArch.getSpIndex()).thenReturn(0x54);
        GlobalState.arch = mockArch;
    }

    @After
    public void tearDown() {
        GlobalState.arch = origArch;
        GlobalState.config = origConfig;
    }

    private Function mockStackParamFunction() {
        Function mockFunction = Mockito.mock(Function.class);
        Parameter mockParam = Mockito.mock(Parameter.class);
        Varnode mockVarnode = Mockito.mock(Varnode.class);
        Address mockStackAddr = Mockito.mock(Address.class);

        when(mockStackAddr.isStackAddress()).thenReturn(true);
        when(mockVarnode.getAddress()).thenReturn(mockStackAddr);
        when(mockVarnode.getOffset()).thenReturn(0L);
        when(mockVarnode.getSize()).thenReturn(4);
        when(mockParam.getLastStorageVarnode()).thenReturn(mockVarnode);
        when(mockFunction.getParameter(0)).thenReturn(mockParam);
        return mockFunction;
    }

    private AbsEnv mockAbsEnvWithSequence(KSet... sequence) {
        ALoc spALoc = ALoc.getSPALoc();
        KSet spKSet = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0x1000L))
                .insert(new AbsVal(Global.getInstance(), 0x2000L))
                .insert(new AbsVal(Global.getInstance(), 0x3000L));
        AbsEnv mockEnv = Mockito.mock(AbsEnv.class);
        AtomicInteger idx = new AtomicInteger(0);
        when(mockEnv.get(any(ALoc.class))).thenAnswer(invocation -> {
            ALoc arg = invocation.getArgument(0);
            if (arg.equals(spALoc)) {
                return spKSet;
            }
            return sequence[idx.getAndIncrement()];
        });
        return mockEnv;
    }

    @Test
    public void testGetParamKSetSkipsNullEntriesBeforeAndAfterNonNull() {
        Function func = mockStackParamFunction();
        KSet expected = new KSet(32).insert(new AbsVal(0x1111L));
        AbsEnv mockEnv = mockAbsEnvWithSequence(null, expected, null);

        KSet actual = CheckerBase.getParamKSet(func, 0, mockEnv);
        Assert.assertEquals(expected, actual);
    }

    @Test
    public void testGetParamKSetJoinsAcrossMiddleNullEntry() {
        Function func = mockStackParamFunction();
        KSet first = new KSet(32).insert(new AbsVal(0x1111L));
        KSet second = new KSet(32).insert(new AbsVal(0x2222L));
        AbsEnv mockEnv = mockAbsEnvWithSequence(first, null, second);

        KSet actual = CheckerBase.getParamKSet(func, 0, mockEnv);
        Assert.assertEquals(first.join(second), actual);
    }

    @Test
    public void testGetParamKSetAllNullReturnsBot() {
        Function func = mockStackParamFunction();
        AbsEnv mockEnv = mockAbsEnvWithSequence(null, null, null);

        KSet actual = CheckerBase.getParamKSet(func, 0, mockEnv);
        Assert.assertEquals(KSet.getBot(32), actual);
    }

    @Test
    public void testGetParamALocsAndKSetWithGhidraAbiAdapterSysV64RegAndStackAndThunk() throws Exception {
        ProgramBuilder pb = createSysV64Program("checkerbase_sysv64");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function targetFn;
        Function thunkFn;
        int txId = program.startTransaction("Setup SysV64 functions");
        boolean commit = false;
        try {
            DataType ptr = PointerDataType.dataType;
            targetFn = pb.createEmptyFunction("target_fn", "0x401100", 16, IntegerDataType.dataType);
            targetFn.updateFunction(
                    null,
                    new ParameterImpl(null, IntegerDataType.dataType, program),
                    List.of(
                            new ParameterImpl("a0", ptr, program),
                            new ParameterImpl("a1", ptr, program),
                            new ParameterImpl("a2", ptr, program),
                            new ParameterImpl("a3", ptr, program),
                            new ParameterImpl("a4", ptr, program),
                            new ParameterImpl("a5", ptr, program),
                            new ParameterImpl("a6", ptr, program)),
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.USER_DEFINED);
            thunkFn = pb.createEmptyFunction("thunk_target", "0x401200", 16, IntegerDataType.dataType);
            thunkFn.setThunkedFunction(targetFn);
            commit = true;
        } finally {
            program.endTransaction(txId, commit);
        }
        program.clearUndo();

        GhidraAbiAdapter abi = GhidraAbiAdapter.create(
                program, ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64));
        AbsEnv env = new AbsEnv();
        Local callerLocal = Local.getLocal(targetFn);
        ALoc spALoc = ALoc.getSPALoc();
        env.set(spALoc, new KSet(64).insert(new AbsVal(callerLocal, 0x100L)), true);

        Register rdi = program.getRegister("RDI");
        ALoc rdiALoc = ALoc.getALoc(Reg.getInstance(), rdi.getOffset(), 8);
        KSet expectedArg0 = new KSet(64).insert(new AbsVal(0xdeadbeefL));
        env.set(rdiALoc, expectedArg0, true);

        // 7th arg (index 6) is Stack[+8] at CALLEE_ENTRY -> Stack[+0] at PRE_CALL => callerLocal + 0x100
        ALoc arg6PreCallALoc = ALoc.getALoc(callerLocal, 0x100L, 8);
        KSet expectedArg6 = new KSet(64).insert(new AbsVal(0xcafebabeL));
        env.set(arg6PreCallALoc, expectedArg6, true);

        // Resolve directly and through thunk without mutating Program
        Assert.assertEquals(List.of(rdiALoc), CheckerBase.getParamALocs(thunkFn, 0, env, abi));
        Assert.assertEquals(expectedArg0, CheckerBase.getParamKSet(thunkFn, 0, env, abi));
        Assert.assertEquals(List.of(arg6PreCallALoc), CheckerBase.getParamALocs(thunkFn, 6, env, abi));
        Assert.assertEquals(expectedArg6, CheckerBase.getParamKSet(thunkFn, 6, env, abi));
        Assert.assertFalse("Read-only ABI parameter resolution must not dirty Program", program.isChanged());
        Assert.assertNull(program.getCurrentTransactionInfo());
    }

    @Test
    public void testGetParamKSetWithGhidraAbiAdapterWin64HomeSpace() throws Exception {
        ProgramBuilder pb = createWin64Program("checkerbase_win64");
        createExecutableMemory(pb, "0x140001000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Function fn;
        int txId = program.startTransaction("Setup Win64 function");
        boolean commit = false;
        try {
            fn = pb.createEmptyFunction("win64_fn", "0x140001100", 16, IntegerDataType.dataType);
            commit = true;
        } finally {
            program.endTransaction(txId, commit);
        }
        program.clearUndo();

        GhidraAbiAdapter abi = GhidraAbiAdapter.create(
                program, ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE64));
        AbsEnv env = new AbsEnv();
        Local local = Local.getLocal(fn);
        env.set(ALoc.getSPALoc(), new KSet(64).insert(new AbsVal(local, 0x200L)), true);

        // 5th arg (index 4) on Win64: +40 at CALLEE_ENTRY -> +32 at PRE_CALL (shadow/home space)
        ALoc arg4PreCallALoc = ALoc.getALoc(local, 0x220L, 8);
        KSet expectedArg4 = new KSet(64).insert(new AbsVal(0x5566L));
        env.set(arg4PreCallALoc, expectedArg4, true);

        // Unprototyped function falls back to PrototypeModel when allowAbiFallback = true
        Assert.assertTrue(CheckerBase.getParamALocs(fn, 4, env, abi, false).isEmpty());
        Assert.assertEquals(List.of(arg4PreCallALoc), CheckerBase.getParamALocs(fn, 4, env, abi, true));
        Assert.assertEquals(expectedArg4, CheckerBase.getParamKSet(fn, 4, env, abi, true));
        Assert.assertFalse(program.isChanged());
    }
}
