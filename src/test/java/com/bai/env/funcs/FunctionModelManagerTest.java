package com.bai.env.funcs;

import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.funcs.externalfuncs.MallocFunction;
import com.bai.env.funcs.externalfuncs.MemcpyFunction;
import com.bai.env.funcs.externalfuncs.SscanfFunction;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.ExternalLocation;
import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for {@link FunctionModelManager} symbol normalization, read-only lookup,
 * and {@code Program} non-mutation invariants.
 */
public class FunctionModelManagerTest extends X86ProgramTestBase {

    @Test
    public void testSymbolNormalizationAndReadOnlyLookup() throws Exception {
        FunctionModelManager.initAll();

        Assert.assertEquals("malloc", FunctionModelManager.normalizeSymbolName("__imp_malloc"));
        Assert.assertEquals("malloc", FunctionModelManager.normalizeSymbolName("__imp__malloc"));
        Assert.assertEquals("HeapAlloc", FunctionModelManager.normalizeSymbolName("__imp__HeapAlloc@12"));
        Assert.assertEquals("VirtualAlloc", FunctionModelManager.normalizeSymbolName("_imp__VirtualAlloc@16"));
        Assert.assertEquals("HeapFree", FunctionModelManager.normalizeSymbolName("KERNEL32.dll::HeapFree"));
        Assert.assertEquals("free", FunctionModelManager.normalizeSymbolName("_free"));
        Assert.assertEquals("malloc", FunctionModelManager.normalizeSymbolName("malloc@@GLIBC_2.2.5"));
        Assert.assertEquals("printf", FunctionModelManager.normalizeSymbolName("printf@PLT"));
        Assert.assertEquals("memcpy", FunctionModelManager.normalizeSymbolName("__memcpy_chk"));
        Assert.assertEquals("strcpy", FunctionModelManager.normalizeSymbolName("__strcpy_chk"));
        Assert.assertEquals("___chkstk_ms", FunctionModelManager.normalizeSymbolName("___chkstk_ms"));
        Assert.assertEquals("__chkstk", FunctionModelManager.normalizeSymbolName("__chkstk"));
        Assert.assertEquals("_chkstk", FunctionModelManager.normalizeSymbolName("_chkstk"));
        Assert.assertEquals("_alloca_probe", FunctionModelManager.normalizeSymbolName("_alloca_probe"));
        Assert.assertEquals("__isoc99_sscanf", FunctionModelManager.normalizeSymbolName("__isoc99_sscanf"));
        Assert.assertEquals("strdup", FunctionModelManager.normalizeSymbolName("_strdup"));
        Assert.assertEquals("read", FunctionModelManager.normalizeSymbolName("_read"));
        Assert.assertEquals("malloc_usable_size", FunctionModelManager.normalizeSymbolName("_msize"));
        Assert.assertEquals("mingw_helper", FunctionModelManager.normalizeSymbolName("___mingw_helper"));

        Assert.assertTrue(FunctionModelManager.getExternalFunction("__imp__malloc") instanceof MallocFunction);
        Assert.assertTrue(FunctionModelManager.getExternalFunction("malloc@@GLIBC_2.2.5") instanceof MallocFunction);
        Assert.assertTrue(FunctionModelManager.getExternalFunction("__memcpy_chk") instanceof MemcpyFunction);
        Assert.assertTrue(FunctionModelManager.getExternalFunction("__isoc99_sscanf") instanceof SscanfFunction);
        Assert.assertNull("wcslen must not be mapped to qualified StrlenFunction",
                FunctionModelManager.getExternalFunction("wcslen"));

        // Read-only Function lookup across PE32 thunk without mutating Program
        ProgramBuilder pb = createWin32Program("norm_pe32");
        createExecutableMemory(pb, "0x00401000", 0x1000);
        ExternalLocation extMalloc = pb.createExternalFunction("0x00402000", "msvcrt.dll", "_malloc");
        Function mallocFn = extMalloc.getFunction();
        Program program = pb.getProgram();
        int tx = program.startTransaction("Create thunk");
        Function thunkFn = program.getFunctionManager().createThunkFunction(
                "__imp__malloc",
                program.getGlobalNamespace(),
                program.getAddressFactory().getDefaultAddressSpace().getAddress(0x00401010),
                new ghidra.program.model.address.AddressSet(
                        program.getAddressFactory().getDefaultAddressSpace().getAddress(0x00401010)),
                mallocFn,
                ghidra.program.model.symbol.SourceType.USER_DEFINED);
        program.endTransaction(tx, true);
        program.clearUndo();

        ExternalFunctionBase resolved = FunctionModelManager.getExternalFunction(thunkFn);
        Assert.assertTrue(resolved instanceof MallocFunction);

        // Address mapping override takes precedence without touching Program
        Address customAddr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x00401050);
        Function customFn = pb.createEmptyFunction("sub_401050", "0x00401050", 0x10, null);
        FunctionModelManager.mapAddress2Symbol(customAddr, "__imp__memcpy@12");
        Assert.assertTrue(FunctionModelManager.getExternalFunction(customFn) instanceof MemcpyFunction);
        Assert.assertFalse("Read-only lookup must not dirty Program", program.isChanged());
    }
}
