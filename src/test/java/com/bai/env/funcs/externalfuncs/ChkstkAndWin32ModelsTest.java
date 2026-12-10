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
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.Architecture;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.RunSession;
import com.bai.util.StringUtils;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.util.task.TaskMonitor;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Unit tests for {@link ChkstkFunction} and {@link Win32MemoryModels}.
 */
public class ChkstkAndWin32ModelsTest extends X86ProgramTestBase {

    private record PeHarness(
            ProgramBuilder builder,
            Program program,
            GhidraAbiAdapter abi,
            ReadOnlyRunContext runCtx,
            Context context,
            int ptrBytes) {}

    private PeHarness createPeHarness(String name, String profileId, boolean is64) throws Exception {
        ProgramBuilder pb = is64 ? createWin64Program(name) : createWin32Program(name);
        createExecutableMemory(pb, is64 ? "0x140001000" : "0x00401000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);

        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        String entryHex = is64 ? "0x140001000" : "0x401000";
        AnalysisConfig cfg = new AnalysisConfig(
                1,
                profileId,
                new AnalysisConfig.EntryPoint("ram", entryHex),
                StatusEnums.EntryMode.GENERIC,
                List.of(),
                List.of(),
                new ProfileManifest.AnalysisSettings(50, 3, 1024, 100000, false),
                manifest.defaults().limits());
        RunSession session = RunSession.create(manifest, cfg, true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, new FlatProgramAPI(program), new Architecture(program), abi, null,
                session, 50, 3, false, false);
        return new PeHarness(pb, program, abi, runCtx, Mockito.mock(Context.class), is64 ? 8 : 4);
    }

    private static ALoc regALoc(Program program, String name, int bytes) {
        return ALoc.getALoc(Reg.getInstance(), program.getRegister(name).getOffset(), bytes);
    }

    private static PcodeOp callTo(Function fn, long callAddrVal, int ptrBytes) {
        return new PcodeOp(
                new SequenceNumber(Utils.getDefaultAddress(callAddrVal), 0),
                PcodeOp.CALL,
                new Varnode[]{new Varnode(fn.getEntryPoint(), ptrBytes)},
                null);
    }

    @Test
    public void testChkstkPe64PreservesRspCallerSavedRegsAndLocals() throws Exception {
        PeHarness h = createPeHarness("chkstk_pe64", ProfileManifest.PROFILE_PE64, true);
        ExternalLocation extChkstk = h.builder().createExternalFunction("0x140002000", "ntdll.dll", "__chkstk");
        ExternalLocation extMingw = h.builder().createExternalFunction("0x140002010", "libgcc", "___chkstk_ms");
        Function chkstkFn = extChkstk.getFunction();
        Function mingwFn = extMingw.getFunction();

        Function callerFn = h.builder().createEmptyFunction("caller", "0x140001000", 0x40, null);
        Local local = Local.getLocal(callerFn);
        ALoc rsp = regALoc(h.program(), "RSP", 8);
        ALoc rax = regALoc(h.program(), "RAX", 8);
        ALoc rcx = regALoc(h.program(), "RCX", 8);
        ALoc rdx = regALoc(h.program(), "RDX", 8);
        ALoc r8 = regALoc(h.program(), "R8", 8);
        ALoc r9 = regALoc(h.program(), "R9", 8);
        ALoc savedLocal = ALoc.getALoc(local, -8L, 8);

        AbsEnv pre = new AbsEnv();
        pre.set(rsp, new KSet(64).insert(AbsVal.of(local, -0x20L)), true);
        pre.set(rax, new KSet(64).insert(AbsVal.of(0x2000L)), true);
        pre.set(rcx, new KSet(64).insert(AbsVal.of(0x1111L)), true);
        pre.set(rdx, new KSet(64).insert(AbsVal.of(0x2222L)), true);
        pre.set(r8, new KSet(64).insert(AbsVal.of(0x3333L)), true);
        pre.set(r9, new KSet(64).insert(AbsVal.of(0x4444L)), true);
        pre.set(savedLocal, new KSet(64).insert(AbsVal.of(0xdeadbeefL)), true);

        ChkstkFunction model = new ChkstkFunction();
        Assert.assertTrue(model.getMetadata().preservesCallerSaved());
        Assert.assertEquals(MemoryEffectClass.STACK_PROBE, model.getMetadata().memoryEffectClass());

        for (Function fn : List.of(chkstkFn, mingwFn)) {
            ModelTransferResult res = model.evaluate(
                    callTo(fn, 0x140001020L, 8), pre, new AbsEnv(), h.context(), fn, h.runCtx());
            AbsEnv out = res.outEnv();
            Assert.assertFalse(res.clobberedWritable());
            Assert.assertEquals(new KSet(64).insert(AbsVal.of(local, -0x20L)), out.get(rsp));
            Assert.assertEquals(new KSet(64).insert(AbsVal.of(0x1111L)), out.get(rcx));
            Assert.assertEquals(new KSet(64).insert(AbsVal.of(0x2222L)), out.get(rdx));
            Assert.assertEquals(new KSet(64).insert(AbsVal.of(0x3333L)), out.get(r8));
            Assert.assertEquals(new KSet(64).insert(AbsVal.of(0x4444L)), out.get(r9));
            Assert.assertEquals(new KSet(64).insert(AbsVal.of(0xdeadbeefL)), out.get(savedLocal));
        }
        Assert.assertFalse(h.program().isChanged());
    }

    @Test
    public void testChkstkPe32AdjustsEspForMsvcProbeAndPreservesRegisters() throws Exception {
        PeHarness h = createPeHarness("chkstk_pe32", ProfileManifest.PROFILE_PE32, false);
        ExternalLocation extAlloca = h.builder().createExternalFunction("0x00402000", "MSVCRT.dll", "_alloca_probe");
        ExternalLocation extMingw = h.builder().createExternalFunction("0x00402010", "libgcc", "___chkstk_ms");

        Function callerFn = h.builder().createEmptyFunction("caller", "0x00401000", 0x40, null);
        Local local = Local.getLocal(callerFn);
        ALoc esp = regALoc(h.program(), "ESP", 4);
        ALoc eax = regALoc(h.program(), "EAX", 4);
        ALoc ecx = regALoc(h.program(), "ECX", 4);
        ALoc edx = regALoc(h.program(), "EDX", 4);

        AbsEnv pre = new AbsEnv();
        pre.set(esp, new KSet(32).insert(AbsVal.of(local, -0x10L)), true);
        pre.set(eax, new KSet(32).insert(AbsVal.of(0x100L)), true);
        pre.set(ecx, new KSet(32).insert(AbsVal.of(0xaaaL)), true);
        pre.set(edx, new KSet(32).insert(AbsVal.of(0xbbbL)), true);

        ChkstkFunction model = new ChkstkFunction();
        ModelTransferResult msvcRes = model.evaluate(
                callTo(extAlloca.getFunction(), 0x00401020L, 4), pre, new AbsEnv(), h.context(),
                extAlloca.getFunction(), h.runCtx());
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(local, -0x110L)), msvcRes.outEnv().get(esp));
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(0xaaaL)), msvcRes.outEnv().get(ecx));
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(0xbbbL)), msvcRes.outEnv().get(edx));

        ModelTransferResult mingwRes = model.evaluate(
                callTo(extMingw.getFunction(), 0x00401030L, 4), pre, new AbsEnv(), h.context(),
                extMingw.getFunction(), h.runCtx());
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(local, -0x10L)), mingwRes.outEnv().get(esp));
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(0xaaaL)), mingwRes.outEnv().get(ecx));
    }

    @Test
    public void testWin32HeapVirtualGlobalLocalAllocAndFreeModels() throws Exception {
        PeHarness h = createPeHarness("win32_allocs_pe64", ProfileManifest.PROFILE_PE64, true);
        ALoc rcx = regALoc(h.program(), "RCX", 8);
        ALoc rdx = regALoc(h.program(), "RDX", 8);
        ALoc r8 = regALoc(h.program(), "R8", 8);
        ALoc r9 = regALoc(h.program(), "R9", 8);
        ALoc rax = regALoc(h.program(), "RAX", 8);
        ALoc eax = regALoc(h.program(), "EAX", 4);
        ALoc ecx = regALoc(h.program(), "ECX", 4);
        ALoc edx = regALoc(h.program(), "EDX", 4);

        FunctionModelManager.initAll();
        List<ExternalFunctionBase> win32Models = Win32MemoryModels.allModels();
        Set<String> allRegistered = new HashSet<>();
        for (ExternalFunctionBase m : win32Models) {
            allRegistered.addAll(m.getSymbols());
        }
        for (String expected : List.of(
                "HeapAlloc", "HeapReAlloc", "HeapFree", "HeapSize",
                "VirtualAlloc", "VirtualFree", "GlobalAlloc", "GlobalFree",
                "LocalAlloc", "LocalFree", "GetProcessHeap",
                "lstrcpyA", "lstrcpynA", "lstrlenA", "lstrcatA",
                "GetEnvironmentVariableA", "CopyMemory", "RtlCopyMemory",
                "ZeroMemory", "RtlZeroMemory", "MoveMemory", "RtlMoveMemory")) {
            Assert.assertTrue("Missing Win32 model for " + expected, allRegistered.contains(expected));
            Assert.assertNotNull("Manager missing " + expected,
                    FunctionModelManager.getExternalFunction(expected));
        }
        Assert.assertNotNull(FunctionModelManager.getExternalFunction("__chkstk"));

        // 1. GetProcessHeap
        Function fnGetHeap = h.builder().createExternalFunction(
                "0x140002000", "KERNEL32.dll", "GetProcessHeap").getFunction();
        ModelTransferResult gphRes = FunctionModelManager.getExternalFunction(fnGetHeap)
                .evaluate(callTo(fnGetHeap, 0x140001010L, 8), new AbsEnv(), new AbsEnv(),
                        h.context(), fnGetHeap, h.runCtx());
        KSet heapHandle = gphRes.outEnv().get(rax);
        Assert.assertFalse(heapHandle.isBot());

        // 2. HeapAlloc(hHeap, HEAP_ZERO_MEMORY=0x08, 16)
        Function fnHeapAlloc = h.builder().createExternalFunction(
                "0x140002010", "KERNEL32.dll", "HeapAlloc").getFunction();
        AbsEnv preAlloc = new AbsEnv();
        preAlloc.set(rcx, heapHandle, true);
        preAlloc.set(edx, new KSet(32).insert(AbsVal.of(0x08L)), true);
        preAlloc.set(r8, new KSet(64).insert(AbsVal.of(16L)), true);
        ModelTransferResult allocRes = FunctionModelManager.getExternalFunction(fnHeapAlloc)
                .evaluate(callTo(fnHeapAlloc, 0x140001020L, 8), preAlloc, new AbsEnv(),
                        h.context(), fnHeapAlloc, h.runCtx());
        KSet allocRet = allocRes.outEnv().get(rax);
        Assert.assertTrue(allocRet.getInnerSet().contains(AbsVal.of(Global.getInstance(), 0L)));
        Heap heap1 = extractHeap(allocRet);
        Assert.assertNotNull(heap1);
        Assert.assertEquals(LifetimeState.ALLOCATED, allocRes.outEnv().getHeapStateMap().get(heap1).state());
        Assert.assertEquals(16L, allocRes.outEnv().getHeapStateMap().get(heap1).knownSize());
        Assert.assertEquals(new KSet(8).insert(AbsVal.of(0L)),
                allocRes.outEnv().get(ALoc.getALoc(heap1, 0L, 1)));

        // 3. HeapSize(hHeap, 0, heap1) -> 16
        Function fnHeapSize = h.builder().createExternalFunction(
                "0x140002020", "KERNEL32.dll", "HeapSize").getFunction();
        AbsEnv preSize = new AbsEnv(allocRes.outEnv());
        preSize.set(rcx, heapHandle, true);
        preSize.set(edx, new KSet(32).insert(AbsVal.of(0L)), true);
        preSize.set(r8, new KSet(64).insert(AbsVal.of(heap1, 0L)), true);
        ModelTransferResult sizeRes = FunctionModelManager.getExternalFunction(fnHeapSize)
                .evaluate(callTo(fnHeapSize, 0x140001030L, 8), preSize, new AbsEnv(),
                        h.context(), fnHeapSize, h.runCtx());
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(16L)), sizeRes.outEnv().get(rax));

        // 4. HeapReAlloc(hHeap, HEAP_ZERO_MEMORY=0x08, heap1, 32)
        Function fnHeapReAlloc = h.builder().createExternalFunction(
                "0x140002030", "KERNEL32.dll", "HeapReAlloc").getFunction();
        AbsEnv preRealloc = new AbsEnv(allocRes.outEnv());
        preRealloc.set(ALoc.getALoc(heap1, 0L, 4), new KSet(32).insert(AbsVal.of(0x41424344L)), true);
        preRealloc.set(rcx, heapHandle, true);
        preRealloc.set(edx, new KSet(32).insert(AbsVal.of(0x08L)), true);
        preRealloc.set(r8, new KSet(64).insert(AbsVal.of(heap1, 0L)), true);
        preRealloc.set(r9, new KSet(64).insert(AbsVal.of(32L)), true);
        ModelTransferResult reallocRes = FunctionModelManager.getExternalFunction(fnHeapReAlloc)
                .evaluate(callTo(fnHeapReAlloc, 0x140001040L, 8), preRealloc, new AbsEnv(),
                        h.context(), fnHeapReAlloc, h.runCtx());
        Heap heap2 = extractHeap(reallocRes.outEnv().get(rax));
        Assert.assertNotNull(heap2);
        Assert.assertEquals(32L, reallocRes.outEnv().getHeapStateMap().get(heap2).knownSize());
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(0x41424344L)),
                reallocRes.outEnv().get(ALoc.getALoc(heap2, 0L, 4)));
        Assert.assertEquals(new KSet(8).insert(AbsVal.of(0L)),
                reallocRes.outEnv().get(ALoc.getALoc(heap2, 20L, 1)));

        // 5. HeapFree(hHeap, 0, heap2) -> FREED
        Function fnHeapFree = h.builder().createExternalFunction(
                "0x140002040", "KERNEL32.dll", "HeapFree").getFunction();
        AbsEnv preFree = new AbsEnv(reallocRes.outEnv());
        preFree.set(rcx, heapHandle, true);
        preFree.set(edx, new KSet(32).insert(AbsVal.of(0L)), true);
        preFree.set(r8, new KSet(64).insert(AbsVal.of(heap2, 0L)), true);
        ModelTransferResult freeRes = FunctionModelManager.getExternalFunction(fnHeapFree)
                .evaluate(callTo(fnHeapFree, 0x140001050L, 8), preFree, new AbsEnv(),
                        h.context(), fnHeapFree, h.runCtx());
        Assert.assertEquals(LifetimeState.FREED, freeRes.outEnv().getHeapStateMap().get(heap2).state());
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(1L)), freeRes.outEnv().get(eax));

        // 6. VirtualAlloc/VirtualFree, GlobalAlloc/GlobalFree, LocalAlloc/LocalFree
        Function fnVirtualAlloc = h.builder().createExternalFunction(
                "0x140002050", "KERNEL32.dll", "VirtualAlloc").getFunction();
        Function fnVirtualFree = h.builder().createExternalFunction(
                "0x140002060", "KERNEL32.dll", "VirtualFree").getFunction();
        AbsEnv preVa = new AbsEnv();
        preVa.set(rcx, new KSet(64).insert(AbsVal.of(0L)), true);
        preVa.set(rdx, new KSet(64).insert(AbsVal.of(4096L)), true);
        preVa.set(regALoc(h.program(), "R8", 4), new KSet(32).insert(AbsVal.of(0x1000L)), true);
        preVa.set(regALoc(h.program(), "R9", 4), new KSet(32).insert(AbsVal.of(0x04L)), true);
        ModelTransferResult vaRes = FunctionModelManager.getExternalFunction(fnVirtualAlloc)
                .evaluate(callTo(fnVirtualAlloc, 0x140001060L, 8), preVa, new AbsEnv(),
                        h.context(), fnVirtualAlloc, h.runCtx());
        Heap vaHeap = extractHeap(vaRes.outEnv().get(rax));
        Assert.assertNotNull(vaHeap);
        Assert.assertEquals(4096L, vaRes.outEnv().getHeapStateMap().get(vaHeap).knownSize());
        AbsEnv preVf = new AbsEnv(vaRes.outEnv());
        preVf.set(rcx, new KSet(64).insert(AbsVal.of(vaHeap, 0L)), true);
        preVf.set(rdx, new KSet(64).insert(AbsVal.of(0L)), true);
        preVf.set(regALoc(h.program(), "R8", 4), new KSet(32).insert(AbsVal.of(0x8000L)), true);
        ModelTransferResult vfRes = FunctionModelManager.getExternalFunction(fnVirtualFree)
                .evaluate(callTo(fnVirtualFree, 0x140001070L, 8), preVf, new AbsEnv(),
                        h.context(), fnVirtualFree, h.runCtx());
        Assert.assertEquals(LifetimeState.FREED, vfRes.outEnv().getHeapStateMap().get(vaHeap).state());

        Function fnGlobalAlloc = h.builder().createExternalFunction(
                "0x140002070", "KERNEL32.dll", "GlobalAlloc").getFunction();
        Function fnGlobalFree = h.builder().createExternalFunction(
                "0x140002080", "KERNEL32.dll", "GlobalFree").getFunction();
        AbsEnv preGa = new AbsEnv();
        preGa.set(ecx, new KSet(32).insert(AbsVal.of(0x40L)), true);
        preGa.set(rdx, new KSet(64).insert(AbsVal.of(12L)), true);
        ModelTransferResult gaRes = FunctionModelManager.getExternalFunction(fnGlobalAlloc)
                .evaluate(callTo(fnGlobalAlloc, 0x140001080L, 8), preGa, new AbsEnv(),
                        h.context(), fnGlobalAlloc, h.runCtx());
        Heap gaHeap = extractHeap(gaRes.outEnv().get(rax));
        Assert.assertNotNull(gaHeap);
        Assert.assertEquals(new KSet(8).insert(AbsVal.of(0L)),
                gaRes.outEnv().get(ALoc.getALoc(gaHeap, 0L, 1)));
        AbsEnv preGf = new AbsEnv(gaRes.outEnv());
        preGf.set(rcx, new KSet(64).insert(AbsVal.of(gaHeap, 0L)), true);
        ModelTransferResult gfRes = FunctionModelManager.getExternalFunction(fnGlobalFree)
                .evaluate(callTo(fnGlobalFree, 0x140001090L, 8), preGf, new AbsEnv(),
                        h.context(), fnGlobalFree, h.runCtx());
        Assert.assertEquals(LifetimeState.FREED, gfRes.outEnv().getHeapStateMap().get(gaHeap).state());
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(0L)), gfRes.outEnv().get(rax));

        Function fnLocalAlloc = h.builder().createExternalFunction(
                "0x140002090", "KERNEL32.dll", "LocalAlloc").getFunction();
        Function fnLocalFree = h.builder().createExternalFunction(
                "0x1400020a0", "KERNEL32.dll", "LocalFree").getFunction();
        ModelTransferResult laRes = FunctionModelManager.getExternalFunction(fnLocalAlloc)
                .evaluate(callTo(fnLocalAlloc, 0x1400010a0L, 8), preGa, new AbsEnv(),
                        h.context(), fnLocalAlloc, h.runCtx());
        Heap laHeap = extractHeap(laRes.outEnv().get(rax));
        Assert.assertNotNull(laHeap);
        AbsEnv preLf = new AbsEnv(laRes.outEnv());
        preLf.set(rcx, new KSet(64).insert(AbsVal.of(laHeap, 0L)), true);
        ModelTransferResult lfRes = FunctionModelManager.getExternalFunction(fnLocalFree)
                .evaluate(callTo(fnLocalFree, 0x1400010b0L, 8), preLf, new AbsEnv(),
                        h.context(), fnLocalFree, h.runCtx());
        Assert.assertEquals(LifetimeState.FREED, lfRes.outEnv().getHeapStateMap().get(laHeap).state());
    }

    @Test
    public void testWin32StringEnvRtlMemoryAndPe32StdcallMetadata() throws Exception {
        PeHarness h = createPeHarness("win32_pe32", ProfileManifest.PROFILE_PE32, false);
        FunctionModelManager.initAll();

        ExternalFunctionBase impHeapAlloc = FunctionModelManager.getExternalFunction("__imp__HeapAlloc@12");
        Assert.assertNotNull(impHeapAlloc);
        ModelMetadata md = impHeapAlloc.getMetadata();
        Assert.assertTrue(md.isQualifiedFor(ProfileManifest.PROFILE_PE32));
        Assert.assertEquals("__stdcall", md.effectiveCallingConvention(h.abi()));

        // Verify PE32 __stdcall argument resolution for lstrcpyA(dst, src) on stack
        Function fnLstrcpyA = h.builder().createExternalFunction(
                "0x00402000", "KERNEL32.dll", "__imp__lstrcpyA@8").getFunction();
        ExternalFunctionBase lstrcpyA = FunctionModelManager.getExternalFunction(fnLstrcpyA);
        Assert.assertNotNull(lstrcpyA);
        Assert.assertEquals("__stdcall", lstrcpyA.getMetadata().effectiveCallingConvention(h.abi()));

        Function callerFn = h.builder().createEmptyFunction("caller", "0x00401000", 0x40, null);
        Local spLocal = Local.getLocal(callerFn);
        ALoc esp = regALoc(h.program(), "ESP", 4);
        PrototypeModel stdcall = h.abi().resolveCallingConvention(fnLstrcpyA, "__stdcall").prototypeModel();
        VariableStorage s0 = h.abi().getParameterStorage(stdcall, 0, PointerDataType.dataType, CallStage.AT_CALL_OP);
        VariableStorage s1 = h.abi().getParameterStorage(stdcall, 1, PointerDataType.dataType, CallStage.AT_CALL_OP);
        Heap dst = Heap.getHeap(Utils.getDefaultAddress(0x00401000), h.context());
        Heap src = Heap.getHeap(Utils.getDefaultAddress(0x00401008), h.context());

        AbsEnv preStr = new AbsEnv();
        preStr.set(esp, new KSet(32).insert(AbsVal.of(spLocal, -0x20L)), true);
        preStr.set(ALoc.getALoc(spLocal, -0x20L + s0.getLastVarnode().getOffset(), 4),
                new KSet(32).insert(AbsVal.of(dst, 0L)), true);
        preStr.set(ALoc.getALoc(spLocal, -0x20L + s1.getLastVarnode().getOffset(), 4),
                new KSet(32).insert(AbsVal.of(src, 0L)), true);
        preStr.set(ALoc.getALoc(src, 0L, 4), new KSet(32).insert(AbsVal.of(0x006968L)), true);

        ModelTransferResult copyRes = lstrcpyA.evaluate(
                callTo(fnLstrcpyA, 0x00401020L, 4), preStr, new AbsEnv(), h.context(), fnLstrcpyA, h.runCtx());
        Assert.assertEquals("hi", StringUtils.getString(AbsVal.of(dst, 0L), copyRes.outEnv()));
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(dst, 0L)),
                copyRes.outEnv().get(regALoc(h.program(), "EAX", 4)));

        // lstrlenA
        Function fnLstrlenA = h.builder().createExternalFunction(
                "0x00402010", "KERNEL32.dll", "lstrlenA").getFunction();
        AbsEnv preLen = new AbsEnv(copyRes.outEnv());
        preLen.set(esp, new KSet(32).insert(AbsVal.of(spLocal, -0x20L)), true);
        preLen.set(ALoc.getALoc(spLocal, -0x20L + s0.getLastVarnode().getOffset(), 4),
                new KSet(32).insert(AbsVal.of(dst, 0L)), true);
        ModelTransferResult lenRes = FunctionModelManager.getExternalFunction(fnLstrlenA)
                .evaluate(callTo(fnLstrlenA, 0x00401030L, 4), preLen, new AbsEnv(),
                        h.context(), fnLstrlenA, h.runCtx());
        Assert.assertEquals(new KSet(32).insert(AbsVal.of(2L)),
                lenRes.outEnv().get(regALoc(h.program(), "EAX", 4)));

        // GetEnvironmentVariableA(lpName, lpBuffer, nSize) taints lpBuffer (param 1)
        Function fnGetEnvVar = h.builder().createExternalFunction(
                "0x00402020", "KERNEL32.dll", "GetEnvironmentVariableA").getFunction();
        Address envCallAddr = Utils.getDefaultAddress(0x00401040L);
        AbsEnv preEnvVar = new AbsEnv();
        preEnvVar.set(esp, new KSet(32).insert(AbsVal.of(spLocal, -0x20L)), true);
        preEnvVar.set(ALoc.getALoc(spLocal, -0x20L + s0.getLastVarnode().getOffset(), 4),
                new KSet(32).insert(AbsVal.of(src, 0L)), true);
        preEnvVar.set(ALoc.getALoc(spLocal, -0x20L + s1.getLastVarnode().getOffset(), 4),
                new KSet(32).insert(AbsVal.of(dst, 0L)), true);
        ModelTransferResult envVarRes = FunctionModelManager.getExternalFunction(fnGetEnvVar)
                .evaluate(callTo(fnGetEnvVar, 0x00401040L, 4), preEnvVar, new AbsEnv(),
                        h.context(), fnGetEnvVar, h.runCtx());
        int expectedOrigin = TaintMap.getProvenance(envCallAddr, h.context(), fnGetEnvVar)
                .knownOriginIds().iterator().next();
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT,
                envVarRes.outEnv().get(ALoc.getALoc(dst, 0L, 1)).getProvenance().contains(expectedOrigin));

        // ZeroMemory / RtlZeroMemory, CopyMemory / RtlCopyMemory, MoveMemory / RtlMoveMemory
        Assert.assertNotNull(FunctionModelManager.getExternalFunction("RtlCopyMemory"));
        Assert.assertNotNull(FunctionModelManager.getExternalFunction("RtlZeroMemory"));
        Assert.assertNotNull(FunctionModelManager.getExternalFunction("RtlMoveMemory"));
        Assert.assertNotNull(FunctionModelManager.getExternalFunction("lstrcpynA"));
        Assert.assertNotNull(FunctionModelManager.getExternalFunction("lstrcatA"));
    }

    private static Heap extractHeap(KSet kSet) {
        for (AbsVal v : kSet) {
            if (v.getRegion() instanceof Heap heap) {
                return heap;
            }
        }
        return null;
    }
}
