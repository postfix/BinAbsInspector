package com.bai.dep;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.when;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.AnalysisReport.CapabilityStatus;
import com.bai.contract.AnalysisReport.DependenciesSection;
import com.bai.contract.AnalysisReport.SliceResultEntry;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.SliceSeedSelector;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DependencyKind;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.FactOrigin;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.QualificationStatus;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.ClobberState;
import com.bai.env.Context;
import com.bai.env.ContextTransitionTable;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.Unique;
import com.bai.solver.CFG;
import com.bai.solver.CallGraph;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.solver.UnresolvedControlFlowLedger;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import java.math.BigInteger;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Unit tests for S01, S03, S04, S05, and S06 in {@link NativeDependencyExtractor} and {@link SliceService}.
 */
public class NativeDataAndMemorySliceTest extends X86ProgramTestBase {

    private static PcodeOp makeOp(Address addr, int ordinal, int opcode, Varnode[] inputs, Varnode output) {
        return new PcodeOp(new SequenceNumber(addr, ordinal), opcode, inputs, output);
    }

    private static Instruction mockInstruction(PcodeOp... ops) {
        Instruction inst = Mockito.mock(Instruction.class);
        when(inst.getPcode(true)).thenReturn(ops);
        return inst;
    }

    private static Context getOrCreateContext(Context prev, Address callSite, Function fn) {
        return Context.getContext(prev, callSite, fn);
    }

    private static FrozenNativeFacts freezeFacts(
            Program program,
            ProfileManifest manifest,
            Function entryFn,
            Context entryCtx,
            Map<Function, CFG> cfgs,
            FrozenPcodeView pcodeView,
            ResolvedCallSiteIndex callIndex,
            RunSession session) {
        GhidraAbiAdapter abi = manifest != null
                ? GhidraAbiAdapter.create(program, manifest)
                : GhidraAbiAdapter.createLegacy(program);
        if (session != null) {
            session.setAbiAdapter(abi);
        }
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program,
                GlobalState.flatAPI,
                GlobalState.arch,
                abi,
                pcodeView,
                session,
                50,
                3,
                false,
                false);
        CallGraph callGraph = CallGraph.fromNativeTransitions(entryFn, Map.of());
        return FrozenNativeFacts.freeze(
                session,
                pcodeView,
                callGraph,
                entryFn,
                entryCtx,
                cfgs,
                callIndex,
                new UnresolvedControlFlowLedger(),
                runCtx);
    }

    @Test
    public void testByteIntervalRegisterSplittingAndUniqueSlicing() throws Exception {
        ProgramBuilder pb = createSysV64Program("reg_split");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Function fn = pb.createEmptyFunction("reg_split_fn", "0x401000", 0x40, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace uniq = program.getAddressFactory().getUniqueSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode rax = new Varnode(reg.getAddress(0), 8);
        Varnode al = new Varnode(reg.getAddress(0), 1);
        Varnode eax = new Varnode(reg.getAddress(0), 4);
        Varnode rbx = new Varnode(reg.getAddress(0x18), 8);
        Varnode u0 = new Varnode(uniq.getAddress(0x100), 8);
        Varnode cWide = new Varnode(cnst.getAddress(0x11223344L), 8);
        Varnode cByte = new Varnode(cnst.getAddress(0x99L), 1);
        Varnode cDword = new Varnode(cnst.getAddress(0x5566L), 4);
        Varnode cOne = new Varnode(cnst.getAddress(1L), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        // a0: RAX = 0x11223344
        instMap.put(a0, mockInstruction(makeOp(a0, 0, PcodeOp.COPY, new Varnode[] {cWide}, rax)));
        // a1: AL = 0x99 (overwrites byte [0, 1), preserving [1, 8) of RAX from a0!)
        instMap.put(a1, mockInstruction(makeOp(a1, 0, PcodeOp.COPY, new Varnode[] {cByte}, al)));
        // a2: u0 = RAX + 1; RBX = u0
        instMap.put(a2, mockInstruction(
                makeOp(a2, 0, PcodeOp.INT_ADD, new Varnode[] {rax, cOne}, u0),
                makeOp(a2, 1, PcodeOp.COPY, new Varnode[] {u0}, rbx)));
        // a3: EAX = 0x5566 (kills AL at a1 and [1,4) of a0, preserving [4,8) of a0); RETURN RAX
        instMap.put(a3, mockInstruction(
                makeOp(a3, 0, PcodeOp.COPY, new Varnode[] {cDword}, eax),
                makeOp(a3, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a1, a2);
        cfg.addEdge(a2, a3);

        Context ctx = Context.getEntryContext(fn);
        AbsEnv env = new AbsEnv();
        ctx.setValueBefore(a0, env);
        ctx.setValueBefore(a1, env);
        ctx.setValueBefore(a2, env);
        ctx.setValueBefore(a3, env);

        FrozenNativeFacts facts = freezeFacts(
                program, null, fn, ctx, Map.of(fn, cfg), pcodeView, new ResolvedCallSiteIndex(), null);

        SliceService service = new SliceService(facts);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
        NativeOpId opA0 = FrozenPcodeView.nativeOpId(a0, 0);
        NativeOpId opA1 = FrozenPcodeView.nativeOpId(a1, 0);
        NativeOpId opA2Add = FrozenPcodeView.nativeOpId(a2, 0);
        NativeOpId opA2Copy = FrozenPcodeView.nativeOpId(a2, 1);
        NativeOpId opA3Copy = FrozenPcodeView.nativeOpId(a3, 0);
        NativeOpId opA3Ret = FrozenPcodeView.nativeOpId(a3, 1);

        // Backward slice from a2_copy (RBX = u0) must traverse DATA_UNIQUE to a2_add, and DATA_REG to BOTH a0 & a1.
        SliceResultEntry sliceA2 = service.slice(new SliceService.SliceRequest(
                "reg-split-1", null, opA2Copy, ScopeId.context(ctxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.COMPLETE, sliceA2.assessment());
        assertEquals(Set.of(opA0, opA1, opA2Add, opA2Copy), Set.copyOf(sliceA2.members()));
        assertTrue(sliceA2.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_UNIQUE));
        assertTrue(sliceA2.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_REG));

        // Backward slice from a3_ret (RETURN RAX) must see a3_copy (EAX [0,4)) AND a0 (RAX [4,8)),
        // but NOT a1 (AL [0,1) was completely killed by EAX [0,4)).
        SliceResultEntry sliceRet = service.slice(new SliceService.SliceRequest(
                "reg-split-2", null, opA3Ret, ScopeId.context(ctxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertEquals(Set.of(opA0, opA3Copy, opA3Ret), Set.copyOf(sliceRet.members()));
        assertFalse("AL def at a1 was killed by EAX def at a3", sliceRet.members().contains(opA1));
    }

    @Test
    public void testChkstkFunctionPreservesCallerSavedArgRegsAndLocals() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createWin64Program("chkstk_preserves");
        createExecutableMemory(pb, "0x140001000", 0x200);
        Program program = pb.getProgram();
        bindGlobalState(program);

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE64);
        Address a0 = pb.addr("0x140001000");
        Address a1 = pb.addr("0x140001010");
        Address a2 = pb.addr("0x140001020");
        Address a3 = pb.addr("0x140001030");
        Address aChkstk = pb.addr("0x140001100");

        Function caller = pb.createEmptyFunction("caller", "0x140001000", 0x60, IntegerDataType.dataType);
        Function chkstk = pb.createEmptyFunction("__chkstk", "0x140001100", 0x10, null);
        int txId = program.startTransaction("external chkstk");
        try {
            ExternalLocation ext = program.getExternalManager().addExtFunction(
                    "ntdll.dll", "__chkstk", null, SourceType.IMPORTED);
            chkstk.setThunkedFunction(ext.getFunction());
        } finally {
            program.endTransaction(txId, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode rcx = new Varnode(reg.getAddress(program.getRegister("RCX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode rbp = new Varnode(reg.getAddress(program.getRegister("RBP").getOffset()), 8);
        Varnode rdx = new Varnode(reg.getAddress(program.getRegister("RDX").getOffset()), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode val42 = new Varnode(cnst.getAddress(42), 8);
        Varnode probeSz = new Varnode(cnst.getAddress(0x2000), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        // a0: RCX = 42; STORE [RBP] = 42
        instMap.put(a0, mockInstruction(
                makeOp(a0, 0, PcodeOp.COPY, new Varnode[] {val42}, rcx),
                makeOp(a0, 1, PcodeOp.STORE, new Varnode[] {ramId, rbp, val42}, null)));
        // a1: RAX = 0x2000; CALL __chkstk
        instMap.put(a1, mockInstruction(
                makeOp(a1, 0, PcodeOp.COPY, new Varnode[] {probeSz}, rax),
                makeOp(a1, 1, PcodeOp.CALL, new Varnode[] {new Varnode(aChkstk, 8)}, null)));
        // a2: RDX = RCX; RAX = LOAD [RBP]
        instMap.put(a2, mockInstruction(
                makeOp(a2, 0, PcodeOp.COPY, new Varnode[] {rcx}, rdx),
                makeOp(a2, 1, PcodeOp.LOAD, new Varnode[] {ramId, rbp}, rax)));
        instMap.put(a3, mockInstruction(makeOp(a3, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(caller);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a1, a2);
        cfg.addEdge(a2, a3);

        Local callerLocal = Local.getLocal(caller);
        AbsEnv env = new AbsEnv();
        ALoc rbpLoc = ALoc.getALoc(Reg.getInstance(), program.getRegister("RBP").getOffset(), 8);
        env.set(rbpLoc, new KSet(64).insert(AbsVal.of(callerLocal, -16L)), true);
        env.set(ALoc.getSPALoc(), new KSet(64).insert(AbsVal.of(callerLocal, callerLocal.getBase())), true);

        Context ctx = Context.getEntryContext(caller);
        ctx.setValueBefore(a0, env);
        ctx.setValueBefore(a1, env);
        ctx.setValueBefore(a2, env);
        ctx.setValueBefore(a3, env);

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        callIndex.record(ctx, FrozenPcodeView.nativeOpId(a1, 1), chkstk, null, "__chkstk", false, false, true);

        FrozenNativeFacts facts = freezeFacts(
                program, manifest, caller, ctx, Map.of(caller, cfg), pcodeView, callIndex, null);

        SliceService service = new SliceService(facts);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
        NativeOpId defRcx = FrozenPcodeView.nativeOpId(a0, 0);
        NativeOpId storeLocal = FrozenPcodeView.nativeOpId(a0, 1);
        NativeOpId useRcx = FrozenPcodeView.nativeOpId(a2, 0);
        NativeOpId loadLocal = FrozenPcodeView.nativeOpId(a2, 1);

        SliceResultEntry rcxSlice = service.slice(new SliceService.SliceRequest(
                "chkstk-rcx", null, useRcx, ScopeId.context(ctxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.COMPLETE, rcxSlice.assessment());
        assertTrue("Chkstk must preserve RCX across call", rcxSlice.members().contains(defRcx));

        SliceResultEntry memSlice = service.slice(new SliceService.SliceRequest(
                "chkstk-mem", null, loadLocal, ScopeId.context(ctxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.COMPLETE, memSlice.assessment());
        assertTrue("Chkstk must preserve local memory store", memSlice.members().contains(storeLocal));
        assertTrue(memSlice.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_MEMORY_KNOWN));
    }

    @Test
    public void testSingletonByteIntervalMemorySplittingKnownVsMay() throws Exception {
        ProgramBuilder pb = createSysV64Program("mem_split");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Address a4 = pb.addr("0x401040");
        Function fn = pb.createEmptyFunction("mem_split_fn", "0x401000", 0x50, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode ptr8 = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode ptrMulti = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode eax = new Varnode(reg.getAddress(program.getRegister("EAX").getOffset()), 4);
        Varnode rbx = new Varnode(reg.getAddress(program.getRegister("RBX").getOffset()), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode v8 = new Varnode(cnst.getAddress(0x11223344L), 8);
        Varnode v4 = new Varnode(cnst.getAddress(0x55), 4);

        Map<Address, Instruction> instMap = new HashMap<>();
        // a0: STORE 8 bytes at [RDI] (Global 0x600000..0x600008)
        instMap.put(a0, mockInstruction(makeOp(a0, 0, PcodeOp.STORE, new Varnode[] {ramId, ptr8, v8}, null)));
        // a1: STORE 4 bytes at [RDI] (Global 0x600000..0x600004) -> splits [0..8) into [0..4) + [4..8)
        instMap.put(a1, mockInstruction(makeOp(a1, 0, PcodeOp.STORE, new Varnode[] {ramId, ptr8, v4}, null)));
        // a2: LOAD 8 bytes from [RDI] -> depends on BOTH a0 and a1 via DATA_MEMORY_KNOWN
        instMap.put(a2, mockInstruction(makeOp(a2, 0, PcodeOp.LOAD, new Varnode[] {ramId, ptr8}, rax)));
        // a3: multi-target STORE via RSI ({0x600000, 0x600010})
        instMap.put(a3, mockInstruction(makeOp(a3, 0, PcodeOp.STORE, new Varnode[] {ramId, ptrMulti, v4}, null)));
        // a4: LOAD 8 bytes from [RDI] after multi-target store -> DATA_MEMORY_MAY + UNCERTAIN_MEMORY_ALIAS
        instMap.put(a4, mockInstruction(
                makeOp(a4, 0, PcodeOp.LOAD, new Varnode[] {ramId, ptr8}, rbx),
                makeOp(a4, 1, PcodeOp.RETURN, new Varnode[] {rbx}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a1, a2);
        cfg.addEdge(a2, a3);
        cfg.addEdge(a3, a4);

        ALoc rdiLoc = ALoc.getALoc(ptr8);
        ALoc rsiLoc = ALoc.getALoc(ptrMulti);
        AbsEnv env = new AbsEnv();
        env.set(rdiLoc, new KSet(64).insert(AbsVal.of(Global.getInstance(), 0x600000L)), true);
        env.set(rsiLoc, new KSet(64)
                .insert(AbsVal.of(Global.getInstance(), 0x600000L))
                .insert(AbsVal.of(Global.getInstance(), 0x600010L)), true);

        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(a0, env);
        ctx.setValueBefore(a1, env);
        ctx.setValueBefore(a2, env);
        ctx.setValueBefore(a3, env);
        ctx.setValueBefore(a4, env);

        FrozenNativeFacts facts = freezeFacts(
                program, null, fn, ctx, Map.of(fn, cfg), pcodeView, new ResolvedCallSiteIndex(), null);

        SliceService service = new SliceService(facts);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
        NativeOpId opS8 = FrozenPcodeView.nativeOpId(a0, 0);
        NativeOpId opS4 = FrozenPcodeView.nativeOpId(a1, 0);
        NativeOpId opLoadKnown = FrozenPcodeView.nativeOpId(a2, 0);
        NativeOpId opStoreMulti = FrozenPcodeView.nativeOpId(a3, 0);
        NativeOpId opLoadMay = FrozenPcodeView.nativeOpId(a4, 0);

        DependencyGraph graph = service.dependencyGraph(ScopeId.context(ctxId)).orElseThrow();
        List<DependencyEdge> inKnown = graph.incoming(opLoadKnown).stream()
                .filter(e -> e.kind() == DependencyKind.DATA_MEMORY_KNOWN)
                .toList();
        assertEquals(Set.of(opS8, opS4),
                inKnown.stream().map(e -> (NativeOpId) e.from()).collect(Collectors.toSet()));

        List<DependencyEdge> inMay = graph.incoming(opLoadMay).stream()
                .filter(e -> e.kind() == DependencyKind.DATA_MEMORY_MAY)
                .toList();
        assertTrue("Multi-target store must reach opLoadMay as DATA_MEMORY_MAY",
                inMay.stream().anyMatch(e -> e.from().equals(opStoreMulti)));
        assertTrue(graph.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNCERTAIN_MEMORY_ALIAS));
        assertNotNull(eax);
    }

    @Test
    public void testSymmetricCallerCalleeExtentCarryingContextBfsAndBypass() throws Exception {
        ProgramBuilder pb = createSysV64Program("sym_context_bfs");
        createExecutableMemory(pb, "0x401000", 0x400);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // caller at 0x401000:
        //   0x401000: S_0: store [buf+0..4) = 10; S_4: store [buf+4..8) = 20
        //   0x401010: RDI = &buf; CALL helper (C1)
        //   0x401020: L_0: load [buf+0..4) -> RAX
        //   0x401030: RETURN RAX
        // helper at 0x401100:
        //   0x401100: L_h0: load [RDI+0..4) -> RCX; L_h4: load [RDI+4..8) -> RDX
        //   0x401110: S_h0: store [RDI+0..4) = 99 (constant, independent of L_h0!)
        //   0x401120: RETURN RCX
        Address c0 = pb.addr("0x401000");
        Address c1 = pb.addr("0x401010");
        Address c2 = pb.addr("0x401020");
        Address c3 = pb.addr("0x401030");
        Address h0 = pb.addr("0x401100");
        Address h1 = pb.addr("0x401110");
        Address h2 = pb.addr("0x401120");

        Function caller = pb.createEmptyFunction("caller", "0x401000", 0x40, IntegerDataType.dataType);
        Function helper = pb.createEmptyFunction("helper", "0x401100", 0x40, IntegerDataType.dataType);
        int txId = program.startTransaction("set helper param");
        try {
            helper.updateFunction(
                    null,
                    new ParameterImpl(null, IntegerDataType.dataType, program),
                    List.of(new ParameterImpl("buf", PointerDataType.dataType, program)),
                    FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rsi = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rcx = new Varnode(reg.getAddress(program.getRegister("RCX").getOffset()), 8);
        Varnode rdx = new Varnode(reg.getAddress(program.getRegister("RDX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode r8 = new Varnode(reg.getAddress(program.getRegister("R8").getOffset()), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode c10 = new Varnode(cnst.getAddress(10), 4);
        Varnode c20 = new Varnode(cnst.getAddress(20), 4);
        Varnode c99 = new Varnode(cnst.getAddress(99), 4);
        Varnode cBuf0 = new Varnode(cnst.getAddress(0x600000L), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(c0, mockInstruction(
                makeOp(c0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c10}, null),
                makeOp(c0, 1, PcodeOp.STORE, new Varnode[] {ramId, rsi, c20}, null)));
        instMap.put(c1, mockInstruction(
                makeOp(c1, 0, PcodeOp.COPY, new Varnode[] {cBuf0}, rdi),
                makeOp(c1, 1, PcodeOp.CALL, new Varnode[] {new Varnode(h0, 8)}, null)));
        instMap.put(c2, mockInstruction(
                makeOp(c2, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, r8)));
        instMap.put(c3, mockInstruction(
                makeOp(c3, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        instMap.put(h0, mockInstruction(
                makeOp(h0, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rcx),
                makeOp(h0, 1, PcodeOp.LOAD, new Varnode[] {ramId, rsi}, rdx)));
        instMap.put(h1, mockInstruction(
                makeOp(h1, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c99}, null)));
        instMap.put(h2, mockInstruction(
                makeOp(h2, 0, PcodeOp.COPY, new Varnode[] {rcx}, rax),
                makeOp(h2, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG callerCfg = CFG.getCFG(caller);
        callerCfg.addEdge(c0, c1);
        callerCfg.addEdge(c1, c2);
        callerCfg.addEdge(c2, c3);

        CFG helperCfg = CFG.getCFG(helper);
        helperCfg.addEdge(h0, h1);
        helperCfg.addEdge(h1, h2);

        AbsEnv env = new AbsEnv();
        env.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(Global.getInstance(), 0x600000L)), true);
        env.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(Global.getInstance(), 0x600004L)), true);

        Context callerCtx = Context.getEntryContext(caller);
        callerCtx.setValueBefore(c0, env);
        callerCtx.setValueBefore(c1, env);
        callerCtx.setValueBefore(c2, env);
        callerCtx.setValueBefore(c3, env);

        Context helperCtx1 = getOrCreateContext(callerCtx, c1, helper);
        helperCtx1.setValueBefore(h0, env);
        helperCtx1.setValueBefore(h1, env);
        helperCtx1.setValueBefore(h2, env);

        // Unrelated second caller context at 0x402010 to verify strict non-truncated return routing.
        Address otherCallerAddr = pb.addr("0x402000");
        Function otherCaller = pb.createEmptyFunction("other_caller", "0x402000", 0x20, IntegerDataType.dataType);
        Context otherCtx = Context.getEntryContext(otherCaller);
        ContextTransitionTable.getInstance().addEdge(helperCtx1, callerCtx);

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        NativeOpId opCall1 = FrozenPcodeView.nativeOpId(c1, 1);
        callIndex.record(callerCtx, opCall1, helper, helperCtx1, null, false, false, false);

        FrozenNativeFacts facts = freezeFacts(
                program, null, caller, callerCtx,
                Map.of(caller, callerCfg, helper, helperCfg, otherCaller, CFG.getCFG(otherCaller)),
                pcodeView, callIndex, null);

        SliceService service = new SliceService(facts);
        ContextId callerCtxId = ResolvedCallSiteIndex.toContextId(callerCtx);
        ContextId helperCtxId1 = ResolvedCallSiteIndex.toContextId(helperCtx1);
        NativeOpId opS0 = FrozenPcodeView.nativeOpId(c0, 0);
        NativeOpId opL0 = FrozenPcodeView.nativeOpId(c2, 0);
        NativeOpId opLh0 = FrozenPcodeView.nativeOpId(h0, 0);
        NativeOpId opLh4 = FrozenPcodeView.nativeOpId(h0, 1);
        NativeOpId opSh0 = FrozenPcodeView.nativeOpId(h1, 0);
        NativeOpId opRetCopy = FrozenPcodeView.nativeOpId(h2, 0);
        NativeOpId opCallerRet = FrozenPcodeView.nativeOpId(c3, 0);

        // 1. FUNCTION scope summarizes helper onto call site opCall1.
        DependencyGraph fnCallerGraph = service.dependencyGraph(
                ScopeId.function(ResolvedCallSiteIndex.toFunctionId(caller))).orElseThrow();
        assertTrue(fnCallerGraph.outgoing(opS0).stream()
                .anyMatch(e -> e.to().equals(opCall1) && e.kind() == DependencyKind.DATA_MEMORY_KNOWN));
        assertTrue(fnCallerGraph.outgoing(opCall1).stream()
                .anyMatch(e -> e.to().equals(opL0) && e.kind() == DependencyKind.DATA_MEMORY_KNOWN));

        // 2. CONTEXT forward from S_0 ([buf+0..4)) enters helper L_h0, skips L_h4 ([buf+4..8)),
        //    flows through RCX -> RAX -> DATA_CALL_RETURN -> opCall1 -> opL0? Wait: opL0 loads [buf+0..4)
        //    which is overwritten by S_h0 (99), NOT opCall1 return RAX! S_0 -> L_h0 -> opRetCopy -> opCall1 -> opCallerRet!
        //    Critically, S_0 does NOT connect to opL0 via bypassed CALL summary passthrough!
        SliceResultEntry fwdFromS0 = service.slice(new SliceService.SliceRequest(
                "ctx-fwd-s0", null, opS0, ScopeId.context(callerCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 100));
        assertTrue(fwdFromS0.members().contains(opLh0));
        assertFalse("Extent filter [0..4) must exclude helper load [4..8)", fwdFromS0.members().contains(opLh4));
        assertFalse("Bypassing CALL summary passthrough must prevent S_0 -> opL0",
                fwdFromS0.members().contains(opL0));
        assertTrue("RCX -> RAX -> DATA_CALL_RETURN must reach caller RETURN",
                fwdFromS0.members().contains(opCallerRet));

        // 3. CONTEXT backward from opL0 enters helper exit-reaching store S_h0 directly (bypassing opCall1 summary),
        //    and does NOT leak backward to S_0!
        SliceResultEntry bwdFromL0 = service.slice(new SliceService.SliceRequest(
                "ctx-bwd-l0", null, opL0, ScopeId.context(callerCtxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertTrue(bwdFromL0.members().contains(opSh0));
        assertFalse("Bypassing CALL summary passthrough prevents L_0 -> S_0",
                bwdFromL0.members().contains(opS0));

        // 4. Callee-to-caller symmetric backward seeded inside helper at opLh0 reaches caller's opS0,
        //    and does NOT reach unrelated otherCtx!
        SliceResultEntry calleeToCallerBwd = service.slice(new SliceService.SliceRequest(
                "ctx-callee-bwd", null, opLh0, ScopeId.context(helperCtxId1),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertTrue(calleeToCallerBwd.members().contains(opS0));
        assertFalse(calleeToCallerBwd.members().contains(FrozenPcodeView.nativeOpId(otherCallerAddr, 0)));

        // 5. Callee-to-caller symmetric forward seeded inside helper at opSh0 reaches caller's opL0!
        SliceResultEntry calleeToCallerFwd = service.slice(new SliceService.SliceRequest(
                "ctx-callee-fwd", null, opSh0, ScopeId.context(helperCtxId1),
                SliceDirection.FORWARD, SliceRelations.DATA, 100));
        assertTrue(calleeToCallerFwd.members().contains(opL0));
        assertNotNull(opRetCopy);
        assertNotNull(otherCtx);
    }

    @Test
    public void testTruncatedCallStringFansOutWithContextMergedTraversal() throws Exception {
        ProgramBuilder pb = createSysV64Program("trunc_fanout");
        createExecutableMemory(pb, "0x401000", 0x400);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address aCaller1 = pb.addr("0x401000");
        Address aCall1 = pb.addr("0x401010");
        Address aCaller2 = pb.addr("0x401100");
        Address aCall2 = pb.addr("0x401110");
        Address aCallee = pb.addr("0x401200");

        Function f1 = pb.createEmptyFunction("caller1", "0x401000", 0x30, IntegerDataType.dataType);
        Function f2 = pb.createEmptyFunction("caller2", "0x401100", 0x30, IntegerDataType.dataType);
        Function callee = pb.createEmptyFunction("leaf", "0x401200", 0x20, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode c1 = new Varnode(cnst.getAddress(1), 8);
        Varnode c2 = new Varnode(cnst.getAddress(2), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(aCaller1, mockInstruction(makeOp(aCaller1, 0, PcodeOp.COPY, new Varnode[] {c1}, rdi)));
        instMap.put(aCall1, mockInstruction(
                makeOp(aCall1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aCallee, 8)}, null)));
        instMap.put(aCaller2, mockInstruction(makeOp(aCaller2, 0, PcodeOp.COPY, new Varnode[] {c2}, rdi)));
        instMap.put(aCall2, mockInstruction(
                makeOp(aCall2, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aCallee, 8)}, null)));
        instMap.put(aCallee, mockInstruction(
                makeOp(aCallee, 0, PcodeOp.COPY, new Varnode[] {rdi}, rax),
                makeOp(aCallee, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg1 = CFG.getCFG(f1);
        cfg1.addEdge(aCaller1, aCall1);
        CFG cfg2 = CFG.getCFG(f2);
        cfg2.addEdge(aCaller2, aCall2);
        CFG cfgCallee = CFG.getCFG(callee);

        Context ctx1 = Context.getEntryContext(f1);
        Context ctx2 = Context.getEntryContext(f2);
        Context calleeCtx = getOrCreateContext(ctx1, aCall1, callee);
        calleeCtx.markCallStringTruncated();

        AbsEnv env = new AbsEnv();
        ctx1.setValueBefore(aCaller1, env);
        ctx1.setValueBefore(aCall1, env);
        ctx2.setValueBefore(aCaller2, env);
        ctx2.setValueBefore(aCall2, env);
        calleeCtx.setValueBefore(aCallee, env);

        ContextTransitionTable.getInstance().addEdge(calleeCtx, ctx1);
        ContextTransitionTable.getInstance().addEdge(calleeCtx, ctx2);

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        callIndex.record(ctx1, FrozenPcodeView.nativeOpId(aCall1, 0), callee, calleeCtx, null, false, false, false);
        callIndex.record(ctx2, FrozenPcodeView.nativeOpId(aCall2, 0), callee, calleeCtx, null, false, false, false);

        FrozenNativeFacts facts = freezeFacts(
                program, null, f1, ctx1,
                Map.of(f1, cfg1, f2, cfg2, callee, cfgCallee),
                pcodeView, callIndex, null);

        SliceService service = new SliceService(facts);
        ContextId calleeCtxId = ResolvedCallSiteIndex.toContextId(calleeCtx);
        NativeOpId calleeUse = FrozenPcodeView.nativeOpId(aCallee, 0);

        SliceResultEntry res = service.slice(new SliceService.SliceRequest(
                "trunc-bwd", null, calleeUse, ScopeId.context(calleeCtxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));

        assertEquals(ComponentAssessment.INCOMPLETE, res.assessment());
        assertTrue(res.members().contains(FrozenPcodeView.nativeOpId(aCaller1, 0)));
        assertTrue(res.members().contains(FrozenPcodeView.nativeOpId(aCaller2, 0)));
        assertTrue(res.edges().stream().anyMatch(e ->
                e.origin() == FactOrigin.NATIVE_CONTEXT_MERGED
                        && e.qualification() == QualificationStatus.INCOMPLETE_CONTEXT_MERGED));
        assertTrue(service.diagnosticCollector().getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.CONTEXT_MERGED_TRAVERSAL));
    }

    @Test
    public void testOutOfScopeSeedsReturnNotEvaluated() throws Exception {
        ProgramBuilder pb = createSysV64Program("out_of_scope");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        pb.setBytes("0x401000", "b8 01 00 00 00 c3");
        pb.disassemble("0x401000", 6);
        Function fn = pb.createEmptyFunction("fn", "0x401000", 0x20, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(pb.addr("0x401000"), new AbsEnv());
        ctx.setValueBefore(pb.addr("0x401005"), new AbsEnv());

        FrozenNativeFacts facts = freezeFacts(
                program, null, fn, ctx, Map.of(fn, CFG.getCFG(fn)),
                new FrozenPcodeView(program), new ResolvedCallSiteIndex(), null);
        SliceService service = new SliceService(facts);

        // 1. Unreachable NativeOpId in existing function scope.
        SliceSeedSelector.NativeOpSeed deadSeed = new SliceSeedSelector.NativeOpSeed("ram", "0x409999", 0);
        SliceResultEntry r1 = service.slice(new SliceService.SliceRequest(
                "oos-1", null, deadSeed, ScopeId.function(fnId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.NOT_EVALUATED, r1.assessment());
        assertEquals(deadSeed, r1.seed());
        assertTrue(r1.members().isEmpty());

        // 2. Missing context scope.
        ContextId missingCtx = new ContextId(new FunctionId("ram", "0x409900"), List.of());
        SliceResultEntry r2 = service.slice(new SliceService.SliceRequest(
                "oos-2", null, new NativeOpId("ram", "0x401000", 0), ScopeId.context(missingCtx),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.NOT_EVALUATED, r2.assessment());

        // 3. Decompiler seed sent to FUNCTION scope.
        SliceSeedSelector.DecompilerOpSeed decompSeed = new SliceSeedSelector.DecompilerOpSeed(
                fnId, "0x401000", 0, 0);
        SliceResultEntry r3 = service.slice(new SliceService.SliceRequest(
                "oos-3", null, decompSeed, ScopeId.function(fnId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.NOT_EVALUATED, r3.assessment());
        assertTrue(service.diagnosticCollector().getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.SEED_OUT_OF_SCOPE));
    }

    @Test
    public void testTwoTierBudgetAccountingAndCliBeforeCheckerOrdering() throws Exception {
        ProgramBuilder pb = createSysV64Program("budget_test");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // Chain of 4 ops: a0 -> a1 -> a2 -> a3
        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Function fn = pb.createEmptyFunction("chain_fn", "0x401000", 0x40, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode r0 = new Varnode(reg.getAddress(0), 8);
        Varnode r1 = new Varnode(reg.getAddress(8), 8);
        Varnode r2 = new Varnode(reg.getAddress(0x10), 8);
        Varnode r3 = new Varnode(reg.getAddress(0x18), 8);
        Varnode one = new Varnode(cnst.getAddress(1), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(a0, mockInstruction(makeOp(a0, 0, PcodeOp.COPY, new Varnode[] {one}, r0)));
        instMap.put(a1, mockInstruction(makeOp(a1, 0, PcodeOp.COPY, new Varnode[] {r0}, r1)));
        instMap.put(a2, mockInstruction(makeOp(a2, 0, PcodeOp.COPY, new Varnode[] {r1}, r2)));
        instMap.put(a3, mockInstruction(makeOp(a3, 0, PcodeOp.COPY, new Varnode[] {r2}, r3)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a1, a2);
        cfg.addEdge(a2, a3);

        Context ctx = Context.getEntryContext(fn);
        AbsEnv env = new AbsEnv();
        ctx.setValueBefore(a0, env);
        ctx.setValueBefore(a1, env);
        ctx.setValueBefore(a2, env);
        ctx.setValueBefore(a3, env);

        FrozenNativeFacts facts = freezeFacts(
                program, null, fn, ctx, Map.of(fn, cfg), pcodeView, new ResolvedCallSiteIndex(), null);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
        NativeOpId opSeed = FrozenPcodeView.nativeOpId(a0, 0);

        // Cold vs Warm cache invariance for per-request workBudget = 2 (cannot traverse all 3 edges).
        SliceService coldService = new SliceService(facts, 500);
        SliceService.SliceRequest tightReq = new SliceService.SliceRequest(
                "tight", null, opSeed, ScopeId.context(ctxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 2);
        SliceResultEntry coldRes = coldService.slice(tightReq);

        SliceService warmService = new SliceService(facts, 500);
        assertTrue(warmService.dependencyGraph(ScopeId.context(ctxId)).isPresent());
        int runBudgetAfterWarm = warmService.remainingRunWideBudget();
        assertTrue("Graph materialization must consume run-wide budget", runBudgetAfterWarm < 500);
        SliceResultEntry warmRes = warmService.slice(tightReq);

        assertEquals(ComponentAssessment.INCOMPLETE, coldRes.assessment());
        assertEquals(coldRes.assessment(), warmRes.assessment());
        assertEquals(coldRes.members(), warmRes.members());
        assertEquals(coldRes.edges(), warmRes.edges());

        // CLI-before-checker execution order & capability rollup.
        SliceService orderedService = new SliceService(facts, 500);
        List<SliceService.SliceRequest> cliReqs = List.of(
                new SliceService.SliceRequest("cli-b", null, opSeed, ScopeId.context(ctxId),
                        SliceDirection.FORWARD, SliceRelations.DATA, 100),
                new SliceService.SliceRequest("cli-a", null, opSeed, ScopeId.context(ctxId),
                        SliceDirection.FORWARD, SliceRelations.DATA, 100));
        List<SliceService.SliceRequest> checkerReqs = List.of(
                new SliceService.SliceRequest("chk-1", "cwe78", opSeed, ScopeId.context(ctxId),
                        SliceDirection.FORWARD, SliceRelations.DATA, 100));
        List<SliceResultEntry> allRes = orderedService.executeAll(cliReqs, checkerReqs);
        assertEquals(3, allRes.size());
        assertEquals("cli-a", allRes.get(0).requestId());
        assertEquals("cli-b", allRes.get(1).requestId());
        assertEquals("chk-1", allRes.get(2).requestId());

        DependenciesSection depsSection = orderedService.dependenciesSection();
        assertEquals(OverallAssessment.COMPLETE, depsSection.assessment());
        for (CapabilityStatus cap : depsSection.capabilities()) {
            assertTrue("All S01-S06 must have qualified=true", cap.qualified());
            if (cap.id() != CapabilityId.S02) {
                assertTrue(cap.required());
                assertEquals(ComponentAssessment.COMPLETE, cap.assessment());
            } else {
                assertFalse(cap.required());
                assertEquals(ComponentAssessment.NOT_EVALUATED, cap.assessment());
            }
        }
    }

    @Test
    public void testCallArgForwardAndCallReturnBackwardSymmetricEdges() throws Exception {
        ProgramBuilder pb = createSysV64Program("call_arg_ret_sym");
        createExecutableMemory(pb, "0x401000", 0x300);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // caller: c0 (RDI = 7) -> c1 (CALL helper) -> c2 (RBX = RAX) -> c3 (RETURN RBX)
        // helper (stripped, no params): h0 (RCX = RDI + 1) -> h1 (RAX = RCX) -> h2 (RETURN RAX)
        Address c0 = pb.addr("0x401000");
        Address c1 = pb.addr("0x401010");
        Address c2 = pb.addr("0x401020");
        Address c3 = pb.addr("0x401030");
        Address h0 = pb.addr("0x401100");
        Address h1 = pb.addr("0x401110");
        Address h2 = pb.addr("0x401120");

        Function caller = pb.createEmptyFunction("caller", "0x401000", 0x40, IntegerDataType.dataType);
        Function helper = pb.createEmptyFunction("stripped_helper", "0x401100", 0x30, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rcx = new Varnode(reg.getAddress(program.getRegister("RCX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode rbx = new Varnode(reg.getAddress(program.getRegister("RBX").getOffset()), 8);
        Varnode c7 = new Varnode(cnst.getAddress(7), 8);
        Varnode const1 = new Varnode(cnst.getAddress(1), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(c0, mockInstruction(makeOp(c0, 0, PcodeOp.COPY, new Varnode[] {c7}, rdi)));
        instMap.put(c1, mockInstruction(makeOp(c1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(h0, 8)}, null)));
        instMap.put(c2, mockInstruction(makeOp(c2, 0, PcodeOp.COPY, new Varnode[] {rax}, rbx)));
        instMap.put(c3, mockInstruction(makeOp(c3, 0, PcodeOp.RETURN, new Varnode[] {rbx}, null)));

        instMap.put(h0, mockInstruction(makeOp(h0, 0, PcodeOp.INT_ADD, new Varnode[] {rdi, const1}, rcx)));
        instMap.put(h1, mockInstruction(makeOp(h1, 0, PcodeOp.COPY, new Varnode[] {rcx}, rax)));
        instMap.put(h2, mockInstruction(makeOp(h2, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG callerCfg = CFG.getCFG(caller);
        callerCfg.addEdge(c0, c1);
        callerCfg.addEdge(c1, c2);
        callerCfg.addEdge(c2, c3);
        CFG helperCfg = CFG.getCFG(helper);
        helperCfg.addEdge(h0, h1);
        helperCfg.addEdge(h1, h2);

        Context callerCtx = Context.getEntryContext(caller);
        callerCtx.setValueBefore(c0, new AbsEnv());
        callerCtx.setValueBefore(c1, new AbsEnv());
        callerCtx.setValueBefore(c2, new AbsEnv());
        callerCtx.setValueBefore(c3, new AbsEnv());

        Context helperCtx = getOrCreateContext(callerCtx, c1, helper);
        helperCtx.setValueBefore(h0, new AbsEnv());
        helperCtx.setValueBefore(h1, new AbsEnv());
        helperCtx.setValueBefore(h2, new AbsEnv());
        ContextTransitionTable.getInstance().addEdge(helperCtx, callerCtx);

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        NativeOpId opCall = FrozenPcodeView.nativeOpId(c1, 0);
        callIndex.record(callerCtx, opCall, helper, helperCtx, null, false, false, false);

        FrozenNativeFacts facts = freezeFacts(
                program, null, caller, callerCtx,
                Map.of(caller, callerCfg, helper, helperCfg), pcodeView, callIndex, null);
        SliceService service = new SliceService(facts, 500);

        NativeOpId callerArgDef = FrozenPcodeView.nativeOpId(c0, 0);
        NativeOpId callerRetUse = FrozenPcodeView.nativeOpId(c3, 0);
        NativeOpId helperEntryUse = FrozenPcodeView.nativeOpId(h0, 0);
        NativeOpId helperRetDef = FrozenPcodeView.nativeOpId(h1, 0);

        // Forward from caller arg def crosses DATA_CALL_ARG -> helperEntryUse -> helperRetDef -> DATA_CALL_RETURN -> callerRetUse.
        SliceResultEntry fwd = service.slice(new SliceService.SliceRequest(
                "arg-fwd", null, callerArgDef, ScopeId.context(ResolvedCallSiteIndex.toContextId(callerCtx)),
                SliceDirection.FORWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.COMPLETE, fwd.assessment());
        assertTrue(fwd.members().contains(helperEntryUse));
        assertTrue(fwd.members().contains(callerRetUse));
        assertTrue(fwd.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_CALL_ARG));
        assertTrue(fwd.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_CALL_RETURN));

        // Backward from caller return use crosses DATA_CALL_RETURN -> helperRetDef -> helperEntryUse -> DATA_CALL_ARG -> callerArgDef.
        SliceResultEntry bwd = service.slice(new SliceService.SliceRequest(
                "ret-bwd", null, callerRetUse, ScopeId.context(ResolvedCallSiteIndex.toContextId(callerCtx)),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.COMPLETE, bwd.assessment());
        assertTrue(bwd.members().contains(helperRetDef));
        assertTrue(bwd.members().contains(callerArgDef));
        assertTrue(bwd.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_CALL_RETURN));
        assertTrue(bwd.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_CALL_ARG));
    }

    @Test
    public void testFunctionMultiContextUpgradeAndExternalMemcpyUnmodeledAndIndirectCalls() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createSysV64Program("multi_ctx_ext_calls");
        createExecutableMemory(pb, "0x401000", 0x400);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address cA0 = pb.addr("0x401000");
        Address cA1 = pb.addr("0x401010");
        Address cB0 = pb.addr("0x401040");
        Address cB1 = pb.addr("0x401050");
        Address m0 = pb.addr("0x401100");
        Address m1 = pb.addr("0x401110");
        Address m2 = pb.addr("0x401120");
        Address m3 = pb.addr("0x401130");
        Address m4 = pb.addr("0x401140");
        Address m5 = pb.addr("0x401150");
        Address aMemcpy = pb.addr("0x401200");
        Address aUnknown = pb.addr("0x401220");

        Function callerA = pb.createEmptyFunction("callerA", "0x401000", 0x30, IntegerDataType.dataType);
        Function callerB = pb.createEmptyFunction("callerB", "0x401040", 0x30, IntegerDataType.dataType);
        Function multiFn = pb.createEmptyFunction("multi_fn", "0x401100", 0x80, IntegerDataType.dataType);
        Function memcpyFn = pb.createEmptyFunction("memcpy", "0x401200", 0x10, PointerDataType.dataType);
        Function unknownFn = pb.createEmptyFunction("custom_unmodeled", "0x401220", 0x10, IntegerDataType.dataType);
        int txId = program.startTransaction("ext");
        try {
            ExternalLocation memcpyExt = program.getExternalManager().addExtFunction(
                    "libc.so.6", "memcpy", null, SourceType.IMPORTED);
            memcpyFn.setThunkedFunction(memcpyExt.getFunction());
            ExternalLocation unkExt = program.getExternalManager().addExtFunction(
                    "libc.so.6", "custom_unmodeled", null, SourceType.IMPORTED);
            unknownFn.setThunkedFunction(unkExt.getFunction());
            unknownFn.updateFunction(
                    null,
                    new ParameterImpl(null, IntegerDataType.dataType, program),
                    List.of(new ParameterImpl("arg0", IntegerDataType.dataType, program)),
                    FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.USER_DEFINED);
        } finally {
            program.endTransaction(txId, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rsi = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rdx = new Varnode(reg.getAddress(program.getRegister("RDX").getOffset()), 8);
        Varnode rcx = new Varnode(reg.getAddress(program.getRegister("RCX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode c8 = new Varnode(cnst.getAddress(8), 8);
        Varnode c9 = new Varnode(cnst.getAddress(9), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(cA0, mockInstruction(makeOp(cA0, 0, PcodeOp.CALL, new Varnode[] {new Varnode(m0, 8)}, null)));
        instMap.put(cA1, mockInstruction(makeOp(cA1, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));
        instMap.put(cB0, mockInstruction(makeOp(cB0, 0, PcodeOp.CALL, new Varnode[] {new Varnode(m0, 8)}, null)));
        instMap.put(cB1, mockInstruction(makeOp(cB1, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        // multiFn has: m0 STORE [rdi]=c8 -> m1 CALL memcpy -> m2 STORE [rsi]=c9 (uncertain in ctx2)
        // -> m3 CALLIND rcx (unresolved) -> m4 CALL unknownFn -> m5 LOAD [rdi]
        instMap.put(m0, mockInstruction(makeOp(m0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c8}, null)));
        instMap.put(m1, mockInstruction(
                makeOp(m1, 0, PcodeOp.COPY, new Varnode[] {c8}, rdx),
                makeOp(m1, 1, PcodeOp.CALL, new Varnode[] {new Varnode(aMemcpy, 8)}, null)));
        instMap.put(m2, mockInstruction(makeOp(m2, 0, PcodeOp.STORE, new Varnode[] {ramId, rsi, c9}, null)));
        instMap.put(m3, mockInstruction(makeOp(m3, 0, PcodeOp.CALLIND, new Varnode[] {rcx}, null)));
        instMap.put(m4, mockInstruction(makeOp(m4, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aUnknown, 8)}, null)));
        instMap.put(m5, mockInstruction(makeOp(m5, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rax)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfgA = CFG.getCFG(callerA);
        cfgA.addEdge(cA0, cA1);
        CFG cfgB = CFG.getCFG(callerB);
        cfgB.addEdge(cB0, cB1);
        CFG cfgM = CFG.getCFG(multiFn);
        cfgM.addEdge(m0, m1);
        cfgM.addEdge(m1, m2);
        cfgM.addEdge(m2, m3);
        cfgM.addEdge(m3, m4);
        cfgM.addEdge(m4, m5);

        Heap dstHeap = Heap.getHeap(aMemcpy, Context.getEntryContext(callerA));
        Heap srcHeap = Heap.getHeap(cB0, Context.getEntryContext(callerB));
        AbsEnv env1 = new AbsEnv();
        env1.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(dstHeap, 0L)), true);
        env1.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(srcHeap, 0L)), true);
        AbsEnv env2 = new AbsEnv();
        env2.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(dstHeap, 0L)), true);
        // Unknown pointer in env2 triggers uncertain STORE pointer clobbering at m2.
        env2.set(ALoc.getALoc(rsi), KSet.getTop(), true);

        Context ctxA = Context.getEntryContext(callerA);
        ctxA.setValueBefore(cA0, env1);
        ctxA.setValueBefore(cA1, env1);
        Context ctxB = Context.getEntryContext(callerB);
        ctxB.setValueBefore(cB0, env2);
        ctxB.setValueBefore(cB1, env2);

        Context mCtx1 = getOrCreateContext(ctxA, cA0, multiFn);
        for (Address a : List.of(m0, m1, m2, m3, m4, m5)) {
            mCtx1.setValueBefore(a, env1);
        }
        Context mCtx2 = getOrCreateContext(ctxB, cB0, multiFn);
        for (Address a : List.of(m0, m1, m2, m3, m4, m5)) {
            mCtx2.setValueBefore(a, env2);
        }

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        callIndex.record(ctxA, FrozenPcodeView.nativeOpId(cA0, 0), multiFn, mCtx1, null, false, false, false);
        callIndex.record(ctxB, FrozenPcodeView.nativeOpId(cB0, 0), multiFn, mCtx2, null, false, false, false);
        for (Context mc : List.of(mCtx1, mCtx2)) {
            callIndex.record(mc, FrozenPcodeView.nativeOpId(m1, 1), memcpyFn, null, "memcpy", false, false, true);
            callIndex.record(mc, FrozenPcodeView.nativeOpId(m4, 0), unknownFn, null, "custom_unmodeled", false, false, true);
        }

        FrozenNativeFacts facts = freezeFacts(
                program, null, callerA, ctxA,
                Map.of(callerA, cfgA, callerB, cfgB, multiFn, cfgM),
                pcodeView, callIndex, null);
        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        assertNull(extractor.extractContext((ContextId) null));

        DependencyGraph fnGraph = extractor.extractFunction(ResolvedCallSiteIndex.toFunctionId(multiFn));
        assertNotNull(fnGraph);
        assertFalse(fnGraph.isComplete());
        assertTrue(fnGraph.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNRESOLVED_INDIRECT_CALL));
        assertTrue(fnGraph.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNMODELED_EXTERNAL_CALL));
        assertTrue(fnGraph.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_MEMORY_MAY));
    }

    @Test
    public void testExecuteAllFairShareMultiCheckerAndBudgetExhaustion() throws Exception {
        ProgramBuilder pb = createSysV64Program("fair_share_budget");
        createExecutableMemory(pb, "0x401000", 0x200);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // Long linear chain a0 -> a1 -> a2 -> a3 -> a4 -> a5 to trigger budget exhaustion mid-BFS.
        Address[] addrs = new Address[6];
        for (int i = 0; i < 6; i++) {
            addrs[i] = pb.addr(String.format("0x4010%02x", i * 0x10));
        }
        Function fn = pb.createEmptyFunction("long_fn", "0x401000", 0x80, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode[] regs = new Varnode[6];
        for (int i = 0; i < 6; i++) {
            regs[i] = new Varnode(reg.getAddress(i * 8L), 8);
        }
        Varnode c1 = new Varnode(cnst.getAddress(1), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(addrs[0], mockInstruction(makeOp(addrs[0], 0, PcodeOp.COPY, new Varnode[] {c1}, regs[0])));
        for (int i = 1; i < 6; i++) {
            instMap.put(addrs[i], mockInstruction(
                    makeOp(addrs[i], 0, PcodeOp.COPY, new Varnode[] {regs[i - 1]}, regs[i])));
        }

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        for (int i = 0; i < 5; i++) {
            cfg.addEdge(addrs[i], addrs[i + 1]);
        }

        Context ctx = Context.getEntryContext(fn);
        for (Address a : addrs) {
            ctx.setValueBefore(a, new AbsEnv());
        }
        FrozenNativeFacts facts = freezeFacts(
                program, null, fn, ctx, Map.of(fn, cfg), pcodeView, new ResolvedCallSiteIndex(), null);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
        NativeOpId firstOp = FrozenPcodeView.nativeOpId(addrs[0], 0);
        NativeOpId lastOp = FrozenPcodeView.nativeOpId(addrs[5], 0);

        // Zero budget before traversal triggers immediate budget-exceeded result.
        SliceService zeroSvc = new SliceService(facts, 100);
        SliceResultEntry zeroRes = zeroSvc.slice(new SliceService.SliceRequest(
                "zero", null, firstOp, ScopeId.context(ctxId), SliceDirection.FORWARD, SliceRelations.DATA, 0));
        assertEquals(ComponentAssessment.INCOMPLETE, zeroRes.assessment());

        // Mid-BFS budget exhaustion in both FUNCTION and CONTEXT backward & forward, plus NativeOpSeed blank id.
        SliceService budgetSvc = new SliceService(facts, 12);
        SliceSeedSelector.NativeOpSeed seedObj = new SliceSeedSelector.NativeOpSeed(
                firstOp.space(), firstOp.instrOffsetHex(), firstOp.opOrdinal());
        SliceResultEntry fnTight = budgetSvc.slice(new SliceService.SliceRequest(
                "", "chkA", seedObj, ScopeId.function(fnId), SliceDirection.FORWARD, SliceRelations.DATA, 2));
        assertTrue(fnTight.requestId().startsWith("slice-"));
        assertEquals(ComponentAssessment.INCOMPLETE, fnTight.assessment());

        SliceResultEntry ctxBwdTight = budgetSvc.slice(new SliceService.SliceRequest(
                "bwd-tight", "chkB", lastOp, ScopeId.context(ctxId), SliceDirection.BACKWARD, SliceRelations.DATA, 2));
        assertEquals(ComponentAssessment.INCOMPLETE, ctxBwdTight.assessment());

        // executeAll across 2 checkers exercises per-checker fair share + canonical ordering.
        SliceService execSvc = new SliceService(facts, 60);
        List<SliceResultEntry> execRes = execSvc.executeAll(
                List.of(),
                List.of(
                        new SliceService.SliceRequest("rB", "checkerB", firstOp, ScopeId.context(ctxId),
                                SliceDirection.FORWARD, SliceRelations.DATA, null),
                        new SliceService.SliceRequest("rA1", "checkerA", firstOp, ScopeId.context(ctxId),
                                SliceDirection.FORWARD, SliceRelations.DATA, 2),
                        new SliceService.SliceRequest("rA2", "checkerA", lastOp, ScopeId.context(ctxId),
                                SliceDirection.BACKWARD, SliceRelations.DATA, null)));
        assertEquals(3, execRes.size());
        assertEquals("rA1", execRes.get(0).requestId());
        assertEquals("rA2", execRes.get(1).requestId());
        assertEquals("rB", execRes.get(2).requestId());
    }

    @Test
    public void testRemainingDataflowSplitsLoadTopMultiCtxUpgradeCallIndAndRunSession() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createSysV64Program("rem_dataflow_splits");
        createExecutableMemory(pb, "0x401000", 0x400);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // main -> call1 -> callee (middle reg kill + LOAD TOP + CALLIND unique + mixed call + stack arg)
        Address aMain0 = pb.addr("0x401000");
        Address aMain1 = pb.addr("0x401010");
        Address aMain2 = pb.addr("0x401020");
        Address aCal0 = pb.addr("0x401100");
        Address aCal1 = pb.addr("0x401110");
        Address aCal2 = pb.addr("0x401120");
        Address aCal3 = pb.addr("0x401130");
        Address aCal4 = pb.addr("0x401140");
        Address aCal5 = pb.addr("0x401150");
        Address aExt = pb.addr("0x401200");

        Function mainFn = pb.createEmptyFunction("main_fn", "0x401000", 0x40, IntegerDataType.dataType);
        Function calFn = pb.createEmptyFunction("cal_fn", "0x401100", 0x80, IntegerDataType.dataType);
        Function memcpyFn = pb.createEmptyFunction("memcpy", "0x401200", 0x10, PointerDataType.dataType);
        int txId = program.startTransaction("ext");
        try {
            ExternalLocation ext = program.getExternalManager().addExtFunction(
                    "libc.so.6", "memcpy", null, SourceType.IMPORTED);
            memcpyFn.setThunkedFunction(ext.getFunction());
        } finally {
            program.endTransaction(txId, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace unq = program.getAddressFactory().getUniqueSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rsi = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode rbx = new Varnode(reg.getAddress(program.getRegister("RBX").getOffset()), 8);
        // Middle 2 bytes of RAX (offset + 2, size 2) for ByteDefMap middle split.
        Varnode raxMid2 = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset() + 2), 2);
        Varnode tmpPtr = new Varnode(unq.getAddress(0x3000), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode c1 = new Varnode(cnst.getAddress(1), 8);
        Varnode c2 = new Varnode(cnst.getAddress(2), 2);
        Varnode c8 = new Varnode(cnst.getAddress(8), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(aMain0, mockInstruction(makeOp(aMain0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c1}, null)));
        instMap.put(aMain1, mockInstruction(
                makeOp(aMain1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aCal0, 8)}, null)));
        instMap.put(aMain2, mockInstruction(makeOp(aMain2, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        // calFn: c0 writes 8B RAX; c1 writes middle 2B raxMid2 + stores [rdi]=8 -> c2 LOAD [rdi] (reads TOP ptr)
        //        -> c3 CALLIND tmpPtr (mixed internal + external targets) -> c4 fallback instruction without AbsEnv
        //        -> c5 reads 8B RAX (hits middle-split 3 spans!) and stack param [Local +16].
        instMap.put(aCal0, mockInstruction(
                makeOp(aCal0, 0, PcodeOp.COPY, new Varnode[] {c1}, rax),
                makeOp(aCal0, 1, PcodeOp.COPY, new Varnode[] {c8}, tmpPtr)));
        instMap.put(aCal1, mockInstruction(
                makeOp(aCal1, 0, PcodeOp.COPY, new Varnode[] {c2}, raxMid2),
                makeOp(aCal1, 1, PcodeOp.STORE, new Varnode[] {ramId, rdi, c8}, null)));
        instMap.put(aCal2, mockInstruction(
                makeOp(aCal2, 0, PcodeOp.LOAD, new Varnode[] {ramId, rsi}, rbx)));
        instMap.put(aCal3, mockInstruction(
                makeOp(aCal3, 0, PcodeOp.CALLIND, new Varnode[] {tmpPtr}, null)));
        instMap.put(aCal4, mockInstruction(
                makeOp(aCal4, 0, PcodeOp.COPY, new Varnode[] {tmpPtr}, rsi)));
        instMap.put(aCal5, mockInstruction(
                makeOp(aCal5, 0, PcodeOp.LOAD, new Varnode[] {ramId, rbx}, rdi),
                makeOp(aCal5, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG mainCfg = CFG.getCFG(mainFn);
        mainCfg.addEdge(aMain0, aMain1);
        mainCfg.addEdge(aMain1, aMain2);
        CFG calCfg = CFG.getCFG(calFn);
        calCfg.addEdge(aCal0, aCal1);
        calCfg.addEdge(aCal1, aCal2);
        calCfg.addEdge(aCal2, aCal3);
        calCfg.addEdge(aCal3, aCal4);
        calCfg.addEdge(aCal4, aCal5);

        Heap h1 = Heap.getHeap(aMain0, Context.getEntryContext(mainFn));
        Local calLocal = Local.getLocal(calFn);
        AbsEnv mainEnv = new AbsEnv();
        mainEnv.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(h1, 0L)), true);

        AbsEnv calEnv = new AbsEnv();
        calEnv.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(h1, 0L)), true);
        // TOP pointer in RSI for LOAD at aCal2 -> hits UNCERTAIN_MEMORY_ALIAS TOP LOAD branch.
        calEnv.set(ALoc.getALoc(rsi), KSet.getTop(), true);
        // Positive Local stack offset +16 at aCal5 -> triggers UNBOUNDED_CALL_ARGS for stripped calFn.
        calEnv.set(ALoc.getALoc(rbx), new KSet(64).insert(AbsVal.of(calLocal, calLocal.getBase() + 16L)), true);

        Context mainCtx = Context.getEntryContext(mainFn);
        mainCtx.setValueBefore(aMain0, mainEnv);
        mainCtx.setValueBefore(aMain1, mainEnv);
        mainCtx.setValueBefore(aMain2, mainEnv);

        Context calCtx = getOrCreateContext(mainCtx, aMain1, calFn);
        calCtx.setValueBefore(aCal0, calEnv);
        calCtx.setValueBefore(aCal1, calEnv);
        calCtx.setValueBefore(aCal2, calEnv);
        calCtx.setValueBefore(aCal3, calEnv);
        // Note: intentionally omit aCal4 from calCtx so fact==null fallback runs at aCal4!
        calCtx.setValueBefore(aCal5, calEnv);

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        callIndex.record(mainCtx, FrozenPcodeView.nativeOpId(aMain1, 0), calFn, calCtx, null, false, false, false);
        // Mixed internal + external indirect call targets at aCal3.
        callIndex.record(calCtx, FrozenPcodeView.nativeOpId(aCal3, 0), calFn, calCtx, null, true, false, false);
        callIndex.record(calCtx, FrozenPcodeView.nativeOpId(aCal3, 0), memcpyFn, null, "memcpy", true, false, true);

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig cfgObj = new AnalysisConfig(
                1, manifest.profileId(), new AnalysisConfig.EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC, List.of(), List.of(),
                manifest.defaults().analysis(), manifest.defaults().limits());
        RunSession session = RunSession.create(manifest, cfgObj, false, TaskMonitor.DUMMY);

        FrozenNativeFacts facts = freezeFacts(
                program, manifest, mainFn, mainCtx,
                Map.of(mainFn, mainCfg, calFn, calCfg), pcodeView, callIndex, session);

        // Single-arg constructor uses RunSession budget + DiagnosticCollector.
        SliceService service = new SliceService(facts);
        assertTrue(service.remainingRunWideBudget() > 0);

        DependencyGraph calGraph = service.dependencyGraph(
                ScopeId.context(ResolvedCallSiteIndex.toContextId(calCtx))).orElseThrow();
        // Verify middle-split: aCal5:1 reads RAX -> gets both aCal0:0 and aCal1:0 edges.
        NativeOpId retOp = FrozenPcodeView.nativeOpId(aCal5, 1);
        Set<NativeOpId> retSources = calGraph.incoming(retOp).stream()
                .map(DependencyEdge::from)
                .map(NativeOpId.class::cast)
                .collect(Collectors.toSet());
        assertTrue(retSources.contains(FrozenPcodeView.nativeOpId(aCal0, 0)));
        assertTrue(retSources.contains(FrozenPcodeView.nativeOpId(aCal1, 0)));
        assertTrue(calGraph.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNCERTAIN_MEMORY_ALIAS));
        // UNBOUNDED_CALL_ARGS triggered on mainFn's call to stripped calFn (which read stack arg [calLocal+16]).
        DependencyGraph mainGraph = service.dependencyGraph(
                ScopeId.context(ResolvedCallSiteIndex.toContextId(mainCtx))).orElseThrow();
        assertTrue(mainGraph.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNBOUNDED_CALL_ARGS));
        assertNotNull(aExt);
    }

    @Test
    public void testMultiContextKnownUpgradeTruncatedCrossCallAndTypedMemcpyExtents() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createSysV64Program("multi_trunc_cross");
        createExecutableMemory(pb, "0x401000", 0x400);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // mainA(wA) -> mid -> leaf; mainB(wB) -> mid -> leaf
        // Truncated callee context on leaf fans out across BOTH callers (forward & backward).
        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Address b0 = pb.addr("0x401050");
        Address b1 = pb.addr("0x401060");
        Address b2 = pb.addr("0x401070");
        Address b3 = pb.addr("0x401080");
        Address l0 = pb.addr("0x401100");
        Address l1 = pb.addr("0x401110");
        Address l2 = pb.addr("0x401120");
        Address aMemcpy = pb.addr("0x401200");

        Function fnA = pb.createEmptyFunction("fnA", "0x401000", 0x40, IntegerDataType.dataType);
        Function fnB = pb.createEmptyFunction("fnB", "0x401050", 0x40, IntegerDataType.dataType);
        Function leaf = pb.createEmptyFunction("leaf", "0x401100", 0x40, IntegerDataType.dataType);
        Function memcpyFn = pb.createEmptyFunction("memcpy", "0x401200", 0x10, PointerDataType.dataType);
        int txId = program.startTransaction("params and memcpy");
        try {
            leaf.updateFunction(
                    null,
                    new ParameterImpl(null, IntegerDataType.dataType, program),
                    List.of(new ParameterImpl("dst", PointerDataType.dataType, program),
                            new ParameterImpl("src", PointerDataType.dataType, program)),
                    FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.USER_DEFINED);
            ExternalLocation ext = program.getExternalManager().addExtFunction(
                    "libc.so.6", "memcpy", null, SourceType.IMPORTED);
            memcpyFn.setThunkedFunction(ext.getFunction());
        } finally {
            program.endTransaction(txId, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rsi = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rdx = new Varnode(reg.getAddress(program.getRegister("RDX").getOffset()), 8);
        Varnode rcx = new Varnode(reg.getAddress(program.getRegister("RCX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode c5 = new Varnode(cnst.getAddress(5), 4);
        Varnode c8 = new Varnode(cnst.getAddress(8), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        // fnA & fnB both: store [rdi]=5; call leaf; load [rdi]->rcx; return rax
        instMap.put(a0, mockInstruction(
                makeOp(a0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c5}, null),
                makeOp(a0, 1, PcodeOp.COPY, new Varnode[] {c8}, rsi)));
        instMap.put(a1, mockInstruction(makeOp(a1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(l0, 8)}, null)));
        instMap.put(a2, mockInstruction(
                makeOp(a2, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rcx),
                makeOp(a2, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));
        instMap.put(a3, mockInstruction(makeOp(a3, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        instMap.put(b0, mockInstruction(makeOp(b0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c5}, null)));
        instMap.put(b1, mockInstruction(makeOp(b1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(l0, 8)}, null)));
        instMap.put(b2, mockInstruction(makeOp(b2, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rcx)));
        instMap.put(b3, mockInstruction(makeOp(b3, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        // leaf: LOAD [rdi]->rcx; memcpy(rdi, rsi, rdx=8); STORE [rdi]=c5; RETURN rax=rcx
        instMap.put(l0, mockInstruction(
                makeOp(l0, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rcx),
                makeOp(l0, 1, PcodeOp.COPY, new Varnode[] {rcx}, r8Varnode(program))));
        instMap.put(l1, mockInstruction(
                makeOp(l1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aMemcpy, 8)}, null)));
        instMap.put(l2, mockInstruction(
                makeOp(l2, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c5}, null),
                makeOp(l2, 1, PcodeOp.COPY, new Varnode[] {rsi}, rax),
                makeOp(l2, 2, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfgA = CFG.getCFG(fnA);
        cfgA.addEdge(a0, a1);
        cfgA.addEdge(a1, a2);
        cfgA.addEdge(a2, a3);
        CFG cfgB = CFG.getCFG(fnB);
        cfgB.addEdge(b0, b1);
        cfgB.addEdge(b1, b2);
        cfgB.addEdge(b2, b3);
        CFG cfgL = CFG.getCFG(leaf);
        cfgL.addEdge(l0, l1);
        cfgL.addEdge(l1, l2);

        Heap hDst = Heap.getHeap(a0, Context.getEntryContext(fnA));
        Heap hSrc = Heap.getHeap(b0, Context.getEntryContext(fnB));
        AbsEnv env1 = new AbsEnv();
        env1.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(hDst, 0L)), true);
        env1.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(hSrc, 0L)), true);
        env1.set(ALoc.getALoc(rdx), new KSet(64).insert(AbsVal.of(Global.getInstance(), 8L)), true);

        AbsEnv env2 = new AbsEnv();
        env2.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(hDst, 0L)), true);
        env2.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(hSrc, 0L)), true);
        env2.set(ALoc.getALoc(rdx), new KSet(64).insert(AbsVal.of(Global.getInstance(), 8L)), true);

        Context ctxA = Context.getEntryContext(fnA);
        for (Address a : List.of(a0, a1, a2, a3)) {
            ctxA.setValueBefore(a, env1);
        }
        Context ctxB = Context.getEntryContext(fnB);
        for (Address a : List.of(b0, b1, b2, b3)) {
            ctxB.setValueBefore(a, env2);
        }

        // Two leaf contexts at identical entry -> extractFunction(leaf) builds merged graph,
        // plus mark leafCtx1 callStringTruncated to trigger CONTEXT_MERGED_TRAVERSAL in all 4 cross-call paths.
        Context leafCtx1 = getOrCreateContext(ctxA, a1, leaf);
        leafCtx1.markCallStringTruncated();
        for (Address a : List.of(l0, l1, l2)) {
            leafCtx1.setValueBefore(a, env1);
        }
        Context leafCtx2 = getOrCreateContext(ctxB, b1, leaf);
        for (Address a : List.of(l0, l1, l2)) {
            leafCtx2.setValueBefore(a, env2);
        }
        ContextTransitionTable.getInstance().addEdge(leafCtx1, ctxA);
        ContextTransitionTable.getInstance().addEdge(leafCtx1, ctxB);

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        callIndex.record(ctxA, FrozenPcodeView.nativeOpId(a1, 0), leaf, leafCtx1, null, false, false, false);
        callIndex.record(ctxB, FrozenPcodeView.nativeOpId(b1, 0), leaf, leafCtx2, null, false, false, false);
        for (Context lc : List.of(leafCtx1, leafCtx2)) {
            callIndex.record(lc, FrozenPcodeView.nativeOpId(l1, 0), memcpyFn, null, "memcpy", false, false, true);
        }

        FrozenNativeFacts facts = freezeFacts(
                program, null, fnA, ctxA, Map.of(fnA, cfgA, fnB, cfgB, leaf, cfgL),
                pcodeView, callIndex, null);
        SliceService service = new SliceService(facts, 500);

        // Cross-call forward from ctxA store into truncated leafCtx1 + backward from ctxA load + tight budgets!
        NativeOpId storeA = FrozenPcodeView.nativeOpId(a0, 0);
        NativeOpId loadA = FrozenPcodeView.nativeOpId(a2, 0);
        NativeOpId leafStore = FrozenPcodeView.nativeOpId(l2, 0);
        NativeOpId leafLoad = FrozenPcodeView.nativeOpId(l0, 0);
        NativeOpId retA = FrozenPcodeView.nativeOpId(a2, 1);

        SliceResultEntry fwdTrunc = service.slice(new SliceService.SliceRequest(
                "fwd-trunc", null, storeA, ScopeId.context(ResolvedCallSiteIndex.toContextId(ctxA)),
                SliceDirection.FORWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.INCOMPLETE, fwdTrunc.assessment());
        assertTrue(fwdTrunc.members().contains(leafLoad));

        SliceResultEntry bwdTrunc = service.slice(new SliceService.SliceRequest(
                "bwd-trunc", null, loadA, ScopeId.context(ResolvedCallSiteIndex.toContextId(ctxA)),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.INCOMPLETE, bwdTrunc.assessment());
        assertTrue("bwdTrunc must reach leafStore across split spans", bwdTrunc.members().contains(leafStore));

        // Callee -> Caller truncated memory forward & backward + DATA_CALL_ARG truncated.
        SliceResultEntry calFwd = service.slice(new SliceService.SliceRequest(
                "cal-fwd", null, leafStore, ScopeId.context(ResolvedCallSiteIndex.toContextId(leafCtx1)),
                SliceDirection.FORWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.INCOMPLETE, calFwd.assessment());

        SliceResultEntry calBwd = service.slice(new SliceService.SliceRequest(
                "cal-bwd", null, leafLoad, ScopeId.context(ResolvedCallSiteIndex.toContextId(leafCtx1)),
                SliceDirection.BACKWARD, SliceRelations.DATA, 100));
        assertEquals(ComponentAssessment.INCOMPLETE, calBwd.assessment());

        // Cross-call budget exhaustion across all 4 boundary loops (workBudget = 1).
        for (SliceService.SliceRequest tightCross : List.of(
                new SliceService.SliceRequest("fwd-t1", null, storeA, ScopeId.context(ResolvedCallSiteIndex.toContextId(ctxA)),
                        SliceDirection.FORWARD, SliceRelations.DATA, 1),
                new SliceService.SliceRequest("bwd-t1", null, loadA, ScopeId.context(ResolvedCallSiteIndex.toContextId(ctxA)),
                        SliceDirection.BACKWARD, SliceRelations.DATA, 1),
                new SliceService.SliceRequest("calf-t1", null, leafStore, ScopeId.context(ResolvedCallSiteIndex.toContextId(leafCtx1)),
                        SliceDirection.FORWARD, SliceRelations.DATA, 1),
                new SliceService.SliceRequest("calb-t1", null, leafLoad, ScopeId.context(ResolvedCallSiteIndex.toContextId(leafCtx1)),
                        SliceDirection.BACKWARD, SliceRelations.DATA, 1),
                new SliceService.SliceRequest("ret-bwd-1", null, retA, ScopeId.context(ResolvedCallSiteIndex.toContextId(ctxA)),
                        SliceDirection.BACKWARD, SliceRelations.DATA, 1))) {
            assertEquals(ComponentAssessment.INCOMPLETE, service.slice(tightCross).assessment());
        }
        assertTrue(service.dependencyGraph(ScopeId.function(ResolvedCallSiteIndex.toFunctionId(leaf))).isPresent());
    }

    private static Varnode r8Varnode(Program program) {
        return new Varnode(program.getAddressFactory().getRegisterSpace()
                .getAddress(program.getRegister("R8").getOffset()), 8);
    }

    @Test
    public void testPe32ChkstkEspGetsClobberMultiWriterUpgradeUniqueLoadAndGlobalWrite() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createWin32Program("pe32_chkstk_gets_multi");
        createExecutableMemory(pb, "0x401000", 0x400);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Address a4 = pb.addr("0x401040");
        Address a5 = pb.addr("0x401050");
        Address aChk = pb.addr("0x401100");
        Address aGets = pb.addr("0x401110");
        Address aDirectUnk = pb.addr("0x401120");

        Function caller = pb.createEmptyFunction("pe32_caller", "0x401000", 0x80, IntegerDataType.dataType);
        Function chk = pb.createEmptyFunction("_chkstk", "0x401100", 0x10, null);
        Function getsFn = pb.createEmptyFunction("gets", "0x401110", 0x10, PointerDataType.dataType);
        Function unkDirect = pb.createEmptyFunction("unk_direct", "0x401120", 0x10, IntegerDataType.dataType);
        int txId = program.startTransaction("ext32");
        try {
            chk.setThunkedFunction(program.getExternalManager().addExtFunction(
                    "ntdll.dll", "_chkstk", null, SourceType.IMPORTED).getFunction());
            getsFn.setThunkedFunction(program.getExternalManager().addExtFunction(
                    "msvcrt.dll", "gets", null, SourceType.IMPORTED).getFunction());
            unkDirect.setThunkedFunction(program.getExternalManager().addExtFunction(
                    "msvcrt.dll", "unk_direct", null, SourceType.IMPORTED).getFunction());
        } finally {
            program.endTransaction(txId, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace unq = program.getAddressFactory().getUniqueSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode eax = new Varnode(reg.getAddress(program.getRegister("EAX").getOffset()), 4);
        Varnode ecx = new Varnode(reg.getAddress(program.getRegister("ECX").getOffset()), 4);
        Varnode esp = new Varnode(reg.getAddress(program.getRegister("ESP").getOffset()), 4);
        Varnode tmp = new Varnode(unq.getAddress(0x1000), 4);
        Varnode globVn = new Varnode(ram.getAddress(0x500000), 4);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode cGlobalAddr = new Varnode(cnst.getAddress(0x500000), 4);
        Varnode c16 = new Varnode(cnst.getAddress(16), 4);

        Map<Address, Instruction> instMap = new HashMap<>();
        // a0: direct Global write (COPY c16 -> globVn) + LOAD via Unique tmp + LOAD direct Global addr
        instMap.put(a0, mockInstruction(
                makeOp(a0, 0, PcodeOp.COPY, new Varnode[] {c16}, globVn),
                makeOp(a0, 1, PcodeOp.COPY, new Varnode[] {cGlobalAddr}, tmp),
                makeOp(a0, 2, PcodeOp.LOAD, new Varnode[] {ramId, tmp}, ecx),
                makeOp(a0, 3, PcodeOp.LOAD, new Varnode[] {ramId, globVn}, eax)));
        // a1: EAX=16; CALL _chkstk (modifies ESP in res.writtenALocs on 32-bit!) -> COPY esp -> ecx
        instMap.put(a1, mockInstruction(
                makeOp(a1, 0, PcodeOp.COPY, new Varnode[] {c16}, eax),
                makeOp(a1, 1, PcodeOp.CALL, new Varnode[] {new Varnode(aChk, 4)}, null),
                makeOp(a1, 2, PcodeOp.COPY, new Varnode[] {esp}, ecx)));
        // a2: CALL gets (clobberedWritable = true!)
        instMap.put(a2, mockInstruction(makeOp(a2, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aGets, 4)}, null)));
        // a3: direct CALL with NO resolved target in index -> UNMODELED_EXTERNAL_CALL
        instMap.put(a3, mockInstruction(makeOp(a3, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aDirectUnk, 4)}, null)));
        // a4: CALLIND reg ecx with NO resolved targets -> UNRESOLVED_INDIRECT_CALL
        instMap.put(a4, mockInstruction(makeOp(a4, 0, PcodeOp.CALLIND, new Varnode[] {ecx}, null)));
        // a5: LOAD from clobbered preEnv Global + RETURN
        instMap.put(a5, mockInstruction(
                makeOp(a5, 0, PcodeOp.LOAD, new Varnode[] {ramId, globVn}, eax),
                makeOp(a5, 1, PcodeOp.RETURN, new Varnode[] {eax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(caller);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a1, a2);
        cfg.addEdge(a2, a3);
        cfg.addEdge(a3, a4);
        cfg.addEdge(a4, a5);

        AbsEnv env = new AbsEnv();
        env.set(ALoc.getALoc(eax), new KSet(32).insert(AbsVal.of(Global.getInstance(), 16L)), true);
        AbsEnv clobberedEnv = new AbsEnv();
        clobberedEnv.setClobberState(ClobberState.EMPTY.addSpan(
                Global.getInstance(), 0x500000L, 0x500008L, false, null));

        Context ctx = Context.getEntryContext(caller);
        ctx.setValueBefore(a0, env);
        ctx.setValueBefore(a1, env);
        ctx.setValueBefore(a2, env);
        ctx.setValueBefore(a3, env);
        ctx.setValueBefore(a4, env);
        ctx.setValueBefore(a5, clobberedEnv);

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        callIndex.record(ctx, FrozenPcodeView.nativeOpId(a1, 1), chk, null, "_chkstk", false, false, true);
        callIndex.record(ctx, FrozenPcodeView.nativeOpId(a2, 0), getsFn, null, "gets", false, false, true);

        ProfileManifest pe32 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE32);
        FrozenNativeFacts facts = freezeFacts(
                program, pe32, caller, ctx, Map.of(caller, cfg), pcodeView, callIndex, null);
        DependencyGraph.LocalContextDependencyGraph g = new NativeDependencyExtractor(facts).extractContext(ctx);
        assertFalse(g.isComplete());
        // Check a1:2 COPY(esp) links back to a1:1 CALL(_chkstk).
        assertTrue(g.incoming(FrozenPcodeView.nativeOpId(a1, 2)).stream()
                .anyMatch(e -> e.from().equals(FrozenPcodeView.nativeOpId(a1, 1))));
        assertTrue(g.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNRESOLVED_INDIRECT_CALL));
        assertTrue(g.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNMODELED_EXTERNAL_CALL));
        assertTrue(g.edges().stream().anyMatch(e -> e.kind() == DependencyKind.DATA_UNIQUE));

        // Multi-context extractFunction upgrade: two contexts where different writers feed the same reader.
        Address cFn = pb.addr("0x401200");
        Address cFnIf = pb.addr("0x401210");
        Address cFnW1 = pb.addr("0x401220");
        Address cFnW2 = pb.addr("0x401230");
        Address cFnRd = pb.addr("0x401240");
        Function multiFn = pb.createEmptyFunction("upgrade_fn", "0x401200", 0x60, IntegerDataType.dataType);
        Varnode zf = new Varnode(reg.getAddress(program.getRegister("ZF").getOffset()), 1);
        Map<Address, Instruction> mMap = new HashMap<>();
        mMap.put(cFn, mockInstruction(makeOp(cFn, 0, PcodeOp.CBRANCH, new Varnode[] {new Varnode(cFnW1, 4), zf}, null)));
        mMap.put(cFnIf, mockInstruction(makeOp(cFnIf, 0, PcodeOp.STORE, new Varnode[] {ramId, eax, c16}, null)));
        mMap.put(cFnW1, mockInstruction(makeOp(cFnW1, 0, PcodeOp.STORE, new Varnode[] {ramId, eax, c16}, null)));
        mMap.put(cFnW2, mockInstruction(makeOp(cFnW2, 0, PcodeOp.STORE, new Varnode[] {ramId, eax, c16}, null)));
        mMap.put(cFnRd, mockInstruction(makeOp(cFnRd, 0, PcodeOp.LOAD, new Varnode[] {ramId, eax}, eax)));
        CFG mCfg = CFG.getCFG(multiFn);
        mCfg.addEdge(cFn, cFnW1);
        mCfg.addEdge(cFn, cFnW2);
        mCfg.addEdge(cFnW1, cFnRd);
        mCfg.addEdge(cFnW2, cFnRd);
        Context mc1 = Context.getEntryContext(multiFn);
        Context mc2 = getOrCreateContext(ctx, a0, multiFn);
        AbsEnv eAddr = new AbsEnv();
        eAddr.set(ALoc.getALoc(eax), new KSet(32).insert(AbsVal.of(Global.getInstance(), 0x500020L)), true);
        for (Address a : List.of(cFn, cFnIf, cFnW1, cFnW2, cFnRd)) {
            mc1.setValueBefore(a, eAddr);
            mc2.setValueBefore(a, eAddr);
        }
        assertNotNull(new NativeDependencyExtractor(freezeFacts(
                program, pe32, multiFn, mc1, Map.of(multiFn, mCfg), new FrozenPcodeView(mMap::get),
                new ResolvedCallSiteIndex(), null)).extractFunction(ResolvedCallSiteIndex.toFunctionId(multiFn)));
        assertTrue(cEmptyExecuteAll(facts));
    }

    private static boolean cEmptyExecuteAll(FrozenNativeFacts facts) {
        return new SliceService(facts, 100).executeAll(null, null).isEmpty();
    }

    @Test
    public void testConsecutiveMemoryExtentChainViaRegFilteringAndMissingCfg() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createSysV64Program("mem_chain_sysv");
        createExecutableMemory(pb, "0x401000", 0x400);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address m0 = pb.addr("0x401000");
        Address m1 = pb.addr("0x401010");
        Address m2 = pb.addr("0x401020");
        Address mH0 = pb.addr("0x401100");
        Address aMemcpy = pb.addr("0x401200");
        Address aNoCfg = pb.addr("0x401300");

        Function memChainFn = pb.createEmptyFunction("mem_chain", "0x401000", 0x40, IntegerDataType.dataType);
        Function twoRegCallee = pb.createEmptyFunction("two_reg", "0x401100", 0x20, IntegerDataType.dataType);
        Function memcpyFn = pb.createEmptyFunction("memcpy", "0x401200", 0x10, PointerDataType.dataType);
        Function noCfgFn = pb.createEmptyFunction("no_cfg", "0x401300", 0x10, IntegerDataType.dataType);
        int tx = program.startTransaction("memcpy sysv");
        try {
            ExternalLocation memcpyExt = program.getExternalManager().addExtFunction(
                    "libc.so.6", "memcpy", null, SourceType.IMPORTED);
            memcpyExt.getFunction().setReturnType(PointerDataType.dataType, SourceType.IMPORTED);
            memcpyFn.setThunkedFunction(memcpyExt.getFunction());
        } finally {
            program.endTransaction(tx, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rsi = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rdx = new Varnode(reg.getAddress(program.getRegister("RDX").getOffset()), 8);
        Varnode rcx = new Varnode(reg.getAddress(program.getRegister("RCX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode rbx = new Varnode(reg.getAddress(program.getRegister("RBX").getOffset()), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode c4 = new Varnode(cnst.getAddress(4), 4);
        Varnode c16 = new Varnode(cnst.getAddress(16), 8);

        Map<Address, Instruction> cMap = new HashMap<>();
        // m0: STORE [rdi=hSrc]=c4, COPY rdi=16 -> m1: CALL memcpy(hSrc, hSrc, 4), CALL two_reg -> m2: LOAD [rdi], RETURN rax
        cMap.put(m0, mockInstruction(
                makeOp(m0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c4}, null),
                makeOp(m0, 1, PcodeOp.COPY, new Varnode[] {c16}, rdi)));
        cMap.put(m1, mockInstruction(
                makeOp(m1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aMemcpy, 8)}, null),
                makeOp(m1, 1, PcodeOp.CALL, new Varnode[] {new Varnode(mH0, 8)}, null)));
        cMap.put(m2, mockInstruction(
                makeOp(m2, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rcx),
                makeOp(m2, 1, PcodeOp.COPY, new Varnode[] {rax}, rbx),
                makeOp(m2, 2, PcodeOp.RETURN, new Varnode[] {rbx}, null)));
        // mH0 uses rdi AND rcx, defines rax AND rbx -> viaRegALoc mismatch filtering in both directions!
        cMap.put(mH0, mockInstruction(
                makeOp(mH0, 0, PcodeOp.INT_ADD, new Varnode[] {rdi, rcx}, rax),
                makeOp(mH0, 1, PcodeOp.COPY, new Varnode[] {c16}, rbx),
                makeOp(mH0, 2, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        CFG cCfg = CFG.getCFG(memChainFn);
        cCfg.addEdge(m0, m1);
        cCfg.addEdge(m1, m2);
        CFG hCfg = CFG.getCFG(twoRegCallee);

        Heap hSrc = Heap.getHeap(m0, Context.getEntryContext(memChainFn));
        AbsEnv mEnv = new AbsEnv();
        mEnv.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(hSrc, 0L)), true);
        mEnv.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(hSrc, 0L)), true);
        mEnv.set(ALoc.getALoc(rdx), new KSet(64).insert(AbsVal.of(Global.getInstance(), 4L)), true);

        Context mCtx = Context.getEntryContext(memChainFn);
        mCtx.setValueBefore(m0, mEnv);
        mCtx.setValueBefore(m1, mEnv);
        mCtx.setValueBefore(m2, mEnv);
        Context hCtx = getOrCreateContext(mCtx, m1, twoRegCallee);
        hCtx.setValueBefore(mH0, mEnv);
        ContextTransitionTable.getInstance().addEdge(hCtx, mCtx);

        // Include noCfgCtx in Context pool but omit from cfgs to exercise empty CFG fallback.
        Context noCfgCtx = getOrCreateContext(mCtx, aNoCfg, noCfgFn);
        noCfgCtx.setValueBefore(aNoCfg, new AbsEnv());

        ResolvedCallSiteIndex cIdx = new ResolvedCallSiteIndex();
        cIdx.record(mCtx, FrozenPcodeView.nativeOpId(m1, 0), memcpyFn, null, "memcpy", false, false, true);
        cIdx.record(mCtx, FrozenPcodeView.nativeOpId(m1, 1), twoRegCallee, hCtx, null, false, false, false);

        FrozenNativeFacts facts = freezeFacts(
                program, null, memChainFn, mCtx, Map.of(memChainFn, cCfg, twoRegCallee, hCfg),
                new FrozenPcodeView(cMap::get), cIdx, null);
        assertTrue(new NativeDependencyExtractor(facts).extractContext(noCfgCtx).nodes().isEmpty());

        SliceService cSvc = new SliceService(facts, 100);
        ContextId mCtxId = ResolvedCallSiteIndex.toContextId(mCtx);
        SliceResultEntry memRes = cSvc.slice(new SliceService.SliceRequest(
                "mem-chain", null, FrozenPcodeView.nativeOpId(m0, 0), ScopeId.context(mCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertTrue(memRes.members().contains(FrozenPcodeView.nativeOpId(m2, 0)));

        // viaRegALoc mismatch filtering forward from m0:1 (RDI) skips rcx, backward from m2:1 (RAX) skips rbx.
        SliceResultEntry regFilterFwd = cSvc.slice(new SliceService.SliceRequest(
                "via-reg-fwd", null, FrozenPcodeView.nativeOpId(m0, 1), ScopeId.context(mCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertTrue(regFilterFwd.members().contains(FrozenPcodeView.nativeOpId(mH0, 0)));

        SliceResultEntry regFilterBwd = cSvc.slice(new SliceService.SliceRequest(
                "via-reg-bwd", null, FrozenPcodeView.nativeOpId(m2, 1), ScopeId.context(mCtxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertTrue(regFilterBwd.members().contains(FrozenPcodeView.nativeOpId(mH0, 0)));
        assertFalse(regFilterBwd.members().contains(FrozenPcodeView.nativeOpId(mH0, 1)));

        // Backward from mH0:0 exercises enteredFromCallerArg passthrough bypass at m1:1.
        SliceResultEntry calleeArgBwd = cSvc.slice(new SliceService.SliceRequest(
                "callee-arg-bwd", null, FrozenPcodeView.nativeOpId(mH0, 0), ScopeId.context(ResolvedCallSiteIndex.toContextId(hCtx)),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertTrue(calleeArgBwd.members().contains(FrozenPcodeView.nativeOpId(m0, 1)));

        // Cross-call budget exhaustion across tight budget=1 on callee-arg-bwd & reg-filter-fwd.
        assertEquals(ComponentAssessment.INCOMPLETE, cSvc.slice(new SliceService.SliceRequest(
                "tight-cross-1", null, FrozenPcodeView.nativeOpId(m0, 1), ScopeId.context(mCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 1)).assessment());
        assertEquals(ComponentAssessment.INCOMPLETE, cSvc.slice(new SliceService.SliceRequest(
                "tight-cross-2", null, FrozenPcodeView.nativeOpId(mH0, 0), ScopeId.context(ResolvedCallSiteIndex.toContextId(hCtx)),
                SliceDirection.BACKWARD, SliceRelations.DATA, 0)).assessment());

        // fact == null STORE & RETURN fallback + BigVal pointer uncertainty + mapped symbol call.
        Address fFallback = pb.addr("0x401450");
        Address fBig = pb.addr("0x401460");
        Address fAtoi = pb.addr("0x401470");
        Function fbFn = pb.createEmptyFunction("fb_fn", "0x401450", 0x20, IntegerDataType.dataType);
        Function atoiFn = pb.createEmptyFunction("atoi", "0x401470", 0x10, IntegerDataType.dataType);
        FunctionModelManager.mapAddress2Symbol(fAtoi, "atoi");
        try {
            Map<Address, Instruction> fbMap = new HashMap<>();
            fbMap.put(fFallback, mockInstruction(
                    makeOp(fFallback, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c4}, null),
                    makeOp(fFallback, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));
            fbMap.put(fBig, mockInstruction(
                    makeOp(fBig, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c4}, null),
                    makeOp(fBig, 1, PcodeOp.CALL, new Varnode[] {new Varnode(fAtoi, 8)}, null)));
            CFG fbCfg = CFG.getCFG(fbFn);
            fbCfg.addEdge(fFallback, fBig);
            Context fbCtx = Context.getEntryContext(fbFn);
            // Omit fFallback from fbCtx so fact == null at fFallback (STORE + RETURN); give fBig a BigVal pointer.
            AbsEnv bigEnv = new AbsEnv();
            bigEnv.set(ALoc.getALoc(rdi),
                    new KSet(64).insert(new AbsVal(Global.getInstance(), BigInteger.ONE.shiftLeft(80))), true);
            fbCtx.setValueBefore(fBig, bigEnv);
            // Intentionally leave ResolvedCallSiteIndex empty for fBig:1 so PurePcodeTransfer fallback runs.
            DependencyGraph.LocalContextDependencyGraph fbGraph = new NativeDependencyExtractor(freezeFacts(
                    program, null, fbFn, fbCtx, Map.of(fbFn, fbCfg),
                    new FrozenPcodeView(fbMap::get), new ResolvedCallSiteIndex(), null)).extractContext(fbCtx);
            assertFalse(fbGraph.isComplete());
            assertNotNull(atoiFn);
        } finally {
            FunctionModelManager.resetConfig();
        }
    }

    @Test
    public void testNullAbiFallbackAndDisjointExtentAndDirectGlobalRead() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createSysV64Program("null_abi_disjoint");
        createExecutableMemory(pb, "0x401000", 0x400);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // caller: c0 (COPY globVn -> rax; STORE [rdi=hSrc]=c4) -> c1 (CALL memcpy(hDst, hSrc, 4), CALL internalFn, CALL unmodeled)
        //      -> c2 (LOAD [rsi=hDst] -> rcx)
        Address c0 = pb.addr("0x401000");
        Address c1 = pb.addr("0x401010");
        Address c2 = pb.addr("0x401020");
        Address i0 = pb.addr("0x401100");
        Address aMemcpy = pb.addr("0x401200");
        Address aUnk = pb.addr("0x401220");

        Function caller = pb.createEmptyFunction("c_fn", "0x401000", 0x40, IntegerDataType.dataType);
        Function inner = pb.createEmptyFunction("i_fn", "0x401100", 0x20, IntegerDataType.dataType);
        Function memcpyFn = pb.createEmptyFunction("memcpy", "0x401200", 0x10, PointerDataType.dataType);
        Function unkFn = pb.createEmptyFunction("unk_null_abi", "0x401220", 0x10, IntegerDataType.dataType);
        int tx = program.startTransaction("ext null abi");
        try {
            ExternalLocation mExt = program.getExternalManager().addExtFunction(
                    "libc.so.6", "memcpy", null, SourceType.IMPORTED);
            mExt.getFunction().setReturnType(PointerDataType.dataType, SourceType.IMPORTED);
            memcpyFn.setThunkedFunction(mExt.getFunction());
            unkFn.setThunkedFunction(program.getExternalManager().addExtFunction(
                    "libc.so.6", "unk_null_abi", null, SourceType.IMPORTED).getFunction());
        } finally {
            program.endTransaction(tx, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rsi = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rdx = new Varnode(reg.getAddress(program.getRegister("RDX").getOffset()), 8);
        Varnode rcx = new Varnode(reg.getAddress(program.getRegister("RCX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode globVn = new Varnode(ram.getAddress(0x500000), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode c4 = new Varnode(cnst.getAddress(4), 4);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(c0, mockInstruction(
                makeOp(c0, 0, PcodeOp.COPY, new Varnode[] {c4}, globVn),
                makeOp(c0, 1, PcodeOp.COPY, new Varnode[] {globVn}, rax),
                makeOp(c0, 2, PcodeOp.STORE, new Varnode[] {ramId, rsi, c4}, null)));
        instMap.put(c1, mockInstruction(
                makeOp(c1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aMemcpy, 8)}, null),
                makeOp(c1, 1, PcodeOp.CALL, new Varnode[] {new Varnode(i0, 8)}, null),
                makeOp(c1, 2, PcodeOp.CALL, new Varnode[] {new Varnode(aUnk, 8)}, null)));
        instMap.put(c2, mockInstruction(
                makeOp(c2, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rcx)));
        instMap.put(i0, mockInstruction(
                makeOp(i0, 0, PcodeOp.COPY, new Varnode[] {rdi}, rax),
                makeOp(i0, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cCfg = CFG.getCFG(caller);
        cCfg.addEdge(c0, c1);
        cCfg.addEdge(c1, c2);
        CFG iCfg = CFG.getCFG(inner);

        Heap hDst = Heap.getHeap(c0, Context.getEntryContext(caller));
        Heap hSrc = Heap.getHeap(c2, Context.getEntryContext(caller));
        AbsEnv env = new AbsEnv();
        env.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(hDst, 0L)), true);
        env.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(hSrc, 0L)), true);
        env.set(ALoc.getALoc(rdx), new KSet(64).insert(AbsVal.of(Global.getInstance(), 4L)), true);

        Context cCtx = Context.getEntryContext(caller);
        cCtx.setValueBefore(c0, env);
        cCtx.setValueBefore(c1, env);
        cCtx.setValueBefore(c2, env);
        Context iCtx = getOrCreateContext(cCtx, c1, inner);
        iCtx.setValueBefore(i0, env);
        ContextTransitionTable.getInstance().addEdge(iCtx, cCtx);

        ResolvedCallSiteIndex idx = new ResolvedCallSiteIndex();
        idx.record(cCtx, FrozenPcodeView.nativeOpId(c1, 0), memcpyFn, null, "memcpy", false, false, true);
        idx.record(cCtx, FrozenPcodeView.nativeOpId(c1, 1), inner, iCtx, null, false, false, false);
        idx.record(cCtx, FrozenPcodeView.nativeOpId(c1, 2), unkFn, null, "unk_null_abi", false, false, true);

        // Null GhidraAbiAdapter exercises abi == null fallback across internal + external + queryMemoryRead.
        ReadOnlyRunContext nullAbiCtx = new ReadOnlyRunContext(
                program, GlobalState.flatAPI, GlobalState.arch, null, pcodeView, null, 50, 3, false, false);
        FrozenNativeFacts facts = FrozenNativeFacts.freeze(
                null, pcodeView, CallGraph.fromNativeTransitions(caller, Map.of()),
                caller, cCtx, Map.of(caller, cCfg, inner, iCfg), idx,
                new UnresolvedControlFlowLedger(), nullAbiCtx);

        SliceService svc = new SliceService(facts, 200);
        ContextId cCtxId = ResolvedCallSiteIndex.toContextId(cCtx);
        // Forward from STORE [hSrc] reaches memcpy (hSrc), does NOT cross disjoint hDst LOAD [c2:0]!
        SliceResultEntry disjointFwd = svc.slice(new SliceService.SliceRequest(
                "disjoint-fwd", null, FrozenPcodeView.nativeOpId(c0, 2), ScopeId.context(cCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertTrue(disjointFwd.members().contains(FrozenPcodeView.nativeOpId(c1, 0)));
        assertFalse(disjointFwd.members().contains(FrozenPcodeView.nativeOpId(c2, 0)));

        // DependencyGraph & MemorySpan invariants + uninit/incomplete provenance + stack-param callee fallback.
        DependencyGraph fnG = svc.dependencyGraph(ScopeId.function(ResolvedCallSiteIndex.toFunctionId(caller))).orElseThrow();
        assertTrue(fnG.outgoing(null).isEmpty());
        assertTrue(fnG.incoming(null).isEmpty());
        DependencyGraph.MemorySpan s04 = new DependencyGraph.MemorySpan(Global.getInstance(), 0, 4, true);
        DependencyGraph.MemorySpan s812 = new DependencyGraph.MemorySpan(Global.getInstance(), 8, 12, true);
        assertFalse(s04.overlaps(null));
        assertFalse(s04.overlaps(s812));
        assertTrue(s04.intersect(s812) == null);

        // Uninitialized pointer KSet + incomplete ProvenanceSet on STORE/LOAD.
        Address u0 = pb.addr("0x401300");
        Function uFn = pb.createEmptyFunction("uninit_prov", "0x401300", 0x20, IntegerDataType.dataType);
        Map<Address, Instruction> uMap = new HashMap<>();
        uMap.put(u0, mockInstruction(makeOp(u0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c4}, null)));
        CFG uCfg = CFG.getCFG(uFn);
        Context uCtx = Context.getEntryContext(uFn);
        AbsEnv uEnv = new AbsEnv();
        uEnv.set(ALoc.getALoc(rdi), KSet.getUninitialized(64), true);
        uCtx.setValueBefore(u0, uEnv);
        DependencyGraph.LocalContextDependencyGraph uG = new NativeDependencyExtractor(freezeFacts(
                program, null, uFn, uCtx, Map.of(uFn, uCfg), new FrozenPcodeView(uMap::get),
                new ResolvedCallSiteIndex(), null)).extractContext(uCtx);
        assertFalse(uG.isComplete());
        assertTrue(uG.outgoing(null).isEmpty());
        assertTrue(uG.incoming(null).isEmpty());
        assertTrue(uG.edgeMetadata(null) == null);

        // Incomplete ProvenanceSet on normal KSet + unvisited CALLIND + MAY cross-call + EdgeMetadata/MemorySpan edges.
        Address p0 = pb.addr("0x401320");
        Address p1 = pb.addr("0x401330");
        Function provFn = pb.createEmptyFunction("prov_fn", "0x401320", 0x30, IntegerDataType.dataType);
        Map<Address, Instruction> pMap = new HashMap<>();
        pMap.put(p0, mockInstruction(
                makeOp(p0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c4}, null),
                makeOp(p0, 1, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rax)));
        pMap.put(p1, mockInstruction(makeOp(p1, 0, PcodeOp.CALLIND, new Varnode[] {rax}, null)));
        CFG pCfg = CFG.getCFG(provFn);
        pCfg.addEdge(p0, p1);
        Context pCtx = Context.getEntryContext(provFn);
        AbsEnv pEnv = new AbsEnv();
        pEnv.set(ALoc.getALoc(rdi),
                new KSet(64).insert(AbsVal.of(Global.getInstance(), 0x500040L))
                        .addProvenance(ProvenanceSet.incomplete(DiagnosticCode.CONVERGENCE_WIDENED)),
                true);
        pCtx.setValueBefore(p0, pEnv);
        // Leave p1 without AbsEnv so CALLIND has fact == null (exercises op.getOpcode()==CALLIND branch),
        // and add a blank-symbol unresolved external call in ResolvedCallSiteIndex.
        ResolvedCallSiteIndex pIdx = new ResolvedCallSiteIndex();
        pIdx.record(pCtx, FrozenPcodeView.nativeOpId(p1, 0), unkFn, null, "   ", true, false, true);
        DependencyGraph.LocalContextDependencyGraph pG = new NativeDependencyExtractor(freezeFacts(
                program, null, provFn, pCtx, Map.of(provFn, pCfg),
                new FrozenPcodeView(pMap::get), pIdx, null)).extractContext(pCtx);
        assertFalse(pG.isComplete());

        // EdgeMetadata null spans + MemorySpan invalid begin>=end assertion.
        DependencyGraph.EdgeMetadata nullSpanMeta = new DependencyGraph.EdgeMetadata(null, (List<DependencyGraph.MemorySpan>) null, false, false);
        assertTrue(nullSpanMeta.memorySpans().isEmpty());
        try {
            new DependencyGraph.MemorySpan(Global.getInstance(), 8, 8, true);
            org.junit.Assert.fail("Expected IllegalArgumentException for begin >= end");
        } catch (IllegalArgumentException expected) {
            assertNotNull(expected.getMessage());
        }
    }

    @Test
    public void testMultiExternalIndirectTruncatedCallerAndMayCrossCall() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createSysV64Program("multi_ext_trunc_caller");
        createExecutableMemory(pb, "0x401000", 0x500);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // caller (truncated!) -> c0 STORE -> c1 CALL inner (non-truncated, has MAY store + MAY load)
        // -> c2 CALL malloc -> c3 CALLIND [memcpy, memset] -> c4 LOAD + CALL inner2 (receives RAX from inner1!)
        Address c0 = pb.addr("0x401000");
        Address c1 = pb.addr("0x401010");
        Address c2 = pb.addr("0x401020");
        Address c3 = pb.addr("0x401030");
        Address c4 = pb.addr("0x401040");
        Address i0 = pb.addr("0x401100");
        Address i1 = pb.addr("0x401110");
        Address aMalloc = pb.addr("0x401200");

        Function caller = pb.createEmptyFunction("trunc_caller", "0x401000", 0x60, IntegerDataType.dataType);
        Function inner = pb.createEmptyFunction("may_inner", "0x401100", 0x40, IntegerDataType.dataType);
        Function mallocFn = pb.createEmptyFunction("malloc", "0x401200", 0x10, PointerDataType.dataType);
        Function memcpyFn = pb.createEmptyFunction("memcpy", "0x401210", 0x10, PointerDataType.dataType);
        Function memsetFn = pb.createEmptyFunction("memset", "0x401220", 0x10, PointerDataType.dataType);
        int tx = program.startTransaction("multi ext");
        try {
            ExternalLocation eMalloc = program.getExternalManager().addExtFunction("libc.so.6", "malloc", null, SourceType.IMPORTED);
            eMalloc.getFunction().setReturnType(PointerDataType.dataType, SourceType.IMPORTED);
            mallocFn.setThunkedFunction(eMalloc.getFunction());
            ExternalLocation eMemcpy = program.getExternalManager().addExtFunction("libc.so.6", "memcpy", null, SourceType.IMPORTED);
            eMemcpy.getFunction().setReturnType(PointerDataType.dataType, SourceType.IMPORTED);
            memcpyFn.setThunkedFunction(eMemcpy.getFunction());
            ExternalLocation eMemset = program.getExternalManager().addExtFunction("libc.so.6", "memset", null, SourceType.IMPORTED);
            eMemset.getFunction().setReturnType(PointerDataType.dataType, SourceType.IMPORTED);
            memsetFn.setThunkedFunction(eMemset.getFunction());
        } finally {
            program.endTransaction(tx, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rsi = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rdx = new Varnode(reg.getAddress(program.getRegister("RDX").getOffset()), 8);
        Varnode rcx = new Varnode(reg.getAddress(program.getRegister("RCX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode c8 = new Varnode(cnst.getAddress(8), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(c0, mockInstruction(
                makeOp(c0, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c8}, null),
                makeOp(c0, 1, PcodeOp.COPY, new Varnode[] {c8}, rdi)));
        instMap.put(c1, mockInstruction(
                makeOp(c1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(i0, 8)}, null)));
        instMap.put(c2, mockInstruction(
                makeOp(c2, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aMalloc, 8)}, null),
                makeOp(c2, 1, PcodeOp.COPY, new Varnode[] {rax}, rdi)));
        instMap.put(c3, mockInstruction(
                makeOp(c3, 0, PcodeOp.CALLIND, new Varnode[] {rcx}, null)));
        instMap.put(c4, mockInstruction(
                makeOp(c4, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rcx),
                makeOp(c4, 1, PcodeOp.RETURN, new Varnode[] {rcx}, null)));

        // inner reads & stores via MAY pointer (KSet of 2 heap targets) so entryLoad & exitStore are definite=false!
        instMap.put(i0, mockInstruction(
                makeOp(i0, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rcx),
                makeOp(i0, 1, PcodeOp.COPY, new Varnode[] {rcx}, rax)));
        instMap.put(i1, mockInstruction(
                makeOp(i1, 0, PcodeOp.STORE, new Varnode[] {ramId, rdi, c8}, null),
                makeOp(i1, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cCfg = CFG.getCFG(caller);
        cCfg.addEdge(c0, c1);
        cCfg.addEdge(c1, c2);
        cCfg.addEdge(c2, c3);
        cCfg.addEdge(c3, c4);
        CFG iCfg = CFG.getCFG(inner);
        iCfg.addEdge(i0, i1);

        Heap h1 = Heap.getHeap(c0, Context.getEntryContext(caller));
        Heap h2 = Heap.getHeap(c2, Context.getEntryContext(caller));
        AbsEnv cEnv = new AbsEnv();
        cEnv.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(h1, 0L)), true);
        cEnv.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(h1, 0L)), true);
        cEnv.set(ALoc.getALoc(rdx), new KSet(64).insert(AbsVal.of(Global.getInstance(), 8L)), true);

        AbsEnv mayEnv = new AbsEnv();
        mayEnv.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(h1, 0L)).insert(AbsVal.of(h2, 0L)), true);

        Context cCtx = Context.getEntryContext(caller);
        cCtx.markCallStringTruncated();
        for (Address a : List.of(c0, c1, c2, c3, c4)) {
            cCtx.setValueBefore(a, cEnv);
        }
        Context iCtx = getOrCreateContext(cCtx, c1, inner);
        iCtx.setValueBefore(i0, mayEnv);
        iCtx.setValueBefore(i1, mayEnv);
        ContextTransitionTable.getInstance().addEdge(iCtx, cCtx);

        ResolvedCallSiteIndex idx = new ResolvedCallSiteIndex();
        idx.record(cCtx, FrozenPcodeView.nativeOpId(c1, 0), inner, iCtx, null, false, false, false);
        idx.record(cCtx, FrozenPcodeView.nativeOpId(c2, 0), mallocFn, null, "malloc", false, false, true);
        // Multiple external indirect targets -> singleTarget = false in applyExternalCalleeModels!
        idx.record(cCtx, FrozenPcodeView.nativeOpId(c3, 0), memcpyFn, null, "memcpy", true, false, true);
        idx.record(cCtx, FrozenPcodeView.nativeOpId(c3, 0), memsetFn, null, "memset", true, false, true);

        SliceService svc = new SliceService(freezeFacts(
                program, null, caller, cCtx, Map.of(caller, cCfg, inner, iCfg), pcodeView, idx, null), 200);
        ContextId cCtxId = ResolvedCallSiteIndex.toContextId(cCtx);
        // Forward from c0:0 through truncated caller -> non-truncated MAY inner, plus backward from c4:0!
        assertEquals(ComponentAssessment.INCOMPLETE, svc.slice(new SliceService.SliceRequest(
                "trunc-caller-fwd", null, FrozenPcodeView.nativeOpId(c0, 0), ScopeId.context(cCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50)).assessment());
        assertEquals(ComponentAssessment.INCOMPLETE, svc.slice(new SliceService.SliceRequest(
                "trunc-caller-bwd", null, FrozenPcodeView.nativeOpId(c4, 0), ScopeId.context(cCtxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50)).assessment());
    }

    @Test
    public void testStackParamFallbackCallindUniqueAndUnresolvedDirectCall() throws Exception {
        ProgramBuilder pb = createSysV64Program("stack_fallback_x64");
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Address s0 = pb.addr("0x401100");
        Address s1 = pb.addr("0x401110");

        Function caller = pb.createEmptyFunction("caller", "0x401000", 0x50, IntegerDataType.dataType);
        Function stackCallee = pb.createEmptyFunction("stack_only", "0x401100", 0x30, IntegerDataType.dataType);
        int tx = program.startTransaction("stack param");
        try {
            ParameterImpl stackParam = new ParameterImpl(
                    "sarg", IntegerDataType.dataType, 8, program, SourceType.IMPORTED);
            stackCallee.updateFunction(
                    null, null, List.of(stackParam), FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.IMPORTED);
        } finally {
            program.endTransaction(tx, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace uniq = program.getAddressFactory().getUniqueSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode uTarget = new Varnode(uniq.getAddress(0x1000), 8);
        Varnode c1 = new Varnode(cnst.getAddress(1), 8);
        Varnode cs0 = new Varnode(s0, 8);
        Varnode unknownCallee = new Varnode(pb.addr("0x402000"), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        // a0: COPY c1 -> uTarget, CALLIND(unique uTarget) within same instruction (unique is intra-instruction!),
        // plus constant-target CALLIND(c1) exercising !targetVn.isConstant() false branch.
        instMap.put(a0, mockInstruction(
                makeOp(a0, 0, PcodeOp.COPY, new Varnode[] {c1}, uTarget),
                makeOp(a0, 1, PcodeOp.CALLIND, new Varnode[] {uTarget}, null)));
        // a1: CALLIND(constant target c1) -> unresolved indirect call with constant target
        instMap.put(a1, mockInstruction(
                makeOp(a1, 0, PcodeOp.CALLIND, new Varnode[] {c1}, null)));
        // a2: CALL(unknownCallee) (fact == null & targets.isEmpty()), then INT_ADD(RDI, RDI, c1) -> RDI
        instMap.put(a2, mockInstruction(
                makeOp(a2, 0, PcodeOp.CALL, new Varnode[] {unknownCallee}, null),
                makeOp(a2, 1, PcodeOp.INT_ADD, new Varnode[] {rdi, rdi, c1}, rdi)));
        // a3: CALL(stackCallee) + RETURN(RAX)
        instMap.put(a3, mockInstruction(
                makeOp(a3, 0, PcodeOp.CALL, new Varnode[] {cs0}, null),
                makeOp(a3, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));
        // stackCallee reads RDI and returns RAX
        instMap.put(s0, mockInstruction(
                makeOp(s0, 0, PcodeOp.COPY, new Varnode[] {rdi}, rax)));
        instMap.put(s1, mockInstruction(
                makeOp(s1, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cCfg = CFG.getCFG(caller);
        cCfg.addEdge(a0, a1);
        cCfg.addEdge(a1, a2);
        cCfg.addEdge(a2, a3);
        CFG sCfg = CFG.getCFG(stackCallee);
        sCfg.addEdge(s0, s1);

        Context cCtx = Context.getEntryContext(caller);
        AbsEnv env = new AbsEnv();
        cCtx.setValueBefore(a1, env);
        cCtx.setValueBefore(a3, env);
        Context sCtx = getOrCreateContext(cCtx, a3, stackCallee);
        sCtx.setValueBefore(s0, env);
        sCtx.setValueBefore(s1, env);
        ContextTransitionTable.getInstance().addEdge(sCtx, cCtx);

        ResolvedCallSiteIndex idx = new ResolvedCallSiteIndex();
        idx.record(cCtx, FrozenPcodeView.nativeOpId(a3, 0), stackCallee, sCtx, null, false, false, false);

        SliceService svc = new SliceService(freezeFacts(
                program, null, caller, cCtx, Map.of(caller, cCfg, stackCallee, sCfg), pcodeView, idx, null), 200);
        svc.markCheckerCapabilitiesEvaluated(Set.of(CapabilityId.S03), true, "");
        svc.markCheckerCapabilitiesEvaluated(Set.of(CapabilityId.S03), true, "Checker ok");

        ContextId cCtxId = ResolvedCallSiteIndex.toContextId(cCtx);
        // workBudget = null falls back cleanly; traverses stack-only callee ABI fallback
        SliceResultEntry fwd = svc.slice(new SliceService.SliceRequest(
                "stack-fallback-fwd", null, FrozenPcodeView.nativeOpId(a2, 1), ScopeId.context(cCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, null));
        assertTrue(fwd.members().contains(FrozenPcodeView.nativeOpId(s0, 0)));
        assertTrue(fwd.members().contains(FrozenPcodeView.nativeOpId(a3, 1)));
        // Indirect target read via unique uTarget links a0:0 -> a0:1
        SliceResultEntry uniqFwd = svc.slice(new SliceService.SliceRequest(
                "uniq-ind-fwd", null, FrozenPcodeView.nativeOpId(a0, 0), ScopeId.context(cCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertTrue(uniqFwd.members().contains(FrozenPcodeView.nativeOpId(a0, 1)));
        // workBudget = 0 triggers immediate BUDGET_EXCEEDED without traversing edges
        SliceResultEntry zeroBudget = svc.slice(new SliceService.SliceRequest(
                "zero-budget", null, FrozenPcodeView.nativeOpId(a2, 1), ScopeId.context(cCtxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 0));
        assertEquals(ComponentAssessment.INCOMPLETE, zeroBudget.assessment());
        // executeAll with empty CLI requests + multi-request same-checker null budget triggering allowed <= 0
        SliceService fairSvc = new SliceService(freezeFacts(
                program, null, caller, cCtx, Map.of(caller, cCfg, stackCallee, sCfg), pcodeView, idx, null), 10);
        List<SliceResultEntry> fairRes = fairSvc.executeAll(List.of(), List.of(
                new SliceService.SliceRequest("r1", "chk", FrozenPcodeView.nativeOpId(a2, 1),
                        ScopeId.context(cCtxId), SliceDirection.FORWARD, SliceRelations.DATA, null),
                new SliceService.SliceRequest("r2", "chk", FrozenPcodeView.nativeOpId(a0, 0),
                        ScopeId.context(cCtxId), SliceDirection.FORWARD, SliceRelations.DATA, null)));
        assertEquals(2, fairRes.size());
        assertTrue(svc.dependencyGraph(ScopeId.context(cCtxId)).orElseThrow().diagnosticIds().stream()
                .anyMatch(id -> !id.isBlank()));
    }

    @Test
    public void testMemsetWriteExtentsStrcpyReadALocsAndClobberPreEnv() throws Exception {
        FunctionModelManager.initAll();
        ProgramBuilder pb = createSysV64Program("ext_write_read_extents");
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Address a4 = pb.addr("0x401040");
        Address a5 = pb.addr("0x401050");
        Address tMemset = pb.addr("0x401200");
        Address tStrcpy = pb.addr("0x401210");
        Address tFree = pb.addr("0x401220");

        Function mainFn = pb.createEmptyFunction("main_ext", "0x401000", 0x60, IntegerDataType.dataType);
        Function memsetFn = pb.createEmptyFunction("memset", "0x401200", 0x10, PointerDataType.dataType);
        Function strcpyFn = pb.createEmptyFunction("strcpy", "0x401210", 0x10, PointerDataType.dataType);
        Function freeFn = pb.createEmptyFunction("free", "0x401220", 0x10, IntegerDataType.dataType);
        int tx = program.startTransaction("ext models");
        try {
            ExternalLocation eMemset = program.getExternalManager().addExtFunction("libc.so.6", "memset", null, SourceType.IMPORTED);
            eMemset.getFunction().setReturnType(PointerDataType.dataType, SourceType.IMPORTED);
            memsetFn.setThunkedFunction(eMemset.getFunction());
            ExternalLocation eStrcpy = program.getExternalManager().addExtFunction("libc.so.6", "strcpy", null, SourceType.IMPORTED);
            eStrcpy.getFunction().setReturnType(PointerDataType.dataType, SourceType.IMPORTED);
            strcpyFn.setThunkedFunction(eStrcpy.getFunction());
            ExternalLocation eFree = program.getExternalManager().addExtFunction("libc.so.6", "free", null, SourceType.IMPORTED);
            freeFn.setThunkedFunction(eFree.getFunction());
        } finally {
            program.endTransaction(tx, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rdi = new Varnode(reg.getAddress(program.getRegister("RDI").getOffset()), 8);
        Varnode rsi = new Varnode(reg.getAddress(program.getRegister("RSI").getOffset()), 8);
        Varnode rdx = new Varnode(reg.getAddress(program.getRegister("RDX").getOffset()), 8);
        Varnode rax = new Varnode(reg.getAddress(program.getRegister("RAX").getOffset()), 8);
        Varnode ramId = new Varnode(cnst.getAddress(ram.getSpaceID()), 4);
        Varnode gStr0 = new Varnode(cnst.getAddress(0x500000L), 8);
        Varnode gStr1 = new Varnode(cnst.getAddress(0x500001L), 8);
        Varnode cCharA = new Varnode(cnst.getAddress('A'), 1);
        Varnode cZero = new Varnode(cnst.getAddress(0), 1);

        Map<Address, Instruction> instMap = new HashMap<>();
        // a0: STORE [0x500000] = 'A', STORE [0x500001] = 0
        instMap.put(a0, mockInstruction(
                makeOp(a0, 0, PcodeOp.STORE, new Varnode[] {ramId, gStr0, cCharA}, null),
                makeOp(a0, 1, PcodeOp.STORE, new Varnode[] {ramId, gStr1, cZero}, null)));
        // a1: CALL memset(h1, 0, 8) -> res.writeExtents() writes Heap[0, 8)
        instMap.put(a1, mockInstruction(makeOp(a1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(tMemset, 8)}, null)));
        // a2: CALL strcpy(h2, 0x500000) -> res.readALocs() reads Global[0x500000, 1] and Global[0x500001, 1]
        instMap.put(a2, mockInstruction(makeOp(a2, 0, PcodeOp.CALL, new Varnode[] {new Varnode(tStrcpy, 8)}, null)));
        // a3: clean LOAD [h1] (matches memset writeExtent!)
        instMap.put(a3, mockInstruction(makeOp(a3, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rax)));
        // a4: clobbered preEnv LOAD [h1] (triggers preEnv.getClobberState() overlap -> DATA_MEMORY_MAY)
        instMap.put(a4, mockInstruction(makeOp(a4, 0, PcodeOp.LOAD, new Varnode[] {ramId, rdi}, rax)));
        // a5: CALL free with fact == null (exercises null fact branch in applyExternalCalleeModels)
        instMap.put(a5, mockInstruction(
                makeOp(a5, 0, PcodeOp.CALL, new Varnode[] {new Varnode(tFree, 8)}, null),
                makeOp(a5, 1, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(mainFn);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a1, a2);
        cfg.addEdge(a2, a3);
        cfg.addEdge(a3, a4);
        cfg.addEdge(a4, a5);

        Context ctx = Context.getEntryContext(mainFn);
        Heap h1 = Heap.getHeap(a0, ctx);
        Heap h2 = Heap.getHeap(a1, ctx);
        AbsEnv envStore = new AbsEnv();
        AbsEnv envMemset = new AbsEnv();
        envMemset.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(h1, 0L)), true);
        envMemset.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(0L)), true);
        envMemset.set(ALoc.getALoc(rdx), new KSet(64).insert(AbsVal.of(8L)), true);

        AbsEnv envStrcpy = new AbsEnv();
        envStrcpy.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(h2, 0L)), true);
        envStrcpy.set(ALoc.getALoc(rsi), new KSet(64).insert(AbsVal.of(Global.getInstance(), 0x500000L)), true);
        envStrcpy.set(ALoc.getALoc(Global.getInstance(), 0x500000L, 1), new KSet(8).insert(AbsVal.of('A')), true);
        envStrcpy.set(ALoc.getALoc(Global.getInstance(), 0x500001L, 1), new KSet(8).insert(AbsVal.of(0L)), true);

        AbsEnv envLoad = new AbsEnv();
        envLoad.set(ALoc.getALoc(rdi), new KSet(64).insert(AbsVal.of(h1, 0L)), true);

        AbsEnv envClobberLoad = new AbsEnv(envLoad);
        envClobberLoad.setClobberState(
                ClobberState.EMPTY.addSpan(h1, 0L, 8L, true, ProvenanceSet.empty()));

        ctx.setValueBefore(a0, envStore);
        ctx.setValueBefore(a1, envMemset);
        ctx.setValueBefore(a2, envStrcpy);
        ctx.setValueBefore(a3, envLoad);
        ctx.setValueBefore(a4, envClobberLoad);

        ResolvedCallSiteIndex idx = new ResolvedCallSiteIndex();
        idx.record(ctx, FrozenPcodeView.nativeOpId(a1, 0), memsetFn, null, "memset", false, false, true);
        idx.record(ctx, FrozenPcodeView.nativeOpId(a2, 0), strcpyFn, null, "strcpy", false, false, true);
        idx.record(ctx, FrozenPcodeView.nativeOpId(a5, 0), freeFn, null, "free", false, false, true);

        SliceService svc = new SliceService(freezeFacts(
                program, null, mainFn, ctx, Map.of(mainFn, cfg), pcodeView, idx, null));
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
        SliceResultEntry memsetFwd = svc.slice(new SliceService.SliceRequest(
                "memset-writeext", null, FrozenPcodeView.nativeOpId(a1, 0), ScopeId.context(ctxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertTrue(memsetFwd.members().contains(FrozenPcodeView.nativeOpId(a3, 0)));
        assertTrue(memsetFwd.edges().stream().anyMatch(
                e -> memsetFwd.members().get(e.toIndex()).equals(FrozenPcodeView.nativeOpId(a3, 0))
                        && e.kind() == DependencyKind.DATA_MEMORY_KNOWN));
        assertTrue(memsetFwd.edges().stream().anyMatch(
                e -> memsetFwd.members().get(e.toIndex()).equals(FrozenPcodeView.nativeOpId(a4, 0))
                        && e.kind() == DependencyKind.DATA_MEMORY_MAY));

        SliceResultEntry strcpyBwd = svc.slice(new SliceService.SliceRequest(
                "strcpy-readaloc", null, FrozenPcodeView.nativeOpId(a2, 0), ScopeId.context(ctxId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertTrue(strcpyBwd.members().contains(FrozenPcodeView.nativeOpId(a0, 0)));

        // Build CONTEXT graph first (already built), then FUNCTION graph (exercises !budgetChargedContexts.add(cid) & cache hit).
        FunctionId mainFnId = ResolvedCallSiteIndex.toFunctionId(mainFn);
        assertTrue(svc.dependencyGraph(ScopeId.context(ctxId)).isPresent());
        DependencyGraph fnGraph = svc.dependencyGraph(ScopeId.function(mainFnId)).orElseThrow();
        assertEquals(fnGraph, svc.dependencyGraph(ScopeId.function(mainFnId)).orElseThrow());
        assertFalse(fnGraph.outgoing(FrozenPcodeView.nativeOpId(a1, 0)).isEmpty());
        assertFalse(fnGraph.incoming(FrozenPcodeView.nativeOpId(a3, 0)).isEmpty());
        assertTrue(fnGraph.workUnits() > 0);
        // Empty SliceService(facts) when RunSession has null limits falls back to DEFAULT_DEPENDENCY_WORK_BUDGET.
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig noLimitsCfg = new AnalysisConfig(
                1, manifest.profileId(), new AnalysisConfig.EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC, List.of(), List.of(), manifest.defaults().analysis(), null);
        RunSession noLimitsSession = RunSession.create(manifest, noLimitsCfg, false, TaskMonitor.DUMMY);
        SliceService noLimitsSvc = new SliceService(freezeFacts(
                program, manifest, mainFn, ctx, Map.of(mainFn, cfg), pcodeView, idx, noLimitsSession));
        assertTrue(noLimitsSvc.remainingRunWideBudget() > 0);
    }
}
