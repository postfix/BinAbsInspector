package com.bai.dep;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.when;

import com.bai.contract.AnalysisReport;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DependencyKind;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.QualificationStatus;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.solver.CFG;
import com.bai.solver.CallGraph;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.PurePcodeTransfer;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.solver.UnresolvedControlFlowLedger;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Unit tests for S02 CFG control dependence in {@link NativeDependencyExtractor} and {@link SliceService}.
 */
public class ControlDependenceTest extends X86ProgramTestBase {

    private static PcodeOp makeOp(Address addr, int ordinal, int opcode, Varnode[] inputs, Varnode output) {
        return new PcodeOp(new SequenceNumber(addr, ordinal), opcode, inputs, output);
    }

    private static Instruction mockInstruction(PcodeOp... ops) {
        Instruction inst = Mockito.mock(Instruction.class);
        when(inst.getPcode(true)).thenReturn(ops);
        return inst;
    }

    private static FrozenNativeFacts freezeSyntheticFacts(
            Program program,
            Function fn,
            CFG cfg,
            FrozenPcodeView pcodeView,
            Context ctx,
            UnresolvedControlFlowLedger ledger) {
        GhidraAbiAdapter abi = GhidraAbiAdapter.createLegacy(program);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program,
                GlobalState.flatAPI,
                GlobalState.arch,
                abi,
                pcodeView,
                null,
                50,
                3,
                false,
                false);
        CallGraph callGraph = CallGraph.fromNativeTransitions(fn, Map.of());
        return FrozenNativeFacts.freeze(
                null,
                pcodeView,
                callGraph,
                fn,
                ctx,
                Map.of(fn, cfg),
                new ResolvedCallSiteIndex(),
                ledger,
                runCtx);
    }

    @Test
    public void testUnreachableDeadCycleExcludedFromS02() throws Exception {
        ProgramBuilder pb = createSysV64Program("dead_cycle");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // Real straight-line function at 0x401000: mov eax, 1; ret
        pb.setBytes("0x401000", "b8 01 00 00 00 c3");
        pb.disassemble("0x401000", 6);
        Function fn = pb.createEmptyFunction("dead_cycle_fn", "0x401000", 0x40, IntegerDataType.dataType);

        Address aEntry = pb.addr("0x401000");
        Address aRet = pb.addr("0x401005");
        Address dead1 = pb.addr("0x401020");
        Address dead2 = pb.addr("0x401024");

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(aEntry, program.getListing().getInstructionAt(aEntry));
        instMap.put(aRet, program.getListing().getInstructionAt(aRet));
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        Varnode zf = new Varnode(reg.getAddress(0x206), 1);
        instMap.put(dead1, mockInstruction(makeOp(dead1, 0, PcodeOp.CBRANCH,
                new Varnode[] {new Varnode(dead2, 8), zf}, null)));
        instMap.put(dead2, mockInstruction(makeOp(dead2, 0, PcodeOp.BRANCH,
                new Varnode[] {new Varnode(dead1, 8)}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        // Inject an unreachable dead cycle into CFG outside V_reach.
        cfg.addEdge(dead1, dead2);
        cfg.addEdge(dead2, dead1);

        Context ctx = Context.getEntryContext(fn);
        AbsEnv entryEnv = new AbsEnv();
        var fnLocal = com.bai.env.region.Local.getLocal(fn);
        entryEnv.set(com.bai.env.ALoc.getSPALoc(),
                new com.bai.env.KSet(64).insert(com.bai.env.AbsVal.of(fnLocal, fnLocal.getBase())), true);
        ctx.setValueBefore(aEntry, entryEnv);
        ctx.setValueBefore(aRet, entryEnv);

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());

        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        DependencyGraph.LocalContextDependencyGraph localGraph = extractor.extractContext(ctx);

        assertTrue("Unreachable dead cycle must not mark S02 incomplete", localGraph.isComplete());
        assertTrue(localGraph.diagnostics().stream()
                .noneMatch(d -> d.code() == DiagnosticCode.NON_TERMINATING_LOOP));
        NativeOpId deadOp = new NativeOpId(ram.getName(), "0x401020", 0);
        assertFalse("Dead cycle node must not appear in V_reach", localGraph.nodes().contains(deadOp));
        assertTrue(localGraph.edges().stream()
                .noneMatch(e -> e.kind() == DependencyKind.CONTROL_CFG));
    }

    @Test
    public void testPreHeaderToNonTerminatingSinkSccPreservedAndMarkedIncomplete() throws Exception {
        ProgramBuilder pb = createSysV64Program("sink_scc");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address aP = pb.addr("0x401000");
        Address aL1 = pb.addr("0x401010");
        Address aL2 = pb.addr("0x401020");
        Address aExit = pb.addr("0x401030");
        Function fn = pb.createEmptyFunction("sink_scc_fn", "0x401000", 0x40, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        Varnode zf = new Varnode(reg.getAddress(0x206), 1);
        Varnode rax = new Varnode(reg.getAddress(0), 8);
        Varnode one = new Varnode(program.getAddressFactory().getConstantSpace().getAddress(1), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(aP, mockInstruction(
                makeOp(aP, 0, PcodeOp.CBRANCH, new Varnode[] {new Varnode(aL1, 8), zf}, null)));
        instMap.put(aL1, mockInstruction(
                makeOp(aL1, 0, PcodeOp.COPY, new Varnode[] {one}, rax),
                makeOp(aL1, 1, PcodeOp.BRANCH, new Varnode[] {new Varnode(aL2, 8)}, null)));
        instMap.put(aL2, mockInstruction(
                makeOp(aL2, 0, PcodeOp.INT_ADD, new Varnode[] {rax, one}, rax),
                makeOp(aL2, 1, PcodeOp.BRANCH, new Varnode[] {new Varnode(aL1, 8)}, null)));
        instMap.put(aExit, mockInstruction(
                makeOp(aExit, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(aP, aL1);
        cfg.addEdge(aP, aExit);
        cfg.addEdge(aL1, aL2);
        cfg.addEdge(aL2, aL1);

        Context ctx = Context.getEntryContext(fn);
        AbsEnv env = new AbsEnv();
        ctx.setValueBefore(aP, env);
        ctx.setValueBefore(aL1, env);
        ctx.setValueBefore(aL2, env);
        ctx.setValueBefore(aExit, env);

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());

        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        DependencyGraph.LocalContextDependencyGraph localGraph = extractor.extractContext(ctx);

        assertFalse(localGraph.isComplete());
        assertTrue(localGraph.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.NON_TERMINATING_LOOP));

        NativeOpId pBranch = FrozenPcodeView.nativeOpId(aP, 0);
        NativeOpId l1Op0 = FrozenPcodeView.nativeOpId(aL1, 0);
        NativeOpId l2Op0 = FrozenPcodeView.nativeOpId(aL2, 0);
        NativeOpId exitOp0 = FrozenPcodeView.nativeOpId(aExit, 0);

        List<DependencyEdge> ctrlOutFromP = localGraph.outgoing(pBranch).stream()
                .filter(e -> e.kind() == DependencyKind.CONTROL_CFG)
                .toList();
        Set<NativeOpId> controlledTargets = ctrlOutFromP.stream()
                .map(e -> (NativeOpId) e.to())
                .collect(Collectors.toSet());

        assertTrue("Pre-header P must control sink SCC representative L1", controlledTargets.contains(l1Op0));
        assertTrue("Pre-header P must propagate control to L2 in sink SCC", controlledTargets.contains(l2Op0));
        // When P branches to an infinite loop (L1 <-> L2) vs Exit, Exit executes only on the
        // non-looping branch and therefore does not post-dominate P.
        assertTrue("Edges into non-terminating loop must carry INCOMPLETE_CONTROL",
                ctrlOutFromP.stream()
                        .filter(e -> e.to().equals(l1Op0) || e.to().equals(l2Op0))
                        .allMatch(e -> e.qualification() == QualificationStatus.INCOMPLETE_CONTROL));
        assertNotNull(exitOp0);
    }

    @Test
    public void testPreSyntheticOutDegreeGuardPreventsSpuriousControlDependence() throws Exception {
        ProgramBuilder pb = createSysV64Program("outdeg_guard");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // Unconditional P -> L1 -> L2 -> L1 (no real 2-way branch anywhere).
        // When L1 -> SYNTH_EXIT is added, L1 gains synthetic out-degree 2, which must NOT create CONTROL_CFG.
        Address aP = pb.addr("0x401000");
        Address aL1 = pb.addr("0x401010");
        Address aL2 = pb.addr("0x401020");
        Function fn = pb.createEmptyFunction("outdeg_guard_fn", "0x401000", 0x30, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        Varnode zf = new Varnode(reg.getAddress(0x206), 1);
        Varnode rax = new Varnode(reg.getAddress(0), 8);
        Varnode one = new Varnode(program.getAddressFactory().getConstantSpace().getAddress(1), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(aP, mockInstruction(
                makeOp(aP, 0, PcodeOp.COPY, new Varnode[] {one}, rax),
                makeOp(aP, 1, PcodeOp.BRANCH, new Varnode[] {new Varnode(aL1, 8)}, null)));
        // Even if L1 ends in a CBRANCH whose CFG only has 1 outgoing edge, originalOutDegree < 2 guards it.
        instMap.put(aL1, mockInstruction(
                makeOp(aL1, 0, PcodeOp.CBRANCH, new Varnode[] {new Varnode(aL2, 8), zf}, null)));
        instMap.put(aL2, mockInstruction(
                makeOp(aL2, 0, PcodeOp.BRANCH, new Varnode[] {new Varnode(aL1, 8)}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(aP, aL1);
        cfg.addEdge(aL1, aL2);
        cfg.addEdge(aL2, aL1);

        Context ctx = Context.getEntryContext(fn);
        AbsEnv env = new AbsEnv();
        ctx.setValueBefore(aP, env);
        ctx.setValueBefore(aL1, env);
        ctx.setValueBefore(aL2, env);

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());

        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        DependencyGraph.LocalContextDependencyGraph localGraph = extractor.extractContext(ctx);

        assertFalse(localGraph.isComplete());
        assertTrue(localGraph.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.NON_TERMINATING_LOOP));
        assertTrue("No block has pre-synthetic outDegree >= 2, so zero CONTROL_CFG edges allowed",
                localGraph.edges().stream().noneMatch(e -> e.kind() == DependencyKind.CONTROL_CFG));
    }

    @Test
    public void testBranchIndMultiWaySwitchControlDependence() throws Exception {
        ProgramBuilder pb = createSysV64Program("branchind");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address aSwitch = pb.addr("0x401000");
        Address aCase0 = pb.addr("0x401010");
        Address aCase1 = pb.addr("0x401020");
        Address aCase2 = pb.addr("0x401030");
        Address aJoin = pb.addr("0x401040");
        Function fn = pb.createEmptyFunction("switch_fn", "0x401000", 0x50, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        Varnode rdi = new Varnode(reg.getAddress(0x38), 8);
        Varnode rax = new Varnode(reg.getAddress(0), 8);
        Varnode c0 = new Varnode(program.getAddressFactory().getConstantSpace().getAddress(10), 8);
        Varnode c1 = new Varnode(program.getAddressFactory().getConstantSpace().getAddress(20), 8);
        Varnode c2 = new Varnode(program.getAddressFactory().getConstantSpace().getAddress(30), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(aSwitch, mockInstruction(
                makeOp(aSwitch, 0, PcodeOp.BRANCHIND, new Varnode[] {rdi}, null)));
        instMap.put(aCase0, mockInstruction(
                makeOp(aCase0, 0, PcodeOp.COPY, new Varnode[] {c0}, rax)));
        instMap.put(aCase1, mockInstruction(
                makeOp(aCase1, 0, PcodeOp.COPY, new Varnode[] {c1}, rax)));
        instMap.put(aCase2, mockInstruction(
                makeOp(aCase2, 0, PcodeOp.COPY, new Varnode[] {c2}, rax)));
        instMap.put(aJoin, mockInstruction(
                makeOp(aJoin, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(aSwitch, aCase0);
        cfg.addEdge(aSwitch, aCase1);
        cfg.addEdge(aSwitch, aCase2);
        cfg.addEdge(aCase0, aJoin);
        cfg.addEdge(aCase1, aJoin);
        cfg.addEdge(aCase2, aJoin);

        Context ctx = Context.getEntryContext(fn);
        AbsEnv env = new AbsEnv();
        ctx.setValueBefore(aSwitch, env);
        ctx.setValueBefore(aCase0, env);
        ctx.setValueBefore(aCase1, env);
        ctx.setValueBefore(aCase2, env);
        ctx.setValueBefore(aJoin, env);

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());

        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        DependencyGraph.LocalContextDependencyGraph localGraph = extractor.extractContext(ctx);

        assertTrue(localGraph.isComplete());
        NativeOpId switchOp = FrozenPcodeView.nativeOpId(aSwitch, 0);
        Set<NativeOpId> targets = localGraph.outgoing(switchOp).stream()
                .filter(e -> e.kind() == DependencyKind.CONTROL_CFG)
                .map(e -> (NativeOpId) e.to())
                .collect(Collectors.toSet());

        assertEquals(Set.of(
                FrozenPcodeView.nativeOpId(aCase0, 0),
                FrozenPcodeView.nativeOpId(aCase1, 0),
                FrozenPcodeView.nativeOpId(aCase2, 0)),
                targets);
    }

    @Test
    public void testMultiExitTerminatingLoopQualified() throws Exception {
        ProgramBuilder pb = createSysV64Program("multi_exit_loop");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // H -> {B, Exit1}; B -> {H, Exit2}; Exit1 -> Ret; Exit2 -> Ret
        Address aH = pb.addr("0x401000");
        Address aB = pb.addr("0x401010");
        Address aExit1 = pb.addr("0x401020");
        Address aExit2 = pb.addr("0x401030");
        Address aRet = pb.addr("0x401040");
        Function fn = pb.createEmptyFunction("multi_exit_fn", "0x401000", 0x50, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        Varnode zf = new Varnode(reg.getAddress(0x206), 1);
        Varnode rax = new Varnode(reg.getAddress(0), 8);
        Varnode one = new Varnode(program.getAddressFactory().getConstantSpace().getAddress(1), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(aH, mockInstruction(
                makeOp(aH, 0, PcodeOp.CBRANCH, new Varnode[] {new Varnode(aExit1, 8), zf}, null)));
        instMap.put(aB, mockInstruction(
                makeOp(aB, 0, PcodeOp.INT_ADD, new Varnode[] {rax, one}, rax),
                makeOp(aB, 1, PcodeOp.CBRANCH, new Varnode[] {new Varnode(aExit2, 8), zf}, null)));
        instMap.put(aExit1, mockInstruction(
                makeOp(aExit1, 0, PcodeOp.COPY, new Varnode[] {one}, rax)));
        instMap.put(aExit2, mockInstruction(
                makeOp(aExit2, 0, PcodeOp.COPY, new Varnode[] {rax}, rax)));
        instMap.put(aRet, mockInstruction(
                makeOp(aRet, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(aH, aB);
        cfg.addEdge(aH, aExit1);
        cfg.addEdge(aB, aH);
        cfg.addEdge(aB, aExit2);
        cfg.addEdge(aExit1, aRet);
        cfg.addEdge(aExit2, aRet);

        Context ctx = Context.getEntryContext(fn);
        AbsEnv env = new AbsEnv();
        ctx.setValueBefore(aH, env);
        ctx.setValueBefore(aB, env);
        ctx.setValueBefore(aExit1, env);
        ctx.setValueBefore(aExit2, env);
        ctx.setValueBefore(aRet, env);

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());

        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        DependencyGraph.LocalContextDependencyGraph localGraph = extractor.extractContext(ctx);

        assertTrue("Multi-exit terminating loop must remain complete", localGraph.isComplete());
        assertTrue(localGraph.diagnostics().stream()
                .noneMatch(d -> d.code() == DiagnosticCode.NON_TERMINATING_LOOP));

        NativeOpId hBranch = FrozenPcodeView.nativeOpId(aH, 0);
        NativeOpId bOp0 = FrozenPcodeView.nativeOpId(aB, 0);
        NativeOpId exit1Op0 = FrozenPcodeView.nativeOpId(aExit1, 0);
        NativeOpId retOp0 = FrozenPcodeView.nativeOpId(aRet, 0);

        Set<NativeOpId> hControlled = localGraph.outgoing(hBranch).stream()
                .filter(e -> e.kind() == DependencyKind.CONTROL_CFG)
                .map(e -> (NativeOpId) e.to())
                .collect(Collectors.toSet());
        assertTrue(hControlled.contains(bOp0));
        assertTrue(hControlled.contains(exit1Op0));
        assertFalse("Post-loop join Ret post-dominates H", hControlled.contains(retOp0));
    }

    @Test
    public void testIntraInstructionCBranchCmovccControlDependence() throws Exception {
        ProgramBuilder pb = createSysV64Program("cmovcc");
        createExecutableMemory(pb, "0x401000", 0x40);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // 0x401000: cmovz rax, rbx (48 0f 44 c3)
        // 0x401004: ret            (c3)
        pb.setBytes("0x401000", "48 0f 44 c3 c3");
        pb.disassemble("0x401000", 5);
        Function fn = pb.createEmptyFunction("cmov_fn", "0x401000", 0x20, IntegerDataType.dataType);

        Address aCmov = pb.addr("0x401000");
        Address aRet = pb.addr("0x401004");
        FrozenPcodeView pcodeView = new FrozenPcodeView(program);
        var cmovOps = pcodeView.get(aCmov);
        assertNotNull(cmovOps);

        int cbranchIdx = -1;
        int copyIdx = -1;
        for (int i = 0; i < cmovOps.opCount(); i++) {
            if (cmovOps.op(i).getOpcode() == PcodeOp.CBRANCH) {
                cbranchIdx = i;
            } else if (cmovOps.op(i).getOpcode() == PcodeOp.COPY) {
                copyIdx = i;
            }
        }
        assertTrue("Expected intra-instruction CBRANCH in CMOVZ", cbranchIdx >= 0);
        assertTrue("Expected guarded COPY in CMOVZ", copyIdx >= 0);

        CFG cfg = CFG.getCFG(fn);
        Context ctx = Context.getEntryContext(fn);
        AbsEnv entryEnv = new AbsEnv();
        var fnLocal = com.bai.env.region.Local.getLocal(fn);
        entryEnv.set(com.bai.env.ALoc.getSPALoc(),
                new com.bai.env.KSet(64).insert(com.bai.env.AbsVal.of(fnLocal, fnLocal.getBase())), true);
        ctx.setValueBefore(aCmov, entryEnv);
        ctx.setValueBefore(aRet, entryEnv);

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());

        SliceService service = new SliceService(facts);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
        NativeOpId cbranchOpId = cmovOps.opId(cbranchIdx);
        NativeOpId copyOpId = cmovOps.opId(copyIdx);

        var sliceRes = service.slice(new SliceService.SliceRequest(
                "req-cmov", null, cbranchOpId, ScopeId.context(ctxId),
                SliceDirection.FORWARD, SliceRelations.CONTROL, 100));

        assertTrue(sliceRes.members().contains(copyOpId));
        assertFalse(sliceRes.members().contains(FrozenPcodeView.nativeOpId(aRet, 0)));
    }

    @Test
    public void testUnresolvedBranchIndMarksControlDependenceIncomplete() throws Exception {
        ProgramBuilder pb = createSysV64Program("unresolved_branchind");
        createExecutableMemory(pb, "0x401000", 0x40);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address aSwitch = pb.addr("0x401000");
        Address aCase0 = pb.addr("0x401010");
        Address aCase1 = pb.addr("0x401020");
        Function fn = pb.createEmptyFunction("unresolved_sw_fn", "0x401000", 0x30, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        Varnode rdi = new Varnode(reg.getAddress(0x38), 8);
        Varnode rax = new Varnode(reg.getAddress(0), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(aSwitch, mockInstruction(
                makeOp(aSwitch, 0, PcodeOp.BRANCHIND, new Varnode[] {rdi}, null)));
        instMap.put(aCase0, mockInstruction(
                makeOp(aCase0, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));
        instMap.put(aCase1, mockInstruction(
                makeOp(aCase1, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(aSwitch, aCase0);
        cfg.addEdge(aSwitch, aCase1);

        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(aSwitch, new AbsEnv());
        ctx.setValueBefore(aCase0, new AbsEnv());
        ctx.setValueBefore(aCase1, new AbsEnv());

        UnresolvedControlFlowLedger ledger = new UnresolvedControlFlowLedger();
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);
        NativeOpId switchOp = FrozenPcodeView.nativeOpId(aSwitch, 0);
        ledger.record(ScopeId.context(ctxId), switchOp,
                UnresolvedControlFlowLedger.Kind.UNRESOLVED_BRANCHIND,
                "Unresolved jump table target");

        FrozenNativeFacts facts = freezeSyntheticFacts(program, fn, cfg, pcodeView, ctx, ledger);
        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        DependencyGraph.LocalContextDependencyGraph localGraph = extractor.extractContext(ctx);

        assertFalse(localGraph.isComplete());
        assertTrue(localGraph.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH));
        List<DependencyEdge> ctrlEdges = localGraph.outgoing(switchOp).stream()
                .filter(e -> e.kind() == DependencyKind.CONTROL_CFG)
                .toList();
        assertEquals(2, ctrlEdges.size());
        assertTrue(ctrlEdges.stream()
                .allMatch(e -> e.qualification() == QualificationStatus.INCOMPLETE_CONTROL));
        assertNotNull(fnId);
    }

    @Test
    public void testRunAndFunctionGraphAndRelationsControlAndBothAndRollups() throws Exception {
        ProgramBuilder pb = createSysV64Program("ctrl_both_rollup");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // Diamond with register def at branch block to exercise SliceRelations.BOTH and CONTROL backward:
        // a0 (CMP/CBRANCH) -> a1 (true arm, COPY rdi=rax), a2 (false arm, NOP) -> a3 (RETURN rdi)
        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Function fn = pb.createEmptyFunction("diamond_fn", "0x401000", 0x40, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode zf = new Varnode(reg.getAddress(0x206), 1);
        Varnode rax = new Varnode(reg.getAddress(0), 8);
        Varnode rdi = new Varnode(reg.getAddress(0x38), 8);
        Varnode c1 = new Varnode(cnst.getAddress(1), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(a0, mockInstruction(
                makeOp(a0, 0, PcodeOp.COPY, new Varnode[] {c1}, rax),
                makeOp(a0, 1, PcodeOp.CBRANCH, new Varnode[] {new Varnode(ram.getAddress(a1.getOffset()), 8), zf},
                        null)));
        instMap.put(a1, mockInstruction(makeOp(a1, 0, PcodeOp.COPY, new Varnode[] {rax}, rdi)));
        instMap.put(a2, mockInstruction(makeOp(a2, 0, PcodeOp.COPY, new Varnode[] {rdi}, rdi)));
        instMap.put(a3, mockInstruction(makeOp(a3, 0, PcodeOp.RETURN, new Varnode[] {rdi}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a0, a2);
        cfg.addEdge(a1, a3);
        cfg.addEdge(a2, a3);

        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(a0, new AbsEnv());
        ctx.setValueBefore(a1, new AbsEnv());
        ctx.setValueBefore(a2, new AbsEnv());
        ctx.setValueBefore(a3, new AbsEnv());

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());
        SliceService service = new SliceService(facts, 500);

        // RUN scope is empty for dependencyGraph and NOT_EVALUATED for slice.
        assertFalse(service.dependencyGraph(ScopeId.run()).isPresent());
        assertFalse(service.dependencyGraph(null).isPresent());
        FunctionId missingFn = new FunctionId("ram", "0xdeadbeef");
        assertFalse(service.dependencyGraph(ScopeId.function(missingFn)).isPresent());

        NativeOpId branchOp = FrozenPcodeView.nativeOpId(a0, 1);
        NativeOpId armOp = FrozenPcodeView.nativeOpId(a1, 0);
        NativeOpId retOp = FrozenPcodeView.nativeOpId(a3, 0);

        // CONTROL backward from armOp finds branchOp; BOTH forward from branchOp follows control + data.
        AnalysisReport.SliceResultEntry ctrlBwd = service.slice(new SliceService.SliceRequest(
                "ctrl-bwd", null, armOp, ScopeId.function(fnId),
                SliceDirection.BACKWARD, SliceRelations.CONTROL, 50));
        assertEquals(ComponentAssessment.COMPLETE, ctrlBwd.assessment());
        assertTrue(ctrlBwd.members().contains(branchOp));

        AnalysisReport.SliceResultEntry bothFwd = service.slice(new SliceService.SliceRequest(
                "both-fwd", null, branchOp, ScopeId.context(ResolvedCallSiteIndex.toContextId(ctx)),
                SliceDirection.FORWARD, SliceRelations.BOTH, 50));
        assertEquals(ComponentAssessment.COMPLETE, bothFwd.assessment());
        assertTrue(bothFwd.members().contains(retOp));

        // DependencyGraph query methods & markCheckerCapabilitiesEvaluated rollup.
        DependencyGraph fnGraph = service.dependencyGraph(ScopeId.function(fnId)).orElseThrow();
        assertFalse(fnGraph.incoming(armOp).isEmpty());
        assertNotNull(fnGraph.diagnosticIds());
        assertNotNull(fnGraph.boundarySummary());

        service.markCheckerCapabilitiesEvaluated(Set.of(CapabilityId.S05), true, "Clean S05 check");
        AnalysisReport.DependenciesSection section = service.dependenciesSection();
        assertEquals(OverallAssessment.COMPLETE, section.assessment());

        AnalysisReport.SliceResultEntry runSlice = service.slice(new SliceService.SliceRequest(
                "run-scope", null, armOp, ScopeId.run(),
                SliceDirection.BACKWARD, SliceRelations.CONTROL, 10));
        assertEquals(ComponentAssessment.NOT_EVALUATED, runSlice.assessment());

        service.markCheckerCapabilitiesEvaluated(Set.of(CapabilityId.S05), false, "Degraded S05");
        assertEquals(OverallAssessment.INCOMPLETE, service.dependenciesSection().assessment());
    }

    @Test
    public void testNoReturnCalleeBlockMissingDisassemblyAndJoinLoop() throws Exception {
        ProgramBuilder pb = createSysV64Program("noreturn_missing");
        createExecutableMemory(pb, "0x401000", 0x200);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // a0: CBRANCH a1 else fallthrough a2
        // a1: CALL abort (noReturn=true) -> dead fallthrough not added
        // a2: COPY rdi=rax; loop back edge to a2 or exit a3
        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Address a3 = pb.addr("0x401030");
        Address aAbort = pb.addr("0x401100");
        Function fn = pb.createEmptyFunction("nr_fn", "0x401000", 0x50, IntegerDataType.dataType);
        Function abortFn = pb.createEmptyFunction("abort", "0x401100", 0x10, null);
        int txId = program.startTransaction("set noreturn");
        try {
            abortFn.setNoReturn(true);
        } finally {
            program.endTransaction(txId, true);
        }

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode zf = new Varnode(reg.getAddress(0x206), 1);
        Varnode rax = new Varnode(reg.getAddress(0), 8);
        Varnode rdi = new Varnode(reg.getAddress(0x38), 8);
        Varnode c1 = new Varnode(cnst.getAddress(1), 8);
        Varnode c2 = new Varnode(cnst.getAddress(2), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(a0, mockInstruction(
                makeOp(a0, 0, PcodeOp.COPY, new Varnode[] {c1}, rax),
                makeOp(a0, 1, PcodeOp.CBRANCH, new Varnode[] {new Varnode(ram.getAddress(a1.getOffset()), 8), zf},
                        null)));
        instMap.put(a1, mockInstruction(
                makeOp(a1, 0, PcodeOp.CALL, new Varnode[] {new Varnode(aAbort, 8)}, null)));
        instMap.put(a2, mockInstruction(
                makeOp(a2, 0, PcodeOp.COPY, new Varnode[] {c2}, rax),
                makeOp(a2, 1, PcodeOp.CBRANCH, new Varnode[] {new Varnode(ram.getAddress(a2.getOffset()), 8), zf},
                        null)));
        instMap.put(a3, mockInstruction(makeOp(a3, 0, PcodeOp.COPY, new Varnode[] {rax}, rdi)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a0, a2);
        cfg.addEdge(a2, a2);
        cfg.addEdge(a2, a3);

        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(a0, new AbsEnv());
        ctx.setValueBefore(a1, new AbsEnv());
        ctx.setValueBefore(a2, new AbsEnv());
        ctx.setValueBefore(a3, new AbsEnv());

        ResolvedCallSiteIndex callIndex = new ResolvedCallSiteIndex();
        callIndex.record(ctx, FrozenPcodeView.nativeOpId(a1, 0), abortFn, null, "abort", false, false, true);

        UnresolvedControlFlowLedger ledger = new UnresolvedControlFlowLedger();
        ledger.record(ScopeId.run(), FrozenPcodeView.nativeOpId(a0, 1),
                UnresolvedControlFlowLedger.Kind.UNRESOLVED_BRANCHIND, "Other scope entry");
        ledger.record(ScopeId.context(ResolvedCallSiteIndex.toContextId(ctx)),
                FrozenPcodeView.nativeOpId(a0, 1),
                UnresolvedControlFlowLedger.Kind.MISSING_DISASSEMBLY,
                "Missing disassembly at branch arm");

        GhidraAbiAdapter abi = GhidraAbiAdapter.createLegacy(program);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, GlobalState.flatAPI, GlobalState.arch, abi, pcodeView, null, 50, 3, false, false);
        FrozenNativeFacts facts = FrozenNativeFacts.freeze(
                null, pcodeView, CallGraph.fromNativeTransitions(fn, Map.of()),
                fn, ctx, Map.of(fn, cfg), callIndex, ledger, runCtx);

        NativeDependencyExtractor extractor = new NativeDependencyExtractor(facts);
        DependencyGraph.LocalContextDependencyGraph g = extractor.extractContext(ctx);
        assertFalse(g.isComplete());
        assertTrue(g.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH));
        // Join at a2 reaches a3 COPY(rax->rdi).
        assertFalse(g.incoming(FrozenPcodeView.nativeOpId(a3, 0)).isEmpty());
    }

    @Test
    public void testRepMovsbIntraInstructionLoopWideningAndNotAssessedSection() throws Exception {
        ProgramBuilder pb = createSysV64Program("rep_movsb");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // Real x86-64: rep movsb; ret
        pb.setBytes("0x401000", "f3 a4 c3");
        pb.disassemble("0x401000", 3);
        Function fn = pb.createEmptyFunction("rep_fn", "0x401000", 0x10, IntegerDataType.dataType);

        Address aRep = pb.addr("0x401000");
        Address aRet = pb.addr("0x401002");
        FrozenPcodeView pcodeView = new FrozenPcodeView(program);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(aRep, aRet);

        Context ctx = Context.getEntryContext(fn);
        AbsEnv env = new AbsEnv();
        ctx.setValueBefore(aRep, env);
        ctx.setValueBefore(aRet, env);

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());

        // Fresh SliceService with zero requests reports NOT_ASSESSED overall assessment.
        SliceService emptySvc = new SliceService(facts, 100);
        emptySvc.markCheckerCapabilitiesEvaluated(null, true, null);
        assertEquals(OverallAssessment.NOT_ASSESSED, emptySvc.dependenciesSection().assessment());

        DependencyGraph repGraph = emptySvc.dependencyGraph(
                ScopeId.context(ResolvedCallSiteIndex.toContextId(ctx))).orElseThrow();
        assertFalse(repGraph.nodes().isEmpty());
        // Verify DependencyEdge.withQualification copy helpers preserve order cleanly.
        if (!repGraph.edges().isEmpty()) {
            DependencyEdge first = repGraph.edges().get(0);
            DependencyEdge updated = first.withQualification(
                    QualificationStatus.INCOMPLETE_CONTROL, List.of("DIAG-extra"));
            assertEquals(QualificationStatus.INCOMPLETE_CONTROL, updated.qualification());
            assertTrue(updated.diagnosticIds().contains("DIAG-extra"));
            DependencyEdge nullExtra = first.withQualification(QualificationStatus.QUALIFIED, null);
            assertEquals(first.diagnosticIds(), nullExtra.diagnosticIds());
        }
    }

    @Test
    public void testIntraInstructionNonTerminatingLoopAndIndirectFallthrough() throws Exception {
        ProgramBuilder pb = createSysV64Program("intra_nonterm");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // a0 has non-terminating intra-instruction loop: 0: COPY c1->rax; 1: BRANCH relative(-1) -> 0
        // a1 unreachable dead; a2 exit via RETURN
        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Function fn = pb.createEmptyFunction("intra_loop_fn", "0x401000", 0x30, IntegerDataType.dataType);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        Varnode rax = new Varnode(reg.getAddress(0), 8);
        Varnode c1 = new Varnode(cnst.getAddress(1), 8);
        Varnode relBack = new Varnode(cnst.getAddress(-1), 8);

        Map<Address, Instruction> instMap = new HashMap<>();
        instMap.put(a0, mockInstruction(
                makeOp(a0, 0, PcodeOp.COPY, new Varnode[] {c1}, rax),
                makeOp(a0, 1, PcodeOp.BRANCH, new Varnode[] {relBack}, null)));
        instMap.put(a1, mockInstruction(makeOp(a1, 0, PcodeOp.RETURN, new Varnode[] {rax}, null)));

        FrozenPcodeView pcodeView = new FrozenPcodeView(instMap::get);
        CFG cfg = CFG.getCFG(fn);
        cfg.addEdge(a0, a1);

        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(a0, new AbsEnv());
        ctx.setValueBefore(a1, new AbsEnv());

        FrozenNativeFacts facts = freezeSyntheticFacts(
                program, fn, cfg, pcodeView, ctx, new UnresolvedControlFlowLedger());
        DependencyGraph.LocalContextDependencyGraph g = new NativeDependencyExtractor(facts).extractContext(ctx);
        assertFalse(g.nodes().isEmpty());

        // CBRANCH jumping directly to next instruction (clampedTarget == fallthrough) + empty op count handling.
        Address f0 = pb.addr("0x401050");
        Address f1 = pb.addr("0x401060");
        Function fallFn = pb.createEmptyFunction("fall_fn", "0x401050", 0x30, IntegerDataType.dataType);
        Varnode zf = new Varnode(reg.getAddress(0x206), 1);
        Map<Address, Instruction> fMap = new HashMap<>();
        fMap.put(f0, mockInstruction(
                makeOp(f0, 0, PcodeOp.CBRANCH, new Varnode[] {new Varnode(cnst.getAddress(1), 8), zf}, null),
                makeOp(f0, 1, PcodeOp.COPY, new Varnode[] {c1}, rax)));
        fMap.put(f1, mockInstruction());
        CFG fCfg = CFG.getCFG(fallFn);
        fCfg.addEdge(f0, f1);
        Context fCtx = Context.getEntryContext(fallFn);
        fCtx.setValueBefore(f0, new AbsEnv());
        fCtx.setValueBefore(f1, new AbsEnv());
        FrozenNativeFacts fFacts = freezeSyntheticFacts(
                program, fallFn, fCfg, new FrozenPcodeView(fMap::get), fCtx, new UnresolvedControlFlowLedger());
        NativeDependencyExtractor ext = new NativeDependencyExtractor(fFacts);
        assertNotNull(ext.extractContext(fCtx));
        assertTrue(ext.extractFunction(null) == null);
    }
}
