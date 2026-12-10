package com.bai.dep;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.when;

import com.bai.contract.AnalysisReport.CapabilityStatus;
import com.bai.contract.AnalysisReport.SliceResultEntry;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.HighPcodeOpId;
import com.bai.contract.Identities.HighVarnodeId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.SliceSeedSelector;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.CorrespondenceStatus;
import com.bai.contract.StatusEnums.DependencyKind;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.FactOrigin;
import com.bai.contract.StatusEnums.QualificationStatus;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.dep.DecompilerSliceAdapter.DecompileOutcome;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.solver.CFG;
import com.bai.solver.CallGraph;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.solver.ResolvedCallSiteIndex;
import com.bai.solver.UnresolvedControlFlowLedger;
import com.bai.util.DiagnosticCollector;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.pcode.VarnodeAST;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Unit tests for {@link DecompilerSliceAdapter} covering correspondence mapping,
 * {@code UNMAPPED_DECOMPILER}, timeout vs. crash classification, void-op seeds, and
 * {@link VarnodeAST#getUniqueId()} determinism.
 */
public class DecompilerSliceAdapterTest extends X86ProgramTestBase {

    private static PcodeOp makeRawOp(Address addr, int ordinal, int opcode, Varnode[] inputs, Varnode output) {
        return new PcodeOp(new SequenceNumber(addr, ordinal), opcode, inputs, output);
    }

    private static PcodeOpAST makeHighOp(
            Address addr, int time, int order, int opcode, VarnodeAST[] inputs, VarnodeAST output) {
        SequenceNumber seq = new SequenceNumber(addr, time);
        seq.setOrder(order);
        PcodeOpAST op = new PcodeOpAST(seq, opcode, inputs.length);
        for (int i = 0; i < inputs.length; i++) {
            op.setInput(inputs[i], i);
            inputs[i].addDescendant(op);
        }
        if (output != null) {
            op.setOutput(output);
            output.setDef(op);
        }
        return op;
    }

    private static FrozenNativeFacts freezeMinimalFacts(
            Program program, Function fn, FrozenPcodeView pcodeView, Context ctx) {
        GhidraAbiAdapter abi = GhidraAbiAdapter.createLegacy(program);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, GlobalState.flatAPI, GlobalState.arch, abi, pcodeView,
                null, 50, 3, false, false);
        return FrozenNativeFacts.freeze(
                null, pcodeView, CallGraph.fromNativeTransitions(fn, Map.of()),
                fn, ctx, Map.of(fn, CFG.getCFG(fn)), new ResolvedCallSiteIndex(),
                new UnresolvedControlFlowLedger(), runCtx);
    }

    @Test
    public void testCorrespondenceExactMultiTargetUnmappedAndStackNormalization() throws Exception {
        ProgramBuilder pb = createSysV64Program("decomp_corresp");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Function fn = pb.createEmptyFunction("corresp_fn", "0x401000", 0x30, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace stack = program.getAddressFactory().getStackSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode rdiRaw = new Varnode(reg.getAddress(0x38), 8);
        Varnode raxRaw = new Varnode(reg.getAddress(0), 8);
        Varnode ramRaw = new Varnode(ram.getAddress(0x600000), 8);
        Varnode c1 = new Varnode(cnst.getAddress(1), 8);

        Instruction inst0 = Mockito.mock(Instruction.class);
        when(inst0.getPcode(true)).thenReturn(new PcodeOp[] {
                makeRawOp(a0, 0, PcodeOp.INT_ADD, new Varnode[] {ramRaw, c1}, raxRaw)
        });
        Instruction inst1 = Mockito.mock(Instruction.class);
        when(inst1.getPcode(true)).thenReturn(new PcodeOp[] {
                makeRawOp(a1, 0, PcodeOp.COPY, new Varnode[] {rdiRaw}, raxRaw),
                makeRawOp(a1, 1, PcodeOp.COPY, new Varnode[] {rdiRaw}, raxRaw)
        });
        Instruction inst2 = Mockito.mock(Instruction.class);
        when(inst2.getPcode(true)).thenReturn(new PcodeOp[] {
                makeRawOp(a2, 0, PcodeOp.COPY, new Varnode[] {c1}, raxRaw)
        });

        Map<Address, Instruction> map = Map.of(a0, inst0, a1, inst1, a2, inst2);
        FrozenPcodeView pcodeView = new FrozenPcodeView(map::get);
        DecompilerSliceAdapter adapter = new DecompilerSliceAdapter(program, pcodeView);

        // 1. |M| == 1 with stack->ram normalization -> VERIFIED_EXACT
        VarnodeAST stackIn = new VarnodeAST(stack.getAddress(-8), 8, 10);
        VarnodeAST cnstIn = new VarnodeAST(cnst.getAddress(1), 8, 11);
        VarnodeAST outRax = new VarnodeAST(reg.getAddress(0), 8, 12);
        PcodeOpAST highExact = makeHighOp(a0, 0, 1, PcodeOp.INT_ADD, new VarnodeAST[] {stackIn, cnstIn}, outRax);
        HighPcodeOpId exactId = adapter.resolveHighOpId(fnId, highExact);
        assertEquals(CorrespondenceStatus.VERIFIED_EXACT, exactId.correspondence());
        assertEquals(List.of(FrozenPcodeView.nativeOpId(a0, 0)), exactId.mappedNativeOpIds());

        // 2. |M| > 1 -> MULTI_TARGET
        VarnodeAST rdiHigh = new VarnodeAST(reg.getAddress(0x38), 8, 13);
        VarnodeAST raxHigh2 = new VarnodeAST(reg.getAddress(0), 8, 14);
        PcodeOpAST highMulti = makeHighOp(a1, 0, 2, PcodeOp.COPY, new VarnodeAST[] {rdiHigh}, raxHigh2);
        HighPcodeOpId multiId = adapter.resolveHighOpId(fnId, highMulti);
        assertEquals(CorrespondenceStatus.MULTI_TARGET, multiId.correspondence());
        assertEquals(List.of(
                FrozenPcodeView.nativeOpId(a1, 0),
                FrozenPcodeView.nativeOpId(a1, 1)), multiId.mappedNativeOpIds());

        // 3. |M| == 0 -> UNMAPPED
        VarnodeAST unmappedIn = new VarnodeAST(reg.getAddress(0x18), 8, 15);
        VarnodeAST unmappedOut = new VarnodeAST(reg.getAddress(0), 8, 16);
        PcodeOpAST highZero = makeHighOp(a2, 0, 3, PcodeOp.INT_SUB, new VarnodeAST[] {unmappedIn, cnstIn}, unmappedOut);
        HighPcodeOpId zeroId = adapter.resolveHighOpId(fnId, highZero);
        assertEquals(CorrespondenceStatus.UNMAPPED, zeroId.correspondence());
        assertTrue(zeroId.mappedNativeOpIds().isEmpty());

        // 4. Synthetic High opcode (CAST / MULTIEQUAL / INDIRECT / PTRADD / PTRSUB) -> always UNMAPPED
        PcodeOpAST highCast = makeHighOp(a2, 1, 4, PcodeOp.CAST, new VarnodeAST[] {cnstIn}, unmappedOut);
        HighPcodeOpId castId = adapter.resolveHighOpId(fnId, highCast);
        assertEquals(CorrespondenceStatus.UNMAPPED, castId.correspondence());
        assertTrue(castId.mappedNativeOpIds().isEmpty());
        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.MULTIEQUAL));
        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.INDIRECT));
        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.PTRADD));
        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.PTRSUB));
    }

    @Test
    public void testUnmappedDecompilerEdgeDoesNotDegradeDecompilerLocalSlice() throws Exception {
        ProgramBuilder pb = createSysV64Program("decomp_unmapped");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Function fn = pb.createEmptyFunction("unmapped_fn", "0x401000", 0x30, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace uniq = program.getAddressFactory().getUniqueSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        VarnodeAST vIn = new VarnodeAST(reg.getAddress(0x38), 8, 1);
        VarnodeAST vCast = new VarnodeAST(uniq.getAddress(0x100), 8, 2);
        VarnodeAST vOne = new VarnodeAST(cnst.getAddress(1), 8, 3);
        VarnodeAST vSum = new VarnodeAST(reg.getAddress(0), 8, 4);

        PcodeOpAST opCast = makeHighOp(a0, 0, 0, PcodeOp.CAST, new VarnodeAST[] {vIn}, vCast);
        PcodeOpAST opAdd = makeHighOp(a0, 1, 1, PcodeOp.INT_ADD, new VarnodeAST[] {vCast, vOne}, vSum);

        HighFunction mockHighFn = Mockito.mock(HighFunction.class);
        when(mockHighFn.getFunction()).thenReturn(fn);
        when(mockHighFn.getPcodeOps()).thenAnswer(inv -> List.of(opCast, opAdd).iterator());
        when(mockHighFn.locRange()).thenAnswer(inv -> List.of(vIn, vCast, vOne, vSum).iterator());

        DecompilerSliceAdapter adapter = new DecompilerSliceAdapter(
                program, new FrozenPcodeView(program), true, 15,
                (p, f, timeout, payload) -> new DecompileOutcome(true, false, false, false, null, mockHighFn));

        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(a0, new AbsEnv());
        FrozenNativeFacts facts = freezeMinimalFacts(program, fn, new FrozenPcodeView(program), ctx);
        SliceService service = new SliceService(facts, null, adapter, 1000);

        SliceSeedSelector.DecompilerOpSeed seed = new SliceSeedSelector.DecompilerOpSeed(fnId, "0x401000", 1, 1);
        SliceResultEntry res = service.slice(new SliceService.SliceRequest(
                "decomp-unmapped-op", null, seed, ScopeId.decompilerLocal(fnId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50));

        assertEquals(ComponentAssessment.COMPLETE, res.assessment());
        assertEquals(2, res.members().size());
        assertTrue(res.edges().stream().anyMatch(e ->
                e.kind() == DependencyKind.DECOMPILER_SSA
                        && e.origin() == FactOrigin.DECOMPILER_HIGH_PCODE
                        && e.qualification() == QualificationStatus.UNMAPPED_DECOMPILER));

        // Varnode slice must also remain COMPLETE with HighVarnodeId members.
        SliceSeedSelector.DecompilerVarnodeSeed vnSeed = new SliceSeedSelector.DecompilerVarnodeSeed(
                fnId, reg.getName(), "0x0", 8, 4);
        SliceResultEntry vnRes = service.slice(new SliceService.SliceRequest(
                "decomp-unmapped-vn", null, vnSeed, ScopeId.decompilerLocal(fnId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.COMPLETE, vnRes.assessment());
        assertTrue(vnRes.members().stream().allMatch(m -> m instanceof HighVarnodeId));
    }

    @Test
    public void testDecompilerTimeoutVsProcessCrashedLeavesNativeS01Unaffected() throws Exception {
        ProgramBuilder pb = createSysV64Program("decomp_failures");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        pb.setBytes("0x401000", "b8 01 00 00 00 c3");
        pb.disassemble("0x401000", 6);
        Function fn = pb.createEmptyFunction("fail_fn", "0x401000", 0x20, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
        Context ctx = Context.getEntryContext(fn);
        AbsEnv env = new AbsEnv();
        var fnLocal = com.bai.env.region.Local.getLocal(fn);
        env.set(com.bai.env.ALoc.getSPALoc(),
                new com.bai.env.KSet(64).insert(com.bai.env.AbsVal.of(fnLocal, fnLocal.getBase())), true);
        ctx.setValueBefore(pb.addr("0x401000"), env);
        ctx.setValueBefore(pb.addr("0x401005"), env);
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(ctx);

        FrozenPcodeView pcodeView = new FrozenPcodeView(program);
        FrozenNativeFacts facts = freezeMinimalFacts(program, fn, pcodeView, ctx);

        // 1. Timeout + Native slice together: native S01 remains COMPLETE!
        DecompilerSliceAdapter timeoutAdapter = new DecompilerSliceAdapter(
                program, pcodeView, true, 15,
                (p, f, timeout, payload) -> new DecompileOutcome(false, true, false, false, "Timed out", null));
        DiagnosticCollector diagTimeout = new DiagnosticCollector();
        SliceService mixedService = new SliceService(facts, diagTimeout, timeoutAdapter, 1000);

        SliceResultEntry nativeRes = mixedService.slice(new SliceService.SliceRequest(
                "nat-1", null, FrozenPcodeView.nativeOpId(pb.addr("0x401000"), 0), ScopeId.context(ctxId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.COMPLETE, nativeRes.assessment());

        SliceResultEntry timeoutRes = mixedService.slice(new SliceService.SliceRequest(
                "dec-timeout", null, new SliceSeedSelector.DecompilerOpSeed(fnId, "0x401000", 0, 0),
                ScopeId.decompilerLocal(fnId), SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.INCOMPLETE, timeoutRes.assessment());
        assertTrue(diagTimeout.getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.DECOMPILER_TIMEOUT));
        CapabilityStatus s01Mixed = mixedService.capabilityStatuses().stream()
                .filter(c -> c.id() == CapabilityId.S01).findFirst().orElseThrow();
        assertEquals("Native S01 must remain COMPLETE despite optional decompiler timeout",
                ComponentAssessment.COMPLETE, s01Mixed.assessment());

        // 2. Process crashed with ONLY decompiler demand -> DECOMPILER_PROCESS_CRASHED & S01 INCOMPLETE.
        DecompilerSliceAdapter crashAdapter = new DecompilerSliceAdapter(
                program, pcodeView, true, 15,
                (p, f, timeout, payload) -> new DecompileOutcome(
                        false, false, false, true, "Decompiler process died", null));
        DiagnosticCollector diagCrash = new DiagnosticCollector();
        SliceService decompOnlyService = new SliceService(facts, diagCrash, crashAdapter, 1000);
        SliceResultEntry crashRes = decompOnlyService.slice(new SliceService.SliceRequest(
                "dec-crash", null, new SliceSeedSelector.DecompilerOpSeed(fnId, "0x401000", 0, 0),
                ScopeId.decompilerLocal(fnId), SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.INCOMPLETE, crashRes.assessment());
        assertTrue(diagCrash.getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.DECOMPILER_PROCESS_CRASHED));
        CapabilityStatus s01DecompOnly = decompOnlyService.capabilityStatuses().stream()
                .filter(c -> c.id() == CapabilityId.S01).findFirst().orElseThrow();
        assertEquals(ComponentAssessment.INCOMPLETE, s01DecompOnly.assessment());
    }

    @Test
    public void testVoidOpSeedBackwardVsForward() throws Exception {
        ProgramBuilder pb = createSysV64Program("decomp_void_seed");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Function fn = pb.createEmptyFunction("void_fn", "0x401000", 0x30, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        VarnodeAST vArg = new VarnodeAST(reg.getAddress(0x38), 8, 1);
        VarnodeAST vOne = new VarnodeAST(cnst.getAddress(1), 8, 2);
        VarnodeAST vVal = new VarnodeAST(reg.getAddress(0), 8, 3);
        VarnodeAST vRamSpace = new VarnodeAST(cnst.getAddress(ram.getSpaceID()), 4, 4);
        VarnodeAST vPtr = new VarnodeAST(reg.getAddress(0x30), 8, 5);

        PcodeOpAST opDef = makeHighOp(a0, 0, 0, PcodeOp.INT_ADD, new VarnodeAST[] {vArg, vOne}, vVal);
        PcodeOpAST opStore = makeHighOp(a0, 1, 1, PcodeOp.STORE, new VarnodeAST[] {vRamSpace, vPtr, vVal}, null);

        HighFunction mockHighFn = Mockito.mock(HighFunction.class);
        when(mockHighFn.getFunction()).thenReturn(fn);
        when(mockHighFn.getPcodeOps()).thenAnswer(inv -> List.of(opDef, opStore).iterator());
        when(mockHighFn.locRange()).thenAnswer(inv -> List.of(vArg, vOne, vVal, vRamSpace, vPtr).iterator());

        DecompilerSliceAdapter adapter = new DecompilerSliceAdapter(
                program, new FrozenPcodeView(program), true, 15,
                (p, f, timeout, payload) -> new DecompileOutcome(true, false, false, false, null, mockHighFn));
        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(a0, new AbsEnv());
        FrozenNativeFacts facts = freezeMinimalFacts(program, fn, new FrozenPcodeView(program), ctx);
        SliceService service = new SliceService(facts, null, adapter, 1000);

        SliceSeedSelector.DecompilerOpSeed voidSeed = new SliceSeedSelector.DecompilerOpSeed(fnId, "0x401000", 1, 1);

        // Backward from void STORE seeds from op.getInputs() -> reaches opDef.
        SliceResultEntry bwdRes = service.slice(new SliceService.SliceRequest(
                "void-bwd", null, voidSeed, ScopeId.decompilerLocal(fnId),
                SliceDirection.BACKWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.COMPLETE, bwdRes.assessment());
        assertEquals(2, bwdRes.members().size());
        assertTrue(bwdRes.members().stream().allMatch(m -> m instanceof HighPcodeOpId));

        // Forward from void STORE returns NOT_EVALUATED with VOID_SEED_FORWARD_UNSUPPORTED.
        SliceResultEntry fwdRes = service.slice(new SliceService.SliceRequest(
                "void-fwd", null, voidSeed, ScopeId.decompilerLocal(fnId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertEquals(ComponentAssessment.NOT_EVALUATED, fwdRes.assessment());
        assertTrue(fwdRes.seed() instanceof HighPcodeOpId);
        assertTrue(service.diagnosticCollector().getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.VOID_SEED_FORWARD_UNSUPPORTED));
    }

    @Test
    public void testRealDecompInterfaceDeterminismAndVarnodeUniqueIdStability() throws Exception {
        ProgramBuilder pb = createSysV64Program("real_decomp_det");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        // lea eax, [rdi + rsi + 5]; ret
        // 8d 44 37 05 c3
        pb.setBytes("0x401000", "8d 44 37 05 c3");
        pb.disassemble("0x401000", 5);
        Function fn = pb.createEmptyFunction("add_fn", "0x401000", 0x10, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
        FrozenPcodeView pcodeView = new FrozenPcodeView(program);

        DecompilerSliceAdapter adapter1 = new DecompilerSliceAdapter(program, pcodeView);
        DecompilerSliceAdapter adapter2 = new DecompilerSliceAdapter(program, pcodeView);

        DiagnosticCollector diag1 = new DiagnosticCollector();
        DiagnosticCollector diag2 = new DiagnosticCollector();
        DependencyGraph g1 = adapter1.buildDependencyGraph(fnId, diag1).orElseThrow();
        DependencyGraph g2 = adapter2.buildDependencyGraph(fnId, diag2).orElseThrow();

        assertTrue(g1.nodes().isEmpty());
        assertFalse(g1.members().isEmpty());
        assertEquals("Repeated decompilation must produce identical VarnodeAST.getUniqueId() & HighPcodeOpIds",
                new ArrayList<>(g1.members()), new ArrayList<>(g2.members()));
        assertEquals(g1.edges(), g2.edges());
        assertTrue(g1.members().stream().noneMatch(m -> m instanceof NativeOpId));

        // Verify live slicing via DecompilerUtils on the real HighFunction.
        HighPcodeOpId firstOp = g1.members().stream()
                .filter(HighPcodeOpId.class::isInstance)
                .map(HighPcodeOpId.class::cast)
                .findFirst()
                .orElseThrow();

        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(pb.addr("0x401000"), new AbsEnv());
        FrozenNativeFacts facts = freezeMinimalFacts(program, fn, pcodeView, ctx);
        SliceService service = new SliceService(facts, diag1, adapter1, 1000);
        SliceResultEntry realSlice = service.slice(new SliceService.SliceRequest(
                "real-decomp-slice", null, firstOp, ScopeId.decompilerLocal(fnId),
                SliceDirection.FORWARD, SliceRelations.DATA, 100));
        assertTrue(realSlice.assessment() == ComponentAssessment.COMPLETE
                || realSlice.assessment() == ComponentAssessment.NOT_EVALUATED);
        assertNotNull(realSlice.members());

        // Exercise SliceService.dependencyGraph(DECOMPILER_LOCAL), HighVarnodeId slices, and blank requestId.
        assertTrue(service.dependencyGraph(ScopeId.decompilerLocal(fnId)).isPresent());
        HighVarnodeId firstVn = g1.members().stream()
                .filter(HighVarnodeId.class::isInstance)
                .map(HighVarnodeId.class::cast)
                .findFirst()
                .orElse(null);
        if (firstVn != null) {
            SliceService.SliceRequest vnReq = new SliceService.SliceRequest(
                    " ", null, firstVn, ScopeId.decompilerLocal(fnId),
                    SliceDirection.FORWARD, SliceRelations.BOTH, 50);
            assertNotNull(service.slice(vnReq));
        }

        SliceSeedSelector.DecompilerOpSeed opSeed = new SliceSeedSelector.DecompilerOpSeed(
                fnId, firstOp.seqTargetHex(), firstOp.seqTime(), firstOp.seqUniq());
        SliceResultEntry opSeedRes = service.slice(new SliceService.SliceRequest(
                "", null, opSeed, ScopeId.decompilerLocal(fnId),
                SliceDirection.BACKWARD, SliceRelations.CONTROL, 1));
        assertTrue(opSeedRes.requestId().startsWith("slice-"));
    }

    @Test
    public void testHighVarnodeForwardBackwardControlBothDisabledAndBudgetExhaustion() throws Exception {
        ProgramBuilder pb = createSysV64Program("decomp_varnode_budget");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Function fn = pb.createEmptyFunction("vn_fn", "0x401000", 0x30, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace unq = program.getAddressFactory().getUniqueSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();
        VarnodeAST vIn = new VarnodeAST(reg.getAddress(0x38), 8, 1);
        VarnodeAST vConst = new VarnodeAST(cnst.getAddress(7), 8, 2);
        VarnodeAST vMid = new VarnodeAST(unq.getAddress(0x2000), 8, 3);
        VarnodeAST vOut = new VarnodeAST(reg.getAddress(0), 8, 4);

        PcodeOpAST op0 = makeHighOp(a0, 0, 0, PcodeOp.INT_ADD, new VarnodeAST[] {vIn, vConst}, vMid);
        PcodeOpAST op1 = makeHighOp(a1, 1, 0, PcodeOp.COPY, new VarnodeAST[] {vMid}, vOut);
        PcodeOpAST op2 = makeHighOp(a2, 2, 0, PcodeOp.RETURN, new VarnodeAST[] {vOut}, null);

        HighFunction mockHighFn = Mockito.mock(HighFunction.class);
        when(mockHighFn.getPcodeOps()).thenAnswer(inv -> List.of(op0, op1, op2).iterator());
        when(mockHighFn.locRange()).thenAnswer(inv -> List.of(vIn, vConst, vMid, vOut).iterator());

        FrozenPcodeView pcodeView = new FrozenPcodeView(addr -> null);
        DecompilerSliceAdapter adapter = new DecompilerSliceAdapter(
                program, pcodeView, true, 15,
                (prog, fnObj, to, mb) -> new DecompileOutcome(true, false, false, false, null, mockHighFn));

        Context ctx = Context.getEntryContext(fn);
        ctx.setValueBefore(a0, new AbsEnv());
        FrozenNativeFacts facts = freezeMinimalFacts(program, fn, pcodeView, ctx);

        SliceService service = new SliceService(facts, 100);
        // Directly exercise HighVarnodeId forward & backward plus DecompilerVarnodeSeed & budget = 1.
        DiagnosticCollector diags = new DiagnosticCollector();
        HighVarnodeId vInId = adapter.resolveHighVarnodeId(fnId, vIn);
        HighVarnodeId vOutId = adapter.resolveHighVarnodeId(fnId, vOut);
        SliceSeedSelector.DecompilerVarnodeSeed vnSeed = new SliceSeedSelector.DecompilerVarnodeSeed(
                fnId, vInId.space(), vInId.offsetHex(), vInId.size(), vInId.uniqueId());

        SliceResultEntry vnFwd = adapter.slice(
                "vn-fwd",
                new SliceService.SliceRequest("vn-fwd", "cwe78", vnSeed, ScopeId.decompilerLocal(fnId),
                        SliceDirection.FORWARD, SliceRelations.DATA, 50),
                diags, 50, new int[]{100});
        assertEquals(ComponentAssessment.COMPLETE, vnFwd.assessment());
        assertTrue(vnFwd.members().contains(vOutId));

        SliceResultEntry vnBwd = adapter.slice(
                "vn-bwd",
                new SliceService.SliceRequest("vn-bwd", null, vOutId, ScopeId.decompilerLocal(fnId),
                        SliceDirection.BACKWARD, SliceRelations.DATA, 50),
                diags, 50, new int[]{100});
        assertEquals(ComponentAssessment.COMPLETE, vnBwd.assessment());
        assertTrue(vnBwd.members().contains(vInId));

        SliceResultEntry vnUnsupportedRel = adapter.slice(
                "vn-both-unsupported",
                new SliceService.SliceRequest("vn-both-unsupported", null, vOutId, ScopeId.decompilerLocal(fnId),
                        SliceDirection.BACKWARD, SliceRelations.BOTH, 50),
                diags, 50, new int[]{100});
        assertEquals(ComponentAssessment.NOT_EVALUATED, vnUnsupportedRel.assessment());

        // Budget exhaustion during HighVarnodeId BFS & HighPcodeOpId BFS.
        SliceResultEntry vnTight = adapter.slice(
                "vn-tight",
                new SliceService.SliceRequest("vn-tight", null, vInId, ScopeId.decompilerLocal(fnId),
                        SliceDirection.FORWARD, SliceRelations.DATA, 1),
                diags, 1, new int[]{10});
        assertEquals(ComponentAssessment.INCOMPLETE, vnTight.assessment());
        assertTrue(diags.getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.DEPENDENCY_BUDGET_EXCEEDED));

        HighPcodeOpId op0Id = adapter.resolveHighOpId(fnId, op0);
        SliceResultEntry opTight = adapter.slice(
                "op-tight",
                new SliceService.SliceRequest("op-tight", null, op0Id, ScopeId.decompilerLocal(fnId),
                        SliceDirection.FORWARD, SliceRelations.DATA, 1),
                diags, 1, new int[]{10});
        assertEquals(ComponentAssessment.INCOMPLETE, opTight.assessment());

        // Missing varnode seed -> NOT_EVALUATED.
        HighVarnodeId missingVn = new HighVarnodeId(fnId, "register", "0xdead", 8, null, 999);
        SliceResultEntry missingRes = adapter.slice(
                "vn-missing",
                new SliceService.SliceRequest("vn-missing", null, missingVn, ScopeId.decompilerLocal(fnId),
                        SliceDirection.FORWARD, SliceRelations.DATA, 10),
                diags, 10, new int[]{10});
        assertEquals(ComponentAssessment.NOT_EVALUATED, missingRes.assessment());

        // Disabled DecompilerSliceAdapter leaves native S01 COMPLETE and marks S06 INCOMPLETE/NOT_EVALUATED.
        DecompilerSliceAdapter disabledAdapter = new DecompilerSliceAdapter(
                program, pcodeView, false, 15,
                (prog, fnObj, to, mb) -> new DecompileOutcome(true, false, false, false, null, mockHighFn));
        assertFalse(disabledAdapter.isEnabled());
        assertTrue(disabledAdapter.buildDependencyGraph(fnId, diags).isEmpty());
        SliceService disabledSvc = new SliceService(facts, diags, disabledAdapter, 100);
        SliceResultEntry disabledRes = disabledSvc.slice(new SliceService.SliceRequest(
                "disabled", null, op0Id, ScopeId.decompilerLocal(fnId),
                SliceDirection.FORWARD, SliceRelations.DATA, 10));
        assertEquals(ComponentAssessment.INCOMPLETE, disabledRes.assessment());
        assertEquals(6, service.capabilityStatuses().size());
    }

    @Test
    public void testDecompilerNullOutcomesMismatchedFnNativeSeedAndCacheHit() throws Exception {
        ProgramBuilder pb = createSysV64Program("decomp_edges");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        Function fn = pb.createEmptyFunction("edge_fn", "0x401000", 0x20, IntegerDataType.dataType);
        FunctionId fnId = ResolvedCallSiteIndex.toFunctionId(fn);
        FunctionId otherFnId = new FunctionId("ram", "0x999999");

        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        VarnodeAST vIn = new VarnodeAST(reg.getAddress(0x38), 8, 1);
        VarnodeAST vOut = new VarnodeAST(reg.getAddress(0), 8, 2);
        PcodeOpAST opCast = makeHighOp(a0, 0, 0, PcodeOp.CAST, new VarnodeAST[] {vIn}, vOut);
        PcodeOpAST opRet = makeHighOp(a0, 1, 0, PcodeOp.RETURN, new VarnodeAST[] {vOut}, null);

        HighFunction mockHighFn = Mockito.mock(HighFunction.class);
        when(mockHighFn.getPcodeOps()).thenAnswer(inv -> List.of(opCast, opRet).iterator());
        when(mockHighFn.locRange()).thenAnswer(inv -> List.of(vIn, vOut).iterator());

        FrozenPcodeView pcodeView = new FrozenPcodeView(addr -> null);
        DiagnosticCollector diags = new DiagnosticCollector();

        // Cache hit on buildDependencyGraph returns exact cached DependencyGraph instance.
        DecompilerSliceAdapter okAdapter = new DecompilerSliceAdapter(
                program, pcodeView, true, 15,
                (p, f, t, m) -> new DecompileOutcome(true, false, false, false, null, mockHighFn));
        DependencyGraph gFirst = okAdapter.buildDependencyGraph(fnId, diags).orElseThrow();
        DependencyGraph gSecond = okAdapter.buildDependencyGraph(fnId, diags).orElseThrow();
        assertTrue(gFirst == gSecond);

        // Wrong FunctionId across all 4 decompiler seed types + NativeOpId seed + missing fn -> NOT_EVALUATED.
        HighPcodeOpId badOp = new HighPcodeOpId(otherFnId, "0x401000", 0, 0, CorrespondenceStatus.UNMAPPED, List.of());
        HighVarnodeId badVn = new HighVarnodeId(otherFnId, "register", "0x0", 8, null, 2);
        SliceSeedSelector.DecompilerOpSeed badOpSeed =
                new SliceSeedSelector.DecompilerOpSeed(otherFnId, "0x401000", 0, 0);
        SliceSeedSelector.DecompilerVarnodeSeed badVnSeed =
                new SliceSeedSelector.DecompilerVarnodeSeed(otherFnId, "register", "0x0", 8, 2);
        for (com.bai.contract.Identities.SliceSeedOrMember badSeed
                : List.of(badOp, badVn, badOpSeed, badVnSeed, FrozenPcodeView.nativeOpId(a0, 0))) {
            SliceResultEntry res = okAdapter.slice(
                    "bad-seed",
                    new SliceService.SliceRequest("bad-seed", null, badSeed, ScopeId.decompilerLocal(fnId),
                            SliceDirection.BACKWARD, SliceRelations.DATA, 10),
                    diags, 10, new int[]{10});
            assertEquals(ComponentAssessment.NOT_EVALUATED, res.assessment());
        }
        assertEquals(ComponentAssessment.NOT_EVALUATED, okAdapter.slice(
                "missing-fn",
                new SliceService.SliceRequest("missing-fn", null, badOp, ScopeId.decompilerLocal(otherFnId),
                        SliceDirection.BACKWARD, SliceRelations.DATA, 10),
                diags, 10, new int[]{10}).assessment());

        // Null outcome and blank errorMessage non-timeout outcome -> DECOMPILER_PROCESS_CRASHED.
        DecompilerSliceAdapter nullBackendAdapter = new DecompilerSliceAdapter(
                program, pcodeView, true, 15, (p, f, t, m) -> null);
        assertTrue(nullBackendAdapter.buildDependencyGraph(fnId, diags).isEmpty());
        SliceResultEntry nullRes = nullBackendAdapter.slice(
                "null-out",
                new SliceService.SliceRequest("null-out", null,
                        new SliceSeedSelector.DecompilerOpSeed(fnId, "0x401000", 0, 0),
                        ScopeId.decompilerLocal(fnId), SliceDirection.FORWARD, SliceRelations.DATA, 10),
                diags, 10, new int[]{10});
        assertEquals(ComponentAssessment.INCOMPLETE, nullRes.assessment());

        DecompilerSliceAdapter blankFailAdapter = new DecompilerSliceAdapter(
                program, pcodeView, true, 15,
                (p, f, t, m) -> new DecompileOutcome(false, false, true, false, "", null));
        SliceResultEntry blankFail = blankFailAdapter.slice(
                "blank-fail",
                new SliceService.SliceRequest("blank-fail", null,
                        new SliceSeedSelector.DecompilerOpSeed(fnId, "0x401000", 0, 0),
                        ScopeId.decompilerLocal(fnId), SliceDirection.FORWARD, SliceRelations.DATA, 10),
                diags, 10, new int[]{10});
        assertEquals(ComponentAssessment.INCOMPLETE, blankFail.assessment());

        // Timeout with null message falls back cleanly to default error message.
        DecompilerSliceAdapter timeoutNullMsg = new DecompilerSliceAdapter(
                program, pcodeView, true, 15,
                (p, f, t, m) -> new DecompileOutcome(false, true, false, false, null, null));
        SliceResultEntry toRes = timeoutNullMsg.slice(
                "timeout-null-msg",
                new SliceService.SliceRequest("timeout-null-msg", null,
                        new SliceSeedSelector.DecompilerOpSeed(fnId, "0x401000", 0, 0),
                        ScopeId.decompilerLocal(fnId), SliceDirection.FORWARD, SliceRelations.DATA, 10),
                diags, 10, new int[]{10});
        assertEquals(ComponentAssessment.INCOMPLETE, toRes.assessment());
        assertTrue(diags.getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.DECOMPILER_TIMEOUT));

        // Op + varnode slices crossing UNMAPPED edges (opCast -> opRet) + op backward tight budget.
        HighPcodeOpId retOpId = okAdapter.resolveHighOpId(fnId, opRet);
        SliceResultEntry opBwdUnmapped = okAdapter.slice(
                "op-bwd-unmapped",
                new SliceService.SliceRequest("op-bwd-unmapped", null, retOpId, ScopeId.decompilerLocal(fnId),
                        SliceDirection.BACKWARD, SliceRelations.DATA, 10),
                diags, 10, new int[]{10});
        assertEquals(ComponentAssessment.COMPLETE, opBwdUnmapped.assessment());
        assertTrue(opBwdUnmapped.edges().stream()
                .anyMatch(e -> e.qualification() == QualificationStatus.UNMAPPED_DECOMPILER));

        HighVarnodeId vOutId = okAdapter.resolveHighVarnodeId(fnId, vOut);
        SliceResultEntry vnBwdUnmapped = okAdapter.slice(
                "vn-bwd-unmapped",
                new SliceService.SliceRequest("vn-bwd-unmapped", null, vOutId, ScopeId.decompilerLocal(fnId),
                        SliceDirection.BACKWARD, SliceRelations.DATA, 10),
                diags, 10, new int[]{10});
        assertEquals(ComponentAssessment.COMPLETE, vnBwdUnmapped.assessment());
        assertTrue(vnBwdUnmapped.edges().stream()
                .anyMatch(e -> e.qualification() == QualificationStatus.UNMAPPED_DECOMPILER));
    }

    @Test
    public void testOperandSpacesMatchVariantsAndFourArgCtor() throws Exception {
        ProgramBuilder pb = createSysV64Program("op_spaces");
        createExecutableMemory(pb, "0x401000", 0x100);
        Program program = pb.getProgram();
        bindGlobalState(program);

        Address a0 = pb.addr("0x401000");
        AddressSpace reg = program.getAddressFactory().getRegisterSpace();
        AddressSpace unq = program.getAddressFactory().getUniqueSpace();
        AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
        AddressSpace stk = program.getAddressFactory().getStackSpace();
        AddressSpace cnst = program.getAddressFactory().getConstantSpace();

        Varnode r0 = new Varnode(reg.getAddress(0), 8);
        Varnode u0 = new Varnode(unq.getAddress(0x1000), 8);
        Varnode m0 = new Varnode(ram.getAddress(0x600000), 8);
        Varnode s0 = new Varnode(stk.getAddress(-8), 8);
        Varnode c0 = new Varnode(cnst.getAddress(1), 8);

        PcodeOp voidOp = makeRawOp(a0, 0, PcodeOp.STORE, new Varnode[] {c0, r0, c0}, null);
        PcodeOp nonVoidOp = makeRawOp(a0, 1, PcodeOp.COPY, new Varnode[] {s0}, r0);
        PcodeOp ramInOp = makeRawOp(a0, 2, PcodeOp.COPY, new Varnode[] {m0}, r0);
        PcodeOp twoInOp = makeRawOp(a0, 3, PcodeOp.INT_ADD, new Varnode[] {r0, u0}, r0);
        PcodeOp diffOutOp = makeRawOp(a0, 4, PcodeOp.COPY, new Varnode[] {s0}, u0);

        assertFalse(DecompilerSliceAdapter.operandSpacesMatch(null, voidOp));
        assertFalse(DecompilerSliceAdapter.operandSpacesMatch(voidOp, null));
        assertFalse(DecompilerSliceAdapter.operandSpacesMatch(voidOp, nonVoidOp));
        assertFalse(DecompilerSliceAdapter.operandSpacesMatch(nonVoidOp, diffOutOp));
        assertFalse(DecompilerSliceAdapter.operandSpacesMatch(nonVoidOp, twoInOp));
        assertFalse(DecompilerSliceAdapter.operandSpacesMatch(nonVoidOp, makeRawOp(a0, 5, PcodeOp.COPY, new Varnode[] {u0}, r0)));
        assertTrue(DecompilerSliceAdapter.operandSpacesMatch(nonVoidOp, ramInOp));

        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.MULTIEQUAL));
        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.INDIRECT));
        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.PTRADD));
        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.PTRSUB));
        assertTrue(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.CAST));
        assertFalse(DecompilerSliceAdapter.isSyntheticHighOpcode(PcodeOp.COPY));

        DecompilerSliceAdapter ctor4 = new DecompilerSliceAdapter(
                program, new FrozenPcodeView(addr -> null), false, 0);
        assertFalse(ctor4.isEnabled());
        assertEquals(1, ctor4.timeoutSeconds());

        // Mapped -> Unmapped -> Mapped + Diamond edges inside buildDependencyGraph + sliceHighOp + DecompilerVarnodeSeed blank requestId.
        Address a1 = pb.addr("0x401010");
        Address a2 = pb.addr("0x401020");
        Function fnMappedToUnmapped = pb.createEmptyFunction("map_unmap", "0x401000", 0x40, IntegerDataType.dataType);
        FunctionId mapFnId = ResolvedCallSiteIndex.toFunctionId(fnMappedToUnmapped);
        VarnodeAST vRegIn = new VarnodeAST(reg.getAddress(0x38), 8, 10);
        VarnodeAST vRegTmp = new VarnodeAST(reg.getAddress(0), 8, 11);
        VarnodeAST vCastOut = new VarnodeAST(unq.getAddress(0x2000), 8, 12);
        VarnodeAST vRegOut = new VarnodeAST(reg.getAddress(0x10), 8, 13);
        VarnodeAST vRegOut2 = new VarnodeAST(reg.getAddress(0x18), 8, 14);
        VarnodeAST vJoinOut = new VarnodeAST(reg.getAddress(0x20), 8, 15);
        PcodeOpAST opMapped = makeHighOp(a0, 0, 0, PcodeOp.COPY, new VarnodeAST[] {vRegIn}, vRegTmp);
        PcodeOpAST opCastTarget = makeHighOp(a1, 1, 0, PcodeOp.CAST, new VarnodeAST[] {vRegTmp}, vCastOut);
        PcodeOpAST opMapped2 = makeHighOp(a2, 2, 0, PcodeOp.COPY, new VarnodeAST[] {vCastOut}, vRegOut);
        PcodeOpAST opCastAlt = makeHighOp(a1, 1, 1, PcodeOp.CAST, new VarnodeAST[] {vRegTmp}, vRegOut2);
        PcodeOpAST opJoin = makeHighOp(a2, 2, 1, PcodeOp.INT_ADD, new VarnodeAST[] {vRegOut, vRegOut2}, vJoinOut);
        Instruction rawInst0 = Mockito.mock(Instruction.class);
        when(rawInst0.getPcode(true)).thenReturn(new PcodeOp[] {
                makeRawOp(a0, 0, PcodeOp.COPY, new Varnode[] {new Varnode(reg.getAddress(0x38), 8)}, r0)
        });
        Instruction rawInst2 = Mockito.mock(Instruction.class);
        when(rawInst2.getPcode(true)).thenReturn(new PcodeOp[] {
                makeRawOp(a2, 0, PcodeOp.COPY, new Varnode[] {u0}, new Varnode(reg.getAddress(0x10), 8))
        });
        HighFunction hfMix = Mockito.mock(HighFunction.class);
        when(hfMix.getPcodeOps()).thenAnswer(
                inv -> List.of(opMapped, opCastTarget, opMapped2, opCastAlt, opJoin).iterator());
        when(hfMix.locRange()).thenAnswer(
                inv -> List.of(vRegIn, vRegTmp, vCastOut, vRegOut, vRegOut2, vJoinOut).iterator());

        FrozenPcodeView pvMix = new FrozenPcodeView(addr -> a0.equals(addr) ? rawInst0 : (a2.equals(addr) ? rawInst2 : null));
        DecompilerSliceAdapter mixAdapter = new DecompilerSliceAdapter(
                program, pvMix, true, 15, (p, f, t, m) -> new DecompileOutcome(true, false, false, false, null, hfMix));
        DiagnosticCollector mixDiags = new DiagnosticCollector();
        DependencyGraph mixGraph = mixAdapter.buildDependencyGraph(mapFnId, mixDiags).orElseThrow();
        assertTrue(mixGraph.edges().stream().anyMatch(e -> e.qualification() == QualificationStatus.UNMAPPED_DECOMPILER));

        Context mixCtx = Context.getEntryContext(fnMappedToUnmapped);
        mixCtx.setValueBefore(a0, new AbsEnv());
        SliceService mixSvc = new SliceService(freezeMinimalFacts(program, fnMappedToUnmapped, pvMix, mixCtx),
                mixDiags, mixAdapter, 100);
        mixSvc.markCheckerCapabilitiesEvaluated(java.util.Set.of(CapabilityId.S05), true, "Clean S05");
        SliceResultEntry vnBlankReq = mixSvc.slice(new SliceService.SliceRequest(
                "", "chk", new SliceSeedSelector.DecompilerVarnodeSeed(mapFnId, "register", "0x38", 8, 10),
                ScopeId.decompilerLocal(mapFnId), SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertTrue(vnBlankReq.requestId().startsWith("slice-"));
        assertTrue(vnBlankReq.edges().stream()
                .anyMatch(e -> e.qualification() == QualificationStatus.UNMAPPED_DECOMPILER));

        HighPcodeOpId mappedOpId = mixAdapter.resolveHighOpId(mapFnId, opMapped);
        SliceResultEntry opFwdUnmapped = mixSvc.slice(new SliceService.SliceRequest(
                "op-mapped-to-unmapped", null, mappedOpId, ScopeId.decompilerLocal(mapFnId),
                SliceDirection.FORWARD, SliceRelations.DATA, 50));
        assertTrue(opFwdUnmapped.edges().stream()
                .anyMatch(e -> e.qualification() == QualificationStatus.UNMAPPED_DECOMPILER));
        assertTrue(mixAdapter.buildDependencyGraph(null, mixDiags).isEmpty());
        // Clean DECOMPILER_LOCAL-only SliceService -> S01 and S06 report COMPLETE cleanly.
        for (CapabilityStatus cap : mixSvc.capabilityStatuses()) {
            if (cap.id() == CapabilityId.S01 || cap.id() == CapabilityId.S06) {
                assertEquals(ComponentAssessment.COMPLETE, cap.assessment());
            }
        }

        // Null program rejected safely on buildDependencyGraph & slice, plus seqTime/seqUniq mismatch & blank summary.
        mixSvc.markCheckerCapabilitiesEvaluated(java.util.Set.of(CapabilityId.S05), true, "");
        for (SliceSeedSelector.DecompilerOpSeed badSeq : List.of(
                new SliceSeedSelector.DecompilerOpSeed(mapFnId, "0x401000", 99, 0),
                new SliceSeedSelector.DecompilerOpSeed(mapFnId, "0x401000", 0, 99))) {
            assertEquals(ComponentAssessment.NOT_EVALUATED, mixSvc.slice(new SliceService.SliceRequest(
                    "bad-seq", null, badSeq, ScopeId.decompilerLocal(mapFnId),
                    SliceDirection.BACKWARD, SliceRelations.DATA, 10)).assessment());
        }
        DecompilerSliceAdapter nullProg = new DecompilerSliceAdapter(null, pvMix);
        assertTrue(nullProg.buildDependencyGraph(mapFnId, mixDiags).isEmpty());
        assertEquals(ComponentAssessment.NOT_EVALUATED, nullProg.slice(
                "null-prog",
                new SliceService.SliceRequest("null-prog", null, mappedOpId, ScopeId.decompilerLocal(mapFnId),
                        SliceDirection.FORWARD, SliceRelations.DATA, 10),
                mixDiags, 10, new int[]{10}).assessment());

        // Exercise SliceService.dependencyGraph(DECOMPILER_LOCAL), workBudget=null on DECOMPILER_LOCAL, and executeAll null branches.
        assertTrue(mixSvc.dependencyGraph(ScopeId.decompilerLocal(mapFnId)).isPresent());
        SliceService.SliceRequest cliDecompReq = new SliceService.SliceRequest(
                "cli-null-budget", null, mappedOpId, ScopeId.decompilerLocal(mapFnId),
                SliceDirection.FORWARD, SliceRelations.DATA, null);
        assertEquals(ComponentAssessment.COMPLETE, mixSvc.slice(cliDecompReq).assessment());
        assertTrue(mixSvc.executeAll(null, null).isEmpty());
        assertEquals(1, mixSvc.executeAll(List.of(cliDecompReq), null).size());
        // Run-wide budget exhausted during DECOMPILER_LOCAL slice hits runWideBudgetRemaining[0] <= 0.
        SliceService exhaustedSvc = new SliceService(
                freezeMinimalFacts(program, fnMappedToUnmapped, pvMix, mixCtx), mixDiags, mixAdapter, 1);
        exhaustedSvc.dependencyGraph(ScopeId.decompilerLocal(mapFnId));
        assertEquals(ComponentAssessment.INCOMPLETE, exhaustedSvc.slice(cliDecompReq).assessment());
        assertEquals(ComponentAssessment.COMPLETE, mixSvc.slice(new SliceService.SliceRequest(
                "diamond-bwd", null, mixAdapter.resolveHighOpId(mapFnId, opJoin),
                ScopeId.decompilerLocal(mapFnId), SliceDirection.BACKWARD, SliceRelations.DATA, 50)).assessment());
        assertEquals(ComponentAssessment.INCOMPLETE, mixSvc.slice(new SliceService.SliceRequest(
                "diamond-zero", null, mappedOpId, ScopeId.decompilerLocal(mapFnId),
                SliceDirection.FORWARD, SliceRelations.DATA, 0)).assessment());
        assertEquals(ComponentAssessment.INCOMPLETE, mixSvc.slice(new SliceService.SliceRequest(
                null, null, mixAdapter.resolveHighVarnodeId(mapFnId, vJoinOut),
                ScopeId.decompilerLocal(mapFnId), SliceDirection.BACKWARD, SliceRelations.DATA, 0)).assessment());
        PcodeOpAST noSeqOp = Mockito.mock(PcodeOpAST.class);
        when(noSeqOp.getOpcode()).thenReturn(PcodeOp.COPY);
        assertEquals(CorrespondenceStatus.UNMAPPED,
                mixAdapter.resolveHighOpId(mapFnId, noSeqOp).correspondence());

        // DependencyGraph null/empty helpers and ContextBoundarySummary.of null defaults.
        DependencyGraph.ContextBoundarySummary nullSummary = DependencyGraph.ContextBoundarySummary.of(
                ResolvedCallSiteIndex.toContextId(mixCtx), null, null, null, null, null, null, false, false, true, null);
        assertTrue(nullSummary.clobberedSpans().isEmpty());
        assertTrue(nullSummary.uncertainAliasOps().isEmpty());
        assertTrue(nullSummary.diagnostics().isEmpty());
        assertTrue(DependencyGraph.forDecompilerLocal(mapFnId, null, null, true, null).edges().isEmpty());
        assertTrue(DependencyGraph.forDecompilerLocal(mapFnId, java.util.Set.of(), List.of(), true, List.of()).members().isEmpty());
    }
}
