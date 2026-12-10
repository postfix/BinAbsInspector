package com.bai.solver;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.bai.contract.Identities;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.PcodeSupportInventory.Category;
import com.bai.solver.PcodeSupportInventory.OpcodeClassification;
import com.bai.solver.PcodeSupportInventory.SupportLevel;
import com.bai.solver.UnresolvedControlFlowLedger.Entry;
import com.bai.solver.UnresolvedControlFlowLedger.Kind;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class FrozenPcodeViewTest {

    private AddressSpace ram;
    private AddressSpace reg;

    @Before
    public void setUp() {
        ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
        reg = new GenericAddressSpace("register", 64, AddressSpace.TYPE_REGISTER, 1);
    }

    @Test
    public void testLazyCachingCallsGetPcodeTrueOnceAndProtectsImmutability() {
        Address a0 = ram.getAddress(0x1000);
        Address missing = ram.getAddress(0x1004);
        SequenceNumber seq = new SequenceNumber(a0, 0);
        PcodeOp op0 = new PcodeOp(seq, PcodeOp.COPY,
                new Varnode[] {new Varnode(reg.getAddress(0), 8)},
                new Varnode(reg.getAddress(8), 8));
        PcodeOp op1 = new PcodeOp(new SequenceNumber(a0, 1), PcodeOp.RETURN,
                new Varnode[] {new Varnode(reg.getAddress(0), 8)}, null);

        Instruction inst = Mockito.mock(Instruction.class);
        when(inst.getPcode(true)).thenReturn(new PcodeOp[] {op0, op1});

        AtomicInteger lookupCalls = new AtomicInteger(0);
        Map<Address, Instruction> map = new HashMap<>();
        map.put(a0, inst);

        FrozenPcodeView view = new FrozenPcodeView(addr -> {
            lookupCalls.incrementAndGet();
            return map.get(addr);
        });

        assertFalse(view.containsAddress(a0));
        FrozenInstructionOps first = view.get(a0);
        FrozenInstructionOps second = view.get(a0);
        assertNotNull(first);
        assertSame(first, second);
        assertTrue(view.containsAddress(a0));
        assertEquals(1, lookupCalls.get());
        verify(inst, times(1)).getPcode(true);
        verify(inst, never()).getPcode();
        verify(inst, never()).getPcode(false);

        // Mutating returned array does not alter frozen state.
        PcodeOp[] copy = first.ops();
        copy[0] = null;
        assertSame(op0, first.op(0));
        assertSame(op1, first.op(1));
        assertEquals(2, first.opCount());
        assertSame(op0, view.get(a0).ops()[0]);

        // Missing instruction lookup is cached write-once as empty miss.
        assertNull(view.get(missing));
        assertFalse(view.getOptional(missing).isPresent());
        assertEquals(2, lookupCalls.get());
    }

    @Test
    public void testStableNativeIdentitiesAndFlowOverrideFidelity() {
        Address zeroAddr = ram.getAddress(0x0);
        PcodeOp overrideCall = new PcodeOp(new SequenceNumber(zeroAddr, 0), PcodeOp.CALL,
                new Varnode[] {new Varnode(ram.getAddress(0x2000), 8)}, null);
        PcodeOp rawCallInd = new PcodeOp(new SequenceNumber(zeroAddr, 0), PcodeOp.CALLIND,
                new Varnode[] {new Varnode(reg.getAddress(0), 8)}, null);

        Instruction inst = Mockito.mock(Instruction.class);
        when(inst.getPcode(true)).thenReturn(new PcodeOp[] {overrideCall});
        when(inst.getPcode(false)).thenReturn(new PcodeOp[] {rawCallInd});

        FrozenPcodeView view = new FrozenPcodeView(addr -> addr.equals(zeroAddr) ? inst : null);
        FrozenInstructionOps frozen = view.get(zeroAddr);
        assertNotNull(frozen);
        assertEquals(new NativeInstrId("ram", "0x0"), frozen.instrId());
        assertEquals(new NativeOpId("ram", "0x0", 0), frozen.opId(0));
        assertEquals(PcodeOp.CALL, frozen.op(0).getOpcode());
        assertTrue(Identities.isValidHexOffset(frozen.instrId().instrOffsetHex()));
    }

    @Test
    public void testPcodeSupportInventoryClassificationAndDiagnostics() {
        int[] visitorSupported = {
            PcodeOp.COPY, PcodeOp.LOAD, PcodeOp.STORE,
            PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND,
            PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.RETURN,
            PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL, PcodeOp.INT_LESS, PcodeOp.INT_SLESS,
            PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT,
            PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_CARRY, PcodeOp.INT_SCARRY,
            PcodeOp.INT_SBORROW, PcodeOp.INT_2COMP, PcodeOp.INT_NEGATE, PcodeOp.INT_XOR,
            PcodeOp.INT_AND, PcodeOp.INT_OR, PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT,
            PcodeOp.INT_SRIGHT, PcodeOp.INT_MULT, PcodeOp.INT_DIV, PcodeOp.INT_REM,
            PcodeOp.INT_SDIV, PcodeOp.INT_SREM,
            PcodeOp.BOOL_NEGATE, PcodeOp.BOOL_XOR, PcodeOp.BOOL_AND, PcodeOp.BOOL_OR,
            PcodeOp.PIECE, PcodeOp.SUBPIECE, PcodeOp.POPCOUNT
        };
        assertEquals(42, visitorSupported.length);
        for (int op : visitorSupported) {
            OpcodeClassification cls = PcodeSupportInventory.classifyVisitorOp(op);
            assertEquals(Category.EXACT_SUPPORTED, cls.category());
            assertEquals(SupportLevel.SUPPORTED, cls.supportLevel());
            assertTrue(cls.qualified());
            assertNull(cls.diagnosticCode());
        }

        int[] visitorUnsupported = {
            PcodeOp.UNIMPLEMENTED,
            PcodeOp.FLOAT_EQUAL, PcodeOp.FLOAT_NOTEQUAL, PcodeOp.FLOAT_LESS, PcodeOp.FLOAT_LESSEQUAL,
            PcodeOp.FLOAT_NAN, PcodeOp.FLOAT_ADD, PcodeOp.FLOAT_DIV, PcodeOp.FLOAT_MULT,
            PcodeOp.FLOAT_SUB, PcodeOp.FLOAT_NEG, PcodeOp.FLOAT_ABS, PcodeOp.FLOAT_SQRT,
            PcodeOp.FLOAT_INT2FLOAT, PcodeOp.FLOAT_FLOAT2FLOAT, PcodeOp.FLOAT_TRUNC,
            PcodeOp.FLOAT_CEIL, PcodeOp.FLOAT_FLOOR, PcodeOp.FLOAT_ROUND,
            PcodeOp.CALLOTHER, PcodeOp.CPOOLREF, PcodeOp.NEW, PcodeOp.SEGMENTOP,
            PcodeOp.INSERT, PcodeOp.ZPULL, PcodeOp.SPULL, PcodeOp.LZCOUNT
        };
        for (int op : visitorUnsupported) {
            OpcodeClassification cls = PcodeSupportInventory.classifyVisitorOp(op);
            assertEquals(Category.UNSUPPORTED, cls.category());
            assertEquals(SupportLevel.UNSUPPORTED, cls.supportLevel());
            assertFalse(cls.qualified());
            assertEquals(DiagnosticCode.UNSUPPORTED_PCODE_OP, cls.diagnosticCode());
        }

        int[] highPcodeOps = {
            PcodeOp.MULTIEQUAL, PcodeOp.INDIRECT, PcodeOp.PTRADD, PcodeOp.PTRSUB, PcodeOp.CAST
        };
        for (int op : highPcodeOps) {
            OpcodeClassification cls = PcodeSupportInventory.classifyVisitorOp(op);
            assertEquals(Category.NOT_APPLICABLE, cls.category());
            assertTrue(cls.qualified());
            assertNull(cls.diagnosticCode());
        }

        for (int unknownOp : new int[] {45, -1, 999}) {
            OpcodeClassification cls = PcodeSupportInventory.classifyVisitorOp(unknownOp);
            assertEquals(Category.UNKNOWN, cls.category());
            assertEquals(SupportLevel.UNSUPPORTED, cls.supportLevel());
            assertFalse(cls.qualified());
            assertEquals(DiagnosticCode.UNSUPPORTED_PCODE_OP, cls.diagnosticCode());
        }

        // ConstraintSolver table checks
        assertEquals(SupportLevel.CONSERVATIVE_APPROXIMATED,
                PcodeSupportInventory.classifySolverOp(PcodeOp.LOAD).supportLevel());
        assertEquals(Category.EXACT_SUPPORTED,
                PcodeSupportInventory.classifySolverOp(PcodeOp.LOAD).category());
        assertEquals(Category.EXACT_SUPPORTED,
                PcodeSupportInventory.classifySolverOp(PcodeOp.STORE, true, false).category());
        assertEquals(Category.UNSUPPORTED,
                PcodeSupportInventory.classifySolverOp(PcodeOp.STORE, false, false).category());
        assertEquals(Category.UNSUPPORTED,
                PcodeSupportInventory.classifySolverOp(PcodeOp.POPCOUNT).category());
        assertEquals(Category.UNSUPPORTED,
                PcodeSupportInventory.classifySolverOp(PcodeOp.CBRANCH, true, false).category());
        assertEquals(Category.EXACT_SUPPORTED,
                PcodeSupportInventory.classifySolverOp(PcodeOp.CBRANCH, true, true).category());

        assertFalse(PcodeSupportInventory.visitorTable().isEmpty());
        assertFalse(PcodeSupportInventory.solverTable().isEmpty());
    }

    @Test
    public void testUnresolvedControlFlowLedgerRecordingDeduplicationAndFreeze() {
        UnresolvedControlFlowLedger ledger = new UnresolvedControlFlowLedger();
        assertTrue(ledger.isEmpty());
        assertEquals(0, ledger.size());

        FunctionId fnId = new FunctionId("ram", "0x1000");
        ScopeId fnScope = ScopeId.function(fnId);
        ScopeId ctxScope = ScopeId.context(new ContextId(fnId, List.of("0x500")));
        NativeOpId opBranchInd = new NativeOpId("ram", "0x1010", 2);
        NativeOpId opCallInd = new NativeOpId("ram", "0x1020", 1);
        NativeOpId opExternal = new NativeOpId("ram", "0x1030", 0);

        ledger.record(fnScope, opBranchInd, Kind.UNRESOLVED_BRANCHIND, "TOP jump table");
        // Duplicate fixpoint recording must deduplicate.
        ledger.record(fnScope, opBranchInd, Kind.UNRESOLVED_BRANCHIND, "TOP jump table");
        ledger.record(ctxScope, opCallInd, Kind.UNRESOLVED_CALLIND, "unresolved rax");
        ledger.record(fnScope, null, Kind.MISSING_DISASSEMBLY, "no instruction at 0x1040");
        ledger.record(ctxScope, opExternal, Kind.EXTERNAL_OR_TAIL_CALL_FALLBACK, "tail call external");

        assertFalse(ledger.isEmpty());
        assertEquals(4, ledger.size());
        assertEquals(2, ledger.entriesForScope(fnScope).size());
        assertEquals(2, ledger.entriesForScope(ctxScope).size());

        List<Entry> entries = ledger.entries();
        assertEquals(4, entries.size());
        assertTrue(entries.stream().anyMatch(e -> e.diagnosticCode() == DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH));
        assertTrue(entries.stream().anyMatch(e -> e.diagnosticCode() == DiagnosticCode.UNRESOLVED_INDIRECT_CALL));
        assertTrue(entries.stream().anyMatch(e -> e.diagnosticCode() == DiagnosticCode.UNMODELED_EXTERNAL_CALL));

        UnresolvedControlFlowLedger frozen = ledger.frozenCopy();
        assertEquals(entries, frozen.entries());
        boolean threw = false;
        try {
            frozen.record(fnScope, opBranchInd, Kind.UNRESOLVED_BRANCHIND, "post-freeze");
        } catch (UnsupportedOperationException expected) {
            threw = true;
        }
        assertTrue("frozenCopy() must reject post-freeze mutations", threw);
    }
}
