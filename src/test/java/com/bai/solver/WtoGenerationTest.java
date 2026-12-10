package com.bai.solver;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import com.bai.util.GlobalState;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.util.task.TaskMonitor;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class WtoGenerationTest {

    private AddressSpace ram;
    private Map<Address, Instruction> instructions;
    private FlatProgramAPI savedFlatApi;

    @Before
    public void setUp() {
        savedFlatApi = GlobalState.flatAPI;
        CFG.resetPool();
        CallGraph.resetPool();
        ram = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
        instructions = new LinkedHashMap<>();
        Listing mockListing = Mockito.mock(Listing.class);
        when(mockListing.getInstructionAt(any(Address.class)))
                .thenAnswer(inv -> instructions.get(inv.<Address>getArgument(0)));
        Program mockProgram = Mockito.mock(Program.class);
        when(mockProgram.getListing()).thenReturn(mockListing);
        GlobalState.flatAPI = new FlatProgramAPI() {
            {
                set(mockProgram, TaskMonitor.DUMMY);
            }
        };
    }

    @After
    public void tearDown() {
        CFG.resetPool();
        CallGraph.resetPool();
        GlobalState.flatAPI = savedFlatApi;
    }

    private Address addr(long offset) {
        return ram.getAddress(offset);
    }

    private void putInst(Address address, FlowType flowType, Address fallThrough, Address... flows) {
        Instruction inst = Mockito.mock(Instruction.class);
        when(inst.getAddress()).thenReturn(address);
        when(inst.getFlowType()).thenReturn(flowType);
        when(inst.getFallThrough()).thenReturn(fallThrough);
        when(inst.getFlows()).thenReturn(flows);
        instructions.put(address, inst);
    }

    private Function mockFunction(String name, Address entry, Address bodyEnd) {
        Function fn = Mockito.mock(Function.class);
        when(fn.getName()).thenReturn(name);
        when(fn.getEntryPoint()).thenReturn(entry);
        if (entry != null && bodyEnd != null) {
            when(fn.getBody()).thenReturn(new AddressSet(entry, bodyEnd));
        }
        return fn;
    }

    @Test
    public void testComputeWtoClearsStaleEntriesAndHandlesNonContiguousDeletions() {
        Address a0 = addr(0x1000);
        Address a1 = addr(0x1010);
        Address a2 = addr(0x1020);
        Address a3 = addr(0x1030);

        putInst(a0, RefType.FALL_THROUGH, a1);
        putInst(a1, RefType.FALL_THROUGH, a2);
        putInst(a2, RefType.CONDITIONAL_JUMP, a3, a1);
        putInst(a3, RefType.TERMINATOR, null);

        Function fn = mockFunction("loopFn", a0, a3);
        CFG cfg = CFG.getCFG(fn);

        Map<Address, Integer> initialWto = cfg.getWTOMap();
        assertEquals(4, initialWto.size());
        assertTrue(cfg.isInLoop(a1));
        assertTrue(cfg.isInLoop(a2));
        assertFalse(cfg.isInLoop(a3));

        boolean threwUnsupported = false;
        try {
            initialWto.put(addr(0x9999), 99);
        } catch (UnsupportedOperationException expected) {
            threwUnsupported = true;
        }
        assertTrue("getWTOMap() must return an unmodifiable map", threwUnsupported);

        // Delete edges around a2 so a2 is pruned (non-contiguous node IDs) and bypass directly a1 -> a3.
        cfg.deleteEdge(a1, a2);
        cfg.deleteEdge(a2, a1);
        cfg.deleteEdge(a2, a3);
        cfg.addEdge(a1, a3);

        // Auto-refresh on getWTOMap() and isInLoop() via generation mismatch (no explicit refresh() call).
        Map<Address, Integer> refreshedWto = cfg.getWTOMap();
        assertFalse("Stale deleted node must be cleared from wtoMap", refreshedWto.containsKey(a2));
        assertEquals(3, refreshedWto.size());
        assertTrue(refreshedWto.get(a0) < refreshedWto.get(a1));
        assertTrue(refreshedWto.get(a1) < refreshedWto.get(a3));
        assertFalse(cfg.isInLoop(a1));
    }

    @Test
    public void testNonZeroEntryRootWhenEntryDeletedAndReAdded() {
        Address entry = addr(0x2000);
        Address mid = addr(0x2010);
        Address exit = addr(0x2020);

        putInst(entry, RefType.FALL_THROUGH, mid);
        putInst(mid, RefType.FALL_THROUGH, exit);
        putInst(exit, RefType.TERMINATOR, null);

        Function fn = mockFunction("reRootFn", entry, exit);
        CFG cfg = CFG.getCFG(fn);

        // Remove entry (node ID 0) and re-add it so entry now has a non-zero node ID.
        assertTrue(cfg.removeNode(entry));
        cfg.addEdge(entry, mid);

        Map<Address, Integer> wto = cfg.getWTOMap();
        assertEquals(3, wto.size());
        assertTrue(wto.get(entry) < wto.get(mid));
        assertTrue(wto.get(mid) < wto.get(exit));
    }

    @Test
    public void testGetFlowTargetsSkipsNullFallthroughDeduplicatesComputedJumpsAndExcludesTailCalls() {
        Address a0 = addr(0x3000);
        Address a1 = addr(0x3010);
        Address a2 = addr(0x3020);
        Address a3 = addr(0x3030);
        Address externalTailTarget = addr(0x9000);

        // Conditional jump with null fallthrough must never insert a null edge.
        putInst(a0, RefType.CONDITIONAL_JUMP, null, a1);
        // Computed jump with duplicate targets must deduplicate deterministically.
        putInst(a1, RefType.COMPUTED_JUMP, null, a3, a2, a3);
        // Tail-call unconditional jump outside f.getBody() must not be followed into CFG.
        putInst(a2, RefType.UNCONDITIONAL_JUMP, null, externalTailTarget);
        putInst(a3, RefType.TERMINATOR, null);
        putInst(externalTailTarget, RefType.TERMINATOR, null);

        Function fn = mockFunction("flowFn", a0, a3);
        CFG cfg = CFG.getCFG(fn);

        assertFalse(cfg.containsNode(null));
        assertEquals(List.of(a1), cfg.getSuccs(a0));
        assertEquals(List.of(a3, a2), cfg.getSuccs(a1));
        assertEquals(List.of(), cfg.getSuccs(a2));
        assertFalse("Tail call outside f.getBody() must not enter CFG", cfg.containsNode(externalTailTarget));
    }

    @Test
    public void testEmptyCfgWorklistSafeAndRespectsCfgGeneration() {
        Function emptyFn = mockFunction("emptyFn", null, null);
        CFG emptyCfg = CFG.getCFG(emptyFn);
        assertEquals(0, emptyCfg.getSum());

        Worklist emptyWorklist = new Worklist(emptyCfg);
        assertTrue(emptyWorklist.isEmpty());
        assertNull(emptyWorklist.pop());

        // Tie-breaking fallback on addresses absent from wtoMap must not throw NPE.
        Address b = addr(0x4020);
        Address a = addr(0x4010);
        emptyWorklist.push(b);
        emptyWorklist.push(a);
        assertEquals(a, emptyWorklist.pop());
        assertEquals(b, emptyWorklist.pop());

        // Dynamic CFG mutation invalidates Worklist order via CFG generation.
        Address e0 = addr(0x5000);
        Address e1 = addr(0x5010);
        Address e2 = addr(0x5020);
        putInst(e0, RefType.FALL_THROUGH, e1);
        putInst(e1, RefType.TERMINATOR, null);
        Function dynFn = mockFunction("dynFn", e0, e2);
        CFG dynCfg = CFG.getCFG(dynFn);
        Worklist dynWorklist = new Worklist(dynCfg);
        dynWorklist.push(e1);
        dynWorklist.push(e0);
        dynCfg.addEdge(e1, e2);
        dynWorklist.push(e2);
        assertEquals(e0, dynWorklist.pop());
        assertEquals(e1, dynWorklist.pop());
        assertEquals(e2, dynWorklist.pop());
    }

    @Test
    public void testCallGraphResetPoolAndFactories() {
        Function entry = mockFunction("entry", addr(0x6000), addr(0x6010));
        Function c2 = mockFunction("calleeB", addr(0x6200), addr(0x6210));
        Function c1 = mockFunction("calleeA", addr(0x6100), addr(0x6110));

        // Reverse order in HashSet/LinkedHashSet to verify deterministic sorting by entry address.
        Set<Function> callees = new LinkedHashSet<>();
        callees.add(c2);
        callees.add(c1);
        when(entry.getCalledFunctions(TaskMonitor.DUMMY)).thenReturn(callees);
        when(c1.getCalledFunctions(TaskMonitor.DUMMY)).thenReturn(Set.of());
        when(c2.getCalledFunctions(TaskMonitor.DUMMY)).thenReturn(Set.of());

        CallGraph cg1 = CallGraph.fromGhidraReferences(entry);
        assertSame(cg1, CallGraph.getCallGraph(entry));
        assertEquals(List.of(c1, c2), cg1.getSuccs(entry));

        CallGraph.resetPool();
        CallGraph cg2 = CallGraph.getCallGraph(entry);
        assertNotSame(cg1, cg2);

        CallGraph nativeCg = CallGraph.fromNativeTransitions(entry, Map.of(entry, List.of(c2, c1)));
        assertTrue(nativeCg.hasPath(entry, c1));
        assertTrue(nativeCg.hasPath(entry, c2));
        assertEquals(List.of(c1, c2), nativeCg.getSuccs(entry));
    }
}
