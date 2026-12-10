package com.bai.solver;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import com.bai.Utils;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.ContextTransitionTable;
import com.bai.env.Interval;
import com.bai.env.KSet;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.region.External;
import com.bai.env.region.Global;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.Unique;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.PcodeSupportInventory.OpcodeClassification;
import com.bai.util.ARMProgramTestBase;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.InstructionStub;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.task.TaskMonitorAdapter;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class PcodeVisitorTest extends ARMProgramTestBase {

    Function mockFunction = Mockito.mock(Function.class);
    PcodeVisitor visitor;

    @Before
    public void setUpVisitor() {
        Context context = Mockito.mock(Context.class);
        when(context.getFunction()).thenReturn(mockFunction);
        visitor = new PcodeVisitor(context);
    }

    @Test
    public void testVisitCOPY() {
        // (register, 0x8, 4) COPY (const, 0x2000, 4)
        Address instructionAddress = Utils.getDefaultAddress(0x1000);

        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);
        Varnode[] in = {new Varnode(Utils.getConstantAddress(0x2000), GlobalState.arch.getDefaultPointerSize())};
        Varnode out = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.COPY, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();
        visitor.visit_COPY(pcode, inOutEnv, tmpEnv);
        KSet expect = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0x2000));
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 8, 4)));

        // (register, 0x0, 4) COPY (register, 0x8, 4)
        in[0] = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        out = new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.COPY, in, out);
        visitor.visit_COPY(pcode, inOutEnv, tmpEnv);
        expect = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0x2000));
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0, 4)));

        // (unique, 0x4, 4) COPY (register, 0x5c, 4)
        in[0] = new Varnode(Utils.getRegisterAddress(GlobalState.arch.getPcIndex()),
                GlobalState.arch.getDefaultPointerSize());
        out = new Varnode(Utils.getUniqueAddress(0x4), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.COPY, in, out);
        visitor.visit_COPY(pcode, inOutEnv, tmpEnv);
        expect = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0x1008));
        Assert.assertEquals(expect, tmpEnv.get(ALoc.getALoc(Unique.getInstance(), 4, 4)));

    }

    @Test
    public void testVisitLOAD() {
        int txId = program.startTransaction("init memory");
        MemoryBlock mem = programBuilder.createMemory(".data", "0x2000", 0x1000);
        mem.setRead(true);
        try {
            mem.putBytes(Utils.getDefaultAddress(0x2000), Utils.fromHexString("44332211"));
        } catch (MemoryAccessException e) {
            System.out.println(e);
        }
        program.endTransaction(txId, true);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        Address instructionAddress = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        // (register, 0x8, 4) LOAD (const, 0x0, 4) , (const, 0x2000, 4)
        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(0x2000), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.LOAD, in, out);

        visitor.visit_LOAD(pcode, inOutEnv, tmpEnv);
        KSet expect = new KSet(32).insert(new AbsVal(Global.getInstance(), 0x11223344L));
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(out)));

        // (register, 0x8, 4) LOAD (const, 0x0, 4) , (const, 0x2000, 4)
        out = new Varnode(Utils.getUniqueAddress(0x10), GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.LOAD, in, out);
        visitor.visit_LOAD(pcode, inOutEnv, tmpEnv);
        expect = new KSet(32).insert(new AbsVal(Global.getInstance(), 0x11223344L));
        Assert.assertEquals(expect, tmpEnv.get(ALoc.getALoc(out)));

        // LOAD TOP
        // (register, 0x24, 4) LOAD (const, 0x0, 4) , (register, 0x20, 4)
        in[1] = new Varnode(Utils.getRegisterAddress(GlobalState.currentProgram.getRegister("r0").getOffset()),
                GlobalState.arch.getDefaultPointerSize());
        out = new Varnode(Utils.getRegisterAddress(GlobalState.currentProgram.getRegister("r1").getOffset()),
                GlobalState.arch.getDefaultPointerSize());
        pcode = new PcodeOp(seq, PcodeOp.LOAD, in, out);
        ALoc r0ALoc = ALoc.getALoc(in[1]);
        inOutEnv.set(r0ALoc, KSet.getTop(), true);
        visitor.visit_LOAD(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(r0ALoc).isTop());
        ALoc r1ALoc = ALoc.getALoc(out);
        Assert.assertTrue(inOutEnv.get(r1ALoc).isTop());
    }

    @Test
    public void testVisitSTORE() {
        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        Address instructionAddress = Utils.getDefaultAddress(0x1000);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getConstantAddress(0), GlobalState.arch.getDefaultPointerSize()), // addressSpaceId
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()), // reg 0
                new Varnode(Utils.getConstantAddress(0x11223344L), GlobalState.arch.getDefaultPointerSize()), // value
        };
        KSet ptrKSet = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0x3000))
                .insert(new AbsVal(Unique.getInstance(), 0x10));
        // Singleton STORE tests strong update + strict §6.2 AbsEnv.get (Unique absent -> UNINITIALIZED, Global unmapped -> TOP)
        KSet singletonGlobalPtr = new KSet(32).insert(new AbsVal(Global.getInstance(), 0x3000));
        KSet singletonUniquePtr = new KSet(32).insert(new AbsVal(Unique.getInstance(), 0x10));

        // 1. Multi-target STORE performs weak update join against pre-existing values
        inOutEnv.set(ALoc.getALoc(Global.getInstance(), 0x3000, 4), new KSet(32).insert(new AbsVal(0x55667788L)), true);
        tmpEnv.set(ALoc.getALoc(Unique.getInstance(), 0x10, 4), new KSet(32).insert(new AbsVal(0x55667788L)), true);
        inOutEnv.set(ALoc.getALoc(in[1]), ptrKSet, true);

        PcodeOp pcode = new PcodeOp(seq, PcodeOp.STORE, in, null);
        //  ---  STORE (const, 0x0, 4) , (register, 0x0, 4) , (const, 0x11223344, 4)
        visitor.visit_STORE(pcode, inOutEnv, tmpEnv);
        KSet expect = new KSet(32).insert(new AbsVal(0x55667788L)).insert(new AbsVal(0x11223344L));

        Assert.assertEquals(expect, tmpEnv.get(ALoc.getALoc(Unique.getInstance(), 0x10, 4)));
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(Global.getInstance(), 0x3000, 4)));

        // 2. Smaller size singleton STORE: strict §6.2 AbsEnv.get (Unique absent -> UNINITIALIZED, Global unmapped -> TOP)
        in[2] = new Varnode(Utils.getConstantAddress(0xAABBL), 2); // value
        inOutEnv = new AbsEnv();
        tmpEnv = new AbsEnv();
        inOutEnv.set(ALoc.getALoc(in[1]), singletonUniquePtr, true);
        pcode = new PcodeOp(seq, PcodeOp.STORE, in, null);
        visitor.visit_STORE(pcode, inOutEnv, tmpEnv);
        expect = new KSet(16).insert(new AbsVal(0xAABBL));
        KSet partialUnique = tmpEnv.get(ALoc.getALoc(Unique.getInstance(), 0x10, 4));
        Assert.assertTrue(partialUnique.isTop());
        Assert.assertTrue(partialUnique.mayBeUninitialized());
        Assert.assertEquals(expect, tmpEnv.get(ALoc.getALoc(Unique.getInstance(), 0x10, 2)));

        inOutEnv.set(ALoc.getALoc(in[1]), singletonGlobalPtr, true);
        visitor.visit_STORE(pcode, inOutEnv, tmpEnv);
        KSet partialGlobal = inOutEnv.get(ALoc.getALoc(Global.getInstance(), 0x3000, 4));
        Assert.assertTrue(partialGlobal.isTop());
        Assert.assertFalse(partialGlobal.mayBeUninitialized());
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(Global.getInstance(), 0x3000, 2)));

        // STORE TOP: conservatively clobbers writable memory without crashing
        in[1] = new Varnode(Utils.getRegisterAddress(GlobalState.currentProgram.getRegister("r0").getOffset()),
                GlobalState.arch.getDefaultPointerSize());
        in[2] = new Varnode(Utils.getRegisterAddress(GlobalState.currentProgram.getRegister("r1").getOffset()),
                GlobalState.arch.getDefaultPointerSize());
        inOutEnv.set(ALoc.getALoc(in[1]), KSet.getTop(), true);
        inOutEnv.set(ALoc.getALoc(in[2]), KSet.getTop(), true);
        pcode = new PcodeOp(seq, PcodeOp.STORE, in, null);
        visitor.visit_STORE(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Global.getInstance(), 0x3000, 4)).isTop());

    }

    @Test
    public void testVisitBRANCH() {
        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        when(mockFunction.getEntryPoint()).thenReturn(Utils.getDefaultAddress(0x1000));
        // absolute address
        Address instructionAddress = Utils.getDefaultAddress(0x1020);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);
        Varnode[] in = {
                new Varnode(Utils.getDefaultAddress(0x2000), GlobalState.arch.getDefaultPointerSize())
        };
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.BRANCH, in, null);
        visitor.visit_BRANCH(pcode, inOutEnv, tmpEnv);
        Assert.assertEquals(0x2000L, CFG.getCFG(mockFunction).getSuccs(instructionAddress).get(0).getOffset());
        Address dstAddress = Utils.getDefaultAddress(0x2000);
        Assert.assertEquals(0x1020L, CFG.getCFG(mockFunction).getPreds(dstAddress).get(0).getOffset());
    }

    @Test
    public void testVisitCBRANCH() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        // absolute address
        Varnode[] in = {
                new Varnode(Utils.getDefaultAddress(0x1020), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getConstantAddress(1), 1) // TRUE
        };
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.CBRANCH, in, null);

        class CurrentInstruction extends InstructionStub {

            @Override
            public PcodeOp[] getPcode(boolean includeOverrides) {
                PcodeOp[] res = {pcode};
                return res;
            }
        }

        class FallThoughInstruction extends InstructionStub {

            @Override
            public Address getAddress() {
                return Utils.getDefaultAddress(0x1014);
            }
        }

        FlatProgramAPI mockFlatProgramAPI = Mockito.mock(FlatProgramAPI.class);
        GlobalState.flatAPI = mockFlatProgramAPI;
        when(mockFlatProgramAPI.getInstructionAt(any(Address.class))).thenReturn(new CurrentInstruction());
        when(mockFlatProgramAPI.getInstructionAfter(any(Address.class))).thenReturn(new FallThoughInstruction());
        when(mockFlatProgramAPI.getAddressFactory()).thenReturn(program.getAddressFactory());

        AbsEnv inOutEnv = new AbsEnv();

        visitor.visit_CBRANCH(pcode, inOutEnv, null);
        Assert.assertEquals(0x1014L, CFG.getCFG(mockFunction).getSuccs(instructionAddress).get(0).getOffset());
        Assert.assertEquals(0x1020L, CFG.getCFG(mockFunction).getSuccs(instructionAddress).get(1).getOffset());

    }

    @Test
    public void testVisitBRANCHIND() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize())
        };
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.BRANCHIND, in, null);
        class CurrentInstruction extends InstructionStub {

            @Override
            public PcodeOp[] getPcode(boolean includeOverrides) {
                PcodeOp[] res = {pcode};
                return res;
            }
        }

        FlatProgramAPI mockFlatProgramAPI = Mockito.mock(FlatProgramAPI.class);
        GlobalState.flatAPI = mockFlatProgramAPI;
        when(mockFlatProgramAPI.getInstructionAt(any(Address.class))).thenReturn(new CurrentInstruction());
        // redirect GState.flatAPI.getMemoryBlock(addr) to GState.currentProgram.getMemory().getBlock(addr)
        long[] targets = {0x1000L, 0x1030L, 0x0FF0L};
        for (long targetAddrVal : targets) {
            Address tmp = Utils.getDefaultAddress(targetAddrVal);
            when(mockFlatProgramAPI.toAddr(targetAddrVal)).thenReturn(tmp);
            when(mockFlatProgramAPI.getMemoryBlock(tmp)).thenReturn(
                    GlobalState.currentProgram.getMemory().getBlock(tmp));
        }

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        // Appendix A: BRANCHIND uses absolute Global targets, not currentAddress + offsetVal
        KSet offsetKSet = new KSet(32)
                .insert(new AbsVal(Global.getInstance(), 0x1030L))
                .insert(new AbsVal(Global.getInstance(), 0x1000L))
                .insert(new AbsVal(Global.getInstance(), 0x0FF0L)) // outside .text -> skipped
                .insert(new AbsVal(Local.getLocal(mockFunction), 0x100)); // non-Global -> skipped

        ALoc r0ALoc = ALoc.getALoc(Reg.getInstance(), 0, program.getDefaultPointerSize());
        inOutEnv.set(r0ALoc, offsetKSet, true);
        visitor.visit_BRANCHIND(pcode, inOutEnv, tmpEnv);
        List<Address> succs = CFG.getCFG(mockFunction).getSuccs(instructionAddress);
        Assert.assertTrue(succs.contains(Utils.getDefaultAddress(0x1000)));
        Assert.assertTrue(succs.contains(Utils.getDefaultAddress(0x1030)));
        Assert.assertFalse(succs.contains(Utils.getDefaultAddress(0x0FF0)));
    }

    @Test
    public void testVisitINT_EQUAL() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_EQUAL, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0x11223344));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k1, true);

        visitor.visit_INT_EQUAL(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isTrue());
    }

    @Test
    public void testVisitINT_NOTEQUAL() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_NOTEQUAL, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0x11223344));
        KSet k2 = new KSet(32).insert(new AbsVal(0xAABBCCDD));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k2, true);

        visitor.visit_INT_NOTEQUAL(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isTrue());
    }

    @Test
    public void testVisitINT_LESS() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_LESS, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0));
        KSet k2 = new KSet(32).insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k2, true);

        visitor.visit_INT_LESS(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isTrue());
    }

    @Test
    public void testVisitINT_SLESS() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SLESS, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        KSet k2 = new KSet(32).insert(new AbsVal(0));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k2, true);

        visitor.visit_INT_SLESS(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isTrue());
    }

    @Test
    public void testVisitINT_LESSEQUAL() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_LESSEQUAL, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0));
        KSet k2 = new KSet(32).insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k2, true);

        // less
        visitor.visit_INT_LESSEQUAL(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isTrue());

        // equal
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k1, true);
        visitor.visit_INT_LESSEQUAL(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isTrue());
    }

    @Test
    public void testVisitINT_SLESSEQUAL() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_LESSEQUAL, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0xFFFFFFFFFFFFFFFFL));
        KSet k2 = new KSet(32).insert(new AbsVal(0));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k2, true);

        // less
        visitor.visit_INT_SLESSEQUAL(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isTrue());

        // equal
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k1, true);
        visitor.visit_INT_SLESSEQUAL(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isTrue());
    }

    @Test
    public void testVisitINT_ZEXT() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getUniqueAddress(0), 4),
        };
        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 8);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_ZEXT, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0xAAAABBBBL));
        tmpEnv.set(ALoc.getALoc(Unique.getInstance(), 0, 4), k1, true);

        visitor.visit_INT_ZEXT(pcode, inOutEnv, tmpEnv);
        KSet expect = new KSet(64).insert(new AbsVal(0xAAAABBBBL));
        Assert.assertEquals(expect, tmpEnv.get(ALoc.getALoc(Unique.getInstance(), 0x10, 8)));
    }

    @Test
    public void testVisitINT_SEXT() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getUniqueAddress(0), 2),
        };
        Varnode out = new Varnode(Utils.getUniqueAddress(0x10), 8);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SEXT, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(16).insert(new AbsVal(0xFFFEL));
        tmpEnv.set(ALoc.getALoc(Unique.getInstance(), 0, 2), k1, true);

        visitor.visit_INT_SEXT(pcode, inOutEnv, tmpEnv);
        KSet expect = new KSet(64).insert(new AbsVal(0xFFFFFFFFFFFFFFFEL));
        Assert.assertEquals(expect, tmpEnv.get(ALoc.getALoc(Unique.getInstance(), 0x10, 8)));
    }

    @Test
    public void testVisitINT_ADD() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_ADD, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0x1111L));
        KSet k2 = new KSet(32).insert(new AbsVal(0x2222L));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k2, true);

        KSet expect = new KSet(32).insert(new AbsVal(0x3333L));
        // add
        visitor.visit_INT_ADD(pcode, inOutEnv, tmpEnv);
        Assert.assertEquals(expect,
                inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, GlobalState.arch.getDefaultPointerSize())));
    }

    @Test
    public void testVisitINT_SUB() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_SUB, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0x2222L));
        KSet k2 = new KSet(32).insert(new AbsVal(0x1111L));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k2, true);

        KSet expect = new KSet(32).insert(new AbsVal(0x1111L));
        // sub
        visitor.visit_INT_SUB(pcode, inOutEnv, tmpEnv);
        Assert.assertEquals(expect,
                inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, GlobalState.arch.getDefaultPointerSize())));
    }

    @Test
    public void testVisitINT_LEFT() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize())
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.INT_LEFT, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0x2222L));
        KSet k2 = new KSet(32).insert(new AbsVal(16)).insert(new AbsVal(32));
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, GlobalState.arch.getDefaultPointerSize()), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, GlobalState.arch.getDefaultPointerSize()), k2, true);

        KSet expect = new KSet(32).insert(new AbsVal(0x22220000L)).insert(new AbsVal(0));
        // left
        visitor.visit_INT_LEFT(pcode, inOutEnv, tmpEnv);
        Assert.assertEquals(expect,
                inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, GlobalState.arch.getDefaultPointerSize())));
    }

    @Test
    public void testVisitBOOL_NEGATE() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), 1),
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), 1);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.BOOL_NEGATE, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(8).insert(new AbsVal(1));

        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, 1), k1, true);

        // bool negate
        visitor.visit_BOOL_NEGATE(pcode, inOutEnv, tmpEnv);
        Assert.assertTrue(inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 1)).isFalse());
    }

    @Test
    public void testVisitPIECE() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize()),
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), 8);
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.PIECE, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0x11223344L));
        KSet k2 = new KSet(32).insert(new AbsVal(0x55667788L));

        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, 4), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, 4), k2, true);

        visitor.visit_PIECE(pcode, inOutEnv, tmpEnv);
        KSet expect = new KSet(64).insert(new AbsVal(0x1122334455667788L));
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 8)));
    }

    @Test
    public void testVisitSUBPIECE() {
        Address instructionAddress = Utils.getDefaultAddress(0x1010);
        SequenceNumber seq = new SequenceNumber(instructionAddress, 0);

        Varnode[] in = {
                new Varnode(Utils.getRegisterAddress(0), GlobalState.arch.getDefaultPointerSize()),
                new Varnode(Utils.getRegisterAddress(8), GlobalState.arch.getDefaultPointerSize()),
        };
        Varnode out = new Varnode(Utils.getRegisterAddress(0x10), GlobalState.arch.getDefaultPointerSize());
        PcodeOp pcode = new PcodeOp(seq, PcodeOp.SUBPIECE, in, out);

        AbsEnv inOutEnv = new AbsEnv();
        AbsEnv tmpEnv = new AbsEnv();

        KSet k1 = new KSet(32).insert(new AbsVal(0x11223344L));
        KSet k2 = new KSet(32).insert(new AbsVal(2));

        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, 4), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, 4), k2, true);

        visitor.visit_SUBPIECE(pcode, inOutEnv, tmpEnv);
        KSet expect = new KSet(32).insert(new AbsVal(0x1122L));
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 4)));

        inOutEnv = new AbsEnv();
        k1 = new KSet(64).insert(new AbsVal(0x1122334455667788L));
        k2 = new KSet(32).insert(new AbsVal(4)).insert(new AbsVal(6));

        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, 8), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, 4), k2, true);

        in[0] = new Varnode(Utils.getRegisterAddress(0), 8);
        in[1] = new Varnode(Utils.getRegisterAddress(8), 4);
        out = new Varnode(Utils.getRegisterAddress(0x10), 8);
        pcode = new PcodeOp(seq, PcodeOp.SUBPIECE, in, out);
        visitor.visit_SUBPIECE(pcode, inOutEnv, tmpEnv);
        expect = new KSet(64)
                .insert(new AbsVal(0x11223344L))
                .insert(new AbsVal(0x1122L));
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 8)));

        inOutEnv = new AbsEnv();
        k1 = new KSet(64).insert(new AbsVal(0x1122334455667788L));
        k2 = new KSet(32).insert(new AbsVal(4)).insert(new AbsVal(6));

        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 0, 8), k1, true);
        inOutEnv.set(ALoc.getALoc(Reg.getInstance(), 8, 4), k2, true);

        in[0] = new Varnode(Utils.getRegisterAddress(0), 8);
        in[1] = new Varnode(Utils.getRegisterAddress(8), 4);
        out = new Varnode(Utils.getRegisterAddress(0x10), 8);
        pcode = new PcodeOp(seq, PcodeOp.SUBPIECE, in, out);
        visitor.visit_SUBPIECE(pcode, inOutEnv, tmpEnv);
        expect = new KSet(64)
                .insert(new AbsVal(0x11223344L))
                .insert(new AbsVal(0x1122L));
        Assert.assertEquals(expect, inOutEnv.get(ALoc.getALoc(Reg.getInstance(), 0x10, 8)));
    }

    @Test
    public void testContextInitPreservesCallerStateAndGetValueBeforeOrNull() {
        Address fnEntry = Utils.getDefaultAddress(0x1000);
        Function fn = Mockito.mock(Function.class);
        when(fn.getEntryPoint()).thenReturn(fnEntry);
        when(fn.getName()).thenReturn("callee_fn");
        com.bai.Utils.mockCfgForContext();
        try {
            Context ctx = Context.getEntryContext(fn);
            Assert.assertNull(ctx.getValueBeforeOrNull(fnEntry));

            AbsEnv caller = new AbsEnv();
            ALoc r0 = ALoc.getALoc(Reg.getInstance(), 0, 4);
            KSet argVal = new KSet(32).insert(new AbsVal(0x42L));
            caller.set(r0, argVal, true);

            Assert.assertTrue(ctx.initContext(caller, false));
            AbsEnv entryEnv = ctx.getValueBeforeOrNull(fnEntry);
            Assert.assertNotNull(entryEnv);
            Assert.assertEquals(argVal, entryEnv.get(r0));
            ctx.clearWorklist();
        } finally {
            com.bai.Utils.closeMockedCfg();
        }
    }

    @Test
    public void testResolvedCallSiteIndexAndFrozenNativeFacts() {
        Address mainAddr = Utils.getDefaultAddress(0x1000);
        Address helperAddr = Utils.getDefaultAddress(0x1200);
        Address callAddr = Utils.getDefaultAddress(0x1010);

        Function mainFn = Mockito.mock(Function.class);
        when(mainFn.getEntryPoint()).thenReturn(mainAddr);
        when(mainFn.getName()).thenReturn("main");

        Function helperFn = Mockito.mock(Function.class);
        when(helperFn.getEntryPoint()).thenReturn(helperAddr);
        when(helperFn.getName()).thenReturn("helper");

        com.bai.Utils.mockCfgForContext();
        try {
            Context mainCtx = Context.getEntryContext(mainFn);
            Context helperCtx = Context.getContext(mainCtx, callAddr, helperFn);
            com.bai.env.ContextTransitionTable.getInstance().addEdge(helperCtx, mainCtx);

            ResolvedCallSiteIndex index = new ResolvedCallSiteIndex();
            com.bai.contract.Identities.NativeOpId callOpId =
                    FrozenPcodeView.nativeOpId(callAddr, 2);
            index.record(
                    mainCtx,
                    callOpId,
                    helperFn,
                    helperCtx,
                    null,
                    true,
                    false,
                    false);

            FrozenPcodeView view = new FrozenPcodeView(program);
            UnresolvedControlFlowLedger ledger = new UnresolvedControlFlowLedger();
            ReadOnlyRunContext readOnlyCtx = new ReadOnlyRunContext(
                    program,
                    GlobalState.flatAPI,
                    GlobalState.arch,
                    null,
                    view,
                    null,
                    50,
                    3,
                    false,
                    true);
            CallGraph cg = CallGraph.fromNativeTransitions(
                    mainFn, java.util.Map.of(mainFn, java.util.List.of(helperFn)));

            FrozenNativeFacts facts = FrozenNativeFacts.freeze(
                    null, view, cg, mainFn, mainCtx, index, ledger, readOnlyCtx);

            Assert.assertTrue(facts.resolvedCallSiteIndex().isFrozen());
            Assert.assertTrue(facts.unresolvedControlFlowLedger().isFrozen());
            Assert.assertEquals(1, facts.resolvedCallSiteIndex().size());
            var targets = facts.resolvedCallSiteIndex().targets(
                    ResolvedCallSiteIndex.toContextId(mainCtx), callOpId);
            Assert.assertEquals(1, targets.size());
            var target = targets.iterator().next();
            Assert.assertEquals(helperFn, target.callee());
            Assert.assertTrue(target.indirect());
            Assert.assertFalse(target.tailCall());
            Assert.assertEquals(helperCtx, facts.context(ResolvedCallSiteIndex.toContextId(helperCtx)));
            Assert.assertEquals(java.util.Set.of(mainCtx), facts.callersOf(helperCtx));
            Assert.assertEquals(1, facts.contextsForFunction(helperFn).size());
        } finally {
            com.bai.Utils.closeMockedCfg();
        }
    }

    @Test
    public void testPurePcodeTransferFeaturesAndReplay() {
        Address instrAddr = Utils.getDefaultAddress(0x1000);
        Function fn = Mockito.mock(Function.class);
        when(fn.getEntryPoint()).thenReturn(instrAddr);
        when(fn.getName()).thenReturn("test_fn");

        com.bai.Utils.mockCfgForContext();
        try {
            Context ctx = Context.getEntryContext(fn);
            FrozenPcodeView view = new FrozenPcodeView(program);
            ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                    program,
                    GlobalState.flatAPI,
                    GlobalState.arch,
                    null,
                    view,
                    null,
                    50,
                    3,
                    false,
                    true);

            java.util.List<FinalizedOpFact> facts = new java.util.ArrayList<>();
            PurePcodeTransfer transfer = PurePcodeTransfer.forReplay(
                    ctx, runCtx, view, ResolvedCallSiteIndex.empty(), facts::add);

            // 1. Partial sub-register write/read (byte 0 & byte 1 of reg 0)
            AbsEnv env = new AbsEnv();
            AbsEnv tmp = new AbsEnv();
            SequenceNumber seq = new SequenceNumber(instrAddr, 0);
            PcodeOp writeWord = new PcodeOp(seq, PcodeOp.COPY,
                    new Varnode[]{new Varnode(Utils.getConstantAddress(0x11223344L), 4)},
                    new Varnode(Utils.getRegisterAddress(0), 4));
            transfer.executeSingleOp(writeWord, 0, FrozenPcodeView.nativeOpId(instrAddr, 0), env, tmp);
            PcodeOp writeLowByte = new PcodeOp(new SequenceNumber(instrAddr, 1), PcodeOp.COPY,
                    new Varnode[]{new Varnode(Utils.getConstantAddress(0xAAL), 1)},
                    new Varnode(Utils.getRegisterAddress(0), 1));
            transfer.executeSingleOp(writeLowByte, 1, FrozenPcodeView.nativeOpId(instrAddr, 1), env, tmp);
            Assert.assertEquals(
                    new KSet(8).insert(new AbsVal(0xAAL)),
                    env.get(ALoc.getALoc(Reg.getInstance(), 0, 1)));
            Assert.assertEquals(
                    new KSet(8).insert(new AbsVal(0x33L)),
                    env.get(ALoc.getALoc(Reg.getInstance(), 1, 1)));
            Assert.assertEquals(
                    new KSet(32).insert(new AbsVal(0x112233AAL)),
                    env.get(ALoc.getALoc(Reg.getInstance(), 0, 4)));

            // 2. Unsupported opcode widens output to TOP instead of silent no-op
            Varnode floatOut = new Varnode(Utils.getRegisterAddress(4), 4);
            PcodeOp floatAdd = new PcodeOp(new SequenceNumber(instrAddr, 2), PcodeOp.FLOAT_ADD,
                    new Varnode[]{
                            new Varnode(Utils.getRegisterAddress(0), 4),
                            new Varnode(Utils.getRegisterAddress(0), 4)
                    },
                    floatOut);
            env.set(ALoc.getALoc(floatOut), new KSet(32).insert(new AbsVal(7L)), true);
            transfer.executeSingleOp(floatAdd, 2, FrozenPcodeView.nativeOpId(instrAddr, 2), env, tmp);
            Assert.assertTrue(env.get(ALoc.getALoc(floatOut)).isTop());
            Assert.assertFalse(facts.isEmpty());
        } finally {
            com.bai.Utils.closeMockedCfg();
        }
    }

    @Test
    public void testFlagGuardMapPruningAndZeroReloadAlias() {
        Address instrAddr = Utils.getDefaultAddress(0x1010);
        Function fn = Mockito.mock(Function.class);
        when(fn.getEntryPoint()).thenReturn(Utils.getDefaultAddress(0x1000));
        when(fn.getName()).thenReturn("guard_fn");

        com.bai.Utils.mockCfgForContext();
        try {
            Context ctx = Context.getEntryContext(fn);
            FrozenPcodeView view = new FrozenPcodeView(program);
            ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                    program, GlobalState.flatAPI, GlobalState.arch, null, view, null, 50, 3, false, true);
            PurePcodeTransfer transfer = PurePcodeTransfer.forReplay(
                    ctx, runCtx, view, ResolvedCallSiteIndex.empty(), OpFactObserver.NOOP);

            AbsEnv env = new AbsEnv();
            AbsEnv tmp = new AbsEnv();

            // Simulate stack reload: sp - 8 -> localSlot holds {0, 0x2000}
            Local local = Local.getLocal(fn);
            ALoc slotLoc = ALoc.getALoc(local, -8, 4);
            KSet maybePtr = new KSet(32)
                    .insert(new AbsVal(Global.getInstance(), 0L))
                    .insert(new AbsVal(Global.getInstance(), 0x2000L));
            env.set(slotLoc, maybePtr, true);

            Varnode ptrSlotReg = new Varnode(Utils.getUniqueAddress(0x20), 4);
            Varnode r0Vn = new Varnode(Utils.getRegisterAddress(0), 4);
            Varnode zeroConst = new Varnode(Utils.getConstantAddress(0), 4);
            Varnode zfVn = new Varnode(Utils.getRegisterAddress(0x40), 1);

            // LOAD r0, [localSlot] -> records copy alias between r0 and localSlot
            tmp.set(ALoc.getALoc(ptrSlotReg), new KSet(32).insert(new AbsVal(local, -8L)), true);
            PcodeOp loadOp = new PcodeOp(new SequenceNumber(instrAddr, 0), PcodeOp.LOAD,
                    new Varnode[]{new Varnode(Utils.getConstantAddress(0), 4), ptrSlotReg}, r0Vn);
            transfer.executeSingleOp(loadOp, 0, FrozenPcodeView.nativeOpId(instrAddr, 0), env, tmp);

            // INT_EQUAL zf, r0, 0 -> records zeroWhenTrue=true guard over both r0 and localSlot
            PcodeOp eqZero = new PcodeOp(new SequenceNumber(instrAddr, 1), PcodeOp.INT_EQUAL,
                    new Varnode[]{r0Vn, zeroConst}, zfVn);
            transfer.executeSingleOp(eqZero, 1, FrozenPcodeView.nativeOpId(instrAddr, 1), env, tmp);

            ALoc zfLoc = ALoc.getALoc(zfVn);
            var guard = env.getFlagGuardMap().getGuard(zfLoc);
            Assert.assertNotNull(guard);
            Assert.assertTrue(guard.zeroWhenTrue());
            Assert.assertTrue(guard.testedALocs().contains(slotLoc));
            Assert.assertTrue(guard.testedALocs().contains(ALoc.getALoc(r0Vn)));

            AbsEnv taken = PcodeVisitor.pruneWithGuardEntry(env, guard, true);
            AbsEnv fall = PcodeVisitor.pruneWithGuardEntry(env, guard, false);
            Assert.assertNotNull(taken);
            Assert.assertNotNull(fall);
            Assert.assertEquals(new KSet(32).insert(new AbsVal(Global.getInstance(), 0L)), taken.get(slotLoc));
            Assert.assertEquals(new KSet(32).insert(new AbsVal(Global.getInstance(), 0x2000L)), fall.get(slotLoc));
        } finally {
            com.bai.Utils.closeMockedCfg();
        }
    }

    @Test
    public void testRepLoopBoundedWideningAndSingleReplayEmission() {
        Address repAddr = Utils.getDefaultAddress(0x1010);
        Function fn = Mockito.mock(Function.class);
        when(fn.getEntryPoint()).thenReturn(Utils.getDefaultAddress(0x1000));
        when(fn.getName()).thenReturn("rep_fn");

        com.bai.Utils.mockCfgForContext();
        try {
            Context ctx = Context.getEntryContext(fn);
            Varnode r0 = new Varnode(Utils.getRegisterAddress(0), 4);
            Varnode one = new Varnode(Utils.getConstantAddress(1), 4);
            Varnode zero = new Varnode(Utils.getConstantAddress(0), 4);
            Varnode cond = new Varnode(Utils.getUniqueAddress(0x10), 1);
            Varnode backRel = new Varnode(Utils.getConstantAddress(-2L), 4);

            PcodeOp op0 = new PcodeOp(new SequenceNumber(repAddr, 0), PcodeOp.INT_SUB,
                    new Varnode[]{r0, one}, r0);
            PcodeOp op1 = new PcodeOp(new SequenceNumber(repAddr, 1), PcodeOp.INT_NOTEQUAL,
                    new Varnode[]{r0, zero}, cond);
            PcodeOp op2 = new PcodeOp(new SequenceNumber(repAddr, 2), PcodeOp.CBRANCH,
                    new Varnode[]{backRel, cond}, null);

            InstructionStub repInst = new InstructionStub() {
                @Override
                public Address getAddress() {
                    return repAddr;
                }

                @Override
                public PcodeOp[] getPcode(boolean includeOverrides) {
                    return new PcodeOp[]{op0, op1, op2};
                }
            };
            FrozenPcodeView view = new FrozenPcodeView(addr -> repAddr.equals(addr) ? repInst : null);
            FrozenInstructionOps frozenOps = view.get(repAddr);
            Assert.assertNotNull(frozenOps);
            ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                    program, GlobalState.flatAPI, GlobalState.arch, null, view, null, 50, 3, false, true);

            List<NativeInstrId> widenedCallbacks = new ArrayList<>();
            PurePcodeTransfer conv = PurePcodeTransfer.forConvergence(ctx, runCtx, view,
                    new PurePcodeTransfer.ControlFlowHandler() {
                        @Override
                        public void onBranch(PcodeOp p, AbsEnv env, AbsEnv t) {}

                        @Override
                        public void onCBranch(PcodeOp p, AbsEnv env, AbsEnv t, boolean last,
                                com.bai.env.FlagGuardMap.GuardEntry g) {}

                        @Override
                        public void onBranchInd(PcodeOp p, AbsEnv env, AbsEnv t) {}

                        @Override
                        public void onCall(PcodeOp p, AbsEnv env, AbsEnv t, int idx, NativeOpId id) {}

                        @Override
                        public void onCallInd(PcodeOp p, AbsEnv env, AbsEnv t, int idx, NativeOpId id) {}

                        @Override
                        public void onReturn(PcodeOp p, AbsEnv env, AbsEnv t) {}

                        @Override
                        public boolean shouldAbortInstruction() {
                            return false;
                        }

                        @Override
                        public boolean isCallInstruction() {
                            return false;
                        }

                        @Override
                        public void onUnsupportedOp(PcodeOp p, NativeOpId id, OpcodeClassification c) {}

                        @Override
                        public void onRepLoopWidened(Address addr, NativeInstrId id) {
                            widenedCallbacks.add(id);
                        }
                    });

            AbsEnv startEnv = new AbsEnv();
            startEnv.set(ALoc.getALoc(r0), new KSet(32).insert(new AbsVal(1000L)), true);
            var convRes = conv.executeInstruction(frozenOps, startEnv);
            Assert.assertTrue(convRes.repWidened());
            Assert.assertFalse(widenedCallbacks.isEmpty());
            Assert.assertTrue(convRes.outEnv().get(ALoc.getALoc(r0)).isTop());

            List<FinalizedOpFact> replayFacts = new ArrayList<>();
            PurePcodeTransfer replay = PurePcodeTransfer.forReplay(
                    ctx, runCtx, view, ResolvedCallSiteIndex.empty(), replayFacts::add);
            var replayRes = replay.executeInstruction(frozenOps, startEnv);
            Assert.assertTrue(replayRes.repWidened());
            Assert.assertEquals(3, replayFacts.size());
            Set<NativeOpId> uniqueIds = new LinkedHashSet<>();
            for (FinalizedOpFact fact : replayFacts) {
                uniqueIds.add(fact.opId());
                Assert.assertTrue(fact.repWidened());
            }
            Assert.assertEquals(3, uniqueIds.size());
        } finally {
            com.bai.Utils.closeMockedCfg();
        }
    }

    @Test
    public void testRepSelfLoopStoreWidenLocalPreservesDisjointGlobal() {
        Address repAddr = Utils.getDefaultAddress(0x1020);
        Address nextAddr = Utils.getDefaultAddress(0x1022);
        Function fn = Mockito.mock(Function.class);
        when(fn.getEntryPoint()).thenReturn(Utils.getDefaultAddress(0x1000));
        when(fn.getName()).thenReturn("rep_stos_fn");
        com.bai.Utils.mockCfgForContext();
        try {
            Context ctx = Context.getEntryContext(fn);
            Local fnLocal = Local.getLocal(fn);
            fnLocal.setFrameExtent(0x40L);
            Varnode cnt = new Varnode(Utils.getRegisterAddress(8), 4);
            Varnode ptr = new Varnode(Utils.getRegisterAddress(0), 4);
            Varnode val = new Varnode(Utils.getRegisterAddress(4), 4);
            Varnode cond = new Varnode(Utils.getUniqueAddress(0x10), 1);
            Varnode zero = new Varnode(Utils.getConstantAddress(0), 4);
            Varnode one = new Varnode(Utils.getConstantAddress(1), 4);
            Varnode four = new Varnode(Utils.getConstantAddress(4), 4);
            Varnode space = new Varnode(Utils.getConstantAddress(0), 4);

            PcodeOp op0 = new PcodeOp(new SequenceNumber(repAddr, 0), PcodeOp.INT_EQUAL,
                    new Varnode[]{cnt, zero}, cond);
            PcodeOp op1 = new PcodeOp(new SequenceNumber(repAddr, 1), PcodeOp.CBRANCH,
                    new Varnode[]{new Varnode(nextAddr, 4), cond}, null);
            PcodeOp op2 = new PcodeOp(new SequenceNumber(repAddr, 2), PcodeOp.INT_SUB,
                    new Varnode[]{cnt, one}, cnt);
            PcodeOp op3 = new PcodeOp(new SequenceNumber(repAddr, 3), PcodeOp.STORE,
                    new Varnode[]{space, ptr, val}, null);
            PcodeOp op4 = new PcodeOp(new SequenceNumber(repAddr, 4), PcodeOp.INT_ADD,
                    new Varnode[]{ptr, four}, ptr);
            PcodeOp op5 = new PcodeOp(new SequenceNumber(repAddr, 5), PcodeOp.BRANCH,
                    new Varnode[]{new Varnode(repAddr, 4)}, null);

            InstructionStub repInst = new InstructionStub() {
                @Override
                public Address getAddress() {
                    return repAddr;
                }

                @Override
                public PcodeOp[] getPcode(boolean includeOverrides) {
                    return new PcodeOp[]{op0, op1, op2, op3, op4, op5};
                }
            };
            FrozenPcodeView view = new FrozenPcodeView(addr -> repAddr.equals(addr) ? repInst : null);
            FrozenInstructionOps frozenOps = view.get(repAddr);
            ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                    program, GlobalState.flatAPI, GlobalState.arch, null, view, null, 50, 3, false, true);

            List<NativeInstrId> widened = new ArrayList<>();
            PurePcodeTransfer conv = PurePcodeTransfer.forConvergence(ctx, runCtx, view,
                    new PurePcodeTransfer.ControlFlowHandler() {
                        @Override
                        public void onBranch(PcodeOp p, AbsEnv env, AbsEnv t) {}

                        @Override
                        public void onCBranch(PcodeOp p, AbsEnv env, AbsEnv t, boolean last,
                                com.bai.env.FlagGuardMap.GuardEntry g) {}

                        @Override
                        public void onBranchInd(PcodeOp p, AbsEnv env, AbsEnv t) {}

                        @Override
                        public void onCall(PcodeOp p, AbsEnv env, AbsEnv t, int idx, NativeOpId id) {}

                        @Override
                        public void onCallInd(PcodeOp p, AbsEnv env, AbsEnv t, int idx, NativeOpId id) {}

                        @Override
                        public void onReturn(PcodeOp p, AbsEnv env, AbsEnv t) {}

                        @Override
                        public boolean shouldAbortInstruction() {
                            return false;
                        }

                        @Override
                        public boolean isCallInstruction() {
                            return false;
                        }

                        @Override
                        public void onUnsupportedOp(PcodeOp p, NativeOpId id, OpcodeClassification c) {}

                        @Override
                        public void onRepLoopWidened(Address addr, NativeInstrId id) {
                            widened.add(id);
                        }
                    });

            AbsEnv startEnv = new AbsEnv();
            startEnv.set(ALoc.getALoc(cnt), new KSet(32).insert(new AbsVal(16L)), true);
            startEnv.set(ALoc.getALoc(ptr), new KSet(32).insert(new AbsVal(fnLocal, -0x40L)), true);
            startEnv.set(ALoc.getALoc(val), new KSet(32).insert(new AbsVal(0L)), true);
            ALoc globalSlot = ALoc.getALoc(Global.getInstance(), 0x2000L, 4);
            KSet globalVal = new KSet(32).insert(new AbsVal(0x1234L));
            startEnv.set(globalSlot, globalVal, true);

            var convRes = conv.executeInstruction(frozenOps, startEnv);
            Assert.assertTrue(convRes.repWidened());
            Assert.assertFalse(widened.isEmpty());
            Assert.assertEquals(globalVal, convRes.outEnv().get(globalSlot));
            Assert.assertTrue(convRes.outEnv().get(ALoc.getALoc(fnLocal, -0x20L, 4)).isTop());

            List<FinalizedOpFact> replayFacts = new ArrayList<>();
            PurePcodeTransfer replay = PurePcodeTransfer.forReplay(
                    ctx, runCtx, view, ResolvedCallSiteIndex.empty(), replayFacts::add);
            var replayRes = replay.executeInstruction(frozenOps, startEnv);
            Assert.assertTrue(replayRes.repWidened());
            Assert.assertEquals(globalVal, replayRes.outEnv().get(globalSlot));
            Assert.assertEquals(6, replayFacts.size());
        } finally {
            com.bai.Utils.closeMockedCfg();
        }
    }

    @Test
    public void testExternalPeIatLoadAndWidening() {
        Address instrAddr = Utils.getDefaultAddress(0x1010);
        Address iatAddr = Utils.getDefaultAddress(0x2000);
        Program mockProg = Mockito.mock(Program.class);
        ReferenceManager mockRefMgr = Mockito.mock(ReferenceManager.class);
        ExternalReference mockExtRef = Mockito.mock(ExternalReference.class);
        ExternalLocation mockExtLoc = Mockito.mock(ExternalLocation.class);
        Function extMalloc = Mockito.mock(Function.class);

        when(extMalloc.getName()).thenReturn("malloc");
        when(extMalloc.isExternal()).thenReturn(true);
        when(mockExtLoc.getFunction()).thenReturn(extMalloc);
        when(mockExtLoc.getLabel()).thenReturn("malloc");
        when(mockExtRef.isExternalReference()).thenReturn(true);
        when(mockExtRef.getExternalLocation()).thenReturn(mockExtLoc);
        when(mockProg.getAddressFactory()).thenReturn(program.getAddressFactory());
        when(mockProg.getReferenceManager()).thenReturn(mockRefMgr);
        when(mockRefMgr.getReferencesFrom(iatAddr))
                .thenReturn(new ghidra.program.model.symbol.Reference[]{mockExtRef});
        when(mockProg.getListing()).thenReturn(program.getListing());
        when(mockProg.getSymbolTable()).thenReturn(program.getSymbolTable());

        Function fn = Mockito.mock(Function.class);
        when(fn.getEntryPoint()).thenReturn(Utils.getDefaultAddress(0x1000));
        when(fn.getName()).thenReturn("iat_caller");

        com.bai.Utils.mockCfgForContext();
        try {
            Context ctx = Context.getEntryContext(fn);
            FrozenPcodeView view = new FrozenPcodeView(program);
            ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                    mockProg, GlobalState.flatAPI, GlobalState.arch, null, view, null, 50, 3, false, true);
            PurePcodeTransfer transfer = PurePcodeTransfer.forReplay(
                    ctx, runCtx, view, ResolvedCallSiteIndex.empty(), OpFactObserver.NOOP);

            AbsEnv env = new AbsEnv();
            AbsEnv tmp = new AbsEnv();
            Varnode iatPtrVn = new Varnode(Utils.getUniqueAddress(0x30), 4);
            Varnode fnRegVn = new Varnode(Utils.getRegisterAddress(0), 4);
            env.set(ALoc.getALoc(fnRegVn), new KSet(32).insert(new AbsVal(Global.getInstance(), 0x1L)), true);
            tmp.set(ALoc.getALoc(iatPtrVn), new KSet(32).insert(new AbsVal(Global.getInstance(), 0x2000L)), true);

            PcodeOp loadIat = new PcodeOp(new SequenceNumber(instrAddr, 0), PcodeOp.LOAD,
                    new Varnode[]{new Varnode(Utils.getConstantAddress(0), 4), iatPtrVn}, fnRegVn);
            transfer.executeSingleOp(loadIat, 0, FrozenPcodeView.nativeOpId(instrAddr, 0), env, tmp);
            KSet loaded = env.get(ALoc.getALoc(fnRegVn));
            Assert.assertTrue(loaded.isNormal());
            AbsVal targetVal = loaded.iterator().next();
            Assert.assertTrue(targetVal.getRegion() instanceof External);
            Assert.assertEquals("malloc", ((External) targetVal.getRegion()).getSymbolName());

            // Non-identity arithmetic on External widens to TOP
            PcodeOp addExt = new PcodeOp(new SequenceNumber(instrAddr, 1), PcodeOp.INT_ADD,
                    new Varnode[]{fnRegVn, new Varnode(Utils.getConstantAddress(4L), 4)}, fnRegVn);
            transfer.executeSingleOp(addExt, 1, FrozenPcodeView.nativeOpId(instrAddr, 1), env, tmp);
            Assert.assertTrue(env.get(ALoc.getALoc(fnRegVn)).isTop());

            // Direct RAM-operand COPY from IAT slot (x86-64 RIP-relative MOV RAX, [__imp_*])
            Varnode ramIatVn = new Varnode(iatAddr, 4);
            Varnode r1RegVn = new Varnode(Utils.getRegisterAddress(4), 4);
            PcodeOp copyIat = new PcodeOp(new SequenceNumber(instrAddr, 2), PcodeOp.COPY,
                    new Varnode[]{ramIatVn}, r1RegVn);
            transfer.executeSingleOp(copyIat, 2, FrozenPcodeView.nativeOpId(instrAddr, 2), env, tmp);
            KSet copied = env.get(ALoc.getALoc(r1RegVn));
            Assert.assertTrue(copied.isNormal());
            Assert.assertTrue(copied.iterator().next().getRegion() instanceof External);
            Assert.assertEquals("malloc", ((External) copied.iterator().next().getRegion()).getSymbolName());

            // Stack-probe model detection for static PE helper ___chkstk_ms
            FunctionModelManager.initAll();
            Function chkstkFn = Mockito.mock(Function.class);
            when(chkstkFn.getName()).thenReturn("___chkstk_ms");
            when(chkstkFn.getEntryPoint()).thenReturn(Utils.getDefaultAddress(0x3000));
            Assert.assertTrue(PurePcodeTransfer.isStackProbeModel(chkstkFn));
            Assert.assertFalse(PurePcodeTransfer.isStackProbeModel(fn));
        } finally {
            com.bai.Utils.closeMockedCfg();
        }
    }

    @Test
    public void testAppendixAPcodeVisitorFixes() {
        // 1. Signed BigInteger Interval filtering & unreachable empty KSet returns null
        AbsVal minusOne = new AbsVal(Global.getInstance(), 0xFFFFFFFFL);
        Interval signedNegRange = Interval.of(BigInteger.valueOf(-5), BigInteger.valueOf(-1));
        Assert.assertFalse(PcodeVisitor.isAbsValExceedBound(minusOne, signedNegRange, 32));
        Interval positiveRange = Interval.of(BigInteger.ZERO, BigInteger.TEN);
        Assert.assertTrue(PcodeVisitor.isAbsValExceedBound(minusOne, positiveRange, 32));

        AbsEnv filterIn = new AbsEnv();
        ALoc r0 = ALoc.getALoc(Reg.getInstance(), 0, 4);
        filterIn.set(r0, new KSet(32).insert(minusOne), true);
        Assert.assertNull(PcodeVisitor.filterAbsEnv(filterIn, Map.of(r0, positiveRange)));
        Assert.assertNotNull(PcodeVisitor.filterAbsEnv(filterIn, Map.of(r0, signedNegRange)));

        // 2. getConstraintBasicBlock stops on CALLIND & missing instruction
        Address a0 = Utils.getDefaultAddress(0x1000);
        Address a1 = Utils.getDefaultAddress(0x1004);
        Address a2 = Utils.getDefaultAddress(0x1008);
        CFG cfg = CFG.getCFG(mockFunction);
        cfg.addEdge(a0, a1);
        cfg.addEdge(a1, a2);

        FlatProgramAPI mockFlat = Mockito.mock(FlatProgramAPI.class);
        GlobalState.flatAPI = mockFlat;
        when(mockFlat.getFunctionContaining(a2)).thenReturn(mockFunction);
        Varnode reg0Vn = new Varnode(Utils.getRegisterAddress(0), 4);
        InstructionStub callIndInst = new InstructionStub() {
            @Override
            public PcodeOp[] getPcode(boolean includeOverrides) {
                return new PcodeOp[]{
                        new PcodeOp(new SequenceNumber(a1, 0), PcodeOp.CALLIND,
                                new Varnode[]{reg0Vn}, null)
                };
            }
        };
        Program mockProg = Mockito.mock(Program.class);
        ghidra.program.model.listing.Listing mockListing = Mockito.mock(ghidra.program.model.listing.Listing.class);
        Program prevProg = GlobalState.currentProgram;
        GlobalState.currentProgram = mockProg;
        try {
            when(mockProg.getListing()).thenReturn(mockListing);
            when(mockListing.getInstructionAt(a1)).thenReturn(callIndInst);
            AddressRange range = PcodeVisitor.getConstraintBasicBlock(a2);
            Assert.assertNotNull(range);
            Assert.assertEquals(a2, range.getMinAddress());
            Assert.assertEquals(a2, range.getMaxAddress());
        } finally {
            GlobalState.currentProgram = prevProg;
        }

        // 3. visit_CALL with null callee does not throw NPE & clobbers safely
        Address callSite = Utils.getDefaultAddress(0x1010);
        PcodeOp nullCall = new PcodeOp(new SequenceNumber(callSite, 0), PcodeOp.CALL,
                new Varnode[]{new Varnode(Utils.getDefaultAddress(0x1990), 4)}, null);
        when(mockFlat.getFunctionAt(Utils.getDefaultAddress(0x1990))).thenReturn(null);
        AbsEnv callEnv = new AbsEnv();
        ALoc r1 = ALoc.getALoc(Reg.getInstance(), 4, 4);
        callEnv.set(r1, new KSet(32).insert(new AbsVal(99L)), true);
        visitor.visit_CALL(nullCall, callEnv, new AbsEnv());

        // 4. visit_CALLIND on TOP conservatively clobbers instead of returning early
        PcodeOp topCallInd = new PcodeOp(new SequenceNumber(callSite, 0), PcodeOp.CALLIND,
                new Varnode[]{new Varnode(Utils.getRegisterAddress(0), 4)}, null);
        AbsEnv indEnv = new AbsEnv();
        Local callerLocal = Local.getLocal(mockFunction);
        ALoc localSlot = ALoc.getALoc(callerLocal, -4, 4);
        indEnv.set(localSlot, new KSet(32).insert(new AbsVal(123L)), true);
        indEnv.set(r0, KSet.getTop(), true);
        visitor.visit_CALLIND(topCallInd, indEnv, new AbsEnv());
        Assert.assertTrue(indEnv.get(localSlot).isTop());

        // 5. visit_RETURN strips callee Local, sets exitEnv without VALUE_BOT, and wakes caller via ContextTransitionTable
        Function callerFn = Mockito.mock(Function.class);
        when(callerFn.getEntryPoint()).thenReturn(Utils.getDefaultAddress(0x0900));
        when(callerFn.getName()).thenReturn("caller_fn");
        Context callerCtx = Context.getEntryContext(callerFn);
        Address calleeCallSite = Utils.getDefaultAddress(0x0910);
        Context calleeCtx = Context.getContext(callerCtx, calleeCallSite, mockFunction);
        ContextTransitionTable.getInstance().addEdge(calleeCtx, callerCtx);
        PcodeVisitor calleeVisitor = new PcodeVisitor(calleeCtx);

        Address retAddr = Utils.getDefaultAddress(0x1020);
        PcodeOp retOp = new PcodeOp(new SequenceNumber(retAddr, 0), PcodeOp.RETURN,
                new Varnode[]{new Varnode(Utils.getConstantAddress(0), 4)}, null);
        AbsEnv retInEnv = new AbsEnv();
        retInEnv.set(localSlot, new KSet(32).insert(new AbsVal(77L)), true);
        retInEnv.set(r0, new KSet(32).insert(new AbsVal(55L)), true);
        calleeVisitor.visit_RETURN(retOp, retInEnv, new AbsEnv());
        AbsEnv exitEnv = calleeCtx.getExitEnv();
        Assert.assertNotNull(exitEnv);
        Assert.assertTrue(exitEnv.getEnvMap().find(localSlot).isEmpty());
        Assert.assertEquals(new KSet(32).insert(new AbsVal(55L)), exitEnv.get(r0));
        Assert.assertTrue(Context.isWait(callerCtx));
        callerCtx.clearWorklist();
    }

    @Test
    public void testInterSolverBudgetAndTaskMonitorCancellation() {
        Address a0 = Utils.getDefaultAddress(0x1000);
        Address a1 = Utils.getDefaultAddress(0x1004);
        Function entryFn = Mockito.mock(Function.class);
        when(entryFn.getEntryPoint()).thenReturn(a0);
        when(entryFn.getName()).thenReturn("budget_fn");
        when(entryFn.getProgram()).thenReturn(program);

        CFG cfg = CFG.getCFG(entryFn);
        cfg.addEdge(a0, a1);

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);

        // 1. Worklist budget exhaustion triggers CONVERGENCE_BUDGET_EXCEEDED cleanly
        AnalysisConfig tinyBudgetCfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x1000"),
                EntryMode.C_MAIN,
                List.of(),
                List.of(),
                new AnalysisSettings(50, 3, 1024, 1, false),
                null);
        RunSession budgetSession = RunSession.create(manifest, tinyBudgetCfg, false, new TaskMonitorAdapter());
        InterSolver budgetSolver = new InterSolver(entryFn, false, budgetSession);
        budgetSolver.run();
        Assert.assertTrue(budgetSolver.isBudgetExceeded());
        Assert.assertTrue(budgetSession.getDiagnosticCollector().getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.CONVERGENCE_BUDGET_EXCEEDED));
        Context.resetPool();
        CFG.resetPool();

        // 2. Cooperative TaskMonitor cancellation halts InterSolver cleanly
        TaskMonitorAdapter cancelledMonitor = new TaskMonitorAdapter();
        cancelledMonitor.setCancelEnabled(true);
        cancelledMonitor.cancel();
        AnalysisConfig normalCfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new EntryPoint("ram", "0x1000"),
                EntryMode.C_MAIN,
                List.of(),
                List.of(),
                new AnalysisSettings(50, 3, 1024, 1000, false),
                null);
        RunSession cancelSession = RunSession.create(manifest, normalCfg, false, cancelledMonitor);
        InterSolver cancelSolver = new InterSolver(entryFn, false, cancelSession);
        cancelSolver.run();
        Assert.assertTrue(cancelSolver.isCancelled());
        Assert.assertTrue(cancelSession.getDiagnosticCollector().getDiagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.EXECUTION_ABORTED));
    }

}
