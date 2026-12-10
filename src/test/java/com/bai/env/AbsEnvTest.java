package com.bai.env;

import static org.mockito.Mockito.when;

import com.bai.Utils;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.env.AccessExtent.ExtentClassification;
import com.bai.env.AccessExtent.LocalAccessKind;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.region.External;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.Unique;
import com.bai.util.Config;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;
import java.util.List;
import java.util.Set;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class AbsEnvTest {

    @Before
    public void setUp() {
        GlobalState.runSession = null;
        GlobalState.config = new Config();
        Utils.mockArchitecture(true);
        Local.resetPool();
        Heap.resetPool();
        External.resetPool();
        TaintMap.reset();
    }

    @After
    public void tearDown() {
        GlobalState.runSession = null;
    }

    @Test
    public void testExactlySetAndExplicitRemove() {
        //     AAAAAAAA <- old ALoc
        //     BBBBBBBB <- this ALoc

        // fully overwrite, strong update
        AbsEnv absEnv = new AbsEnv();
        KSet bot = new KSet(32);
        ALoc a1 = ALoc.getALoc(Unique.getInstance(), 0, 4);
        KSet k1 = new KSet(32).insert(new AbsVal(0xAAAAAAAAL));
        absEnv.set(a1, k1, true);

        ALoc a2 = ALoc.getALoc(Unique.getInstance(), 0, 4);
        KSet k2 = new KSet(32).insert(new AbsVal(0xBBBBBBBBL));
        absEnv.set(a2, k2, true);

        Assert.assertEquals(k2, absEnv.getEnvMap().getValueOr(a2, bot));

        // explicit structural removal
        absEnv.remove(a1);
        Assert.assertEquals(0, absEnv.getEnvMap().size());
        Assert.assertTrue(absEnv.get(a1).isUninitialized());

        // fully overwrite, weak update
        absEnv.set(a1, k1, true);
        absEnv.set(a2, k2, false);
        KSet expect = new KSet(32)
                .insert(new AbsVal(0xAAAAAAAAL))
                .insert(new AbsVal(0xBBBBBBBBL));
        Assert.assertEquals(expect, absEnv.getEnvMap().getValueOr(a2, bot));
    }

    @Test
    public void testForbiddenValueBotStorage() {
        AbsEnv absEnv = new AbsEnv();
        ALoc regLoc = ALoc.getALoc(Reg.getInstance(), 0, 4);
        boolean threw = false;
        try {
            absEnv.set(regLoc, KSet.getBot(32), true);
        } catch (IllegalArgumentException expected) {
            threw = true;
        }
        Assert.assertTrue("AbsEnv.set must reject VALUE_BOT", threw);

        // Even when overlapping an existing entry, VALUE_BOT must never map to deletion
        absEnv.set(regLoc, new KSet(32).insert(new AbsVal(1L)), true);
        boolean threwOverlap = false;
        try {
            absEnv.set(regLoc, new KSet(32), true);
        } catch (IllegalArgumentException expected) {
            threwOverlap = true;
        }
        Assert.assertTrue(threwOverlap);
        Assert.assertEquals(1, absEnv.getEnvMap().size());
    }

    @Test
    public void testLeftPartialSetAndRemove() {
        //  ----AAAAAAAA <- old ALoc
        //  BBBBBBBB---- <- this ALoc

        AbsEnv absEnv = new AbsEnv();
        KSet bot = new KSet(32);
        ALoc a1 = ALoc.getALoc(Unique.getInstance(), 2, 4);
        KSet k1 = new KSet(32).insert(new AbsVal(0xAAAAAAAAL));
        ALoc a2 = ALoc.getALoc(Unique.getInstance(), 0, 4);
        KSet k2 = new KSet(32).insert(new AbsVal(0xBBBBBBBBL));

        // strong update: [0, 4) is replaced cleanly while [4, 6) preserves 0xAAAA
        absEnv.set(a1, k1, true);
        absEnv.set(a2, k2, true);
        ALoc a0t2 = ALoc.getALoc(Unique.getInstance(), 0, 2);
        KSet expect = new KSet(16).insert(new AbsVal(0xBBBBL));
        Assert.assertEquals(expect, absEnv.get(a0t2));

        ALoc a2t4 = ALoc.getALoc(Unique.getInstance(), 2, 2);
        expect = new KSet(16).insert(new AbsVal(0xBBBBL));
        Assert.assertEquals(expect, absEnv.get(a2t4));

        ALoc a4t6 = ALoc.getALoc(Unique.getInstance(), 4, 2);
        expect = new KSet(16).insert(new AbsVal(0xAAAAL));
        Assert.assertEquals(expect, absEnv.get(a4t6));
        Assert.assertEquals(2, absEnv.getEnvMap().size());

        // explicit remove trims partial overlap
        absEnv = new AbsEnv();
        absEnv.set(a1, k1, true);
        absEnv.remove(a2);
        Assert.assertTrue(absEnv.getEnvMap().findEntry(a0t2).isEmpty());
        Assert.assertTrue(absEnv.getEnvMap().findEntry(a2t4).isEmpty());
        expect = new KSet(16).insert(new AbsVal(0xAAAA));
        Assert.assertEquals(expect, absEnv.getEnvMap().getValueOr(a4t6, bot));

        // weak update over initialized [0,2) and [2,6)
        absEnv = new AbsEnv();
        absEnv.set(ALoc.getALoc(Unique.getInstance(), 0, 2), new KSet(16).insert(new AbsVal(0xBBBBL)), true);
        absEnv.set(a1, k1, true);
        absEnv.set(a2, k2, false);
        Assert.assertEquals(new KSet(16).insert(new AbsVal(0xBBBBL)), absEnv.get(a0t2));

        expect = new KSet(16)
                .insert(new AbsVal(0xBBBBL))
                .insert(new AbsVal(0xAAAAL));
        Assert.assertEquals(expect, absEnv.get(a2t4));
        Assert.assertEquals(new KSet(16).insert(new AbsVal(0xAAAAL)), absEnv.get(a4t6));
    }

    @Test
    public void testRightPartialSet() {
        //  AAAAAAAA---- <- old ALoc
        //  ----BBBBBBBB <- this ALoc

        AbsEnv absEnv = new AbsEnv();
        KSet bot = new KSet(32);
        ALoc a1 = ALoc.getALoc(Unique.getInstance(), 0, 4);
        KSet k1 = new KSet(32).insert(new AbsVal(0xAAAAAAAAL));
        ALoc a2 = ALoc.getALoc(Unique.getInstance(), 2, 4);
        KSet k2 = new KSet(32).insert(new AbsVal(0xBBBBBBBBL));

        // strong update: [0, 2) preserves 0xAAAA while [2, 6) is written cleanly
        absEnv.set(a1, k1, true);
        absEnv.set(a2, k2, true);
        ALoc a0t2 = ALoc.getALoc(Unique.getInstance(), 0, 2);
        KSet expect = new KSet(16).insert(new AbsVal(0xAAAAL));
        Assert.assertEquals(expect, absEnv.get(a0t2));

        ALoc a2t4 = ALoc.getALoc(Unique.getInstance(), 2, 2);
        expect = new KSet(16).insert(new AbsVal(0xBBBBL));
        Assert.assertEquals(expect, absEnv.get(a2t4));

        ALoc a4t6 = ALoc.getALoc(Unique.getInstance(), 4, 2);
        expect = new KSet(16).insert(new AbsVal(0xBBBBL));
        Assert.assertEquals(expect, absEnv.get(a4t6));
        Assert.assertEquals(2, absEnv.getEnvMap().size());

        // weak update over initialized region
        absEnv = new AbsEnv();
        absEnv.set(a1, k1, true);
        absEnv.set(ALoc.getALoc(Unique.getInstance(), 4, 2), new KSet(16).insert(new AbsVal(0xBBBBL)), true);
        absEnv.set(a2, k2, false);
        Assert.assertEquals(new KSet(16).insert(new AbsVal(0xAAAAL)), absEnv.get(a0t2));

        expect = new KSet(16)
                .insert(new AbsVal(0xBBBBL))
                .insert(new AbsVal(0xAAAAL));
        Assert.assertEquals(expect, absEnv.get(a2t4));
        Assert.assertEquals(new KSet(16).insert(new AbsVal(0xBBBBL)), absEnv.get(a4t6));
    }

    @Test
    public void testFullyOverLapSet() {
        //  ----AAAA---- <- old ALoc
        //  BBBBBBBBBBBB <- this ALoc

        AbsEnv absEnv = new AbsEnv();
        KSet bot = new KSet(32);
        ALoc a1 = ALoc.getALoc(Unique.getInstance(), 2, 4);
        KSet k1 = new KSet(32).insert(new AbsVal(0xAAAAAAAAL));
        ALoc a2 = ALoc.getALoc(Unique.getInstance(), 0, 8);
        KSet k2 = new KSet(64).insert(new AbsVal(0xBBBBBBBBBBBBBBBBL));

        // strong update: [0, 8) overwrites [2, 6) completely in one coalesced entry
        absEnv.set(a1, k1, true);
        absEnv.set(a2, k2, true);

        ALoc a0t2 = ALoc.getALoc(Unique.getInstance(), 0, 2);
        KSet expect = new KSet(16).insert(new AbsVal(0xBBBBL));
        Assert.assertEquals(expect, absEnv.get(a0t2));

        ALoc a2t6 = ALoc.getALoc(Unique.getInstance(), 2, 4);
        expect = new KSet(32).insert(new AbsVal(0xBBBBBBBBL));
        Assert.assertEquals(expect, absEnv.get(a2t6));

        ALoc a6t8 = ALoc.getALoc(Unique.getInstance(), 6, 2);
        expect = new KSet(16).insert(new AbsVal(0xBBBBL));
        Assert.assertEquals(expect, absEnv.get(a6t8));
        Assert.assertEquals(1, absEnv.getEnvMap().size());

        // weak update over initialized flanks
        absEnv = new AbsEnv();
        absEnv.set(a0t2, new KSet(16).insert(new AbsVal(0xBBBBL)), true);
        absEnv.set(a1, k1, true);
        absEnv.set(a6t8, new KSet(16).insert(new AbsVal(0xBBBBL)), true);
        absEnv.set(a2, k2, false);
        Assert.assertEquals(new KSet(16).insert(new AbsVal(0xBBBBL)), absEnv.get(a0t2));
        expect = new KSet(32)
                .insert(new AbsVal(0xBBBBBBBBL))
                .insert(new AbsVal(0xAAAAAAAAL));
        Assert.assertEquals(expect, absEnv.get(a2t6));
        Assert.assertEquals(new KSet(16).insert(new AbsVal(0xBBBBL)), absEnv.get(a6t8));
    }

    @Test
    public void testSubsetOverLapSet() {
        //  AAAAAAAAAAAA <- old ALoc
        //  ----BBBB---- <- this ALoc

        AbsEnv absEnv = new AbsEnv();
        KSet bot = new KSet(32);
        ALoc a1 = ALoc.getALoc(Unique.getInstance(), 0, 8);
        KSet k1 = new KSet(64).insert(new AbsVal(0xBBBBBBBBBBBBBBBBL));
        ALoc a2 = ALoc.getALoc(Unique.getInstance(), 2, 4);
        KSet k2 = new KSet(32).insert(new AbsVal(0xAAAAAAAAL));

        // strong update
        absEnv.set(a1, k1, true);
        absEnv.set(a2, k2, true);

        ALoc a0t2 = ALoc.getALoc(Unique.getInstance(), 0, 2);
        KSet expect = new KSet(16).insert(new AbsVal(0xBBBBL));
        Assert.assertEquals(expect, absEnv.getEnvMap().getValueOr(a0t2, bot));

        ALoc a2t6 = ALoc.getALoc(Unique.getInstance(), 2, 4);
        expect = new KSet(32).insert(new AbsVal(0xAAAAAAAAL));
        Assert.assertEquals(expect, absEnv.getEnvMap().getValueOr(a2t6, bot));

        ALoc a6t8 = ALoc.getALoc(Unique.getInstance(), 6, 2);
        expect = new KSet(16).insert(new AbsVal(0xBBBBL));
        Assert.assertEquals(expect, absEnv.getEnvMap().getValueOr(a6t8, bot));

        // weak update
        absEnv = new AbsEnv();
        absEnv.set(a1, k1, true);
        absEnv.set(a2, k2, false);
        Assert.assertEquals(new KSet(16).insert(new AbsVal(0xBBBBL)), absEnv.get(a0t2));

        expect = new KSet(32)
                .insert(new AbsVal(0xBBBBBBBBL))
                .insert(new AbsVal(0xAAAAAAAAL));
        Assert.assertEquals(expect, absEnv.get(a2t6));
        Assert.assertEquals(new KSet(16).insert(new AbsVal(0xBBBBL)), absEnv.get(a6t8));
    }

    @Test
    public void testOverlapMultipleSet() {
        // AAAABBCC
        // DDDDDDDD

        final KSet bot = new KSet(32);
        ALoc a0t2 = ALoc.getALoc(Unique.getInstance(), 0, 2);
        KSet k1 = new KSet(16).insert(new AbsVal(0xAAAAL));
        ALoc a2t3 = ALoc.getALoc(Unique.getInstance(), 2, 1);
        KSet k2 = new KSet(8).insert(new AbsVal(0xBBL));
        ALoc a3t4 = ALoc.getALoc(Unique.getInstance(), 3, 1);
        KSet k3 = new KSet(8).insert(new AbsVal(0xCCL));

        AbsEnv absEnv = new AbsEnv();
        absEnv.set(a0t2, k1, true);
        absEnv.set(a2t3, k2, true);
        absEnv.set(a3t4, k3, true);

        ALoc a4 = ALoc.getALoc(Unique.getInstance(), 0, 4);
        KSet k4 = new KSet(32).insert(new AbsVal(0xDDDDDDDDL));

        // strong update
        absEnv.set(a4, k4, true);
        Assert.assertEquals(k4, absEnv.get(a4));

        // weak update
        absEnv = new AbsEnv();
        absEnv.set(a0t2, k1, true);
        absEnv.set(a2t3, k2, true);
        absEnv.set(a3t4, k3, true);

        absEnv.set(a4, k4, false);

        KSet expect = new KSet(16)
                .insert(new AbsVal(0xDDDDL))
                .insert(new AbsVal(0xAAAAL));
        Assert.assertEquals(expect, absEnv.getEnvMap().getValueOr(a0t2, bot));

        expect = new KSet(8)
                .insert(new AbsVal(0xDDL))
                .insert(new AbsVal(0xBBL));
        Assert.assertEquals(expect, absEnv.getEnvMap().getValueOr(a2t3, bot));

        expect = new KSet(8)
                .insert(new AbsVal(0xDDL))
                .insert(new AbsVal(0xCCL));
        Assert.assertEquals(expect, absEnv.getEnvMap().getValueOr(a3t4, bot));
    }

    @Test
    public void testExactlyGet() {
        AbsEnv absEnv = new AbsEnv();
        ALoc a1 = ALoc.getALoc(Unique.getInstance(), 0, 4);
        KSet k1 = new KSet(32).insert(new AbsVal(0xAAAAAAAAL));
        absEnv.set(a1, k1, true);
        Assert.assertEquals(k1, absEnv.get(a1));
    }

    @Test
    public void testPartialOverlapWithUninitializedWidensToTopMayUninit() {
        // Partially covered Unique span widens to TOP(mayUninit=true), never VALUE_BOT
        AbsEnv absEnv = new AbsEnv();
        ALoc a1 = ALoc.getALoc(Unique.getInstance(), 2, 4);
        KSet k1 = new KSet(32).insert(new AbsVal(0xAAAAAAAAL));
        absEnv.set(a1, k1, true);

        KSet leftPartial = absEnv.get(ALoc.getALoc(Unique.getInstance(), 0, 4));
        Assert.assertTrue(leftPartial.isTop());
        Assert.assertTrue(leftPartial.mayBeUninitialized());
        Assert.assertFalse(leftPartial.isBot());

        KSet rightPartial = absEnv.get(ALoc.getALoc(Unique.getInstance(), 4, 4));
        Assert.assertTrue(rightPartial.isTop());
        Assert.assertTrue(rightPartial.mayBeUninitialized());

        KSet fullSuperset = absEnv.get(ALoc.getALoc(Unique.getInstance(), 0, 8));
        Assert.assertTrue(fullSuperset.isTop());
        Assert.assertTrue(fullSuperset.mayBeUninitialized());
    }

    @Test
    public void testSubsetOverlapGetAndRegisterByteSlicingWithProvenance() {
        AbsEnv absEnv = new AbsEnv();
        ALoc rax = ALoc.getALoc(Reg.getInstance(), 0, 8);
        int originHigh = TaintMap.registerOrigin(
                TaintMap.OriginKind.INPUT_MODEL, null, null, "read");
        KSet raxVal = new KSet(64)
                .insert(new AbsVal(0x1122334455667788L))
                .withProvenance(ProvenanceSet.of(originHigh));
        absEnv.set(rax, raxVal, true);

        // AL = bytes [0,1), AH = bytes [1,2), EAX = bytes [0,4)
        Assert.assertEquals(
                new KSet(8).insert(new AbsVal(0x88L)).withProvenance(ProvenanceSet.of(originHigh)),
                absEnv.get(ALoc.getALoc(Reg.getInstance(), 0, 1)));
        Assert.assertEquals(
                new KSet(8).insert(new AbsVal(0x77L)).withProvenance(ProvenanceSet.of(originHigh)),
                absEnv.get(ALoc.getALoc(Reg.getInstance(), 1, 1)));
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(0x55667788L)).withProvenance(ProvenanceSet.of(originHigh)),
                absEnv.get(ALoc.getALoc(Reg.getInstance(), 0, 4)));

        // Partial write to AH (byte 1) with another provenance origin unions provenance on RAX read
        int originAh = TaintMap.registerOrigin(
                TaintMap.OriginKind.ENV_MODEL, null, null, "getenv");
        absEnv.set(
                ALoc.getALoc(Reg.getInstance(), 1, 1),
                new KSet(8).insert(new AbsVal(0x99L)).withProvenance(ProvenanceSet.of(originAh)),
                true);
        KSet readRax = absEnv.get(rax);
        Assert.assertEquals(0x1122334455669988L, readRax.iterator().next().getValue());
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT, readRax.getProvenance().contains(originHigh));
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT, readRax.getProvenance().contains(originAh));
    }

    @Test
    public void testOverlapMultipleGet() {
        AbsEnv absEnv = new AbsEnv();
        ALoc a0t2 = ALoc.getALoc(Unique.getInstance(), 0, 2);
        KSet k1 = new KSet(16).insert(new AbsVal(0xAAAAL));
        ALoc a2t3 = ALoc.getALoc(Unique.getInstance(), 2, 1);
        KSet k2 = new KSet(8).insert(new AbsVal(0xBBL));
        ALoc a3t4 = ALoc.getALoc(Unique.getInstance(), 3, 1);
        KSet k3 = new KSet(8).insert(new AbsVal(0xCCL));

        absEnv.set(a0t2, k1, true);
        absEnv.set(a2t3, k2, true);
        absEnv.set(a3t4, k3, true);

        ALoc a4 = ALoc.getALoc(Unique.getInstance(), 0, 4);
        KSet expect = new KSet(32).insert(new AbsVal(0xCCBBAAAAL));
        Assert.assertEquals(expect, absEnv.get(a4));

        Utils.mockArchitecture(false);
        absEnv = new AbsEnv();

        absEnv.set(a0t2, k1, true);
        absEnv.set(a2t3, k2, true);
        absEnv.set(a3t4, k3, true);

        expect = new KSet(32).insert(new AbsVal(0xAAAABBCCL));
        Assert.assertEquals(expect, absEnv.get(a4));
    }

    @Test
    public void testRestrictedKeyAbsenceUninitializedAndExplicitRegLocalGlobalStorage() {
        AbsEnv env = new AbsEnv();
        Function fn = Mockito.mock(Function.class);
        Local local = Local.getLocal(fn);
        Heap heap = Heap.getHeap(Mockito.mock(Address.class), Mockito.mock(Context.class));

        ALoc regLoc = ALoc.getALoc(Reg.getInstance(), 0, 4);
        ALoc callerLocal = ALoc.getALoc(local, 8L, 4);
        ALoc calleeLocal = ALoc.getALoc(local, -8L, 4);
        ALoc heapLoc = ALoc.getALoc(heap, 0L, 4);
        ALoc uniqueLoc = ALoc.getALoc(Unique.getInstance(), 0L, 4);
        ALoc globalLoc = ALoc.getALoc(Global.getInstance(), 0x5000L, 4);

        // Absent-key defaults
        Assert.assertTrue(env.get(regLoc).isTop());
        Assert.assertFalse(env.get(regLoc).mayBeUninitialized());
        Assert.assertTrue(env.get(callerLocal).isTop());
        Assert.assertFalse(env.get(callerLocal).mayBeUninitialized());
        Assert.assertTrue(env.get(calleeLocal).isUninitialized());
        Assert.assertTrue(env.get(heapLoc).isUninitialized());
        Assert.assertTrue(env.get(uniqueLoc).isUninitialized());
        Assert.assertTrue(env.get(globalLoc).isTop());

        // Explicit UNINITIALIZED storage: stored in envMap for Reg, Local >= 0, Global; absent for {Local < 0, Heap, Unique}
        KSet uninit32 = KSet.getUninitialized(32);
        env.set(regLoc, uninit32, true);
        env.set(callerLocal, uninit32, true);
        env.set(globalLoc, uninit32, true);
        env.set(calleeLocal, uninit32, true);
        env.set(heapLoc, uninit32, true);
        env.set(uniqueLoc, uninit32, true);

        Assert.assertFalse(env.getEnvMap().findEntry(regLoc).isEmpty());
        Assert.assertFalse(env.getEnvMap().findEntry(callerLocal).isEmpty());
        Assert.assertFalse(env.getEnvMap().findEntry(globalLoc).isEmpty());
        Assert.assertTrue(env.getEnvMap().findEntry(calleeLocal).isEmpty());
        Assert.assertTrue(env.getEnvMap().findEntry(heapLoc).isEmpty());
        Assert.assertTrue(env.getEnvMap().findEntry(uniqueLoc).isEmpty());

        Assert.assertTrue(env.get(regLoc).isUninitialized());
        Assert.assertTrue(env.get(callerLocal).isUninitialized());
        Assert.assertTrue(env.get(globalLoc).isUninitialized());
        Assert.assertTrue(env.get(calleeLocal).isUninitialized());
        Assert.assertTrue(env.get(heapLoc).isUninitialized());
        Assert.assertTrue(env.get(uniqueLoc).isUninitialized());
    }

    @Test
    public void testUnreachableBottomJoinAndTwoSidedIntervalSplittingJoinWithChange() {
        Function fn = Mockito.mock(Function.class);
        Local local = Local.getLocal(fn);

        AbsEnv env = new AbsEnv();
        ALoc reg0 = ALoc.getALoc(Reg.getInstance(), 0, 4);
        ALoc localNeg = ALoc.getALoc(local, -8L, 8);
        env.set(reg0, new KSet(32).insert(new AbsVal(7L)), true);
        env.set(localNeg, new KSet(64).insert(new AbsVal(0x1122334455667788L)), true);

        // bottom_env join E = E
        AbsEnv.JoinResult fromBottom = AbsEnv.joinWithChange(null, env);
        Assert.assertTrue(fromBottom.changed());
        Assert.assertEquals(env, fromBottom.merged());
        Assert.assertFalse(AbsEnv.joinWithChange(env, null).changed());

        // Two-sided join: other lacks reg0 (Reg absent -> TOP) and only defines [-8, -4) on local ([-4, 0) -> UNINITIALIZED)
        AbsEnv other = new AbsEnv();
        other.set(ALoc.getALoc(local, -8L, 4), new KSet(32).insert(new AbsVal(99L)), true);

        AbsEnv.JoinResult joined = AbsEnv.joinWithChange(env, other);
        Assert.assertTrue(joined.changed());
        AbsEnv merged = joined.merged();

        // reg0 widened to TOP(mayUninit=false)
        Assert.assertTrue(merged.get(reg0).isTop());
        Assert.assertFalse(merged.get(reg0).mayBeUninitialized());

        // [-8, -4) joined concrete {0x55667788, 99}
        KSet lowSlice = merged.get(ALoc.getALoc(local, -8L, 4));
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(0x55667788L)).insert(new AbsVal(99L)),
                lowSlice);

        // [-4, 0) was 0x11223344 in env and UNINITIALIZED in other -> TOP(mayUninit=true)
        KSet highSlice = merged.get(ALoc.getALoc(local, -4L, 4));
        Assert.assertTrue(highSlice.isTop());
        Assert.assertTrue(highSlice.mayBeUninitialized());

        // Idempotent re-join reports changed == false
        Assert.assertFalse(AbsEnv.joinWithChange(merged, merged).changed());
    }

    @Test
    public void testClobberWritableFullPolicyNestedAndEmptyCallerFramesAndDisjointness() {
        Utils.mockArchitecture(true);
        GlobalState.config = new Config();
        Function callerFn = Mockito.mock(Function.class);
        Function tailCallerFn = Mockito.mock(Function.class);
        Function calleeFn = Mockito.mock(Function.class);
        Local callerLocal = Local.getLocal(callerFn);
        Local tailLocal = Local.getLocal(tailCallerFn);
        Local calleeLocal = Local.getLocal(calleeFn);
        callerLocal.setFrameExtent(0x20L);
        tailLocal.setFrameExtent(0x20L);
        calleeLocal.setFrameExtent(0x20L);

        Context calleeCtx = Mockito.mock(Context.class);
        when(calleeCtx.getFunction()).thenReturn(calleeFn);
        // Active call stack includes callerLocal (with entry in envMap) and tailLocal (empty envMap!)
        when(calleeCtx.getActiveCallStackLocals()).thenReturn(Set.of(callerLocal, tailLocal, calleeLocal));

        // Writable .data block vs read-only .rodata block
        MemoryBlock dataBlock = Mockito.mock(MemoryBlock.class);
        Address dataStart = Mockito.mock(Address.class);
        Address dataEnd = Mockito.mock(Address.class);
        when(dataStart.getOffset()).thenReturn(0x6000L);
        when(dataEnd.getOffset()).thenReturn(0x600FL);
        when(dataBlock.isWrite()).thenReturn(true);
        when(dataBlock.getStart()).thenReturn(dataStart);
        when(dataBlock.getEnd()).thenReturn(dataEnd);

        MemoryBlock roBlock = Mockito.mock(MemoryBlock.class);
        Address roStart = Mockito.mock(Address.class);
        Address roEnd = Mockito.mock(Address.class);
        when(roStart.getOffset()).thenReturn(0x7000L);
        when(roEnd.getOffset()).thenReturn(0x700FL);
        when(roBlock.isWrite()).thenReturn(false);
        when(roBlock.getStart()).thenReturn(roStart);
        when(roBlock.getEnd()).thenReturn(roEnd);

        Heap existingHeap = Heap.getHeap(Mockito.mock(Address.class), calleeCtx);
        Heap laterHeap = Heap.getHeap(Mockito.mock(Address.class), calleeCtx);

        AbsEnv env = new AbsEnv();
        env.setHeapStateMap(HeapStateMap.EMPTY.allocate(existingHeap, 16L));
        // Concrete values on callerLocal, calleeLocal, .data, .rodata
        ALoc callerInitNeg = ALoc.getALoc(callerLocal, -8L, 4);
        ALoc callerArgPos = ALoc.getALoc(callerLocal, 8L, 4);
        ALoc roSlot = ALoc.getALoc(Global.getInstance(), 0x7000L, 4);
        ALoc dataSlot = ALoc.getALoc(Global.getInstance(), 0x6000L, 4);
        env.set(callerInitNeg, new KSet(32).insert(new AbsVal(123L)), true);
        env.set(roSlot, new KSet(32).insert(new AbsVal(0xCAFEBABEL)), true);
        env.set(dataSlot, new KSet(32).insert(new AbsVal(55L)), true);

        int storeOrigin = TaintMap.registerOrigin(
                TaintMap.OriginKind.INPUT_MODEL, null, null, "read");
        KSet storedVal = new KSet(32).insert(new AbsVal(0x99L)).withProvenance(ProvenanceSet.of(storeOrigin));

        env.clobberWritable(storedVal, calleeCtx, List.of(dataBlock, roBlock));

        // 1. Disjointness: envMap intersection ClobberState == empty
        for (org.javimmutable.collections.JImmutableMap.Entry<ALoc, KSet> entry : env.getEnvMap()) {
            ALoc k = entry.getKey();
            Assert.assertFalse(
                    "envMap and ClobberState must remain disjoint at " + k,
                    env.getClobberState().hasOverlap(k.getRegion(), k.getBegin(), k.getBegin() + k.getLen()));
        }

        // 2. .rodata preserved untouched
        Assert.assertEquals(new KSet(32).insert(new AbsVal(0xCAFEBABEL)), env.get(roSlot));

        // 3. Writable .data clobbered with mayUninit = false and provenance preserved + INCOMPLETE
        KSet clobberedData = env.get(dataSlot);
        Assert.assertTrue(clobberedData.isTop());
        Assert.assertFalse(clobberedData.mayBeUninitialized());
        Assert.assertTrue(clobberedData.getProvenance().isIncomplete());
        Assert.assertEquals(
                ProvenanceSet.Membership.PRESENT,
                clobberedData.getProvenance().contains(storeOrigin));

        // 4. Untouched Global[0x6008..0x600C) and Local >= 0 preserve mayUninit = false
        Assert.assertFalse(env.get(ALoc.getALoc(Global.getInstance(), 0x6008L, 4)).mayBeUninitialized());
        Assert.assertFalse(env.get(callerArgPos).mayBeUninitialized());

        // 5. Previously initialized callerLocal[-8,-4) preserves mayUninit=false; untouched callerLocal[-16,-12) gets mayUninit=true
        Assert.assertFalse(env.get(callerInitNeg).mayBeUninitialized());
        Assert.assertTrue(env.get(ALoc.getALoc(callerLocal, -16L, 4)).mayBeUninitialized());

        // 6. Empty-envMap tailCaller Local on Context is ALSO clobbered
        Assert.assertTrue(env.getClobberState().getLocalRegions().contains(tailLocal));
        Assert.assertTrue(env.get(ALoc.getALoc(tailLocal, -8L, 4)).mayBeUninitialized());
        Assert.assertFalse(env.get(ALoc.getALoc(tailLocal, 8L, 4)).mayBeUninitialized());

        // 7. Existing heap is clobbered; subsequent laterHeap is NOT retroactively clobbered
        Assert.assertTrue(env.get(ALoc.getALoc(existingHeap, 0L, 4)).isTop());
        env.setHeapStateMap(env.getHeapStateMap().allocate(laterHeap, 16L));
        Assert.assertTrue(env.get(ALoc.getALoc(laterHeap, 0L, 4)).isUninitialized());

        // 8. Strong update carves out ClobberState and restores concrete value
        env.set(dataSlot, new KSet(32).insert(new AbsVal(777L)), true);
        Assert.assertFalse(env.getClobberState().hasOverlap(Global.getInstance(), 0x6000L, 0x6004L));
        Assert.assertEquals(new KSet(32).insert(new AbsVal(777L)), env.get(dataSlot));

        // 9. stripRegion(calleeLocal) clears both envMap and ClobberState for calleeLocal while keeping caller/tail/Global/Heap
        env.set(ALoc.getALoc(calleeLocal, -4L, 4), new KSet(32).insert(new AbsVal(1L)), true);
        env.stripRegion(calleeLocal);
        Assert.assertFalse(env.getClobberState().getLocalRegions().contains(calleeLocal));
        Assert.assertTrue(env.getClobberState().getLocalRegions().contains(callerLocal));
        Assert.assertTrue(env.getClobberState().getLocalRegions().contains(tailLocal));
        Assert.assertTrue(env.get(ALoc.getALoc(calleeLocal, -4L, 4)).isUninitialized());
    }

    @Test
    public void testAdoptCallerLocalsNonRecursiveVsRecursiveAndSnapshot() {
        Function callerFn = Mockito.mock(Function.class);
        Function calleeFn = Mockito.mock(Function.class);
        Local callerLocal = Local.getLocal(callerFn);
        Local calleeLocal = Local.getLocal(calleeFn);
        Heap heap = Heap.getHeap(Mockito.mock(Address.class), Mockito.mock(Context.class));

        ALoc outParam = ALoc.getALoc(callerLocal, -4L, 4);
        ALoc staleCallerSlot = ALoc.getALoc(callerLocal, -12L, 4);

        AbsEnv preCall = new AbsEnv();
        preCall.set(staleCallerSlot, new KSet(32).insert(new AbsVal(11L)), true);

        AbsEnv calleeExit = new AbsEnv(preCall);
        // Simulate callee writing out-param (&x) and clobbering staleCallerSlot before stripRegion(calleeLocal)
        calleeExit.set(outParam, new KSet(32).insert(new AbsVal(42L)), true);
        calleeExit.remove(staleCallerSlot);
        calleeExit.setClobberState(
                calleeExit.getClobberState().addSpan(callerLocal, -12L, -8L, false, ProvenanceSet.empty()));
        calleeExit.setHeapStateMap(HeapStateMap.EMPTY.allocate(heap, 64L));
        calleeExit.set(ALoc.getALoc(calleeLocal, -4L, 4), new KSet(32).insert(new AbsVal(999L)), true);
        calleeExit.stripRegion(calleeLocal);

        // Non-recursive return adoption: outParam becomes 42 (not widened with pre-call UNINITIALIZED),
        // staleCallerSlot is pruned by calleeExit.clobberState, heapStateMap is propagated
        AbsEnv postNonRec = new AbsEnv(preCall);
        AbsEnv.Snapshot snapBefore = postNonRec.snapshot();
        postNonRec.adoptCallerLocals(calleeExit, callerLocal, false);

        Assert.assertEquals(new KSet(32).insert(new AbsVal(42L)), postNonRec.get(outParam));
        Assert.assertTrue(postNonRec.get(staleCallerSlot).isTop());
        Assert.assertTrue(postNonRec.getEnvMap().findEntry(staleCallerSlot).isEmpty());
        Assert.assertEquals(64L, postNonRec.getHeapStateMap().get(heap).knownSize());
        // Snapshot remains immutable and unequal to mutated postNonRec
        Assert.assertNotEquals(snapBefore, postNonRec.snapshot());
        Assert.assertEquals(preCall, AbsEnv.fromSnapshot(snapBefore));

        // Recursive return adoption: weak merge preserves pre-call UNINITIALIZED -> outParam widens to TOP(mayUninit=true)
        AbsEnv postRec = new AbsEnv(preCall);
        postRec.adoptCallerLocals(calleeExit, callerLocal, true);
        Assert.assertTrue(postRec.get(outParam).isTop());
        Assert.assertTrue(postRec.get(outParam).mayBeUninitialized());
    }

    @Test
    public void testAccessExtentLocalAndHeapBounds() {
        Function fn = Mockito.mock(Function.class);
        Local local = Local.getLocal(fn);
        local.setFrameExtent(0x20L);

        AccessExtent inFrame = AccessExtent.forLocal(local, -0x10L, 4, LocalAccessKind.FIXED_SCALAR_SLOT);
        Assert.assertTrue(inFrame.isWithinFrame());
        Assert.assertFalse(inFrame.exceedsFrame());
        Assert.assertEquals(AccessExtent.UNKNOWN_EXTENT, inFrame.getKnownObjectExtent());
        Assert.assertEquals(0x20L, inFrame.getFrameExtent());
        Assert.assertEquals(LocalAccessKind.FIXED_SCALAR_SLOT, inFrame.getLocalAccessKind());
        Assert.assertEquals(ExtentClassification.IN_FRAME, inFrame.getExtentClassification());

        AccessExtent outOfFrame = AccessExtent.forLocal(local, -0x28L, 8, LocalAccessKind.INDEXED_OR_MULTI_LOCAL);
        Assert.assertTrue(outOfFrame.exceedsFrame());
        Assert.assertEquals(ExtentClassification.EXCEEDS_FRAME, outOfFrame.getExtentClassification());

        Address allocAddr = Mockito.mock(Address.class);
        Context ctx = Mockito.mock(Context.class);
        Heap heap = Heap.getHeap(allocAddr, ctx);
        HeapDescriptor allocDesc = new HeapDescriptor(LifetimeState.ALLOCATED, 16L, null);
        AccessExtent heapFit = AccessExtent.forHeap(heap, 12L, 4, allocDesc);
        Assert.assertTrue(heapFit.isWithinKnownExtent());
        Assert.assertFalse(heapFit.exceedsKnownExtent());

        AccessExtent heapOverflow = AccessExtent.forHeap(heap, 14L, 4, allocDesc);
        Assert.assertFalse(heapOverflow.isWithinKnownExtent());
        Assert.assertTrue(heapOverflow.exceedsKnownExtent());
    }

    @Test
    public void testHeapStateMapLifecycleAndJoin() {
        Address a1 = Mockito.mock(Address.class);
        Context ctx = Mockito.mock(Context.class);
        Heap h1 = Heap.getHeap(a1, ctx);

        HeapStateMap allocMap = HeapStateMap.EMPTY.allocate(h1, 32L);
        HeapDescriptor dAlloc = allocMap.get(h1);
        Assert.assertNotNull(dAlloc);
        Assert.assertEquals(LifetimeState.ALLOCATED, dAlloc.state());
        Assert.assertEquals(32L, dAlloc.knownSize());

        Address freeAddr = Mockito.mock(Address.class);
        HeapStateMap freedMap = allocMap.markFreed(h1, freeAddr);
        HeapDescriptor dFreed = freedMap.get(h1);
        Assert.assertEquals(LifetimeState.FREED, dFreed.state());
        Assert.assertEquals(32L, dFreed.knownSize());

        HeapStateMap joined = allocMap.join(freedMap);
        Assert.assertEquals(LifetimeState.MAY_BE_FREED, joined.get(h1).state());
        Assert.assertEquals(32L, joined.get(h1).knownSize());
        Assert.assertEquals(LifetimeState.ALLOCATED, allocMap.get(h1).state());
        Assert.assertEquals(LifetimeState.FREED, freedMap.get(h1).state());
    }

    @Test
    public void testClobberStateSplitCarveOutAndJoin() {
        ProvenanceSet p1 = ProvenanceSet.of(1);
        ProvenanceSet p2 = ProvenanceSet.of(2);
        ClobberState cs1 = ClobberState.EMPTY.addSpan(Global.getInstance(), 0x1000L, 0x1010L, false, p1);
        ClobberState csCarved = cs1.carveOut(Global.getInstance(), 0x1004L, 0x1008L);

        List<ClobberState.ClobberSpan> spans = csCarved.getSpans(Global.getInstance());
        Assert.assertEquals(2, spans.size());
        Assert.assertEquals(0x1000L, spans.get(0).begin());
        Assert.assertEquals(0x1004L, spans.get(0).end());
        Assert.assertEquals(0x1008L, spans.get(1).begin());
        Assert.assertEquals(0x1010L, spans.get(1).end());

        ClobberState cs2 = ClobberState.EMPTY.addSpan(Global.getInstance(), 0x1006L, 0x100CL, true, p2);
        ClobberState joined = csCarved.join(cs2);
        List<ClobberState.ClobberSpan> overlap = joined.getOverlappingSpans(Global.getInstance(), 0x1008L, 0x100CL);
        Assert.assertEquals(1, overlap.size());
        Assert.assertTrue(overlap.get(0).mayUninit());
        Assert.assertEquals(ProvenanceSet.of(Set.of(1, 2)), overlap.get(0).provenance());
    }

    @Test
    public void testFlagGuardMapCopyAliasAndJoinIntersection() {
        ALoc rax = ALoc.getALoc(Reg.getInstance(), 0x0, 8);
        ALoc rbx = ALoc.getALoc(Reg.getInstance(), 0x18, 8);
        ALoc zf = ALoc.getALoc(Reg.getInstance(), 0x206, 1);
        Function fn = Mockito.mock(Function.class);
        ALoc stackSlot = ALoc.getALoc(Local.getLocal(fn), -8L, 8);

        FlagGuardMap branch1 = FlagGuardMap.EMPTY
                .recordCopyAlias(rax, stackSlot)
                .recordZeroTest(zf, rax, true);
        FlagGuardMap.GuardEntry guard1 = branch1.getGuard(zf);
        Assert.assertNotNull(guard1);
        Assert.assertTrue(guard1.zeroWhenTrue());
        Assert.assertTrue(guard1.testedALocs().contains(rax));
        Assert.assertTrue(guard1.testedALocs().contains(stackSlot));

        FlagGuardMap branch2 = FlagGuardMap.EMPTY
                .recordCopyAlias(rbx, stackSlot)
                .recordZeroTest(zf, stackSlot, true);
        FlagGuardMap joined = branch1.join(branch2);
        FlagGuardMap.GuardEntry joinedGuard = joined.getGuard(zf);
        Assert.assertNotNull(joinedGuard);
        Assert.assertEquals(Set.of(stackSlot), joinedGuard.testedALocs());

        FlagGuardMap invalidated = branch1.invalidateALoc(rax);
        Assert.assertEquals(Set.of(stackSlot), invalidated.getGuard(zf).testedALocs());

        // Branch pruning removes 0 from both RAX and [RBP-8] along fallthrough (JNZ / ZF==0)
        AbsEnv env = new AbsEnv();
        Heap heap = Heap.getHeap(Mockito.mock(Address.class), Mockito.mock(Context.class));
        KSet ptrOrNull = new KSet(64).insert(AbsVal.of(heap, heap.getBase())).insert(new AbsVal(0L));
        env.set(rax, ptrOrNull, true);
        env.set(stackSlot, ptrOrNull, true);
        env.setFlagGuardMap(branch1);

        AbsEnv nonZeroBranch = env.pruneByFlagGuard(zf, false);
        Assert.assertNotNull(nonZeroBranch);
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(heap, heap.getBase())), nonZeroBranch.get(rax));
        Assert.assertEquals(new KSet(64).insert(AbsVal.of(heap, heap.getBase())), nonZeroBranch.get(stackSlot));

        AbsEnv zeroBranch = env.pruneByFlagGuard(zf, true);
        Assert.assertNotNull(zeroBranch);
        Assert.assertEquals(new KSet(64).insert(new AbsVal(0L)), zeroBranch.get(rax));
        Assert.assertEquals(new KSet(64).insert(new AbsVal(0L)), zeroBranch.get(stackSlot));
    }
}
