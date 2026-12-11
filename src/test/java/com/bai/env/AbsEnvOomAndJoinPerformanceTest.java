package com.bai.env;

import com.bai.Utils;
import com.bai.env.region.External;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.util.Config;
import com.bai.util.GlobalState;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.util.ArrayList;
import java.util.List;
import org.javimmutable.collections.tree.JImmutableTreeMap;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Tests for structural sharing, reference short-circuiting, clobber/uninit parity,
 * and join performance in {@link AbsEnv}.
 */
public class AbsEnvOomAndJoinPerformanceTest {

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
    public void testJoinIdentityAndSharedEnvMapShortCircuit() {
        AbsEnv env = new AbsEnv();
        ALoc rax = ALoc.getALoc(Reg.getInstance(), 0, 8);
        ALoc rbx = ALoc.getALoc(Reg.getInstance(), 0x18, 8);
        env.set(rax, new KSet(64).insert(new AbsVal(42L)), true);
        env.set(rbx, new KSet(64).insert(new AbsVal(99L)), true);

        AbsEnv.JoinResult selfRes = env.joinWithChange(env);
        Assert.assertFalse(selfRes.changed());
        Assert.assertSame(env, selfRes.merged());

        AbsEnv copy = new AbsEnv(env);
        AbsEnv.JoinResult copyRes = env.joinWithChange(copy);
        Assert.assertFalse(copyRes.changed());
        Assert.assertSame(env, copyRes.merged());
        Assert.assertSame(env.getEnvMap(), copyRes.merged().getEnvMap());
    }

    @Test
    public void testJoinPartialRegionPreservesStructuralSharingAndExactParity() {
        Function fn1 = Mockito.mock(Function.class);
        Function fn2 = Mockito.mock(Function.class);
        Local l1 = Local.getLocal(fn1);
        Local l2 = Local.getLocal(fn2);

        AbsEnv lhs = new AbsEnv();
        for (int i = 0; i < 40; i++) {
            lhs.set(ALoc.getALoc(l1, -8L * (i + 1), 8),
                    new KSet(64).insert(new AbsVal(1000L + i)), true);
        }
        ALoc changedSlot = ALoc.getALoc(l2, -8L, 8);
        lhs.set(changedSlot, new KSet(64).insert(new AbsVal(10L)), true);

        AbsEnv rhs = new AbsEnv(lhs);
        rhs.set(changedSlot, new KSet(64).insert(new AbsVal(20L)), true);

        AbsEnv.JoinResult joined = lhs.joinWithChange(rhs);
        Assert.assertTrue(joined.changed());
        AbsEnv merged = joined.merged();

        // Identical l1 entries remain intact while l2 slot is joined
        for (int i = 0; i < 40; i++) {
            KSet expected = new KSet(64).insert(new AbsVal(1000L + i));
            Assert.assertEquals(expected, merged.get(ALoc.getALoc(l1, -8L * (i + 1), 8)));
        }
        Assert.assertEquals(
                new KSet(64).insert(new AbsVal(10L)).insert(new AbsVal(20L)),
                merged.get(changedSlot));

        // Re-joining merged with itself or an equal copy short-circuits cleanly
        AbsEnv mergedClone = new AbsEnv(
                merged.getEnvMap(),
                merged.getClobberState(),
                merged.getHeapStateMap(),
                merged.getFlagGuardMap());
        AbsEnv.JoinResult idempotent = merged.joinWithChange(mergedClone);
        Assert.assertFalse(idempotent.changed());
        Assert.assertSame(merged, idempotent.merged());
    }

    @Test
    public void testJoinClobberIntersectionAndLocalZeroBoundarySplitting() {
        Function fn = Mockito.mock(Function.class);
        Local local = Local.getLocal(fn);
        Heap heap = Heap.getHeap(Mockito.mock(Address.class), Mockito.mock(Context.class));

        AbsEnv lhs = new AbsEnv();
        ALoc localNeg = ALoc.getALoc(local, -8L, 8);
        ALoc crossZero = ALoc.getALoc(local, -4L, 8);
        lhs.set(localNeg, new KSet(64).insert(new AbsVal(0x1122334455667788L)), true);
        lhs.set(ALoc.getALoc(heap, 0L, 4), new KSet(32).insert(new AbsVal(5L)), true);

        AbsEnv rhs = new AbsEnv();
        rhs.setClobberState(ClobberState.EMPTY.addSpan(local, -8L, -4L, false, ProvenanceSet.empty()));
        rhs.set(ALoc.getALoc(local, -4L, 4), new KSet(32).insert(new AbsVal(0x11223344L)), true);

        AbsEnv.JoinResult res = lhs.joinWithChange(rhs);
        Assert.assertTrue(res.changed());
        AbsEnv merged = res.merged();

        // envMap and ClobberState remain disjoint on [-8, -4)
        Assert.assertTrue(merged.getClobberState().hasOverlap(local, -8L, -4L));
        Assert.assertTrue(merged.get(ALoc.getALoc(local, -8L, 4)).isTop());
        Assert.assertEquals(
                new KSet(32).insert(new AbsVal(0x11223344L)),
                merged.get(ALoc.getALoc(local, -4L, 4)));

        // Heap slot absent in rhs -> widened to TOP(mayUninit=true)
        KSet heapJoined = merged.get(ALoc.getALoc(heap, 0L, 4));
        Assert.assertTrue(heapJoined.isTop());
        Assert.assertTrue(heapJoined.mayBeUninitialized());

        // Local cross-zero entry splits at 0L
        AbsEnv zLhs = new AbsEnv();
        zLhs.set(crossZero, new KSet(64).insert(new AbsVal(0xAAAABBBBCCCCDDDDL)), true);
        AbsEnv zRhs = new AbsEnv();
        zRhs.set(ALoc.getALoc(local, -4L, 4), new KSet(32).insert(new AbsVal(1L)), true);
        AbsEnv zMerged = zLhs.joinWithChange(zRhs).merged();
        Assert.assertFalse(zMerged.getEnvMap().findEntry(ALoc.getALoc(local, -4L, 4)).isEmpty());
        Assert.assertFalse(zMerged.getEnvMap().findEntry(ALoc.getALoc(local, 0L, 4)).isEmpty());
    }

    @Test
    public void testSetFastPathSkipsRedundantAssign() {
        AbsEnv env = new AbsEnv();
        ALoc rax = ALoc.getALoc(Reg.getInstance(), 0, 8);
        KSet val = new KSet(64).insert(new AbsVal(0x1234L));
        env.set(rax, val, true);

        JImmutableTreeMap<ALoc, KSet> beforeMap = env.getEnvMap();
        // Same KSet instance
        env.set(rax, val, true);
        Assert.assertSame(beforeMap, env.getEnvMap());

        // Equal distinct KSet instance
        KSet equalCopy = new KSet(64).insert(new AbsVal(0x1234L));
        env.set(rax, equalCopy, true);
        Assert.assertSame(beforeMap, env.getEnvMap());

        // Implicitly uninitialized write onto absent Heap slot is also a no-op
        Heap heap = Heap.getHeap(Mockito.mock(Address.class), Mockito.mock(Context.class));
        ALoc heapLoc = ALoc.getALoc(heap, 0L, 4);
        env.set(heapLoc, KSet.getUninitialized(32), true);
        Assert.assertSame(beforeMap, env.getEnvMap());
    }

    @Test
    public void testStressTenThousandJoinsOverTwoHundredALocs() {
        List<Local> locals = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            Function fn = Mockito.mock(Function.class);
            Mockito.when(fn.getName()).thenReturn("fn_" + i);
            locals.add(Local.getLocal(fn));
        }

        AbsEnv lhs = new AbsEnv();
        for (int r = 0; r < 10; r++) {
            Local local = locals.get(r);
            for (int slot = 1; slot <= 20; slot++) {
                lhs.set(ALoc.getALoc(local, -8L * slot, 8),
                        new KSet(64).insert(new AbsVal(r * 100L + slot)), true);
            }
        }
        // Plus 10 global entries (> 210 ALocs total)
        for (int g = 0; g < 10; g++) {
            lhs.set(ALoc.getALoc(Global.getInstance(), 0x8000L + g * 8L, 8),
                    new KSet(64).insert(new AbsVal(g)), true);
        }

        AbsEnv rhsSameValues = new AbsEnv();
        for (var e : lhs.getEnvMap()) {
            KSet v = e.getValue();
            KSet copied = new KSet(v.getBits()).insert(v.iterator().next());
            rhsSameValues.set(e.getKey(), copied, true);
        }

        long startNanos = System.nanoTime();
        for (int iter = 0; iter < 10_000; iter++) {
            AbsEnv.JoinResult jr = lhs.joinWithChange(rhsSameValues);
            Assert.assertFalse(jr.changed());
            Assert.assertSame(lhs, jr.merged());
        }
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        Assert.assertTrue("10k joins of 210 ALocs took too long: " + elapsedMs + "ms", elapsedMs < 15_000L);
    }
}
