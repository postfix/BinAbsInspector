package com.bai.env.region;


import com.bai.Utils;
import com.bai.env.Context;
import ghidra.program.model.address.Address;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class HeapTest {

    @Before
    public void setUp() {
        Utils.mockArchitecture(true);
    }

    @Test
    public void testGetHeap() {
        Address a1 = Mockito.mock(Address.class);
        Context c1 = Mockito.mock(Context.class);
        Heap h1 = Heap.getHeap(a1, c1, true);
        Heap h2 = Heap.getHeap(a1, c1, true);
        Assert.assertSame(h1, h2);

        Address a2 = Mockito.mock(Address.class);
        Context c2 = Mockito.mock(Context.class);
        h1 = Heap.getHeap(a2, c2, 0x100, true);
        h2 = Heap.getHeap(a2, c2, 0x200, true);
        Assert.assertSame(h1, h2);
        Assert.assertEquals(0x200L, h1.getSize());
    }

    @Test
    public void testToInvalid() {
        Address a1 = Mockito.mock(Address.class);
        Context c1 = Mockito.mock(Context.class);
        Heap h1 = Heap.getHeap(a1, c1, true);
        Heap h2 = h1.toInvalid(a1);
        Heap h3 = Heap.getHeap(a1, c1, true);
        Assert.assertEquals(h1, h3);
        Assert.assertNotEquals(h2, h3);
    }

    @Test
    public void testImmutableIdentityMetadataAndRegionId() {
        Address a1 = Mockito.mock(Address.class);
        Context c1 = Mockito.mock(Context.class);
        Heap h1 = Heap.getHeap(a1, c1);
        Assert.assertSame(a1, h1.getSiteAddress());
        Assert.assertSame(a1, h1.getAllocAddress());
        Assert.assertSame(c1, h1.getContext());

        Heap hInvalid = h1.toInvalid(a1);
        Assert.assertEquals(h1.getRegionId(), hInvalid.getRegionId());
        Assert.assertEquals(h1.getSiteAddress(), hInvalid.getSiteAddress());
    }
}