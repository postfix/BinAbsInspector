package com.bai.util;

import static org.mockito.Mockito.when;

import com.bai.env.AbsVal;
import com.bai.env.KSet;
import com.bai.env.region.Global;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import java.math.BigInteger;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.mockito.Mockito;

public class ArchitectureTest {

    private Program origProgram;
    private Config origConfig;

    @Before
    public void setUp() {
        origProgram = GlobalState.currentProgram;
        origConfig = GlobalState.config;
        GlobalState.config = new Config();
    }

    @After
    public void tearDown() {
        GlobalState.currentProgram = origProgram;
        GlobalState.config = origConfig;
    }

    @Test
    public void testGetPcKSetArmThumbAndNonThumb() {
        Program mockProgram = Mockito.mock(Program.class);
        Language mockLanguage = Mockito.mock(Language.class);
        Processor mockProcessor = Mockito.mock(Processor.class);
        Memory mockMemory = Mockito.mock(Memory.class);
        AddressFactory mockAddressFactory = Mockito.mock(AddressFactory.class);
        AddressSpace mockAddressSpace = Mockito.mock(AddressSpace.class);
        Register mockPcReg = Mockito.mock(Register.class);
        ProgramContext mockProgramContext = Mockito.mock(ProgramContext.class);
        Register mockTMode = Mockito.mock(Register.class);

        when(mockProcessor.toString()).thenReturn("ARM");
        when(mockLanguage.getProcessor()).thenReturn(mockProcessor);
        when(mockLanguage.getProgramCounter()).thenReturn(mockPcReg);
        when(mockPcReg.getOffset()).thenReturn(0x5c);
        when(mockMemory.isBigEndian()).thenReturn(false);
        when(mockAddressSpace.getSize()).thenReturn(32);
        when(mockAddressFactory.getDefaultAddressSpace()).thenReturn(mockAddressSpace);
        when(mockProgram.getLanguage()).thenReturn(mockLanguage);
        when(mockProgram.getMemory()).thenReturn(mockMemory);
        when(mockProgram.getAddressFactory()).thenReturn(mockAddressFactory);
        when(mockProgram.getDefaultPointerSize()).thenReturn(4);
        when(mockProgram.getProgramContext()).thenReturn(mockProgramContext);
        when(mockProgramContext.getRegister("TMode")).thenReturn(mockTMode);

        Address alignedThumbAddr = Mockito.mock(Address.class);
        when(alignedThumbAddr.getOffset()).thenReturn(0x1000L);
        Address unalignedThumbAddr = Mockito.mock(Address.class);
        when(unalignedThumbAddr.getOffset()).thenReturn(0x1002L);
        Address armAddr = Mockito.mock(Address.class);
        when(armAddr.getOffset()).thenReturn(0x1000L);

        RegisterValue thumbVal = Mockito.mock(RegisterValue.class);
        when(thumbVal.getUnsignedValue()).thenReturn(BigInteger.ONE);
        RegisterValue armVal = Mockito.mock(RegisterValue.class);
        when(armVal.getUnsignedValue()).thenReturn(BigInteger.ZERO);

        when(mockProgramContext.getRegisterValue(mockTMode, alignedThumbAddr)).thenReturn(thumbVal);
        when(mockProgramContext.getRegisterValue(mockTMode, unalignedThumbAddr)).thenReturn(thumbVal);
        when(mockProgramContext.getRegisterValue(mockTMode, armAddr)).thenReturn(armVal);

        GlobalState.currentProgram = mockProgram;
        Architecture arch = new Architecture(mockProgram);

        KSet expectedAlignedThumb = new KSet(32).insert(AbsVal.getPtr(Global.getInstance(), 0x1004L));
        Assert.assertEquals(expectedAlignedThumb, arch.getPcKSet(alignedThumbAddr));

        KSet expectedUnalignedThumb = new KSet(32).insert(AbsVal.getPtr(Global.getInstance(), 0x1004L));
        Assert.assertEquals(expectedUnalignedThumb, arch.getPcKSet(unalignedThumbAddr));

        KSet expectedArm = new KSet(32).insert(AbsVal.getPtr(Global.getInstance(), 0x1008L));
        Assert.assertEquals(expectedArm, arch.getPcKSet(armAddr));
    }
}
