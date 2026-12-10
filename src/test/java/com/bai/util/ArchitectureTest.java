package com.bai.util;

import static org.mockito.Mockito.when;

import com.bai.env.AbsVal;
import com.bai.env.KSet;
import com.bai.env.region.Global;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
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
    private FlatProgramAPI origFlatApi;
    private Config origConfig;

    @Before
    public void setUp() {
        origProgram = GlobalState.currentProgram;
        origFlatApi = GlobalState.flatAPI;
        origConfig = GlobalState.config;
        GlobalState.config = new Config();
    }

    @After
    public void tearDown() {
        GlobalState.currentProgram = origProgram;
        GlobalState.flatAPI = origFlatApi;
        GlobalState.config = origConfig;
    }

    private Program mockProgram(String processorName, int pointerSize, int addrSpaceBits) {
        Program mockProgram = Mockito.mock(Program.class);
        Language mockLanguage = Mockito.mock(Language.class);
        Processor mockProcessor = Mockito.mock(Processor.class);
        Memory mockMemory = Mockito.mock(Memory.class);
        AddressFactory mockAddressFactory = Mockito.mock(AddressFactory.class);
        AddressSpace mockAddressSpace = Mockito.mock(AddressSpace.class);
        Register mockPcReg = Mockito.mock(Register.class);

        when(mockProcessor.toString()).thenReturn(processorName);
        when(mockLanguage.getProcessor()).thenReturn(mockProcessor);
        when(mockLanguage.getProgramCounter()).thenReturn(mockPcReg);
        when(mockPcReg.getOffset()).thenReturn(0x288);
        when(mockMemory.isBigEndian()).thenReturn(false);
        when(mockAddressSpace.getSize()).thenReturn(addrSpaceBits);
        when(mockAddressFactory.getDefaultAddressSpace()).thenReturn(mockAddressSpace);
        when(mockProgram.getLanguage()).thenReturn(mockLanguage);
        when(mockProgram.getMemory()).thenReturn(mockMemory);
        when(mockProgram.getAddressFactory()).thenReturn(mockAddressFactory);
        when(mockProgram.getDefaultPointerSize()).thenReturn(pointerSize);
        return mockProgram;
    }

    @Test
    public void testGetPcKSetArmThumbAndNonThumb() {
        Program mockProgram = mockProgram("ARM", 4, 32);
        ProgramContext mockProgramContext = Mockito.mock(ProgramContext.class);
        Register mockTMode = Mockito.mock(Register.class);
        when(mockProgram.getLanguage().getProgramCounter().getOffset()).thenReturn(0x5c);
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

        KSet expectedAlignedThumb = new KSet(32).insert(new AbsVal(Global.getInstance(), 0x1004L));
        Assert.assertEquals(expectedAlignedThumb, arch.getPcKSet(alignedThumbAddr));

        KSet expectedUnalignedThumb = new KSet(32).insert(new AbsVal(Global.getInstance(), 0x1004L));
        Assert.assertEquals(expectedUnalignedThumb, arch.getPcKSet(unalignedThumbAddr));

        KSet expectedArm = new KSet(32).insert(new AbsVal(Global.getInstance(), 0x1008L));
        Assert.assertEquals(expectedArm, arch.getPcKSet(armAddr));
    }

    @Test
    public void testGetWordBitsMatchesPointerSize() {
        Architecture x86_32 = new Architecture(mockProgram("x86", 4, 32));
        Assert.assertEquals(32, x86_32.getWordBits());

        Architecture x86_64 = new Architecture(mockProgram("x86", 8, 64));
        Assert.assertEquals(64, x86_64.getWordBits());
    }

    @Test
    public void testGetPcKSetX86AtSectionEndAndAcrossPaddingGap() {
        Program mockProgram = mockProgram("x86", 8, 64);
        Listing mockListing = Mockito.mock(Listing.class);
        when(mockProgram.getListing()).thenReturn(mockListing);

        Address curAddr = Mockito.mock(Address.class);
        Address nextLinearAddr = Mockito.mock(Address.class);
        Address gappedAfterAddr = Mockito.mock(Address.class);
        when(curAddr.getOffset()).thenReturn(0x401000L);
        when(curAddr.add(5L)).thenReturn(nextLinearAddr);
        when(nextLinearAddr.getOffset()).thenReturn(0x401005L);
        when(gappedAfterAddr.getOffset()).thenReturn(0x401010L);

        Instruction curInstr = Mockito.mock(Instruction.class);
        when(curInstr.getLength()).thenReturn(5);
        Instruction gappedNextInstr = Mockito.mock(Instruction.class);
        when(gappedNextInstr.getAddress()).thenReturn(gappedAfterAddr);

        // Simulate padding gap: getInstructionAfter jumps to 0x401010, whereas cur + len is 0x401005
        when(mockListing.getInstructionAt(curAddr)).thenReturn(curInstr);
        when(mockListing.getInstructionAfter(curAddr)).thenReturn(gappedNextInstr);

        GlobalState.currentProgram = mockProgram;
        GlobalState.flatAPI = null;
        Architecture arch = new Architecture(mockProgram);

        KSet expectedLinear = new KSet(64).insert(new AbsVal(Global.getInstance(), 0x401005L));
        Assert.assertEquals(expectedLinear, arch.getPcKSet(curAddr));

        // Simulate section end: getInstructionAfter returns null
        when(mockListing.getInstructionAfter(curAddr)).thenReturn(null);
        Assert.assertEquals(expectedLinear, arch.getPcKSet(curAddr));
    }

    @Test
    public void testUnsupportedArchitectureThrowsException() {
        Program mipsProgram = mockProgram("MIPS", 4, 32);
        Assert.assertThrows(UnsupportedArchitectureException.class, () -> new Architecture(mipsProgram));

        Program badX86Program = mockProgram("x86", 2, 16);
        Assert.assertThrows(UnsupportedArchitectureException.class, () -> new Architecture(badX86Program));
    }
}
