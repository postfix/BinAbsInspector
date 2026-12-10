package com.bai.env.funcs;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.util.task.TaskMonitor;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for {@link FunctionSignatureRegistry} pointer-width {@code size_t}/{@code ssize_t}
 * resolution, priority order, and zero {@code Program} mutation.
 */
public class FunctionSignatureRegistryTest extends X86ProgramTestBase {

    private static AnalysisConfig minimalConfig(String profileId) {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        return new AnalysisConfig(
                1,
                profileId,
                new AnalysisConfig.EntryPoint("ram", "0x401000"),
                StatusEnums.EntryMode.GENERIC,
                List.of(),
                List.of(),
                new ProfileManifest.AnalysisSettings(50, 3, 1024, 100000, false),
                manifest.defaults().limits());
    }

    @Test
    public void testPointerWidthSizeTAndSignedSizeTAcrossProfilesWithoutProgramMutation() throws Exception {
        // ELF64 -> 8-byte size_t / ssize_t / pointer
        ProgramBuilder elf64Pb = createSysV64Program("elf64_sig");
        createExecutableMemory(elf64Pb, "0x401000", 0x1000);
        ProgramBuilder pe64Pb = createWin64Program("pe64_sig");
        createExecutableMemory(pe64Pb, "0x140001000", 0x1000);
        ProgramBuilder pe32Pb = createWin32Program("pe32_sig");
        createExecutableMemory(pe32Pb, "0x00401000", 0x1000);

        GhidraAbiAdapter elf64Abi = GhidraAbiAdapter.create(
                elf64Pb.getProgram(), ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64));
        GhidraAbiAdapter pe64Abi = GhidraAbiAdapter.create(
                pe64Pb.getProgram(), ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE64));
        GhidraAbiAdapter pe32Abi = GhidraAbiAdapter.create(
                pe32Pb.getProgram(), ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE32));

        FunctionSignatureRegistry elf64Reg = new FunctionSignatureRegistry(elf64Abi);
        FunctionSignatureRegistry pe64Reg = new FunctionSignatureRegistry(pe64Abi);
        FunctionSignatureRegistry pe32Reg = new FunctionSignatureRegistry(pe32Abi);

        // Verify all 10 size-bearing models + strlen + strncat have pointer-width size_t/ssize_t
        String[] sizeBearing = {
                "malloc", "calloc", "realloc", "memcpy", "strncpy",
                "read", "recv", "snprintf", "malloc_usable_size", "strlen", "strncat"
        };
        for (String name : sizeBearing) {
            Assert.assertTrue("Missing spec for " + name, elf64Reg.lookupSpec(name).isPresent());
            Assert.assertTrue("Missing spec for " + name, pe64Reg.lookupSpec(name).isPresent());
            Assert.assertTrue("Missing spec for " + name, pe32Reg.lookupSpec(name).isPresent());
        }

        // Malloc: (size_t) -> void *
        DataType[] mallocElf64 = elf64Reg.resolveParameterTypes("malloc");
        DataType[] mallocPe64 = pe64Reg.resolveParameterTypes("malloc");
        DataType[] mallocPe32 = pe32Reg.resolveParameterTypes("malloc");
        Assert.assertEquals(8, mallocElf64[0].getLength());
        Assert.assertEquals(8, mallocPe64[0].getLength());
        Assert.assertEquals(4, mallocPe32[0].getLength());
        Assert.assertEquals(8, elf64Reg.resolveReturnType("malloc").getLength());
        Assert.assertEquals(4, pe32Reg.resolveReturnType("malloc").getLength());

        // Read: (int fd, void *buf, size_t count) -> ssize_t
        DataType[] readElf64 = elf64Reg.resolveParameterTypes("read");
        Assert.assertEquals(4, readElf64[0].getLength());
        Assert.assertEquals(8, readElf64[1].getLength());
        Assert.assertEquals(8, readElf64[2].getLength());
        Assert.assertEquals(8, elf64Reg.resolveReturnType("read").getLength());
        Assert.assertEquals(4, pe32Reg.resolveReturnType("read").getLength());

        // Strncat: 3 parameters (dest, src, size_t n)
        DataType[] strncatElf64 = elf64Reg.resolveParameterTypes("strncat");
        Assert.assertEquals(3, strncatElf64.length);
        Assert.assertEquals(8, strncatElf64[2].getLength());

        // Strlen: (const char *str) -> size_t (no wcslen)
        Assert.assertEquals(8, elf64Reg.resolveReturnType("strlen").getLength());
        Assert.assertTrue(elf64Reg.lookupSpec("wcslen").isEmpty());

        // Zero Ghidra Program mutations
        Assert.assertFalse(elf64Pb.getProgram().isChanged());
        Assert.assertFalse(pe64Pb.getProgram().isChanged());
        Assert.assertFalse(pe32Pb.getProgram().isChanged());
    }

    @Test
    public void testSignatureResolutionPriorityAndSessionScoping() throws Exception {
        ProgramBuilder pb = createSysV64Program("sig_priority");
        createExecutableMemory(pb, "0x401000", 0x1000);
        ExternalLocation extPrintf = pb.createExternalFunction("0x402000", "libc.so.6", "printf");
        Function printfFn = extPrintf.getFunction();

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(manifest, minimalConfig(ProfileManifest.PROFILE_ELF64), true,
                TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(pb.getProgram(), manifest);

        FunctionSignatureRegistry registry = FunctionSignatureRegistry.forSession(session, abi);
        Assert.assertSame(registry, FunctionSignatureRegistry.forSession(session, abi));

        // Priority 2: modeled signature when no call-site override is present
        Address callSite = pb.getProgram().getAddressFactory().getDefaultAddressSpace().getAddress(0x401020);
        FunctionSignature modelSig = registry.resolveSignature(callSite, printfFn, null);
        Assert.assertNotNull(modelSig);
        Assert.assertEquals(1, modelSig.getArguments().length);

        // Priority 1: call-site varargs override wins over model & Ghidra signature
        FunctionDefinitionDataType override = new FunctionDefinitionDataType("printf_override");
        override.setArguments(new ParameterDefinitionImpl[]{
                new ParameterDefinitionImpl("fmt", abi.getPointerDataType(), "fmt"),
                new ParameterDefinitionImpl("arg1", IntegerDataType.dataType, "arg1")
        });
        override.setReturnType(IntegerDataType.dataType);
        override.setVarArgs(true);
        registry.registerVarArgsOverride(callSite, override);

        FunctionSignature resolved = registry.resolveSignature(callSite, printfFn, null);
        Assert.assertEquals(2, resolved.getArguments().length);
        Assert.assertFalse("Registry operations must never mutate Ghidra Program", pb.getProgram().isChanged());
    }
}
