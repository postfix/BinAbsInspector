package com.bai.env.funcs.externalfuncs;

import com.bai.Utils;
import com.bai.contract.AnalysisConfig;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Reg;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.Architecture;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.RunSession;
import com.bai.util.StringUtils;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.SequenceNumber;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.util.task.TaskMonitor;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;

/**
 * Unit tests for {@link StrdupFunction} verifying {@code {HeapPtr, 0}} return,
 * {@code HeapStateMap} size/lifetime tracking, string byte copy, and provenance propagation.
 */
public class StrdupFunctionTest extends X86ProgramTestBase {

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
    public void testStrdupAllocatesHeapAndCopiesBytesWithProvenance() throws Exception {
        ProgramBuilder pb = createSysV64Program("strdup_sysv64");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);

        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        RunSession session = RunSession.create(
                manifest, minimalConfig(ProfileManifest.PROFILE_ELF64), true, TaskMonitor.DUMMY);
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        session.setAbiAdapter(abi);
        ReadOnlyRunContext runCtx = new ReadOnlyRunContext(
                program, new FlatProgramAPI(program), new Architecture(program), abi, null,
                session, 50, 3, false, false);

        ExternalLocation extStrdup = pb.createExternalFunction("0x402000", "libc.so.6", "strdup");
        Function strdupFn = extStrdup.getFunction();
        Context mockCtx = Mockito.mock(Context.class);
        Address srcSite = Utils.getDefaultAddress(0x401004);
        Heap srcHeap = Heap.getHeap(srcSite, mockCtx);

        // Source string "hi\0" (0x006968) with input provenance
        ProvenanceSet srcProv = TaintMap.getProvenance(srcSite, mockCtx, strdupFn);
        KSet srcBytes = new KSet(32).insert(AbsVal.of(0x006968L)).withProvenance(srcProv);
        ALoc srcDataALoc = ALoc.getALoc(srcHeap, 0L, 4);
        ALoc rdiALoc = ALoc.getALoc(Reg.getInstance(), program.getRegister("RDI").getOffset(), 8);
        ALoc raxALoc = ALoc.getALoc(Reg.getInstance(), program.getRegister("RAX").getOffset(), 8);

        AbsEnv preEnv = new AbsEnv();
        preEnv.setHeapStateMap(preEnv.getHeapStateMap().allocate(srcHeap, 16L));
        preEnv.set(srcDataALoc, srcBytes, true);
        preEnv.set(rdiALoc, new KSet(64).insert(AbsVal.of(srcHeap, 0L)), true);

        Address callAddr = Utils.getDefaultAddress(0x401020);
        PcodeOp callOp = new PcodeOp(new SequenceNumber(callAddr, 0), PcodeOp.CALL,
                new Varnode[]{new Varnode(strdupFn.getEntryPoint(), 8)}, null);

        StrdupFunction model = new StrdupFunction();
        ModelTransferResult result = model.evaluate(callOp, preEnv, new AbsEnv(), mockCtx, strdupFn, runCtx);
        AbsEnv outEnv = result.outEnv();

        KSet retKSet = outEnv.get(raxALoc);
        Assert.assertTrue(retKSet.isNormal());
        Assert.assertEquals(2, retKSet.getInnerSet().size());
        Assert.assertTrue("strdup must include Global@0 allocation-failure return",
                retKSet.getInnerSet().contains(AbsVal.of(Global.getInstance(), 0L)));

        Heap dupHeap = null;
        for (AbsVal v : retKSet) {
            if (v.getRegion() instanceof Heap h) {
                dupHeap = h;
            }
        }
        Assert.assertNotNull("strdup must return new Heap pointer", dupHeap);
        Assert.assertEquals(LifetimeState.ALLOCATED, outEnv.getHeapStateMap().get(dupHeap).state());
        Assert.assertEquals(3L, outEnv.getHeapStateMap().get(dupHeap).knownSize());
        Assert.assertEquals("hi", StringUtils.getString(AbsVal.of(dupHeap, 0L), outEnv));
        Assert.assertEquals(ProvenanceSet.Membership.PRESENT,
                outEnv.get(ALoc.getALoc(dupHeap, 0L, 1)).getProvenance().contains(
                        srcProv.knownOriginIds().iterator().next()));
        Assert.assertFalse(program.isChanged());
    }
}
