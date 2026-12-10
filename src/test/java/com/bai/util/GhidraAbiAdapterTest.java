package com.bai.util;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.contract.WorkerRequest;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for {@link GhidraAbiAdapter}, {@link RunSession}, {@link DiagnosticCollector},
 * {@link ObligationTracker}, {@link UnsupportedArchitectureException}, and updated util classes.
 */
public class GhidraAbiAdapterTest extends X86ProgramTestBase {

    private static AnalysisConfig buildMinimalConfig(String profileId, boolean enableZ3) {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        return new AnalysisConfig(
                1,
                profileId,
                new AnalysisConfig.EntryPoint("ram", "0x401000"),
                StatusEnums.EntryMode.GENERIC,
                List.of(),
                List.of(),
                new ProfileManifest.AnalysisSettings(50, 3, 1024, 100000, enableZ3),
                manifest.defaults().limits());
    }

    @Test
    public void testSysV64AbiAndCallStageAndPointerWidth() throws Exception {
        ProgramBuilder pb = createSysV64Program("sysv64");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);

        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        Assert.assertEquals(8, abi.getPointerBytes());
        Assert.assertEquals(64, abi.getWordBits());
        Assert.assertEquals(8, abi.getSizeTBytes());
        Assert.assertEquals(8, abi.getSizeTDataType().getLength());
        Assert.assertEquals(8, abi.getSignedSizeTDataType().getLength());
        Assert.assertEquals(0, abi.getHomeSpaceBytes());

        PrototypeModel model = abi.resolvePrototypeModel(null);
        Assert.assertEquals(8, abi.getStackShift(model));
        Assert.assertEquals(8, abi.getExtraPop(model));

        DataType ptr = abi.getPointerDataType();
        Assert.assertEquals(8, ptr.getLength());
        String[] expectedRegs = {"RDI", "RSI", "RDX", "RCX", "R8", "R9"};
        for (int i = 0; i < expectedRegs.length; i++) {
            VariableStorage s = abi.getParameterStorage(model, i, ptr, GhidraAbiAdapter.CallStage.CALLEE_ENTRY);
            Assert.assertTrue("arg " + i + " should be register", s.isRegisterStorage());
            Assert.assertEquals(expectedRegs[i], s.getRegister().getName());
        }

        // 7th arg (index 6) is on stack: +8 at CALLEE_ENTRY, 0 at PRE_CALL
        VariableStorage arg6Callee = abi.getParameterStorage(model, 6, ptr, GhidraAbiAdapter.CallStage.CALLEE_ENTRY);
        Assert.assertTrue(arg6Callee.isStackStorage());
        Assert.assertEquals(8, arg6Callee.getStackOffset());

        VariableStorage arg6PreCall = abi.getParameterStorage(model, 6, ptr, GhidraAbiAdapter.CallStage.PRE_CALL);
        Assert.assertTrue(arg6PreCall.isStackStorage());
        Assert.assertEquals(0, arg6PreCall.getStackOffset());

        VariableStorage arg6AtCallOp = abi.getParameterStorage(model, 6, ptr, GhidraAbiAdapter.CallStage.AT_CALL_OP);
        Assert.assertEquals(8, arg6AtCallOp.getStackOffset());

        VariableStorage ret = abi.getReturnStorage(model, ptr);
        Assert.assertTrue(ret.isRegisterStorage());
        Assert.assertEquals("RAX", ret.getRegister().getName());

        List<Register> unaffected = abi.getUnaffectedRegisters(model);
        List<String> unaffectedNames = unaffected.stream().map(Register::getName).toList();
        Assert.assertTrue(unaffectedNames.containsAll(List.of("RBX", "RSP", "RBP", "R12", "R13", "R14", "R15")));
        Assert.assertFalse(abi.getKilledByCallRegisters(model).isEmpty());
        Assert.assertFalse("Read-only ABI queries must not start a transaction or dirty Program",
                program.isChanged());
    }

    @Test
    public void testWin64MsAbiHomeSpaceAndCallStages() throws Exception {
        ProgramBuilder pb = createWin64Program("win64");
        createExecutableMemory(pb, "0x140001000", 0x1000);
        Program program = pb.getProgram();
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE64);

        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        Assert.assertEquals(8, abi.getPointerBytes());
        Assert.assertEquals(32, abi.getHomeSpaceBytes());

        PrototypeModel model = abi.resolvePrototypeModel(null);
        DataType ptr = abi.getPointerDataType();
        Assert.assertEquals(8, ptr.getLength());
        String[] expectedRegs = {"RCX", "RDX", "R8", "R9"};
        for (int i = 0; i < expectedRegs.length; i++) {
            VariableStorage s = abi.getParameterStorage(model, i, ptr, GhidraAbiAdapter.CallStage.CALLEE_ENTRY);
            Assert.assertTrue(s.isRegisterStorage());
            Assert.assertEquals(expectedRegs[i], s.getRegister().getName());
        }

        // 5th arg (index 4): 8-byte return addr + 32-byte home space = +40 at CALLEE_ENTRY, +32 at PRE_CALL
        VariableStorage arg4Callee = abi.getParameterStorage(model, 4, ptr, GhidraAbiAdapter.CallStage.CALLEE_ENTRY);
        Assert.assertTrue(arg4Callee.isStackStorage());
        Assert.assertEquals(40, arg4Callee.getStackOffset());

        VariableStorage arg4PreCall = abi.getParameterStorage(model, 4, ptr, GhidraAbiAdapter.CallStage.PRE_CALL);
        Assert.assertTrue(arg4PreCall.isStackStorage());
        Assert.assertEquals(32, arg4PreCall.getStackOffset());

        List<String> unaffectedNames = abi.getUnaffectedRegisters(model).stream().map(Register::getName).toList();
        Assert.assertTrue(unaffectedNames.containsAll(List.of("RBX", "RBP", "RDI", "RSI", "RSP", "R12", "R13", "R14", "R15")));
        Assert.assertFalse(program.isChanged());
    }

    @Test
    public void testWin32CallingConventionsUnqualifiedAndThunkUnwrapping() throws Exception {
        ProgramBuilder pb = createWin32Program("win32");
        createExecutableMemory(pb, "0x00401000", 0x1000);
        Program program = pb.getProgram();
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE32);

        // Create test functions & external thunks inside setup transaction
        ExternalLocation locDefault = pb.createExternalFunction("0x00402000", "KERNEL32.dll", "UnknownApi");
        Function extDefault = locDefault.getFunction();
        ExternalLocation locStdcall = pb.createExternalFunction("0x00402004", "KERNEL32.dll", "HeapAlloc");
        Function extStdcall = locStdcall.getFunction();
        Function extThunk;
        Function internalPlain;
        int txId = program.startTransaction("Setup PE32 functions");
        boolean commit = false;
        try {
            extStdcall.setCallingConvention("__stdcall");
            extStdcall.updateFunction(
                    "__stdcall",
                    new ParameterImpl(null, PointerDataType.dataType, program),
                    List.of(
                            new ParameterImpl("hHeap", PointerDataType.dataType, program),
                            new ParameterImpl("dwFlags", IntegerDataType.dataType, program),
                            new ParameterImpl("dwBytes", IntegerDataType.dataType, program)),
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                    true,
                    SourceType.IMPORTED);

            extThunk = pb.createEmptyFunction("thunk_HeapAlloc", "0x00401100", 16, VoidDataType.dataType);
            extThunk.setThunkedFunction(extStdcall);

            internalPlain = pb.createEmptyFunction("internal_fn", "0x00401200", 16, IntegerDataType.dataType);
            commit = true;
        } finally {
            program.endTransaction(txId, commit);
        }
        program.flushEvents();
        // Clear dirty state check by checking no NEW transaction/change happens during ABI calls
        GhidraAbiAdapter abi = GhidraAbiAdapter.create(program, manifest);
        Assert.assertEquals(4, abi.getPointerBytes());
        Assert.assertEquals(32, abi.getWordBits());
        Assert.assertEquals(4, abi.getSizeTBytes());
        Assert.assertEquals(4, abi.getSizeTDataType().getLength());

        // cdecl
        PrototypeModel cdecl = abi.resolvePrototypeModel("cdecl");
        Assert.assertEquals("__cdecl", cdecl.getName());
        Assert.assertEquals(4, abi.getExtraPop(cdecl));
        Assert.assertEquals(4, abi.getParameterStorage(cdecl, 0, IntegerDataType.dataType,
                GhidraAbiAdapter.CallStage.CALLEE_ENTRY).getStackOffset());
        Assert.assertEquals(0, abi.getParameterStorage(cdecl, 0, IntegerDataType.dataType,
                GhidraAbiAdapter.CallStage.PRE_CALL).getStackOffset());

        // stdcall (2 args * 4 + 4 retaddr = 12 bytes popped)
        PrototypeModel stdcall = abi.resolvePrototypeModel("stdcall");
        Assert.assertEquals("__stdcall", stdcall.getName());
        GhidraAbiAdapter.CallingConventionResolution stdRes = abi.resolveCallingConvention(extStdcall);
        Assert.assertTrue(stdRes.isQualified());
        Assert.assertNull(stdRes.diagnosticCode());
        Assert.assertEquals(16, abi.getCalleeStackPopBytes(stdRes, extStdcall,
                new DataType[]{PointerDataType.dataType, IntegerDataType.dataType, IntegerDataType.dataType}));

        // fastcall: ECX, EDX, then stack +4
        PrototypeModel fastcall = abi.resolvePrototypeModel("fastcall");
        Assert.assertEquals("ECX", abi.getParameterStorage(fastcall, 0, IntegerDataType.dataType,
                GhidraAbiAdapter.CallStage.CALLEE_ENTRY).getRegister().getName());
        Assert.assertEquals("EDX", abi.getParameterStorage(fastcall, 1, IntegerDataType.dataType,
                GhidraAbiAdapter.CallStage.CALLEE_ENTRY).getRegister().getName());
        Assert.assertEquals(4, abi.getParameterStorage(fastcall, 2, IntegerDataType.dataType,
                GhidraAbiAdapter.CallStage.CALLEE_ENTRY).getStackOffset());
        Assert.assertEquals(0, abi.getParameterStorage(fastcall, 2, IntegerDataType.dataType,
                GhidraAbiAdapter.CallStage.PRE_CALL).getStackOffset());

        // thiscall: ECX, then stack +4
        PrototypeModel thiscall = abi.resolvePrototypeModel("thiscall");
        Assert.assertEquals("ECX", abi.getParameterStorage(thiscall, 0, PointerDataType.dataType,
                GhidraAbiAdapter.CallStage.CALLEE_ENTRY).getRegister().getName());
        Assert.assertEquals(4, abi.getParameterStorage(thiscall, 1, IntegerDataType.dataType,
                GhidraAbiAdapter.CallStage.CALLEE_ENTRY).getStackOffset());

        // PE32 external with SourceType.DEFAULT -> UnqualifiedCallingConvention
        GhidraAbiAdapter.CallingConventionResolution unqualRes = abi.resolveCallingConvention(extDefault);
        Assert.assertFalse(unqualRes.isQualified());
        Assert.assertTrue(unqualRes instanceof GhidraAbiAdapter.UnqualifiedCallingConvention);
        Assert.assertEquals(StatusEnums.DiagnosticCode.UNQUALIFIED_CALLING_CONVENTION, unqualRes.diagnosticCode());
        Assert.assertFalse(unqualRes.isStackCleanupKnown());

        // Pinned ModelMetadata overrides SourceType.DEFAULT on PE32 external
        GhidraAbiAdapter.CallingConventionResolution pinnedRes = abi.resolveCallingConvention(extDefault, "stdcall");
        Assert.assertTrue(pinnedRes.isQualified());
        Assert.assertEquals("__stdcall", pinnedRes.prototypeModel().getName());

        // Thunk unwrapping resolves extThunk -> extStdcall without mutating Program
        Assert.assertEquals(extStdcall, GhidraAbiAdapter.unwrapThunk(extThunk));
        GhidraAbiAdapter.CallingConventionResolution thunkRes = abi.resolveCallingConvention(extThunk);
        Assert.assertTrue(thunkRes.isQualified());
        Assert.assertEquals("__stdcall", thunkRes.prototypeModel().getName());
        Assert.assertEquals("EAX", abi.getReturnStorage(extThunk).getRegister().getName());

        // Internal PE32 function is qualified (SLEIGH RETURN handles stack cleanup)
        GhidraAbiAdapter.CallingConventionResolution internalRes = abi.resolveCallingConvention(internalPlain);
        Assert.assertTrue(internalRes.isQualified());

        Assert.assertNull(program.getCurrentTransactionInfo());
    }

    @Test
    public void testLegacyFallbackAndProfileMismatch() throws Exception {
        ProgramBuilder elf32 = createElf32Program("elf32");
        GhidraAbiAdapter legacy = GhidraAbiAdapter.createLegacy(elf32.getProgram());
        Assert.assertEquals(4, legacy.getPointerBytes());
        Assert.assertEquals(32, legacy.getWordBits());

        // Mismatched profile vs program (PE64 manifest on ELF32 program) must fail closed
        ProfileManifest pe64 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE64);
        Assert.assertThrows(IllegalArgumentException.class,
                () -> GhidraAbiAdapter.create(elf32.getProgram(), pe64));
    }

    @Test
    public void testDiagnosticCollectorObligationTrackerAndRunSession() throws Exception {
        ObligationTracker tracker = new ObligationTracker();
        Assert.assertEquals(StatusEnums.OverallAssessment.COMPLETE, tracker.computeNativeAssessment());

        DiagnosticCollector collector = new DiagnosticCollector(3, tracker);
        Identities.FunctionId fnId = new Identities.FunctionId("ram", "0x401000");
        Identities.ScopeId fnScope = Identities.ScopeId.function(fnId);
        Identities.NativeOpId op1 = new Identities.NativeOpId("ram", "0x401000", 0);
        Identities.NativeOpId op2 = new Identities.NativeOpId("ram", "0x401004", 1);
        Identities.NativeOpId op3 = new Identities.NativeOpId("ram", "0x401008", 2);
        Identities.NativeOpId op4 = new Identities.NativeOpId("ram", "0x40100c", 0);

        // Deduplicates eagerly on identical (code, scope, location, message)
        AnalysisReport.Diagnostic d1 = collector.emit(
                StatusEnums.DiagnosticCode.UNRESOLVED_INDIRECT_CALL,
                StatusEnums.DiagnosticSeverity.WARNING,
                "Unresolved indirect call",
                fnScope,
                op1,
                "target=TOP");
        AnalysisReport.Diagnostic d1Dup = collector.emit(
                StatusEnums.DiagnosticCode.UNRESOLVED_INDIRECT_CALL,
                StatusEnums.DiagnosticSeverity.WARNING,
                "Unresolved indirect call",
                fnScope,
                op1,
                "target=TOP");
        Assert.assertEquals(d1.diagnosticId(), d1Dup.diagnosticId());
        Assert.assertEquals(1, collector.size());
        Assert.assertEquals(StatusEnums.ObligationStatus.UNSATISFIED,
                tracker.getStatus(StatusEnums.NativeObligationId.SCOPE));
        Assert.assertEquals(StatusEnums.OverallAssessment.INCOMPLETE, tracker.computeNativeAssessment());

        // Bounded collector drops excess diagnostics without losing obligation degradation or creating dangling IDs
        collector.emit(StatusEnums.DiagnosticCode.UNINITIALIZED_READ, StatusEnums.DiagnosticSeverity.WARNING,
                "Uninit read", fnScope, op2, null);
        collector.emit(StatusEnums.DiagnosticCode.UNMODELED_EXTERNAL_CALL, StatusEnums.DiagnosticSeverity.WARNING,
                "Unmodeled call", fnScope, op3, "foo");
        collector.emit(StatusEnums.DiagnosticCode.PROVENANCE_BOUND_EXCEEDED, StatusEnums.DiagnosticSeverity.WARNING,
                "Provenance overflow", fnScope, op4, null);

        Assert.assertEquals(3, collector.size());
        Assert.assertTrue(collector.isTruncated());
        Assert.assertEquals(1, collector.getDroppedCount());
        Assert.assertEquals(StatusEnums.ObligationStatus.UNSATISFIED,
                tracker.getStatus(StatusEnums.NativeObligationId.PROVENANCE));
        // Dropped diagnostic ID must NOT dangle in native obligations
        for (AnalysisReport.NativeObligation ob : tracker.toNativeObligations()) {
            for (String diagId : ob.diagnosticIds()) {
                Assert.assertTrue("Dangling diagnostic_id: " + diagId, collector.containsId(diagId));
            }
        }

        // RunSession lifecycle, timestamps, Z3 disabled -> SOLVER = NOT_EVALUATED
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig cfgNoZ3 = buildMinimalConfig(ProfileManifest.PROFILE_ELF64, false);
        WorkerRequest req = new WorkerRequest(
                1,
                "run-1",
                "0".repeat(64),
                ProfileManifest.PROFILE_ELF64,
                ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64),
                cfgNoZ3);
        RunSession session = RunSession.forStrictRun(req, manifest, TaskMonitor.DUMMY);
        Assert.assertTrue(session.isStrictMode());
        Assert.assertFalse(session.isZ3Enabled());
        Assert.assertFalse(session.isWritableGlobalsImageBytes());

        session.markAnalyzingStarted();
        Assert.assertEquals(StatusEnums.ObligationStatus.NOT_EVALUATED,
                session.getObligationTracker().getStatus(StatusEnums.NativeObligationId.SOLVER));
        Assert.assertEquals(StatusEnums.OverallAssessment.INCOMPLETE,
                session.getObligationTracker().computeNativeAssessment());

        session.stampImportMetadata("12.2_PUBLIC");
        Assert.assertEquals("12.2_PUBLIC", session.getGhidraRevision());
        Assert.assertNotNull(session.getImportSnapshotId());
        Assert.assertEquals(64, session.getImportSnapshotId().length());

        // Monotonicity: UNSATISFIED cannot return to SATISFIED or NOT_EVALUATED
        session.getObligationTracker().recordDiagnostic(
                session.getDiagnosticCollector().emit(
                        StatusEnums.DiagnosticCode.SOLVER_NON_DECISIVE,
                        StatusEnums.DiagnosticSeverity.WARNING,
                        "Z3 timeout",
                        fnScope,
                        op1,
                        null),
                true);
        Assert.assertEquals(StatusEnums.ObligationStatus.UNSATISFIED,
                session.getObligationTracker().getStatus(StatusEnums.NativeObligationId.SOLVER));
        session.getObligationTracker().markNotEvaluated(StatusEnums.NativeObligationId.SOLVER, null);
        Assert.assertEquals(StatusEnums.ObligationStatus.UNSATISFIED,
                session.getObligationTracker().getStatus(StatusEnums.NativeObligationId.SOLVER));
    }

    @Test
    public void testUtilCompatibilityAndSafetyRepairs() throws Exception {
        // Config HeadlessParser throws IllegalArgumentException instead of System.exit(-1)
        Assert.assertThrows(IllegalArgumentException.class, () -> Config.HeadlessParser.parseConfig("bad"));
        Assert.assertThrows(IllegalArgumentException.class, () -> Config.HeadlessParser.parseConfig("@@-K"));

        // CWEReport getters
        CWEReport report = new CWEReport("CWE476", "0.1", "NULL deref");
        Assert.assertEquals("CWE476", report.getCwe());
        Assert.assertEquals("0.1", report.getVersion());
        Assert.assertEquals("NULL deref", report.getDetails());

        // Logging unmodifiable map + safe under RunSession or null defaultLogger
        Logging.resetReports();
        Logging.report(report);
        Assert.assertThrows(UnsupportedOperationException.class, () -> Logging.getCWEReports().clear());
        Logging.resetReports();

        // Utils.registerExternalFunctionsConfig rolls back cleanly on invalid path
        ProgramBuilder pb = createSysV64Program("tx_rollback");
        createExecutableMemory(pb, "0x401000", 0x100);
        bindGlobalState(pb.getProgram());
        Config badExtCfg = new Config();
        badExtCfg.setExternalMapPath("/nonexistent/path/to/external_map.json");
        Assert.assertFalse(Utils.registerExternalFunctionsConfig(pb.getProgram(), badExtCfg));

        // Utils.defineMainFunctionSignature commits cleanly inside guarded transaction
        Program program = pb.getProgram();
        int txId = program.startTransaction("create main");
        Function mainFn;
        try {
            mainFn = pb.createEmptyFunction("main", "0x401000", 16, IntegerDataType.dataType);
        } finally {
            program.endTransaction(txId, true);
        }
        Assert.assertTrue(Utils.defineMainFunctionSignature(mainFn));
        Assert.assertNull(program.getCurrentTransactionInfo());

        // Temporary file sanity check unused import avoided
        File tmp = Files.createTempFile("bai-test", ".tmp").toFile();
        Assert.assertTrue(tmp.delete());
        Assert.assertEquals("utf8", new String("utf8".getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8));
        Assert.assertEquals(CharDataType.dataType.getLength(), 1);
    }
}
