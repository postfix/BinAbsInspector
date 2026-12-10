package com.bai.checkers;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.dep.DependencyGraph;
import com.bai.dep.SliceService.SliceRequest;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FinalizedOpFact.FactKind;
import com.bai.util.RunSession;
import com.bai.util.X86ProgramTestBase;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests covering all branches of {@link CheckerContext}: null/edge constructor paths,
 * graph and slice lookups, scope attribution, observation/diagnostic builders and emitters,
 * and interim {@link CheckerExecutionResult} assessment rollup.
 */
public class CheckerContextTest extends X86ProgramTestBase {

    private static CheckerDescriptor sampleDescriptor(String scopeNote) {
        return new CheckerDescriptor(
                "ctx_checker",
                "1.0",
                "desc",
                CheckerDescriptor.ALL_PROFILES,
                EnumSet.of(CapabilityId.S01),
                true,
                scopeNote);
    }

    private static RunSession newSession() {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig cfg = new AnalysisConfig(
                1,
                ProfileManifest.PROFILE_ELF64,
                new AnalysisConfig.EntryPoint("ram", "0x401000"),
                EntryMode.GENERIC,
                List.of("ctx_checker"),
                List.of(),
                manifest.defaults().analysis(),
                manifest.defaults().limits());
        return RunSession.create(manifest, cfg, true, TaskMonitor.DUMMY);
    }

    @Test
    public void testConvenienceConstructorNullLookupNullTriggersAndFallbackToResult() {
        CheckerDescriptor desc = sampleDescriptor("default-note");
        CheckerContext ctx = new CheckerContext(desc, null, null);

        Assert.assertEquals(desc, ctx.descriptor());
        Assert.assertNull(ctx.nativeFacts());
        Assert.assertNull(ctx.runSession());
        Assert.assertNull(ctx.profileManifest());
        Assert.assertTrue(ctx.dependencyGraph(null).isEmpty());
        Assert.assertTrue(ctx.dependencyGraph(ScopeId.run()).isEmpty());
        Assert.assertTrue(ctx.isRunWideScopeAccessed());
        Assert.assertTrue(ctx.matchedTriggers().isEmpty());
        Assert.assertTrue(ctx.triggerSliceRequests(null).isEmpty());
        Assert.assertTrue(ctx.triggerSliceRequests(FinalizedOpFact.builder(FactKind.PCODE_OP).build()).isEmpty());
        Assert.assertTrue(ctx.allTriggerSliceRequests().isEmpty());
        Assert.assertTrue(ctx.frozenSliceResult(null).isEmpty());
        Assert.assertFalse(ctx.opFactsStreamed());
        ctx.markOpFactsStreamed();
        Assert.assertTrue(ctx.opFactsStreamed());

        CheckerExecutionResult res = ctx.toResult(null);
        Assert.assertEquals(ComponentAssessment.COMPLETE, res.assessment());
        Assert.assertEquals("default-note", res.scopeNote());

        CheckerContext noDescCtx = new CheckerContext(null, null, null);
        Assert.assertThrows(NullPointerException.class, () -> noDescCtx.toResult(null));
    }

    @Test
    public void testGraphLookupSliceResultsTriggerMapAndAssessmentRollup() {
        CheckerDescriptor desc = sampleDescriptor("desc-note");
        RunSession session = newSession();
        FunctionId fnId = new FunctionId("ram", "0x401000");
        ScopeId fnScope = ScopeId.function(fnId);
        ScopeId otherScope = ScopeId.function(new FunctionId("ram", "0x402000"));
        NativeOpId op1 = new NativeOpId("ram", "0x401000", 0);
        NativeOpId op2 = new NativeOpId("ram", "0x401004", 0);

        SliceRequest reqComplete = new SliceRequest(
                "req-c", "ctx_checker", op1, fnScope, SliceDirection.BACKWARD, SliceRelations.DATA, null);
        SliceRequest reqIncomplete = new SliceRequest(
                "req-i", "ctx_checker", op1, fnScope, SliceDirection.FORWARD, SliceRelations.DATA, null);
        SliceRequest reqMissing = new SliceRequest(
                "req-m", "ctx_checker", op2, otherScope, SliceDirection.BACKWARD, SliceRelations.CONTROL, null);

        Map<SliceRequest, AnalysisReport.SliceResultEntry> sliceMap = new HashMap<>();
        sliceMap.put(reqComplete, new AnalysisReport.SliceResultEntry(
                "req-c", op1, SliceDirection.BACKWARD, SliceRelations.DATA, fnScope,
                ComponentAssessment.COMPLETE, List.of(op1), List.of(), List.of()));
        sliceMap.put(reqIncomplete, new AnalysisReport.SliceResultEntry(
                "req-i", op1, SliceDirection.FORWARD, SliceRelations.DATA, fnScope,
                ComponentAssessment.INCOMPLETE, List.of(op1), List.of(), List.of("DIAG-SLICE-1")));

        Map<NativeOpId, List<SliceRequest>> reqsByOp = new HashMap<>();
        reqsByOp.put(null, List.of(reqComplete));
        reqsByOp.put(op2, null);
        reqsByOp.put(op1, List.of(reqComplete, reqIncomplete));

        FinalizedOpFact trig1 = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(op1)
                .scopeId(fnScope)
                .build();
        FinalizedOpFact trigOther = FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(op2)
                .build();

        AnalysisReport.Diagnostic graphDiag = new AnalysisReport.Diagnostic(
                "DIAG-GRAPH-1", DiagnosticCode.UNCERTAIN_MEMORY_ALIAS, DiagnosticSeverity.WARNING,
                "Incomplete graph", otherScope, op2);
        DependencyGraph completeGraph = new DependencyGraph(fnScope, List.of(), Set.of(op1), true, List.of());
        DependencyGraph incompleteGraph = new DependencyGraph(
                otherScope, List.of(), Set.of(op2), false, List.of(graphDiag));

        CheckerContext ctx = new CheckerContext(
                desc,
                null,
                session,
                scope -> {
                    if (fnScope.equals(scope)) {
                        return Optional.of(completeGraph);
                    }
                    if (otherScope.equals(scope)) {
                        return Optional.of(incompleteGraph);
                    }
                    return null;
                },
                sliceMap,
                List.of(trig1),
                reqsByOp);

        Assert.assertEquals(session.getProfileManifest(), ctx.profileManifest());
        Assert.assertEquals(List.of(trig1), ctx.matchedTriggers());
        Assert.assertEquals(List.of(reqComplete, reqIncomplete), ctx.triggerSliceRequests(trig1));
        Assert.assertTrue(ctx.triggerSliceRequests(trigOther).isEmpty());
        Assert.assertEquals(List.of(reqComplete, reqIncomplete), ctx.allTriggerSliceRequests());

        // Lookup returning null from graphLookup is safely treated as empty
        Assert.assertTrue(ctx.dependencyGraph(ScopeId.function(new FunctionId("ram", "0x403000"))).isEmpty());
        // Complete graph keeps flags false
        Assert.assertTrue(ctx.dependencyGraph(fnScope).isPresent());
        Assert.assertFalse(ctx.isIncompleteDependencyObserved());

        // Complete slice lookup
        Assert.assertTrue(ctx.frozenSliceResult(reqComplete).isPresent());
        Assert.assertFalse(ctx.isIncompleteSliceObserved());
        Assert.assertFalse(ctx.isMissingSliceObserved());

        // Incomplete slice lookup
        Assert.assertTrue(ctx.frozenSliceResult(reqIncomplete).isPresent());
        Assert.assertTrue(ctx.isIncompleteSliceObserved());
        Assert.assertTrue(ctx.dependencyDiagnosticIds().contains("DIAG-SLICE-1"));

        // Missing slice lookup
        Assert.assertTrue(ctx.frozenSliceResult(reqMissing).isEmpty());
        Assert.assertTrue(ctx.isMissingSliceObserved());
        Assert.assertEquals(
                Set.of(reqComplete, reqIncomplete, reqMissing),
                ctx.accessedSliceRequests());

        // Incomplete graph lookup emits diagnostic and marks incompleteDependencyObserved
        Assert.assertTrue(ctx.dependencyGraph(otherScope).isPresent());
        Assert.assertTrue(ctx.isIncompleteDependencyObserved());
        Assert.assertTrue(ctx.dependencyDiagnosticIds().contains("DIAG-GRAPH-1"));
        Assert.assertEquals(List.of(graphDiag), ctx.emittedDiagnostics());

        ctx.setCustomScopeNote("custom-note");
        Assert.assertEquals("custom-note", ctx.customScopeNote());
        CheckerExecutionResult interim = ctx.toResult(sampleDescriptor("ignored"));
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, interim.assessment());
        Assert.assertEquals("custom-note", interim.scopeNote());

        ctx.clearBufferedEmissions();
        Assert.assertTrue(ctx.emittedDiagnostics().isEmpty());
        Assert.assertTrue(ctx.emittedObservations().isEmpty());

        // Separate contexts isolating incompleteSliceObserved and missingSliceObserved in toResult()
        CheckerContext sliceIncompOnly = new CheckerContext(
                desc, null, session, null, Map.of(reqIncomplete, sliceMap.get(reqIncomplete)), null, null);
        Assert.assertTrue(sliceIncompOnly.frozenSliceResult(reqIncomplete).isPresent());
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, sliceIncompOnly.toResult(desc).assessment());

        CheckerContext sliceMissingOnly = new CheckerContext(desc, null, session);
        Assert.assertTrue(sliceMissingOnly.frozenSliceResult(reqMissing).isEmpty());
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, sliceMissingOnly.toResult(desc).assessment());
    }

    @Test
    public void testScopeRecordingBuildersEmittersAndIndeterminateAssessment() throws Exception {
        ProgramBuilder pb = createSysV64Program("ctx_scope_test");
        createExecutableMemory(pb, "0x401000", 0x1000);
        Program program = pb.getProgram();
        bindGlobalState(program);
        Function fn;
        int tx = program.startTransaction("fn");
        try {
            fn = pb.createEmptyFunction("fn_a", "0x401000", 16, IntegerDataType.dataType);
        } finally {
            program.endTransaction(tx, true);
        }
        program.clearUndo();

        Context realCtx = Context.getEntryContext(fn);
        realCtx.initContext(new AbsEnv(), false);
        Context mockNullFnCtx = mock(Context.class);
        when(mockNullFnCtx.getFunction()).thenReturn(null);

        CheckerDescriptor desc = sampleDescriptor(null);
        CheckerContext ctx = new CheckerContext(desc, null, newSession());

        // recordAccessedScope(null) & recordScopeFromFact variants
        ctx.recordAccessedScope(null);
        ctx.recordScopeFromFact(null);
        ctx.recordScopeFromFact(FinalizedOpFact.builder(FactKind.PCODE_OP).build());
        Assert.assertTrue(ctx.accessedScopes().isEmpty());

        // context with null function falls through to fact.function()
        ctx.recordScopeFromFact(FinalizedOpFact.builder(FactKind.PCODE_OP)
                .context(mockNullFnCtx)
                .function(fn)
                .build());
        FunctionId fnId = new FunctionId("ram", "0x401000");
        Assert.assertTrue(ctx.accessedScopes().contains(ScopeId.function(fnId)));

        // real context records CONTEXT scope
        ctx.recordScopeFromFact(FinalizedOpFact.builder(FactKind.PCODE_OP)
                .context(realCtx)
                .build());
        ContextId ctxId = new ContextId(fnId, List.of());
        Assert.assertTrue(ctx.accessedScopes().contains(ScopeId.context(ctxId)));

        // emitObservation branches: contextId != null, FunctionId location, NativeOpId location
        CheckerContext obsCtx = new CheckerContext(null, null, null);
        Assert.assertThrows(NullPointerException.class, () -> obsCtx.emitObservation(null));
        Assert.assertThrows(NullPointerException.class, () -> obsCtx.emitDiagnostic(null));
        Assert.assertThrows(NullPointerException.class,
                () -> obsCtx.buildObservation(null, null, null, fnId, null, "K", "M", null));
        Assert.assertThrows(NullPointerException.class,
                () -> obsCtx.buildObservation(EvidenceKind.OBSERVATION, null, null, null, null, "K", "M", null));
        Assert.assertThrows(NullPointerException.class,
                () -> obsCtx.buildObservation(EvidenceKind.OBSERVATION, null, null, fnId, null, null, "M", null));

        // Null descriptor -> "unknown"/"0.1"; blank cwe + blank ruleTag -> falls back to checkerId; blank msg -> targetKey
        AnalysisReport.Observation obsFallback = obsCtx.buildObservation(
                EvidenceKind.INDETERMINATE, "  ", " ", fnId, null, "TARG", "  ", null);
        Assert.assertNull(obsFallback.cwe());
        Assert.assertEquals("TARG", obsFallback.message());
        Assert.assertTrue(obsFallback.canonicalEvidenceKey().contains("|unknown|TARG"));
        obsCtx.emitObservation(obsFallback);
        Assert.assertTrue(obsCtx.accessedScopes().contains(ScopeId.function(fnId)));

        NativeOpId opId = new NativeOpId("ram", "0x401000", 0);
        AnalysisReport.Observation obsWithCtx = obsCtx.buildObservation(
                EvidenceKind.OBSERVATION, "CWE-190", "IGNORED_TAG", opId, ctxId, "K2", "msg", List.of("D2", "D1", "D2"));
        Assert.assertEquals("CWE-190", obsWithCtx.cwe());
        Assert.assertEquals(List.of("D1", "D2"), obsWithCtx.diagnosticIds());
        obsCtx.emitObservation(obsWithCtx);
        Assert.assertTrue(obsCtx.accessedScopes().contains(ScopeId.context(ctxId)));

        // Non-FunctionId location and null contextId
        AnalysisReport.Observation obsOpOnly = obsCtx.buildObservation(
                EvidenceKind.OBSERVATION, null, "RULE", opId, null, "K3", null, List.of());
        Assert.assertEquals("K3", obsOpOnly.message());
        obsCtx.emitObservation(obsOpOnly);
        Assert.assertEquals(3, obsCtx.emittedObservations().size());

        // emitDiagnostic with null scopeId and blank message
        AnalysisReport.Diagnostic manualDiag = new AnalysisReport.Diagnostic(
                "DIAG-MANUAL", DiagnosticCode.CHECKER_EXCEPTION, DiagnosticSeverity.INFO, "manual", null, null);
        obsCtx.emitDiagnostic(manualDiag);
        AnalysisReport.Diagnostic autoDiag = obsCtx.emitDiagnostic(
                DiagnosticCode.CHECKER_PREREQUISITE_UNMET, DiagnosticSeverity.WARNING, "   ", null, opId);
        Assert.assertEquals(DiagnosticCode.CHECKER_PREREQUISITE_UNMET.name(), autoDiag.message());
        Assert.assertEquals(ScopeId.run(), autoDiag.scopeId());
        Assert.assertTrue(obsCtx.isRunWideScopeAccessed());

        AnalysisReport.Diagnostic explicitDiag = obsCtx.emitDiagnostic(
                DiagnosticCode.UNINITIALIZED_READ, DiagnosticSeverity.WARNING, null, ScopeId.function(fnId), fnId);
        Assert.assertEquals(DiagnosticCode.UNINITIALIZED_READ.name(), explicitDiag.message());
        Assert.assertEquals(3, obsCtx.emittedDiagnostics().size());

        // INDETERMINATE observation triggers ComponentAssessment.INCOMPLETE
        CheckerExecutionResult indetResult = obsCtx.toResult(desc);
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, indetResult.assessment());
    }
}
