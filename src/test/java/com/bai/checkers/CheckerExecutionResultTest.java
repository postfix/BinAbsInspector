package com.bai.checkers;

import com.bai.contract.AnalysisReport;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EvidenceKind;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests covering {@link CheckerExecutionResult} validation, assessment-gated observation
 * clearing, canonical deduplication, comparator tie-breakers, and {@link CheckerExecutionResult#toReportEntry()}.
 */
public class CheckerExecutionResultTest {

    private static CheckerDescriptor sampleDescriptor() {
        return new CheckerDescriptor(
                "exec_res_checker",
                "2.0",
                "desc",
                CheckerDescriptor.ALL_PROFILES,
                EnumSet.of(CapabilityId.S01),
                false,
                "default-note");
    }

    private static AnalysisReport.Observation obs(
            String id,
            EvidenceKind kind,
            NativeOpId loc,
            ContextId ctx,
            String key,
            List<String> diagIds) {
        return new AnalysisReport.Observation(
                id, kind, null, loc, ctx, key, "msg-" + key, diagIds);
    }

    private static AnalysisReport.Diagnostic diag(String id, DiagnosticCode code) {
        return new AnalysisReport.Diagnostic(
                id, code, DiagnosticSeverity.WARNING, "diag-" + id, ScopeId.run(), null);
    }

    @Test
    public void testValidationAndNullOrEmptyCollections() {
        CheckerDescriptor desc = sampleDescriptor();
        Assert.assertThrows(NullPointerException.class, () -> new CheckerExecutionResult(
                null, ComponentAssessment.COMPLETE, List.of(), List.of(), null, 0L));
        Assert.assertThrows(NullPointerException.class, () -> new CheckerExecutionResult(
                desc, null, List.of(), List.of(), null, 0L));
        Assert.assertThrows(IllegalArgumentException.class, () -> new CheckerExecutionResult(
                desc, ComponentAssessment.COMPLETE, List.of(), List.of(), null, -1L));

        CheckerExecutionResult nullLists = new CheckerExecutionResult(
                desc, ComponentAssessment.COMPLETE, null, null, null, 0L);
        Assert.assertEquals("exec_res_checker", nullLists.checkerId());
        Assert.assertEquals("2.0", nullLists.version());
        Assert.assertTrue(nullLists.observations().isEmpty());
        Assert.assertTrue(nullLists.diagnostics().isEmpty());
        Assert.assertTrue(nullLists.diagnosticIds().isEmpty());

        CheckerExecutionResult emptyLists = new CheckerExecutionResult(
                desc, ComponentAssessment.INCOMPLETE, List.of(), List.of(), "note", 5L);
        Assert.assertTrue(emptyLists.observations().isEmpty());
        Assert.assertTrue(emptyLists.diagnostics().isEmpty());
        Assert.assertEquals(5L, emptyLists.durationMs());
    }

    @Test
    public void testNotEvaluatedAndErrorClearObservationsWhileKeepingDiagnostics() {
        CheckerDescriptor desc = sampleDescriptor();
        NativeOpId op = new NativeOpId("ram", "0x401000", 0);
        AnalysisReport.Observation o = obs("OBS-1", EvidenceKind.OBSERVATION, op, null, "K1", List.of());
        AnalysisReport.Diagnostic d = diag("DIAG-1", DiagnosticCode.CHECKER_PREREQUISITE_UNMET);

        CheckerExecutionResult notEval = new CheckerExecutionResult(
                desc, ComponentAssessment.NOT_EVALUATED, List.of(o), List.of(d), "unmet", 1L);
        Assert.assertTrue(notEval.observations().isEmpty());
        Assert.assertEquals(List.of(d), notEval.diagnostics());

        CheckerExecutionResult err = new CheckerExecutionResult(
                desc, ComponentAssessment.ERROR, List.of(o), List.of(d), "err", 2L);
        Assert.assertTrue(err.observations().isEmpty());
        Assert.assertEquals(List.of(d), err.diagnostics());
    }

    @Test
    public void testDeduplicationDiagnosticMergingOrderingAndReportEntry() {
        CheckerDescriptor desc = sampleDescriptor();
        FunctionId fnId = new FunctionId("ram", "0x401000");
        ContextId ctxA = new ContextId(fnId, List.of("0x400500"));
        ContextId ctxB = new ContextId(fnId, List.of("0x400600"));
        NativeOpId op1 = new NativeOpId("ram", "0x401000", 0);
        NativeOpId op2 = new NativeOpId("ram", "0x401004", 0);

        // Duplicate observation IDs: first has DIAG-2, second adds DIAG-1 (triggers merge), third has DIAG-1 (no-op)
        AnalysisReport.Observation dup1 = obs(
                "OBS-DUP", EvidenceKind.OBSERVATION, op1, ctxA, "KEY_A", List.of("DIAG-2", "DIAG-2"));
        AnalysisReport.Observation dup2NewDiag = obs(
                "OBS-DUP", EvidenceKind.OBSERVATION, op1, ctxA, "KEY_A", List.of("DIAG-1"));
        AnalysisReport.Observation dup3SameSubset = obs(
                "OBS-DUP", EvidenceKind.OBSERVATION, op1, ctxA, "KEY_A", List.of("DIAG-1"));

        // Distinct observations testing all OBSERVATION_ORDER tie-breakers
        AnalysisReport.Observation nullCtx = obs(
                "OBS-NULL-CTX", EvidenceKind.OBSERVATION, op1, null, "KEY_Z", List.of());
        AnalysisReport.Observation indetCtxA = obs(
                "OBS-INDET", EvidenceKind.INDETERMINATE, op1, ctxA, "KEY_Z", List.of());
        AnalysisReport.Observation keyBCtxA = obs(
                "OBS-KEY-B", EvidenceKind.OBSERVATION, op1, ctxA, "KEY_B", List.of());
        AnalysisReport.Observation ctxBObs = obs(
                "OBS-CTX-B", EvidenceKind.OBSERVATION, op1, ctxB, "KEY_A", List.of());
        AnalysisReport.Observation laterLoc = obs(
                "OBS-OP2", EvidenceKind.OBSERVATION, op2, null, "KEY_A", List.of());

        List<AnalysisReport.Observation> rawObs = Arrays.asList(
                laterLoc,
                null,
                ctxBObs,
                keyBCtxA,
                dup1,
                indetCtxA,
                nullCtx,
                dup2NewDiag,
                dup3SameSubset);

        AnalysisReport.Diagnostic d1 = diag("DIAG-B", DiagnosticCode.UNINITIALIZED_READ);
        AnalysisReport.Diagnostic d2 = diag("DIAG-A", DiagnosticCode.UNINITIALIZED_READ);
        AnalysisReport.Diagnostic d2Dup = diag("DIAG-A", DiagnosticCode.UNINITIALIZED_READ);
        AnalysisReport.Diagnostic d3 = diag("DIAG-Z", DiagnosticCode.CHECKER_EXCEPTION);
        List<AnalysisReport.Diagnostic> rawDiags = Arrays.asList(d1, null, d3, d2, d2Dup);

        CheckerExecutionResult result = new CheckerExecutionResult(
                desc, ComponentAssessment.INCOMPLETE, rawObs, rawDiags, "scoped-note", 42L);

        Assert.assertEquals(6, result.observations().size());
        Assert.assertEquals("OBS-NULL-CTX", result.observations().get(0).observationId());
        Assert.assertEquals("OBS-INDET", result.observations().get(1).observationId());
        Assert.assertEquals("OBS-DUP", result.observations().get(2).observationId());
        Assert.assertEquals(List.of("DIAG-1", "DIAG-2"), result.observations().get(2).diagnosticIds());
        Assert.assertEquals("OBS-KEY-B", result.observations().get(3).observationId());
        Assert.assertEquals("OBS-CTX-B", result.observations().get(4).observationId());
        Assert.assertEquals("OBS-OP2", result.observations().get(5).observationId());

        // DIAGNOSTIC_ORDER sorts by code().name() (CHECKER_EXCEPTION < UNINITIALIZED_READ), then diagnosticId
        Assert.assertEquals(3, result.diagnostics().size());
        Assert.assertEquals("DIAG-Z", result.diagnostics().get(0).diagnosticId());
        Assert.assertEquals("DIAG-A", result.diagnostics().get(1).diagnosticId());
        Assert.assertEquals("DIAG-B", result.diagnostics().get(2).diagnosticId());
        Assert.assertEquals(List.of("DIAG-A", "DIAG-B", "DIAG-Z"), result.diagnosticIds());

        AnalysisReport.CheckerResultEntry entry = result.toReportEntry();
        Assert.assertEquals("exec_res_checker", entry.checkerId());
        Assert.assertEquals("2.0", entry.version());
        Assert.assertEquals(ComponentAssessment.INCOMPLETE, entry.assessment());
        Assert.assertEquals("scoped-note", entry.scopeNote());
        Assert.assertEquals(List.of("DIAG-A", "DIAG-B", "DIAG-Z"), entry.diagnosticIds());
        Assert.assertEquals(result.observations(), entry.observations());
    }
}
