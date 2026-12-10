package com.bai.worker;

import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.AnalysisReport.CapabilityStatus;
import com.bai.contract.AnalysisReport.DependenciesSection;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.EntryAssumptions;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.NativeObligation;
import com.bai.contract.AnalysisReport.NativeSection;
import com.bai.contract.AnalysisReport.ResolvedEntry;
import com.bai.contract.AnalysisReport.ScopeSection;
import com.bai.contract.ContractValidator;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.CallerMemoryAssumption;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EntryRegistersAssumption;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.StackPointerAssumption;
import com.bai.contract.StatusEnums.WritableGlobalsAssumption;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.WorkerCandidate;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Unit tests for {@link BoundedOutputStream}.
 */
public class BoundedOutputStreamTest {

    @Rule
    public final TemporaryFolder tempFolder = new TemporaryFolder();

    @Test
    public void testExactByteBoundarySingleAndMultiByteWrites() throws Exception {
        ByteArrayOutputStream delegate = new ByteArrayOutputStream();
        try (BoundedOutputStream out = new BoundedOutputStream(delegate, 5)) {
            Assert.assertEquals(5L, out.getMaxBytes());
            out.write('a');
            out.write(new byte[]{'b', 'c'});
            out.write(new byte[]{'x', 'd', 'e', 'y'}, 1, 2);
            Assert.assertEquals(5L, out.getBytesWritten());

            // Zero-length writes at exact boundary must succeed
            out.write(new byte[0]);
            out.write(new byte[]{'z'}, 0, 0);
            Assert.assertEquals(5L, out.getBytesWritten());

            // maxBytes + 1 must fail with ReportLimitExceededException without writing
            try {
                out.write('f');
                Assert.fail("Expected ReportLimitExceededException at maxBytes + 1");
            } catch (BoundedOutputStream.ReportLimitExceededException expected) {
                Assert.assertNotNull(expected.getMessage());
                Assert.assertEquals(5L, expected.getMaxBytes());
                Assert.assertEquals(6L, expected.getAttemptedTotalBytes());
            }
        }
        Assert.assertArrayEquals("abcde".getBytes(StandardCharsets.UTF_8), delegate.toByteArray());
    }

    @Test
    public void testZeroMaxBytesBoundary() throws Exception {
        ByteArrayOutputStream delegate = new ByteArrayOutputStream();
        try (BoundedOutputStream out = new BoundedOutputStream(delegate, 0L)) {
            out.write(new byte[0]);
            Assert.assertEquals(0L, out.getBytesWritten());
            try {
                out.write(0x41);
                Assert.fail("Expected ReportLimitExceededException for 1 byte on 0-byte limit");
            } catch (BoundedOutputStream.ReportLimitExceededException expected) {
                Assert.assertEquals(0L, expected.getMaxBytes());
                Assert.assertEquals(1L, expected.getAttemptedTotalBytes());
            }
        }
        Assert.assertEquals(0, delegate.size());
    }

    @Test
    public void testMultiByteOverflowDoesNotPartiallyWriteExceedingChunk() throws Exception {
        ByteArrayOutputStream delegate = new ByteArrayOutputStream();
        try (BoundedOutputStream out = new BoundedOutputStream(delegate, 10L)) {
            out.write("123456".getBytes(StandardCharsets.UTF_8));
            Assert.assertEquals(6L, out.getBytesWritten());

            try {
                out.write("78901".getBytes(StandardCharsets.UTF_8));
                Assert.fail("Expected ReportLimitExceededException when 6 + 5 > 10");
            } catch (BoundedOutputStream.ReportLimitExceededException expected) {
                Assert.assertEquals(10L, expected.getMaxBytes());
                Assert.assertEquals(11L, expected.getAttemptedTotalBytes());
            }

            Assert.assertEquals(6L, out.getBytesWritten());
            Assert.assertEquals("123456", delegate.toString(StandardCharsets.UTF_8));

            // Subsequent write fitting within remaining 4 bytes succeeds
            out.write("7890".getBytes(StandardCharsets.UTF_8));
            Assert.assertEquals(10L, out.getBytesWritten());
        }
        Assert.assertEquals("1234567890", delegate.toString(StandardCharsets.UTF_8));
    }

    @Test
    public void testConstructorAndBoundsAndStreamDelegation() throws Exception {
        try {
            new BoundedOutputStream(new ByteArrayOutputStream(), -1L);
            Assert.fail("Expected IllegalArgumentException for negative maxBytes");
        } catch (IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("maxBytes"));
        }

        AtomicBoolean flushed = new AtomicBoolean(false);
        AtomicBoolean closed = new AtomicBoolean(false);
        ByteArrayOutputStream trackingDelegate = new ByteArrayOutputStream() {
            @Override
            public void flush() throws IOException {
                flushed.set(true);
                super.flush();
            }

            @Override
            public void close() throws IOException {
                closed.set(true);
                super.close();
            }
        };

        BoundedOutputStream out = new BoundedOutputStream(trackingDelegate, 16L);
        try {
            out.write(new byte[]{1, 2, 3}, 2, 2);
            Assert.fail("Expected IndexOutOfBoundsException");
        } catch (IndexOutOfBoundsException expected) {
            Assert.assertEquals(0L, out.getBytesWritten());
        }
        out.flush();
        Assert.assertTrue(flushed.get());
        out.close();
        Assert.assertTrue(closed.get());
    }

    @Test
    public void testWriteCandidateAtomicallySuccessAndOverwritePath() throws Exception {
        Path workDir = tempFolder.newFolder("work-success").toPath();
        Path target = workDir.resolve("candidate.json");
        Files.writeString(target, "stale-previous-content", StandardCharsets.UTF_8);

        WorkerCandidate candidate = buildValidCandidate(List.of());
        byte[] serialized = StrictJsonCodec.writeCompactJson(candidate).getBytes(StandardCharsets.UTF_8);
        AtomicBoolean fallbackInvoked = new AtomicBoolean(false);

        BoundedOutputStream.writeCandidateAtomically(
                target,
                candidate,
                serialized.length,
                () -> {
                    fallbackInvoked.set(true);
                    return buildOverflowFallback(serialized.length);
                });

        Assert.assertFalse("Overflow fallback must not run when primary fits == maxBytes", fallbackInvoked.get());
        Assert.assertTrue(Files.isRegularFile(target));
        byte[] writtenBytes = Files.readAllBytes(target);
        Assert.assertEquals(serialized.length, writtenBytes.length);

        WorkerCandidate parsed = StrictJsonCodec.readValue(writtenBytes, WorkerCandidate.class);
        ContractValidator.validateWorkerCandidate(parsed);
        Assert.assertEquals(candidate, parsed);
        assertNoTempFiles(workDir);
    }

    @Test
    public void testWriteCandidateAtomicallyCompactReportLimitExceededFallback() throws Exception {
        Path workDir = tempFolder.newFolder("work-fallback").toPath();
        Path target = workDir.resolve("candidate.json");

        List<Diagnostic> manyDiags = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            String msg = "Diagnostic padding message #" + i + " for report_bytes overflow verification";
            String id = StatusEnums.computeDiagnosticId(
                    DiagnosticCode.UNCERTAIN_MEMORY_ALIAS, ScopeId.run(), null, msg);
            manyDiags.add(new Diagnostic(
                    id, DiagnosticCode.UNCERTAIN_MEMORY_ALIAS, DiagnosticSeverity.WARNING, msg, ScopeId.run(), null));
        }
        WorkerCandidate oversized = buildValidCandidate(manyDiags);
        long primarySize = StrictJsonCodec.writeCompactJson(oversized).getBytes(StandardCharsets.UTF_8).length;
        long cap = 2048L;
        Assert.assertTrue("Primary candidate should exceed cap", primarySize > cap);

        AtomicBoolean fallbackInvoked = new AtomicBoolean(false);
        BoundedOutputStream.writeCandidateAtomically(
                target,
                oversized,
                cap,
                () -> {
                    fallbackInvoked.set(true);
                    return BoundedOutputStream.createOverflowFallbackCandidate(
                            "12.2_PUBLIC", null, null, cap);
                });

        Assert.assertTrue("Overflow fallback supplier must be invoked", fallbackInvoked.get());
        Assert.assertTrue(Files.isRegularFile(target));
        byte[] writtenBytes = Files.readAllBytes(target);
        Assert.assertTrue("Fallback size must be <= cap", writtenBytes.length <= cap);
        Assert.assertTrue("Compact fallback must be < 4 KiB", writtenBytes.length < 4096);

        WorkerCandidate parsed = StrictJsonCodec.readValue(writtenBytes, WorkerCandidate.class);
        ContractValidator.validateWorkerCandidate(parsed);
        Assert.assertEquals(ExecutionOutcome.FAILED, parsed.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.REPORT_LIMIT_EXCEEDED, parsed.execution().reasonCode());
        Assert.assertNull(parsed.nativeSection());
        Assert.assertNull(parsed.dependencies());
        Assert.assertTrue(parsed.slices().isEmpty());
        Assert.assertTrue(parsed.checkers().isEmpty());
        Assert.assertFalse(parsed.diagnostics().isEmpty());
        Assert.assertEquals(DiagnosticCode.RESOURCE_LIMIT_EXCEEDED, parsed.diagnostics().get(0).code());
        assertNoTempFiles(workDir);
    }

    @Test
    public void testWriteCandidateAtomicallyFailsWhenFallbackAlsoExceedsMaxBytes() throws Exception {
        Path workDir = tempFolder.newFolder("work-double-overflow").toPath();
        Path newTarget = workDir.resolve("missing-candidate.json");
        Path existingTarget = workDir.resolve("existing-candidate.json");
        Files.writeString(existingTarget, "{\"keep\":\"intact\"}", StandardCharsets.UTF_8);

        WorkerCandidate primary = buildValidCandidate(List.of());
        long tinyCap = 32L;

        try {
            BoundedOutputStream.writeCandidateAtomically(
                    newTarget,
                    primary,
                    tinyCap,
                    () -> buildOverflowFallback(tinyCap));
            Assert.fail("Expected ReportLimitExceededException when fallback exceeds tinyCap");
        } catch (BoundedOutputStream.ReportLimitExceededException expected) {
            Assert.assertEquals(tinyCap, expected.getMaxBytes());
        }
        Assert.assertFalse("Target must not be created when fallback overflows", Files.exists(newTarget));

        try {
            BoundedOutputStream.writeCandidateAtomically(
                    existingTarget,
                    primary,
                    tinyCap,
                    () -> buildOverflowFallback(tinyCap));
            Assert.fail("Expected ReportLimitExceededException when fallback exceeds tinyCap");
        } catch (BoundedOutputStream.ReportLimitExceededException expected) {
            Assert.assertEquals(tinyCap, expected.getMaxBytes());
        }
        Assert.assertEquals(
                "Pre-existing target content must remain untouched on fallback overflow",
                "{\"keep\":\"intact\"}",
                Files.readString(existingTarget, StandardCharsets.UTF_8));
        assertNoTempFiles(workDir);
    }

    @Test
    public void testWriteCandidateAtomicallyRejectsDirectoryTarget() throws Exception {
        Path dirTarget = tempFolder.newFolder("dir-as-target").toPath();
        WorkerCandidate candidate = buildValidCandidate(List.of());
        try {
            BoundedOutputStream.writeCandidateAtomically(
                    dirTarget, candidate, 65536L, () -> buildOverflowFallback(65536L));
            Assert.fail("Expected IOException when target is a directory");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("directory"));
        }
    }

    @Test
    public void testReportLimitExceededExceptionMessageConstructorAndGetters() {
        BoundedOutputStream.ReportLimitExceededException ex =
                new BoundedOutputStream.ReportLimitExceededException("custom limit error", 128L, 256L);
        Assert.assertEquals("custom limit error", ex.getMessage());
        Assert.assertEquals(128L, ex.getMaxBytes());
        Assert.assertEquals(256L, ex.getAttemptedTotalBytes());
    }

    @Test
    public void testWriteCandidateAtomicallyRejectsNegativeMaxBytes() throws Exception {
        Path workDir = tempFolder.newFolder("work-neg-max").toPath();
        Path target = workDir.resolve("candidate.json");
        WorkerCandidate candidate = buildValidCandidate(List.of());
        try {
            BoundedOutputStream.writeCandidateAtomically(
                    target, candidate, -1L, () -> buildOverflowFallback(0L));
            Assert.fail("Expected IllegalArgumentException for negative maxBytes");
        } catch (IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage().contains("maxBytes"));
        }
    }

    @Test
    public void testWriteCandidateAtomicallyRejectsSymlinkTarget() throws Exception {
        Path workDir = tempFolder.newFolder("work-symlink").toPath();
        Path realTarget = workDir.resolve("real.json");
        Files.writeString(realTarget, "{}", StandardCharsets.UTF_8);
        Path linkTarget = workDir.resolve("link-candidate.json");
        Files.createSymbolicLink(linkTarget, realTarget);

        WorkerCandidate candidate = buildValidCandidate(List.of());
        try {
            BoundedOutputStream.writeCandidateAtomically(
                    linkTarget, candidate, 65536L, () -> buildOverflowFallback(65536L));
            Assert.fail("Expected IOException when target is a symbolic link");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("symlink"));
        }
    }

    @Test
    public void testWriteCandidateAtomicallyRejectsMissingOrNonDirectoryParent() throws Exception {
        Path workDir = tempFolder.newFolder("work-bad-parent").toPath();
        WorkerCandidate candidate = buildValidCandidate(List.of());

        Path missingParentTarget = workDir.resolve("missing-subdir/candidate.json");
        try {
            BoundedOutputStream.writeCandidateAtomically(
                    missingParentTarget, candidate, 65536L, () -> buildOverflowFallback(65536L));
            Assert.fail("Expected IOException when parent directory does not exist");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("parent directory"));
        }

        Path regularFileParent = workDir.resolve("regular-file");
        Files.writeString(regularFileParent, "not a directory", StandardCharsets.UTF_8);
        Path fileParentTarget = regularFileParent.resolve("candidate.json");
        try {
            BoundedOutputStream.writeCandidateAtomically(
                    fileParentTarget, candidate, 65536L, () -> buildOverflowFallback(65536L));
            Assert.fail("Expected IOException when parent is a regular file");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("parent directory"));
        }
    }

    @Test
    public void testWriteCandidateAtomicallyThrowsWhenFallbackSupplierReturnsNull() throws Exception {
        Path workDir = tempFolder.newFolder("work-null-fallback").toPath();
        Path target = workDir.resolve("candidate.json");
        WorkerCandidate candidate = buildValidCandidate(List.of());

        try {
            BoundedOutputStream.writeCandidateAtomically(target, candidate, 64L, () -> null);
            Assert.fail("Expected IOException when overflowFallbackSupplier returns null");
        } catch (IOException expected) {
            Assert.assertTrue(expected.getMessage().contains("overflowFallbackSupplier returned null"));
            Assert.assertTrue(expected.getCause() instanceof BoundedOutputStream.ReportLimitExceededException);
        }
        Assert.assertFalse(Files.exists(target));
        assertNoTempFiles(workDir);
    }

    private static void assertNoTempFiles(Path dir) throws IOException {
        try (Stream<Path> entries = Files.list(dir)) {
            List<String> leftovers = entries
                    .map(p -> p.getFileName().toString())
                    .filter(name -> name.endsWith(".tmp"))
                    .toList();
            Assert.assertTrue("Expected zero leftover .tmp files, found: " + leftovers, leftovers.isEmpty());
        }
    }

    private static WorkerCandidate buildOverflowFallback(long maxBytes) {
        String msg = "WorkerCandidate exceeded limits.report_bytes=" + maxBytes;
        String diagId = StatusEnums.computeDiagnosticId(
                DiagnosticCode.RESOURCE_LIMIT_EXCEEDED, ScopeId.run(), null, msg);
        return new WorkerCandidate(
                1,
                "12.2_PUBLIC",
                null,
                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.REPORT_LIMIT_EXCEEDED),
                null,
                null,
                null,
                List.of(),
                List.of(),
                List.of(new Diagnostic(
                        diagId,
                        DiagnosticCode.RESOURCE_LIMIT_EXCEEDED,
                        DiagnosticSeverity.ERROR,
                        msg,
                        ScopeId.run(),
                        null)));
    }

    private static WorkerCandidate buildValidCandidate(List<Diagnostic> diagnostics) {
        List<NativeObligation> obligations = new ArrayList<>();
        for (NativeObligationId id : NativeObligationId.values()) {
            obligations.add(new NativeObligation(id, ObligationStatus.SATISFIED, List.of()));
        }
        List<CapabilityStatus> capabilities = new ArrayList<>();
        for (CapabilityId id : CapabilityId.values()) {
            capabilities.add(new CapabilityStatus(
                    id, false, false, "unrequested", ComponentAssessment.NOT_EVALUATED, List.of()));
        }
        FunctionId entryFn = new FunctionId("ram", "0x401000");
        ScopeSection scope = new ScopeSection(
                new EntryPoint("ram", "0x401000"),
                new ResolvedEntry(entryFn, "0x401000", null),
                ProfileManifest.PROFILE_ELF64,
                new EntryAssumptions(
                        EntryMode.GENERIC,
                        EntryRegistersAssumption.TOP,
                        CallerMemoryAssumption.TOP,
                        WritableGlobalsAssumption.TOP,
                        StackPointerAssumption.LOCAL_BASE),
                List.of());
        NativeSection nativeSection = new NativeSection(
                OverallAssessment.COMPLETE,
                obligations,
                List.of("COPY"),
                List.of("COPY"),
                1,
                1,
                0);
        DependenciesSection deps = new DependenciesSection(OverallAssessment.COMPLETE, capabilities);
        String snapshotId = StatusEnums.computeImportSnapshotId(
                "0".repeat(64), "1".repeat(64), "12.2_PUBLIC");
        return new WorkerCandidate(
                1,
                "12.2_PUBLIC",
                snapshotId,
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED),
                scope,
                nativeSection,
                deps,
                List.of(),
                List.of(),
                diagnostics);
    }
}
