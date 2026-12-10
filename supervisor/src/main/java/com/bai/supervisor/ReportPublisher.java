package com.bai.supervisor;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.Resources;
import com.bai.contract.ContractValidator;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.WorkerCandidate;
import com.networknt.schema.Error;
import com.networknt.schema.InputFormat;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Validates untrusted {@link WorkerCandidate} payloads, merges supervisor-authored metadata into
 * {@link AnalysisReport}, validates against Draft 2020-12 schemas and {@link ContractValidator},
 * enforces {@code limits.report_bytes}, and atomically publishes the report to {@code --output}.
 */
public final class ReportPublisher {

    public static final long DEFAULT_FALLBACK_REPORT_BYTES = 65536L;
    private static final String CONFIG_SCHEMA = "schemas/analysis-config-v1.schema.json";
    private static final String CANDIDATE_SCHEMA = "schemas/worker-candidate-v1.schema.json";
    private static final String REPORT_SCHEMA = "schemas/analysis-report-v1.schema.json";

    private static final SchemaRegistry SCHEMA_REGISTRY =
            SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);

    /**
     * Exception thrown when a candidate or report exceeds {@code limits.report_bytes}.
     */
    public static final class ReportLimitExceededException extends IllegalArgumentException {
        public ReportLimitExceededException(String message) {
            super(message);
        }
    }

    /**
     * Exception thrown when {@code candidate.json} fails parsing, schema validation, or contract checks.
     */
    public static final class MalformedCandidateException extends IllegalArgumentException {
        public MalformedCandidateException(String message) {
            super(message);
        }

        public MalformedCandidateException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Supervisor-owned metadata stamped onto {@link AnalysisReport}.
     */
    public record ReportMetadata(
            String runId,
            String artifactSha256,
            String engineRevision,
            String manifestSha256,
            String ociImageDigest,
            AnalysisConfig effectiveConfig,
            String configSha256,
            Resources resources) {
    }

    /**
     * Outcome of report merging, size checking, and atomic publication.
     */
    public record PublicationResult(
            boolean published,
            int exitCode,
            ExecutionOutcome outcome,
            ExecutionReasonCode reasonCode,
            OverallAssessment assessment,
            Path reportPath,
            List<Diagnostic> diagnostics) {
    }

    /**
     * Validates raw {@code analysis.json} text against the Draft 2020-12 {@code analysis-config-v1} schema.
     */
    public void validateConfigSchema(String json) {
        Objects.requireNonNull(json, "json");
        StrictJsonCodec.readTree(json);
        validateJsonAgainstSchema(CONFIG_SCHEMA, json, "analysis.json");
    }

    /**
     * Reads and validates bounded {@code /run/work/candidate.json} into memory before cleanup.
     */
    public WorkerCandidate readAndValidateCandidate(Path candidatePath, long maxReportBytes) {
        Objects.requireNonNull(candidatePath, "candidatePath");
        if (!Files.exists(candidatePath, LinkOption.NOFOLLOW_LINKS)
                || Files.isSymbolicLink(candidatePath)
                || !Files.isRegularFile(candidatePath, LinkOption.NOFOLLOW_LINKS)) {
            throw new MalformedCandidateException("Missing or non-regular worker candidate file: " + candidatePath);
        }
        long size;
        try {
            size = Files.size(candidatePath);
        } catch (IOException e) {
            throw new MalformedCandidateException("Unable to stat worker candidate: " + e.getMessage(), e);
        }
        if (size > maxReportBytes) {
            throw new ReportLimitExceededException(
                    "Worker candidate size " + size + " exceeds limits.report_bytes=" + maxReportBytes);
        }
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(candidatePath);
        } catch (IOException e) {
            throw new MalformedCandidateException("Unable to read worker candidate: " + e.getMessage(), e);
        }
        if (bytes.length > maxReportBytes) {
            throw new ReportLimitExceededException(
                    "Worker candidate byte length " + bytes.length + " exceeds limits.report_bytes=" + maxReportBytes);
        }
        String json = new String(bytes, StandardCharsets.UTF_8);
        try {
            StrictJsonCodec.readTree(json);
            validateJsonAgainstSchema(CANDIDATE_SCHEMA, json, "candidate.json");
            WorkerCandidate candidate = StrictJsonCodec.readValue(bytes, WorkerCandidate.class);
            ContractValidator.validateWorkerCandidate(candidate);
            return candidate;
        } catch (RuntimeException e) {
            throw new MalformedCandidateException("Malformed worker candidate: " + e.getMessage(), e);
        }
    }

    /**
     * Merges optional preserved {@link WorkerCandidate} and supervisor metadata into a canonicalized
     * and contract-validated {@link AnalysisReport}.
     */
    public AnalysisReport buildAndValidateReport(
            ReportMetadata metadata,
            WorkerCandidate candidate,
            ExecutionSummary authoritativeExecution,
            List<Diagnostic> extraDiagnostics) {
        Objects.requireNonNull(metadata, "metadata");
        Objects.requireNonNull(extraDiagnostics, "extraDiagnostics");

        List<Diagnostic> mergedDiags = mergeDiagnostics(
                candidate != null ? candidate.diagnostics() : List.of(),
                extraDiagnostics);

        if (candidate != null && authoritativeExecution == null) {
            ExecutionSummary exec = candidate.execution();
            OverallAssessment assessment = exec.outcome() == ExecutionOutcome.FAILED
                    ? OverallAssessment.NOT_ASSESSED
                    : ContractValidator.computeOverallAssessment(
                            exec.outcome(),
                            candidate.nativeSection(),
                            candidate.dependencies(),
                            candidate.slices(),
                            candidate.checkers());
            AnalysisReport raw = new AnalysisReport(
                    1,
                    metadata.runId(),
                    metadata.artifactSha256(),
                    metadata.engineRevision(),
                    metadata.manifestSha256(),
                    metadata.ociImageDigest(),
                    candidate.ghidraRevision(),
                    candidate.importSnapshotId(),
                    metadata.effectiveConfig(),
                    metadata.configSha256(),
                    exec,
                    assessment,
                    metadata.resources(),
                    candidate.scope(),
                    candidate.nativeSection(),
                    candidate.dependencies(),
                    candidate.slices(),
                    candidate.checkers(),
                    mergedDiags);
            AnalysisReport canonical = ContractValidator.canonicalizeReport(raw);
            ContractValidator.validateAnalysisReport(canonical);
            return canonical;
        }

        ExecutionSummary exec = Objects.requireNonNull(authoritativeExecution, "authoritativeExecution");
        AnalysisReport raw = new AnalysisReport(
                1,
                metadata.runId(),
                metadata.artifactSha256(),
                metadata.engineRevision(),
                metadata.manifestSha256(),
                metadata.ociImageDigest(),
                null,
                null,
                metadata.effectiveConfig(),
                metadata.configSha256(),
                exec,
                OverallAssessment.NOT_ASSESSED,
                metadata.resources(),
                null,
                null,
                null,
                List.of(),
                List.of(),
                mergedDiags);
        AnalysisReport canonical = ContractValidator.canonicalizeReport(raw);
        ContractValidator.validateAnalysisReport(canonical);
        return canonical;
    }

    /**
     * Validates, checks {@code limits.report_bytes} (substituting a compact {@code REPORT_LIMIT_EXCEEDED}
     * fallback if exceeded), and atomically writes the report to {@code outputPath}.
     */
    public PublicationResult publishReport(
            Path outputPath,
            long maxReportBytes,
            ReportMetadata metadata,
            WorkerCandidate candidate,
            ExecutionSummary authoritativeExecution,
            List<Diagnostic> extraDiagnostics) {
        Objects.requireNonNull(outputPath, "outputPath");
        long effectiveCap = maxReportBytes > 0 ? maxReportBytes : DEFAULT_FALLBACK_REPORT_BYTES;

        AnalysisReport report = buildAndValidateReport(
                metadata, candidate, authoritativeExecution, extraDiagnostics);
        String json = StrictJsonCodec.writeCompactJson(report);
        validateJsonAgainstSchema(REPORT_SCHEMA, json, "analysis-report.json");
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);

        if (bytes.length > effectiveCap) {
            Diagnostic overflowDiag = supervisorDiagnostic(
                    DiagnosticCode.RESOURCE_LIMIT_EXCEEDED,
                    DiagnosticSeverity.ERROR,
                    "Serialized AnalysisReport (" + bytes.length + " bytes) exceeds limits.report_bytes="
                            + effectiveCap);
            List<Diagnostic> fallbackDiags = mergeDiagnostics(extraDiagnostics, List.of(overflowDiag));
            report = buildAndValidateReport(
                    metadata,
                    null,
                    new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.REPORT_LIMIT_EXCEEDED),
                    fallbackDiags);
            json = StrictJsonCodec.writeCompactJson(report);
            validateJsonAgainstSchema(REPORT_SCHEMA, json, "analysis-report-fallback.json");
            bytes = json.getBytes(StandardCharsets.UTF_8);
        }

        Path target = outputPath.toAbsolutePath().normalize();
        try {
            atomicWrite(target, bytes);
            int exitCode = ContractValidator.exitCodeFor(
                    report.execution().outcome(),
                    report.assessment(),
                    report.execution().reasonCode());
            return new PublicationResult(
                    true,
                    exitCode,
                    report.execution().outcome(),
                    report.execution().reasonCode(),
                    report.assessment(),
                    target,
                    report.diagnostics());
        } catch (IOException | SecurityException e) {
            Diagnostic pubDiag = supervisorDiagnostic(
                    DiagnosticCode.WORKER_EXECUTION_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Failed to publish report to " + target + ": " + e.getMessage());
            List<Diagnostic> allDiags = mergeDiagnostics(report.diagnostics(), List.of(pubDiag));
            return new PublicationResult(
                    false,
                    5,
                    ExecutionOutcome.FAILED,
                    ExecutionReasonCode.PUBLICATION_FAILED,
                    OverallAssessment.NOT_ASSESSED,
                    null,
                    allDiags);
        }
    }

    /**
     * Builds a deterministic run-level supervisor diagnostic.
     */
    public static Diagnostic supervisorDiagnostic(
            DiagnosticCode code, DiagnosticSeverity severity, String message) {
        String id = StatusEnums.computeDiagnosticId(code, ScopeId.run(), null, message);
        return new Diagnostic(id, code, severity, message, ScopeId.run(), null);
    }

    private static void atomicWrite(Path target, byte[] bytes) throws IOException {
        if (Files.isSymbolicLink(target) || Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Output path must not be a directory or symlink: " + target);
        }
        Path parent = target.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            throw new IOException("Output parent directory does not exist: " + parent);
        }
        Path tempFile = Files.createTempFile(parent, ".bai-report-", ".tmp");
        boolean moved = false;
        try {
            try (FileChannel channel = FileChannel.open(
                    tempFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buf = ByteBuffer.wrap(bytes);
                while (buf.hasRemaining()) {
                    channel.write(buf);
                }
                channel.force(true);
            }
            Files.move(tempFile, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            moved = true;
        } finally {
            if (!moved) {
                Files.deleteIfExists(tempFile);
            }
        }
    }

    private static List<Diagnostic> mergeDiagnostics(List<Diagnostic> base, List<Diagnostic> extra) {
        Map<String, Diagnostic> dedup = new LinkedHashMap<>();
        for (Diagnostic d : base) {
            dedup.put(d.diagnosticId(), d);
        }
        for (Diagnostic d : extra) {
            dedup.put(d.diagnosticId(), d);
        }
        return List.copyOf(dedup.values());
    }

    private static void validateJsonAgainstSchema(String schemaResource, String json, String label) {
        List<Error> errors;
        try {
            Schema schema = SCHEMA_REGISTRY.getSchema(SchemaLocation.of("classpath:" + schemaResource));
            errors = schema.validate(json, InputFormat.JSON);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(
                    label + " failed schema validation (" + schemaResource + "): " + e.getMessage(), e);
        }
        if (!errors.isEmpty()) {
            throw new IllegalArgumentException(
                    label + " failed schema validation (" + schemaResource + "): " + errors.get(0));
        }
    }
}
