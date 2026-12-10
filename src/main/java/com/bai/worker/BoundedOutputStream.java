package com.bai.worker;

import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.ScopeSection;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.WorkerCandidate;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * {@link OutputStream} wrapper enforcing a strict {@code maxBytes} cap (for example
 * {@code limits.report_bytes}) before forwarding bytes to the underlying stream, plus atomic
 * {@link WorkerCandidate} serialization with compact {@code REPORT_LIMIT_EXCEEDED} fallback.
 */
public final class BoundedOutputStream extends OutputStream {

    /**
     * Typed {@link IOException} thrown when a write would cause total output to exceed {@code maxBytes}.
     */
    public static final class ReportLimitExceededException extends IOException {

        private final long maxBytes;
        private final long attemptedTotalBytes;

        /**
         * Creates an exception recording {@code maxBytes} and {@code attemptedTotalBytes}.
         */
        public ReportLimitExceededException(long maxBytes, long attemptedTotalBytes) {
            super("Output size " + attemptedTotalBytes + " exceeds limit of " + maxBytes + " bytes");
            this.maxBytes = maxBytes;
            this.attemptedTotalBytes = attemptedTotalBytes;
        }

        /**
         * Creates an exception with an explicit message, {@code maxBytes}, and {@code attemptedTotalBytes}.
         */
        public ReportLimitExceededException(String message, long maxBytes, long attemptedTotalBytes) {
            super(message);
            this.maxBytes = maxBytes;
            this.attemptedTotalBytes = attemptedTotalBytes;
        }

        /**
         * Returns the configured hard byte ceiling.
         */
        public long getMaxBytes() {
            return maxBytes;
        }

        /**
         * Returns the total byte count that the rejected write would have produced.
         */
        public long getAttemptedTotalBytes() {
            return attemptedTotalBytes;
        }
    }

    private final OutputStream delegate;
    private final long maxBytes;
    private long bytesWritten;

    /**
     * Wraps {@code delegate} enforcing a hard ceiling of {@code maxBytes} bytes.
     */
    public BoundedOutputStream(OutputStream delegate, long maxBytes) {
        this.delegate = Objects.requireNonNull(delegate, "delegate");
        if (maxBytes < 0L) {
            throw new IllegalArgumentException("maxBytes must be >= 0, got: " + maxBytes);
        }
        this.maxBytes = maxBytes;
    }

    /**
     * Returns the configured byte limit.
     */
    public long getMaxBytes() {
        return maxBytes;
    }

    /**
     * Returns the number of bytes successfully forwarded so far.
     */
    public long getBytesWritten() {
        return bytesWritten;
    }

    @Override
    public void write(int b) throws IOException {
        if (1L > maxBytes - bytesWritten) {
            long attempted = bytesWritten == Long.MAX_VALUE ? Long.MAX_VALUE : bytesWritten + 1L;
            throw new ReportLimitExceededException(maxBytes, attempted);
        }
        delegate.write(b);
        bytesWritten++;
    }

    @Override
    public void write(byte[] b) throws IOException {
        Objects.requireNonNull(b, "b");
        write(b, 0, b.length);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
        Objects.requireNonNull(b, "b");
        Objects.checkFromIndexSize(off, len, b.length);
        if (len == 0) {
            return;
        }
        long lenLong = len;
        if (lenLong > maxBytes - bytesWritten) {
            long attempted = bytesWritten > Long.MAX_VALUE - lenLong
                    ? Long.MAX_VALUE
                    : bytesWritten + lenLong;
            throw new ReportLimitExceededException(maxBytes, attempted);
        }
        delegate.write(b, off, len);
        bytesWritten += lenLong;
    }

    @Override
    public void flush() throws IOException {
        delegate.flush();
    }

    @Override
    public void close() throws IOException {
        delegate.close();
    }

    /**
     * Atomically writes {@code candidate} to {@code target} through a sibling temporary file capped at
     * {@code maxBytes}. If the primary serialization overflows {@code maxBytes}, invokes
     * {@code overflowFallbackSupplier} and atomically writes the compact fallback candidate instead.
     * Throws {@link ReportLimitExceededException} if even the fallback candidate exceeds {@code maxBytes},
     * leaving {@code target} untouched.
     */
    public static void writeCandidateAtomically(
            Path target,
            WorkerCandidate candidate,
            long maxBytes,
            Supplier<WorkerCandidate> overflowFallbackSupplier) throws IOException {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(candidate, "candidate");
        Objects.requireNonNull(overflowFallbackSupplier, "overflowFallbackSupplier");
        if (maxBytes < 0L) {
            throw new IllegalArgumentException("maxBytes must be >= 0, got: " + maxBytes);
        }

        Path normalizedTarget = target.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(normalizedTarget)
                || Files.isDirectory(normalizedTarget, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Target path must not be a symlink or directory: " + normalizedTarget);
        }
        Path parent = normalizedTarget.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            throw new IOException("Target parent directory does not exist: " + parent);
        }

        try {
            writeBoundedTempAndMove(parent, normalizedTarget, candidate, maxBytes);
        } catch (ReportLimitExceededException primaryOverflow) {
            WorkerCandidate fallback = overflowFallbackSupplier.get();
            if (fallback == null) {
                throw new IOException("overflowFallbackSupplier returned null", primaryOverflow);
            }
            writeBoundedTempAndMove(parent, normalizedTarget, fallback, maxBytes);
        }
    }

    /**
     * Builds a compact, schema-valid {@code FAILED}/{@code REPORT_LIMIT_EXCEEDED} {@link WorkerCandidate}
     * suitable as an overflow fallback for {@link #writeCandidateAtomically}.
     */
    public static WorkerCandidate createOverflowFallbackCandidate(
            String ghidraRevision,
            String importSnapshotId,
            ScopeSection scope,
            long maxBytes) {
        String message = "WorkerCandidate exceeded limits.report_bytes=" + maxBytes;
        String diagnosticId = StatusEnums.computeDiagnosticId(
                DiagnosticCode.RESOURCE_LIMIT_EXCEEDED, ScopeId.run(), null, message);
        Diagnostic diagnostic = new Diagnostic(
                diagnosticId,
                DiagnosticCode.RESOURCE_LIMIT_EXCEEDED,
                DiagnosticSeverity.ERROR,
                message,
                ScopeId.run(),
                null);
        return new WorkerCandidate(
                1,
                ghidraRevision,
                importSnapshotId,
                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.REPORT_LIMIT_EXCEEDED),
                scope,
                null,
                null,
                List.of(),
                List.of(),
                List.of(diagnostic));
    }

    private static void writeBoundedTempAndMove(
            Path parent, Path target, WorkerCandidate candidate, long maxBytes) throws IOException {
        byte[] jsonBytes = StrictJsonCodec.writeCompactJson(candidate).getBytes(StandardCharsets.UTF_8);
        Path tempFile = Files.createTempFile(parent, ".bai-candidate-", ".tmp");
        boolean moved = false;
        try {
            try (FileChannel channel = FileChannel.open(
                    tempFile, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
                    BoundedOutputStream boundedOut = new BoundedOutputStream(
                            new BufferedOutputStream(Channels.newOutputStream(channel)), maxBytes)) {
                boundedOut.write(jsonBytes);
                boundedOut.flush();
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
}
