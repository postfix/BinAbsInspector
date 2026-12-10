package com.bai.supervisor;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.WorkerRequest;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.EnumSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Manages private per-run staging directories ({@code 0700}), single-pass SHA-256 binary
 * ingestion, live {@code workspace_bytes} measurement, and verified {@code finally} cleanup.
 */
public final class RunStagingManager {

    private static final int COPY_BUFFER_SIZE = 65536;
    private static final Set<PosixFilePermission> DIR_OWNER_ONLY = EnumSet.of(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE);
    private static final boolean POSIX_SUPPORTED =
            FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    /**
     * Exception raised when an input artifact fails host-side regular-file, symlink, emptiness, or size checks.
     */
    public static final class InputValidationException extends IllegalArgumentException {
        public InputValidationException(String message) {
            super(message);
        }

        public InputValidationException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Exception raised when staging directories or {@code request.json} cannot be created cleanly.
     */
    public static final class StagingIoException extends IOException {
        public StagingIoException(String message, Throwable cause) {
            super(message, cause);
        }

        public StagingIoException(String message) {
            super(message);
        }
    }

    /**
     * Materialized staging layout for a single run.
     */
    public record StagedRun(
            Path runDir,
            Path inputDir,
            Path workDir,
            Path stagedBinary,
            Path requestJson,
            String artifactSha256,
            long artifactBytes) {
    }

    /**
     * Resolves the disk-backed work root using {@code --work-root} -> {@code BAI_WORK_ROOT} -> {@code $HOME/.cache/bai-runs}.
     */
    public Path resolveWorkRoot(Path explicitWorkRoot, Map<String, String> env) {
        Objects.requireNonNull(env, "env");
        if (explicitWorkRoot != null) {
            return explicitWorkRoot.toAbsolutePath().normalize();
        }
        String envRoot = env.get("BAI_WORK_ROOT");
        if (envRoot != null && !envRoot.isBlank()) {
            return Path.of(envRoot.trim()).toAbsolutePath().normalize();
        }
        String home = env.get("HOME");
        if (home == null || home.isBlank()) {
            throw new IllegalStateException("Cannot resolve work root: HOME is unset and no --work-root/BAI_WORK_ROOT");
        }
        return Path.of(home.trim(), ".cache", "bai-runs").toAbsolutePath().normalize();
    }

    /**
     * Validates {@code inputPath} without following symlinks, streams it in a single pass into
     * {@code <workRoot>/<runId>/input/target.bin} while computing SHA-256, and writes {@code request.json}.
     */
    public StagedRun stageRun(
            String runId,
            Path inputPath,
            Path workRoot,
            String profileId,
            String manifestSha256,
            AnalysisConfig effectiveConfig) throws StagingIoException {
        Objects.requireNonNull(runId, "runId");
        Objects.requireNonNull(inputPath, "inputPath");
        Objects.requireNonNull(workRoot, "workRoot");
        Objects.requireNonNull(profileId, "profileId");
        Objects.requireNonNull(manifestSha256, "manifestSha256");
        Objects.requireNonNull(effectiveConfig, "effectiveConfig");

        long maxArtifactBytes = effectiveConfig.limits().artifactBytes();
        validateInputAttributes(inputPath, maxArtifactBytes);

        Path runDir = workRoot.resolve(runId).toAbsolutePath().normalize();
        Path inputDir = runDir.resolve("input");
        Path workDir = runDir.resolve("work");
        Path workerHome = workDir.resolve("home");
        Path stagedBinary = inputDir.resolve("target.bin");
        Path requestJson = inputDir.resolve("request.json");

        boolean staged = false;
        try {
            createPrivateDir(workRoot);
            createPrivateDir(runDir);
            createPrivateDir(inputDir);
            createPrivateDir(workDir);
            createPrivateDir(workerHome);

            CopyResult copyResult = copySinglePassWithSha256(inputPath, stagedBinary, maxArtifactBytes);
            WorkerRequest request = new WorkerRequest(
                    1,
                    runId,
                    copyResult.sha256Hex(),
                    profileId,
                    manifestSha256,
                    effectiveConfig);
            byte[] reqBytes = StrictJsonCodec.writeCanonicalJson(request).getBytes(StandardCharsets.UTF_8);
            Files.write(requestJson, reqBytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            staged = true;
            return new StagedRun(
                    runDir,
                    inputDir,
                    workDir,
                    stagedBinary,
                    requestJson,
                    copyResult.sha256Hex(),
                    copyResult.byteCount());
        } catch (InputValidationException e) {
            throw e;
        } catch (IOException e) {
            throw new StagingIoException("Failed to stage run directory " + runDir + ": " + e.getMessage(), e);
        } finally {
            if (!staged) {
                cleanupQuietly(runDir);
            }
        }
    }

    /**
     * Measures apparent byte size across {@code workDir}, ignoring transient {@link NoSuchFileException}
     * while Ghidra rotates project files.
     */
    public long measureWorkspaceBytes(Path workDir) {
        if (workDir == null || !Files.exists(workDir, LinkOption.NOFOLLOW_LINKS)) {
            return 0L;
        }
        AtomicLong total = new AtomicLong();
        try {
            Files.walkFileTree(workDir, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (attrs.isRegularFile()) {
                        try {
                            total.addAndGet(Files.size(file));
                        } catch (NoSuchFileException ignored) {
                            // Transient file deleted during Ghidra project rotation
                        } catch (IOException ignored) {
                            // Best-effort live measurement
                        }
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    if (exc instanceof NoSuchFileException) {
                        return FileVisitResult.CONTINUE;
                    }
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException ignored) {
            return total.get();
        }
        return total.get();
    }

    /**
     * Recursively deletes {@code runDir} and verifies it is completely removed.
     */
    public void cleanupRunDir(Path runDir) throws IOException {
        if (runDir == null || !Files.exists(runDir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        Files.walkFileTree(runDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.deleteIfExists(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path dir, IOException exc) throws IOException {
                if (exc != null) {
                    throw exc;
                }
                Files.deleteIfExists(dir);
                return FileVisitResult.CONTINUE;
            }
        });
        if (Files.exists(runDir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Run directory still exists after cleanup: " + runDir);
        }
    }

    private void cleanupQuietly(Path runDir) {
        try {
            cleanupRunDir(runDir);
        } catch (IOException ignored) {
            // Best-effort rollback on failed staging
        }
    }

    private static void validateInputAttributes(Path inputPath, long maxArtifactBytes) {
        if (Files.isSymbolicLink(inputPath)) {
            throw new InputValidationException("Input path must not be a symbolic link: " + inputPath);
        }
        BasicFileAttributes attrs;
        try {
            attrs = Files.readAttributes(inputPath, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException e) {
            throw new InputValidationException("Input file does not exist: " + inputPath, e);
        } catch (IOException e) {
            throw new InputValidationException("Cannot inspect input file: " + inputPath, e);
        }
        if (attrs.isSymbolicLink()) {
            throw new InputValidationException("Input path must not be a symbolic link: " + inputPath);
        }
        if (!attrs.isRegularFile()) {
            throw new InputValidationException("Input path must be a regular file: " + inputPath);
        }
        long size = attrs.size();
        if (size <= 0L) {
            throw new InputValidationException("Input file must be non-empty: " + inputPath);
        }
        if (size > maxArtifactBytes) {
            throw new InputValidationException(
                    "Input file size " + size + " exceeds limits.artifact_bytes=" + maxArtifactBytes);
        }
    }

    private static CopyResult copySinglePassWithSha256(Path source, Path target, long maxBytes) throws IOException {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        byte[] buffer = new byte[COPY_BUFFER_SIZE];
        long total = 0L;
        try (SeekableByteChannel inChannel = Files.newByteChannel(
                source, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
                InputStream rawIn = Channels.newInputStream(inChannel);
                DigestInputStream digestIn = new DigestInputStream(rawIn, md);
                OutputStream out = Files.newOutputStream(
                        target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            int read;
            while ((read = digestIn.read(buffer)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new InputValidationException(
                            "Input stream exceeded limits.artifact_bytes=" + maxBytes + " during copy");
                }
                out.write(buffer, 0, read);
            }
        }
        if (total <= 0L) {
            throw new InputValidationException("Input file is empty: " + source);
        }
        byte[] digest = md.digest();
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            hex.append(Character.forDigit((b >> 4) & 0xF, 16));
            hex.append(Character.forDigit(b & 0xF, 16));
        }
        return new CopyResult(hex.toString(), total);
    }

    private static void createPrivateDir(Path dir) throws IOException {
        Files.createDirectories(dir);
        if (POSIX_SUPPORTED) {
            Files.setPosixFilePermissions(dir, DIR_OWNER_ONLY);
        }
    }

    private record CopyResult(String sha256Hex, long byteCount) {
    }
}
