package com.bai.dex.intake;

import com.bai.contract.AndroidSafetyLimits;
import com.bai.contract.StatusEnums.AndroidAnalysisMode;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.CharBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.Adler32;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipFile;

/**
 * Fail-closed bounded single-inflation APK unpacker (§4.1 step 1).
 *
 * <p>Enforces pre-{@link ZipFile} EOCD/CD/ZIP64/Janus checks over {@link SeekableByteChannel},
 * Apache Commons Compress entry/UTF-8/POSIX/path-collision guards, unconditional Stage 1a
 * DEX 112-byte header + Adler-32 + contiguous {@code classes*.dex} validation, Stage 1b
 * {@code @xml/*} extraction, and Stage 3 single-pass {@code loadLibrary}-prioritized
 * {@code lib/arm64-v8a/*.so} extraction after {@code canonical/} cleanup.
 */
public final class BoundedApkUnpacker implements Closeable {

    private static final int EOCD_MIN_SIZE = 22;
    private static final int EOCD_MAX_COMMENT = 65_535;
    private static final int ZIP64_LOCATOR_SIZE = 20;
    private static final int SIG_LFH = 0x04034B50;
    private static final int SIG_EOCD = 0x06054B50;
    private static final int SIG_ZIP64_LOCATOR = 0x07064B50;

    private static final int S_IFMT = 0170000;
    private static final int S_IFDIR = 0040000;
    private static final int S_IFREG = 0100000;

    private static final Pattern CLASSES_DEX_PATTERN =
            Pattern.compile("^classes([2-9]|[1-9][0-9]+)?\\.dex$");
    private static final int DEX_HEADER_SIZE = 112;
    private static final int DEX_ENDIAN_TAG = 0x12345678;

    private static final int BUFFER_SIZE = 16_384;

    public enum NativeExtractionState {
        EXTRACTED,
        SKIPPED_OVERSIZED
    }

    public record SecurityRelevantFile(String path, long sizeBytes, String sha256) {
    }

    public record ExtractedNativeLibrary(
            String soname, NativeExtractionState extractionState, String sha256, Path extractedPath) {
    }

    public record Arm64LibraryCdEntry(
            String entryPath,
            String soname,
            long compressedSize,
            long uncompressedSize,
            long crc32,
            int method) {
    }

    public record Stage1aResult(
            Path canonicalDir,
            Path manifestPath,
            Path resourcesArscPath,
            List<Path> dexFiles,
            int nonCodeEntryCount,
            List<String> nonArm64Abis,
            int cdArm64SoCount) {
    }

    public record Stage3Result(
            List<ExtractedNativeLibrary> libraries,
            List<String> nonJniArm64Libraries,
            List<SecurityRelevantFile> securityRelevantFiles) {
    }

    private record FileIdentity(Object fileKey, long size, FileTime lastModifiedTime) {
        static FileIdentity capture(Path path) throws IOException {
            BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class);
            return new FileIdentity(attrs.fileKey(), attrs.size(), attrs.lastModifiedTime());
        }

        boolean matches(FileIdentity other) {
            if (size != other.size || !Objects.equals(lastModifiedTime, other.lastModifiedTime)) {
                return false;
            }
            return fileKey == null || other.fileKey == null || Objects.equals(fileKey, other.fileKey);
        }
    }

    private final Path apkPath;
    private final Path workDir;
    private final Path canonicalDir;
    private final Path tmpDir;
    private final Path extractedNativeDir;

    private FileIdentity apkIdentity;
    private SeekableByteChannel openChannel;
    private ZipFile openZipFile;

    private final Map<String, ZipArchiveEntry> cdEntriesByPath = new LinkedHashMap<>();
    private final Map<Integer, ZipArchiveEntry> dexCdEntriesByIndex = new TreeMap<>();
    private final List<Arm64LibraryCdEntry> arm64CdEntries = new ArrayList<>();
    private final Set<String> nonArm64Abis = new TreeSet<>();
    private final List<SecurityRelevantFile> outOfScopeAbiInventory = new ArrayList<>();
    private final Map<String, SecurityRelevantFile> inspectedInventory = new LinkedHashMap<>();

    private int nonCodeEntryCount;
    private long currentExtractedBytes;
    private long cumulativeDecompressedBytes;
    private long totalXmlExtractedBytes;
    private int xmlFilesExtractedCount;

    public BoundedApkUnpacker(Path apkPath, Path workDir) {
        this.apkPath = Objects.requireNonNull(apkPath, "apkPath");
        this.workDir = Objects.requireNonNull(workDir, "workDir");
        this.canonicalDir = workDir.resolve("canonical");
        this.tmpDir = workDir.resolve("tmp");
        this.extractedNativeDir = workDir.resolve("extracted-native");
    }

    /**
     * Validates EOCD, Central Directory bounds, ZIP64 absence, and Janus prefix/trailer absence
     * over a raw {@link SeekableByteChannel} before constructing Commons Compress {@link ZipFile}.
     */
    public static void validatePreZipFile(SeekableByteChannel channel) throws IOException {
        Objects.requireNonNull(channel, "channel");
        long size = channel.size();
        if (size < EOCD_MIN_SIZE) {
            throw invalidInput(null, "APK smaller than minimum ZIP EOCD (" + size + " bytes)");
        }

        ByteBuffer head = readSlice(channel, 0L, 4);
        int headSig = head.getInt(0);
        if (headSig != SIG_LFH && headSig != SIG_EOCD) {
            throw invalidInput(null, "APK does not start with ZIP local file header or EOCD (Janus/corrupt)");
        }

        int tailLen = (int) Math.min(size, (long) EOCD_MAX_COMMENT + EOCD_MIN_SIZE);
        long tailOffset = size - tailLen;
        ByteBuffer tail = readSlice(channel, tailOffset, tailLen);

        int foundRelPos = -1;
        for (int pos = tailLen - EOCD_MIN_SIZE; pos >= 0; pos--) {
            if (tail.getInt(pos) == SIG_EOCD) {
                int commentLen = Short.toUnsignedInt(tail.getShort(pos + 20));
                if (pos + EOCD_MIN_SIZE + commentLen == tailLen) {
                    foundRelPos = pos;
                    break;
                }
            }
        }
        if (foundRelPos < 0) {
            throw invalidInput(null, "Missing ZIP EOCD or trailing payload bytes past EOCD comment");
        }

        long eocdOffset = tailOffset + foundRelPos;
        int diskNum = Short.toUnsignedInt(tail.getShort(foundRelPos + 4));
        int cdDisk = Short.toUnsignedInt(tail.getShort(foundRelPos + 6));
        int diskEntries = Short.toUnsignedInt(tail.getShort(foundRelPos + 8));
        int totalEntries = Short.toUnsignedInt(tail.getShort(foundRelPos + 10));
        long cdSize = Integer.toUnsignedLong(tail.getInt(foundRelPos + 12));
        long cdOffset = Integer.toUnsignedLong(tail.getInt(foundRelPos + 16));
        int commentLen = Short.toUnsignedInt(tail.getShort(foundRelPos + 20));

        if (eocdOffset + EOCD_MIN_SIZE + commentLen != size) {
            throw invalidInput(null, "Trailing payload bytes detected past ZIP EOCD comment");
        }
        if (diskNum == 0xFFFF || cdDisk == 0xFFFF || diskEntries == 0xFFFF
                || totalEntries == 0xFFFF || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL) {
            throw invalidInput(null, "ZIP64 sentinel values are rejected in APK intake");
        }
        if (eocdOffset >= ZIP64_LOCATOR_SIZE) {
            ByteBuffer loc = readSlice(channel, eocdOffset - ZIP64_LOCATOR_SIZE, 4);
            if (loc.getInt(0) == SIG_ZIP64_LOCATOR) {
                throw invalidInput(null, "ZIP64 EOCD locator is rejected in APK intake");
            }
        }
        if (diskNum != 0 || cdDisk != 0 || diskEntries != totalEntries) {
            throw invalidInput(null, "Multi-disk ZIP archives are not supported");
        }
        if (totalEntries > AndroidSafetyLimits.MAX_APK_ENTRIES) {
            throw invalidInput(null, "ZIP entry count exceeds cap: " + totalEntries);
        }
        if (cdSize > AndroidSafetyLimits.MAX_CENTRAL_DIRECTORY_BYTES) {
            throw invalidInput(null, "ZIP Central Directory exceeds cap: " + cdSize + " bytes");
        }
        if (cdOffset > eocdOffset || cdSize > eocdOffset - cdOffset) {
            throw invalidInput(null, "ZIP Central Directory offset/size inconsistent with EOCD");
        }
    }

    /**
     * Performs Stage 1a validation and core extraction ({@code AndroidManifest.xml}, optional
     * {@code resources.arsc}, contiguous {@code classes*.dex} with 112-byte header + Adler-32
     * checks) and caches {@code lib/arm64-v8a/*.so} CD metadata. Leaves {@link ZipFile} open for
     * Stage 1b XML extraction; callers must call {@link #closeZip()} before Stage 1c/Stage 2.
     */
    public Stage1aResult unpackStage1a(DexDiagnosticSink diag) throws IOException {
        Objects.requireNonNull(diag, "diag");
        closeZip();
        resetState();

        this.apkIdentity = FileIdentity.capture(apkPath);
        SeekableByteChannel ch = Files.newByteChannel(apkPath, StandardOpenOption.READ);
        boolean success = false;
        try {
            validatePreZipFile(ch);
            ZipFile zf = ZipFile.builder()
                    .setSeekableByteChannel(ch)
                    .setCharset(StandardCharsets.UTF_8)
                    .setUseUnicodeExtraFields(false)
                    .get();
            this.openChannel = ch;
            this.openZipFile = zf;

            validateAndIndexCentralDirectory(zf);

            ZipArchiveEntry manifestEntry = cdEntriesByPath.get("AndroidManifest.xml");
            if (manifestEntry == null) {
                throw invalidInput("AndroidManifest.xml", "APK missing required AndroidManifest.xml");
            }
            if (dexCdEntriesByIndex.isEmpty()) {
                throw invalidInput(null, "APK contains zero root classes*.dex files");
            }
            int dexCount = dexCdEntriesByIndex.size();
            if (dexCount > AndroidSafetyLimits.MAX_DEX_FILES) {
                throw invalidInput(null, "DEX file count exceeds cap: " + dexCount);
            }
            for (int idx = 1; idx <= dexCount; idx++) {
                if (!dexCdEntriesByIndex.containsKey(idx)) {
                    throw invalidInput(
                            null,
                            "Non-contiguous DEX sequence: missing " + expectedDexName(idx));
                }
            }

            deleteRecursively(canonicalDir);
            Files.createDirectories(canonicalDir);

            Path manifestOut = canonicalDir.resolve("AndroidManifest.xml");
            extractEntryBounded(
                    zf,
                    manifestEntry,
                    "AndroidManifest.xml",
                    manifestOut,
                    AndroidSafetyLimits.MAX_MANIFEST_BYTES,
                    true,
                    false);

            Path arscOut = null;
            ZipArchiveEntry arscEntry = cdEntriesByPath.get("resources.arsc");
            if (arscEntry != null) {
                arscOut = canonicalDir.resolve("resources.arsc");
                extractEntryBounded(
                        zf,
                        arscEntry,
                        "resources.arsc",
                        arscOut,
                        AndroidSafetyLimits.MAX_ARSC_BYTES,
                        true,
                        false);
            }

            List<Path> extractedDexes = new ArrayList<>(dexCount);
            for (int idx = 1; idx <= dexCount; idx++) {
                ZipArchiveEntry dexEntry = dexCdEntriesByIndex.get(idx);
                String dexName = expectedDexName(idx);
                Path dexOut = canonicalDir.resolve(dexName);
                extractEntryBounded(
                        zf,
                        dexEntry,
                        dexName,
                        dexOut,
                        AndroidSafetyLimits.MAX_EXTRACTED_BYTES,
                        true,
                        true);
                extractedDexes.add(dexOut);
            }

            success = true;
            return new Stage1aResult(
                    canonicalDir,
                    manifestOut,
                    arscOut,
                    Collections.unmodifiableList(extractedDexes),
                    nonCodeEntryCount,
                    List.copyOf(nonArm64Abis),
                    arm64CdEntries.size());
        } finally {
            if (!success) {
                closeZip();
            }
        }
    }

    /**
     * Stage 1b extraction of manifest-referenced {@code @xml/*} entries from the still-open
     * Stage 1a {@link ZipFile}, then closes {@link ZipFile} immediately before Stage 1c/Stage 2.
     */
    public Map<String, Path> extractStage1bXmls(
            Collection<String> xmlPaths, DexDiagnosticSink diag) throws IOException {
        Objects.requireNonNull(xmlPaths, "xmlPaths");
        Objects.requireNonNull(diag, "diag");
        if (openZipFile == null) {
            throw new IllegalStateException("Stage 1a ZipFile is not open");
        }

        List<String> sortedPaths = xmlPaths.stream()
                .filter(Objects::nonNull)
                .distinct()
                .sorted()
                .toList();

        Map<String, Path> extracted = new LinkedHashMap<>();
        try {
            for (String path : sortedPaths) {
                if (xmlFilesExtractedCount >= AndroidSafetyLimits.MAX_SECURITY_XML_FILES) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            path,
                            "Stage 1b XML file count exceeded cap " + AndroidSafetyLimits.MAX_SECURITY_XML_FILES);
                    break;
                }
                if (isCoreOrLibCollision(path)) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            path,
                            "Referenced XML path collides with core or lib/ prefix: " + path);
                    continue;
                }
                ZipArchiveEntry entry = cdEntriesByPath.get(path);
                if (entry == null) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            path,
                            "Referenced @xml resource entry missing from APK: " + path);
                    continue;
                }
                long declared = entry.getSize();
                if (declared > AndroidSafetyLimits.MAX_XML_FILE_BYTES
                        || totalXmlExtractedBytes + declared > AndroidSafetyLimits.MAX_TOTAL_XML_BYTES) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            path,
                            "Referenced XML exceeds Stage 1b size cap: " + path);
                    continue;
                }
                Path out = canonicalDir.resolve(path);
                Path parent = out.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                try {
                    long actual = extractEntryBounded(
                            openZipFile,
                            entry,
                            path,
                            out,
                            AndroidSafetyLimits.MAX_XML_FILE_BYTES,
                            true,
                            false);
                    if (totalXmlExtractedBytes + actual > AndroidSafetyLimits.MAX_TOTAL_XML_BYTES) {
                        Files.deleteIfExists(out);
                        currentExtractedBytes = Math.max(0L, currentExtractedBytes - actual);
                        inspectedInventory.remove(path);
                        diag.emit(
                                DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                                DiagnosticSeverity.WARNING,
                                path,
                                "Total Stage 1b XML extracted bytes exceeded cap");
                        break;
                    }
                    totalXmlExtractedBytes += actual;
                    xmlFilesExtractedCount++;
                    extracted.put(path, out);
                } catch (ApkIntakeException e) {
                    Files.deleteIfExists(out);
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            path,
                            "Stage 1b XML extraction failed: " + e.getMessage());
                }
            }
        } finally {
            closeZip();
        }
        return Collections.unmodifiableMap(extracted);
    }

    /**
     * Packages validated canonical {@code classes*.dex} files into a {@code STORED} archive
     * {@code canonical/dex-bundle.zip} for archive-backed loaders without re-opening the untrusted APK.
     */
    public Path createCanonicalDexBundleZip(List<Path> dexFiles) throws IOException {
        Objects.requireNonNull(dexFiles, "dexFiles");
        Path bundlePath = canonicalDir.resolve("dex-bundle.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(bundlePath))) {
            zos.setMethod(ZipOutputStream.STORED);
            byte[] buf = new byte[BUFFER_SIZE];
            for (Path dex : dexFiles) {
                long size = Files.size(dex);
                CRC32 crc = new CRC32();
                try (InputStream in = Files.newInputStream(dex)) {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        crc.update(buf, 0, n);
                    }
                }
                ZipEntry entry = new ZipEntry(dex.getFileName().toString());
                entry.setMethod(ZipEntry.STORED);
                entry.setSize(size);
                entry.setCompressedSize(size);
                entry.setCrc(crc.getValue());
                entry.setTime(0L);
                zos.putNextEntry(entry);
                try (InputStream in = Files.newInputStream(dex)) {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        zos.write(buf, 0, n);
                    }
                }
                zos.closeEntry();
            }
        }
        return bundlePath;
    }

    /**
     * Stage 3 post-Stage-2 {@code arm64-v8a} {@code .so} pre-scan and single-pass extraction (§4.1).
     */
    public Stage3Result extractStage3Arm64Libraries(
            AndroidAnalysisMode mode,
            Set<String> sliceTargetSonames,
            Set<String> appLoadLibraryNames,
            long projectedNativeArtifactCapBytes,
            Arm64ElfSymbolPrescanner prescanner,
            DexDiagnosticSink diag)
            throws IOException {
        Objects.requireNonNull(mode, "mode");
        Objects.requireNonNull(sliceTargetSonames, "sliceTargetSonames");
        Objects.requireNonNull(appLoadLibraryNames, "appLoadLibraryNames");
        Objects.requireNonNull(prescanner, "prescanner");
        Objects.requireNonNull(diag, "diag");

        closeZip();
        deleteRecursively(canonicalDir);
        currentExtractedBytes = 0L;

        List<ExtractedNativeLibrary> resultLibraries = new ArrayList<>();
        List<String> nonJniArm64 = new ArrayList<>();

        if (mode == AndroidAnalysisMode.DEX_ONLY) {
            if (arm64CdEntries.isEmpty() && !nonArm64Abis.isEmpty()) {
                diag.emit(
                        DiagnosticCode.UNSUPPORTED_ABI_ONLY,
                        DiagnosticSeverity.INFO,
                        null,
                        "APK bundles only non-arm64-v8a ABIs: " + String.join(", ", nonArm64Abis));
            } else {
                diag.emit(
                        DiagnosticCode.NO_QUALIFIED_NATIVE_LIBS,
                        DiagnosticSeverity.INFO,
                        null,
                        "DEX_ONLY mode skips native arm64-v8a extraction");
            }
            return new Stage3Result(
                    List.of(), List.of(), buildCappedSecurityRelevantInventory());
        }

        // DEX_AND_NATIVE
        if (!arm64CdEntries.isEmpty()) {
            FileIdentity currentIdentity = FileIdentity.capture(apkPath);
            if (apkIdentity == null || !apkIdentity.matches(currentIdentity)) {
                throw invalidInput(null, "APK file identity changed between Stage 1a and Stage 3");
            }

            Set<String> normalizedLoadTargets = normalizeLoadLibraryTargets(appLoadLibraryNames);
            List<Arm64LibraryCdEntry> ordered = new ArrayList<>(arm64CdEntries);
            ordered.sort(AndroidSafetyLimits.stage3ScanOrder(
                    e -> sliceTargetSonames.contains(e.soname()),
                    e -> normalizedLoadTargets.contains(e.soname()),
                    Arm64LibraryCdEntry::soname));

            if (ordered.size() > AndroidSafetyLimits.MAX_TRACKED_ARM64_LIBRARIES) {
                diag.emit(
                        DiagnosticCode.NATIVE_LIBRARY_LIMIT_EXCEEDED,
                        DiagnosticSeverity.WARNING,
                        null,
                        "lib/arm64-v8a/*.so count (" + ordered.size()
                                + ") exceeded MAX_TRACKED_ARM64_LIBRARIES="
                                + AndroidSafetyLimits.MAX_TRACKED_ARM64_LIBRARIES);
                ordered = ordered.subList(0, AndroidSafetyLimits.MAX_TRACKED_ARM64_LIBRARIES);
            }

            Files.createDirectories(tmpDir);
            Files.createDirectories(extractedNativeDir);
            Path prescanSo = tmpDir.resolve("prescan.so");

            try (SeekableByteChannel ch = Files.newByteChannel(apkPath, StandardOpenOption.READ)) {
                validatePreZipFile(ch);
                try (ZipFile zf = ZipFile.builder()
                        .setSeekableByteChannel(ch)
                        .setCharset(StandardCharsets.UTF_8)
                        .setUseUnicodeExtraFields(false)
                        .get()) {
                    for (Arm64LibraryCdEntry lib : ordered) {
                        ZipArchiveEntry zipEntry = zf.getEntry(lib.entryPath());
                        if (zipEntry == null) {
                            throw invalidInput(
                                    lib.entryPath(), "Stage 3 entry missing on re-open: " + lib.entryPath());
                        }
                        if (lib.uncompressedSize() > projectedNativeArtifactCapBytes
                                || cumulativeDecompressedBytes + lib.uncompressedSize()
                                        > AndroidSafetyLimits.MAX_TOTAL_DECOMPRESSED_BYTES) {
                            resultLibraries.add(new ExtractedNativeLibrary(
                                    lib.soname(), NativeExtractionState.SKIPPED_OVERSIZED, null, null));
                            inspectedInventory.put(
                                    lib.entryPath(),
                                    new SecurityRelevantFile(lib.entryPath(), lib.uncompressedSize(), null));
                            diag.emit(
                                    DiagnosticCode.NATIVE_LIBRARY_LIMIT_EXCEEDED,
                                    DiagnosticSeverity.WARNING,
                                    lib.entryPath(),
                                    "Skipped oversized arm64-v8a library before inflation: " + lib.soname());
                            continue;
                        }

                        Files.deleteIfExists(prescanSo);
                        StreamOutcome streamed;
                        try {
                            streamed = streamToFileAndHash(
                                    zf,
                                    zipEntry,
                                    lib.entryPath(),
                                    prescanSo,
                                    projectedNativeArtifactCapBytes);
                        } catch (ApkIntakeException limitBreach) {
                            Files.deleteIfExists(prescanSo);
                            resultLibraries.add(new ExtractedNativeLibrary(
                                    lib.soname(), NativeExtractionState.SKIPPED_OVERSIZED, null, null));
                            inspectedInventory.put(
                                    lib.entryPath(),
                                    new SecurityRelevantFile(lib.entryPath(), lib.uncompressedSize(), null));
                            diag.emit(
                                    DiagnosticCode.NATIVE_LIBRARY_LIMIT_EXCEEDED,
                                    DiagnosticSeverity.WARNING,
                                    lib.entryPath(),
                                    "Skipped arm64-v8a library exceeding stream/artifact cap: " + lib.soname());
                            continue;
                        }

                        Arm64ElfSymbolPrescanner.ScanResult scan = prescanner.scan(prescanSo);
                        if (scan.nonJniSupportLibrary()) {
                            Files.deleteIfExists(prescanSo);
                            nonJniArm64.add(lib.soname());
                            inspectedInventory.put(
                                    lib.entryPath(),
                                    new SecurityRelevantFile(
                                            lib.entryPath(), streamed.bytesWritten(), streamed.sha256()));
                            diag.emit(
                                    DiagnosticCode.NON_JNI_SUPPORT_LIBRARY,
                                    DiagnosticSeverity.INFO,
                                    lib.entryPath(),
                                    "Skipped confirmed non-JNI arm64-v8a library "
                                            + lib.soname() + ": " + scan.reason());
                            continue;
                        }

                        long extractedCount = resultLibraries.stream()
                                .filter(l -> l.extractionState() == NativeExtractionState.EXTRACTED)
                                .count();
                        if (extractedCount >= AndroidSafetyLimits.MAX_NATIVE_LIBRARIES
                                || currentExtractedBytes + streamed.bytesWritten()
                                        > AndroidSafetyLimits.MAX_EXTRACTED_BYTES) {
                            Files.deleteIfExists(prescanSo);
                            resultLibraries.add(new ExtractedNativeLibrary(
                                    lib.soname(), NativeExtractionState.SKIPPED_OVERSIZED, null, null));
                            inspectedInventory.put(
                                    lib.entryPath(),
                                    new SecurityRelevantFile(lib.entryPath(), streamed.bytesWritten(), null));
                            diag.emit(
                                    DiagnosticCode.NATIVE_LIBRARY_LIMIT_EXCEEDED,
                                    DiagnosticSeverity.WARNING,
                                    lib.entryPath(),
                                    "Skipped JNI arm64-v8a library due to MAX_NATIVE_LIBRARIES/MAX_EXTRACTED_BYTES: "
                                            + lib.soname());
                            continue;
                        }

                        Path targetSo = extractedNativeDir.resolve(lib.soname());
                        Files.move(
                                prescanSo,
                                targetSo,
                                StandardCopyOption.ATOMIC_MOVE,
                                StandardCopyOption.REPLACE_EXISTING);
                        currentExtractedBytes += streamed.bytesWritten();
                        resultLibraries.add(new ExtractedNativeLibrary(
                                lib.soname(),
                                NativeExtractionState.EXTRACTED,
                                streamed.sha256(),
                                targetSo));
                        inspectedInventory.put(
                                lib.entryPath(),
                                new SecurityRelevantFile(
                                        lib.entryPath(), streamed.bytesWritten(), streamed.sha256()));
                    }
                }
            } finally {
                Files.deleteIfExists(prescanSo);
            }
        }

        if (resultLibraries.isEmpty()) {
            if (!nonArm64Abis.isEmpty()) {
                diag.emit(
                        DiagnosticCode.UNSUPPORTED_ABI_ONLY,
                        DiagnosticSeverity.WARNING,
                        null,
                        "Zero qualified arm64-v8a JNI libraries; non-arm64 ABIs present: "
                                + String.join(", ", nonArm64Abis));
            } else {
                diag.emit(
                        DiagnosticCode.NO_QUALIFIED_NATIVE_LIBS,
                        DiagnosticSeverity.INFO,
                        null,
                        "APK contains zero qualified arm64-v8a JNI libraries");
            }
        }

        resultLibraries.sort(Comparator.comparing(
                ExtractedNativeLibrary::soname, AndroidSafetyLimits.canonicalSonameComparator()));
        Collections.sort(nonJniArm64);

        return new Stage3Result(
                Collections.unmodifiableList(resultLibraries),
                Collections.unmodifiableList(nonJniArm64),
                buildCappedSecurityRelevantInventory());
    }

    /**
     * Closes the active Stage 1a/1b {@link ZipFile} and {@link SeekableByteChannel} if open.
     */
    public void closeZip() throws IOException {
        IOException firstError = null;
        if (openZipFile != null) {
            try {
                openZipFile.close();
            } catch (IOException e) {
                firstError = e;
            }
            openZipFile = null;
        }
        if (openChannel != null) {
            try {
                openChannel.close();
            } catch (IOException e) {
                if (firstError == null) {
                    firstError = e;
                }
            }
            openChannel = null;
        }
        if (firstError != null) {
            throw firstError;
        }
    }

    @Override
    public void close() throws IOException {
        closeZip();
    }

    private void resetState() {
        cdEntriesByPath.clear();
        dexCdEntriesByIndex.clear();
        arm64CdEntries.clear();
        nonArm64Abis.clear();
        outOfScopeAbiInventory.clear();
        inspectedInventory.clear();
        nonCodeEntryCount = 0;
        currentExtractedBytes = 0L;
        cumulativeDecompressedBytes = 0L;
        totalXmlExtractedBytes = 0L;
        xmlFilesExtractedCount = 0;
    }

    private void validateAndIndexCentralDirectory(ZipFile zf) {
        Set<String> rawNames = new HashSet<>();
        Set<String> decodedNames = new HashSet<>();
        Set<String> filePaths = new HashSet<>();
        Set<String> dirPaths = new HashSet<>();
        CharsetDecoder utf8Decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);

        Enumeration<ZipArchiveEntry> entries = zf.getEntries();
        while (entries.hasMoreElements()) {
            ZipArchiveEntry entry = entries.nextElement();
            if (entry.getGeneralPurposeBit().usesEncryption()) {
                throw invalidInput(entry.getName(), "Encrypted ZIP entries are rejected");
            }
            int method = entry.getMethod();
            if (method != ZipEntry.STORED && method != ZipEntry.DEFLATED) {
                throw invalidInput(entry.getName(), "Unsupported ZIP compression method: " + method);
            }

            byte[] rawBytes = entry.getRawName();
            String rawKey = new String(rawBytes, StandardCharsets.ISO_8859_1);
            if (!rawNames.add(rawKey)) {
                throw invalidInput(entry.getName(), "Duplicate raw ZIP entry name");
            }
            String decodedName;
            try {
                CharBuffer cb = utf8Decoder.decode(ByteBuffer.wrap(rawBytes));
                decodedName = cb.toString();
            } catch (CharacterCodingException e) {
                throw invalidInput(null, "Invalid UTF-8 ZIP entry name");
            }
            if (!decodedNames.add(decodedName)) {
                throw invalidInput(decodedName, "Duplicate decoded ZIP entry name: " + decodedName);
            }

            validateEntryNameSyntax(decodedName, entry.isDirectory());

            int unixMode = entry.getUnixMode();
            int sIfmt = unixMode & S_IFMT;
            if (sIfmt != 0) {
                if (entry.isDirectory() && sIfmt != S_IFDIR) {
                    throw invalidInput(decodedName, "Directory entry has non-directory POSIX mode");
                }
                if (!entry.isDirectory() && sIfmt != S_IFREG) {
                    throw invalidInput(decodedName, "File entry has non-regular POSIX mode (symlink/special)");
                }
            }

            if (entry.isDirectory()) {
                if (entry.getSize() > 0 || entry.getCompressedSize() > 0) {
                    throw invalidInput(decodedName, "Directory ZIP entry must have zero size: " + decodedName);
                }
                String dirNorm = decodedName.substring(0, decodedName.length() - 1);
                recordDirAndCheckCollisions(dirNorm, filePaths, dirPaths);
                continue;
            }

            if (entry.getSize() < 0 || entry.getCompressedSize() < 0) {
                throw invalidInput(decodedName, "ZIP entry missing size metadata: " + decodedName);
            }
            if (method == ZipEntry.DEFLATED
                    && entry.getSize() >= AndroidSafetyLimits.COMPRESSION_RATIO_ENFORCEMENT_THRESHOLD_BYTES
                    && (entry.getCompressedSize() <= 0
                            || entry.getSize()
                                    > entry.getCompressedSize() * (long) AndroidSafetyLimits.MAX_COMPRESSION_RATIO)) {
                throw invalidInput(
                        decodedName,
                        "Declared ZIP compression ratio exceeds MAX_COMPRESSION_RATIO ("
                                + AndroidSafetyLimits.MAX_COMPRESSION_RATIO + "): " + decodedName);
            }
            recordFileAndCheckCollisions(decodedName, filePaths, dirPaths);
            cdEntriesByPath.put(decodedName, entry);

            if (decodedName.startsWith("lib/")) {
                classifyLibEntry(decodedName, entry);
            } else {
                Matcher dexMatcher = CLASSES_DEX_PATTERN.matcher(decodedName);
                if (dexMatcher.matches()) {
                    String numGroup = dexMatcher.group(1);
                    int dexIndex = (numGroup == null) ? 1 : Integer.parseInt(numGroup);
                    dexCdEntriesByIndex.put(dexIndex, entry);
                } else {
                    nonCodeEntryCount++;
                }
            }
        }
    }

    private void classifyLibEntry(String decodedName, ZipArchiveEntry entry) {
        String rest = decodedName.substring("lib/".length());
        int slash = rest.indexOf('/');
        if (slash <= 0 || slash == rest.length() - 1) {
            throw invalidInput(decodedName, "Malformed lib/ entry path: " + decodedName);
        }
        String abi = rest.substring(0, slash);
        String remainder = rest.substring(slash + 1);
        if ("arm64-v8a".equals(abi)) {
            if (remainder.indexOf('/') >= 0) {
                throw invalidInput(decodedName, "Nested subdirectory under lib/arm64-v8a/: " + decodedName);
            }
            if ("wrap.sh".equals(remainder)) {
                nonCodeEntryCount++;
                return;
            }
            if (!AndroidSafetyLimits.isValidSoname(remainder)) {
                throw invalidInput(decodedName, "Invalid arm64-v8a shared library name: " + decodedName);
            }
            arm64CdEntries.add(new Arm64LibraryCdEntry(
                    decodedName,
                    remainder,
                    entry.getCompressedSize(),
                    entry.getSize(),
                    entry.getCrc(),
                    entry.getMethod()));
        } else {
            if (remainder.endsWith(".so")) {
                nonArm64Abis.add(abi);
                outOfScopeAbiInventory.add(
                        new SecurityRelevantFile(decodedName, entry.getSize(), null));
            } else {
                nonCodeEntryCount++;
            }
        }
    }

    private static void validateEntryNameSyntax(String name, boolean isDir) {
        if (name.isEmpty()) {
            throw invalidInput(null, "Empty ZIP entry name");
        }
        if (name.indexOf('\\') >= 0 || name.indexOf('\0') >= 0) {
            throw invalidInput(name, "Illegal backslash or NUL in ZIP entry name: " + name);
        }
        if (name.startsWith("/") || name.contains("//")) {
            throw invalidInput(name, "Leading slash or empty segment in ZIP entry name: " + name);
        }
        String check = isDir ? name.substring(0, name.length() - 1) : name;
        if (check.isEmpty()) {
            throw invalidInput(name, "Root slash directory entry is illegal");
        }
        String[] segments = check.split("/", -1);
        for (String seg : segments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw invalidInput(name, "Illegal path segment in ZIP entry name: " + name);
            }
        }
    }

    private static void recordDirAndCheckCollisions(
            String dirNorm, Set<String> filePaths, Set<String> dirPaths) {
        if (filePaths.contains(dirNorm)) {
            throw invalidInput(dirNorm, "Directory collides with existing file path: " + dirNorm);
        }
        dirPaths.add(dirNorm);
        checkAncestors(dirNorm, filePaths, dirPaths);
    }

    private static void recordFileAndCheckCollisions(
            String filePath, Set<String> filePaths, Set<String> dirPaths) {
        if (dirPaths.contains(filePath)) {
            throw invalidInput(filePath, "File collides with existing directory path: " + filePath);
        }
        filePaths.add(filePath);
        checkAncestors(filePath, filePaths, dirPaths);
    }

    private static void checkAncestors(
            String path, Set<String> filePaths, Set<String> dirPaths) {
        int idx = path.lastIndexOf('/');
        while (idx > 0) {
            String ancestor = path.substring(0, idx);
            if (filePaths.contains(ancestor)) {
                throw invalidInput(path, "Path-prefix collision between file and directory: " + ancestor);
            }
            dirPaths.add(ancestor);
            idx = ancestor.lastIndexOf('/');
        }
    }

    private long extractEntryBounded(
            ZipFile zf,
            ZipArchiveEntry entry,
            String entryPath,
            Path outPath,
            long maxEntryBytes,
            boolean recordInventory,
            boolean validateDexHeader)
            throws IOException {
        if (entry.getSize() > maxEntryBytes) {
            throw invalidInput(entryPath, "Entry exceeds max byte cap (" + entry.getSize() + " > " + maxEntryBytes + ")");
        }
        if (currentExtractedBytes + entry.getSize() > AndroidSafetyLimits.MAX_EXTRACTED_BYTES) {
            throw invalidInput(entryPath, "Cumulative extracted bytes exceed MAX_EXTRACTED_BYTES");
        }
        if (cumulativeDecompressedBytes + entry.getSize() > AndroidSafetyLimits.MAX_TOTAL_DECOMPRESSED_BYTES) {
            throw invalidInput(entryPath, "Cumulative decompressed bytes exceed MAX_TOTAL_DECOMPRESSED_BYTES");
        }

        StreamOutcome outcome = streamToFileAndHash(zf, entry, entryPath, outPath, maxEntryBytes);
        if (currentExtractedBytes + outcome.bytesWritten() > AndroidSafetyLimits.MAX_EXTRACTED_BYTES) {
            Files.deleteIfExists(outPath);
            throw invalidInput(entryPath, "Actual extracted bytes exceed MAX_EXTRACTED_BYTES");
        }
        if (validateDexHeader) {
            validateDexHeaderAndAdler32(outPath, outcome.bytesWritten(), entryPath);
        }
        currentExtractedBytes += outcome.bytesWritten();
        if (recordInventory) {
            inspectedInventory.put(
                    entryPath,
                    new SecurityRelevantFile(entryPath, outcome.bytesWritten(), outcome.sha256()));
        }
        return outcome.bytesWritten();
    }

    private record StreamOutcome(long bytesWritten, String sha256) {
    }

    private StreamOutcome streamToFileAndHash(
            ZipFile zf,
            ZipArchiveEntry entry,
            String entryPath,
            Path outPath,
            long maxEntryBytes)
            throws IOException {
        MessageDigest sha256 = newSha256();
        CRC32 crc = new CRC32();
        long declaredSize = entry.getSize();
        long declaredCompressed = entry.getCompressedSize();
        long bytesReadTotal = 0L;

        try (InputStream in = zf.getInputStream(entry);
                OutputStream out = Files.newOutputStream(outPath)) {
            byte[] buf = new byte[BUFFER_SIZE];
            int n;
            while ((n = in.read(buf)) != -1) {
                bytesReadTotal += n;
                if (bytesReadTotal > maxEntryBytes) {
                    throw invalidInput(entryPath, "Inflated stream exceeded entry cap: " + entryPath);
                }
                if (bytesReadTotal > declaredSize) {
                    throw invalidInput(entryPath, "Inflated stream exceeded declared CD size: " + entryPath);
                }
                if (cumulativeDecompressedBytes + bytesReadTotal
                        > AndroidSafetyLimits.MAX_TOTAL_DECOMPRESSED_BYTES) {
                    throw invalidInput(entryPath, "Cumulative decompressed stream cap exceeded");
                }
                if (bytesReadTotal >= AndroidSafetyLimits.COMPRESSION_RATIO_ENFORCEMENT_THRESHOLD_BYTES) {
                    if (declaredCompressed <= 0
                            || bytesReadTotal > declaredCompressed * (long) AndroidSafetyLimits.MAX_COMPRESSION_RATIO) {
                        throw invalidInput(
                                entryPath,
                                "Compression ratio exceeds MAX_COMPRESSION_RATIO ("
                                        + AndroidSafetyLimits.MAX_COMPRESSION_RATIO + "): " + entryPath);
                    }
                }
                sha256.update(buf, 0, n);
                crc.update(buf, 0, n);
                out.write(buf, 0, n);
            }
        }

        if (bytesReadTotal != declaredSize) {
            throw invalidInput(
                    entryPath,
                    "Inflated size (" + bytesReadTotal + ") != declared CD size (" + declaredSize + ")");
        }
        if (entry.getCrc() != -1L && crc.getValue() != entry.getCrc()) {
            throw invalidInput(entryPath, "CRC-32 mismatch for entry: " + entryPath);
        }
        cumulativeDecompressedBytes += bytesReadTotal;
        return new StreamOutcome(bytesReadTotal, toHex(sha256.digest()));
    }

    /**
     * Unconditional Stage 1a 112-byte DEX header + Adler-32 validation (§4.1 step 1).
     */
    static void validateDexHeaderAndAdler32(Path dexPath, long expectedFileSize, String entryPath)
            throws IOException {
        if (expectedFileSize < DEX_HEADER_SIZE) {
            throw invalidInput(entryPath, "DEX file smaller than 112-byte header: " + entryPath);
        }
        byte[] header = new byte[DEX_HEADER_SIZE];
        Adler32 adler = new Adler32();
        long totalRead = 0L;
        try (InputStream in = Files.newInputStream(dexPath)) {
            int hdrRead = 0;
            while (hdrRead < DEX_HEADER_SIZE) {
                int n = in.read(header, hdrRead, DEX_HEADER_SIZE - hdrRead);
                if (n < 0) {
                    throw invalidInput(entryPath, "Truncated DEX header: " + entryPath);
                }
                hdrRead += n;
            }
            totalRead = DEX_HEADER_SIZE;
            adler.update(header, 12, DEX_HEADER_SIZE - 12);

            byte[] buf = new byte[BUFFER_SIZE];
            int n;
            while ((n = in.read(buf)) != -1) {
                totalRead += n;
                adler.update(buf, 0, n);
            }
        }

        if (totalRead != expectedFileSize) {
            throw invalidInput(entryPath, "DEX size mismatch on disk: " + entryPath);
        }
        // Validate magic: "dex\n035\0".."dex\n041\0"
        if (header[0] != 'd' || header[1] != 'e' || header[2] != 'x' || header[3] != '\n'
                || header[4] != '0' || header[7] != '\0') {
            throw invalidInput(entryPath, "Invalid DEX magic bytes: " + entryPath);
        }
        boolean validVersion =
                (header[5] == '3' && header[6] >= '5' && header[6] <= '9')
                        || (header[5] == '4' && (header[6] == '0' || header[6] == '1'));
        if (!validVersion) {
            throw invalidInput(entryPath, "Unsupported DEX header version: " + entryPath);
        }

        ByteBuffer hb = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        long checksum = Integer.toUnsignedLong(hb.getInt(8));
        long fileSizeField = Integer.toUnsignedLong(hb.getInt(32));
        long headerSizeField = Integer.toUnsignedLong(hb.getInt(36));
        int endianTagField = hb.getInt(40);

        if (headerSizeField != DEX_HEADER_SIZE) {
            throw invalidInput(entryPath, "Invalid DEX header_size (" + headerSizeField + "): " + entryPath);
        }
        if (endianTagField != DEX_ENDIAN_TAG) {
            throw invalidInput(entryPath, "Invalid DEX endian_tag: " + entryPath);
        }
        if (fileSizeField != totalRead) {
            throw invalidInput(
                    entryPath,
                    "DEX file_size field (" + fileSizeField + ") != actual (" + totalRead + ")");
        }
        if (checksum != adler.getValue()) {
            throw invalidInput(
                    entryPath,
                    "DEX Adler-32 checksum mismatch for " + entryPath);
        }
    }

    private List<SecurityRelevantFile> buildCappedSecurityRelevantInventory() {
        List<SecurityRelevantFile> combined = new ArrayList<>();
        List<SecurityRelevantFile> prioritized = new ArrayList<>(inspectedInventory.values());
        prioritized.sort(Comparator.comparing(SecurityRelevantFile::path));
        for (SecurityRelevantFile f : prioritized) {
            if (combined.size() >= AndroidSafetyLimits.MAX_SECURITY_RELEVANT_FILES) {
                break;
            }
            combined.add(f);
        }
        List<SecurityRelevantFile> abiRest = new ArrayList<>(outOfScopeAbiInventory);
        abiRest.sort(Comparator.comparing(SecurityRelevantFile::path));
        for (SecurityRelevantFile f : abiRest) {
            if (combined.size() >= AndroidSafetyLimits.MAX_SECURITY_RELEVANT_FILES) {
                break;
            }
            combined.add(f);
        }
        combined.sort(Comparator.comparing(SecurityRelevantFile::path));
        return Collections.unmodifiableList(combined);
    }

    private static Set<String> normalizeLoadLibraryTargets(Set<String> rawNames) {
        Set<String> normalized = new HashSet<>();
        for (String name : rawNames) {
            if (name == null || name.isBlank()) {
                continue;
            }
            if (name.endsWith(".so")) {
                normalized.add(name);
            } else {
                normalized.add("lib" + name + ".so");
            }
        }
        return normalized;
    }

    private static boolean isCoreOrLibCollision(String path) {
        return "AndroidManifest.xml".equals(path)
                || "resources.arsc".equals(path)
                || CLASSES_DEX_PATTERN.matcher(path).matches()
                || path.startsWith("lib/");
    }

    private static String expectedDexName(int idx) {
        return idx == 1 ? "classes.dex" : "classes" + idx + ".dex";
    }

    private static ByteBuffer readSlice(SeekableByteChannel channel, long offset, int length)
            throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(length);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        channel.position(offset);
        while (buf.hasRemaining()) {
            int n = channel.read(buf);
            if (n < 0) {
                throw invalidInput(null, "Unexpected EOF reading ZIP header/EOCD");
            }
        }
        buf.flip();
        return buf;
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (!Files.exists(dir)) {
            return;
        }
        try (var stream = Files.walk(dir)) {
            List<Path> paths = stream.sorted(Comparator.reverseOrder()).toList();
            for (Path p : paths) {
                Files.deleteIfExists(p);
            }
        }
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static ApkIntakeException invalidInput(String locationKey, String message) {
        return new ApkIntakeException(
                ExecutionReasonCode.INVALID_INPUT,
                DiagnosticCode.INPUT_VALIDATION_FAILED,
                locationKey,
                message);
    }
}
