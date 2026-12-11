package com.bai.dex;

import com.bai.contract.AndroidSafetyLimits;
import com.bai.contract.StatusEnums.AndroidAnalysisMode;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.dex.intake.ApkIntakeException;
import com.bai.dex.intake.Arm64ElfSymbolPrescanner;
import com.bai.dex.intake.BoundedApkUnpacker;
import com.bai.dex.intake.BoundedApkUnpacker.NativeExtractionState;
import com.bai.dex.intake.BoundedApkUnpacker.Stage1aResult;
import com.bai.dex.intake.BoundedApkUnpacker.Stage3Result;
import com.bai.dex.intake.DexDiagnosticSink;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.zip.Adler32;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class BoundedApkUnpackerTest {

    @Rule
    public final TemporaryFolder tmp = new TemporaryFolder();

    private record EmittedDiag(
            DiagnosticCode code, DiagnosticSeverity severity, String locationKey, String message) {
    }

    private static final class RecordingSink implements DexDiagnosticSink {
        final List<EmittedDiag> diags = new ArrayList<>();

        @Override
        public void emit(
                DiagnosticCode code, DiagnosticSeverity severity, String locationKey, String message) {
            diags.add(new EmittedDiag(code, severity, locationKey, message));
        }
    }

    @Test
    public void testValidApkStage1aAndStage3DexOnlyVsDexAndNative() throws Exception {
        byte[] validDex = createMinimalValidDex();
        byte[] supportElf = Arm64ElfSymbolPrescannerTest.buildElf64(
                false, List.of("add_ints"), List.of("malloc"), false, false, true);
        byte[] jniElf = Arm64ElfSymbolPrescannerTest.buildElf64(
                false, List.of("Java_com_example_Main_parse"), List.of(), false, false, true);

        Path apk = tmp.newFile("valid.apk").toPath();
        writeZip(apk, List.of(
                new RawZipItem("AndroidManifest.xml", new byte[] { 0x03, 0x00, 0x08, 0x00 }, ZipEntry.STORED),
                new RawZipItem("classes.dex", validDex, ZipEntry.DEFLATED),
                new RawZipItem("lib/arm64-v8a/libsupport.so", supportElf, ZipEntry.DEFLATED),
                new RawZipItem("lib/arm64-v8a/libparser.so", jniElf, ZipEntry.DEFLATED),
                new RawZipItem("lib/arm64-v8a/wrap.sh", "#!/system/bin/sh\n".getBytes(StandardCharsets.UTF_8), ZipEntry.DEFLATED),
                new RawZipItem("lib/armeabi-v7a/liblegacy.so", new byte[] { 1, 2, 3, 4 }, ZipEntry.DEFLATED)));

        // DEX_ONLY mode never inflates .so entries
        Path workDexOnly = tmp.newFolder("work-dex-only").toPath();
        RecordingSink sink1 = new RecordingSink();
        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(apk, workDexOnly)) {
            Stage1aResult s1 = unpacker.unpackStage1a(sink1);
            Assert.assertEquals(1, s1.dexFiles().size());
            Assert.assertEquals(List.of("armeabi-v7a"), s1.nonArm64Abis());
            Assert.assertEquals(2, s1.cdArm64SoCount());
            unpacker.extractStage1bXmls(List.of(), sink1);

            Stage3Result s3 = unpacker.extractStage3Arm64Libraries(
                    AndroidAnalysisMode.DEX_ONLY,
                    Set.of(),
                    Set.of(),
                    AndroidSafetyLimits.MAX_APK_NATIVE_ARTIFACT_BYTES,
                    new Arm64ElfSymbolPrescanner(),
                    sink1);
            Assert.assertTrue(s3.libraries().isEmpty());
            Assert.assertTrue(sink1.diags.stream().anyMatch(
                    d -> d.code() == DiagnosticCode.NO_QUALIFIED_NATIVE_LIBS
                            && d.severity() == DiagnosticSeverity.INFO));
            Assert.assertFalse(Files.exists(workDexOnly.resolve("canonical")));
        }

        // DEX_AND_NATIVE skips support .so and extracts JNI .so
        Path workNative = tmp.newFolder("work-native").toPath();
        RecordingSink sink2 = new RecordingSink();
        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(apk, workNative)) {
            unpacker.unpackStage1a(sink2);
            unpacker.extractStage1bXmls(List.of(), sink2);

            Stage3Result s3 = unpacker.extractStage3Arm64Libraries(
                    AndroidAnalysisMode.DEX_AND_NATIVE,
                    Set.of(),
                    Set.of("parser"),
                    AndroidSafetyLimits.MAX_APK_NATIVE_ARTIFACT_BYTES,
                    new Arm64ElfSymbolPrescanner(),
                    sink2);
            Assert.assertEquals(1, s3.libraries().size());
            Assert.assertEquals("libparser.so", s3.libraries().get(0).soname());
            Assert.assertEquals(NativeExtractionState.EXTRACTED, s3.libraries().get(0).extractionState());
            Assert.assertNotNull(s3.libraries().get(0).sha256());
            Assert.assertEquals(List.of("libsupport.so"), s3.nonJniArm64Libraries());
            Assert.assertFalse(Files.exists(workNative.resolve("tmp/prescan.so")));
            Assert.assertTrue(sink2.diags.stream().anyMatch(
                    d -> d.code() == DiagnosticCode.NON_JNI_SUPPORT_LIBRARY
                            && d.severity() == DiagnosticSeverity.INFO));
        }
    }

    @Test
    public void testRejectsJanusPrependedDexAndTrailingBytes() throws Exception {
        Path apk = tmp.newFile("base.apk").toPath();
        writeZip(apk, List.of(
                new RawZipItem("AndroidManifest.xml", new byte[] { 1, 2 }, ZipEntry.STORED),
                new RawZipItem("classes.dex", createMinimalValidDex(), ZipEntry.STORED)));
        byte[] validZip = Files.readAllBytes(apk);

        // Janus prepended DEX bytes
        Path janus = tmp.newFile("janus.apk").toPath();
        byte[] prefix = createMinimalValidDex();
        byte[] combined = new byte[prefix.length + validZip.length];
        System.arraycopy(prefix, 0, combined, 0, prefix.length);
        System.arraycopy(validZip, 0, combined, prefix.length, validZip.length);
        Files.write(janus, combined);
        assertFailsInvalidInput(janus);

        // Trailing bytes past EOCD
        Path trailing = tmp.newFile("trailing.apk").toPath();
        byte[] trailed = new byte[validZip.length + 8];
        System.arraycopy(validZip, 0, trailed, 0, validZip.length);
        Files.write(trailing, trailed);
        assertFailsInvalidInput(trailing);
    }

    @Test
    public void testRejectsZip64SentinelsAndLocator() throws Exception {
        Path apk = tmp.newFile("zip64.apk").toPath();
        writeZip(apk, List.of(
                new RawZipItem("AndroidManifest.xml", new byte[] { 1, 2 }, ZipEntry.STORED),
                new RawZipItem("classes.dex", createMinimalValidDex(), ZipEntry.STORED)));
        byte[] bytes = Files.readAllBytes(apk);

        // Patch EOCD totalEntries (offset size - 22 + 10) to 0xFFFF sentinel
        int eocdPos = bytes.length - 22;
        bytes[eocdPos + 10] = (byte) 0xFF;
        bytes[eocdPos + 11] = (byte) 0xFF;
        Files.write(apk, bytes);

        try (SeekableByteChannel ch = Files.newByteChannel(apk, StandardOpenOption.READ)) {
            ApkIntakeException ex = Assert.assertThrows(
                    ApkIntakeException.class, () -> BoundedApkUnpacker.validatePreZipFile(ch));
            Assert.assertEquals(ExecutionReasonCode.INVALID_INPUT, ex.reasonCode());
        }
    }

    @Test
    public void testRejectsNonContiguousDexAndCorruptDexHeader() throws Exception {
        byte[] validDex = createMinimalValidDex();

        // Missing classes2.dex gap
        Path gapped = tmp.newFile("gapped.apk").toPath();
        writeZip(gapped, List.of(
                new RawZipItem("AndroidManifest.xml", new byte[] { 1, 2 }, ZipEntry.STORED),
                new RawZipItem("classes.dex", validDex, ZipEntry.STORED),
                new RawZipItem("classes3.dex", validDex, ZipEntry.STORED)));
        assertFailsInvalidInput(gapped);

        // Corrupt Adler-32 in classes.dex
        byte[] badChecksumDex = validDex.clone();
        badChecksumDex[8] ^= 0x01;
        Path corruptDexApk = tmp.newFile("corrupt-dex.apk").toPath();
        writeZip(corruptDexApk, List.of(
                new RawZipItem("AndroidManifest.xml", new byte[] { 1, 2 }, ZipEntry.STORED),
                new RawZipItem("classes.dex", badChecksumDex, ZipEntry.STORED)));
        assertFailsInvalidInput(corruptDexApk);
    }

    @Test
    public void testRejectsPathPrefixCollisionsAndInvalidArm64Names() throws Exception {
        byte[] validDex = createMinimalValidDex();

        Path collision = tmp.newFile("collision.apk").toPath();
        writeZip(collision, List.of(
                new RawZipItem("AndroidManifest.xml", new byte[] { 1, 2 }, ZipEntry.STORED),
                new RawZipItem("classes.dex", validDex, ZipEntry.STORED),
                new RawZipItem("res/xml/a", new byte[] { 1 }, ZipEntry.STORED),
                new RawZipItem("res/xml/a/b.xml", new byte[] { 2 }, ZipEntry.STORED)));
        assertFailsInvalidInput(collision);

        Path badSo = tmp.newFile("bad-so.apk").toPath();
        writeZip(badSo, List.of(
                new RawZipItem("AndroidManifest.xml", new byte[] { 1, 2 }, ZipEntry.STORED),
                new RawZipItem("classes.dex", validDex, ZipEntry.STORED),
                new RawZipItem("lib/arm64-v8a/.hidden.so", new byte[] { 1 }, ZipEntry.STORED)));
        assertFailsInvalidInput(badSo);
    }

    @Test
    public void testRejectsZipBombExceedingCompressionRatio() throws Exception {
        byte[] validDex = createMinimalValidDex();
        byte[] bombPayload = new byte[2 * 1024 * 1024]; // 2 MiB of zeros compresses > 1000:1

        Path bomb = tmp.newFile("bomb.apk").toPath();
        writeZip(bomb, List.of(
                new RawZipItem("AndroidManifest.xml", bombPayload, ZipEntry.DEFLATED),
                new RawZipItem("classes.dex", validDex, ZipEntry.STORED)));
        assertFailsInvalidInput(bomb);
    }

    @Test
    public void testFixtureMalformedApksWhenPresent() throws Exception {
        String fixturesProp = System.getProperty("bai.android.fixtures.dir");
        Assume.assumeTrue(fixturesProp != null && !fixturesProp.isBlank());
        Path fixturesDir = Path.of(fixturesProp);
        Path janus = fixturesDir.resolve("janus.apk");
        Path truncated = fixturesDir.resolve("truncated.apk");
        Path zipBomb = fixturesDir.resolve("zip_bomb.apk");
        Assume.assumeTrue(Files.isRegularFile(janus) && Files.isRegularFile(truncated)
                && Files.isRegularFile(zipBomb));

        assertFailsInvalidInput(janus);
        assertFailsInvalidInput(truncated);
        assertFailsInvalidInput(zipBomb);
    }

    private void assertFailsInvalidInput(Path apk) throws IOException {
        Path work = tmp.newFolder().toPath();
        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(apk, work)) {
            ApkIntakeException ex = Assert.assertThrows(
                    ApkIntakeException.class,
                    () -> unpacker.unpackStage1a(DexDiagnosticSink.noop()));
            Assert.assertEquals(ExecutionReasonCode.INVALID_INPUT, ex.reasonCode());
        }
    }

    public static byte[] createMinimalValidDex() {
        byte[] dex = new byte[112];
        byte[] magic = "dex\n035\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, dex, 0, magic.length);
        ByteBuffer bb = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(32, dex.length); // file_size
        bb.putInt(36, 112);        // header_size
        bb.putInt(40, 0x12345678); // endian_tag
        Adler32 adler = new Adler32();
        adler.update(dex, 12, dex.length - 12);
        bb.putInt(8, (int) adler.getValue());
        return dex;
    }

    private record RawZipItem(String name, byte[] data, int method) {
    }

    private static void writeZip(Path out, List<RawZipItem> items) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            for (RawZipItem item : items) {
                ZipEntry entry = new ZipEntry(item.name());
                entry.setTime(0L);
                entry.setMethod(item.method());
                if (item.method() == ZipEntry.STORED) {
                    entry.setSize(item.data().length);
                    entry.setCompressedSize(item.data().length);
                    CRC32 crc = new CRC32();
                    crc.update(item.data());
                    entry.setCrc(crc.getValue());
                }
                zos.putNextEntry(entry);
                zos.write(item.data());
                zos.closeEntry();
            }
        }
        Files.write(out, baos.toByteArray());
    }
}
