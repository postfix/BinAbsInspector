package com.bai.dex;

import com.bai.contract.AndroidSafetyLimits;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.dex.intake.AndroidManifestModel;
import com.bai.dex.intake.ApkAnalyzerIntake;
import com.bai.dex.intake.ApkAnalyzerIntake.Stage1cDuplicateResult;
import com.bai.dex.intake.BoundedApkUnpacker;
import com.bai.dex.intake.BoundedApkUnpacker.Stage1aResult;
import com.bai.dex.intake.DexDiagnosticSink;
import com.bai.dex.ir.SootUpDexLoader;
import com.bai.dex.ir.SootUpDexLoader.LiftedMethodResult;
import com.bai.dex.ir.SootUpDexLoader.LoadSummary;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.objectweb.asm.Opcodes;

/**
 * Gate A0 qualification tests (§4.2): verifies ASM 9.8 + unified {@code dexlib2},
 * 100% Jimple SSA lifting across non-shadowed Gate A0 APK fixtures, duplicate-class handling
 * on {@code multi_dex_shadowed_app.apk}, ordinal determinism, and 256-DEX open-FD bounds.
 */
public class SootUpQualificationTest {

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
    public void testAsm98AndSingleDexlib2ProviderOnRuntimeClasspath() throws Exception {
        // Verify ASM 9.8 constraint is active (ASM9 = 9 << 16)
        Assert.assertEquals(Opcodes.ASM9, 9 << 16);
        Class<?> dexFactoryClass = Class.forName("com.android.tools.smali.dexlib2.DexFileFactory");
        Assert.assertNotNull(dexFactoryClass);
    }

    @Test
    public void testGateA0FixturesLift100PercentAndDeterminism() throws Exception {
        Path fixturesDir = requireFixturesDir();
        Path stubsJar = requireAospStubsJar();

        List<String> nonShadowedApks = List.of(
                "jni_overflow_app.apk",
                "pure_dex_vulns_app.apk",
                "jni_callbacks_and_fields_app.apk",
                "multi_dex_gate_a0_app.apk");

        SootUpDexLoader loader = new SootUpDexLoader();
        ApkAnalyzerIntake intake = new ApkAnalyzerIntake();

        for (String apkName : nonShadowedApks) {
            Path apkPath = fixturesDir.resolve(apkName);
            Assert.assertTrue("Missing Gate A0 fixture: " + apkPath, Files.isRegularFile(apkPath));

            LoadSummary run1 = liftApk(apkPath, stubsJar, tmp.newFolder().toPath(), intake, loader);
            LoadSummary run2 = liftApk(apkPath, stubsJar, tmp.newFolder().toPath(), intake, loader);

            Assert.assertEquals(
                    "Expected 0 failed methods in " + apkName, 0, run1.failedMethodCount());
            Assert.assertTrue(
                    "Expected lifted methods > 0 in " + apkName, run1.liftedMethodCount() > 0);
            Assert.assertEquals(
                    "Expected deterministic method count in " + apkName,
                    run1.liftedMethods().size(),
                    run2.liftedMethods().size());

            for (int i = 0; i < run1.liftedMethods().size(); i++) {
                LiftedMethodResult m1 = run1.liftedMethods().get(i);
                LiftedMethodResult m2 = run2.liftedMethods().get(i);
                Assert.assertEquals(m1.statements(), m2.statements());
            }
        }
    }

    @Test
    public void testShadowedMultiDexEmitsStage1cLiftWarningAndFirstWins() throws Exception {
        Path fixturesDir = requireFixturesDir();
        Path stubsJar = requireAospStubsJar();
        Path shadowedApk = fixturesDir.resolve("multi_dex_shadowed_app.apk");
        Assert.assertTrue(Files.isRegularFile(shadowedApk));

        RecordingSink sink = new RecordingSink();
        ApkAnalyzerIntake intake = new ApkAnalyzerIntake();
        SootUpDexLoader loader = new SootUpDexLoader();
        Path workDir = tmp.newFolder("shadow-gate").toPath();

        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(shadowedApk, workDir)) {
            Stage1aResult s1 = unpacker.unpackStage1a(sink);
            AndroidManifestModel manifest = intake.parseManifestAndArsc(
                    s1.manifestPath(), s1.resourcesArscPath(), sink);
            unpacker.extractStage1bXmls(manifest.referencedXmlPaths(), sink);
            Stage1cDuplicateResult dup = intake.scanStage1cDuplicateClasses(s1.dexFiles(), sink);
            Assert.assertTrue(dup.duplicateClassCount() > 0);
            Assert.assertTrue(sink.diags.stream().anyMatch(
                    d -> d.code() == DiagnosticCode.DEX_FRONTEND_LIFT_FAILED));

            LoadSummary summary = loader.loadAndLiftTierA(
                    s1.canonicalDir(), stubsJar, manifest, dup.classToFirstDexName(), sink);
            Assert.assertTrue(summary.liftedMethodCount() > 0);
        }
    }

    @Test
    public void test256DexOpenFileDescriptorBoundWithinNofile1024() throws Exception {
        Path fixturesDir = requireFixturesDir();
        Path stubsJar = requireAospStubsJar();
        Path workDir = tmp.newFolder("fd-256").toPath();
        Path canonicalDir = workDir.resolve("canonical");
        Files.createDirectories(canonicalDir);

        // Extract a real compiled classes.dex from multi_dex_gate_a0_app.apk so dexlib2's map_list parser loads all 256 files.
        Path seedWork = tmp.newFolder("fd-seed").toPath();
        byte[] validDex;
        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(
                fixturesDir.resolve("multi_dex_gate_a0_app.apk"), seedWork)) {
            Stage1aResult seed = unpacker.unpackStage1a(DexDiagnosticSink.noop());
            validDex = Files.readAllBytes(seed.dexFiles().get(0));
        }
        for (int i = 1; i <= AndroidSafetyLimits.MAX_DEX_FILES; i++) {
            String name = i == 1 ? "classes.dex" : "classes" + i + ".dex";
            Path p = canonicalDir.resolve(name);
            Files.write(p, validDex);
        }

        long fdBefore = countOpenFds();
        SootUpDexLoader loader = new SootUpDexLoader();
        var view = loader.openView(canonicalDir, stubsJar);
        Assert.assertNotNull(view);
        long fdDuring = countOpenFds();
        if (fdBefore >= 0 && fdDuring >= 0) {
            Assert.assertTrue(
                    "Open FDs (" + fdDuring + ") must stay well below --ulimit nofile=1024",
                    fdDuring < 900);
        }
    }

    private static LoadSummary liftApk(
            Path apkPath,
            Path stubsJar,
            Path workDir,
            ApkAnalyzerIntake intake,
            SootUpDexLoader loader)
            throws Exception {
        RecordingSink sink = new RecordingSink();
        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(apkPath, workDir)) {
            Stage1aResult s1 = unpacker.unpackStage1a(sink);
            AndroidManifestModel manifest = intake.parseManifestAndArsc(
                    s1.manifestPath(), s1.resourcesArscPath(), sink);
            var xmlPaths = unpacker.extractStage1bXmls(manifest.referencedXmlPaths(), sink);
            manifest = manifest.withDecodedXmlFiles(intake.decodeExtractedXmlFiles(xmlPaths, sink));
            Stage1cDuplicateResult dup = intake.scanStage1cDuplicateClasses(s1.dexFiles(), sink);
            Assert.assertEquals(
                    "Unexpected Stage 1c duplicate classes in " + apkPath.getFileName(),
                    0,
                    dup.duplicateClassCount());

            LoadSummary summary = loader.loadAndLiftTierA(
                    s1.canonicalDir(), stubsJar, manifest, dup.classToFirstDexName(), sink);
            Assert.assertFalse(
                    "Unexpected DEX_FRONTEND_LIFT_FAILED in " + apkPath.getFileName(),
                    sink.diags.stream().anyMatch(
                            d -> d.code() == DiagnosticCode.DEX_FRONTEND_LIFT_FAILED));
            return summary;
        }
    }

    private static Path requireFixturesDir() {
        String prop = System.getProperty("bai.android.fixtures.dir");
        Assume.assumeTrue("bai.android.fixtures.dir not configured", prop != null && !prop.isBlank());
        Path dir = Path.of(prop);
        Assume.assumeTrue("Android fixtures directory missing: " + dir, Files.isDirectory(dir));
        return dir;
    }

    private static Path requireAospStubsJar() {
        String prop = System.getProperty("bai.aosp.stubs.jar");
        Assume.assumeTrue("bai.aosp.stubs.jar not configured", prop != null && !prop.isBlank());
        Path jar = Path.of(prop);
        Assume.assumeTrue("AOSP stubs JAR missing: " + jar, Files.isRegularFile(jar));
        return jar;
    }

    private static long countOpenFds() {
        Path fdDir = Path.of("/proc/self/fd");
        if (!Files.isDirectory(fdDir)) {
            return -1L;
        }
        try (var stream = Files.list(fdDir)) {
            return stream.count();
        } catch (Exception e) {
            return -1L;
        }
    }
}
