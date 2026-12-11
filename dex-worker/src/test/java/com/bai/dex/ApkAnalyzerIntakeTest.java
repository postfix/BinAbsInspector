package com.bai.dex;

import com.bai.contract.StatusEnums.AndroidComponentType;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.dex.intake.AndroidManifestModel;
import com.bai.dex.intake.AndroidManifestModel.ComponentRecord;
import com.bai.dex.intake.ApkAnalyzerIntake;
import com.bai.dex.intake.ApkAnalyzerIntake.Stage1cDuplicateResult;
import com.bai.dex.intake.ApkIntakeException;
import com.bai.dex.intake.BoundedApkUnpacker;
import com.bai.dex.intake.BoundedApkUnpacker.Stage1aResult;
import com.bai.dex.intake.DexDiagnosticSink;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class ApkAnalyzerIntakeTest {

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
    public void testTierAOwnershipExcludesTierBManifestPrefixesAndEnforcesDotBoundary() {
        String xml = """
                <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                          package="com.example.app"
                          android:versionCode="42">
                    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="30"/>
                    <application android:name=".MyApp">
                        <activity android:name=".MainActivity">
                            <intent-filter>
                                <action android:name="android.intent.action.MAIN"/>
                            </intent-filter>
                        </activity>
                        <activity-alias android:name="com.alias.pkg.EntryAlias"
                                        android:targetActivity="com.feature.target.TargetActivity"
                                        android:exported="false"/>
                        <provider android:name="androidx.startup.InitializationProvider"
                                  android:authorities="com.example.app.androidx-startup"
                                  android:exported="false"/>
                    </application>
                </manifest>
                """;
        ApkAnalyzerIntake intake = new ApkAnalyzerIntake();
        RecordingSink sink = new RecordingSink();
        AndroidManifestModel model = intake.parseDecodedManifestXml(
                xml.getBytes(StandardCharsets.UTF_8), null, sink);

        Assert.assertEquals("com.example.app", model.packageName());
        Assert.assertEquals(42L, model.versionCode());
        Assert.assertTrue(model.isAppOwnedClass("com.example.app.MainActivity"));
        Assert.assertTrue(model.isAppOwnedClass("com.feature.target.TargetActivity"));
        Assert.assertTrue(model.isAppOwnedClass("com.alias.pkg.EntryAlias"));

        // Dot-delimited check: sibling prefix without dot must NOT match
        Assert.assertFalse(model.isAppOwnedClass("com.example.app2.OtherClass"));
        // Tier-B androidx provider must NOT promote "androidx.startup" into app-owned packages
        Assert.assertFalse(model.isAppOwnedClass("androidx.startup.InitializationProvider"));
        Assert.assertFalse(model.isAppOwnedClass("androidx.startup.Helper"));
        Assert.assertFalse(model.isTierAClass("androidx.startup.Helper"));
        Assert.assertFalse(model.isTierAClass("kotlin.collections.CollectionsKt"));
        Assert.assertTrue(model.isTierAClass("com.thirdparty.sdk.Client"));

        // Exact Tier-B manifest component stays in tierBLifecycleRoots
        Assert.assertEquals(1, model.tierBLifecycleRoots().size());
        Assert.assertEquals(
                "androidx.startup.InitializationProvider",
                model.tierBLifecycleRoots().get(0).className());
    }

    @Test
    public void testAndroid12ExportabilityTruthTableAndApplicationDefaults() {
        // targetSdk 33: omitted exported with <intent-filter> is flagged as Android 12+ violation
        String xmlApi33 = """
                <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                          package="com.example.v33">
                    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33"/>
                    <application>
                        <activity android:name=".MissingExported">
                            <intent-filter><action android:name="com.example.ACTION"/></intent-filter>
                        </activity>
                        <activity android:name=".DisabledExported"
                                  android:enabled="false"
                                  android:exported="true"/>
                        <service android:name=".ExplicitExported" android:exported="true"/>
                        <provider android:name=".ImplicitProvider"
                                  android:authorities="com.example.v33.prov"/>
                    </application>
                </manifest>
                """;
        ApkAnalyzerIntake intake = new ApkAnalyzerIntake();
        RecordingSink sink = new RecordingSink();
        AndroidManifestModel m33 = intake.parseDecodedManifestXml(
                xmlApi33.getBytes(StandardCharsets.UTF_8), null, sink);

        Assert.assertFalse(m33.debuggable());
        Assert.assertTrue(m33.allowBackup());
        Assert.assertFalse(m33.usesCleartextTraffic()); // targetSdk >= 28 default

        ComponentRecord missing = findComp(m33, "com.example.v33.MissingExported");
        Assert.assertFalse(missing.effectiveExported());
        Assert.assertTrue(missing.android12MissingExportedViolation());

        ComponentRecord disabled = findComp(m33, "com.example.v33.DisabledExported");
        Assert.assertFalse(disabled.effectiveExported());

        ComponentRecord explicit = findComp(m33, "com.example.v33.ExplicitExported");
        Assert.assertTrue(explicit.effectiveExported());

        ComponentRecord provider = findComp(m33, "com.example.v33.ImplicitProvider");
        Assert.assertFalse(provider.effectiveExported());
        Assert.assertEquals(AndroidComponentType.PROVIDER, provider.componentType());

        // targetSdk 16: omitted exported <provider> defaults to exported, cleartext defaults true
        String xmlApi16 = """
                <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                          package="com.example.v16">
                    <uses-sdk android:minSdkVersion="14" android:targetSdkVersion="16"/>
                    <application>
                        <provider android:name=".LegacyProvider"
                                  android:authorities="com.example.v16.prov"/>
                    </application>
                </manifest>
                """;
        AndroidManifestModel m16 = intake.parseDecodedManifestXml(
                xmlApi16.getBytes(StandardCharsets.UTF_8), null, sink);
        Assert.assertTrue(m16.usesCleartextTraffic());
        Assert.assertTrue(findComp(m16, "com.example.v16.LegacyProvider").effectiveExported());
    }

    @Test
    public void testRejectsDoctypeDtdAndUnresolvedManifestBoolEmitsWarning() {
        String xxeXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <!DOCTYPE manifest [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
                <manifest package="com.example.xxe"><application/></manifest>
                """;
        ApkAnalyzerIntake intake = new ApkAnalyzerIntake();
        ApkIntakeException ex = Assert.assertThrows(
                ApkIntakeException.class,
                () -> intake.parseDecodedManifestXml(
                        xxeXml.getBytes(StandardCharsets.UTF_8), null, DexDiagnosticSink.noop()));
        Assert.assertEquals(ExecutionReasonCode.INVALID_INPUT, ex.reasonCode());

        String unresolvedBoolXml = """
                <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                          package="com.example.resref">
                    <application android:debuggable="@bool/is_dbg"/>
                </manifest>
                """;
        RecordingSink sink = new RecordingSink();
        AndroidManifestModel model = intake.parseDecodedManifestXml(
                unresolvedBoolXml.getBytes(StandardCharsets.UTF_8), null, sink);
        Assert.assertFalse(model.debuggable());
        Assert.assertTrue(sink.diags.stream().anyMatch(
                d -> d.code() == DiagnosticCode.APK_MANIFEST_DECODE_FAILED
                        && d.severity() == DiagnosticSeverity.WARNING));
    }

    @Test
    public void testFixtureStage1bAndStage1cDuplicateClassesWhenPresent() throws Exception {
        String fixturesProp = System.getProperty("bai.android.fixtures.dir");
        Assume.assumeTrue(fixturesProp != null && !fixturesProp.isBlank());
        Path fixturesDir = Path.of(fixturesProp);
        Path pureDexApk = fixturesDir.resolve("pure_dex_vulns_app.apk");
        Path shadowedApk = fixturesDir.resolve("multi_dex_shadowed_app.apk");
        Path multiDexApk = fixturesDir.resolve("multi_dex_gate_a0_app.apk");
        Assume.assumeTrue(Files.isRegularFile(pureDexApk)
                && Files.isRegularFile(shadowedApk)
                && Files.isRegularFile(multiDexApk));

        ApkAnalyzerIntake intake = new ApkAnalyzerIntake();

        // Pure DEX app: manifest + res/xml-v24/network_security_config.xml
        RecordingSink pureSink = new RecordingSink();
        Path pureWork = tmp.newFolder("pure-work").toPath();
        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(pureDexApk, pureWork)) {
            Stage1aResult s1 = unpacker.unpackStage1a(pureSink);
            AndroidManifestModel manifest = intake.parseManifestAndArsc(
                    s1.manifestPath(), s1.resourcesArscPath(), pureSink);
            Assert.assertFalse(manifest.referencedXmlPaths().isEmpty());
            var xmlPaths = unpacker.extractStage1bXmls(manifest.referencedXmlPaths(), pureSink);
            var decodedXml = intake.decodeExtractedXmlFiles(xmlPaths, pureSink);
            Assert.assertFalse(decodedXml.isEmpty());
        }

        // multi_dex_gate_a0_app: zero duplicate classes
        RecordingSink multiSink = new RecordingSink();
        Path multiWork = tmp.newFolder("multi-work").toPath();
        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(multiDexApk, multiWork)) {
            Stage1aResult s1 = unpacker.unpackStage1a(multiSink);
            unpacker.extractStage1bXmls(List.of(), multiSink);
            Stage1cDuplicateResult dup = intake.scanStage1cDuplicateClasses(s1.dexFiles(), multiSink);
            Assert.assertEquals(0, dup.duplicateClassCount());
        }

        // multi_dex_shadowed_app: Stage 1c detects duplicate class and retains classes.dex first-wins
        RecordingSink shadowSink = new RecordingSink();
        Path shadowWork = tmp.newFolder("shadow-work").toPath();
        try (BoundedApkUnpacker unpacker = new BoundedApkUnpacker(shadowedApk, shadowWork)) {
            Stage1aResult s1 = unpacker.unpackStage1a(shadowSink);
            unpacker.extractStage1bXmls(List.of(), shadowSink);
            Stage1cDuplicateResult dup = intake.scanStage1cDuplicateClasses(s1.dexFiles(), shadowSink);
            Assert.assertTrue(dup.duplicateClassCount() > 0);
            Assert.assertEquals(
                    "classes.dex",
                    dup.classToFirstDexName().get("com.bai.fixtures.shadowed.ShadowedTarget"));
            Assert.assertTrue(shadowSink.diags.stream().anyMatch(
                    d -> d.code() == DiagnosticCode.DEX_FRONTEND_LIFT_FAILED
                            && d.severity() == DiagnosticSeverity.WARNING));
        }
    }

    private static ComponentRecord findComp(AndroidManifestModel model, String name) {
        return model.components().stream()
                .filter(c -> name.equals(c.className()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing component: " + name));
    }
}
