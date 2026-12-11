package com.bai.contract;

import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.StatusEnums.AndroidAnalysisMode;
import com.bai.contract.StatusEnums.AndroidComponentType;
import com.bai.contract.StatusEnums.AndroidObligationId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.JniArgProvenance;
import com.bai.contract.StatusEnums.NativeObligationId;
import java.util.ArrayList;
import java.util.List;
import org.junit.Assert;
import org.junit.Test;

public class AndroidSafetyLimitsTest {

    @Test
    public void testFixedAndroidSafetyLimitsMatchSpec() {
        Assert.assertEquals(300_000L, AndroidSafetyLimits.DEX_WALL_TIME_MS);
        Assert.assertEquals(180_000L, AndroidSafetyLimits.PER_LIBRARY_WALL_TIME_MS);
        Assert.assertEquals(16, AndroidSafetyLimits.MAX_NATIVE_LIBRARIES);
        Assert.assertEquals(256, AndroidSafetyLimits.MAX_TRACKED_ARM64_LIBRARIES);

        Assert.assertEquals(16_384, AndroidSafetyLimits.MAX_APK_ENTRIES);
        Assert.assertEquals(16L * 1024 * 1024, AndroidSafetyLimits.MAX_CENTRAL_DIRECTORY_BYTES);
        Assert.assertEquals(1024, AndroidSafetyLimits.MAX_SECURITY_RELEVANT_FILES);

        Assert.assertEquals(256, AndroidSafetyLimits.MAX_DEX_FILES);
        Assert.assertEquals(256, AndroidSafetyLimits.MAX_SECURITY_XML_FILES);

        Assert.assertEquals(16L * 1024 * 1024, AndroidSafetyLimits.MAX_MANIFEST_BYTES);
        Assert.assertEquals(32L * 1024 * 1024, AndroidSafetyLimits.MAX_ARSC_BYTES);
        Assert.assertEquals(4L * 1024 * 1024, AndroidSafetyLimits.MAX_XML_FILE_BYTES);
        Assert.assertEquals(32L * 1024 * 1024, AndroidSafetyLimits.MAX_TOTAL_XML_BYTES);
        Assert.assertEquals(16L * 1024 * 1024, AndroidSafetyLimits.MAX_DECODED_XML_BYTES);

        Assert.assertEquals(4294967296L, AndroidSafetyLimits.NATIVE_WORKSPACE_CEILING_BYTES);
        Assert.assertEquals(512L * 1024 * 1024, AndroidSafetyLimits.MAX_EXTRACTED_BYTES);
        Assert.assertEquals(64L * 1024 * 1024, AndroidSafetyLimits.MAX_APK_NATIVE_ARTIFACT_BYTES);
        Assert.assertEquals(64L * 1024 * 1024, AndroidSafetyLimits.DEX_TMP_HEADROOM_BYTES);
        Assert.assertEquals(7L * 1024 * 1024, AndroidSafetyLimits.NATIVE_INPUT_OVERHEAD_BYTES);
        Assert.assertEquals(519L * 1024 * 1024, AndroidSafetyLimits.NATIVE_POOL_RESERVE_BYTES);

        Assert.assertEquals(1073741824L, AndroidSafetyLimits.MAX_TOTAL_DECOMPRESSED_BYTES);
        Assert.assertEquals(100, AndroidSafetyLimits.MAX_COMPRESSION_RATIO);
        Assert.assertEquals(1024L * 1024, AndroidSafetyLimits.COMPRESSION_RATIO_ENFORCEMENT_THRESHOLD_BYTES);

        Assert.assertEquals(200_000, AndroidSafetyLimits.MAX_DEX_METHODS);
        Assert.assertEquals(500_000, AndroidSafetyLimits.MAX_DEX_CALLGRAPH_EDGES);
        Assert.assertEquals(64, AndroidSafetyLimits.MAX_DIAGNOSTICS_PER_CODE);

        Assert.assertEquals(64, AndroidSafetyLimits.MAX_JNI_ENTRIES_PER_LIBRARY);
        Assert.assertEquals(256, AndroidSafetyLimits.MAX_MATERIALIZED_HELPER_FUNCTIONS);
        Assert.assertEquals(1000, AndroidSafetyLimits.MIN_ENTRY_WORKLIST_STEPS);
        Assert.assertEquals(64, AndroidSafetyLimits.MAX_SOLVER_QUERIES_PER_ENTRY);

        Assert.assertEquals(1024, AndroidSafetyLimits.MAX_JNI_SEEDS);
        Assert.assertEquals(2L * 1024 * 1024, AndroidSafetyLimits.MAX_JNI_SEEDS_BYTES);
        Assert.assertEquals(2048, AndroidSafetyLimits.MAX_JNI_BRIDGE_EDGES);
        Assert.assertEquals(2L * 1024 * 1024, AndroidSafetyLimits.REPORT_MERGE_RESERVE_BYTES);
    }

    @Test
    public void testProjectedNativeArtifactCapBytesWithClamping() {
        // Default 2 GiB APK workspace -> 64 MiB cap
        AnalysisConfig defaultCfg = configWithWorkspace(2L * 1024 * 1024 * 1024);
        Assert.assertEquals(64L * 1024 * 1024, AndroidSafetyLimits.projectedNativeArtifactCapBytes(defaultCfg));

        // 600 MiB workspace -> (600 - 519) MiB = 81 MiB child -> 81 / 4 MiB = 21233664
        AnalysisConfig tightCfg = configWithWorkspace(600L * 1024 * 1024);
        Assert.assertEquals((81L * 1024 * 1024) / 4L, AndroidSafetyLimits.projectedNativeArtifactCapBytes(tightCfg));

        // Below pool reserve -> clamped to 0 (never negative)
        AnalysisConfig underflowCfg = configWithWorkspace(100L * 1024 * 1024);
        Assert.assertEquals(0L, AndroidSafetyLimits.projectedNativeArtifactCapBytes(underflowCfg));

        // Huge workspace -> capped by NATIVE_WORKSPACE_CEILING_BYTES and MAX_APK_NATIVE_ARTIFACT_BYTES
        AnalysisConfig hugeCfg = configWithWorkspace(16L * 1024 * 1024 * 1024);
        Assert.assertEquals(64L * 1024 * 1024, AndroidSafetyLimits.projectedNativeArtifactCapBytes(hugeCfg));

        // Null limits or workspaceBytes -> 0
        AnalysisConfig nullLimitsCfg = new AnalysisConfig(
                1, "linux-x86_64-elf-sysv-v1", new EntryPoint("ram", "0x1000"),
                EntryMode.GENERIC, List.of(), List.of(), null, null);
        Assert.assertEquals(0L, AndroidSafetyLimits.projectedNativeArtifactCapBytes(nullLimitsCfg));
    }

    @Test
    public void testValidSonamePattern() {
        Assert.assertTrue(AndroidSafetyLimits.isValidSoname("libparser.so"));
        Assert.assertTrue(AndroidSafetyLimits.isValidSoname("libc++_shared.so"));
        Assert.assertTrue(AndroidSafetyLimits.isValidSoname("libfoo-1.2_bar.so"));

        Assert.assertFalse(AndroidSafetyLimits.isValidSoname(null));
        Assert.assertFalse(AndroidSafetyLimits.isValidSoname(""));
        Assert.assertFalse(AndroidSafetyLimits.isValidSoname(".hidden.so"));
        Assert.assertFalse(AndroidSafetyLimits.isValidSoname("-dash.so"));
        Assert.assertFalse(AndroidSafetyLimits.isValidSoname("arm64-v8a/libparser.so"));
        Assert.assertFalse(AndroidSafetyLimits.isValidSoname("wrap.sh"));
        Assert.assertFalse(AndroidSafetyLimits.isValidSoname("libcrypto.so.1"));
    }

    @Test
    public void testCanonicalSonameOrderingComparators() {
        record CandidateLib(String soname, boolean sliceTarget, boolean loadLibTarget) {
        }

        List<CandidateLib> libs = new ArrayList<>(List.of(
                new CandidateLib("libz_plain.so", false, false),
                new CandidateLib("liba_plain.so", false, false),
                new CandidateLib("libb_load.so", false, true),
                new CandidateLib("liba_load.so", false, true),
                new CandidateLib("libz_slice.so", true, false),
                new CandidateLib("liba_slice_load.so", true, true)));

        libs.sort(AndroidSafetyLimits.stage3ScanOrder(
                CandidateLib::sliceTarget,
                CandidateLib::loadLibTarget,
                CandidateLib::soname));

        Assert.assertEquals(
                List.of(
                        "liba_slice_load.so",
                        "libz_slice.so",
                        "liba_load.so",
                        "libb_load.so",
                        "liba_plain.so",
                        "libz_plain.so"),
                libs.stream().map(CandidateLib::soname).toList());

        libs.sort(AndroidSafetyLimits.nativeLaunchOrder(
                CandidateLib::sliceTarget,
                CandidateLib::soname));

        Assert.assertEquals(
                List.of(
                        "liba_slice_load.so",
                        "libz_slice.so",
                        "liba_load.so",
                        "liba_plain.so",
                        "libb_load.so",
                        "libz_plain.so"),
                libs.stream().map(CandidateLib::soname).toList());
    }

    @Test
    public void testPhaseA0StatusEnumsAndV1Preservation() {
        Assert.assertEquals(2, AndroidAnalysisMode.values().length);
        Assert.assertEquals(5, AndroidComponentType.values().length);
        Assert.assertEquals(2, JniArgProvenance.values().length);
        Assert.assertEquals(6, AndroidObligationId.values().length);

        // V1 closed enums remain untouched
        Assert.assertEquals(6, CapabilityId.values().length);
        Assert.assertEquals(7, NativeObligationId.values().length);

        // New §3.5 diagnostic codes exist and hash deterministically with 4-arg v1 computeDiagnosticId
        DiagnosticCode[] newCodes = {
            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
            DiagnosticCode.DEX_FRONTEND_LIFT_FAILED,
            DiagnosticCode.DEX_METHOD_LIMIT_EXCEEDED,
            DiagnosticCode.DEX_CALLGRAPH_EDGE_LIMIT_EXCEEDED,
            DiagnosticCode.DEX_PHANTOM_CLASS_SYNTHESIZED,
            DiagnosticCode.DYNAMIC_CODE_LOADING_UNRESOLVED,
            DiagnosticCode.REFLECTION_TARGET_UNRESOLVED,
            DiagnosticCode.NO_QUALIFIED_NATIVE_LIBS,
            DiagnosticCode.NON_JNI_SUPPORT_LIBRARY,
            DiagnosticCode.UNSUPPORTED_ABI_ONLY,
            DiagnosticCode.NATIVE_LIBRARY_LIMIT_EXCEEDED,
            DiagnosticCode.UNRESOLVED_JNI_LIBRARY_LOAD,
            DiagnosticCode.NATIVE_RETURN_UNMODELED,
            DiagnosticCode.UNRESOLVED_JNI_REGISTRATION,
            DiagnosticCode.JNI_ENTRY_LIMIT_EXCEEDED,
            DiagnosticCode.JNI_CALLBACK_UNMODELED,
            DiagnosticCode.JNI_MANAGED_STATE_MUTATION_UNMODELED,
            DiagnosticCode.JNI_MANAGED_STATE_READ_UNMODELED,
            DiagnosticCode.JNI_OBJECT_IDENTITY_UNTRACKED,
            DiagnosticCode.JNI_UNSEEDED_ARG,
            DiagnosticCode.UNMATCHED_JNI_METHOD
        };
        for (DiagnosticCode code : newCodes) {
            String diagId = StatusEnums.computeDiagnosticId(code, null, null, "sample");
            Assert.assertTrue(diagId.startsWith("DIAG-"));
            Assert.assertEquals(17, diagId.length());
        }
    }

    private static AnalysisConfig configWithWorkspace(long workspaceBytes) {
        LimitsSettings limits = new LimitsSettings(
                null, null, null, null, null, null, null, workspaceBytes, null, null);
        return new AnalysisConfig(
                1, "linux-x86_64-elf-sysv-v1", new EntryPoint("ram", "0x1000"),
                EntryMode.GENERIC, List.of(), List.of(), null, limits);
    }
}
