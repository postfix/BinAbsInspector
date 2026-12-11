package com.bai.contract;

import java.util.Comparator;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Non-overridable Android safety limits, budget projection helpers, and canonical {@code .so}
 * ordering comparators shared across {@code :contract}, {@code :dex-worker}, and {@code :supervisor}.
 */
public final class AndroidSafetyLimits {

    /** Canonical APK-extracted shared library filename pattern (§2). */
    public static final Pattern VALID_SONAME_PATTERN =
            Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._+-]*\\.so$");

    // Wall-time & pipeline budget limits (§2, §3.1)
    public static final long DEX_WALL_TIME_MS = 300_000L;
    public static final long PER_LIBRARY_WALL_TIME_MS = 180_000L;
    public static final long FINALIZATION_RESERVE_MS = 10_000L;
    public static final long MIN_NATIVE_LIBRARY_WALL_TIME_MS = 60_000L;
    public static final long MIN_APK_WALL_TIME_EXECUTION_FLOOR_MS = 60_000L;
    public static final long MIN_APK_REPORT_BYTES = 4L * 1024 * 1024;
    public static final long MIN_NATIVE_REMAINING_REPORT_BYTES = 1L * 1024 * 1024;
    public static final long MIN_WORKER_MEMORY_BYTES = 1536L * 1024 * 1024;
    public static final long MIN_CHILD_NATIVE_WORKSPACE_BYTES = 64L * 1024 * 1024;

    // Native library admission caps (§3.1)
    public static final int MAX_NATIVE_LIBRARIES = 16;
    public static final int MAX_TRACKED_ARM64_LIBRARIES = 256;

    // APK ZIP Central Directory & intake inventory caps (§3.1)
    public static final int MAX_APK_ENTRIES = 16_384;
    public static final long MAX_CENTRAL_DIRECTORY_BYTES = 16L * 1024 * 1024;
    public static final int MAX_SECURITY_RELEVANT_FILES = 1024;

    // DEX & Stage 1b XML file count caps (§3.1)
    public static final int MAX_DEX_FILES = 256;
    public static final int MAX_SECURITY_XML_FILES = 256;

    // Stage 1a/1b per-file, total, and decoded XML heap-protection caps (§3.1)
    public static final long MAX_MANIFEST_BYTES = 16L * 1024 * 1024;
    public static final long MAX_ARSC_BYTES = 32L * 1024 * 1024;
    public static final long MAX_XML_FILE_BYTES = 4L * 1024 * 1024;
    public static final long MAX_TOTAL_XML_BYTES = 32L * 1024 * 1024;
    public static final long MAX_DECODED_XML_BYTES = 16L * 1024 * 1024;

    // Workspace, extraction & child native artifact caps (§2, §3.1)
    public static final long NATIVE_WORKSPACE_CEILING_BYTES = 4_294_967_296L;
    public static final long MAX_EXTRACTED_BYTES = 512L * 1024 * 1024;
    public static final long MAX_APK_NATIVE_ARTIFACT_BYTES = 64L * 1024 * 1024;
    public static final long DEX_TMP_HEADROOM_BYTES = 64L * 1024 * 1024;
    public static final long NATIVE_INPUT_OVERHEAD_BYTES = 7L * 1024 * 1024;
    public static final long NATIVE_POOL_RESERVE_BYTES =
            MAX_EXTRACTED_BYTES + NATIVE_INPUT_OVERHEAD_BYTES;

    // Cumulative inflation & zip-bomb ratio caps (§3.1)
    public static final long MAX_TOTAL_DECOMPRESSED_BYTES = 1_073_741_824L;
    public static final int MAX_COMPRESSION_RATIO = 100;
    public static final long COMPRESSION_RATIO_ENFORCEMENT_THRESHOLD_BYTES = 1024L * 1024;

    // SootUp DEX lift & call-graph caps (§3.1)
    public static final int MAX_DEX_METHODS = 200_000;
    public static final int MAX_DEX_CALLGRAPH_EDGES = 500_000;

    // Diagnostic & Container 2 JNI limits (§3.1)
    public static final int MAX_DIAGNOSTICS_PER_CODE = 64;
    public static final int MAX_JNI_ENTRIES_PER_LIBRARY = 64;
    public static final int MAX_MATERIALIZED_HELPER_FUNCTIONS = 256;
    public static final int MIN_ENTRY_WORKLIST_STEPS = 1000;
    public static final int MAX_SOLVER_QUERIES_PER_ENTRY = 64;

    // JNI seed & report merge limits (§2, §3.1)
    public static final int MAX_JNI_SEEDS = 1024;
    public static final long MAX_JNI_SEEDS_BYTES = 2L * 1024 * 1024;
    public static final int MAX_JNI_BRIDGE_EDGES = 2048;
    public static final long REPORT_MERGE_RESERVE_BYTES = 2L * 1024 * 1024;
    public static final long DEX_AND_NATIVE_REPORT_CAP_BYTES = 16L * 1024 * 1024;

    private static final Comparator<String> SONAME_COMPARATOR =
            Comparator.nullsLast(String::compareTo);

    private AndroidSafetyLimits() {
    }

    /**
     * Returns {@code true} if {@code soname} matches {@link #VALID_SONAME_PATTERN}.
     */
    public static boolean isValidSoname(String soname) {
        return soname != null && VALID_SONAME_PATTERN.matcher(soname).matches();
    }

    /**
     * Computes fixed per-library child workspace budget:
     * {@code max(0, min(NATIVE_WORKSPACE_CEILING_BYTES, apkWorkspaceBytes - NATIVE_POOL_RESERVE_BYTES))}.
     */
    public static long childNativeWorkspaceBytes(long apkWorkspaceBytes) {
        if (apkWorkspaceBytes <= NATIVE_POOL_RESERVE_BYTES) {
            return 0L;
        }
        long remaining = apkWorkspaceBytes - NATIVE_POOL_RESERVE_BYTES;
        return Math.max(0L, Math.min(NATIVE_WORKSPACE_CEILING_BYTES, remaining));
    }

    /**
     * Computes projected per-library native artifact cap:
     * {@code max(0, min(MAX_APK_NATIVE_ARTIFACT_BYTES, childNativeWorkspaceBytes(apkWorkspaceBytes) / 4))}.
     */
    public static long projectedNativeArtifactCapBytes(long apkWorkspaceBytes) {
        long childWorkspace = childNativeWorkspaceBytes(apkWorkspaceBytes);
        return Math.max(0L, Math.min(MAX_APK_NATIVE_ARTIFACT_BYTES, childWorkspace / 4L));
    }

    /**
     * Computes {@code projected_native_artifact_cap_bytes} from {@code effectiveConfig} (§2),
     * clamping negative or missing workspace values to {@code 0}.
     */
    public static long projectedNativeArtifactCapBytes(AnalysisConfig effectiveConfig) {
        Objects.requireNonNull(effectiveConfig, "effectiveConfig");
        long workspaceBytes = 0L;
        if (effectiveConfig.limits() != null && effectiveConfig.limits().workspaceBytes() != null) {
            workspaceBytes = effectiveConfig.limits().workspaceBytes();
        }
        return projectedNativeArtifactCapBytes(workspaceBytes);
    }

    /**
     * Returns canonical ascending lexicographical {@code soname} comparator.
     */
    public static Comparator<String> canonicalSonameComparator() {
        return SONAME_COMPARATOR;
    }

    /**
     * Returns Stage 3 {@code lib/arm64-v8a/*.so} scan/admission comparator (§2, §4.1):
     * {@code (isSliceTarget DESC, isAppLoadLibraryTarget DESC, soname ASC)}.
     */
    public static <T> Comparator<T> stage3ScanOrder(
            Predicate<T> isSliceTarget,
            Predicate<T> isAppLoadLibraryTarget,
            Function<T, String> sonameExtractor) {
        Objects.requireNonNull(isSliceTarget, "isSliceTarget");
        Objects.requireNonNull(isAppLoadLibraryTarget, "isAppLoadLibraryTarget");
        Objects.requireNonNull(sonameExtractor, "sonameExtractor");
        return (a, b) -> {
            int sliceCmp = Boolean.compare(isSliceTarget.test(b), isSliceTarget.test(a));
            if (sliceCmp != 0) {
                return sliceCmp;
            }
            int loadCmp = Boolean.compare(isAppLoadLibraryTarget.test(b), isAppLoadLibraryTarget.test(a));
            if (loadCmp != 0) {
                return loadCmp;
            }
            return SONAME_COMPARATOR.compare(sonameExtractor.apply(a), sonameExtractor.apply(b));
        };
    }

    /**
     * Returns {@code Container 2} launch comparator (§2):
     * {@code (isSliceTarget DESC, soname ASC)}.
     */
    public static <T> Comparator<T> nativeLaunchOrder(
            Predicate<T> isSliceTarget,
            Function<T, String> sonameExtractor) {
        Objects.requireNonNull(isSliceTarget, "isSliceTarget");
        Objects.requireNonNull(sonameExtractor, "sonameExtractor");
        return (a, b) -> {
            int sliceCmp = Boolean.compare(isSliceTarget.test(b), isSliceTarget.test(a));
            if (sliceCmp != 0) {
                return sliceCmp;
            }
            return SONAME_COMPARATOR.compare(sonameExtractor.apply(a), sonameExtractor.apply(b));
        };
    }
}
