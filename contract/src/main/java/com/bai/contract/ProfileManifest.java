package com.bai.contract;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Objects;

/**
 * Immutable profile manifest describing target binary format, Ghidra language/cspec,
 * pinned analyzer lists, budget defaults/ceilings, and registered strict checker IDs.
 */
public record ProfileManifest(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("profile_id") String profileId,
        @JsonProperty("host_os") String hostOs,
        @JsonProperty("host_arch") String hostArch,
        @JsonProperty("target_format") String targetFormat,
        @JsonProperty("ghidra_loader") String ghidraLoader,
        @JsonProperty("ghidra_language") String ghidraLanguage,
        @JsonProperty("ghidra_cspec") String ghidraCspec,
        @JsonProperty("pointer_bytes") int pointerBytes,
        @JsonProperty("analyzers_enabled") List<String> analyzersEnabled,
        @JsonProperty("analyzers_disabled") List<String> analyzersDisabled,
        @JsonProperty("defaults") BudgetBundle defaults,
        @JsonProperty("ceilings") BudgetBundle ceilings,
        @JsonProperty("registered_checker_ids") List<String> registeredCheckerIds) {

    public static final String PROFILE_DARWIN_ARM64 = "darwin-arm64-macho-v1";
    public static final String PROFILE_ELF64 = "linux-x86_64-elf-sysv-v1";
    public static final String PROFILE_PE32 = "win-x86_32-pe-x86-v1";
    public static final String PROFILE_PE64 = "win-x86_64-pe-msx64-v1";

    private static final List<String> EMBEDDED_IDS = List.of(
            PROFILE_DARWIN_ARM64,
            PROFILE_ELF64,
            PROFILE_PE32,
            PROFILE_PE64
    );

    @JsonCreator
    public ProfileManifest {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Identities.requireNonBlank(profileId, "profile_id");
        Identities.requireNonBlank(hostOs, "host_os");
        Identities.requireNonBlank(hostArch, "host_arch");
        Identities.requireNonBlank(targetFormat, "target_format");
        Identities.requireNonBlank(ghidraLoader, "ghidra_loader");
        Identities.requireNonBlank(ghidraLanguage, "ghidra_language");
        Identities.requireNonBlank(ghidraCspec, "ghidra_cspec");
        if (pointerBytes != 4 && pointerBytes != 8) {
            throw new IllegalArgumentException("pointer_bytes must be 4 or 8, got: " + pointerBytes);
        }
        Objects.requireNonNull(analyzersEnabled, "analyzers_enabled");
        Objects.requireNonNull(analyzersDisabled, "analyzers_disabled");
        Objects.requireNonNull(defaults, "defaults");
        Objects.requireNonNull(ceilings, "ceilings");
        Objects.requireNonNull(registeredCheckerIds, "registered_checker_ids");
        analyzersEnabled = List.copyOf(analyzersEnabled);
        analyzersDisabled = List.copyOf(analyzersDisabled);
        registeredCheckerIds = List.copyOf(registeredCheckerIds);
    }

    /**
     * Returns sorted list of embedded profile IDs packaged in {@code :contract}.
     */
    public static List<String> embeddedProfileIds() {
        return EMBEDDED_IDS;
    }

    /**
     * Loads and strictly parses the embedded manifest for {@code profileId}.
     */
    public static ProfileManifest loadEmbedded(String profileId) {
        return StrictJsonCodec.readValue(embeddedManifestBytes(profileId), ProfileManifest.class);
    }

    /**
     * Returns the exact SHA-256 hex digest of the embedded profile manifest resource bytes.
     */
    public static String embeddedManifestSha256(String profileId) {
        return StrictJsonCodec.sha256Hex(embeddedManifestBytes(profileId));
    }

    /**
     * Reads raw bytes of the embedded profile manifest resource for {@code profileId}.
     */
    public static byte[] embeddedManifestBytes(String profileId) {
        if (profileId == null || !EMBEDDED_IDS.contains(profileId)) {
            throw new IllegalArgumentException("Unsupported profile_id: " + profileId);
        }
        String resourcePath = "/profiles/" + profileId + ".json";
        try (InputStream is = ProfileManifest.class.getResourceAsStream(resourcePath)) {
            if (is == null) {
                throw new IllegalStateException("Missing embedded profile manifest resource: " + resourcePath);
            }
            return is.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read embedded profile manifest: " + resourcePath, e);
        }
    }

    /**
     * Paired analysis and resource-limit budget settings.
     */
    public record BudgetBundle(
            @JsonProperty("analysis") AnalysisSettings analysis,
            @JsonProperty("limits") LimitsSettings limits) {

        @JsonCreator
        public BudgetBundle {
            Objects.requireNonNull(analysis, "analysis");
            Objects.requireNonNull(limits, "limits");
        }
    }

    /**
     * Analysis domain and solver bounds (nullable fields when used as config overrides).
     */
    public record AnalysisSettings(
            @JsonProperty("k") Integer k,
            @JsonProperty("call_string_k") Integer callStringK,
            @JsonProperty("max_origins") Integer maxOrigins,
            @JsonProperty("max_worklist_steps") Integer maxWorklistSteps,
            @JsonProperty("enable_z3") Boolean enableZ3) {

        @JsonCreator
        public AnalysisSettings {
        }
    }

    /**
     * Resource and containment limits (nullable fields when used as config overrides).
     */
    public record LimitsSettings(
            @JsonProperty("artifact_bytes") Long artifactBytes,
            @JsonProperty("wall_time_ms") Long wallTimeMs,
            @JsonProperty("solver_query_ms") Long solverQueryMs,
            @JsonProperty("solver_total_ms") Long solverTotalMs,
            @JsonProperty("dependency_work_budget") Integer dependencyWorkBudget,
            @JsonProperty("worker_memory_bytes") Long workerMemoryBytes,
            @JsonProperty("worker_tasks") Integer workerTasks,
            @JsonProperty("workspace_bytes") Long workspaceBytes,
            @JsonProperty("report_bytes") Long reportBytes,
            @JsonProperty("termination_grace_ms") Long terminationGraceMs) {

        @JsonCreator
        public LimitsSettings {
        }
    }
}
