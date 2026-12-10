package com.bai.contract;

import com.bai.contract.AnalysisReport.Diagnostic;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Objects;

/**
 * Structured host readiness report emitted by {@code bai doctor}.
 */
public record DoctorReport(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("ok") boolean ok,
        @JsonProperty("podman_rootless") boolean podmanRootless,
        @JsonProperty("cgroup_v2_memory") boolean cgroupV2Memory,
        @JsonProperty("cgroup_v2_pids") boolean cgroupV2Pids,
        @JsonProperty("memory_oom_group_zero") boolean memoryOomGroupZero,
        @JsonProperty("selinux_enforcing") boolean selinuxEnforcing,
        @JsonProperty("ulimit_fsize_ok") boolean ulimitFsizeOk,
        @JsonProperty("memory_peak_readable") boolean memoryPeakReadable,
        @JsonProperty("profile_images") List<ProfileImageStatus> profileImages,
        @JsonProperty("diagnostics") List<Diagnostic> diagnostics) {

    @JsonCreator
    public DoctorReport {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Objects.requireNonNull(profileImages, "profile_images");
        Objects.requireNonNull(diagnostics, "diagnostics");
        profileImages = List.copyOf(profileImages);
        diagnostics = List.copyOf(diagnostics);
    }

    /**
     * Local availability status for a pinned profile OCI image digest.
     */
    public record ProfileImageStatus(
            @JsonProperty("profile_id") String profileId,
            @JsonProperty("oci_image_ref") String ociImageRef,
            @JsonProperty("present") boolean present) {

        @JsonCreator
        public ProfileImageStatus {
            Identities.requireNonBlank(profileId, "profile_id");
            Identities.requireNonBlank(ociImageRef, "oci_image_ref");
        }
    }
}
