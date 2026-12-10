package com.bai.contract;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Objects;

/**
 * Structured output emitted by {@code bai version}.
 */
public record VersionReport(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("engine_revision") String engineRevision,
        @JsonProperty("profiles") List<ProfileEntry> profiles) {

    @JsonCreator
    public VersionReport {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Identities.requireNonBlank(engineRevision, "engine_revision");
        Objects.requireNonNull(profiles, "profiles");
        profiles = List.copyOf(profiles);
    }

    /**
     * Single pinned profile entry in {@link VersionReport}.
     */
    public record ProfileEntry(
            @JsonProperty("profile_id") String profileId,
            @JsonProperty("manifest_sha256") String manifestSha256,
            @JsonProperty("oci_image_ref") String ociImageRef) {

        @JsonCreator
        public ProfileEntry {
            Identities.requireNonBlank(profileId, "profile_id");
            Identities.requireNonBlank(manifestSha256, "manifest_sha256");
            Identities.requireNonBlank(ociImageRef, "oci_image_ref");
        }
    }
}
