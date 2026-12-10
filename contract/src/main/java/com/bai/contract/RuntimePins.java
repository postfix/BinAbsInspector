package com.bai.contract;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Objects;

/**
 * Runtime OCI image digest pins ({@code conf/runtime-pins.json}) mapping each profile
 * and manifest SHA-256 to an immutable container image reference.
 */
public record RuntimePins(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("pins") List<Pin> pins) {

    @JsonCreator
    public RuntimePins {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Objects.requireNonNull(pins, "pins");
        pins = List.copyOf(pins);
    }

    /**
     * Single profile-to-image digest pin entry.
     */
    public record Pin(
            @JsonProperty("profile_id") String profileId,
            @JsonProperty("manifest_sha256") String manifestSha256,
            @JsonProperty("oci_image_ref") String ociImageRef) {

        @JsonCreator
        public Pin {
            Identities.requireNonBlank(profileId, "profile_id");
            Identities.requireNonBlank(manifestSha256, "manifest_sha256");
            Identities.requireNonBlank(ociImageRef, "oci_image_ref");
        }
    }
}
