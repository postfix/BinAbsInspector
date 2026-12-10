package com.bai.contract;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Objects;

/**
 * Immutable supervisor-to-worker request serialized to {@code /run/input/request.json}.
 */
public record WorkerRequest(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("run_id") String runId,
        @JsonProperty("artifact_sha256") String artifactSha256,
        @JsonProperty("profile_id") String profileId,
        @JsonProperty("manifest_sha256") String manifestSha256,
        @JsonProperty("effective_config") AnalysisConfig effectiveConfig) {

    @JsonCreator
    public WorkerRequest {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Identities.requireNonBlank(runId, "run_id");
        Identities.requireNonBlank(artifactSha256, "artifact_sha256");
        Identities.requireNonBlank(profileId, "profile_id");
        Identities.requireNonBlank(manifestSha256, "manifest_sha256");
        Objects.requireNonNull(effectiveConfig, "effective_config");
    }
}
