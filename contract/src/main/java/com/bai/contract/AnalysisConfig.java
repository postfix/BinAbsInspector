package com.bai.contract;

import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import java.util.Objects;

/**
 * Strict user-authored {@code analysis.json} and materialized {@code effective_config} DTO.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AnalysisConfig(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("profile_id") String profileId,
        @JsonProperty("entry") EntryPoint entry,
        @JsonProperty("entry_mode") EntryMode entryMode,
        @JsonProperty("checker_ids") List<String> checkerIds,
        @JsonProperty("slice_requests") List<SliceRequestSpec> sliceRequests,
        @JsonProperty("analysis") AnalysisSettings analysis,
        @JsonProperty("limits") LimitsSettings limits) {

    @JsonCreator
    public AnalysisConfig {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Identities.requireNonBlank(profileId, "profile_id");
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(checkerIds, "checker_ids");
        checkerIds = List.copyOf(checkerIds);
        if (sliceRequests != null) {
            sliceRequests = List.copyOf(sliceRequests);
        }
    }

    /**
     * Typed entry address ({@code space} and canonical hex {@code offset}).
     */
    public record EntryPoint(
            @JsonProperty("space") String space,
            @JsonProperty("offset") String offset) {

        @JsonCreator
        public EntryPoint {
            Identities.requireNonBlank(space, "space");
            Identities.requireHexOffset(offset, "offset");
        }
    }

    /**
     * Single configured slice request inside {@code slice_requests[]}.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record SliceRequestSpec(
            @JsonProperty("request_id") String requestId,
            @JsonProperty("seed") SliceSeedSelector seed,
            @JsonProperty("direction") SliceDirection direction,
            @JsonProperty("relations") SliceRelations relations,
            @JsonProperty("scope") ScopeId scope,
            @JsonProperty("work_budget") Integer workBudget) {

        @JsonCreator
        public SliceRequestSpec {
            Identities.requireNonBlank(requestId, "request_id");
            Objects.requireNonNull(seed, "seed");
            Objects.requireNonNull(direction, "direction");
            Objects.requireNonNull(relations, "relations");
            Objects.requireNonNull(scope, "scope");
        }
    }
}
