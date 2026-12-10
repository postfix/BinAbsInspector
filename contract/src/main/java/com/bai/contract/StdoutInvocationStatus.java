package com.bai.contract;

import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Objects;

/**
 * Bounded invocation summary printed to {@code stdout} by {@code bai analyze}.
 */
public record StdoutInvocationStatus(
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("run_id") String runId,
        @JsonProperty("command") String command,
        @JsonProperty("exit_code") int exitCode,
        @JsonProperty("execution_outcome") ExecutionOutcome executionOutcome,
        @JsonProperty("reason_code") ExecutionReasonCode reasonCode,
        @JsonProperty("assessment") OverallAssessment assessment,
        @JsonProperty("report_path") String reportPath,
        @JsonProperty("diagnostic_count") int diagnosticCount) {

    @JsonCreator
    public StdoutInvocationStatus {
        if (schemaVersion != 1) {
            throw new IllegalArgumentException("schema_version must be 1, got: " + schemaVersion);
        }
        Identities.requireNonBlank(command, "command");
        Objects.requireNonNull(executionOutcome, "execution_outcome");
        Objects.requireNonNull(reasonCode, "reason_code");
        Objects.requireNonNull(assessment, "assessment");
        if (diagnosticCount < 0) {
            throw new IllegalArgumentException("diagnostic_count must be >= 0");
        }
    }
}
