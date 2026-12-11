package com.bai.dex.intake;

import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import java.util.Objects;

/**
 * Fail-closed intake exception carrying machine-readable {@link ExecutionReasonCode}
 * and {@link DiagnosticCode} classification.
 */
public final class ApkIntakeException extends RuntimeException {

    private final ExecutionReasonCode reasonCode;
    private final DiagnosticCode diagnosticCode;
    private final String locationKey;

    public ApkIntakeException(
            ExecutionReasonCode reasonCode,
            DiagnosticCode diagnosticCode,
            String locationKey,
            String message) {
        super(message);
        this.reasonCode = Objects.requireNonNull(reasonCode, "reasonCode");
        this.diagnosticCode = Objects.requireNonNull(diagnosticCode, "diagnosticCode");
        this.locationKey = locationKey;
    }

    public ApkIntakeException(
            ExecutionReasonCode reasonCode,
            DiagnosticCode diagnosticCode,
            String locationKey,
            String message,
            Throwable cause) {
        super(message, cause);
        this.reasonCode = Objects.requireNonNull(reasonCode, "reasonCode");
        this.diagnosticCode = Objects.requireNonNull(diagnosticCode, "diagnosticCode");
        this.locationKey = locationKey;
    }

    public ExecutionReasonCode reasonCode() {
        return reasonCode;
    }

    public DiagnosticCode diagnosticCode() {
        return diagnosticCode;
    }

    public String locationKey() {
        return locationKey;
    }
}
