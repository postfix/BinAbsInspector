package com.bai.dex.intake;

import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;

/**
 * Lightweight Phase A0 diagnostic callback used by {@code :dex-worker} before
 * {@code :contract}'s shared {@code DiagnosticCollector} relocates in Phase A0.5.
 */
@FunctionalInterface
public interface DexDiagnosticSink {

    /**
     * Records a diagnostic emission for a canonical location key.
     */
    void emit(DiagnosticCode code, DiagnosticSeverity severity, String locationKey, String message);

    /**
     * Returns a no-op diagnostic sink.
     */
    static DexDiagnosticSink noop() {
        return (code, severity, locationKey, message) -> {
        };
    }
}
