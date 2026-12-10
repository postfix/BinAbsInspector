package com.bai.env.funcs;

import com.bai.contract.Identities;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AccessExtent;
import com.bai.env.ClobberState.ClobberSpan;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable transfer output produced by pure evaluation of an external function model
 * ({@code ExternalFunctionBase.evaluate(..., ReadOnlyRunContext)}).
 */
public final class ModelTransferResult {

    /**
     * Lightweight diagnostic record produced during pure model evaluation.
     */
    public record DiagnosticRecord(
            DiagnosticCode code,
            DiagnosticSeverity severity,
            String message,
            Identities.LocationId locationId) {

        public DiagnosticRecord {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(severity, "severity");
            message = (message == null || message.isBlank()) ? code.name() : message;
        }
    }

    private final AbsEnv outEnv;
    private final List<ALoc> readALocs;
    private final List<ALoc> writtenALocs;
    private final List<AccessExtent> readExtents;
    private final List<AccessExtent> writeExtents;
    private final List<AccessExtent> accessExtents;
    private final List<ClobberSpan> clobberedSpans;
    private final List<DiagnosticRecord> diagnostics;
    private final boolean clobberedWritable;

    private ModelTransferResult(Builder builder) {
        this.outEnv = new AbsEnv(Objects.requireNonNull(builder.outEnv, "outEnv"));
        this.readALocs = List.copyOf(builder.readALocs);
        this.writtenALocs = List.copyOf(builder.writtenALocs);
        this.readExtents = List.copyOf(builder.readExtents);
        this.writeExtents = List.copyOf(builder.writeExtents);
        List<AccessExtent> combined = new ArrayList<>(
                this.readExtents.size() + this.writeExtents.size());
        combined.addAll(this.readExtents);
        combined.addAll(this.writeExtents);
        this.accessExtents = Collections.unmodifiableList(combined);
        this.clobberedSpans = List.copyOf(builder.clobberedSpans);
        this.diagnostics = List.copyOf(builder.diagnostics);
        this.clobberedWritable = builder.clobberedWritable;
    }

    public static Builder builder(AbsEnv outEnv) {
        return new Builder(outEnv);
    }

    /**
     * Returns a fresh copy of the resulting abstract environment.
     */
    public AbsEnv outEnv() {
        return new AbsEnv(outEnv);
    }

    public List<ALoc> readALocs() {
        return readALocs;
    }

    public List<ALoc> writtenALocs() {
        return writtenALocs;
    }

    public List<AccessExtent> readExtents() {
        return readExtents;
    }

    public List<AccessExtent> writeExtents() {
        return writeExtents;
    }

    public List<AccessExtent> accessExtents() {
        return accessExtents;
    }

    public List<ClobberSpan> clobberedSpans() {
        return clobberedSpans;
    }

    public List<DiagnosticRecord> diagnostics() {
        return diagnostics;
    }

    public boolean clobberedWritable() {
        return clobberedWritable;
    }

    /**
     * Builder for {@link ModelTransferResult}.
     */
    public static final class Builder {

        private AbsEnv outEnv;
        private final Set<ALoc> readALocs = new LinkedHashSet<>();
        private final Set<ALoc> writtenALocs = new LinkedHashSet<>();
        private final List<AccessExtent> readExtents = new ArrayList<>();
        private final List<AccessExtent> writeExtents = new ArrayList<>();
        private final List<ClobberSpan> clobberedSpans = new ArrayList<>();
        private final List<DiagnosticRecord> diagnostics = new ArrayList<>();
        private boolean clobberedWritable;

        private Builder(AbsEnv outEnv) {
            this.outEnv = Objects.requireNonNull(outEnv, "outEnv");
        }

        public Builder outEnv(AbsEnv outEnv) {
            this.outEnv = Objects.requireNonNull(outEnv, "outEnv");
            return this;
        }

        public Builder addReadALoc(ALoc aLoc) {
            if (aLoc != null) {
                readALocs.add(aLoc);
            }
            return this;
        }

        public Builder addWrittenALoc(ALoc aLoc) {
            if (aLoc != null) {
                writtenALocs.add(aLoc);
            }
            return this;
        }

        public Builder addReadExtent(AccessExtent extent) {
            if (extent != null) {
                readExtents.add(extent);
            }
            return this;
        }

        public Builder addWriteExtent(AccessExtent extent) {
            if (extent != null) {
                writeExtents.add(extent);
            }
            return this;
        }

        public Builder addClobberedSpan(ClobberSpan span) {
            if (span != null) {
                clobberedSpans.add(span);
            }
            return this;
        }

        public Builder addDiagnostic(DiagnosticRecord diagnostic) {
            if (diagnostic != null) {
                diagnostics.add(diagnostic);
            }
            return this;
        }

        public Builder clobberedWritable(boolean clobberedWritable) {
            this.clobberedWritable = clobberedWritable;
            return this;
        }

        public ModelTransferResult build() {
            return new ModelTransferResult(this);
        }
    }
}
