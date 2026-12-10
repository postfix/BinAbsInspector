package com.bai.solver;

import com.bai.contract.Identities;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AccessExtent;
import com.bai.env.Context;
import com.bai.env.KSet;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Immutable per-operation fact emitted during read-only post-convergence replay
 * ({@code PurePcodeTransfer} / {@code ScopeReplayCoordinator}) for dependency extraction
 * and compiled Java checkers.
 */
public final class FinalizedOpFact {

    public enum FactKind {
        PCODE_OP,
        CALL_BOUNDARY
    }

    private final FactKind kind;
    private final Identities.ScopeId scopeId;
    private final Identities.NativeOpId opId;
    private final Address instructionAddress;
    private final int opIndex;
    private final int opcode;
    private final PcodeOp pcodeOp;
    private final Context context;
    private final Function function;
    private final Function resolvedCallee;
    private final String resolvedCalleeSymbol;
    private final boolean indirectCall;
    private final boolean tailCall;
    private final AbsEnv preEnv;
    private final AbsEnv postEnv;
    private final List<KSet> inputValues;
    private final KSet outputValue;
    private final List<ALoc> readALocs;
    private final List<ALoc> writtenALocs;
    private final List<AccessExtent> accessExtents;
    private final boolean repWidened;

    private FinalizedOpFact(Builder b) {
        this.kind = Objects.requireNonNull(b.kind, "kind");
        this.scopeId = b.scopeId;
        this.opId = b.opId;
        this.instructionAddress = b.instructionAddress;
        this.opIndex = b.opIndex;
        this.opcode = b.opcode;
        this.pcodeOp = b.pcodeOp;
        this.context = b.context;
        this.function = b.function;
        this.resolvedCallee = b.resolvedCallee;
        this.resolvedCalleeSymbol = b.resolvedCalleeSymbol;
        this.indirectCall = b.indirectCall;
        this.tailCall = b.tailCall;
        this.preEnv = b.preEnv;
        this.postEnv = b.postEnv;
        this.inputValues = b.inputValues == null ? List.of() : Collections.unmodifiableList(List.copyOf(b.inputValues));
        this.outputValue = b.outputValue;
        this.readALocs = b.readALocs == null ? List.of() : Collections.unmodifiableList(List.copyOf(b.readALocs));
        this.writtenALocs = b.writtenALocs == null
                ? List.of() : Collections.unmodifiableList(List.copyOf(b.writtenALocs));
        this.accessExtents = b.accessExtents == null
                ? List.of() : Collections.unmodifiableList(List.copyOf(b.accessExtents));
        this.repWidened = b.repWidened;
    }

    public static Builder builder(FactKind kind) {
        return new Builder(kind);
    }

    public FactKind kind() {
        return kind;
    }

    public Identities.ScopeId scopeId() {
        return scopeId;
    }

    public Identities.NativeOpId opId() {
        return opId;
    }

    public Address instructionAddress() {
        return instructionAddress;
    }

    public int opIndex() {
        return opIndex;
    }

    public int opcode() {
        return opcode;
    }

    public PcodeOp pcodeOp() {
        return pcodeOp;
    }

    public Context context() {
        return context;
    }

    public Function function() {
        return function;
    }

    public Function resolvedCallee() {
        return resolvedCallee;
    }

    public String resolvedCalleeSymbol() {
        return resolvedCalleeSymbol;
    }

    public boolean indirectCall() {
        return indirectCall;
    }

    public boolean tailCall() {
        return tailCall;
    }

    public AbsEnv preEnv() {
        return preEnv;
    }

    public AbsEnv postEnv() {
        return postEnv;
    }

    public List<KSet> inputValues() {
        return inputValues;
    }

    public KSet outputValue() {
        return outputValue;
    }

    public List<ALoc> readALocs() {
        return readALocs;
    }

    public List<ALoc> writtenALocs() {
        return writtenALocs;
    }

    public List<AccessExtent> accessExtents() {
        return accessExtents;
    }

    public boolean repWidened() {
        return repWidened;
    }

    public static final class Builder {
        private final FactKind kind;
        private Identities.ScopeId scopeId;
        private Identities.NativeOpId opId;
        private Address instructionAddress;
        private int opIndex;
        private int opcode = -1;
        private PcodeOp pcodeOp;
        private Context context;
        private Function function;
        private Function resolvedCallee;
        private String resolvedCalleeSymbol;
        private boolean indirectCall;
        private boolean tailCall;
        private AbsEnv preEnv;
        private AbsEnv postEnv;
        private List<KSet> inputValues;
        private KSet outputValue;
        private List<ALoc> readALocs;
        private List<ALoc> writtenALocs;
        private List<AccessExtent> accessExtents;
        private boolean repWidened;

        private Builder(FactKind kind) {
            this.kind = Objects.requireNonNull(kind, "kind");
        }

        public Builder scopeId(Identities.ScopeId v) {
            this.scopeId = v;
            return this;
        }

        public Builder opId(Identities.NativeOpId v) {
            this.opId = v;
            return this;
        }

        public Builder instructionAddress(Address v) {
            this.instructionAddress = v;
            return this;
        }

        public Builder opIndex(int v) {
            this.opIndex = v;
            return this;
        }

        public Builder opcode(int v) {
            this.opcode = v;
            return this;
        }

        public Builder pcodeOp(PcodeOp v) {
            this.pcodeOp = v;
            if (v != null && this.opcode < 0) {
                this.opcode = v.getOpcode();
            }
            return this;
        }

        public Builder context(Context v) {
            this.context = v;
            return this;
        }

        public Builder function(Function v) {
            this.function = v;
            return this;
        }

        public Builder resolvedCallee(Function v) {
            this.resolvedCallee = v;
            return this;
        }

        public Builder resolvedCalleeSymbol(String v) {
            this.resolvedCalleeSymbol = v;
            return this;
        }

        public Builder indirectCall(boolean v) {
            this.indirectCall = v;
            return this;
        }

        public Builder tailCall(boolean v) {
            this.tailCall = v;
            return this;
        }

        public Builder preEnv(AbsEnv v) {
            this.preEnv = v;
            return this;
        }

        public Builder postEnv(AbsEnv v) {
            this.postEnv = v;
            return this;
        }

        public Builder inputValues(List<KSet> v) {
            this.inputValues = v;
            return this;
        }

        public Builder outputValue(KSet v) {
            this.outputValue = v;
            return this;
        }

        public Builder readALocs(List<ALoc> v) {
            this.readALocs = v;
            return this;
        }

        public Builder writtenALocs(List<ALoc> v) {
            this.writtenALocs = v;
            return this;
        }

        public Builder accessExtents(List<AccessExtent> v) {
            this.accessExtents = v;
            return this;
        }

        public Builder repWidened(boolean v) {
            this.repWidened = v;
            return this;
        }

        public FinalizedOpFact build() {
            return new FinalizedOpFact(this);
        }
    }
}
