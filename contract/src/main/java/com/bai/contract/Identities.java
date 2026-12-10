package com.bai.contract;

import com.bai.contract.StatusEnums.CorrespondenceStatus;
import com.bai.contract.StatusEnums.ScopeKind;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonSubTypes;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeName;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Namespaced stable identities and scopes separating Raw P-code from Decompiler High P-code.
 */
public final class Identities {

    /**
     * Canonical lowercase hex offset pattern: {@code ^0x(0|[1-9a-f][0-9a-f]*)$}.
     */
    public static final Pattern HEX_OFFSET_PATTERN = Pattern.compile("^0x(0|[1-9a-f][0-9a-f]*)$");

    /**
     * Canonical lowercase 64-hex-digit SHA-256 pattern.
     */
    public static final Pattern SHA256_PATTERN = Pattern.compile("^[0-9a-f]{64}$");

    private Identities() {
    }

    /**
     * Returns {@code true} if {@code value} matches {@link #HEX_OFFSET_PATTERN}.
     */
    public static boolean isValidHexOffset(String value) {
        return value != null && HEX_OFFSET_PATTERN.matcher(value).matches();
    }

    /**
     * Validates that {@code value} is a canonical hex offset.
     */
    public static String requireHexOffset(String value, String fieldName) {
        if (!isValidHexOffset(value)) {
            throw new IllegalArgumentException(fieldName + " must match " + HEX_OFFSET_PATTERN.pattern()
                    + ", got: " + value);
        }
        return value;
    }

    /**
     * Validates that {@code value} is non-null and non-blank.
     */
    public static String requireNonBlank(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must be non-blank");
        }
        return value;
    }

    /**
     * Common polymorphic supertype for slice seeds and resolved slice members in reports.
     */
    @JsonTypeInfo(use = JsonTypeInfo.Id.NAME, include = JsonTypeInfo.As.PROPERTY, property = "kind")
    @JsonSubTypes({
            @JsonSubTypes.Type(value = NativeOpId.class, name = "NATIVE_OP"),
            @JsonSubTypes.Type(value = HighPcodeOpId.class, name = "DECOMPILER_OP"),
            @JsonSubTypes.Type(value = HighVarnodeId.class, name = "DECOMPILER_VARNODE"),
            @JsonSubTypes.Type(value = SliceSeedSelector.NativeOpSeed.class, name = "NATIVE_OP_SEED"),
            @JsonSubTypes.Type(value = SliceSeedSelector.DecompilerOpSeed.class, name = "DECOMPILER_OP_SEED"),
            @JsonSubTypes.Type(value = SliceSeedSelector.DecompilerVarnodeSeed.class, name = "DECOMPILER_VARNODE_SEED")
    })
    public sealed interface SliceSeedOrMember permits SliceMemberId, SliceSeedSelector {
    }

    /**
     * Tagged union for observation and diagnostic locations.
     */
    @JsonTypeInfo(use = JsonTypeInfo.Id.NAME, include = JsonTypeInfo.As.PROPERTY, property = "kind")
    @JsonSubTypes({
            @JsonSubTypes.Type(value = NativeOpId.class, name = "NATIVE_OP"),
            @JsonSubTypes.Type(value = NativeInstrId.class, name = "NATIVE_INSTR"),
            @JsonSubTypes.Type(value = FunctionId.class, name = "FUNCTION"),
            @JsonSubTypes.Type(value = HighPcodeOpId.class, name = "DECOMPILER_OP"),
            @JsonSubTypes.Type(value = HighVarnodeId.class, name = "DECOMPILER_VARNODE")
    })
    public sealed interface LocationId extends Comparable<LocationId>
            permits SliceMemberId, NativeInstrId, FunctionId {

        /**
         * Canonical deterministic string representation used for ID hashing and sorting.
         */
        @JsonIgnore
        String canonicalKey();

        @Override
        default int compareTo(LocationId other) {
            return canonicalKey().compareTo(other.canonicalKey());
        }
    }

    /**
     * Narrowed subtype for resolved slice seeds and slice members.
     */
    @JsonTypeInfo(use = JsonTypeInfo.Id.NAME, include = JsonTypeInfo.As.PROPERTY, property = "kind")
    @JsonSubTypes({
            @JsonSubTypes.Type(value = NativeOpId.class, name = "NATIVE_OP"),
            @JsonSubTypes.Type(value = HighPcodeOpId.class, name = "DECOMPILER_OP"),
            @JsonSubTypes.Type(value = HighVarnodeId.class, name = "DECOMPILER_VARNODE")
    })
    public sealed interface SliceMemberId extends LocationId, SliceSeedOrMember
            permits NativeOpId, HighPcodeOpId, HighVarnodeId {
    }

    /**
     * Identity of a single Raw P-code operation at {@code (space, instr_offset_hex, op_ordinal)}.
     */
    @JsonTypeName("NATIVE_OP")
    public record NativeOpId(
            @JsonProperty("space") String space,
            @JsonProperty("instr_offset_hex") String instrOffsetHex,
            @JsonProperty("op_ordinal") int opOrdinal) implements SliceMemberId {

        @JsonCreator
        public NativeOpId {
            requireNonBlank(space, "space");
            requireHexOffset(instrOffsetHex, "instr_offset_hex");
            if (opOrdinal < 0) {
                throw new IllegalArgumentException("op_ordinal must be >= 0");
            }
        }

        @Override
        @JsonIgnore
        public String canonicalKey() {
            return "NATIVE_OP:" + space + ":" + instrOffsetHex + ":" + opOrdinal;
        }
    }

    /**
     * Identity of a machine instruction at {@code (space, instr_offset_hex)}.
     */
    @JsonTypeName("NATIVE_INSTR")
    public record NativeInstrId(
            @JsonProperty("space") String space,
            @JsonProperty("instr_offset_hex") String instrOffsetHex) implements LocationId {

        @JsonCreator
        public NativeInstrId {
            requireNonBlank(space, "space");
            requireHexOffset(instrOffsetHex, "instr_offset_hex");
        }

        @Override
        @JsonIgnore
        public String canonicalKey() {
            return "NATIVE_INSTR:" + space + ":" + instrOffsetHex;
        }
    }

    /**
     * Identity of a function entry point at {@code (space, entry_offset_hex)}.
     */
    @JsonTypeName("FUNCTION")
    public record FunctionId(
            @JsonProperty("space") String space,
            @JsonProperty("entry_offset_hex") String entryOffsetHex) implements LocationId {

        @JsonCreator
        public FunctionId {
            requireNonBlank(space, "space");
            requireHexOffset(entryOffsetHex, "entry_offset_hex");
        }

        @Override
        @JsonIgnore
        public String canonicalKey() {
            return "FUNCTION:" + space + ":" + entryOffsetHex;
        }
    }

    /**
     * Bounded call-string calling context ordered oldest-to-newest.
     */
    public record ContextId(
            @JsonProperty("function_id") FunctionId functionId,
            @JsonProperty("call_string_hex") List<String> callStringHex) implements Comparable<ContextId> {

        @JsonCreator
        public ContextId {
            Objects.requireNonNull(functionId, "function_id");
            Objects.requireNonNull(callStringHex, "call_string_hex");
            for (int i = 0; i < callStringHex.size(); i++) {
                requireHexOffset(callStringHex.get(i), "call_string_hex[" + i + "]");
            }
            callStringHex = List.copyOf(callStringHex);
        }

        /**
         * Canonical deterministic representation used in hashing and sorting.
         */
        @JsonIgnore
        public String canonicalKey() {
            return "CONTEXT:" + functionId.canonicalKey() + ":[" + String.join(",", callStringHex) + "]";
        }

        @Override
        public int compareTo(ContextId other) {
            return canonicalKey().compareTo(other.canonicalKey());
        }
    }

    /**
     * Identity of a decompiler High P-code operation.
     */
    @JsonTypeName("DECOMPILER_OP")
    public record HighPcodeOpId(
            @JsonProperty("function_id") FunctionId functionId,
            @JsonProperty("seq_target_hex") String seqTargetHex,
            @JsonProperty("seq_time") int seqTime,
            @JsonProperty("seq_uniq") int seqUniq,
            @JsonProperty("correspondence") CorrespondenceStatus correspondence,
            @JsonProperty("mapped_native_op_ids") List<NativeOpId> mappedNativeOpIds) implements SliceMemberId {

        @JsonCreator
        public HighPcodeOpId {
            Objects.requireNonNull(functionId, "function_id");
            requireHexOffset(seqTargetHex, "seq_target_hex");
            if (seqTime < 0) {
                throw new IllegalArgumentException("seq_time must be >= 0");
            }
            if (seqUniq < 0) {
                throw new IllegalArgumentException("seq_uniq must be >= 0");
            }
            Objects.requireNonNull(correspondence, "correspondence");
            Objects.requireNonNull(mappedNativeOpIds, "mapped_native_op_ids");
            for (NativeOpId opId : mappedNativeOpIds) {
                Objects.requireNonNull(opId, "mapped_native_op_ids element");
            }
            mappedNativeOpIds = List.copyOf(mappedNativeOpIds);
        }

        @Override
        @JsonIgnore
        public String canonicalKey() {
            return "DECOMPILER_OP:" + functionId.canonicalKey() + ":" + seqTargetHex + ":" + seqTime + ":" + seqUniq;
        }
    }

    /**
     * Identity of a decompiler High P-code SSA varnode.
     */
    @JsonTypeName("DECOMPILER_VARNODE")
    public record HighVarnodeId(
            @JsonProperty("function_id") FunctionId functionId,
            @JsonProperty("space") String space,
            @JsonProperty("offset_hex") String offsetHex,
            @JsonProperty("size") int size,
            @JsonProperty("def_op_id") HighPcodeOpId defOpId,
            @JsonProperty("unique_id") int uniqueId) implements SliceMemberId {

        @JsonCreator
        public HighVarnodeId {
            Objects.requireNonNull(functionId, "function_id");
            requireNonBlank(space, "space");
            requireHexOffset(offsetHex, "offset_hex");
            if (size < 1) {
                throw new IllegalArgumentException("size must be >= 1");
            }
            if (uniqueId < 0) {
                throw new IllegalArgumentException("unique_id must be >= 0");
            }
        }

        @Override
        @JsonIgnore
        public String canonicalKey() {
            return "DECOMPILER_VARNODE:" + functionId.canonicalKey() + ":" + space + ":" + offsetHex
                    + ":" + size + ":" + uniqueId;
        }
    }

    /**
     * Tagged scope union: {@code RUN}, {@code FUNCTION}, {@code CONTEXT}, or {@code DECOMPILER_LOCAL}.
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ScopeId(
            @JsonProperty("kind") ScopeKind kind,
            @JsonProperty("function_id") FunctionId functionId,
            @JsonProperty("context_id") ContextId contextId) implements Comparable<ScopeId> {

        @JsonCreator
        public ScopeId {
            Objects.requireNonNull(kind, "kind");
        }

        /**
         * Creates a run-level scope.
         */
        public static ScopeId run() {
            return new ScopeId(ScopeKind.RUN, null, null);
        }

        /**
         * Creates a function-level native scope.
         */
        public static ScopeId function(FunctionId functionId) {
            return new ScopeId(ScopeKind.FUNCTION, Objects.requireNonNull(functionId, "functionId"), null);
        }

        /**
         * Creates a context-sensitive native scope.
         */
        public static ScopeId context(ContextId contextId) {
            return new ScopeId(ScopeKind.CONTEXT, null, Objects.requireNonNull(contextId, "contextId"));
        }

        /**
         * Creates a decompiler-local SSA scope.
         */
        public static ScopeId decompilerLocal(FunctionId functionId) {
            return new ScopeId(ScopeKind.DECOMPILER_LOCAL, Objects.requireNonNull(functionId, "functionId"), null);
        }

        /**
         * Canonical deterministic representation used for diagnostic ID hashing and sorting.
         */
        @JsonIgnore
        public String canonicalKey() {
            return switch (kind) {
                case RUN -> "RUN";
                case FUNCTION -> "FUNCTION:" + (functionId == null ? "null" : functionId.canonicalKey());
                case CONTEXT -> "CONTEXT:" + (contextId == null ? "null" : contextId.canonicalKey());
                case DECOMPILER_LOCAL -> "DECOMPILER_LOCAL:"
                        + (functionId == null ? "null" : functionId.canonicalKey());
            };
        }

        @Override
        public int compareTo(ScopeId other) {
            return canonicalKey().compareTo(other.canonicalKey());
        }
    }
}
