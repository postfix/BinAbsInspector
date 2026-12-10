package com.bai.contract;

import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.SliceSeedOrMember;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonSubTypes;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeName;
import java.util.Objects;

/**
 * Input slice seed selectors accepted in user-authored {@code analysis.json}.
 */
@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, include = JsonTypeInfo.As.PROPERTY, property = "kind")
@JsonSubTypes({
        @JsonSubTypes.Type(value = SliceSeedSelector.NativeOpSeed.class, name = "NATIVE_OP_SEED"),
        @JsonSubTypes.Type(value = SliceSeedSelector.DecompilerOpSeed.class, name = "DECOMPILER_OP_SEED"),
        @JsonSubTypes.Type(value = SliceSeedSelector.DecompilerVarnodeSeed.class, name = "DECOMPILER_VARNODE_SEED")
})
public sealed interface SliceSeedSelector extends SliceSeedOrMember
        permits SliceSeedSelector.NativeOpSeed,
                SliceSeedSelector.DecompilerOpSeed,
                SliceSeedSelector.DecompilerVarnodeSeed {

    /**
     * Raw P-code operation seed selector.
     */
    @JsonTypeName("NATIVE_OP_SEED")
    record NativeOpSeed(
            @JsonProperty("space") String space,
            @JsonProperty("instr_offset_hex") String instrOffsetHex,
            @JsonProperty("op_ordinal") int opOrdinal) implements SliceSeedSelector {

        @JsonCreator
        public NativeOpSeed {
            Identities.requireNonBlank(space, "space");
            Identities.requireHexOffset(instrOffsetHex, "instr_offset_hex");
            if (opOrdinal < 0) {
                throw new IllegalArgumentException("op_ordinal must be >= 0");
            }
        }
    }

    /**
     * Decompiler High P-code operation seed selector.
     */
    @JsonTypeName("DECOMPILER_OP_SEED")
    record DecompilerOpSeed(
            @JsonProperty("function_id") FunctionId functionId,
            @JsonProperty("seq_target_hex") String seqTargetHex,
            @JsonProperty("seq_time") int seqTime,
            @JsonProperty("seq_uniq") int seqUniq) implements SliceSeedSelector {

        @JsonCreator
        public DecompilerOpSeed {
            Objects.requireNonNull(functionId, "function_id");
            Identities.requireHexOffset(seqTargetHex, "seq_target_hex");
            if (seqTime < 0) {
                throw new IllegalArgumentException("seq_time must be >= 0");
            }
            if (seqUniq < 0) {
                throw new IllegalArgumentException("seq_uniq must be >= 0");
            }
        }
    }

    /**
     * Decompiler High P-code varnode seed selector.
     */
    @JsonTypeName("DECOMPILER_VARNODE_SEED")
    record DecompilerVarnodeSeed(
            @JsonProperty("function_id") FunctionId functionId,
            @JsonProperty("space") String space,
            @JsonProperty("offset_hex") String offsetHex,
            @JsonProperty("size") int size,
            @JsonProperty("unique_id") int uniqueId) implements SliceSeedSelector {

        @JsonCreator
        public DecompilerVarnodeSeed {
            Objects.requireNonNull(functionId, "function_id");
            Identities.requireNonBlank(space, "space");
            Identities.requireHexOffset(offsetHex, "offset_hex");
            if (size < 1) {
                throw new IllegalArgumentException("size must be >= 1");
            }
            if (uniqueId < 0) {
                throw new IllegalArgumentException("unique_id must be >= 0");
            }
        }
    }
}
