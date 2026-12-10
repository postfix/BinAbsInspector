package com.bai.env.funcs;

import com.bai.contract.ProfileManifest;
import com.bai.util.GhidraAbiAdapter;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable metadata describing a modeled external function's canonical identity, aliases,
 * qualified target profiles, calling-convention override, memory-effect classification, and summary.
 */
public final class ModelMetadata {

    /**
     * All profiles currently qualified in BinAbsInspector ({@code ELF64}, {@code PE64}, {@code PE32}).
     */
    public static final Set<String> ALL_QUALIFIED_PROFILES = Set.of(
            ProfileManifest.PROFILE_ELF64,
            ProfileManifest.PROFILE_PE64,
            ProfileManifest.PROFILE_PE32
    );

    /**
     * Windows PE target profiles ({@code PE64} and {@code PE32}).
     */
    public static final Set<String> PE_PROFILES = Set.of(
            ProfileManifest.PROFILE_PE64,
            ProfileManifest.PROFILE_PE32
    );

    /**
     * High-level memory and side-effect classification for a modeled call.
     */
    public enum MemoryEffectClass {
        PURE,
        READS_MEMORY,
        WRITES_MEMORY,
        ALLOCATES_HEAP,
        FREES_HEAP,
        STACK_PROBE,
        CONSERVATIVE_UNKNOWN
    }

    private final String canonicalName;
    private final Set<String> aliases;
    private final Set<String> qualifiedProfiles;
    private final String callingConvention;
    private final MemoryEffectClass memoryEffectClass;
    private final boolean modeledBufferApi;
    private final boolean preservesCallerSaved;
    private final String summary;

    private ModelMetadata(Builder builder) {
        this.canonicalName = Objects.requireNonNull(builder.canonicalName, "canonicalName");
        if (this.canonicalName.isBlank()) {
            throw new IllegalArgumentException("canonicalName must be non-blank");
        }
        Set<String> aliasSet = new LinkedHashSet<>();
        aliasSet.add(this.canonicalName);
        aliasSet.addAll(builder.aliases);
        this.aliases = Collections.unmodifiableSet(aliasSet);
        this.qualifiedProfiles = Collections.unmodifiableSet(new LinkedHashSet<>(builder.qualifiedProfiles));
        this.callingConvention = builder.callingConvention;
        this.memoryEffectClass = Objects.requireNonNull(builder.memoryEffectClass, "memoryEffectClass");
        this.modeledBufferApi = builder.modeledBufferApi;
        this.preservesCallerSaved = builder.preservesCallerSaved;
        this.summary = builder.summary == null ? "" : builder.summary;
    }

    public static Builder builder(String canonicalName) {
        return new Builder(canonicalName);
    }

    public String canonicalName() {
        return canonicalName;
    }

    public Set<String> aliases() {
        return aliases;
    }

    public Set<String> qualifiedProfiles() {
        return qualifiedProfiles;
    }

    public String callingConvention() {
        return callingConvention;
    }

    public MemoryEffectClass memoryEffectClass() {
        return memoryEffectClass;
    }

    public boolean isModeledBufferApi() {
        return modeledBufferApi;
    }

    public boolean preservesCallerSaved() {
        return preservesCallerSaved;
    }

    public String summary() {
        return summary;
    }

    /**
     * Returns {@code true} if this model is qualified for {@code profileId}.
     */
    public boolean isQualifiedFor(String profileId) {
        return profileId != null && qualifiedProfiles.contains(profileId);
    }

    /**
     * Returns {@code true} if this model has at least one qualified target profile.
     */
    public boolean isQualified() {
        return !qualifiedProfiles.isEmpty();
    }

    /**
     * Returns the pinned calling-convention name applicable for {@code abi}, or {@code null}
     * if the target ABI default/Ghidra signature convention applies.
     */
    public String effectiveCallingConvention(GhidraAbiAdapter abi) {
        if (callingConvention == null || callingConvention.isBlank()) {
            return null;
        }
        if (abi == null) {
            return callingConvention;
        }
        if (abi.isPe32Windows()) {
            return callingConvention;
        }
        if ("__stdcall".equalsIgnoreCase(callingConvention)
                || "stdcall".equalsIgnoreCase(callingConvention)
                || "__cdecl".equalsIgnoreCase(callingConvention)
                || "cdecl".equalsIgnoreCase(callingConvention)) {
            return null;
        }
        return callingConvention;
    }

    /**
     * Builder for {@link ModelMetadata}.
     */
    public static final class Builder {

        private final String canonicalName;
        private final Set<String> aliases = new LinkedHashSet<>();
        private Set<String> qualifiedProfiles = new LinkedHashSet<>(ALL_QUALIFIED_PROFILES);
        private String callingConvention;
        private MemoryEffectClass memoryEffectClass = MemoryEffectClass.PURE;
        private boolean modeledBufferApi;
        private boolean preservesCallerSaved;
        private String summary = "";

        private Builder(String canonicalName) {
            this.canonicalName = canonicalName;
        }

        public Builder aliases(Set<String> aliases) {
            this.aliases.clear();
            if (aliases != null) {
                for (String alias : aliases) {
                    if (alias != null && !alias.isBlank()) {
                        this.aliases.add(alias);
                    }
                }
            }
            return this;
        }

        public Builder qualifiedProfiles(Set<String> profiles) {
            this.qualifiedProfiles = profiles == null
                    ? new LinkedHashSet<>()
                    : new LinkedHashSet<>(profiles);
            return this;
        }

        public Builder callingConvention(String callingConvention) {
            this.callingConvention = callingConvention;
            return this;
        }

        public Builder memoryEffectClass(MemoryEffectClass memoryEffectClass) {
            this.memoryEffectClass = Objects.requireNonNull(memoryEffectClass, "memoryEffectClass");
            return this;
        }

        public Builder modeledBufferApi(boolean modeledBufferApi) {
            this.modeledBufferApi = modeledBufferApi;
            return this;
        }

        public Builder preservesCallerSaved(boolean preservesCallerSaved) {
            this.preservesCallerSaved = preservesCallerSaved;
            return this;
        }

        public Builder summary(String summary) {
            this.summary = summary;
            return this;
        }

        public ModelMetadata build() {
            return new ModelMetadata(this);
        }
    }
}
