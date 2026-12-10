package com.bai.checkers;

import com.bai.contract.Identities;
import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.NativeObligationId;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable metadata descriptor for a compiled Java checker (§8).
 */
public final class CheckerDescriptor {

    /**
     * All three qualified execution profiles.
     */
    public static final Set<String> ALL_PROFILES = Collections.unmodifiableSet(new LinkedHashSet<>(
            java.util.List.of(
                    ProfileManifest.PROFILE_ELF64,
                    ProfileManifest.PROFILE_PE32,
                    ProfileManifest.PROFILE_PE64)));

    /**
     * Linux x86-64 ELF System V profile only.
     */
    public static final Set<String> LINUX_ELF64_ONLY = Set.of(ProfileManifest.PROFILE_ELF64);

    /**
     * Default completeness obligations when not specified explicitly.
     */
    public static final Set<NativeObligationId> DEFAULT_REQUIRED_OBLIGATIONS =
            Collections.unmodifiableSet(EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.DOMAIN,
                    NativeObligationId.CONVERGENCE));

    private final String checkerId;
    private final String version;
    private final String description;
    private final Set<String> supportedProfiles;
    private final Set<CapabilityId> requiredCapabilities;
    private final Set<NativeObligationId> requiredObligations;
    private final boolean usesSlices;
    private final String scopeNote;

    /**
     * Constructs a checker descriptor using {@link #DEFAULT_REQUIRED_OBLIGATIONS}.
     */
    public CheckerDescriptor(
            String checkerId,
            String version,
            String description,
            Set<String> supportedProfiles,
            Set<CapabilityId> requiredCapabilities,
            boolean usesSlices,
            String scopeNote) {
        this(
                checkerId,
                version,
                description,
                supportedProfiles,
                requiredCapabilities,
                DEFAULT_REQUIRED_OBLIGATIONS,
                usesSlices,
                scopeNote);
    }

    /**
     * Constructs a checker descriptor with explicit completeness obligations.
     */
    public CheckerDescriptor(
            String checkerId,
            String version,
            String description,
            Set<String> supportedProfiles,
            Set<CapabilityId> requiredCapabilities,
            Set<NativeObligationId> requiredObligations,
            boolean usesSlices,
            String scopeNote) {
        this.checkerId = Identities.requireNonBlank(checkerId, "checkerId");
        this.version = Identities.requireNonBlank(version, "version");
        this.description = Objects.requireNonNull(description, "description");
        Objects.requireNonNull(supportedProfiles, "supportedProfiles");
        Objects.requireNonNull(requiredCapabilities, "requiredCapabilities");
        Objects.requireNonNull(requiredObligations, "requiredObligations");
        this.supportedProfiles = Collections.unmodifiableSet(new LinkedHashSet<>(supportedProfiles));
        this.requiredCapabilities = requiredCapabilities.isEmpty()
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(requiredCapabilities));
        this.requiredObligations = requiredObligations.isEmpty()
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(requiredObligations));
        this.usesSlices = usesSlices;
        this.scopeNote = scopeNote;
    }

    public String checkerId() {
        return checkerId;
    }

    public String version() {
        return version;
    }

    public String description() {
        return description;
    }

    public Set<String> supportedProfiles() {
        return supportedProfiles;
    }

    public Set<CapabilityId> requiredCapabilities() {
        return requiredCapabilities;
    }

    public Set<NativeObligationId> requiredObligations() {
        return requiredObligations;
    }

    public boolean usesSlices() {
        return usesSlices;
    }

    public String scopeNote() {
        return scopeNote;
    }

    /**
     * Returns a copy of this descriptor with updated {@code requiredObligations}.
     */
    public CheckerDescriptor withRequiredObligations(Set<NativeObligationId> obligations) {
        return new CheckerDescriptor(
                checkerId,
                version,
                description,
                supportedProfiles,
                requiredCapabilities,
                obligations,
                usesSlices,
                scopeNote);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof CheckerDescriptor other)) {
            return false;
        }
        return usesSlices == other.usesSlices
                && checkerId.equals(other.checkerId)
                && version.equals(other.version)
                && description.equals(other.description)
                && supportedProfiles.equals(other.supportedProfiles)
                && requiredCapabilities.equals(other.requiredCapabilities)
                && requiredObligations.equals(other.requiredObligations)
                && Objects.equals(scopeNote, other.scopeNote);
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                checkerId,
                version,
                description,
                supportedProfiles,
                requiredCapabilities,
                requiredObligations,
                usesSlices,
                scopeNote);
    }

    @Override
    public String toString() {
        return "CheckerDescriptor[checkerId=" + checkerId
                + ", version=" + version
                + ", supportedProfiles=" + supportedProfiles
                + ", requiredCapabilities=" + requiredCapabilities
                + ", requiredObligations=" + requiredObligations
                + ", usesSlices=" + usesSlices + "]";
    }
}
