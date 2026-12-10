package com.bai.checkers;

import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.NativeObligationId;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests covering validation, defensive copying, {@code withRequiredObligations},
 * {@code equals}, {@code hashCode}, and {@code toString} on {@link CheckerDescriptor}.
 */
public class CheckerDescriptorTest {

    private static CheckerDescriptor baseDescriptor(String scopeNote) {
        return new CheckerDescriptor(
                "sample_checker",
                "1.2",
                "Sample description",
                Set.of(ProfileManifest.PROFILE_ELF64, ProfileManifest.PROFILE_PE64),
                EnumSet.of(CapabilityId.S01, CapabilityId.S03),
                EnumSet.of(NativeObligationId.SCOPE, NativeObligationId.DOMAIN),
                true,
                scopeNote);
    }

    @Test
    public void testConstructorValidationRejectsNullAndBlankArguments() {
        Assert.assertThrows(IllegalArgumentException.class, () -> new CheckerDescriptor(
                null, "1.0", "desc", CheckerDescriptor.ALL_PROFILES, Set.of(), false, null));
        Assert.assertThrows(IllegalArgumentException.class, () -> new CheckerDescriptor(
                "   ", "1.0", "desc", CheckerDescriptor.ALL_PROFILES, Set.of(), false, null));
        Assert.assertThrows(IllegalArgumentException.class, () -> new CheckerDescriptor(
                "id", null, "desc", CheckerDescriptor.ALL_PROFILES, Set.of(), false, null));
        Assert.assertThrows(IllegalArgumentException.class, () -> new CheckerDescriptor(
                "id", " ", "desc", CheckerDescriptor.ALL_PROFILES, Set.of(), false, null));
        Assert.assertThrows(NullPointerException.class, () -> new CheckerDescriptor(
                "id", "1.0", null, CheckerDescriptor.ALL_PROFILES, Set.of(), false, null));
        Assert.assertThrows(NullPointerException.class, () -> new CheckerDescriptor(
                "id", "1.0", "desc", null, Set.of(), false, null));
        Assert.assertThrows(NullPointerException.class, () -> new CheckerDescriptor(
                "id", "1.0", "desc", CheckerDescriptor.ALL_PROFILES, null, false, null));
        Assert.assertThrows(NullPointerException.class, () -> new CheckerDescriptor(
                "id", "1.0", "desc", CheckerDescriptor.ALL_PROFILES, Set.of(), null, false, null));
    }

    @Test
    public void testConstructorsDefensiveCopiesEmptySetsAndWithRequiredObligations() {
        Set<String> mutableProfiles = new LinkedHashSet<>(List.of(ProfileManifest.PROFILE_ELF64));
        Set<CapabilityId> mutableCaps = EnumSet.of(CapabilityId.S01);
        CheckerDescriptor defaultObsDesc = new CheckerDescriptor(
                "c1",
                "0.1",
                "desc",
                mutableProfiles,
                mutableCaps,
                false,
                "note");
        mutableProfiles.add(ProfileManifest.PROFILE_PE32);
        mutableCaps.add(CapabilityId.S02);

        Assert.assertEquals("c1", defaultObsDesc.checkerId());
        Assert.assertEquals("0.1", defaultObsDesc.version());
        Assert.assertEquals("desc", defaultObsDesc.description());
        Assert.assertEquals(CheckerDescriptor.LINUX_ELF64_ONLY, defaultObsDesc.supportedProfiles());
        Assert.assertEquals(EnumSet.of(CapabilityId.S01), defaultObsDesc.requiredCapabilities());
        Assert.assertEquals(CheckerDescriptor.DEFAULT_REQUIRED_OBLIGATIONS, defaultObsDesc.requiredObligations());
        Assert.assertFalse(defaultObsDesc.usesSlices());
        Assert.assertEquals("note", defaultObsDesc.scopeNote());

        Set<String> profiles = defaultObsDesc.supportedProfiles();
        Set<CapabilityId> caps = defaultObsDesc.requiredCapabilities();
        Set<NativeObligationId> obs = defaultObsDesc.requiredObligations();
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> profiles.add(ProfileManifest.PROFILE_PE64));
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> caps.add(CapabilityId.S06));
        Assert.assertThrows(UnsupportedOperationException.class,
                () -> obs.add(NativeObligationId.SOLVER));

        CheckerDescriptor emptySetsDesc = new CheckerDescriptor(
                "c2",
                "0.2",
                "",
                CheckerDescriptor.ALL_PROFILES,
                Set.of(),
                Set.of(),
                true,
                null);
        Assert.assertTrue(emptySetsDesc.requiredCapabilities().isEmpty());
        Assert.assertTrue(emptySetsDesc.requiredObligations().isEmpty());
        Assert.assertTrue(emptySetsDesc.usesSlices());
        Assert.assertNull(emptySetsDesc.scopeNote());

        CheckerDescriptor updated = emptySetsDesc.withRequiredObligations(
                EnumSet.of(NativeObligationId.CONVERGENCE));
        Assert.assertTrue(emptySetsDesc.requiredObligations().isEmpty());
        Assert.assertEquals(EnumSet.of(NativeObligationId.CONVERGENCE), updated.requiredObligations());
        Assert.assertEquals("c2", updated.checkerId());
        Assert.assertTrue(updated.usesSlices());

        CheckerDescriptor cleared = updated.withRequiredObligations(Set.of());
        Assert.assertTrue(cleared.requiredObligations().isEmpty());
    }

    @Test
    public void testEqualsHashCodeAndToString() {
        CheckerDescriptor base = baseDescriptor("scope-note");
        CheckerDescriptor equalCopy = baseDescriptor("scope-note");
        CheckerDescriptor nullNoteA = baseDescriptor(null);
        CheckerDescriptor nullNoteB = baseDescriptor(null);

        List<Object> refs = Arrays.asList(base, null, "not-a-descriptor");
        Assert.assertTrue(base.equals(refs.get(0)));
        Assert.assertFalse(base.equals(refs.get(1)));
        Assert.assertFalse(base.equals(refs.get(2)));

        Assert.assertEquals(base, equalCopy);
        Assert.assertEquals(base.hashCode(), equalCopy.hashCode());
        Assert.assertEquals(nullNoteA, nullNoteB);
        Assert.assertEquals(nullNoteA.hashCode(), nullNoteB.hashCode());

        Assert.assertNotEquals(base, new CheckerDescriptor(
                "sample_checker", "1.2", "Sample description",
                base.supportedProfiles(), base.requiredCapabilities(), base.requiredObligations(),
                false, "scope-note"));
        Assert.assertNotEquals(base, new CheckerDescriptor(
                "other_checker", "1.2", "Sample description",
                base.supportedProfiles(), base.requiredCapabilities(), base.requiredObligations(),
                true, "scope-note"));
        Assert.assertNotEquals(base, new CheckerDescriptor(
                "sample_checker", "1.3", "Sample description",
                base.supportedProfiles(), base.requiredCapabilities(), base.requiredObligations(),
                true, "scope-note"));
        Assert.assertNotEquals(base, new CheckerDescriptor(
                "sample_checker", "1.2", "Other description",
                base.supportedProfiles(), base.requiredCapabilities(), base.requiredObligations(),
                true, "scope-note"));
        Assert.assertNotEquals(base, new CheckerDescriptor(
                "sample_checker", "1.2", "Sample description",
                CheckerDescriptor.LINUX_ELF64_ONLY, base.requiredCapabilities(), base.requiredObligations(),
                true, "scope-note"));
        Assert.assertNotEquals(base, new CheckerDescriptor(
                "sample_checker", "1.2", "Sample description",
                base.supportedProfiles(), EnumSet.of(CapabilityId.S01), base.requiredObligations(),
                true, "scope-note"));
        Assert.assertNotEquals(base, base.withRequiredObligations(EnumSet.of(NativeObligationId.SCOPE)));
        Assert.assertNotEquals(base, nullNoteA);
        Assert.assertNotEquals(nullNoteA, base);
        Assert.assertNotEquals(base, baseDescriptor("different-note"));

        String rendered = base.toString();
        Assert.assertTrue(rendered.contains("CheckerDescriptor[checkerId=sample_checker"));
        Assert.assertTrue(rendered.contains("version=1.2"));
        Assert.assertTrue(rendered.contains("usesSlices=true"));
    }
}
