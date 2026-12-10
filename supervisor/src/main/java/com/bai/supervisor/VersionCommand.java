package com.bai.supervisor;

import com.bai.contract.Identities;
import com.bai.contract.ProfileManifest;
import com.bai.contract.RuntimePins;
import com.bai.contract.RuntimePins.Pin;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.VersionReport;
import com.bai.contract.VersionReport.ProfileEntry;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Implements {@code bai version} and runtime-pin resolution, validation, and generation.
 */
public final class VersionCommand {

    private static final Pattern OCI_IMAGE_DIGEST_SUFFIX = Pattern.compile("@(sha256:[0-9a-f]{64})$");
    private static final String DEFAULT_ENGINE_REVISION = "1.0.0-SNAPSHOT";

    private final String engineRevision;

    /**
     * Creates a {@code VersionCommand} using the packaged implementation version or default fallback.
     */
    public VersionCommand() {
        this(defaultEngineRevision());
    }

    /**
     * Creates a {@code VersionCommand} with an explicit {@code engine_revision} string.
     */
    public VersionCommand(String engineRevision) {
        this.engineRevision = Identities.requireNonBlank(engineRevision, "engineRevision");
    }

    /**
     * Returns the supervisor/engine revision stamped into {@link VersionReport} and {@link com.bai.contract.AnalysisReport}.
     */
    public static String defaultEngineRevision() {
        Package pkg = VersionCommand.class.getPackage();
        if (pkg != null) {
            String impl = pkg.getImplementationVersion();
            if (impl != null && !impl.isBlank()) {
                return impl.trim();
            }
        }
        return DEFAULT_ENGINE_REVISION;
    }

    /**
     * Resolves {@code runtime-pins.json} precedence:
     * {@code --runtime-pins} -&gt; {@code BAI_RUNTIME_PINS} -&gt; {@code $BAI_HOME/conf/runtime-pins.json}.
     */
    public static Path resolveRuntimePinsPath(Path explicitRuntimePins, Map<String, String> env) {
        Objects.requireNonNull(env, "env");
        if (explicitRuntimePins != null) {
            return explicitRuntimePins.toAbsolutePath().normalize();
        }
        String envPins = env.get("BAI_RUNTIME_PINS");
        if (envPins != null && !envPins.isBlank()) {
            return Path.of(envPins.trim()).toAbsolutePath().normalize();
        }
        String baiHome = env.get("BAI_HOME");
        if (baiHome != null && !baiHome.isBlank()) {
            return Path.of(baiHome.trim(), "conf", "runtime-pins.json").toAbsolutePath().normalize();
        }
        return Path.of("conf", "runtime-pins.json").toAbsolutePath().normalize();
    }

    /**
     * Loads and validates {@code runtime-pins.json}, verifying strict JSON, digest-pinned OCI references,
     * unique profile IDs, and manifest SHA-256 parity with embedded {@code :contract} manifests.
     */
    public static RuntimePins loadAndValidateRuntimePins(Path pinsPath) {
        Objects.requireNonNull(pinsPath, "pinsPath");
        if (!Files.isRegularFile(pinsPath)) {
            throw new IllegalArgumentException("Missing runtime-pins.json at: " + pinsPath);
        }
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(pinsPath);
        } catch (IOException e) {
            throw new IllegalArgumentException("Failed to read runtime-pins.json at " + pinsPath + ": " + e.getMessage(),
                    e);
        }
        RuntimePins pins = StrictJsonCodec.readValue(bytes, RuntimePins.class);
        if (pins.pins().isEmpty()) {
            throw new IllegalArgumentException("runtime-pins.json contains no profile pins");
        }
        Set<String> seenProfiles = new HashSet<>();
        Set<String> embedded = new HashSet<>(ProfileManifest.embeddedProfileIds());
        for (Pin pin : pins.pins()) {
            if (!seenProfiles.add(pin.profileId())) {
                throw new IllegalArgumentException("Duplicate profile_id in runtime-pins.json: " + pin.profileId());
            }
            if (!Identities.SHA256_PATTERN.matcher(pin.manifestSha256()).matches()) {
                throw new IllegalArgumentException(
                        "Invalid manifest_sha256 for profile " + pin.profileId() + ": " + pin.manifestSha256());
            }
            extractOciDigest(pin.ociImageRef());
            if (embedded.contains(pin.profileId())) {
                String expectedSha = ProfileManifest.embeddedManifestSha256(pin.profileId());
                if (!expectedSha.equals(pin.manifestSha256())) {
                    throw new IllegalArgumentException(
                            "manifest_sha256 mismatch for profile " + pin.profileId()
                                    + ": expected " + expectedSha + ", got " + pin.manifestSha256());
                }
            }
        }
        for (String requiredProfile : ProfileManifest.embeddedProfileIds()) {
            if (!seenProfiles.contains(requiredProfile)) {
                throw new IllegalArgumentException(
                        "runtime-pins.json missing required embedded profile: " + requiredProfile);
            }
        }
        return pins;
    }

    /**
     * Indexes validated {@link RuntimePins} by {@code profile_id}.
     */
    public static Map<String, Pin> indexPinsByProfile(RuntimePins pins) {
        Map<String, Pin> map = new HashMap<>();
        for (Pin pin : pins.pins()) {
            map.put(pin.profileId(), pin);
        }
        return map;
    }

    /**
     * Extracts the {@code sha256:<64hex>} digest suffix from a digest-pinned OCI image reference.
     */
    public static String extractOciDigest(String ociImageRef) {
        Identities.requireNonBlank(ociImageRef, "oci_image_ref");
        Matcher matcher = OCI_IMAGE_DIGEST_SUFFIX.matcher(ociImageRef.trim());
        if (!matcher.find()) {
            throw new IllegalArgumentException(
                    "oci_image_ref must be pinned by @sha256:<64hex> digest, got: " + ociImageRef);
        }
        return matcher.group(1);
    }

    /**
     * Generates canonical {@code runtime-pins.json} mapping every embedded {@code :contract}
     * profile manifest and its SHA-256 digest to {@code ociImageRef}.
     */
    public static RuntimePins generateRuntimePins(String ociImageRef, Path outputFile) throws IOException {
        String trimmedRef = Identities.requireNonBlank(ociImageRef, "ociImageRef").trim();
        Objects.requireNonNull(outputFile, "outputFile");
        List<String> profileIds = new ArrayList<>(ProfileManifest.embeddedProfileIds());
        profileIds.sort(String::compareTo);
        List<Pin> pins = new ArrayList<>(profileIds.size());
        for (String profileId : profileIds) {
            String manifestSha = ProfileManifest.embeddedManifestSha256(profileId);
            pins.add(new Pin(profileId, manifestSha, trimmedRef));
        }
        RuntimePins runtimePins = new RuntimePins(1, pins);
        Path normalized = outputFile.toAbsolutePath().normalize();
        if (normalized.getParent() != null) {
            Files.createDirectories(normalized.getParent());
        }
        String json = StrictJsonCodec.writeCanonicalJson(runtimePins) + System.lineSeparator();
        Files.writeString(normalized, json, StandardCharsets.UTF_8);
        return runtimePins;
    }

    /**
     * Executes {@code bai version} and returns {@code 0} on success or {@code 3} if runtime pins are missing/invalid.
     */
    public int execute(Path explicitRuntimePins, Map<String, String> env, PrintStream out, PrintStream err) {
        Objects.requireNonNull(env, "env");
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(err, "err");
        Path pinsPath = resolveRuntimePinsPath(explicitRuntimePins, env);
        RuntimePins pins;
        try {
            pins = loadAndValidateRuntimePins(pinsPath);
        } catch (IllegalArgumentException e) {
            err.println("Error loading runtime pins (" + pinsPath + "): " + e.getMessage());
            return 3;
        }
        List<ProfileEntry> entries = pins.pins().stream()
                .map(p -> new ProfileEntry(p.profileId(), p.manifestSha256(), p.ociImageRef()))
                .sorted(Comparator.comparing(ProfileEntry::profileId))
                .toList();
        VersionReport report = new VersionReport(1, engineRevision, entries);
        out.println(StrictJsonCodec.writePrettyJson(report));
        return 0;
    }

    /**
     * Entry point invoked by Gradle task {@code :supervisor:generateRuntimePins}.
     */
    public static void main(String[] args) throws IOException {
        if (args.length != 3 || !"--generate-runtime-pins".equals(args[0])) {
            throw new IllegalArgumentException(
                    "Usage: VersionCommand --generate-runtime-pins <oci_image_ref> <output_file>");
        }
        generateRuntimePins(args[1], Path.of(args[2]));
    }
}
