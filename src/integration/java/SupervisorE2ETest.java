import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.AnalysisConfig.SliceRequestSpec;
import com.bai.contract.AnalysisReport;
import com.bai.contract.ContractValidator;
import com.bai.contract.DoctorReport;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.RuntimePins;
import com.bai.contract.RuntimePins.Pin;
import com.bai.contract.SliceSeedSelector.NativeOpSeed;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.contract.StdoutInvocationStatus;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.VersionReport;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * End-to-end Gate G2b smoke and containment tests invoking {@code bin/bai} ({@code BaiCli})
 * against a pinned local OCI worker image.
 *
 * <p>Configure via {@code BAI_E2E_OCI_IMAGE=<ref>@sha256:<64hex>} (or pre-generated
 * {@code supervisor/build/cliDist/conf/runtime-pins.json} / {@code BAI_RUNTIME_PINS}).
 * Set {@code BAI_E2E_REQUIRE=true} to fail rather than skip if E2E prerequisites are absent.
 */
@SuppressWarnings("DefaultPackage")
public class SupervisorE2ETest {

    private static final Pattern DIGEST_REF_PATTERN = Pattern.compile("^.+@sha256:[0-9a-f]{64}$");
    private static final long PROCESS_TIMEOUT_SECONDS = 180L;

    @Rule
    public final TemporaryFolder tempFolder = new TemporaryFolder();

    private Path baiLauncher;
    private Path baiHome;
    private Path runtimePinsPath;
    private Path elfFixture;
    private String elfMainHex;

    private record CliProcessResult(int exitCode, String stdout, String stderr) {
    }

    @Before
    public void setUpE2EEnvironment() throws Exception {
        boolean requireE2E = Boolean.parseBoolean(System.getenv("BAI_E2E_REQUIRE"));

        String homeOverride = firstNonBlank(System.getenv("BAI_HOME"), System.getProperty("bai.home"));
        baiHome = homeOverride != null
                ? Path.of(homeOverride).toAbsolutePath().normalize()
                : Path.of("supervisor/build/cliDist").toAbsolutePath().normalize();
        Path libDir = baiHome.resolve("lib");
        if (!Files.isDirectory(libDir)) {
            if (requireE2E) {
                Assert.fail("BAI_HOME lib directory not found at " + libDir
                        + " — run ./gradlew :supervisor:cliDist first");
            }
            Assume.assumeTrue("Supervisor cliDist not built at " + libDir, false);
        }

        Path repoLauncher = Path.of("bin/bai").toAbsolutePath().normalize();
        Path distLauncher = baiHome.resolve("bin/bai");
        baiLauncher = Files.isExecutable(repoLauncher) ? repoLauncher : distLauncher;
        if (!Files.isExecutable(baiLauncher)) {
            Assert.fail("Executable bin/bai launcher not found at " + baiLauncher);
        }

        runtimePinsPath = resolveOrCreateRuntimePins(requireE2E);

        CliProcessResult versionRes = runBai(List.of("version", "--runtime-pins", runtimePinsPath.toString()));
        Assert.assertEquals(
                "bai version failed (stderr: " + versionRes.stderr() + ")",
                0,
                versionRes.exitCode());
        VersionReport versionReport = StrictJsonCodec.readValue(versionRes.stdout(), VersionReport.class);
        Assert.assertEquals(4, versionReport.profiles().size());

        CliProcessResult doctorRes = runBai(List.of("doctor", "--runtime-pins", runtimePinsPath.toString()));
        if (doctorRes.exitCode() != 0) {
            String message = "bai doctor exited " + doctorRes.exitCode()
                    + " (podman/cgroups/image pin check failed).\nstdout:\n"
                    + doctorRes.stdout() + "\nstderr:\n" + doctorRes.stderr();
            if (requireE2E) {
                Assert.fail(message);
            }
            Assume.assumeTrue("Skipping SupervisorE2ETest because host containment prerequisites are absent: " + message, false);
        }
        DoctorReport doctorReport = StrictJsonCodec.readValue(doctorRes.stdout(), DoctorReport.class);
        Assert.assertTrue("bai doctor must report ok=true", doctorReport.ok());
        Assert.assertTrue("podman_rootless must be true", doctorReport.podmanRootless());
        Assert.assertTrue("cgroup_v2_memory must be true", doctorReport.cgroupV2Memory());
        Assert.assertTrue("cgroup_v2_pids must be true", doctorReport.cgroupV2Pids());
        Assert.assertTrue("ulimit_fsize_ok must be true", doctorReport.ulimitFsizeOk());
        Assert.assertTrue("memory_peak_readable must be true", doctorReport.memoryPeakReadable());
        for (DoctorReport.ProfileImageStatus img : doctorReport.profileImages()) {
            Assert.assertTrue("Pinned OCI image missing locally for " + img.profileId()
                    + ": " + img.ociImageRef(), img.present());
        }

        elfFixture = resolveOrCompileElf64Fixture();
        elfMainHex = resolveMainAddressHex(elfFixture);
    }

    @Test
    public void testAnalyzeEmptyCheckersAndSlicesExitZeroWithZ3JniAndCleanStaging() throws Exception {
        Path workRoot = tempFolder.newFolder("work-e2e-ok").toPath();
        Path configPath = writeConfigFile(
                "config-ok.json",
                ProfileManifest.PROFILE_ELF64,
                elfMainHex,
                EntryMode.C_MAIN,
                List.of(),
                List.of(),
                true);
        Path outputPath = tempFolder.getRoot().toPath().resolve("report-ok.json");

        CliProcessResult res = runBai(List.of(
                "analyze",
                "--input", elfFixture.toString(),
                "--config", configPath.toString(),
                "--output", outputPath.toString(),
                "--work-root", workRoot.toString(),
                "--runtime-pins", runtimePinsPath.toString()));

        Assert.assertEquals("stderr: " + res.stderr(), 0, res.exitCode());
        StdoutInvocationStatus status = StrictJsonCodec.readValue(res.stdout(), StdoutInvocationStatus.class);
        Assert.assertEquals(0, status.exitCode());
        Assert.assertEquals(ExecutionOutcome.SUCCESS, status.executionOutcome());
        Assert.assertEquals(ExecutionReasonCode.COMPLETED, status.reasonCode());
        Assert.assertEquals(OverallAssessment.COMPLETE, status.assessment());

        AnalysisReport report = StrictJsonCodec.readValue(
                Files.readString(outputPath, StandardCharsets.UTF_8), AnalysisReport.class);
        ContractValidator.validateAnalysisReport(report);
        Assert.assertEquals(OverallAssessment.COMPLETE, report.nativeSection().assessment());
        Assert.assertTrue(report.nativeSection().obligations().stream()
                .anyMatch(o -> o.id() == NativeObligationId.SOLVER
                        && o.status() == ObligationStatus.SATISFIED));
        Assert.assertEquals(OverallAssessment.COMPLETE, report.dependencies().assessment());
        Assert.assertNotNull(report.resources().wallTimeMs());
        Assert.assertNotNull(report.resources().peakMemoryBytes());
        Assert.assertTrue(report.resources().peakMemoryBytes() > 0L);

        assertZeroStaleStagingDirs(workRoot);
        assertContainerAbsent("bai-" + report.runId());
    }

    @Test
    public void testAnalyzeLiveBenignCheckerAndExplicitSliceExitZeroInPhase4() throws Exception {
        Path workRoot = tempFolder.newFolder("work-e2e-phase4").toPath();
        SliceRequestSpec sliceReq = new SliceRequestSpec(
                "slice-e2e-1",
                new NativeOpSeed("ram", elfMainHex, 0),
                SliceDirection.FORWARD,
                SliceRelations.DATA,
                ScopeId.function(new FunctionId("ram", elfMainHex)),
                1000);
        Path configPath = writeConfigFile(
                "config-phase4.json",
                ProfileManifest.PROFILE_ELF64,
                elfMainHex,
                EntryMode.C_MAIN,
                List.of("benign_arithmetic_property"),
                List.of(sliceReq),
                true);
        Path outputPath = tempFolder.getRoot().toPath().resolve("report-phase4.json");

        CliProcessResult res = runBai(List.of(
                "analyze",
                "--input", elfFixture.toString(),
                "--config", configPath.toString(),
                "--output", outputPath.toString(),
                "--work-root", workRoot.toString(),
                "--runtime-pins", runtimePinsPath.toString()));

        Assert.assertEquals("stderr: " + res.stderr(), 0, res.exitCode());
        AnalysisReport report = StrictJsonCodec.readValue(
                Files.readString(outputPath, StandardCharsets.UTF_8), AnalysisReport.class);
        ContractValidator.validateAnalysisReport(report);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, report.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.COMPLETED, report.execution().reasonCode());
        Assert.assertEquals(OverallAssessment.COMPLETE, report.assessment());
        Assert.assertEquals(OverallAssessment.COMPLETE, report.dependencies().assessment());

        Assert.assertEquals(1, report.checkers().size());
        Assert.assertEquals("benign_arithmetic_property", report.checkers().get(0).checkerId());
        Assert.assertEquals(ComponentAssessment.COMPLETE, report.checkers().get(0).assessment());
        Assert.assertFalse("Expected BENIGN_ARITH_CONST observation in live Phase 4 E2E",
                report.checkers().get(0).observations().isEmpty());
        Assert.assertTrue(report.checkers().get(0).observations().stream().anyMatch(
                o -> o.evidenceKind() == EvidenceKind.OBSERVATION
                        && o.canonicalEvidenceKey().contains("BENIGN_ARITH_CONST")));

        Assert.assertEquals("Report slices[] must contain only explicit CLI slice_requests[]",
                1, report.slices().size());
        Assert.assertEquals("slice-e2e-1", report.slices().get(0).requestId());
        Assert.assertEquals(ComponentAssessment.COMPLETE, report.slices().get(0).assessment());
        Assert.assertFalse(report.slices().get(0).members().isEmpty());

        assertZeroStaleStagingDirs(workRoot);
        assertContainerAbsent("bai-" + report.runId());
    }

    @Test
    public void testExitTwoAndExitThreeFailureModesAndCleanStaging() throws Exception {
        Path workRoot = tempFolder.newFolder("work-e2e-failures").toPath();

        // 1. Corrupt raw binary -> exit 2 (INVALID_INPUT)
        Path corruptInput = tempFolder.newFile("corrupt.bin").toPath();
        Files.write(corruptInput, new byte[]{0x01, 0x02, 0x03, 0x04, 0x7f, 0x00, -1, 42});
        Path elfConfig = writeConfigFile(
                "config-elf.json",
                ProfileManifest.PROFILE_ELF64,
                elfMainHex,
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true);
        Path corruptOut = tempFolder.getRoot().toPath().resolve("report-corrupt.json");
        CliProcessResult corruptRes = runBai(List.of(
                "analyze",
                "--input", corruptInput.toString(),
                "--config", elfConfig.toString(),
                "--output", corruptOut.toString(),
                "--work-root", workRoot.toString(),
                "--runtime-pins", runtimePinsPath.toString()));
        Assert.assertEquals("stderr: " + corruptRes.stderr(), 2, corruptRes.exitCode());
        AnalysisReport corruptReport = StrictJsonCodec.readValue(
                Files.readString(corruptOut, StandardCharsets.UTF_8), AnalysisReport.class);
        ContractValidator.validateAnalysisReport(corruptReport);
        Assert.assertEquals(ExecutionReasonCode.INVALID_INPUT, corruptReport.execution().reasonCode());
        assertZeroStaleStagingDirs(workRoot);

        // 2. Non-function entry address -> exit 2 (INVALID_ENTRY)
        Path badEntryConfig = writeConfigFile(
                "config-badentry.json",
                ProfileManifest.PROFILE_ELF64,
                "0xdeadbeef",
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true);
        Path badEntryOut = tempFolder.getRoot().toPath().resolve("report-badentry.json");
        CliProcessResult badEntryRes = runBai(List.of(
                "analyze",
                "--input", elfFixture.toString(),
                "--config", badEntryConfig.toString(),
                "--output", badEntryOut.toString(),
                "--work-root", workRoot.toString(),
                "--runtime-pins", runtimePinsPath.toString()));
        Assert.assertEquals("stderr: " + badEntryRes.stderr(), 2, badEntryRes.exitCode());
        AnalysisReport badEntryReport = StrictJsonCodec.readValue(
                Files.readString(badEntryOut, StandardCharsets.UTF_8), AnalysisReport.class);
        ContractValidator.validateAnalysisReport(badEntryReport);
        Assert.assertEquals(ExecutionReasonCode.INVALID_ENTRY, badEntryReport.execution().reasonCode());
        assertZeroStaleStagingDirs(workRoot);

        // 3. ELF binary analyzed under Windows PE64 profile -> exit 3 (PROFILE_MISMATCH)
        Path peConfig = writeConfigFile(
                "config-pe64.json",
                ProfileManifest.PROFILE_PE64,
                elfMainHex,
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true);
        Path mismatchOut = tempFolder.getRoot().toPath().resolve("report-mismatch.json");
        CliProcessResult mismatchRes = runBai(List.of(
                "analyze",
                "--input", elfFixture.toString(),
                "--config", peConfig.toString(),
                "--output", mismatchOut.toString(),
                "--work-root", workRoot.toString(),
                "--runtime-pins", runtimePinsPath.toString()));
        Assert.assertEquals("stderr: " + mismatchRes.stderr(), 3, mismatchRes.exitCode());
        AnalysisReport mismatchReport = StrictJsonCodec.readValue(
                Files.readString(mismatchOut, StandardCharsets.UTF_8), AnalysisReport.class);
        ContractValidator.validateAnalysisReport(mismatchReport);
        Assert.assertEquals(ExecutionReasonCode.PROFILE_MISMATCH, mismatchReport.execution().reasonCode());
        assertZeroStaleStagingDirs(workRoot);
    }

    @Test
    public void testConcurrentIndependentWorkersLeaveZeroStaleStagingDirs() throws Exception {
        Path workRoot = tempFolder.newFolder("work-e2e-concurrent").toPath();
        Path configPath = writeConfigFile(
                "config-concurrent.json",
                ProfileManifest.PROFILE_ELF64,
                elfMainHex,
                EntryMode.GENERIC,
                List.of(),
                List.of(),
                true);
        Path out1 = tempFolder.getRoot().toPath().resolve("report-conc-1.json");
        Path out2 = tempFolder.getRoot().toPath().resolve("report-conc-2.json");

        CountDownLatch startGate = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Callable<CliProcessResult> task1 = () -> {
                startGate.await(10L, TimeUnit.SECONDS);
                return runBai(List.of(
                        "analyze",
                        "--input", elfFixture.toString(),
                        "--config", configPath.toString(),
                        "--output", out1.toString(),
                        "--work-root", workRoot.toString(),
                        "--runtime-pins", runtimePinsPath.toString()));
            };
            Callable<CliProcessResult> task2 = () -> {
                startGate.await(10L, TimeUnit.SECONDS);
                return runBai(List.of(
                        "analyze",
                        "--input", elfFixture.toString(),
                        "--config", configPath.toString(),
                        "--output", out2.toString(),
                        "--work-root", workRoot.toString(),
                        "--runtime-pins", runtimePinsPath.toString()));
            };

            Future<CliProcessResult> f1 = pool.submit(task1);
            Future<CliProcessResult> f2 = pool.submit(task2);
            startGate.countDown();

            CliProcessResult r1 = f1.get(PROCESS_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            CliProcessResult r2 = f2.get(PROCESS_TIMEOUT_SECONDS, TimeUnit.SECONDS);

            Assert.assertEquals("Worker 1 stderr: " + r1.stderr(), 0, r1.exitCode());
            Assert.assertEquals("Worker 2 stderr: " + r2.stderr(), 0, r2.exitCode());

            AnalysisReport rep1 = StrictJsonCodec.readValue(
                    Files.readString(out1, StandardCharsets.UTF_8), AnalysisReport.class);
            AnalysisReport rep2 = StrictJsonCodec.readValue(
                    Files.readString(out2, StandardCharsets.UTF_8), AnalysisReport.class);
            ContractValidator.validateAnalysisReport(rep1);
            ContractValidator.validateAnalysisReport(rep2);
            Assert.assertNotEquals(rep1.runId(), rep2.runId());
            assertZeroStaleStagingDirs(workRoot);
        } finally {
            pool.shutdownNow();
        }
    }

    private Path resolveOrCreateRuntimePins(boolean requireE2E) throws IOException {
        String ociImageEnv = firstNonBlank(
                System.getenv("BAI_E2E_OCI_IMAGE"),
                System.getProperty("bai.e2e.oci.image"));
        if (ociImageEnv != null) {
            if (!DIGEST_REF_PATTERN.matcher(ociImageEnv).matches()) {
                Assert.fail("BAI_E2E_OCI_IMAGE must be digest-pinned (<ref>@sha256:<64hex>), got: " + ociImageEnv);
            }
            List<String> profileIds = new ArrayList<>(ProfileManifest.embeddedProfileIds());
            Collections.sort(profileIds);
            List<Pin> pins = new ArrayList<>(profileIds.size());
            for (String profileId : profileIds) {
                pins.add(new Pin(profileId, ProfileManifest.embeddedManifestSha256(profileId), ociImageEnv));
            }
            Path generated = tempFolder.getRoot().toPath().resolve("e2e-runtime-pins.json");
            Files.writeString(
                    generated,
                    StrictJsonCodec.writeCanonicalJson(new RuntimePins(1, pins)),
                    StandardCharsets.UTF_8);
            return generated;
        }

        String pinsOverride = firstNonBlank(
                System.getenv("BAI_RUNTIME_PINS"),
                System.getProperty("bai.runtime.pins"));
        if (pinsOverride != null) {
            Path p = Path.of(pinsOverride).toAbsolutePath().normalize();
            if (!Files.isRegularFile(p)) {
                Assert.fail("BAI_RUNTIME_PINS does not exist: " + p);
            }
            return p;
        }

        Path distPins = baiHome.resolve("conf/runtime-pins.json");
        if (Files.isRegularFile(distPins)) {
            return distPins;
        }

        if (requireE2E) {
            Assert.fail("No runtime-pins.json found at " + distPins
                    + " and BAI_E2E_OCI_IMAGE is unset");
        }
        Assume.assumeTrue("Skipping SupervisorE2ETest: set BAI_E2E_OCI_IMAGE or generate runtime-pins.json", false);
        return distPins;
    }

    private Path writeConfigFile(
            String fileName,
            String profileId,
            String entryHex,
            EntryMode entryMode,
            List<String> checkerIds,
            List<SliceRequestSpec> sliceRequests,
            boolean enableZ3) throws IOException {
        ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
        LimitsSettings limits = manifest.defaults().limits();
        AnalysisConfig cfg = new AnalysisConfig(
                1,
                profileId,
                new EntryPoint("ram", entryHex),
                entryMode,
                checkerIds,
                sliceRequests,
                new AnalysisSettings(50, 3, 1024, 100000, enableZ3),
                limits);
        Path configPath = tempFolder.getRoot().toPath().resolve(fileName);
        Files.writeString(configPath, StrictJsonCodec.writeCanonicalJson(cfg), StandardCharsets.UTF_8);
        return configPath;
    }

    private CliProcessResult runBai(List<String> args) throws IOException, InterruptedException {
        List<String> cmd = new ArrayList<>();
        cmd.add(baiLauncher.toString());
        cmd.addAll(args);

        ProcessBuilder pb = new ProcessBuilder(cmd);
        Map<String, String> env = pb.environment();
        env.put("BAI_HOME", baiHome.toString());
        Process proc = pb.start();

        ByteArrayOutputStream stdoutBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream stderrBuf = new ByteArrayOutputStream();
        Thread outThread = drainAsync(proc.getInputStream(), stdoutBuf);
        Thread errThread = drainAsync(proc.getErrorStream(), stderrBuf);

        boolean finished = proc.waitFor(PROCESS_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            Assert.fail("bai command timed out after " + PROCESS_TIMEOUT_SECONDS + "s: " + String.join(" ", cmd));
        }
        outThread.join(5000L);
        errThread.join(5000L);
        return new CliProcessResult(
                proc.exitValue(),
                stdoutBuf.toString(StandardCharsets.UTF_8),
                stderrBuf.toString(StandardCharsets.UTF_8));
    }

    private Path resolveOrCompileElf64Fixture() throws IOException, InterruptedException {
        Path prebuilt = Path.of("build/fixtures/linux-x86_64-elf-sysv-v1/conditional_ctrl.elf")
                .toAbsolutePath().normalize();
        if (Files.isRegularFile(prebuilt)) {
            return prebuilt;
        }
        Path source = Path.of("src/integration/resources/fixtures/conditional_ctrl.c")
                .toAbsolutePath().normalize();
        Assert.assertTrue("Missing fixture source: " + source, Files.isRegularFile(source));
        Path compiled = tempFolder.getRoot().toPath().resolve("conditional_ctrl.elf");
        ProcessBuilder pb = new ProcessBuilder(
                "gcc", "-O0", "-no-pie", "-fno-omit-frame-pointer", "-fno-stack-protector",
                source.toString(), "-o", compiled.toString());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int rc = p.waitFor();
        Assert.assertEquals("gcc fixture compile failed:\n" + output, 0, rc);
        return compiled;
    }

    private String resolveMainAddressHex(Path elfPath) throws IOException, InterruptedException {
        ProcessBuilder nmPb = new ProcessBuilder("nm", "-n", elfPath.toString());
        nmPb.redirectErrorStream(true);
        Process nm = nmPb.start();
        String nmOut = new String(nm.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int rc = nm.waitFor();
        Assert.assertEquals("nm failed on " + elfPath + ":\n" + nmOut, 0, rc);

        Pattern mainLine = Pattern.compile("^0*([0-9a-fA-F]+)\\s+[Tt]\\s+main$", Pattern.MULTILINE);
        Matcher m = mainLine.matcher(nmOut);
        Assert.assertTrue("Could not find 'main' symbol in " + elfPath + ":\n" + nmOut, m.find());
        long symAddr = Long.parseUnsignedLong(m.group(1), 16);

        // If binary is ET_DYN (PIE), Ghidra ElfLoader rebases image at 0x100000
        ProcessBuilder readelfPb = new ProcessBuilder("readelf", "-h", elfPath.toString());
        readelfPb.redirectErrorStream(true);
        Process re = readelfPb.start();
        String reOut = new String(re.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        re.waitFor();
        if (reOut.contains("DYN (") && symAddr < 0x100000L) {
            symAddr += 0x100000L;
        }
        return "0x" + Long.toHexString(symAddr);
    }

    private static void assertZeroStaleStagingDirs(Path workRoot) throws IOException {
        if (!Files.exists(workRoot)) {
            return;
        }
        try (Stream<Path> entries = Files.list(workRoot)) {
            List<String> remaining = entries
                    .map(p -> p.getFileName().toString())
                    .toList();
            Assert.assertTrue("Expected zero stale staging dirs in " + workRoot + ", found: " + remaining,
                    remaining.isEmpty());
        }
    }

    private static void assertContainerAbsent(String containerName) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder("podman", "ps", "-a", "-q", "--filter", "name=^" + containerName + "$");
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        p.waitFor();
        Assert.assertTrue("Expected container " + containerName + " to be removed, found: " + out, out.isEmpty());
    }

    private static Thread drainAsync(InputStream in, ByteArrayOutputStream out) {
        Thread t = new Thread(() -> {
            byte[] buf = new byte[4096];
            try {
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
            } catch (IOException ignored) {
                // Stream closed on process exit
            }
        }, "e2e-stream-drain");
        t.setDaemon(true);
        t.start();
        return t;
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) {
            return a.trim();
        }
        if (b != null && !b.isBlank()) {
            return b.trim();
        }
        return null;
    }
}
