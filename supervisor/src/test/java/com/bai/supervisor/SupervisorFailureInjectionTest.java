package com.bai.supervisor;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.AnalysisReport;
import com.bai.contract.AnalysisReport.CapabilityStatus;
import com.bai.contract.AnalysisReport.CheckerResultEntry;
import com.bai.contract.AnalysisReport.DependenciesSection;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.EntryAssumptions;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.NativeObligation;
import com.bai.contract.AnalysisReport.NativeSection;
import com.bai.contract.AnalysisReport.ResolvedEntry;
import com.bai.contract.AnalysisReport.ScopeSection;
import com.bai.contract.ContractValidator;
import com.bai.contract.DoctorReport;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.RuntimePins;
import com.bai.contract.StatusEnums;
import com.bai.contract.StatusEnums.CallerMemoryAssumption;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EntryRegistersAssumption;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.StackPointerAssumption;
import com.bai.contract.StatusEnums.WritableGlobalsAssumption;
import com.bai.contract.StdoutInvocationStatus;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.VersionReport;
import com.bai.contract.WorkerCandidate;
import com.bai.contract.WorkerRequest;
import com.bai.supervisor.PodmanContainerRunner.ClockMillis;
import com.bai.supervisor.PodmanContainerRunner.CommandExecutor;
import com.bai.supervisor.PodmanContainerRunner.CommandResult;
import com.bai.supervisor.PodmanContainerRunner.ContainerProcess;
import com.bai.supervisor.PodmanContainerRunner.TerminalDecision;
import com.bai.supervisor.PodmanContainerRunner.TerminalDecisionLock;
import com.bai.supervisor.PodmanContainerRunner.UidGid;
import com.bai.supervisor.PodmanContainerRunner.UidGidProvider;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Comprehensive Gate G2b failure-injection and contract test suite for {@code :supervisor}.
 */
public class SupervisorFailureInjectionTest {

    private static final String TEST_DIGEST = "sha256:" + "0123456789abcdef".repeat(4);
    private static final String TEST_IMAGE_REF = "localhost/bai-worker@" + TEST_DIGEST;
    private static final String GHIDRA_REV = "12.2_PUBLIC_20261016";

    @Rule
    public final TemporaryFolder temp = new TemporaryFolder();

    private Path createPinsFile() throws IOException {
        Path pinsPath = temp.getRoot().toPath().resolve("conf/runtime-pins.json");
        VersionCommand.generateRuntimePins(TEST_IMAGE_REF, pinsPath);
        return pinsPath;
    }

    private CgroupMetricsReader createFakeCgroupEnv(
            String controllers,
            String oomGroup,
            boolean selinuxEnforcing,
            String selfRelPath) throws IOException {
        Path cgroupRoot = temp.newFolder("cgroup-" + System.nanoTime()).toPath();
        Path selfDir = cgroupRoot.resolve(selfRelPath);
        Files.createDirectories(selfDir);
        if (controllers != null) {
            Files.writeString(selfDir.resolve("cgroup.controllers"), controllers, StandardCharsets.UTF_8);
        }
        if (oomGroup != null) {
            Files.writeString(selfDir.resolve("memory.oom.group"), oomGroup, StandardCharsets.UTF_8);
        }
        Path procCgroup = temp.newFile("proc-cgroup-" + System.nanoTime()).toPath();
        Files.writeString(procCgroup, "0::/" + selfRelPath + "\n", StandardCharsets.UTF_8);

        Path procStatus = temp.newFile("proc-status-" + System.nanoTime()).toPath();
        Files.writeString(procStatus, "Name:\tjava\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
                StandardCharsets.UTF_8);

        Path selinux = temp.newFile("selinux-" + System.nanoTime()).toPath();
        Files.writeString(selinux, selinuxEnforcing ? "1\n" : "0\n", StandardCharsets.UTF_8);
        return new CgroupMetricsReader(cgroupRoot, procCgroup, procStatus, selinux);
    }

    private Path createBinaryFile(String name, byte[] content) throws IOException {
        Path path = temp.newFile(name).toPath();
        Files.write(path, content);
        return path;
    }

    private Path createElfConfigFile(String extraFieldsJson) throws IOException {
        Path path = temp.newFile("analysis-" + System.nanoTime() + ".json").toPath();
        String suffix = (extraFieldsJson == null || extraFieldsJson.isBlank()) ? "" : ",\n" + extraFieldsJson;
        String json = """
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x401000" },
                  "checker_ids": ["cwe78"]%s
                }
                """.formatted(suffix);
        Files.writeString(path, json, StandardCharsets.UTF_8);
        return path;
    }

    private static String extractWorkDirArg(List<String> podmanCmd) {
        for (int i = 0; i < podmanCmd.size() - 1; i++) {
            if ("-v".equals(podmanCmd.get(i))) {
                String mount = podmanCmd.get(i + 1);
                if (mount.contains(":/run/work:")) {
                    return mount.substring(0, mount.indexOf(":/run/work:"));
                }
            }
        }
        return null;
    }

    private static String extractInputDirArg(List<String> podmanCmd) {
        for (int i = 0; i < podmanCmd.size() - 1; i++) {
            if ("-v".equals(podmanCmd.get(i))) {
                String mount = podmanCmd.get(i + 1);
                if (mount.contains(":/run/input:")) {
                    return mount.substring(0, mount.indexOf(":/run/input:"));
                }
            }
        }
        return null;
    }

    private static WorkerCandidate buildValidCandidate(
            String inputDir,
            ExecutionOutcome outcome,
            ExecutionReasonCode reasonCode,
            OverallAssessment nativeAssess,
            OverallAssessment depAssess,
            ComponentAssessment checkerAssess,
            List<Diagnostic> extraDiags) throws IOException {
        WorkerRequest req = StrictJsonCodec.readValue(
                Files.readString(Path.of(inputDir, "request.json"), StandardCharsets.UTF_8),
                WorkerRequest.class);
        FunctionId fn = new FunctionId("ram", "0x401000");
        String snapshotId = StatusEnums.computeImportSnapshotId(
                req.artifactSha256(), req.manifestSha256(), GHIDRA_REV);

        if (outcome == ExecutionOutcome.FAILED) {
            return new WorkerCandidate(
                    1,
                    GHIDRA_REV,
                    snapshotId,
                    new ExecutionSummary(ExecutionOutcome.FAILED, reasonCode),
                    null,
                    null,
                    null,
                    List.of(),
                    List.of(),
                    extraDiags);
        }

        List<NativeObligation> obligations = new ArrayList<>();
        for (NativeObligationId id : NativeObligationId.values()) {
            ObligationStatus st = switch (nativeAssess) {
                case COMPLETE -> ObligationStatus.SATISFIED;
                case NOT_ASSESSED -> ObligationStatus.NOT_EVALUATED;
                case INCOMPLETE -> id == NativeObligationId.SOLVER
                        ? ObligationStatus.UNSATISFIED : ObligationStatus.SATISFIED;
            };
            obligations.add(new NativeObligation(id, st, List.of()));
        }
        List<CapabilityStatus> caps = new ArrayList<>();
        for (CapabilityId id : CapabilityId.values()) {
            boolean isReq = depAssess == OverallAssessment.INCOMPLETE && id == CapabilityId.S01;
            caps.add(new CapabilityStatus(
                    id,
                    true,
                    isReq,
                    isReq ? "decompiler slice incomplete" : "unrequested",
                    isReq ? ComponentAssessment.INCOMPLETE : ComponentAssessment.NOT_EVALUATED,
                    List.of()));
        }

        List<CheckerResultEntry> checkers = checkerAssess == null
                ? List.of()
                : List.of(new CheckerResultEntry(
                        "cwe78", "1.0.0", checkerAssess, null, List.of(), List.of()));

        return new WorkerCandidate(
                1,
                GHIDRA_REV,
                snapshotId,
                new ExecutionSummary(outcome, reasonCode),
                new ScopeSection(
                        new EntryPoint("ram", "0x401000"),
                        new ResolvedEntry(fn, "0x401000", 4096L),
                        ProfileManifest.PROFILE_ELF64,
                        new EntryAssumptions(
                                EntryMode.GENERIC,
                                EntryRegistersAssumption.TOP,
                                CallerMemoryAssumption.TOP,
                                WritableGlobalsAssumption.TOP,
                                StackPointerAssumption.LOCAL_BASE),
                        checkerAssess == null ? List.of() : List.of("cwe78")),
                new NativeSection(
                        nativeAssess,
                        obligations,
                        List.of("COPY"),
                        List.of("COPY"),
                        1,
                        1,
                        0),
                new DependenciesSection(depAssess, caps),
                List.of(),
                checkers,
                extraDiags);
    }

    @Test
    public void testCliParsingHelpAndInvalidArguments() {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        BaiCli cli = new BaiCli(
                new VersionCommand("1.0.0"),
                new DoctorCommand(),
                new AnalyzeCommand(),
                Map.of(),
                new PrintStream(outBuf),
                new PrintStream(errBuf));

        Assert.assertEquals(2, cli.run(new String[] {}));
        Assert.assertEquals(2, cli.run(null));
        Assert.assertEquals(2, cli.run(new String[] {"unknown-cmd"}));
        Assert.assertEquals(0, cli.run(new String[] {"--help"}));
        Assert.assertEquals(0, cli.run(new String[] {"version", "--help"}));
        Assert.assertEquals(0, cli.run(new String[] {"doctor", "--help"}));
        Assert.assertEquals(0, cli.run(new String[] {"analyze", "--help"}));

        Assert.assertEquals(2, cli.run(new String[] {"version", "--runtime-pins"}));
        Assert.assertEquals(2, cli.run(new String[] {"version", "--runtime-pins", "a", "--runtime-pins", "b"}));
        Assert.assertEquals(2, cli.run(new String[] {"version", "--bogus"}));

        Assert.assertEquals(2, cli.run(new String[] {"doctor", "--runtime-pins"}));
        Assert.assertEquals(2, cli.run(new String[] {"doctor", "--runtime-pins", "a", "--runtime-pins", "b"}));
        Assert.assertEquals(2, cli.run(new String[] {"doctor", "--bogus"}));

        String[][] badAnalyzeArgs = new String[][] {
                {"analyze"},
                {"analyze", "--input"},
                {"analyze", "--input", "a", "--input", "b"},
                {"analyze", "--config"},
                {"analyze", "--config", "a", "--config", "b"},
                {"analyze", "--output"},
                {"analyze", "--output", "a", "--output", "b"},
                {"analyze", "--work-root"},
                {"analyze", "--work-root", "a", "--work-root", "b"},
                {"analyze", "--runtime-pins"},
                {"analyze", "--runtime-pins", "a", "--runtime-pins", "b"},
                {"analyze", "--unknown-flag"}
        };
        for (String[] args : badAnalyzeArgs) {
            outBuf.reset();
            errBuf.reset();
            Assert.assertEquals(2, cli.run(args));
            String stdoutStr = outBuf.toString(StandardCharsets.UTF_8).trim();
            Assert.assertTrue(stdoutStr.getBytes(StandardCharsets.UTF_8).length <= 4096);
            StdoutInvocationStatus status = StrictJsonCodec.readValue(stdoutStr, StdoutInvocationStatus.class);
            Assert.assertEquals(2, status.exitCode());
            Assert.assertEquals(ExecutionOutcome.FAILED, status.executionOutcome());
            Assert.assertEquals(ExecutionReasonCode.INVALID_CONFIG, status.reasonCode());
            Assert.assertNull(status.reportPath());
        }
    }

    @Test
    public void testVersionCommandSuccessPrecedenceAndFailures() throws IOException {
        Path pinsPath = createPinsFile();
        VersionCommand cmd = new VersionCommand("1.2.3-test");

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = cmd.execute(pinsPath, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf));
        Assert.assertEquals(0, code);
        VersionReport report = StrictJsonCodec.readValue(
                outBuf.toString(StandardCharsets.UTF_8), VersionReport.class);
        Assert.assertEquals(1, report.schemaVersion());
        Assert.assertEquals("1.2.3-test", report.engineRevision());
        Assert.assertEquals(4, report.profiles().size());
        Assert.assertEquals(ProfileManifest.PROFILE_DARWIN_ARM64, report.profiles().get(0).profileId());
        Assert.assertEquals(ProfileManifest.PROFILE_ELF64, report.profiles().get(1).profileId());
        Assert.assertEquals(ProfileManifest.PROFILE_PE32, report.profiles().get(2).profileId());
        Assert.assertEquals(ProfileManifest.PROFILE_PE64, report.profiles().get(3).profileId());

        // BAI_HOME fallback precedence
        outBuf.reset();
        Assert.assertEquals(0, cmd.execute(
                null,
                Map.of("BAI_HOME", temp.getRoot().getAbsolutePath()),
                new PrintStream(outBuf),
                new PrintStream(errBuf)));

        // BAI_RUNTIME_PINS precedence
        outBuf.reset();
        Assert.assertEquals(0, cmd.execute(
                null,
                Map.of("BAI_RUNTIME_PINS", pinsPath.toString()),
                new PrintStream(outBuf),
                new PrintStream(errBuf)));

        // Missing file -> exit 3
        errBuf.reset();
        Assert.assertEquals(3, cmd.execute(
                temp.getRoot().toPath().resolve("missing.json"),
                Map.of(),
                new PrintStream(outBuf),
                new PrintStream(errBuf)));
        Assert.assertFalse(errBuf.toString(StandardCharsets.UTF_8).isBlank());

        // Malformed JSON -> exit 3
        Path badPins = temp.newFile("bad-pins.json").toPath();
        Files.writeString(badPins, "{not-json", StandardCharsets.UTF_8);
        Assert.assertEquals(3, cmd.execute(badPins, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf)));

        // Empty pins -> exit 3
        Files.writeString(badPins, "{\"schema_version\":1,\"pins\":[]}", StandardCharsets.UTF_8);
        Assert.assertEquals(3, cmd.execute(badPins, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf)));

        // Manifest SHA mismatch -> exit 3
        String pinsJson = Files.readString(pinsPath, StandardCharsets.UTF_8);
        String wrongSha = pinsJson.replaceFirst("[0-9a-f]{64}", "f".repeat(64));
        Files.writeString(badPins, wrongSha, StandardCharsets.UTF_8);
        Assert.assertEquals(3, cmd.execute(badPins, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf)));

        // Missing @sha256: digest -> exit 3
        VersionCommand.generateRuntimePins("localhost/bai:mutable-tag", badPins);
        Assert.assertEquals(3, cmd.execute(badPins, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf)));

        // Missing one embedded profile -> exit 3
        String twoPins = StrictJsonCodec.writeCompactJson(new RuntimePins(1, List.of(
                new RuntimePins.Pin(
                        ProfileManifest.PROFILE_ELF64,
                        ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64),
                        TEST_IMAGE_REF))));
        Files.writeString(badPins, twoPins, StandardCharsets.UTF_8);
        Assert.assertEquals(3, cmd.execute(badPins, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf)));

        // Duplicate profile -> exit 3
        String dupPins = StrictJsonCodec.writeCompactJson(new RuntimePins(1, List.of(
                new RuntimePins.Pin(
                        ProfileManifest.PROFILE_ELF64,
                        ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64),
                        TEST_IMAGE_REF),
                new RuntimePins.Pin(
                        ProfileManifest.PROFILE_ELF64,
                        ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64),
                        TEST_IMAGE_REF))));
        Files.writeString(badPins, dupPins, StandardCharsets.UTF_8);
        Assert.assertEquals(3, cmd.execute(badPins, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf)));
    }

    @Test
    public void testDoctorCommandAllChecksPassAndOomGroupOneIsNonFatalWarning() throws IOException {
        Path pinsPath = createPinsFile();
        CgroupMetricsReader cgroup = createFakeCgroupEnv("cpu memory pids", "0", true, "user.slice/user-1000");
        Path probeCgroupDir = cgroup.resolveContainerCgroupDir("user.slice/user-1000");
        Files.writeString(probeCgroupDir.resolve("memory.peak"), "4096\n", StandardCharsets.UTF_8);

        List<String> rmCalls = new ArrayList<>();
        FakeExecutor exec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("info")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    if (cmd.contains("exists")) {
                        return new CommandResult(0, "", "");
                    }
                    if (cmd.contains("inspect")) {
                        return new CommandResult(0, "/user.slice/user-1000\n", "");
                    }
                    if (cmd.contains("rm")) {
                        rmCalls.add(cmd.get(cmd.size() - 1));
                        return new CommandResult(0, "", "");
                    }
                    return new CommandResult(1, "", "unexpected");
                },
                cmd -> new FakeContainerProcess(0, "1000\n", ""));

        DoctorCommand doctor = new DoctorCommand(exec, cgroup, () -> new UidGid(1000, 1000));
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = doctor.execute(pinsPath, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf));
        Assert.assertEquals(
                "Doctor failed: " + errBuf.toString(StandardCharsets.UTF_8), 0, code);
        Assert.assertEquals(1, rmCalls.size());
        DoctorReport report = StrictJsonCodec.readValue(outBuf.toString(StandardCharsets.UTF_8), DoctorReport.class);
        Assert.assertTrue(report.ok());
        Assert.assertTrue(report.podmanRootless());
        Assert.assertTrue(report.cgroupV2Memory());
        Assert.assertTrue(report.cgroupV2Pids());
        Assert.assertTrue(report.memoryOomGroupZero());
        Assert.assertTrue(report.selinuxEnforcing());
        Assert.assertTrue(report.ulimitFsizeOk());
        Assert.assertTrue(report.memoryPeakReadable());
        Assert.assertEquals(4, report.profileImages().size());
        Assert.assertTrue(report.diagnostics().isEmpty());

        // memory.oom.group == 1 -> non-fatal WARNING, exit 0!
        CgroupMetricsReader cgroupWarn = createFakeCgroupEnv("memory pids", "1", false, "user.slice/user-1000-w");
        Files.writeString(
                cgroupWarn.resolveContainerCgroupDir("user.slice/user-1000-w").resolve("memory.peak"),
                "8192\n",
                StandardCharsets.UTF_8);
        FakeExecutor warnExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("info")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    if (cmd.contains("exists")) {
                        return new CommandResult(0, "", "");
                    }
                    if (cmd.contains("inspect")) {
                        return new CommandResult(0, "/user.slice/user-1000-w\n", "");
                    }
                    if (cmd.contains("rm")) {
                        return new CommandResult(0, "", "");
                    }
                    return new CommandResult(1, "", "unexpected");
                },
                cmd -> new FakeContainerProcess(0, "1000\n", ""));
        DoctorCommand doctorWarn = new DoctorCommand(warnExec, cgroupWarn, () -> new UidGid(1000, 1000));
        outBuf.reset();
        errBuf.reset();
        Assert.assertEquals(0, doctorWarn.execute(pinsPath, Map.of(), new PrintStream(outBuf), new PrintStream(errBuf)));
        DoctorReport warnReport = StrictJsonCodec.readValue(
                outBuf.toString(StandardCharsets.UTF_8), DoctorReport.class);
        Assert.assertTrue(warnReport.ok());
        Assert.assertFalse(warnReport.memoryOomGroupZero());
        Assert.assertFalse(warnReport.selinuxEnforcing());
        Assert.assertEquals(1, warnReport.diagnostics().size());
        Assert.assertEquals(DiagnosticSeverity.WARNING, warnReport.diagnostics().get(0).severity());
    }

    @Test
    public void testDoctorCommandFailureModesExitThree() throws IOException {
        Path pinsPath = createPinsFile();
        CgroupMetricsReader okCgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");

        // 1. Missing podman binary
        FakeExecutor missingPodman = new FakeExecutor(
                cmd -> {
                    throw new IOException("podman not found");
                },
                cmd -> new FakeContainerProcess(1, "", ""));
        DoctorCommand d1 = new DoctorCommand(missingPodman, okCgroup, () -> new UidGid(1000, 1000));
        Assert.assertEquals(3, d1.execute(pinsPath, Map.of(), new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));

        // 2. Root UID 0 refused
        DoctorCommand dRoot = new DoctorCommand(missingPodman, okCgroup, () -> new UidGid(0, 0));
        Assert.assertEquals(3, dRoot.execute(pinsPath, Map.of(), new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));

        // 3. Missing cgroup v2 memory & pids + missing local OCI image
        CgroupMetricsReader noCgroup = createFakeCgroupEnv("", "0", false, "user.slice/none");
        FakeExecutor missingImgExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("info")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    return new CommandResult(1, "", "not present");
                },
                cmd -> new FakeContainerProcess(0, "1000\n", ""));
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        DoctorCommand d3 = new DoctorCommand(missingImgExec, noCgroup, () -> new UidGid(1000, 1000));
        Assert.assertEquals(3, d3.execute(pinsPath, Map.of(), new PrintStream(outBuf),
                new PrintStream(new ByteArrayOutputStream())));
        DoctorReport r3 = StrictJsonCodec.readValue(outBuf.toString(StandardCharsets.UTF_8), DoctorReport.class);
        Assert.assertFalse(r3.ok());
        Assert.assertFalse(r3.cgroupV2Memory());
        Assert.assertFalse(r3.cgroupV2Pids());
        Assert.assertTrue(r3.profileImages().stream().noneMatch(DoctorReport.ProfileImageStatus::present));

        // 4. Probe failure: --ulimit fsize rejected & memory.peak unreadable
        FakeExecutor probeFailExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("info")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    if (cmd.contains("exists")) {
                        return new CommandResult(0, "", "");
                    }
                    return new CommandResult(1, "", "");
                },
                cmd -> new FakeContainerProcess(125, "", "unknown flag --ulimit fsize"));
        outBuf.reset();
        DoctorCommand d4 = new DoctorCommand(probeFailExec, okCgroup, () -> new UidGid(1000, 1000));
        Assert.assertEquals(3, d4.execute(pinsPath, Map.of(), new PrintStream(outBuf),
                new PrintStream(new ByteArrayOutputStream())));
        DoctorReport r4 = StrictJsonCodec.readValue(outBuf.toString(StandardCharsets.UTF_8), DoctorReport.class);
        Assert.assertFalse(r4.ok());
        Assert.assertFalse(r4.ulimitFsizeOk());
        Assert.assertFalse(r4.memoryPeakReadable());

        // 5. Probe UID mismatch
        FakeExecutor uidMismatchExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("info")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    if (cmd.contains("exists")) {
                        return new CommandResult(0, "", "");
                    }
                    return new CommandResult(1, "", "");
                },
                cmd -> new FakeContainerProcess(0, "0\n", ""));
        Assert.assertEquals(3, new DoctorCommand(uidMismatchExec, okCgroup, () -> new UidGid(1000, 1000))
                .execute(pinsPath, Map.of(), new PrintStream(new ByteArrayOutputStream()),
                        new PrintStream(new ByteArrayOutputStream())));

        // 6. Probe exits 0 with matching UID, but memory.peak unreadable -> exit 3
        FakeExecutor noPeakExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("info")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    if (cmd.contains("exists")) {
                        return new CommandResult(0, "", "");
                    }
                    if (cmd.contains("inspect")) {
                        return new CommandResult(0, "/user.slice/missing-peak\n", "");
                    }
                    return new CommandResult(0, "", "");
                },
                cmd -> new FakeContainerProcess(0, "1000\n", ""));
        Assert.assertEquals(3, new DoctorCommand(noPeakExec, okCgroup, () -> new UidGid(1000, 1000))
                .execute(pinsPath, Map.of(), new PrintStream(new ByteArrayOutputStream()),
                        new PrintStream(new ByteArrayOutputStream())));
    }

    @Test
    public void testAnalyzeCompleteSuccessPodmanFlagsDecompilerEnvAndCleanup() throws IOException {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("sample.bin", new byte[] {0x7f, 'E', 'L', 'F', 1, 2, 3, 4});
        Path configFile = createElfConfigFile(null);
        Path outputFile = temp.getRoot().toPath().resolve("out-complete.json");
        Path workRoot = temp.newFolder("work-root").toPath();

        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", true, "user.slice/u1000");
        Path containerCgroup = cgroup.resolveContainerCgroupDir("user.slice/bai-c1");
        Files.createDirectories(containerCgroup);
        Files.writeString(containerCgroup.resolve("memory.peak"), "65536\n", StandardCharsets.UTF_8);

        AtomicReference<List<String>> capturedRunCmd = new AtomicReference<>();
        AtomicReference<Path> capturedRunDir = new AtomicReference<>();
        AtomicBoolean rmCalled = new AtomicBoolean(false);
        AtomicBoolean inspectAfterRm = new AtomicBoolean(false);

        FakeExecutor exec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("info")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    if (cmd.contains("exists")) {
                        return new CommandResult(0, "", "");
                    }
                    if (cmd.contains("inspect") && cmd.contains("{{.State.CgroupPath}}")) {
                        return new CommandResult(0, "/user.slice/bai-c1\n", "");
                    }
                    if (cmd.contains("inspect") && cmd.contains("{{.State.OOMKilled}}")) {
                        return new CommandResult(0, "false\n", "");
                    }
                    if (cmd.contains("rm")) {
                        rmCalled.set(true);
                        return new CommandResult(0, "", "");
                    }
                    if (cmd.contains("inspect") && cmd.contains("{{.Id}}")) {
                        inspectAfterRm.set(true);
                        return new CommandResult(1, "", "no such container");
                    }
                    return new CommandResult(0, "", "");
                },
                cmd -> {
                    capturedRunCmd.set(cmd);
                    String workDir = extractWorkDirArg(cmd);
                    capturedRunDir.set(Path.of(workDir).getParent());
                    String inputDir = extractInputDirArg(cmd);
                    Assert.assertTrue(Files.isRegularFile(Path.of(inputDir, "target.bin")));
                    Assert.assertTrue(Files.isRegularFile(Path.of(inputDir, "request.json")));
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.SUCCESS,
                            ExecutionReasonCode.COMPLETED,
                            OverallAssessment.COMPLETE,
                            OverallAssessment.COMPLETE,
                            ComponentAssessment.COMPLETE,
                            List.of());
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(cand),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "done\n", "");
                });

        RunStagingManager staging = new RunStagingManager();
        ReportPublisher publisher = new ReportPublisher();
        PodmanContainerRunner runner = new PodmanContainerRunner(
                exec, cgroup, staging, publisher, System::currentTimeMillis, 10L);
        AnalyzeCommand analyze = new AnalyzeCommand(
                exec, cgroup, staging, publisher, runner, () -> new UidGid(1000, 1000),
                () -> "run-complete-1", "1.0.0");

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = analyze.execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outputFile, workRoot, pinsPath),
                Map.of(),
                new PrintStream(outBuf),
                new PrintStream(errBuf));

        Assert.assertEquals(0, code);
        Assert.assertTrue(rmCalled.get());
        Assert.assertTrue(inspectAfterRm.get());
        Assert.assertFalse(Files.exists(capturedRunDir.get()));

        List<String> cmd = capturedRunCmd.get();
        Assert.assertTrue(cmd.contains("--network=none"));
        Assert.assertTrue(cmd.contains("--read-only"));
        Assert.assertTrue(cmd.contains("--userns=keep-id"));
        Assert.assertTrue(cmd.contains("1000:1000"));
        Assert.assertTrue(cmd.contains("--cap-drop=ALL"));
        Assert.assertTrue(cmd.contains("--security-opt=no-new-privileges"));
        Assert.assertTrue(cmd.stream().anyMatch(s -> s.endsWith(":/run/input:ro,Z")));
        Assert.assertTrue(cmd.stream().anyMatch(s -> s.endsWith(":/run/work:rw,Z")));
        Assert.assertTrue(cmd.contains("BAI_ENABLE_DECOMPILER=false"));
        Assert.assertTrue(cmd.contains("BAI_ENABLE_Z3=true"));
        Assert.assertFalse(cmd.contains("--rm"));

        StdoutInvocationStatus stdoutStatus = StrictJsonCodec.readValue(
                outBuf.toString(StandardCharsets.UTF_8).trim(), StdoutInvocationStatus.class);
        Assert.assertEquals(0, stdoutStatus.exitCode());
        Assert.assertEquals(ExecutionOutcome.SUCCESS, stdoutStatus.executionOutcome());
        Assert.assertEquals(ExecutionReasonCode.COMPLETED, stdoutStatus.reasonCode());
        Assert.assertEquals(OverallAssessment.COMPLETE, stdoutStatus.assessment());
        Assert.assertEquals(outputFile.toAbsolutePath().normalize().toString(), stdoutStatus.reportPath());

        AnalysisReport report = StrictJsonCodec.readValue(
                Files.readString(outputFile, StandardCharsets.UTF_8), AnalysisReport.class);
        ContractValidator.validateAnalysisReport(report);
        Assert.assertEquals(TEST_DIGEST, report.ociImageDigest());
        Assert.assertEquals(Long.valueOf(65536L), report.resources().peakMemoryBytes());
    }

    @Test
    public void testDeriveEnableDecompilerFromSliceRequestsOnly() throws IOException {
        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig withoutDecompSlice = ContractValidator.validateAndMaterializeConfig(
                StrictJsonCodec.readValue("""
                        {
                          "schema_version": 1,
                          "profile_id": "linux-x86_64-elf-sysv-v1",
                          "entry": { "space": "ram", "offset": "0x401000" },
                          "checker_ids": ["cwe78"]
                        }
                        """, AnalysisConfig.class),
                elf);
        Assert.assertFalse(PodmanContainerRunner.deriveEnableDecompiler(withoutDecompSlice));

        AnalysisConfig withDecompSlice = ContractValidator.validateAndMaterializeConfig(
                StrictJsonCodec.readValue("""
                        {
                          "schema_version": 1,
                          "profile_id": "linux-x86_64-elf-sysv-v1",
                          "entry": { "space": "ram", "offset": "0x401000" },
                          "checker_ids": [],
                          "slice_requests": [
                            {
                              "request_id": "d1",
                              "seed": {
                                "kind": "DECOMPILER_OP_SEED",
                                "function_id": { "kind": "FUNCTION", "space": "ram", "entry_offset_hex": "0x401000" },
                                "seq_target_hex": "0x401010",
                                "seq_time": 1,
                                "seq_uniq": 0
                              },
                              "direction": "BACKWARD",
                              "relations": "DATA",
                              "scope": {
                                "kind": "DECOMPILER_LOCAL",
                                "function_id": { "kind": "FUNCTION", "space": "ram", "entry_offset_hex": "0x401000" }
                              }
                            }
                          ]
                        }
                        """, AnalysisConfig.class),
                elf);
        Assert.assertTrue(PodmanContainerRunner.deriveEnableDecompiler(withDecompSlice));
    }

    @Test
    public void testAnalyzeIncompleteAndNotAssessedSuccessExitFour() throws IOException {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("inc.bin", new byte[] {1, 2, 3});
        Path configFile = createElfConfigFile(null);
        Path workRoot = temp.newFolder("work-inc").toPath();
        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");

        for (OverallAssessment target : List.of(OverallAssessment.INCOMPLETE, OverallAssessment.NOT_ASSESSED)) {
            Path outFile = temp.getRoot().toPath().resolve("out-" + target + ".json");
            ExecutionReasonCode reason = target == OverallAssessment.INCOMPLETE
                    ? ExecutionReasonCode.INCOMPLETE_ASSESSMENT
                    : ExecutionReasonCode.NOT_ASSESSED;
            FakeExecutor exec = new FakeExecutor(
                    okPreflightHandler(),
                    cmd -> {
                        String workDir = extractWorkDirArg(cmd);
                        String inputDir = extractInputDirArg(cmd);
                        WorkerCandidate cand = buildValidCandidate(
                                inputDir,
                                ExecutionOutcome.SUCCESS,
                                reason,
                                target,
                                OverallAssessment.NOT_ASSESSED,
                                target == OverallAssessment.INCOMPLETE ? ComponentAssessment.INCOMPLETE : null,
                                List.of());
                        Files.writeString(
                                Path.of(workDir, "candidate.json"),
                                StrictJsonCodec.writeCompactJson(cand),
                                StandardCharsets.UTF_8);
                        return new FakeContainerProcess(0, "", "");
                    });
            AnalyzeCommand cmd = buildAnalyze(exec, cgroup);
            int code = cmd.execute(
                    new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outFile, workRoot, pinsPath),
                    Map.of(),
                    new PrintStream(new ByteArrayOutputStream()),
                    new PrintStream(new ByteArrayOutputStream()));
            Assert.assertEquals(4, code);
            AnalysisReport report = StrictJsonCodec.readValue(
                    Files.readString(outFile, StandardCharsets.UTF_8), AnalysisReport.class);
            Assert.assertEquals(target, report.assessment());
            Assert.assertNull(report.resources().peakMemoryBytes());
        }
    }

    @Test
    public void testAnalyzePreflightFailuresConfigProfileInputAndMissingPodman() throws IOException {
        Path pinsPath = createPinsFile();
        Path validBin = createBinaryFile("valid.bin", new byte[] {1, 2, 3, 4});
        Path workRoot = temp.newFolder("work-pre").toPath();
        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");
        FakeExecutor okExec = new FakeExecutor(okPreflightHandler(), cmd -> new FakeContainerProcess(0, "", ""));

        // 1. Malformed config -> exit 2 + report committed
        Path badCfg = temp.newFile("bad-cfg.json").toPath();
        Files.writeString(badCfg, "{\"schema_version\":1,\"schema_version\":1}", StandardCharsets.UTF_8);
        Path outBadCfg = temp.getRoot().toPath().resolve("preflight-badcfg.json");
        Assert.assertEquals(2, buildAnalyze(okExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, badCfg, outBadCfg, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.INVALID_CONFIG,
                StrictJsonCodec.readValue(Files.readString(outBadCfg), AnalysisReport.class).execution().reasonCode());

        // 2. Unsupported profile -> exit 3
        Path unsupCfg = temp.newFile("unsup-cfg.json").toPath();
        Files.writeString(unsupCfg, """
                {
                  "schema_version": 1,
                  "profile_id": "arm64-unknown-v1",
                  "entry": { "space": "ram", "offset": "0x1000" },
                  "checker_ids": []
                }
                """, StandardCharsets.UTF_8);
        Path outUnsup = temp.getRoot().toPath().resolve("preflight-unsup.json");
        Assert.assertEquals(3, buildAnalyze(okExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, unsupCfg, outUnsup, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.UNSUPPORTED_PROFILE,
                StrictJsonCodec.readValue(Files.readString(outUnsup), AnalysisReport.class).execution().reasonCode());

        // 3. Cross-field ContractValidator failure (duplicate checker_ids or bad slice) -> exit 2
        Path crossCfg = temp.newFile("cross-cfg.json").toPath();
        Files.writeString(crossCfg, """
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x401000" },
                  "checker_ids": ["unknown_checker"]
                }
                """, StandardCharsets.UTF_8);
        Path outCross = temp.getRoot().toPath().resolve("preflight-cross.json");
        Assert.assertEquals(2, buildAnalyze(okExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, crossCfg, outCross, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));

        // 4. Empty input, symlink input, and oversize input -> exit 2
        Path validCfg = createElfConfigFile(
                "\"limits\": { \"artifact_bytes\": 4, \"workspace_bytes\": 65536, \"report_bytes\": 65536 }");
        Path emptyBin = createBinaryFile("empty.bin", new byte[0]);
        Path outEmpty = temp.getRoot().toPath().resolve("preflight-empty.json");
        Assert.assertEquals(2, buildAnalyze(okExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(emptyBin, validCfg, outEmpty, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.INVALID_INPUT,
                StrictJsonCodec.readValue(Files.readString(outEmpty), AnalysisReport.class).execution().reasonCode());

        Path symBin = temp.getRoot().toPath().resolve("sym.bin");
        Files.createSymbolicLink(symBin, validBin);
        Assert.assertEquals(2, buildAnalyze(okExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(symBin, validCfg, outEmpty, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));

        Path bigBin = createBinaryFile("big.bin", new byte[] {1, 2, 3, 4, 5});
        Assert.assertEquals(2, buildAnalyze(okExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(bigBin, validCfg, outEmpty, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));

        // 5. Missing Podman / missing cgroup -> exit 3
        FakeExecutor noPodmanExec = new FakeExecutor(
                cmd -> new CommandResult(1, "", "podman missing"),
                cmd -> new FakeContainerProcess(1, "", ""));
        Path outNoPodman = temp.getRoot().toPath().resolve("preflight-nopodman.json");
        Assert.assertEquals(3, buildAnalyze(noPodmanExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, createElfConfigFile(null), outNoPodman, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.CONTAINMENT_UNAVAILABLE,
                StrictJsonCodec.readValue(Files.readString(outNoPodman), AnalysisReport.class)
                        .execution().reasonCode());
    }

    @Test
    public void testConcurrentCancelCompleteRaceAndSigtermToSigkillEscalation() throws Exception {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("race.bin", new byte[] {1, 2, 3, 4});
        Path configFile = createElfConfigFile("\"limits\": { \"termination_grace_ms\": 500 }");
        Path outCancel = temp.getRoot().toPath().resolve("out-cancel.json");
        Path workRoot = temp.newFolder("work-race").toPath();
        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");

        List<String> signals = Collections.synchronizedList(new ArrayList<>());
        CountDownLatch containerStarted = new CountDownLatch(1);
        CountDownLatch cancelDone = new CountDownLatch(1);

        FakeExecutor exec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("kill")) {
                        for (String part : cmd) {
                            if (part.startsWith("--signal=")) {
                                signals.add(part);
                            }
                        }
                        return new CommandResult(0, "", "");
                    }
                    return okPreflightHandler().handle(cmd);
                },
                cmd -> new ContainerProcess() {
                    final CountDownLatch exited = new CountDownLatch(1);
                    final AtomicBoolean alive = new AtomicBoolean(true);

                    {
                        String workDir = extractWorkDirArg(cmd);
                        String inputDir = extractInputDirArg(cmd);
                        // Even if worker writes candidate.json and exits 0 after cancel wins, it must be discarded.
                        try {
                            WorkerCandidate cand = buildValidCandidate(
                                    inputDir,
                                    ExecutionOutcome.SUCCESS,
                                    ExecutionReasonCode.COMPLETED,
                                    OverallAssessment.COMPLETE,
                                    OverallAssessment.COMPLETE,
                                    ComponentAssessment.COMPLETE,
                                    List.of());
                            Files.writeString(
                                    Path.of(workDir, "candidate.json"),
                                    StrictJsonCodec.writeCompactJson(cand),
                                    StandardCharsets.UTF_8);
                        } catch (IOException e) {
                            throw new RuntimeException(e);
                        }
                        containerStarted.countDown();
                    }

                    @Override
                    public InputStream stdout() {
                        return InputStream.nullInputStream();
                    }

                    @Override
                    public InputStream stderr() {
                        return InputStream.nullInputStream();
                    }

                    @Override
                    public boolean isAlive() {
                        return alive.get();
                    }

                    @Override
                    public boolean waitFor(long timeoutMs) throws InterruptedException {
                        cancelDone.await(1000L, TimeUnit.MILLISECONDS);
                        // Simulate ignoring SIGTERM during grace wait, then killed by SIGKILL
                        Thread.sleep(Math.min(timeoutMs, 30L));
                        return !alive.get();
                    }

                    @Override
                    public int waitFor() {
                        return 137;
                    }

                    @Override
                    public void destroyForcibly() {
                        alive.set(false);
                        exited.countDown();
                    }
                });

        TerminalDecisionLock lock = new TerminalDecisionLock();
        Thread canceller = new Thread(() -> {
            try {
                containerStarted.await(5, TimeUnit.SECONDS);
                Assert.assertTrue(lock.tryDecide(TerminalDecision.CANCELLED));
                cancelDone.countDown();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        canceller.start();

        RunStagingManager staging = new RunStagingManager();
        ReportPublisher publisher = new ReportPublisher();
        PodmanContainerRunner runner = new PodmanContainerRunner(
                exec, cgroup, staging, publisher, System::currentTimeMillis, 10L);
        AnalyzeCommand cmd = new AnalyzeCommand(
                exec, cgroup, staging, publisher, runner, () -> new UidGid(1000, 1000),
                () -> "run-cancel-race", "1.0.0");

        int exitCode = cmd.execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outCancel, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream()),
                lock);
        canceller.join(5000L);

        Assert.assertEquals(4, exitCode);
        Assert.assertEquals(List.of("--signal=SIGTERM", "--signal=SIGKILL"), signals);
        AnalysisReport report = StrictJsonCodec.readValue(
                Files.readString(outCancel, StandardCharsets.UTF_8), AnalysisReport.class);
        Assert.assertEquals(ExecutionOutcome.ABORTED, report.execution().outcome());
        Assert.assertEquals(ExecutionReasonCode.CANCELLED, report.execution().reasonCode());
        Assert.assertEquals(OverallAssessment.NOT_ASSESSED, report.assessment());
        Assert.assertNull(report.nativeSection());

        // Also test wall-time DEADLINE_EXCEEDED -> exit 4
        AtomicLong fakeClock = new AtomicLong(1000L);
        PodmanContainerRunner deadlineRunner = new PodmanContainerRunner(
                exec, cgroup, staging, publisher,
                () -> fakeClock.getAndAdd(6000L), 5L);
        AnalyzeCommand deadlineCmd = new AnalyzeCommand(
                exec, cgroup, staging, publisher, deadlineRunner, () -> new UidGid(1000, 1000),
                () -> "run-deadline", "1.0.0");
        Path outDeadline = temp.getRoot().toPath().resolve("out-deadline.json");
        FakeExecutor deadlineExec = new FakeExecutor(
                okPreflightHandler(),
                c -> new FakeContainerProcess(137, "", "", 40L));
        AnalyzeCommand dCmd = new AnalyzeCommand(
                deadlineExec, cgroup, staging, publisher,
                new PodmanContainerRunner(
                        deadlineExec, cgroup, staging, publisher, () -> fakeClock.getAndAdd(500000L), 5L),
                () -> new UidGid(1000, 1000),
                () -> "run-deadline-2",
                "1.0.0");
        Assert.assertEquals(4, dCmd.execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outDeadline, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.DEADLINE_EXCEEDED,
                StrictJsonCodec.readValue(Files.readString(outDeadline), AnalysisReport.class)
                        .execution().reasonCode());
    }

    @Test
    public void testWorkerOomVsSacrificialDecompilerOomVsDecompilerTimeout() throws IOException {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("oom.bin", new byte[] {1, 2, 3, 4});
        Path configFile = createElfConfigFile(null);
        Path workRoot = temp.newFolder("work-oom").toPath();

        // 1. Worker JVM OOM (non-zero exit + OOMKilled) -> exit 5 MEMORY_LIMIT_EXCEEDED
        CgroupMetricsReader cgroupZero = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");
        Path cgDir = cgroupZero.resolveContainerCgroupDir("user.slice/oom1");
        Files.createDirectories(cgDir);
        Files.writeString(cgDir.resolve("memory.events"), "oom_kill 1\n", StandardCharsets.UTF_8);
        Files.writeString(cgDir.resolve("memory.oom.group"), "0\n", StandardCharsets.UTF_8);

        FakeExecutor workerOomExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("{{.State.CgroupPath}}")) {
                        return new CommandResult(0, "/user.slice/oom1\n", "");
                    }
                    if (cmd.contains("{{.State.OOMKilled}}")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    return okPreflightHandler().handle(cmd);
                },
                cmd -> new FakeContainerProcess(137, "", "Killed"));
        Path outWorkerOom = temp.getRoot().toPath().resolve("out-worker-oom.json");
        Assert.assertEquals(5, buildAnalyze(workerOomExec, cgroupZero).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outWorkerOom, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED,
                StrictJsonCodec.readValue(Files.readString(outWorkerOom), AnalysisReport.class)
                        .execution().reasonCode());

        // 2. Sacrificial decompile OOM (exit 0 + DECOMPILER_PROCESS_CRASHED + memory.oom.group == 0)
        // -> candidate & native facts preserved + DECOMPILER_OOM_CONTAINED warning attached!
        FakeExecutor sacrificialExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("{{.State.CgroupPath}}")) {
                        return new CommandResult(0, "/user.slice/oom1\n", "");
                    }
                    if (cmd.contains("{{.State.OOMKilled}}")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    return okPreflightHandler().handle(cmd);
                },
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    Diagnostic decompCrash = new Diagnostic(
                            StatusEnums.computeDiagnosticId(
                                    DiagnosticCode.DECOMPILER_PROCESS_CRASHED, ScopeId.run(), null, "decompile OOM"),
                            DiagnosticCode.DECOMPILER_PROCESS_CRASHED,
                            DiagnosticSeverity.WARNING,
                            "decompile OOM",
                            ScopeId.run(),
                            null);
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.SUCCESS,
                            ExecutionReasonCode.INCOMPLETE_ASSESSMENT,
                            OverallAssessment.COMPLETE,
                            OverallAssessment.INCOMPLETE,
                            ComponentAssessment.COMPLETE,
                            List.of(decompCrash));
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(cand),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });
        Path outSacrificial = temp.getRoot().toPath().resolve("out-sacrificial.json");
        Assert.assertEquals(4, buildAnalyze(sacrificialExec, cgroupZero).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outSacrificial, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        AnalysisReport sacReport = StrictJsonCodec.readValue(
                Files.readString(outSacrificial), AnalysisReport.class);
        Assert.assertEquals(ExecutionOutcome.SUCCESS, sacReport.execution().outcome());
        Assert.assertNotNull(sacReport.nativeSection());
        Assert.assertEquals(OverallAssessment.COMPLETE, sacReport.nativeSection().assessment());
        Assert.assertTrue(sacReport.diagnostics().stream()
                .anyMatch(d -> d.code() == DiagnosticCode.DECOMPILER_OOM_CONTAINED
                        && d.severity() == DiagnosticSeverity.WARNING));

        // 3. DECOMPILER_TIMEOUT + OOM (without DECOMPILER_PROCESS_CRASHED) -> exit 5 MEMORY_LIMIT_EXCEEDED
        FakeExecutor timeoutOomExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("{{.State.CgroupPath}}")) {
                        return new CommandResult(0, "/user.slice/oom1\n", "");
                    }
                    if (cmd.contains("{{.State.OOMKilled}}")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    return okPreflightHandler().handle(cmd);
                },
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    Diagnostic decompTimeout = new Diagnostic(
                            StatusEnums.computeDiagnosticId(
                                    DiagnosticCode.DECOMPILER_TIMEOUT, ScopeId.run(), null, "timeout"),
                            DiagnosticCode.DECOMPILER_TIMEOUT,
                            DiagnosticSeverity.WARNING,
                            "timeout",
                            ScopeId.run(),
                            null);
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.SUCCESS,
                            ExecutionReasonCode.INCOMPLETE_ASSESSMENT,
                            OverallAssessment.COMPLETE,
                            OverallAssessment.INCOMPLETE,
                            ComponentAssessment.COMPLETE,
                            List.of(decompTimeout));
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(cand),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });
        Path outTimeoutOom = temp.getRoot().toPath().resolve("out-timeout-oom.json");
        Assert.assertEquals(5, buildAnalyze(timeoutOomExec, cgroupZero).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outTimeoutOom, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        AnalysisReport timeoutOomReport = StrictJsonCodec.readValue(
                Files.readString(outTimeoutOom), AnalysisReport.class);
        Assert.assertEquals(ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED, timeoutOomReport.execution().reasonCode());
        Assert.assertNull(timeoutOomReport.nativeSection());

        // 4. DECOMPILER_PROCESS_CRASHED + OOM when memory.oom.group == 1 -> exit 5 MEMORY_LIMIT_EXCEEDED
        CgroupMetricsReader cgroupOne = createFakeCgroupEnv("memory pids", "1", false, "user.slice/u1000-g1");
        Path cgOneDir = cgroupOne.resolveContainerCgroupDir("user.slice/oom-g1");
        Files.createDirectories(cgOneDir);
        Files.writeString(cgOneDir.resolve("memory.oom.group"), "1\n", StandardCharsets.UTF_8);
        FakeExecutor oomGroupOneExec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("{{.State.CgroupPath}}")) {
                        return new CommandResult(0, "/user.slice/oom-g1\n", "");
                    }
                    if (cmd.contains("{{.State.OOMKilled}}")) {
                        return new CommandResult(0, "true\n", "");
                    }
                    return okPreflightHandler().handle(cmd);
                },
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    Diagnostic decompCrash = new Diagnostic(
                            StatusEnums.computeDiagnosticId(
                                    DiagnosticCode.DECOMPILER_PROCESS_CRASHED, ScopeId.run(), null, "decompile OOM"),
                            DiagnosticCode.DECOMPILER_PROCESS_CRASHED,
                            DiagnosticSeverity.WARNING,
                            "decompile OOM",
                            ScopeId.run(),
                            null);
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.SUCCESS,
                            ExecutionReasonCode.INCOMPLETE_ASSESSMENT,
                            OverallAssessment.COMPLETE,
                            OverallAssessment.INCOMPLETE,
                            ComponentAssessment.COMPLETE,
                            List.of(decompCrash));
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(cand),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });
        Path outGroupOne = temp.getRoot().toPath().resolve("out-group1.json");
        Assert.assertEquals(5, buildAnalyze(oomGroupOneExec, cgroupOne).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outGroupOne, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED,
                StrictJsonCodec.readValue(Files.readString(outGroupOne), AnalysisReport.class)
                        .execution().reasonCode());
    }

    @Test
    public void testReportLimitExceededAndMalformedOrSpoofedCandidate() throws IOException {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("cand.bin", new byte[] {1, 2, 3, 4});
        Path minReportCfg = createElfConfigFile("\"limits\": { \"report_bytes\": 65536 }");
        Path workRoot = temp.newFolder("work-cand").toPath();
        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");

        // 1. Worker emits REPORT_LIMIT_EXCEEDED overflow fallback -> exit 5
        FakeExecutor workerOverflow = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.FAILED,
                            ExecutionReasonCode.REPORT_LIMIT_EXCEEDED,
                            OverallAssessment.NOT_ASSESSED,
                            OverallAssessment.NOT_ASSESSED,
                            null,
                            List.of());
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(cand),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });
        Path outOverflow = temp.getRoot().toPath().resolve("out-overflow.json");
        Assert.assertEquals(5, buildAnalyze(workerOverflow, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, minReportCfg, outOverflow, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.REPORT_LIMIT_EXCEEDED,
                StrictJsonCodec.readValue(Files.readString(outOverflow), AnalysisReport.class)
                        .execution().reasonCode());

        // 2. Merged AnalysisReport > limits.report_bytes -> replaced with compact REPORT_LIMIT_EXCEEDED exit 5
        List<Diagnostic> manyDiags = new ArrayList<>();
        for (int i = 0; i < 400; i++) {
            String msg = "Diagnostic padding message index=" + i + " " + "x".repeat(120);
            manyDiags.add(new Diagnostic(
                    StatusEnums.computeDiagnosticId(DiagnosticCode.NON_TERMINATING_LOOP, ScopeId.run(), null, msg),
                    DiagnosticCode.NON_TERMINATING_LOOP,
                    DiagnosticSeverity.INFO,
                    msg,
                    ScopeId.run(),
                    null));
        }
        FakeExecutor mergedOverflow = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.SUCCESS,
                            ExecutionReasonCode.COMPLETED,
                            OverallAssessment.COMPLETE,
                            OverallAssessment.COMPLETE,
                            ComponentAssessment.COMPLETE,
                            manyDiags);
                    String json = StrictJsonCodec.writeCompactJson(cand);
                    // Candidate fits (< 65536), or if slightly under 65536 merged report exceeds 65536
                    Assert.assertTrue(json.length() > 50000);
                    Files.writeString(Path.of(workDir, "candidate.json"), json, StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });
        Path outMergedOverflow = temp.getRoot().toPath().resolve("out-merged-overflow.json");
        Assert.assertEquals(5, buildAnalyze(mergedOverflow, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, minReportCfg, outMergedOverflow, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        AnalysisReport overflowReport = StrictJsonCodec.readValue(
                Files.readString(outMergedOverflow), AnalysisReport.class);
        Assert.assertEquals(ExecutionReasonCode.REPORT_LIMIT_EXCEEDED, overflowReport.execution().reasonCode());
        Assert.assertTrue(Files.size(outMergedOverflow) <= 65536L);

        // 3. Missing candidate.json -> exit 5 MALFORMED_CANDIDATE
        FakeExecutor missingCand = new FakeExecutor(
                okPreflightHandler(), cmd -> new FakeContainerProcess(0, "", ""));
        Path outMissing = temp.getRoot().toPath().resolve("out-missing-cand.json");
        Assert.assertEquals(5, buildAnalyze(missingCand, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, minReportCfg, outMissing, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.MALFORMED_CANDIDATE,
                StrictJsonCodec.readValue(Files.readString(outMissing), AnalysisReport.class)
                        .execution().reasonCode());

        // 4. Worker spoofing supervisor-only FAILED reason_code -> exit 5 MALFORMED_CANDIDATE
        FakeExecutor spoofCand = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    WorkerCandidate spoof = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.FAILED,
                            ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED,
                            OverallAssessment.NOT_ASSESSED,
                            OverallAssessment.NOT_ASSESSED,
                            null,
                            List.of());
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(spoof),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });
        Path outSpoof = temp.getRoot().toPath().resolve("out-spoof.json");
        Assert.assertEquals(5, buildAnalyze(spoofCand, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, minReportCfg, outSpoof, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.MALFORMED_CANDIDATE,
                StrictJsonCodec.readValue(Files.readString(outSpoof), AnalysisReport.class)
                        .execution().reasonCode());
    }

    @Test
    public void testWorkspaceBreachPidCapUlimitFsizeAndProfileMismatch() throws IOException {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("ws.bin", new byte[] {1, 2, 3, 4});
        Path smallWsCfg = createElfConfigFile(
                "\"limits\": { \"artifact_bytes\": 1024, \"workspace_bytes\": 65536, "
                        + "\"report_bytes\": 65536, \"termination_grace_ms\": 500 }");
        Path workRoot = temp.newFolder("work-ws").toPath();
        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");

        // 1. Live workspace_bytes breach -> exit 5 WORKSPACE_LIMIT_EXCEEDED
        FakeExecutor wsBreach = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    Files.write(Path.of(workDir, "huge.tmp"), new byte[70000]);
                    return new FakeContainerProcess(137, "", "", 40L);
                });
        Path outWs = temp.getRoot().toPath().resolve("out-ws.json");
        Assert.assertEquals(5, buildAnalyze(wsBreach, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, smallWsCfg, outWs, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.WORKSPACE_LIMIT_EXCEEDED,
                StrictJsonCodec.readValue(Files.readString(outWs), AnalysisReport.class)
                        .execution().reasonCode());

        // 2. PID cap / --ulimit fsize breach -> non-zero exit WORKER_CRASHED (exit 5)
        FakeExecutor pidFsizeCrash = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    Files.createFile(Path.of(workDir, ".prescript-started"));
                    return new FakeContainerProcess(153, "", "File size limit exceeded / pthread_create failed");
                });
        Path outPid = temp.getRoot().toPath().resolve("out-pid.json");
        Assert.assertEquals(5, buildAnalyze(pidFsizeCrash, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, smallWsCfg, outPid, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.WORKER_CRASHED,
                StrictJsonCodec.readValue(Files.readString(outPid), AnalysisReport.class)
                        .execution().reasonCode());

        // 3. ELF-on-PE mismatch (worker emits FAILED / PROFILE_MISMATCH) -> exit 3
        FakeExecutor profileMismatch = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.FAILED,
                            ExecutionReasonCode.PROFILE_MISMATCH,
                            OverallAssessment.NOT_ASSESSED,
                            OverallAssessment.NOT_ASSESSED,
                            null,
                            List.of());
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(cand),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });
        Path outMismatch = temp.getRoot().toPath().resolve("out-mismatch.json");
        Assert.assertEquals(3, buildAnalyze(profileMismatch, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, smallWsCfg, outMismatch, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.PROFILE_MISMATCH,
                StrictJsonCodec.readValue(Files.readString(outMismatch), AnalysisReport.class)
                        .execution().reasonCode());
    }

    @Test
    public void testSoleSupervisorPrescriptStartedAndStderrNonZeroExitClassification() throws IOException {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("corrupt.bin", new byte[] {0, 1, 2, 3});
        Path configFile = createElfConfigFile(null);
        Path workRoot = temp.newFolder("work-prescript").toPath();
        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");

        // 1. .prescript-started absent + AutoImporter corrupt-binary stderr -> exit 2 INVALID_INPUT
        FakeExecutor corruptInputExec = new FakeExecutor(
                okPreflightHandler(),
                cmd -> new FakeContainerProcess(
                        1, "", "ERROR AutoImporter: Unable to import corrupt ELF file"));
        Path outCorrupt = temp.getRoot().toPath().resolve("out-corrupt.json");
        Assert.assertEquals(2, buildAnalyze(corruptInputExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outCorrupt, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.INVALID_INPUT,
                StrictJsonCodec.readValue(Files.readString(outCorrupt), AnalysisReport.class)
                        .execution().reasonCode());

        // 2. .prescript-started absent + pre-script JVM crash -> exit 5 WORKER_CRASHED
        FakeExecutor jvmCrashExec = new FakeExecutor(
                okPreflightHandler(),
                cmd -> new FakeContainerProcess(
                        1, "", "Unrecognized VM option 'BadFlag'\nCould not create the Java Virtual Machine."));
        Path outJvmCrash = temp.getRoot().toPath().resolve("out-jvm-crash.json");
        Assert.assertEquals(5, buildAnalyze(jvmCrashExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outJvmCrash, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.WORKER_CRASHED,
                StrictJsonCodec.readValue(Files.readString(outJvmCrash), AnalysisReport.class)
                        .execution().reasonCode());

        // 3. .prescript-started PRESENT + non-zero exit (even with corrupt text) -> exit 5 WORKER_CRASHED
        FakeExecutor postPrescriptExec = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    Files.createFile(Path.of(workDir, ".prescript-started"));
                    return new FakeContainerProcess(1, "", "Unable to import something");
                });
        Path outPostPrescript = temp.getRoot().toPath().resolve("out-post-prescript.json");
        Assert.assertEquals(5, buildAnalyze(postPrescriptExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outPostPrescript, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.WORKER_CRASHED,
                StrictJsonCodec.readValue(Files.readString(outPostPrescript), AnalysisReport.class)
                        .execution().reasonCode());

        // 4. Exit 0 + .prescript-started absent + missing candidate.json + Ghidra 12.2 stdout import failure -> exit 2 INVALID_INPUT
        FakeExecutor ghidra12ZeroExitCorrupt = new FakeExecutor(
                okPreflightHandler(),
                cmd -> new FakeContainerProcess(
                        0,
                        "INFO  No load spec found for import file: target.bin (ProgramLoader)\n"
                                + "ERROR REPORT: Import failed for file: file:///run/input/target.bin (HeadlessAnalyzer)\n",
                        ""));
        Path outZeroCorrupt = temp.getRoot().toPath().resolve("out-zero-corrupt.json");
        Assert.assertEquals(2, buildAnalyze(ghidra12ZeroExitCorrupt, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outZeroCorrupt, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.INVALID_INPUT,
                StrictJsonCodec.readValue(Files.readString(outZeroCorrupt), AnalysisReport.class)
                        .execution().reasonCode());

        // 5. Exit 0 + .prescript-started absent + missing candidate.json + generic stdout (no corrupt-input evidence) -> exit 5 MALFORMED_CANDIDATE
        FakeExecutor zeroExitGenericMissing = new FakeExecutor(
                okPreflightHandler(),
                cmd -> new FakeContainerProcess(0, "INFO Headless startup complete\n", ""));
        Path outZeroMissing = temp.getRoot().toPath().resolve("out-zero-missing.json");
        Assert.assertEquals(5, buildAnalyze(zeroExitGenericMissing, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outZeroMissing, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.MALFORMED_CANDIDATE,
                StrictJsonCodec.readValue(Files.readString(outZeroMissing), AnalysisReport.class)
                        .execution().reasonCode());
    }

    @Test
    public void testUnwritableOutputPublicationFailureEscalatesToExitFive() throws IOException {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("pub.bin", new byte[] {1, 2, 3, 4});
        Path configFile = createElfConfigFile(null);
        Path workRoot = temp.newFolder("work-pub").toPath();
        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");

        FakeExecutor okExec = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.SUCCESS,
                            ExecutionReasonCode.COMPLETED,
                            OverallAssessment.COMPLETE,
                            OverallAssessment.COMPLETE,
                            ComponentAssessment.COMPLETE,
                            List.of());
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(cand),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });

        // 1. Missing parent directory for --output -> exit 5 PUBLICATION_FAILED, report_path == null
        Path badOutput = temp.getRoot().toPath().resolve("nonexistent-dir/report.json");
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        int code = buildAnalyze(okExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, badOutput, workRoot, pinsPath),
                Map.of(),
                new PrintStream(outBuf),
                new PrintStream(new ByteArrayOutputStream()));
        Assert.assertEquals(5, code);
        StdoutInvocationStatus status = StrictJsonCodec.readValue(
                outBuf.toString(StandardCharsets.UTF_8).trim(), StdoutInvocationStatus.class);
        Assert.assertEquals(ExecutionReasonCode.PUBLICATION_FAILED, status.reasonCode());
        Assert.assertNull(status.reportPath());

        // 2. Read-only parent directory (if POSIX permissions supported) or directory as --output
        Path dirAsOutput = temp.newFolder("existing-dir-as-output").toPath();
        outBuf.reset();
        Assert.assertEquals(5, buildAnalyze(okExec, cgroup).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, dirAsOutput, workRoot, pinsPath),
                Map.of(),
                new PrintStream(outBuf),
                new PrintStream(new ByteArrayOutputStream())));

        // 3. Preflight failure (missing input -> normally exit 2) with unwritable --output escalates to exit 5
        Path roDir = temp.newFolder("ro-parent").toPath();
        Files.setPosixFilePermissions(roDir, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE));
        try {
            Path unwritableTarget = roDir.resolve("report.json");
            Path missingInput = temp.getRoot().toPath().resolve("does-not-exist.bin");
            outBuf.reset();
            int escalated = buildAnalyze(okExec, cgroup).execute(
                    new AnalyzeCommand.AnalyzeRequest(missingInput, configFile, unwritableTarget, workRoot, pinsPath),
                    Map.of(),
                    new PrintStream(outBuf),
                    new PrintStream(new ByteArrayOutputStream()));
            Assert.assertEquals(5, escalated);
        } finally {
            Files.setPosixFilePermissions(roDir, EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE));
        }
    }

    @Test
    public void testCgroupPeakSamplingRingBufferStagingAndContainmentFlagRejection() throws IOException {
        // 1. CgroupMetricsReader ancestor walk, PeakSampler running max, and UidGid fallback
        Path cgRoot = temp.newFolder("cg-walk").toPath();
        Path parentCg = cgRoot.resolve("user.slice");
        Path leafCg = parentCg.resolve("leaf");
        Files.createDirectories(leafCg);
        Files.writeString(parentCg.resolve("memory.oom.group"), "0\n", StandardCharsets.UTF_8);
        Files.writeString(leafCg.resolve("memory.peak"), "1024\n", StandardCharsets.UTF_8);
        Files.writeString(leafCg.resolve("memory.events"), "low 0\noom_kill 2\n", StandardCharsets.UTF_8);

        Path missingProc = temp.getRoot().toPath().resolve("missing-proc");
        CgroupMetricsReader reader = new CgroupMetricsReader(cgRoot, missingProc, missingProc, missingProc);
        Assert.assertEquals(Boolean.TRUE, reader.readMemoryOomGroupZero(leafCg));
        Assert.assertTrue(reader.readOomKillOccurred(leafCg));
        Assert.assertNull(reader.resolveContainerCgroupDir("<no value>"));
        Assert.assertNull(reader.resolveContainerCgroupDir(" "));
        Assert.assertEquals(leafCg, reader.resolveContainerCgroupDir(leafCg.toString()));

        try (CgroupMetricsReader.PeakSampler sampler = reader.openPeakSampler(leafCg)) {
            Assert.assertEquals(Long.valueOf(1024L), sampler.sample());
            Files.writeString(leafCg.resolve("memory.peak"), "4096\n", StandardCharsets.UTF_8);
            Assert.assertEquals(Long.valueOf(4096L), sampler.sample());
            Files.writeString(leafCg.resolve("memory.peak"), "2048\n", StandardCharsets.UTF_8);
            Assert.assertEquals(Long.valueOf(4096L), sampler.sample());
            Assert.assertEquals(Long.valueOf(4096L), sampler.maxObserved());
        }

        // UidGidProvider fallback to `id -u` / `id -g`
        FakeExecutor idExec = new FakeExecutor(
                cmd -> new CommandResult(0, "id".equals(cmd.get(0)) ? "1001\n" : "", ""),
                cmd -> new FakeContainerProcess(0, "", ""));
        UidGid ids = PodmanContainerRunner.defaultUidGidProvider(reader, idExec).currentUidGid();
        Assert.assertEquals(1001, ids.uid());
        Assert.assertEquals(1001, ids.gid());

        // 2. BoundedRingBuffer wrap-around (> capacity)
        PodmanContainerRunner.BoundedRingBuffer ring = new PodmanContainerRunner.BoundedRingBuffer(8);
        ring.append("abcdefghij".getBytes(StandardCharsets.UTF_8), 0, 10);
        Assert.assertEquals("cdefghij", ring.toUtf8String());

        // 3. RunStagingManager workRoot resolution precedence & missing HOME failure
        RunStagingManager staging = new RunStagingManager();
        Assert.assertEquals(
                Path.of("/var/tmp/w1").toAbsolutePath().normalize(),
                staging.resolveWorkRoot(null, Map.of("BAI_WORK_ROOT", "/var/tmp/w1")));
        Assert.assertEquals(
                Path.of("/home/u/.cache/bai-runs").toAbsolutePath().normalize(),
                staging.resolveWorkRoot(null, Map.of("HOME", "/home/u")));
        Assert.assertThrows(IllegalStateException.class, () -> staging.resolveWorkRoot(null, Map.of()));

        // 4. Podman containment flag rejection on launch & IOException on startContainer -> exit 3
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("flag.bin", new byte[] {1, 2, 3, 4});
        Path configFile = createElfConfigFile(null);
        Path workRoot = temp.newFolder("work-flag").toPath();
        CgroupMetricsReader okCg = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");

        FakeExecutor flagRejectExec = new FakeExecutor(
                okPreflightHandler(),
                cmd -> new FakeContainerProcess(125, "", "Error: unknown flag: --userns"));
        Path outFlag = temp.getRoot().toPath().resolve("out-flag.json");
        Assert.assertEquals(3, buildAnalyze(flagRejectExec, okCg).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outFlag, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.CONTAINMENT_UNAVAILABLE,
                StrictJsonCodec.readValue(Files.readString(outFlag), AnalysisReport.class).execution().reasonCode());

        FakeExecutor startIoExec = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    throw new IOException("exec failed");
                });
        Path outIo = temp.getRoot().toPath().resolve("out-io.json");
        Assert.assertEquals(3, buildAnalyze(startIoExec, okCg).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outIo, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));

        // 5. Forged/mismatched import_snapshot_id in candidate.json -> exit 5 MALFORMED_CANDIDATE
        FakeExecutor badSnapExec = new FakeExecutor(
                okPreflightHandler(),
                cmd -> {
                    String workDir = extractWorkDirArg(cmd);
                    FunctionId fn = new FunctionId("ram", "0x401000");
                    WorkerCandidate badSnap = new WorkerCandidate(
                            1,
                            GHIDRA_REV,
                            "f".repeat(64),
                            new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.NOT_ASSESSED),
                            new ScopeSection(
                                    new EntryPoint("ram", "0x401000"),
                                    new ResolvedEntry(fn, "0x401000", 0L),
                                    ProfileManifest.PROFILE_ELF64,
                                    new EntryAssumptions(
                                            EntryMode.GENERIC,
                                            EntryRegistersAssumption.TOP,
                                            CallerMemoryAssumption.TOP,
                                            WritableGlobalsAssumption.TOP,
                                            StackPointerAssumption.LOCAL_BASE),
                                    List.of()),
                            new NativeSection(
                                    OverallAssessment.NOT_ASSESSED,
                                    List.of(
                                            new NativeObligation(NativeObligationId.SCOPE,
                                                    ObligationStatus.NOT_EVALUATED, List.of()),
                                            new NativeObligation(NativeObligationId.SEMANTICS,
                                                    ObligationStatus.NOT_EVALUATED, List.of()),
                                            new NativeObligation(NativeObligationId.DOMAIN,
                                                    ObligationStatus.NOT_EVALUATED, List.of()),
                                            new NativeObligation(NativeObligationId.CONVERGENCE,
                                                    ObligationStatus.NOT_EVALUATED, List.of()),
                                            new NativeObligation(NativeObligationId.MODELS,
                                                    ObligationStatus.NOT_EVALUATED, List.of()),
                                            new NativeObligation(NativeObligationId.SOLVER,
                                                    ObligationStatus.NOT_EVALUATED, List.of()),
                                            new NativeObligation(NativeObligationId.PROVENANCE,
                                                    ObligationStatus.NOT_EVALUATED, List.of())),
                                    List.of(),
                                    List.of(),
                                    0,
                                    0,
                                    0),
                            new DependenciesSection(
                                    OverallAssessment.NOT_ASSESSED,
                                    List.of(
                                            new CapabilityStatus(CapabilityId.S01, true, false, "n",
                                                    ComponentAssessment.NOT_EVALUATED, List.of()),
                                            new CapabilityStatus(CapabilityId.S02, true, false, "n",
                                                    ComponentAssessment.NOT_EVALUATED, List.of()),
                                            new CapabilityStatus(CapabilityId.S03, true, false, "n",
                                                    ComponentAssessment.NOT_EVALUATED, List.of()),
                                            new CapabilityStatus(CapabilityId.S04, true, false, "n",
                                                    ComponentAssessment.NOT_EVALUATED, List.of()),
                                            new CapabilityStatus(CapabilityId.S05, true, false, "n",
                                                    ComponentAssessment.NOT_EVALUATED, List.of()),
                                            new CapabilityStatus(CapabilityId.S06, true, false, "n",
                                                    ComponentAssessment.NOT_EVALUATED, List.of()))),
                            List.of(),
                            List.of(),
                            List.of());
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(badSnap),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });
        Path outSnap = temp.getRoot().toPath().resolve("out-snap.json");
        Assert.assertEquals(5, buildAnalyze(badSnapExec, okCg).execute(
                new AnalyzeCommand.AnalyzeRequest(inputBin, configFile, outSnap, workRoot, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())));
        Assert.assertEquals(
                ExecutionReasonCode.MALFORMED_CANDIDATE,
                StrictJsonCodec.readValue(Files.readString(outSnap), AnalysisReport.class).execution().reasonCode());
    }

    @Test
    public void testCliDispatchAndBoundedInvocationStatusTruncation() throws IOException {
        Path pinsPath = createPinsFile();
        Path inputBin = createBinaryFile("cli.bin", new byte[] {1, 2, 3, 4});
        Path configFile = createElfConfigFile(null);
        Path outputFile = temp.getRoot().toPath().resolve("cli-out.json");
        Path workRoot = temp.newFolder("work-cli").toPath();

        CgroupMetricsReader cgroup = createFakeCgroupEnv("memory pids", "0", false, "user.slice/u1000");
        Files.writeString(
                cgroup.resolveContainerCgroupDir("user.slice/u1000").resolve("memory.peak"),
                "4096\n",
                StandardCharsets.UTF_8);
        FakeExecutor exec = new FakeExecutor(
                cmd -> {
                    if (cmd.contains("inspect") && cmd.contains("{{.State.CgroupPath}}")) {
                        return new CommandResult(0, "/user.slice/u1000\n", "");
                    }
                    return okPreflightHandler().handle(cmd);
                },
                cmd -> {
                    if (cmd.contains("/bin/sh")) {
                        return new FakeContainerProcess(0, "1000\n", "");
                    }
                    String workDir = extractWorkDirArg(cmd);
                    String inputDir = extractInputDirArg(cmd);
                    WorkerCandidate cand = buildValidCandidate(
                            inputDir,
                            ExecutionOutcome.SUCCESS,
                            ExecutionReasonCode.COMPLETED,
                            OverallAssessment.COMPLETE,
                            OverallAssessment.COMPLETE,
                            ComponentAssessment.COMPLETE,
                            List.of());
                    Files.writeString(
                            Path.of(workDir, "candidate.json"),
                            StrictJsonCodec.writeCompactJson(cand),
                            StandardCharsets.UTF_8);
                    return new FakeContainerProcess(0, "", "");
                });

        DoctorCommand doctor = new DoctorCommand(exec, cgroup, () -> new UidGid(1000, 1000));
        AnalyzeCommand analyze = buildAnalyze(exec, cgroup);

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        BaiCli cli = new BaiCli(
                new VersionCommand("1.0.0"),
                doctor,
                analyze,
                Map.of("BAI_RUNTIME_PINS", pinsPath.toString()),
                new PrintStream(outBuf),
                new PrintStream(errBuf));

        Assert.assertEquals(0, cli.run(new String[] {"version", "--runtime-pins", pinsPath.toString()}));
        outBuf.reset();
        Assert.assertEquals(0, cli.run(new String[] {"doctor", "--runtime-pins", pinsPath.toString()}));
        outBuf.reset();
        Assert.assertEquals(0, cli.run(new String[] {
                "analyze",
                "--input", inputBin.toString(),
                "--config", configFile.toString(),
                "--output", outputFile.toString(),
                "--work-root", workRoot.toString(),
                "--runtime-pins", pinsPath.toString()
        }));

        // Bounded StdoutInvocationStatus > 4096 bytes drops oversized report_path to stay <= 4 KiB
        ByteArrayOutputStream statusBuf = new ByteArrayOutputStream();
        AnalyzeCommand.writeBoundedInvocationStatus(
                new PrintStream(statusBuf),
                new StdoutInvocationStatus(
                        1,
                        "run-1",
                        "analyze",
                        0,
                        ExecutionOutcome.SUCCESS,
                        ExecutionReasonCode.COMPLETED,
                        OverallAssessment.COMPLETE,
                        "/" + "a".repeat(4500),
                        0));
        String statusJson = statusBuf.toString(StandardCharsets.UTF_8).trim();
        Assert.assertTrue(statusJson.getBytes(StandardCharsets.UTF_8).length <= 4096);
        StdoutInvocationStatus parsed = StrictJsonCodec.readValue(statusJson, StdoutInvocationStatus.class);
        Assert.assertNull(parsed.reportPath());
    }

    private AnalyzeCommand buildAnalyze(CommandExecutor exec, CgroupMetricsReader cgroup) {
        RunStagingManager staging = new RunStagingManager();
        ReportPublisher publisher = new ReportPublisher();
        PodmanContainerRunner runner = new PodmanContainerRunner(
                exec, cgroup, staging, publisher, System::currentTimeMillis, 10L);
        return new AnalyzeCommand(
                exec, cgroup, staging, publisher, runner, () -> new UidGid(1000, 1000),
                () -> "run-" + System.nanoTime(), "1.0.0");
    }

    private static CommandHandler okPreflightHandler() {
        return cmd -> {
            if (cmd.contains("info")) {
                return new CommandResult(0, "true\n", "");
            }
            if (cmd.contains("exists")) {
                return new CommandResult(0, "", "");
            }
            if (cmd.contains("{{.State.OOMKilled}}")) {
                return new CommandResult(0, "false\n", "");
            }
            if (cmd.contains("{{.Id}}")) {
                return new CommandResult(1, "", "no such container");
            }
            return new CommandResult(0, "", "");
        };
    }

    @FunctionalInterface
    private interface CommandHandler {
        CommandResult handle(List<String> cmd) throws IOException;
    }

    @FunctionalInterface
    private interface ContainerLauncher {
        ContainerProcess launch(List<String> cmd) throws IOException;
    }

    private static final class FakeExecutor implements CommandExecutor {
        private final CommandHandler commandHandler;
        private final ContainerLauncher containerLauncher;

        FakeExecutor(
                CommandHandler commandHandler,
                ContainerLauncher containerLauncher) {
            this.commandHandler = commandHandler;
            this.containerLauncher = containerLauncher;
        }

        @Override
        public CommandResult runCommand(List<String> command, long timeoutMs) throws IOException {
            CommandResult res = commandHandler.handle(command);
            return res != null ? res : new CommandResult(0, "", "");
        }

        @Override
        public ContainerProcess startContainer(List<String> command) throws IOException {
            return containerLauncher.launch(command);
        }
    }

    private static final class FakeContainerProcess implements ContainerProcess {
        private final int exitCode;
        private final ByteArrayInputStream stdout;
        private final ByteArrayInputStream stderr;
        private final long aliveMillis;
        private final long createdAt = System.currentTimeMillis();
        private final AtomicBoolean killed = new AtomicBoolean(false);

        FakeContainerProcess(int exitCode, String stdout, String stderr) {
            this(exitCode, stdout, stderr, 0L);
        }

        FakeContainerProcess(int exitCode, String stdout, String stderr, long aliveMillis) {
            this.exitCode = exitCode;
            this.stdout = new ByteArrayInputStream(stdout.getBytes(StandardCharsets.UTF_8));
            this.stderr = new ByteArrayInputStream(stderr.getBytes(StandardCharsets.UTF_8));
            this.aliveMillis = aliveMillis;
        }

        @Override
        public InputStream stdout() {
            return stdout;
        }

        @Override
        public InputStream stderr() {
            return stderr;
        }

        @Override
        public boolean isAlive() {
            return !killed.get() && (System.currentTimeMillis() - createdAt) < aliveMillis;
        }

        @Override
        public boolean waitFor(long timeoutMs) throws InterruptedException {
            if (isAlive()) {
                Thread.sleep(Math.min(timeoutMs, 15L));
            }
            return !isAlive();
        }

        @Override
        public int waitFor() {
            killed.set(true);
            return exitCode;
        }

        @Override
        public void destroyForcibly() {
            killed.set(true);
        }
    }
}
