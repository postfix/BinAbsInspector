package com.bai.supervisor;

import com.bai.contract.AnalysisConfig;
import com.bai.contract.AnalysisReport;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.Resources;
import com.bai.contract.ContractValidator;
import com.bai.contract.DoctorReport;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.ProfileManifest;
import com.bai.contract.RuntimePins;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StrictJsonCodec;
import com.bai.supervisor.PodmanContainerRunner.BoundedRingBuffer;
import com.bai.supervisor.PodmanContainerRunner.CommandExecutor;
import com.bai.supervisor.PodmanContainerRunner.CommandResult;
import com.bai.supervisor.PodmanContainerRunner.ContainerLaunchSpec;
import com.bai.supervisor.PodmanContainerRunner.ContainerProcess;
import com.bai.supervisor.PodmanContainerRunner.ContainerRunOutcome;
import com.bai.supervisor.PodmanContainerRunner.DefaultCommandExecutor;
import com.bai.supervisor.PodmanContainerRunner.TerminalDecision;
import com.bai.supervisor.PodmanContainerRunner.TerminalDecisionLock;
import com.bai.supervisor.PodmanContainerRunner.UidGid;
import com.bai.supervisor.ReportPublisher.MalformedCandidateException;
import com.bai.supervisor.ReportPublisher.PublicationResult;
import com.bai.supervisor.ReportPublisher.ReportLimitExceededException;
import com.bai.supervisor.ReportPublisher.ReportMetadata;
import com.bai.supervisor.RunStagingManager.InputValidationException;
import com.bai.supervisor.RunStagingManager.StagedRun;
import com.bai.supervisor.RunStagingManager.StagingIoException;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Focused branch-coverage unit tests for all 8 {@code com.bai.supervisor} classes.
 */
public class SupervisorUnitTest {

    private static final String TEST_DIGEST = "sha256:" + "0123456789abcdef".repeat(4);
    private static final String TEST_IMAGE_REF = "localhost/bai-worker@" + TEST_DIGEST;

    @Rule
    public final TemporaryFolder temp = new TemporaryFolder();

    @Test
    public void testCgroupMetricsReaderEdgeCasesAndPeakSampler() throws IOException {
        CgroupMetricsReader defaultReader = new CgroupMetricsReader();
        Assert.assertNotNull(defaultReader);

        Path cgRoot = temp.newFolder("cg").toPath();
        Path missing = temp.getRoot().toPath().resolve("does-not-exist");

        // Missing proc files -> empty / null / false
        CgroupMetricsReader missingReader = new CgroupMetricsReader(cgRoot, missing, missing, missing);
        Assert.assertEquals(Optional.empty(), missingReader.resolveSelfCgroupDir());
        var missingDel = missingReader.checkDelegation();
        Assert.assertFalse(missingDel.cgroupV2Memory());
        Assert.assertFalse(missingDel.cgroupV2Pids());
        Assert.assertNull(missingDel.memoryOomGroupZero());
        Assert.assertFalse(missingReader.isSelinuxEnforcing());
        Assert.assertEquals(Optional.empty(), missingReader.readEffectiveUidGid());

        // Non-v2 /proc/self/cgroup & traversal outside root
        Path procCgroup = temp.newFile("proc-cg").toPath();
        Files.writeString(procCgroup, "1:name=systemd:/user.slice\n", StandardCharsets.UTF_8);
        CgroupMetricsReader r1 = new CgroupMetricsReader(cgRoot, procCgroup, missing, missing);
        Assert.assertEquals(Optional.empty(), r1.resolveSelfCgroupDir());

        Files.writeString(procCgroup, "0::/../../outside\n", StandardCharsets.UTF_8);
        Assert.assertEquals(Optional.empty(), r1.resolveSelfCgroupDir());

        // Root cgroup "0::/" with empty controllers and invalid oom.group
        Files.writeString(procCgroup, "0::/\n", StandardCharsets.UTF_8);
        Files.writeString(cgRoot.resolve("cgroup.controllers"), "   \n", StandardCharsets.UTF_8);
        Files.writeString(cgRoot.resolve("memory.oom.group"), "2\n", StandardCharsets.UTF_8);
        var rootDel = r1.checkDelegation();
        Assert.assertEquals(cgRoot, rootDel.selfCgroupDir());
        Assert.assertFalse(rootDel.cgroupV2Memory());
        Assert.assertFalse(rootDel.cgroupV2Pids());
        Assert.assertNull(rootDel.memoryOomGroupZero());

        // Missing cgroup.controllers
        Files.delete(cgRoot.resolve("cgroup.controllers"));
        var noCtrlDel = r1.checkDelegation();
        Assert.assertFalse(noCtrlDel.cgroupV2Memory());
        Assert.assertFalse(noCtrlDel.cgroupV2Pids());

        // /proc/self/status edge cases
        Path procStatus = temp.newFile("proc-st").toPath();
        CgroupMetricsReader stReader = new CgroupMetricsReader(cgRoot, procCgroup, procStatus, missing);
        Files.writeString(procStatus, "Uid:\t1000\nGid:\t1000\t1000\n", StandardCharsets.UTF_8);
        Assert.assertEquals(Optional.empty(), stReader.readEffectiveUidGid());

        Files.writeString(procStatus, "Uid:\t1000\t-1\nGid:\t1000\t1000\n", StandardCharsets.UTF_8);
        Assert.assertEquals(Optional.empty(), stReader.readEffectiveUidGid());

        Files.writeString(procStatus, "Uid:\tabc\tdef\nGid:\t1000\t1000\n", StandardCharsets.UTF_8);
        Assert.assertEquals(Optional.empty(), stReader.readEffectiveUidGid());

        Files.writeString(procStatus, "Uid:\t1000\t1000\n", StandardCharsets.UTF_8);
        Assert.assertEquals(Optional.empty(), stReader.readEffectiveUidGid());

        // resolveContainerCgroupDir variations
        Assert.assertNull(r1.resolveContainerCgroupDir(null));
        Assert.assertNull(r1.resolveContainerCgroupDir("   "));
        Assert.assertNull(r1.resolveContainerCgroupDir("<no value>"));
        Assert.assertEquals(cgRoot, r1.resolveContainerCgroupDir("/"));
        Assert.assertEquals(cgRoot.resolve("a/b"), r1.resolveContainerCgroupDir("a/b"));
        Assert.assertNull(r1.resolveContainerCgroupDir("../../escape"));

        // readMemoryPeak, readOomKillOccurred, readMemoryOomGroupZero edge cases
        Assert.assertNull(r1.readMemoryPeak(null));
        Assert.assertNull(r1.readMemoryPeak(missing));
        Path leaf = temp.newFolder("cg", "sub").toPath();
        Files.writeString(leaf.resolve("memory.peak"), "", StandardCharsets.UTF_8);
        Assert.assertNull(r1.readMemoryPeak(leaf));
        Files.writeString(leaf.resolve("memory.peak"), "-5\n", StandardCharsets.UTF_8);
        Assert.assertNull(r1.readMemoryPeak(leaf));
        Files.writeString(leaf.resolve("memory.peak"), "notnum\n", StandardCharsets.UTF_8);
        Assert.assertNull(r1.readMemoryPeak(leaf));
        Files.writeString(leaf.resolve("memory.peak"), "0\n", StandardCharsets.UTF_8);
        Assert.assertEquals(Long.valueOf(0L), r1.readMemoryPeak(leaf));

        Assert.assertFalse(r1.readOomKillOccurred(null));
        Assert.assertFalse(r1.readOomKillOccurred(missing));
        Files.writeString(leaf.resolve("memory.events"), "oom_kill 0\n", StandardCharsets.UTF_8);
        Assert.assertFalse(r1.readOomKillOccurred(leaf));
        Files.writeString(leaf.resolve("memory.events"), "low 1\noom_kill bad\n", StandardCharsets.UTF_8);
        Assert.assertFalse(r1.readOomKillOccurred(leaf));
        Files.writeString(leaf.resolve("memory.events"), "low 1\n", StandardCharsets.UTF_8);
        Assert.assertFalse(r1.readOomKillOccurred(leaf));

        Assert.assertNull(r1.readMemoryOomGroupZero(null));
        Assert.assertNull(r1.readMemoryOomGroupZero(missing));

        // PeakSampler null & file-deleted mid-run
        try (CgroupMetricsReader.PeakSampler nullSampler = r1.openPeakSampler(null)) {
            Assert.assertNull(nullSampler.sample());
            Assert.assertNull(nullSampler.maxObserved());
        }
        try (CgroupMetricsReader.PeakSampler missingSampler = r1.openPeakSampler(missing)) {
            Assert.assertNull(missingSampler.sample());
        }
        try (CgroupMetricsReader.PeakSampler liveSampler = r1.openPeakSampler(leaf)) {
            Assert.assertEquals(Long.valueOf(0L), liveSampler.sample());
            Files.writeString(leaf.resolve("memory.peak"), "2048\n", StandardCharsets.UTF_8);
            Assert.assertEquals(Long.valueOf(2048L), liveSampler.sample());
            Files.writeString(leaf.resolve("memory.peak"), "bad\n", StandardCharsets.UTF_8);
            Assert.assertEquals(Long.valueOf(2048L), liveSampler.sample());
        }
    }

    @Test
    public void testRunStagingManagerBranches() throws IOException {
        RunStagingManager staging = new RunStagingManager();
        Path explicit = temp.getRoot().toPath().resolve("explicit-wr");
        Assert.assertEquals(explicit.toAbsolutePath().normalize(), staging.resolveWorkRoot(explicit, Map.of()));
        Assert.assertEquals(
                Path.of("/home/alice/.cache/bai-runs").toAbsolutePath().normalize(),
                staging.resolveWorkRoot(null, Map.of("BAI_WORK_ROOT", "  ", "HOME", "/home/alice")));

        Assert.assertEquals(0L, staging.measureWorkspaceBytes(null));
        Assert.assertEquals(0L, staging.measureWorkspaceBytes(temp.getRoot().toPath().resolve("absent")));
        staging.cleanupRunDir(null);
        staging.cleanupRunDir(temp.getRoot().toPath().resolve("absent"));

        Path workDir = temp.newFolder("ws-measure").toPath();
        Path sub = workDir.resolve("nested");
        Files.createDirectories(sub);
        Files.write(sub.resolve("a.bin"), new byte[128]);
        Assert.assertEquals(128L, staging.measureWorkspaceBytes(workDir));
        staging.cleanupRunDir(workDir);
        Assert.assertFalse(Files.exists(workDir));

        // stageRun errors: missing input, directory input, workRoot is a file -> StagingIoException
        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig cfg = ContractValidator.validateAndMaterializeConfig(
                StrictJsonCodec.readValue("""
                        {
                          "schema_version": 1,
                          "profile_id": "linux-x86_64-elf-sysv-v1",
                          "entry": { "space": "ram", "offset": "0x401000" },
                          "checker_ids": []
                        }
                        """, AnalysisConfig.class),
                elf);
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);

        Assert.assertThrows(InputValidationException.class, () -> staging.stageRun(
                "r1", temp.getRoot().toPath().resolve("missing.bin"), explicit,
                ProfileManifest.PROFILE_ELF64, manifestSha, cfg));
        Path dirInput = temp.newFolder("dir-input").toPath();
        Assert.assertThrows(InputValidationException.class, () -> staging.stageRun(
                "r2", dirInput, explicit,
                ProfileManifest.PROFILE_ELF64, manifestSha, cfg));

        Path validInput = temp.newFile("valid-stage.bin").toPath();
        Files.write(validInput, new byte[] {1, 2, 3, 4});
        Path fileAsWorkRoot = temp.newFile("not-a-dir").toPath();
        Assert.assertThrows(StagingIoException.class, () -> staging.stageRun(
                "r3", validInput, fileAsWorkRoot,
                ProfileManifest.PROFILE_ELF64, manifestSha, cfg));
    }

    @Test
    public void testVersionCommandAndReportPublisherBranches() throws IOException {
        Assert.assertNotNull(new VersionCommand());
        Assert.assertEquals(
                Path.of("conf", "runtime-pins.json").toAbsolutePath().normalize(),
                VersionCommand.resolveRuntimePinsPath(null, Map.of("BAI_RUNTIME_PINS", " ", "BAI_HOME", " ")));

        Assert.assertThrows(IllegalArgumentException.class, () -> VersionCommand.main(new String[] {}));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> VersionCommand.main(new String[] {"--bad", "a", "b"}));

        Path pinsFile = temp.newFile("pins-extra.json").toPath();
        VersionCommand.main(new String[] {"--generate-runtime-pins", TEST_IMAGE_REF, pinsFile.toString()});
        RuntimePins loaded = VersionCommand.loadAndValidateRuntimePins(pinsFile);
        Assert.assertEquals(3, loaded.pins().size());

        // Invalid manifest_sha256 format -> rejected
        String badShaJson = StrictJsonCodec.writeCompactJson(new RuntimePins(1, List.of(
                new RuntimePins.Pin(ProfileManifest.PROFILE_ELF64, "not-sha", TEST_IMAGE_REF))));
        Files.writeString(pinsFile, badShaJson, StandardCharsets.UTF_8);
        Assert.assertThrows(IllegalArgumentException.class, () -> VersionCommand.loadAndValidateRuntimePins(pinsFile));

        // ReportPublisher branches
        ReportPublisher pub = new ReportPublisher();
        Path dirCand = temp.newFolder("dir-cand").toPath();
        Assert.assertThrows(MalformedCandidateException.class,
                () -> pub.readAndValidateCandidate(dirCand, 65536L));

        Path realCand = temp.newFile("real-cand.json").toPath();
        Files.writeString(realCand, "{bad-json", StandardCharsets.UTF_8);
        Assert.assertThrows(MalformedCandidateException.class,
                () -> pub.readAndValidateCandidate(realCand, 65536L));

        Path bigCand = temp.newFile("big-cand.json").toPath();
        Files.write(bigCand, new byte[100]);
        Assert.assertThrows(ReportLimitExceededException.class,
                () -> pub.readAndValidateCandidate(bigCand, 50L));

        Path symCand = temp.getRoot().toPath().resolve("sym-cand.json");
        Files.createSymbolicLink(symCand, realCand);
        Assert.assertThrows(MalformedCandidateException.class,
                () -> pub.readAndValidateCandidate(symCand, 65536L));

        // Symlink target for --output rejected + maxReportBytes <= 0 uses default fallback cap
        Path symOut = temp.getRoot().toPath().resolve("sym-out.json");
        Files.createSymbolicLink(symOut, realCand);
        Diagnostic d1 = ReportPublisher.supervisorDiagnostic(
                DiagnosticCode.CONTAINMENT_CHECK_FAILED, DiagnosticSeverity.ERROR, "dup");
        PublicationResult pubRes = pub.publishReport(
                symOut,
                0L,
                new ReportMetadata("run-pub", null, "1.0.0", null, null, null, null, new Resources(1L, null, 0L)),
                null,
                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.CONTAINMENT_UNAVAILABLE),
                List.of(d1, d1));
        Assert.assertFalse(pubRes.published());
        Assert.assertEquals(5, pubRes.exitCode());
        Assert.assertEquals(ExecutionReasonCode.PUBLICATION_FAILED, pubRes.reasonCode());
    }

    @Test
    public void testPodmanContainerRunnerBranchesAndDefaultExecutor() throws Exception {
        CgroupMetricsReader cgroup = new CgroupMetricsReader();
        RunStagingManager staging = new RunStagingManager();
        ReportPublisher publisher = new ReportPublisher();
        Assert.assertNotNull(new PodmanContainerRunner(cgroup, staging, publisher));
        Assert.assertThrows(IllegalArgumentException.class, () -> new PodmanContainerRunner(
                new DefaultCommandExecutor(), cgroup, staging, publisher, System::currentTimeMillis, 0L));

        // DefaultCommandExecutor real execution + timeout branch
        DefaultCommandExecutor realExec = new DefaultCommandExecutor();
        CommandResult echoRes = realExec.runCommand(List.of("/bin/sh", "-c", "echo ok"), 5000L);
        Assert.assertEquals(0, echoRes.exitCode());
        Assert.assertEquals("ok", echoRes.stdout().trim());

        CommandResult timeoutRes = realExec.runCommand(List.of("/bin/sh", "-c", "sleep 2"), 30L);
        Assert.assertEquals(124, timeoutRes.exitCode());

        ContainerProcess realProc = realExec.startContainer(List.of("/bin/sh", "-c", "echo live"));
        Assert.assertEquals(0, realProc.waitFor());
        realProc.destroyForcibly();

        // deriveEnableDecompiler edge cases
        Assert.assertFalse(PodmanContainerRunner.deriveEnableDecompiler(null));
        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig nativeSliceCfg = ContractValidator.validateAndMaterializeConfig(
                StrictJsonCodec.readValue("""
                        {
                          "schema_version": 1,
                          "profile_id": "linux-x86_64-elf-sysv-v1",
                          "entry": { "space": "ram", "offset": "0x401000" },
                          "checker_ids": [],
                          "analysis": { "enable_z3": false },
                          "slice_requests": [
                            {
                              "request_id": "n1",
                              "seed": {
                                "kind": "NATIVE_OP_SEED",
                                "space": "ram",
                                "instr_offset_hex": "0x401010",
                                "op_ordinal": 0
                              },
                              "direction": "BACKWARD",
                              "relations": "DATA",
                              "scope": {
                                "kind": "FUNCTION",
                                "function_id": { "kind": "FUNCTION", "space": "ram", "entry_offset_hex": "0x401000" }
                              }
                            }
                          ]
                        }
                        """, AnalysisConfig.class),
                elf);
        Assert.assertFalse(PodmanContainerRunner.deriveEnableDecompiler(nativeSliceCfg));

        // buildPodmanRunCommand validation
        Path bin = temp.newFile("b.bin").toPath();
        Files.write(bin, new byte[] {1, 2, 3, 4});
        Path wr = temp.newFolder("wr-runner").toPath();
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);
        StagedRun staged = staging.stageRun(
                "r-cmd", bin, wr, ProfileManifest.PROFILE_ELF64, manifestSha, nativeSliceCfg);

        Assert.assertThrows(IllegalStateException.class, () -> PodmanContainerRunner.buildPodmanRunCommand(
                new ContainerLaunchSpec("r-cmd", TEST_IMAGE_REF, manifestSha, nativeSliceCfg, staged, false, 0, 1000)));
        Assert.assertThrows(IllegalStateException.class, () -> PodmanContainerRunner.buildPodmanRunCommand(
                new ContainerLaunchSpec("r-cmd", TEST_IMAGE_REF, manifestSha, nativeSliceCfg, staged, false, 1000, -1)));

        // UID 0 in runContainer -> CONTAINMENT_UNAVAILABLE + cleans up staging
        PodmanContainerRunner runner = new PodmanContainerRunner(
                realExec, cgroup, staging, publisher, System::currentTimeMillis, 10L);
        ContainerRunOutcome uidZeroOut = runner.runContainer(
                new ContainerLaunchSpec("r-cmd", TEST_IMAGE_REF, manifestSha, nativeSliceCfg, staged, false, 0, 1000),
                new TerminalDecisionLock());
        Assert.assertEquals(ExecutionReasonCode.CONTAINMENT_UNAVAILABLE, uidZeroOut.authoritativeExecution().reasonCode());
        Assert.assertFalse(Files.exists(staged.runDir()));

        // isAutoImporterCorruptInput positive & negative coverage
        Assert.assertFalse(PodmanContainerRunner.isAutoImporterCorruptInput(null));
        Assert.assertFalse(PodmanContainerRunner.isAutoImporterCorruptInput("   "));
        Assert.assertFalse(PodmanContainerRunner.isAutoImporterCorruptInput(
                "Error: Could not find or load main class ghidra.GhidraRun"));
        Assert.assertFalse(PodmanContainerRunner.isAutoImporterCorruptInput(
                "java.lang.OutOfMemoryError: Java heap space"));
        Assert.assertFalse(PodmanContainerRunner.isAutoImporterCorruptInput(
                "Script compilation failed for BinAbsInspectorWorker.java"));
        Assert.assertFalse(PodmanContainerRunner.isAutoImporterCorruptInput(
                "java.lang.NoClassDefFoundError: com/bai/X"));
        Assert.assertFalse(PodmanContainerRunner.isAutoImporterCorruptInput(
                "java.lang.ClassNotFoundException: com.bai.X"));
        Assert.assertTrue(PodmanContainerRunner.isAutoImporterCorruptInput("No suitable loader found"));
        Assert.assertTrue(PodmanContainerRunner.isAutoImporterCorruptInput("FileNotLoadedException"));
        Assert.assertTrue(PodmanContainerRunner.isAutoImporterCorruptInput("Invalid PE header"));

        // BoundedRingBuffer empty & readStreamBounded
        BoundedRingBuffer emptyRing = new BoundedRingBuffer(16);
        Assert.assertEquals("", emptyRing.toUtf8String());
        Assert.assertEquals("abc", PodmanContainerRunner.readStreamBounded(
                new ByteArrayInputStream("abcdef".getBytes(StandardCharsets.UTF_8)), 3));

        // UidGidProvider error paths when /proc/self/status absent
        Path missing = temp.getRoot().toPath().resolve("absent");
        CgroupMetricsReader noProc = new CgroupMetricsReader(temp.getRoot().toPath(), missing, missing, missing);
        CommandExecutor badIdExec = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> command, long timeoutMs) {
                return new CommandResult(1, "", "err");
            }

            @Override
            public ContainerProcess startContainer(List<String> command) {
                throw new UnsupportedOperationException();
            }
        };
        Assert.assertThrows(IOException.class,
                () -> PodmanContainerRunner.defaultUidGidProvider(noProc, badIdExec).currentUidGid());

        CommandExecutor nanIdExec = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> command, long timeoutMs) {
                return new CommandResult(0, "not-int", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> command) {
                throw new UnsupportedOperationException();
            }
        };
        Assert.assertThrows(IOException.class,
                () -> PodmanContainerRunner.defaultUidGidProvider(noProc, nanIdExec).currentUidGid());
    }

    @Test
    public void testRunnerMonitoringLoopsCleanupWarningsAndMalformedCandidateOom() throws IOException {
        Path cgRoot = temp.newFolder("cg-mon").toPath();
        Path cgDir = cgRoot.resolve("user.slice/bai-mon");
        Files.createDirectories(cgDir);
        Files.writeString(cgDir.resolve("memory.peak"), "4096\n", StandardCharsets.UTF_8);
        Files.writeString(cgDir.resolve("memory.events"), "oom_kill 1\n", StandardCharsets.UTF_8);
        Path missing = temp.getRoot().toPath().resolve("absent-mon");
        CgroupMetricsReader cgroup = new CgroupMetricsReader(cgRoot, missing, missing, missing);
        RunStagingManager staging = new RunStagingManager();
        ReportPublisher publisher = new ReportPublisher();

        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig cfg = ContractValidator.validateAndMaterializeConfig(
                StrictJsonCodec.readValue("""
                        {
                          "schema_version": 1,
                          "profile_id": "linux-x86_64-elf-sysv-v1",
                          "entry": { "space": "ram", "offset": "0x401000" },
                          "checker_ids": [],
                          "limits": {
                            "artifact_bytes": 1024,
                            "report_bytes": 65536,
                            "workspace_bytes": 262144
                          }
                        }
                        """, AnalysisConfig.class),
                elf);
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);

        Path bin = temp.newFile("mon.bin").toPath();
        Files.write(bin, new byte[] {1, 2, 3, 4});
        Path wr = temp.newFolder("wr-mon").toPath();

        // 1. Multi-poll cgroup discovery, live memory.peak + oom_kill, oversized candidate + OOM -> MEMORY_LIMIT_EXCEEDED,
        // and container still present after rm -f warning!
        AtomicInteger inspectCgroupCalls = new AtomicInteger(0);
        CommandExecutor monExec = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> cmd, long timeoutMs) throws IOException {
                if (cmd.contains("{{.State.CgroupPath}}")) {
                    int n = inspectCgroupCalls.incrementAndGet();
                    return n == 1
                            ? new CommandResult(1, "", "starting")
                            : new CommandResult(0, "/user.slice/bai-mon\n", "");
                }
                if (cmd.contains("{{.State.OOMKilled}}")) {
                    throw new IOException("inspect oom failed");
                }
                if (cmd.contains("rm")) {
                    throw new IOException("rm failed");
                }
                return new CommandResult(0, "", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> cmd) throws IOException {
                String workDir = null;
                for (int i = 0; i < cmd.size() - 1; i++) {
                    if ("-v".equals(cmd.get(i)) && cmd.get(i + 1).contains(":/run/work:")) {
                        workDir = cmd.get(i + 1).substring(0, cmd.get(i + 1).indexOf(":/run/work:"));
                    }
                }
                Files.write(Path.of(workDir, "candidate.json"), new byte[70000]);
                return new TimedAliveProcess(0, "", "x".repeat(400), 50L);
            }
        };

        StagedRun staged1 = staging.stageRun("mon", bin, wr, ProfileManifest.PROFILE_ELF64, manifestSha, cfg);
        PodmanContainerRunner runner1 = new PodmanContainerRunner(
                monExec, cgroup, staging, publisher, System::currentTimeMillis, 10L);
        ContainerRunOutcome out1 = runner1.runContainer(
                new ContainerLaunchSpec("mon", TEST_IMAGE_REF, manifestSha, cfg, staged1, false, 1000, 1000),
                new TerminalDecisionLock());
        Assert.assertEquals(ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED, out1.authoritativeExecution().reasonCode());
        Assert.assertEquals(Long.valueOf(4096L), out1.resources().peakMemoryBytes());
        Assert.assertFalse(Files.exists(staged1.runDir()));

        // 2. Oversized candidate WITHOUT OOM -> REPORT_LIMIT_EXCEEDED; and container still present on inspect after rm
        CommandExecutor oversizedNoOomExec = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> cmd, long timeoutMs) {
                if (cmd.contains("{{.Id}}")) {
                    return new CommandResult(0, "still-there\n", "");
                }
                return new CommandResult(0, "false\n", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> cmd) throws IOException {
                String workDir = null;
                for (int i = 0; i < cmd.size() - 1; i++) {
                    if ("-v".equals(cmd.get(i)) && cmd.get(i + 1).contains(":/run/work:")) {
                        workDir = cmd.get(i + 1).substring(0, cmd.get(i + 1).indexOf(":/run/work:"));
                    }
                }
                Files.write(Path.of(workDir, "candidate.json"), new byte[70000]);
                return new TimedAliveProcess(0, "", "", 0L);
            }
        };
        StagedRun staged2 = staging.stageRun("mon2", bin, wr, ProfileManifest.PROFILE_ELF64, manifestSha, cfg);
        PodmanContainerRunner runner2 = new PodmanContainerRunner(
                oversizedNoOomExec, cgroup, staging, publisher, System::currentTimeMillis, 10L);
        ContainerRunOutcome out2 = runner2.runContainer(
                new ContainerLaunchSpec("mon2", TEST_IMAGE_REF, manifestSha, cfg, staged2, false, 1000, 1000),
                new TerminalDecisionLock());
        Assert.assertEquals(ExecutionReasonCode.REPORT_LIMIT_EXCEEDED, out2.authoritativeExecution().reasonCode());
        Assert.assertTrue(out2.diagnostics().stream()
                .anyMatch(d -> d.severity() == DiagnosticSeverity.WARNING && d.message().contains("still present")));

        // 3. Malformed candidate WITH OOM -> MEMORY_LIMIT_EXCEEDED; and non-zero exit with blank stderr + long stdout
        CommandExecutor malformedOomExec = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> cmd, long timeoutMs) {
                if (cmd.contains("{{.State.OOMKilled}}")) {
                    return new CommandResult(0, "true\n", "");
                }
                if (cmd.contains("{{.Id}}")) {
                    return new CommandResult(1, "", "");
                }
                return new CommandResult(0, "", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> cmd) throws IOException {
                String workDir = null;
                for (int i = 0; i < cmd.size() - 1; i++) {
                    if ("-v".equals(cmd.get(i)) && cmd.get(i + 1).contains(":/run/work:")) {
                        workDir = cmd.get(i + 1).substring(0, cmd.get(i + 1).indexOf(":/run/work:"));
                    }
                }
                Files.writeString(Path.of(workDir, "candidate.json"), "{bad", StandardCharsets.UTF_8);
                return new TimedAliveProcess(0, "", "", 0L);
            }
        };
        StagedRun staged3 = staging.stageRun("mon3", bin, wr, ProfileManifest.PROFILE_ELF64, manifestSha, cfg);
        ContainerRunOutcome out3 = new PodmanContainerRunner(
                malformedOomExec, cgroup, staging, publisher, System::currentTimeMillis, 10L)
                .runContainer(
                        new ContainerLaunchSpec("mon3", TEST_IMAGE_REF, manifestSha, cfg, staged3, false, 1000, 1000),
                        new TerminalDecisionLock());
        Assert.assertEquals(ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED, out3.authoritativeExecution().reasonCode());

        // Non-zero exit with blank stderr and >300 char stdout
        CommandExecutor longStdoutCrash = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> cmd, long timeoutMs) {
                return cmd.contains("{{.Id}}") ? new CommandResult(1, "", "") : new CommandResult(0, "false\n", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> cmd) {
                return new TimedAliveProcess(2, "S".repeat(350), "", 0L);
            }
        };
        StagedRun staged4 = staging.stageRun("mon4", bin, wr, ProfileManifest.PROFILE_ELF64, manifestSha, cfg);
        ContainerRunOutcome out4 = new PodmanContainerRunner(
                longStdoutCrash, cgroup, staging, publisher, System::currentTimeMillis, 10L)
                .runContainer(
                        new ContainerLaunchSpec("mon4", TEST_IMAGE_REF, manifestSha, cfg, staged4, false, 1000, 1000),
                        new TerminalDecisionLock());
        Assert.assertEquals(ExecutionReasonCode.WORKER_CRASHED, out4.authoritativeExecution().reasonCode());
    }

    @Test
    public void testDoctorAnalyzeAndCliRemainingBranches() throws IOException {
        Path pinsPath = temp.getRoot().toPath().resolve("conf/pins-u.json");
        VersionCommand.generateRuntimePins(TEST_IMAGE_REF, pinsPath);

        Path cgRoot = temp.newFolder("cg-u").toPath();
        Path selfCg = cgRoot.resolve("user.slice/u1000");
        Files.createDirectories(selfCg);
        Files.writeString(selfCg.resolve("cgroup.controllers"), "memory pids\n", StandardCharsets.UTF_8);
        Files.writeString(selfCg.resolve("memory.oom.group"), "0\n", StandardCharsets.UTF_8);
        Path procCg = temp.newFile("proc-cg-u").toPath();
        Files.writeString(procCg, "0::/user.slice/u1000\n", StandardCharsets.UTF_8);
        Path missing = temp.getRoot().toPath().resolve("missing-u");
        CgroupMetricsReader cg = new CgroupMetricsReader(cgRoot, procCg, missing, missing);

        // Doctor: uidGidProvider throws IOException, podman rootful, probe IOException, getenforce Enforcing
        CommandExecutor errExec = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> cmd, long timeoutMs) throws IOException {
                if (cmd.contains("info")) {
                    return new CommandResult(0, "false\n", "");
                }
                if (cmd.contains("getenforce")) {
                    return new CommandResult(0, "Enforcing\n", "");
                }
                if (cmd.contains("exists")) {
                    throw new IOException("exists fail");
                }
                return new CommandResult(0, "", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> cmd) throws IOException {
                throw new IOException("probe start fail");
            }
        };
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        DoctorCommand doc1 = new DoctorCommand(errExec, cg, () -> {
            throw new IOException("no uid");
        });
        Assert.assertEquals(3, doc1.execute(pinsPath, Map.of(), new PrintStream(outBuf),
                new PrintStream(new ByteArrayOutputStream())));
        DoctorReport r1 = StrictJsonCodec.readValue(outBuf.toString(StandardCharsets.UTF_8), DoctorReport.class);
        Assert.assertTrue(r1.selinuxEnforcing());
        Assert.assertFalse(r1.podmanRootless());

        // Doctor: probe startContainer throws IOException after preflight passes
        CommandExecutor probeStartFail = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> cmd, long timeoutMs) {
                if (cmd.contains("info")) {
                    return new CommandResult(0, "true\n", "");
                }
                if (cmd.contains("exists")) {
                    return new CommandResult(0, "", "");
                }
                return new CommandResult(1, "", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> cmd) throws IOException {
                throw new IOException("cannot launch probe");
            }
        };
        Assert.assertEquals(3, new DoctorCommand(probeStartFail, cg, () -> new UidGid(1000, 1000))
                .execute(pinsPath, Map.of(), new PrintStream(new ByteArrayOutputStream()),
                        new PrintStream(new ByteArrayOutputStream())));

        // Doctor: probe exits non-zero without ulimit error -> ulimitFsizeOk == true, ok == false
        CommandExecutor probeNonZero = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> cmd, long timeoutMs) {
                if (cmd.contains("info")) {
                    return new CommandResult(0, "true\n", "");
                }
                if (cmd.contains("exists")) {
                    return new CommandResult(0, "", "");
                }
                return new CommandResult(0, "", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> cmd) {
                return new TimedAliveProcess(1, "", "generic error", 0L);
            }
        };
        outBuf.reset();
        Assert.assertEquals(3, new DoctorCommand(probeNonZero, cg, () -> new UidGid(1000, 1000))
                .execute(pinsPath, Map.of(), new PrintStream(outBuf), new PrintStream(new ByteArrayOutputStream())));
        DoctorReport rNonZero = StrictJsonCodec.readValue(outBuf.toString(StandardCharsets.UTF_8), DoctorReport.class);
        Assert.assertTrue(rNonZero.ulimitFsizeOk());
        Assert.assertFalse(rNonZero.ok());

        // AnalyzeCommand branches: missing/symlink config, UID 0, missing cgroup, missing image, missing HOME
        Path validBin = temp.newFile("a.bin").toPath();
        Files.write(validBin, new byte[] {1, 2, 3, 4});
        Path validCfg = temp.newFile("a-cfg.json").toPath();
        Files.writeString(validCfg, """
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x401000" },
                  "checker_ids": []
                }
                """, StandardCharsets.UTF_8);
        Path outA = temp.getRoot().toPath().resolve("a-out.json");
        RunStagingManager staging = new RunStagingManager();
        ReportPublisher pub = new ReportPublisher();

        AnalyzeCommand aMissingCfg = new AnalyzeCommand(
                probeNonZero, cg, staging, pub,
                new PodmanContainerRunner(probeNonZero, cg, staging, pub, System::currentTimeMillis, 10L),
                () -> new UidGid(1000, 1000), () -> "r-a1", "1.0.0");
        Assert.assertEquals(2, aMissingCfg.execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, missing, outA, null, pinsPath),
                Map.of("HOME", temp.getRoot().getAbsolutePath()),
                new PrintStream(new ByteArrayOutputStream()), new PrintStream(new ByteArrayOutputStream())));

        // UID 0 in AnalyzeCommand -> CONTAINMENT_UNAVAILABLE exit 3
        AnalyzeCommand aRootUid = new AnalyzeCommand(
                probeNonZero, cg, staging, pub,
                new PodmanContainerRunner(probeNonZero, cg, staging, pub, System::currentTimeMillis, 10L),
                () -> new UidGid(0, 0), () -> "r-a2", "1.0.0");
        Assert.assertEquals(3, aRootUid.execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, validCfg, outA, null, pinsPath),
                Map.of("HOME", temp.getRoot().getAbsolutePath()),
                new PrintStream(new ByteArrayOutputStream()), new PrintStream(new ByteArrayOutputStream())));

        // Missing HOME and no --work-root -> INTERNAL_ERROR exit 5
        Assert.assertEquals(5, aMissingCfg.execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, validCfg, outA, null, pinsPath),
                Map.of(),
                new PrintStream(new ByteArrayOutputStream()), new PrintStream(new ByteArrayOutputStream())));

        // Missing cgroup in AnalyzeCommand -> CONTAINMENT_UNAVAILABLE exit 3
        CgroupMetricsReader noCg = new CgroupMetricsReader(cgRoot, missing, missing, missing);
        AnalyzeCommand aNoCg = new AnalyzeCommand(
                probeNonZero, noCg, staging, pub,
                new PodmanContainerRunner(probeNonZero, noCg, staging, pub, System::currentTimeMillis, 10L),
                () -> new UidGid(1000, 1000), () -> "r-a3", "1.0.0");
        Assert.assertEquals(3, aNoCg.execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, validCfg, outA, null, pinsPath),
                Map.of("HOME", temp.getRoot().getAbsolutePath()),
                new PrintStream(new ByteArrayOutputStream()), new PrintStream(new ByteArrayOutputStream())));

        // Missing image in AnalyzeCommand -> CONTAINMENT_UNAVAILABLE exit 3
        CommandExecutor missingImgExec = new CommandExecutor() {
            @Override
            public CommandResult runCommand(List<String> cmd, long timeoutMs) {
                return cmd.contains("info") ? new CommandResult(0, "true\n", "") : new CommandResult(1, "", "");
            }

            @Override
            public ContainerProcess startContainer(List<String> cmd) {
                throw new UnsupportedOperationException();
            }
        };
        AnalyzeCommand aNoImg = new AnalyzeCommand(
                missingImgExec, cg, staging, pub,
                new PodmanContainerRunner(missingImgExec, cg, staging, pub, System::currentTimeMillis, 10L),
                () -> new UidGid(1000, 1000), () -> "r-a4", "1.0.0");
        Assert.assertEquals(3, aNoImg.execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, validCfg, outA, null, pinsPath),
                Map.of("HOME", temp.getRoot().getAbsolutePath()),
                new PrintStream(new ByteArrayOutputStream()), new PrintStream(new ByteArrayOutputStream())));

        // Missing runtime pins in AnalyzeCommand -> CONTAINMENT_UNAVAILABLE exit 3
        Assert.assertEquals(3, aMissingCfg.execute(
                new AnalyzeCommand.AnalyzeRequest(validBin, validCfg, outA, null, missing),
                Map.of("HOME", temp.getRoot().getAbsolutePath()),
                new PrintStream(new ByteArrayOutputStream()), new PrintStream(new ByteArrayOutputStream())));

        // BaiCli -h short help branches
        BaiCli cli = new BaiCli();
        Assert.assertNotNull(cli);
        ByteArrayOutputStream cliOut = new ByteArrayOutputStream();
        BaiCli testCli = new BaiCli(
                new VersionCommand(),
                doc1,
                aMissingCfg,
                Map.of(),
                new PrintStream(cliOut),
                new PrintStream(new ByteArrayOutputStream()));
        Assert.assertEquals(0, testCli.run(new String[] {"-h"}));
        Assert.assertEquals(0, testCli.run(new String[] {"version", "-h"}));
        Assert.assertEquals(0, testCli.run(new String[] {"doctor", "-h"}));
        Assert.assertEquals(0, testCli.run(new String[] {"analyze", "-h"}));
    }

    private static final class TimedAliveProcess implements ContainerProcess {
        private final int exitCode;
        private final ByteArrayInputStream stdout;
        private final ByteArrayInputStream stderr;
        private final long aliveMillis;
        private final long createdAt = System.currentTimeMillis();
        private final AtomicBoolean killed = new AtomicBoolean(false);

        TimedAliveProcess(int exitCode, String stdout, String stderr, long aliveMillis) {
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
