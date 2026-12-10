package com.bai.supervisor;

import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.DoctorReport;
import com.bai.contract.DoctorReport.ProfileImageStatus;
import com.bai.contract.RuntimePins;
import com.bai.contract.RuntimePins.Pin;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StrictJsonCodec;
import com.bai.supervisor.PodmanContainerRunner.BoundedRingBuffer;
import com.bai.supervisor.PodmanContainerRunner.CommandExecutor;
import com.bai.supervisor.PodmanContainerRunner.CommandResult;
import com.bai.supervisor.PodmanContainerRunner.ContainerProcess;
import com.bai.supervisor.PodmanContainerRunner.DefaultCommandExecutor;
import com.bai.supervisor.PodmanContainerRunner.UidGid;
import com.bai.supervisor.PodmanContainerRunner.UidGidProvider;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Implements {@code bai doctor}, checking rootless Podman, cgroups v2 delegation,
 * {@code memory.oom.group}, SELinux mode, local presence of all pinned OCI images without pulls,
 * {@code --ulimit fsize}, and live {@code memory.peak} readability via a throwaway probe container.
 */
public final class DoctorCommand {

    private static final long PROBE_TIMEOUT_MS = 15000L;
    private static final long PROBE_POLL_MS = 25L;
    private static final long CONTROL_TIMEOUT_MS = 15000L;

    private final CommandExecutor executor;
    private final CgroupMetricsReader cgroupReader;
    private final UidGidProvider uidGidProvider;

    /**
     * Creates a {@code DoctorCommand} wired to the real Linux host.
     */
    public DoctorCommand() {
        this(new DefaultCommandExecutor(), new CgroupMetricsReader());
    }

    /**
     * Creates a {@code DoctorCommand} with injectable command executor and cgroup reader.
     */
    public DoctorCommand(CommandExecutor executor, CgroupMetricsReader cgroupReader) {
        this(executor, cgroupReader, PodmanContainerRunner.defaultUidGidProvider(cgroupReader, executor));
    }

    /**
     * Creates a {@code DoctorCommand} with full dependency injection for failure-injection testing.
     */
    public DoctorCommand(
            CommandExecutor executor,
            CgroupMetricsReader cgroupReader,
            UidGidProvider uidGidProvider) {
        this.executor = Objects.requireNonNull(executor, "executor");
        this.cgroupReader = Objects.requireNonNull(cgroupReader, "cgroupReader");
        this.uidGidProvider = Objects.requireNonNull(uidGidProvider, "uidGidProvider");
    }

    /**
     * Executes all {@code bai doctor} checks, prints {@link DoctorReport} JSON to {@code out},
     * emits diagnostics to {@code err}, and returns {@code 0} if ready or {@code 3} otherwise.
     */
    public int execute(Path explicitRuntimePins, Map<String, String> env, PrintStream out, PrintStream err) {
        Objects.requireNonNull(env, "env");
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(err, "err");

        List<Diagnostic> diagnostics = new ArrayList<>();
        UidGid uidGid = resolveUidGid(diagnostics);
        boolean podmanRootless = checkRootlessPodman(uidGid, diagnostics);

        var delegation = cgroupReader.checkDelegation();
        boolean cgroupV2Memory = delegation.cgroupV2Memory();
        boolean cgroupV2Pids = delegation.cgroupV2Pids();
        boolean memoryOomGroupZero = Boolean.TRUE.equals(delegation.memoryOomGroupZero());
        if (!cgroupV2Memory) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "cgroup v2 memory controller is not delegated"));
        }
        if (!cgroupV2Pids) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "cgroup v2 pids controller is not delegated"));
        }
        if (!memoryOomGroupZero) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.WARNING,
                    "cgroup v2 memory.oom.group is not 0; sacrificial decompiler OOM preservation requires 0"));
        }

        boolean selinuxEnforcing = probeSelinuxEnforcing();

        List<ProfileImageStatus> profileImages = new ArrayList<>();
        Path pinsPath = VersionCommand.resolveRuntimePinsPath(explicitRuntimePins, env);
        String probeImageRef = null;
        boolean allImagesPresent = false;
        try {
            RuntimePins pins = VersionCommand.loadAndValidateRuntimePins(pinsPath);
            List<Pin> sortedPins = pins.pins().stream()
                    .sorted(Comparator.comparing(Pin::profileId))
                    .toList();
            allImagesPresent = !sortedPins.isEmpty();
            for (Pin pin : sortedPins) {
                boolean present = checkLocalImageExists(pin.ociImageRef());
                profileImages.add(new ProfileImageStatus(pin.profileId(), pin.ociImageRef(), present));
                if (present && probeImageRef == null) {
                    probeImageRef = pin.ociImageRef();
                }
                if (!present) {
                    allImagesPresent = false;
                    diagnostics.add(ReportPublisher.supervisorDiagnostic(
                            DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                            DiagnosticSeverity.ERROR,
                            "Pinned OCI image not present locally for profile "
                                    + pin.profileId() + ": " + pin.ociImageRef()));
                }
            }
        } catch (IllegalArgumentException e) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Runtime pins validation failed (" + pinsPath + "): " + e.getMessage()));
        }

        boolean ulimitFsizeOk = false;
        boolean memoryPeakReadable = false;
        if (podmanRootless && uidGid != null && probeImageRef != null) {
            ProbeResult probe = runContainmentProbe(uidGid, probeImageRef, diagnostics);
            ulimitFsizeOk = probe.ulimitFsizeOk();
            memoryPeakReadable = probe.memoryPeakReadable();
        } else if (podmanRootless && probeImageRef == null) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Cannot run containment probe: no pinned OCI image is present locally"));
        }

        boolean hasError = diagnostics.stream().anyMatch(d -> d.severity() == DiagnosticSeverity.ERROR);
        boolean ok = podmanRootless
                && cgroupV2Memory
                && cgroupV2Pids
                && ulimitFsizeOk
                && memoryPeakReadable
                && !profileImages.isEmpty()
                && allImagesPresent
                && !hasError;

        DoctorReport report = new DoctorReport(
                1,
                ok,
                podmanRootless,
                cgroupV2Memory,
                cgroupV2Pids,
                memoryOomGroupZero,
                selinuxEnforcing,
                ulimitFsizeOk,
                memoryPeakReadable,
                profileImages,
                diagnostics);
        out.println(StrictJsonCodec.writePrettyJson(report));
        for (Diagnostic diag : diagnostics) {
            err.println("[" + diag.severity() + "] " + diag.code() + ": " + diag.message());
        }
        return ok ? 0 : 3;
    }

    private UidGid resolveUidGid(List<Diagnostic> diagnostics) {
        try {
            UidGid ids = uidGidProvider.currentUidGid();
            if (ids.uid() <= 0) {
                diagnostics.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Refusing rootless containment under UID " + ids.uid()));
                return null;
            }
            return ids;
        } catch (IOException e) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Unable to determine host UID/GID: " + e.getMessage()));
            return null;
        }
    }

    private boolean checkRootlessPodman(UidGid uidGid, List<Diagnostic> diagnostics) {
        if (uidGid == null) {
            return false;
        }
        try {
            CommandResult res = executor.runCommand(
                    List.of("podman", "info", "--format", "{{.Host.Security.Rootless}}"),
                    CONTROL_TIMEOUT_MS);
            if (res.exitCode() == 0 && "true".equalsIgnoreCase(res.stdout().trim())) {
                return true;
            }
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Rootless podman unavailable (exit=" + res.exitCode()
                            + ", stdout=" + res.stdout().trim() + ")"));
            return false;
        } catch (IOException e) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Podman execution failed: " + e.getMessage()));
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Interrupted checking rootless podman"));
            return false;
        }
    }

    private boolean probeSelinuxEnforcing() {
        if (cgroupReader.isSelinuxEnforcing()) {
            return true;
        }
        try {
            CommandResult res = executor.runCommand(List.of("getenforce"), CONTROL_TIMEOUT_MS);
            return res.exitCode() == 0 && "Enforcing".equalsIgnoreCase(res.stdout().trim());
        } catch (IOException ignored) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private boolean checkLocalImageExists(String ociImageRef) {
        try {
            CommandResult res = executor.runCommand(
                    List.of("podman", "image", "exists", ociImageRef), CONTROL_TIMEOUT_MS);
            return res.exitCode() == 0;
        } catch (IOException ignored) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private ProbeResult runContainmentProbe(UidGid uidGid, String probeImageRef, List<Diagnostic> diagnostics) {
        String probeName = "bai-doctor-" + UUID.randomUUID().toString().substring(0, 8);
        List<String> cmd = List.of(
                "podman",
                "run",
                "--name", probeName,
                "--userns=keep-id",
                "--user", uidGid.uid() + ":" + uidGid.gid(),
                "--network=none",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--memory=64m",
                "--memory-swap=64m",
                "--pids-limit=32",
                "--ulimit", "fsize=1048576",
                "--ulimit", "nofile=1024",
                "--entrypoint", "/bin/sh",
                probeImageRef,
                "-c", "id -u && sleep 1");

        boolean ulimitOk = false;
        boolean peakReadable = false;
        ContainerProcess process = null;
        try {
            process = executor.startContainer(cmd);
            BoundedRingBuffer outRing = new BoundedRingBuffer(4096);
            BoundedRingBuffer errRing = new BoundedRingBuffer(4096);
            Thread outDrainer = drainStream("bai-doctor-out", process.stdout(), outRing);
            Thread errDrainer = drainStream("bai-doctor-err", process.stderr(), errRing);

            long deadline = System.currentTimeMillis() + PROBE_TIMEOUT_MS;
            while (process.isAlive() && System.currentTimeMillis() < deadline) {
                if (!peakReadable) {
                    peakReadable = tryReadContainerMemoryPeak(probeName);
                }
                if (process.waitFor(PROBE_POLL_MS)) {
                    break;
                }
            }
            if (process.isAlive()) {
                process.destroyForcibly();
                diagnostics.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Containment probe timed out"));
                return new ProbeResult(false, peakReadable);
            }
            int exitCode = process.waitFor();
            joinQuietly(outDrainer);
            joinQuietly(errDrainer);

            String stderr = errRing.toUtf8String();
            if (exitCode != 0) {
                String errLower = stderr.toLowerCase(Locale.ROOT);
                boolean fsizeRejected = errLower.contains("ulimit") || errLower.contains("fsize");
                ulimitOk = !fsizeRejected;
                diagnostics.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Containment probe failed (exit=" + exitCode + "): " + stderr.trim()));
                return new ProbeResult(ulimitOk, peakReadable);
            }
            ulimitOk = true;
            String uidOut = outRing.toUtf8String().trim();
            if (!Integer.toString(uidGid.uid()).equals(uidOut)) {
                diagnostics.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Containment probe UID mismatch: expected " + uidGid.uid() + ", got '" + uidOut + "'"));
                return new ProbeResult(true, false);
            }
            if (!peakReadable) {
                peakReadable = tryReadContainerMemoryPeak(probeName);
            }
            if (!peakReadable) {
                diagnostics.add(ReportPublisher.supervisorDiagnostic(
                        DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                        DiagnosticSeverity.ERROR,
                        "Containment probe failed: cgroup v2 memory.peak is not readable"));
            }
            return new ProbeResult(true, peakReadable);
        } catch (IOException e) {
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Containment probe execution failed: " + e.getMessage()));
            return new ProbeResult(false, false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            diagnostics.add(ReportPublisher.supervisorDiagnostic(
                    DiagnosticCode.CONTAINMENT_CHECK_FAILED,
                    DiagnosticSeverity.ERROR,
                    "Interrupted during containment probe"));
            return new ProbeResult(false, false);
        } finally {
            if (process != null) {
                try {
                    executor.runCommand(List.of("podman", "rm", "-f", probeName), CONTROL_TIMEOUT_MS);
                } catch (IOException ignored) {
                    // Best-effort cleanup of throwaway probe container
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    private boolean tryReadContainerMemoryPeak(String probeName) throws InterruptedException {
        try {
            CommandResult inspectRes = executor.runCommand(
                    List.of("podman", "inspect", "--format", "{{.State.CgroupPath}}", probeName),
                    CONTROL_TIMEOUT_MS);
            if (inspectRes.exitCode() == 0) {
                Path cgroupDir = cgroupReader.resolveContainerCgroupDir(inspectRes.stdout());
                return cgroupReader.readMemoryPeak(cgroupDir) != null;
            }
        } catch (IOException ignored) {
            return false;
        }
        return false;
    }

    private static Thread drainStream(String name, InputStream stream, BoundedRingBuffer sink) {
        Thread thread = new Thread(() -> {
            byte[] buf = new byte[1024];
            try (InputStream in = stream) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    sink.append(buf, 0, read);
                }
            } catch (IOException ignored) {
                // Stream closed
            }
        }, name);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static void joinQuietly(Thread thread) {
        if (thread != null) {
            try {
                thread.join(1000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private record ProbeResult(boolean ulimitFsizeOk, boolean memoryPeakReadable) {
    }
}
