package com.bai.supervisor;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Reads host cgroup v2 delegation state, container {@code memory.peak},
 * {@code memory.events} ({@code oom_kill}), {@code memory.oom.group}, and SELinux mode.
 */
public final class CgroupMetricsReader {

    public static final Path DEFAULT_CGROUP_ROOT = Path.of("/sys/fs/cgroup");
    public static final Path DEFAULT_PROC_SELF_CGROUP = Path.of("/proc/self/cgroup");
    public static final Path DEFAULT_PROC_SELF_STATUS = Path.of("/proc/self/status");
    public static final Path DEFAULT_SELINUX_ENFORCE = Path.of("/sys/fs/selinux/enforce");

    private final Path sysFsCgroupRoot;
    private final Path procSelfCgroup;
    private final Path procSelfStatus;
    private final Path selinuxEnforcePath;

    /**
     * Creates a reader backed by the standard Linux {@code /sys/fs/cgroup} and {@code /proc/self} paths.
     */
    public CgroupMetricsReader() {
        this(DEFAULT_CGROUP_ROOT, DEFAULT_PROC_SELF_CGROUP, DEFAULT_PROC_SELF_STATUS, DEFAULT_SELINUX_ENFORCE);
    }

    /**
     * Creates a reader with injectable filesystem paths for failure-injection testing.
     */
    public CgroupMetricsReader(
            Path sysFsCgroupRoot,
            Path procSelfCgroup,
            Path procSelfStatus,
            Path selinuxEnforcePath) {
        this.sysFsCgroupRoot = Objects.requireNonNull(sysFsCgroupRoot, "sysFsCgroupRoot").normalize();
        this.procSelfCgroup = Objects.requireNonNull(procSelfCgroup, "procSelfCgroup");
        this.procSelfStatus = Objects.requireNonNull(procSelfStatus, "procSelfStatus");
        this.selinuxEnforcePath = Objects.requireNonNull(selinuxEnforcePath, "selinuxEnforcePath");
    }

    /**
     * Summary of cgroup v2 memory/pids controller delegation and {@code memory.oom.group} on the current host.
     */
    public record CgroupDelegationStatus(
            boolean cgroupV2Memory,
            boolean cgroupV2Pids,
            Boolean memoryOomGroupZero,
            Path selfCgroupDir) {
    }

    /**
     * Resolves the current process's unified cgroup v2 directory under {@code sysFsCgroupRoot}.
     */
    public Optional<Path> resolveSelfCgroupDir() {
        if (!Files.isRegularFile(procSelfCgroup)) {
            return Optional.empty();
        }
        try {
            List<String> lines = Files.readAllLines(procSelfCgroup, StandardCharsets.UTF_8);
            for (String line : lines) {
                if (line.startsWith("0::")) {
                    String rel = line.substring(3).trim();
                    while (rel.startsWith("/")) {
                        rel = rel.substring(1);
                    }
                    Path resolved = rel.isEmpty() ? sysFsCgroupRoot : sysFsCgroupRoot.resolve(rel).normalize();
                    if (resolved.startsWith(sysFsCgroupRoot) && Files.isDirectory(resolved)) {
                        return Optional.of(resolved);
                    }
                }
            }
        } catch (IOException ignored) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    /**
     * Checks whether cgroup v2 {@code memory} and {@code pids} controllers are delegated and reads {@code memory.oom.group}.
     */
    public CgroupDelegationStatus checkDelegation() {
        Optional<Path> selfDirOpt = resolveSelfCgroupDir();
        if (selfDirOpt.isEmpty()) {
            return new CgroupDelegationStatus(false, false, null, null);
        }
        Path selfDir = selfDirOpt.get();
        Set<String> controllers = readControllers(selfDir);
        boolean hasMemory = controllers.contains("memory");
        boolean hasPids = controllers.contains("pids");
        Boolean oomGroupZero = readMemoryOomGroupZero(selfDir);
        return new CgroupDelegationStatus(hasMemory, hasPids, oomGroupZero, selfDir);
    }

    /**
     * Returns {@code true} if {@code /sys/fs/selinux/enforce} indicates SELinux is in enforcing mode.
     */
    public boolean isSelinuxEnforcing() {
        if (!Files.isRegularFile(selinuxEnforcePath)) {
            return false;
        }
        try {
            String value = Files.readString(selinuxEnforcePath, StandardCharsets.UTF_8).trim();
            return "1".equals(value);
        } catch (IOException ignored) {
            return false;
        }
    }

    /**
     * Reads effective UID and GID from {@code /proc/self/status}.
     */
    public Optional<int[]> readEffectiveUidGid() {
        if (!Files.isRegularFile(procSelfStatus)) {
            return Optional.empty();
        }
        try {
            Integer euid = null;
            Integer egid = null;
            for (String line : Files.readAllLines(procSelfStatus, StandardCharsets.UTF_8)) {
                if (line.startsWith("Uid:")) {
                    euid = parseSecondField(line.substring(4));
                } else if (line.startsWith("Gid:")) {
                    egid = parseSecondField(line.substring(4));
                }
            }
            if (euid != null && egid != null) {
                return Optional.of(new int[] {euid, egid});
            }
        } catch (IOException | NumberFormatException ignored) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    /**
     * Resolves a container cgroup path reported by {@code podman inspect --format '{{.State.CgroupPath}}'}.
     */
    public Path resolveContainerCgroupDir(String podmanCgroupPath) {
        if (podmanCgroupPath == null) {
            return null;
        }
        String trimmed = podmanCgroupPath.trim();
        if (trimmed.isEmpty() || "<no value>".equals(trimmed)) {
            return null;
        }
        Path rawPath = Path.of(trimmed).normalize();
        if (rawPath.startsWith(sysFsCgroupRoot)) {
            return rawPath;
        }
        String rel = trimmed;
        while (rel.startsWith("/")) {
            rel = rel.substring(1);
        }
        if (rel.isEmpty()) {
            return sysFsCgroupRoot;
        }
        Path resolved = sysFsCgroupRoot.resolve(rel).normalize();
        return resolved.startsWith(sysFsCgroupRoot) ? resolved : null;
    }

    /**
     * Reads {@code memory.peak} once from {@code cgroupDir}, returning {@code null} if unavailable.
     */
    public Long readMemoryPeak(Path cgroupDir) {
        if (cgroupDir == null) {
            return null;
        }
        Path peakFile = cgroupDir.resolve("memory.peak");
        if (!Files.isRegularFile(peakFile)) {
            return null;
        }
        try {
            String raw = Files.readString(peakFile, StandardCharsets.UTF_8).trim();
            return parseNonNegativeLong(raw);
        } catch (IOException | NumberFormatException ignored) {
            return null;
        }
    }

    /**
     * Opens a live {@code memory.peak} sampler holding a read-only {@link FileChannel} while the cgroup exists.
     */
    public PeakSampler openPeakSampler(Path cgroupDir) {
        if (cgroupDir == null) {
            return new PeakSampler(null);
        }
        return new PeakSampler(cgroupDir.resolve("memory.peak"));
    }

    /**
     * Reads {@code memory.events} and returns {@code true} if {@code oom_kill > 0}.
     */
    public boolean readOomKillOccurred(Path cgroupDir) {
        if (cgroupDir == null) {
            return false;
        }
        Path eventsFile = cgroupDir.resolve("memory.events");
        if (!Files.isRegularFile(eventsFile)) {
            return false;
        }
        try {
            for (String line : Files.readAllLines(eventsFile, StandardCharsets.UTF_8)) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length == 2 && "oom_kill".equals(parts[0])) {
                    long count = Long.parseLong(parts[1]);
                    return count > 0L;
                }
            }
        } catch (IOException | NumberFormatException ignored) {
            return false;
        }
        return false;
    }

    /**
     * Checks {@code memory.oom.group} starting at {@code cgroupDir} and walking ancestors up to {@code sysFsCgroupRoot}.
     * Returns {@code true} if {@code "0"}, {@code false} if {@code "1"}, or {@code null} if unreadable.
     */
    public Boolean readMemoryOomGroupZero(Path cgroupDir) {
        if (cgroupDir == null) {
            return null;
        }
        Path cur = cgroupDir.normalize();
        while (cur != null && cur.startsWith(sysFsCgroupRoot)) {
            Path oomGroupFile = cur.resolve("memory.oom.group");
            if (Files.isRegularFile(oomGroupFile)) {
                try {
                    String val = Files.readString(oomGroupFile, StandardCharsets.UTF_8).trim();
                    if ("0".equals(val)) {
                        return Boolean.TRUE;
                    }
                    if ("1".equals(val)) {
                        return Boolean.FALSE;
                    }
                    return null;
                } catch (IOException ignored) {
                    return null;
                }
            }
            if (cur.equals(sysFsCgroupRoot)) {
                break;
            }
            cur = cur.getParent();
        }
        return null;
    }

    private static Set<String> readControllers(Path cgroupDir) {
        Path file = cgroupDir.resolve("cgroup.controllers");
        if (!Files.isRegularFile(file)) {
            return Set.of();
        }
        try {
            String raw = Files.readString(file, StandardCharsets.UTF_8).trim();
            if (raw.isEmpty()) {
                return Set.of();
            }
            Set<String> out = new HashSet<>();
            for (String token : raw.split("\\s+")) {
                if (!token.isEmpty()) {
                    out.add(token);
                }
            }
            return out;
        } catch (IOException ignored) {
            return Set.of();
        }
    }

    private static Integer parseSecondField(String rest) {
        String[] tokens = rest.trim().split("\\s+");
        if (tokens.length < 2) {
            return null;
        }
        int value = Integer.parseInt(tokens[1]);
        return value >= 0 ? value : null;
    }

    private static Long parseNonNegativeLong(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        long v = Long.parseLong(raw);
        return v >= 0L ? v : null;
    }

    /**
     * Stateful sampler holding an open read-only {@link FileChannel} on {@code memory.peak}
     * to capture live peaks and survive cgroup teardown races safely.
     */
    public static final class PeakSampler implements AutoCloseable {

        private final Path peakFile;
        private FileChannel channel;
        private Long maxPeakBytes;

        PeakSampler(Path peakFile) {
            this.peakFile = peakFile;
        }

        /**
         * Samples {@code memory.peak} once, updating the running maximum if readable.
         */
        public Long sample() {
            if (peakFile == null) {
                return maxPeakBytes;
            }
            try {
                if (channel == null) {
                    if (!Files.isRegularFile(peakFile)) {
                        return maxPeakBytes;
                    }
                    channel = FileChannel.open(peakFile, StandardOpenOption.READ);
                }
                channel.position(0L);
                ByteBuffer buf = ByteBuffer.allocate(64);
                StringBuilder sb = new StringBuilder();
                while (channel.read(buf) > 0) {
                    buf.flip();
                    sb.append(StandardCharsets.UTF_8.decode(buf));
                    buf.clear();
                }
                Long value = parseNonNegativeLong(sb.toString().trim());
                if (value != null && (maxPeakBytes == null || value > maxPeakBytes)) {
                    maxPeakBytes = value;
                }
            } catch (IOException | NumberFormatException ignored) {
                closeQuietly();
            }
            return maxPeakBytes;
        }

        /**
         * Returns the highest {@code memory.peak} sample observed, or {@code null} if never observed.
         */
        public Long maxObserved() {
            return maxPeakBytes;
        }

        @Override
        public void close() {
            closeQuietly();
        }

        private void closeQuietly() {
            if (channel != null) {
                try {
                    channel.close();
                } catch (IOException ignored) {
                    // Best-effort close on cgroup teardown
                }
                channel = null;
            }
        }
    }
}
