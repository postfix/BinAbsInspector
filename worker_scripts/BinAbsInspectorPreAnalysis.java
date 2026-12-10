// Pre-analysis validation, MinGW PE cspec rebinding, and pinned analyzer setup for BinAbsInspector headless worker.

import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StrictJsonCodec;
import com.bai.contract.WorkerRequest;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.ImproperUseException;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.util.opinion.BinaryLoader;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.app.util.opinion.PeLoader;
import ghidra.framework.options.Options;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Ghidra headless {@code -preScript} executed after binary import and prior to auto-analysis.
 * Writes {@code .prescript-started}, loads {@code request.json} and its pinned {@link ProfileManifest},
 * validates format/ISA/endianness/pointer-width/cspec, rebinds MinGW PE {@code gcc} cspec to
 * {@code windows}, and applies the manifest's analyzer enablement map fail-closed.
 */
public class BinAbsInspectorPreAnalysis extends HeadlessScript {

    private static final String DEFAULT_WORK_DIR = "/run/work";
    private static final String DEFAULT_INPUT_DIR = "/run/input";
    private static final String PRESCRIPT_STARTED_FILE = ".prescript-started";
    private static final String PREANALYSIS_ERROR_FILE = ".preanalysis-error.json";
    private static final String REQUEST_FILE = "request.json";
    private static final String ENV_WORK_DIR = "BAI_WORK_DIR";
    private static final String ENV_INPUT_DIR = "BAI_INPUT_DIR";

    @Override
    protected void run() throws Exception {
        Path workDir = resolveWorkDir();
        Files.createDirectories(workDir);
        Files.writeString(
                workDir.resolve(PRESCRIPT_STARTED_FILE),
                Instant.now().toString() + "\n",
                StandardCharsets.UTF_8);
        Files.deleteIfExists(workDir.resolve(PREANALYSIS_ERROR_FILE));

        RunSession session = null;
        try {
            if (currentProgram == null) {
                recordPreAnalysisFailure(
                        workDir,
                        null,
                        ExecutionReasonCode.INVALID_INPUT,
                        DiagnosticCode.INPUT_VALIDATION_FAILED,
                        "UNSUPPORTED_BINARY_FORMAT",
                        "No imported program available for pre-analysis");
                disableAnalysisIfHeadless();
                return;
            }

            Path requestPath = resolveRequestPath(workDir);
            if (!Files.isRegularFile(requestPath)) {
                recordPreAnalysisFailure(
                        workDir,
                        null,
                        ExecutionReasonCode.INTERNAL_ERROR,
                        DiagnosticCode.CONFIG_VALIDATION_FAILED,
                        "REQUEST_LOAD_ERROR",
                        "Missing worker request file: " + requestPath);
                disableAnalysisIfHeadless();
                return;
            }

            WorkerRequest request;
            try {
                byte[] requestBytes = Files.readAllBytes(requestPath);
                request = StrictJsonCodec.readValue(requestBytes, WorkerRequest.class);
            } catch (IOException | IllegalArgumentException e) {
                recordPreAnalysisFailure(
                        workDir,
                        null,
                        ExecutionReasonCode.INTERNAL_ERROR,
                        DiagnosticCode.CONFIG_VALIDATION_FAILED,
                        "REQUEST_LOAD_ERROR",
                        "Failed to read or parse request.json: " + e.getMessage());
                disableAnalysisIfHeadless();
                return;
            }

            String profileId = request.profileId();
            if (!ProfileManifest.embeddedProfileIds().contains(profileId)) {
                recordPreAnalysisFailure(
                        workDir,
                        null,
                        ExecutionReasonCode.INTERNAL_ERROR,
                        DiagnosticCode.UNSUPPORTED_PROFILE,
                        "UNSUPPORTED_PROFILE",
                        "Unsupported profile_id: " + profileId);
                disableAnalysisIfHeadless();
                return;
            }

            ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
            String expectedManifestSha = ProfileManifest.embeddedManifestSha256(profileId);
            if (!expectedManifestSha.equals(request.manifestSha256())) {
                recordPreAnalysisFailure(
                        workDir,
                        null,
                        ExecutionReasonCode.INTERNAL_ERROR,
                        DiagnosticCode.CONFIG_VALIDATION_FAILED,
                        "MANIFEST_DIGEST_MISMATCH",
                        "Manifest SHA-256 mismatch for profile " + profileId
                                + ": expected " + expectedManifestSha
                                + ", got " + request.manifestSha256());
                disableAnalysisIfHeadless();
                return;
            }

            TaskMonitor txMonitor = monitor != null ? monitor : TaskMonitor.DUMMY;
            session = RunSession.forStrictRun(request, manifest, txMonitor);
            GlobalState.runSession = session;

            if (!validateFormatAndArchitecture(workDir, session, manifest)) {
                disableAnalysisIfHeadless();
                return;
            }

            if (!rebindAndVerifyCspec(workDir, session, manifest, txMonitor)) {
                disableAnalysisIfHeadless();
                return;
            }

            if (!applyAnalyzerConfiguration(workDir, session, manifest)) {
                disableAnalysisIfHeadless();
                return;
            }

            Msg.info(this, "BinAbsInspector pre-analysis completed for profile " + profileId);
        } catch (Exception e) {
            recordPreAnalysisFailure(
                    workDir,
                    session,
                    ExecutionReasonCode.INTERNAL_ERROR,
                    DiagnosticCode.WORKER_EXECUTION_FAILED,
                    "PREANALYSIS_EXCEPTION",
                    "Unexpected pre-analysis failure: " + e.getMessage());
            disableAnalysisIfHeadless();
        }
    }

    private boolean validateFormatAndArchitecture(
            Path workDir, RunSession session, ProfileManifest manifest) {
        String executableFormat = currentProgram.getExecutableFormat();
        if (executableFormat == null
                || executableFormat.isBlank()
                || BinaryLoader.BINARY_NAME.equals(executableFormat)) {
            recordPreAnalysisFailure(
                    workDir,
                    session,
                    ExecutionReasonCode.INVALID_INPUT,
                    DiagnosticCode.INPUT_VALIDATION_FAILED,
                    "UNSUPPORTED_BINARY_FORMAT",
                    "Unrecognized raw binary input imported with format: " + executableFormat);
            return false;
        }

        if (!matchesExpectedLoader(executableFormat, manifest.ghidraLoader())) {
            recordPreAnalysisFailure(
                    workDir,
                    session,
                    ExecutionReasonCode.PROFILE_MISMATCH,
                    DiagnosticCode.PROFILE_BINARY_MISMATCH,
                    "UNSUPPORTED_BINARY_FORMAT",
                    "Binary format mismatch for profile " + manifest.profileId()
                            + ": expected '" + manifest.ghidraLoader()
                            + "', got '" + executableFormat + "'");
            return false;
        }

        Language language = currentProgram.getLanguage();
        String actualLangId = currentProgram.getLanguageID() != null
                ? currentProgram.getLanguageID().getIdAsString()
                : null;
        if (language == null || !manifest.ghidraLanguage().equals(actualLangId)) {
            recordPreAnalysisFailure(
                    workDir,
                    session,
                    ExecutionReasonCode.PROFILE_MISMATCH,
                    DiagnosticCode.PROFILE_BINARY_MISMATCH,
                    "PROFILE_MISMATCH",
                    "Language ID mismatch for profile " + manifest.profileId()
                            + ": expected '" + manifest.ghidraLanguage()
                            + "', got '" + actualLangId + "'");
            return false;
        }

        boolean isBigEndian = currentProgram.getMemory() != null && currentProgram.getMemory().isBigEndian();
        int pointerBytes = currentProgram.getDefaultPointerSize();
        if (isBigEndian || pointerBytes != manifest.pointerBytes()) {
            recordPreAnalysisFailure(
                    workDir,
                    session,
                    ExecutionReasonCode.PROFILE_MISMATCH,
                    DiagnosticCode.PROFILE_BINARY_MISMATCH,
                    "PROFILE_MISMATCH",
                    "Architecture endianness/pointer-size mismatch for profile " + manifest.profileId()
                            + ": expected little-endian " + manifest.pointerBytes()
                            + "-byte pointers, got bigEndian=" + isBigEndian
                            + ", pointerBytes=" + pointerBytes);
            return false;
        }
        return true;
    }

    private boolean rebindAndVerifyCspec(
            Path workDir, RunSession session, ProfileManifest manifest, TaskMonitor txMonitor) {
        String currentCspec = extractCspecId(currentProgram);
        if ("windows".equals(manifest.ghidraCspec()) && "gcc".equals(currentCspec)) {
            int txId = currentProgram.startTransaction("Rebind MinGW PE compiler spec to windows");
            boolean commit = false;
            try {
                currentProgram.setLanguage(
                        currentProgram.getLanguage(),
                        new CompilerSpecID("windows"),
                        false,
                        txMonitor);
                commit = true;
            } catch (Exception e) {
                recordPreAnalysisFailure(
                        workDir,
                        session,
                        ExecutionReasonCode.INTERNAL_ERROR,
                        DiagnosticCode.WORKER_EXECUTION_FAILED,
                        "CSPEC_REBIND_FAILED",
                        "Failed to rebind MinGW PE compiler spec from gcc to windows: " + e.getMessage());
                return false;
            } finally {
                currentProgram.endTransaction(txId, commit);
            }
        }

        String resultingCspec = extractCspecId(currentProgram);
        if (!manifest.ghidraCspec().equals(resultingCspec)) {
            recordPreAnalysisFailure(
                    workDir,
                    session,
                    ExecutionReasonCode.PROFILE_MISMATCH,
                    DiagnosticCode.PROFILE_BINARY_MISMATCH,
                    "PROFILE_MISMATCH",
                    "Compiler spec mismatch for profile " + manifest.profileId()
                            + ": expected '" + manifest.ghidraCspec()
                            + "', got '" + resultingCspec + "'");
            return false;
        }
        return true;
    }

    private boolean applyAnalyzerConfiguration(
            Path workDir, RunSession session, ProfileManifest manifest) {
        AutoAnalysisManager analysisManager = AutoAnalysisManager.getAnalysisManager(currentProgram);
        analysisManager.initializeOptions();
        Options analysisOptions = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        if (analysisOptions.getOptionNames().isEmpty()) {
            analysisManager.registerOptions();
            analysisManager.initializeOptions();
            analysisOptions = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        }

        Set<String> enabledKeys = new LinkedHashSet<>(manifest.analyzersEnabled());
        List<String> unrecognized = new ArrayList<>();
        List<String> conflicting = new ArrayList<>();

        for (String key : manifest.analyzersEnabled()) {
            if (!analysisOptions.contains(key)) {
                unrecognized.add(key);
            }
        }
        for (String key : manifest.analyzersDisabled()) {
            if (enabledKeys.contains(key)) {
                conflicting.add(key);
            }
            if (!analysisOptions.contains(key)) {
                unrecognized.add(key);
            }
        }

        if (!unrecognized.isEmpty() || !conflicting.isEmpty()) {
            StringBuilder detail = new StringBuilder();
            if (!unrecognized.isEmpty()) {
                detail.append("Unrecognized Ghidra analyzer option key(s): ")
                        .append(String.join(", ", unrecognized));
            }
            if (!conflicting.isEmpty()) {
                if (detail.length() > 0) {
                    detail.append("; ");
                }
                detail.append("Conflicting analyzer option key(s) in enabled and disabled lists: ")
                        .append(String.join(", ", conflicting));
            }
            recordPreAnalysisFailure(
                    workDir,
                    session,
                    ExecutionReasonCode.INTERNAL_ERROR,
                    DiagnosticCode.CONFIG_VALIDATION_FAILED,
                    "ANALYZER_CONFIG_ERROR",
                    detail.toString());
            return false;
        }

        int txId = currentProgram.startTransaction("Configure pinned profile analyzers");
        boolean commit = false;
        try {
            for (String key : manifest.analyzersEnabled()) {
                analysisOptions.setBoolean(key, true);
            }
            for (String key : manifest.analyzersDisabled()) {
                analysisOptions.setBoolean(key, false);
            }
            commit = true;
        } catch (Exception e) {
            recordPreAnalysisFailure(
                    workDir,
                    session,
                    ExecutionReasonCode.INTERNAL_ERROR,
                    DiagnosticCode.CONFIG_VALIDATION_FAILED,
                    "ANALYZER_CONFIG_ERROR",
                    "Failed to apply analyzer options: " + e.getMessage());
            return false;
        } finally {
            currentProgram.endTransaction(txId, commit);
        }
        return true;
    }

    private void disableAnalysisIfHeadless() {
        try {
            if (isRunningHeadless()) {
                enableHeadlessAnalysis(false);
            }
        } catch (ImproperUseException e) {
            Msg.warn(this, "enableHeadlessAnalysis(false) skipped outside HeadlessAnalyzer: " + e.getMessage());
        } catch (Exception e) {
            Msg.error(this, "Failed to disable headless analysis after pre-analysis error", e);
        }
    }

    private void recordPreAnalysisFailure(
            Path workDir,
            RunSession session,
            ExecutionReasonCode reasonCode,
            DiagnosticCode diagnosticCode,
            String errorKind,
            String message) {
        Msg.error(this, "Pre-analysis failure [" + reasonCode + "/" + errorKind + "]: " + message);
        if (session != null) {
            session.recordPreAnalysisFailure(reasonCode, message);
            session.getDiagnosticCollector().emit(diagnosticCode, DiagnosticSeverity.ERROR, message);
        }
        Map<String, Object> errorPayload = new LinkedHashMap<>();
        errorPayload.put("schema_version", 1);
        errorPayload.put("reason_code", reasonCode.name());
        errorPayload.put("diagnostic_code", diagnosticCode.name());
        errorPayload.put("error_kind", errorKind);
        errorPayload.put("message", message);
        try {
            String json = StrictJsonCodec.writeCompactJson(errorPayload);
            Files.writeString(
                    workDir.resolve(PREANALYSIS_ERROR_FILE),
                    json,
                    StandardCharsets.UTF_8);
        } catch (IOException ioEx) {
            Msg.error(this, "Failed to write " + PREANALYSIS_ERROR_FILE, ioEx);
        }
    }

    private static Path resolveWorkDir() {
        String override = System.getenv(ENV_WORK_DIR);
        if (override != null && !override.isBlank()) {
            return Path.of(override.trim()).toAbsolutePath().normalize();
        }
        return Path.of(DEFAULT_WORK_DIR);
    }

    private static Path resolveRequestPath(Path workDir) {
        String inputOverride = System.getenv(ENV_INPUT_DIR);
        if (inputOverride != null && !inputOverride.isBlank()) {
            return Path.of(inputOverride.trim()).toAbsolutePath().normalize().resolve(REQUEST_FILE);
        }
        Path containerInput = Path.of(DEFAULT_INPUT_DIR, REQUEST_FILE);
        if (Files.isRegularFile(containerInput)) {
            return containerInput;
        }
        Path workFallback = workDir.resolve(REQUEST_FILE);
        if (Files.isRegularFile(workFallback)) {
            return workFallback;
        }
        return containerInput;
    }

    private static String extractCspecId(Program program) {
        CompilerSpec spec = program.getCompilerSpec();
        if (spec == null || spec.getCompilerSpecID() == null) {
            return null;
        }
        return spec.getCompilerSpecID().getIdAsString();
    }

    private static boolean matchesExpectedLoader(String actualFormat, String expectedLoader) {
        if (expectedLoader.equals(actualFormat)) {
            return true;
        }
        if ("ElfLoader".equals(expectedLoader) && ElfLoader.ELF_NAME.equals(actualFormat)) {
            return true;
        }
        if ("PeLoader".equals(expectedLoader) && PeLoader.PE_NAME.equals(actualFormat)) {
            return true;
        }
        return false;
    }
}
