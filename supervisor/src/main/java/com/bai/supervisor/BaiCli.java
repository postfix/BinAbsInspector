package com.bai.supervisor;

import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StdoutInvocationStatus;
import com.bai.supervisor.AnalyzeCommand.AnalyzeRequest;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.Map;
import java.util.Objects;

/**
 * CLI entry point for {@code bin/bai}, dispatching {@code version}, {@code doctor}, and {@code analyze}.
 */
public final class BaiCli {

    private static final String USAGE = """
            Usage:
              bai version [--runtime-pins <path>] [--help]
              bai doctor  [--runtime-pins <path>] [--help]
              bai analyze --input <file> --config <file> --output <file> [--work-root <dir>] [--runtime-pins <path>]
            """;

    private final VersionCommand versionCommand;
    private final DoctorCommand doctorCommand;
    private final AnalyzeCommand analyzeCommand;
    private final Map<String, String> env;
    private final PrintStream out;
    private final PrintStream err;

    /**
     * Creates a CLI instance wired to standard host commands and streams.
     */
    public BaiCli() {
        this(
                new VersionCommand(),
                new DoctorCommand(),
                new AnalyzeCommand(),
                System.getenv(),
                System.out,
                System.err);
    }

    /**
     * Creates a CLI instance with injectable commands, environment, and output streams for testing.
     */
    public BaiCli(
            VersionCommand versionCommand,
            DoctorCommand doctorCommand,
            AnalyzeCommand analyzeCommand,
            Map<String, String> env,
            PrintStream out,
            PrintStream err) {
        this.versionCommand = Objects.requireNonNull(versionCommand, "versionCommand");
        this.doctorCommand = Objects.requireNonNull(doctorCommand, "doctorCommand");
        this.analyzeCommand = Objects.requireNonNull(analyzeCommand, "analyzeCommand");
        this.env = Objects.requireNonNull(env, "env");
        this.out = Objects.requireNonNull(out, "out");
        this.err = Objects.requireNonNull(err, "err");
    }

    /**
     * Process entry point invoking {@link #run(String[])} and terminating with its deterministic exit code.
     */
    public static void main(String[] args) {
        int code = new BaiCli().run(args);
        System.exit(code);
    }

    /**
     * Parses CLI arguments, executes the selected subcommand, and returns exit code {@code 0/2/3/4/5}.
     */
    public int run(String[] args) {
        if (args == null || args.length == 0) {
            err.println("Missing subcommand.");
            err.print(USAGE);
            return 2;
        }
        String subcommand = args[0];
        if ("--help".equals(subcommand) || "-h".equals(subcommand)) {
            out.print(USAGE);
            return 0;
        }

        return switch (subcommand) {
            case "version" -> runVersion(args);
            case "doctor" -> runDoctor(args);
            case "analyze" -> runAnalyze(args);
            default -> {
                err.println("Unknown subcommand: " + subcommand);
                err.print(USAGE);
                yield 2;
            }
        };
    }

    private int runVersion(String[] args) {
        Path runtimePins = null;
        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if ("--help".equals(arg) || "-h".equals(arg)) {
                out.print(USAGE);
                return 0;
            }
            if ("--runtime-pins".equals(arg)) {
                if (runtimePins != null) {
                    err.println("Duplicate flag: --runtime-pins");
                    return 2;
                }
                if (i + 1 >= args.length) {
                    err.println("Missing value for --runtime-pins");
                    return 2;
                }
                runtimePins = Path.of(args[++i]);
            } else {
                err.println("Unknown option for version: " + arg);
                return 2;
            }
        }
        return versionCommand.execute(runtimePins, env, out, err);
    }

    private int runDoctor(String[] args) {
        Path runtimePins = null;
        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if ("--help".equals(arg) || "-h".equals(arg)) {
                out.print(USAGE);
                return 0;
            }
            if ("--runtime-pins".equals(arg)) {
                if (runtimePins != null) {
                    err.println("Duplicate flag: --runtime-pins");
                    return 2;
                }
                if (i + 1 >= args.length) {
                    err.println("Missing value for --runtime-pins");
                    return 2;
                }
                runtimePins = Path.of(args[++i]);
            } else {
                err.println("Unknown option for doctor: " + arg);
                return 2;
            }
        }
        return doctorCommand.execute(runtimePins, env, out, err);
    }

    private int runAnalyze(String[] args) {
        Path input = null;
        Path config = null;
        Path output = null;
        Path workRoot = null;
        Path runtimePins = null;

        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if ("--help".equals(arg) || "-h".equals(arg)) {
                out.print(USAGE);
                return 0;
            }
            switch (arg) {
                case "--input" -> {
                    if (input != null || i + 1 >= args.length) {
                        return analyzeCliError(input != null ? "Duplicate --input" : "Missing value for --input");
                    }
                    input = Path.of(args[++i]);
                }
                case "--config" -> {
                    if (config != null || i + 1 >= args.length) {
                        return analyzeCliError(config != null ? "Duplicate --config" : "Missing value for --config");
                    }
                    config = Path.of(args[++i]);
                }
                case "--output" -> {
                    if (output != null || i + 1 >= args.length) {
                        return analyzeCliError(output != null ? "Duplicate --output" : "Missing value for --output");
                    }
                    output = Path.of(args[++i]);
                }
                case "--work-root" -> {
                    if (workRoot != null || i + 1 >= args.length) {
                        return analyzeCliError(
                                workRoot != null ? "Duplicate --work-root" : "Missing value for --work-root");
                    }
                    workRoot = Path.of(args[++i]);
                }
                case "--runtime-pins" -> {
                    if (runtimePins != null || i + 1 >= args.length) {
                        return analyzeCliError(
                                runtimePins != null ? "Duplicate --runtime-pins" : "Missing value for --runtime-pins");
                    }
                    runtimePins = Path.of(args[++i]);
                }
                default -> {
                    return analyzeCliError("Unknown option for analyze: " + arg);
                }
            }
        }

        if (input == null || config == null || output == null) {
            return analyzeCliError("analyze requires --input, --config, and --output");
        }
        return analyzeCommand.execute(
                new AnalyzeRequest(input, config, output, workRoot, runtimePins), env, out, err);
    }

    private int analyzeCliError(String message) {
        StdoutInvocationStatus status = new StdoutInvocationStatus(
                1,
                null,
                "analyze",
                2,
                ExecutionOutcome.FAILED,
                ExecutionReasonCode.INVALID_CONFIG,
                OverallAssessment.NOT_ASSESSED,
                null,
                1);
        AnalyzeCommand.writeBoundedInvocationStatus(out, status);
        err.println("CLI argument error: " + message);
        return 2;
    }
}
