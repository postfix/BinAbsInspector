package com.bai.solver;

import com.bai.contract.ProfileManifest;
import com.bai.util.Architecture;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.RunSession;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.listing.Program;
import java.util.Objects;

/**
 * Immutable read-only analysis context passed to pure P-code transfer and external function
 * models ({@code ExternalFunctionBase.evaluate}) so convergence and read-only replay share
 * identical semantics without mutating {@link Program} or emitting global checker side effects.
 */
public final class ReadOnlyRunContext {

    private final Program program;
    private final FlatProgramAPI flatApi;
    private final Architecture architecture;
    private final GhidraAbiAdapter abiAdapter;
    private final FrozenPcodeView pcodeView;
    private final RunSession runSession;
    private final int kLimit;
    private final int callStringK;
    private final boolean z3Enabled;
    private final boolean writableGlobalsImageBytes;

    public ReadOnlyRunContext(
            Program program,
            FlatProgramAPI flatApi,
            Architecture architecture,
            GhidraAbiAdapter abiAdapter,
            FrozenPcodeView pcodeView,
            RunSession runSession,
            int kLimit,
            int callStringK,
            boolean z3Enabled,
            boolean writableGlobalsImageBytes) {
        this.program = program;
        this.flatApi = flatApi;
        this.architecture = Objects.requireNonNull(architecture, "architecture");
        this.abiAdapter = abiAdapter;
        this.pcodeView = pcodeView;
        this.runSession = runSession;
        this.kLimit = Math.max(1, kLimit);
        this.callStringK = Math.max(1, callStringK);
        this.z3Enabled = z3Enabled;
        this.writableGlobalsImageBytes = writableGlobalsImageBytes;
    }

    public Program program() {
        return program;
    }

    public FlatProgramAPI flatApi() {
        return flatApi;
    }

    public Architecture architecture() {
        return architecture;
    }

    public GhidraAbiAdapter abiAdapter() {
        return abiAdapter;
    }

    public FrozenPcodeView pcodeView() {
        return pcodeView;
    }

    public RunSession runSession() {
        return runSession;
    }

    public ProfileManifest profileManifest() {
        return runSession != null ? runSession.getProfileManifest() : null;
    }

    public int kLimit() {
        return kLimit;
    }

    public int callStringK() {
        return callStringK;
    }

    public boolean z3Enabled() {
        return z3Enabled;
    }

    public boolean writableGlobalsImageBytes() {
        return writableGlobalsImageBytes;
    }

    public boolean strictMode() {
        return runSession != null && runSession.isStrictMode();
    }
}
