package com.bai.solver;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.Interval;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.region.Global;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.PcodeSupportInventory.Category;
import com.bai.solver.PcodeSupportInventory.OpcodeClassification;
import com.bai.solver.SolverResult.DiagnosticTemplate;
import com.bai.solver.SolverResult.SolverOutcome;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.RunSession;
import com.bai.util.Utils;
import com.microsoft.z3.BitVecExpr;
import com.microsoft.z3.BoolExpr;
import com.microsoft.z3.Expr;
import com.microsoft.z3.IntNum;
import com.microsoft.z3.IntSort;
import com.microsoft.z3.Optimize;
import com.microsoft.z3.Optimize.Handle;
import com.microsoft.z3.Params;
import com.microsoft.z3.Status;
import com.microsoft.z3.Z3Exception;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.lang.ref.Cleaner;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Z3-backed intra-procedural P-code constraint builder and interval bound solver (§6.4).
 * Implements {@link AutoCloseable} to guarantee native Z3 {@link com.microsoft.z3.Context}
 * cleanup, consults {@link PcodeSupportInventory} for every P-code opcode, performs a
 * backward cone-of-influence pre-scan over the block, and provides bounded LRU caching and
 * per-site circuit-breaking for deterministic branch queries.
 */
public class ConstraintSolver implements AutoCloseable {

    /**
     * Default Z3 native memory limit in MiB when {@code BAI_NATIVE_RESERVE_MIB} is unset.
     */
    public static final int DEFAULT_Z3_MEMORY_MIB = 512;

    /**
     * Default bounded per-run LRU cache capacity.
     */
    public static final int DEFAULT_CACHE_CAPACITY = 1024;

    /**
     * Number of consecutive {@code TIMEOUT} / {@code ERROR} outcomes before a site circuit-breaks.
     */
    public static final int CIRCUIT_BREAKER_THRESHOLD = 3;

    private static final double NATIVE_RESERVE_Z3_RATIO = 0.60;
    private static final Cleaner Z3_CLEANER = Cleaner.create();

    private static final class Z3CleanupAction implements Runnable {
        private final AtomicBoolean cleaned = new AtomicBoolean(false);
        private volatile com.microsoft.z3.Context ctx;

        Z3CleanupAction(com.microsoft.z3.Context ctx) {
            this.ctx = ctx;
        }

        @Override
        public void run() {
            if (cleaned.compareAndSet(false, true)) {
                com.microsoft.z3.Context c = this.ctx;
                this.ctx = null;
                if (c != null) {
                    c.close();
                }
            }
        }
    }

    private static final Map<RunSession, SolverRunState> RUN_STATES =
            Collections.synchronizedMap(new WeakHashMap<>());
    private static volatile SolverRunState legacyRunState = new SolverRunState(DEFAULT_CACHE_CAPACITY);

    private com.microsoft.z3.Context z3Ctx;
    private Optimize optimize;
    private Cleaner.Cleanable cleanable;
    private boolean closed = false;
    private final HashMap<ALoc, Expr> aLocExprHashMap = new HashMap<>();
    private int symbolNum = 0;

    private final RunSession runSession;
    private final FrozenPcodeView pcodeView;
    private final int memoryLimitMiB;
    private final long queryTimeoutMs;
    private final long totalBudgetMs;
    private final SolverRunState runState;

    private Context context;
    private boolean initializedFromBlock = false;
    private boolean blockUnsupported = false;
    private final List<DiagnosticTemplate> blockDiagnostics = new ArrayList<>();
    private List<AbsEnv.Snapshot> blockInEnvs = List.of();
    private FunctionId blockFunctionId;
    private long blockCfgGeneration = 0L;

    // Optional legacy 4-arg state
    private PcodeOp legacyCbranchOp;
    private boolean legacyCondition;

    private record SolverCacheKey(
            FunctionId functionId,
            String cbranchAddressKey,
            boolean condition,
            long cfgGeneration,
            String solverConfigDigest,
            List<AbsEnv.Snapshot> blockInEnvs,
            boolean targetPruning) {
    }

    private record SiteKey(ContextId contextId, String cbranchAddressKey) {
    }

    private record BlockInstrOps(Address address, List<PcodeOp> ops, AbsEnv incomingEnv) {
    }

    private record IndexedOp(Address instrAddr, int opIndex, PcodeOp op, AbsEnv incomingEnv) {
    }

    private record MemoryAccess(KSet ptrKSet, int byteLen, boolean readOnlyGlobal) {
    }

    private static final class SolverRunState {

        private final int maxCacheSize;
        private final Map<SolverCacheKey, SolverResult> lruCache;
        private final Map<SiteKey, Integer> consecutiveFailures = new HashMap<>();
        private long cumulativeSolverMs = 0L;

        SolverRunState(int maxCacheSize) {
            this.maxCacheSize = Math.max(1, maxCacheSize);
            this.lruCache = new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<SolverCacheKey, SolverResult> eldest) {
                    return size() > SolverRunState.this.maxCacheSize;
                }
            };
        }

        synchronized SolverResult getCached(SolverCacheKey key) {
            return lruCache.get(key);
        }

        synchronized void putCached(SolverCacheKey key, SolverResult result) {
            if (key != null && result != null && !result.isDisabled()
                    && result.getOutcome().isDeterministicCacheable()) {
                lruCache.put(key, result);
            }
        }

        synchronized boolean isCircuitOpen(SiteKey site) {
            return consecutiveFailures.getOrDefault(site, 0) >= CIRCUIT_BREAKER_THRESHOLD;
        }

        synchronized void recordOutcome(SiteKey site, SolverOutcome outcome) {
            if (site == null) {
                return;
            }
            if (outcome == SolverOutcome.TIMEOUT || outcome == SolverOutcome.ERROR) {
                consecutiveFailures.merge(site, 1, Integer::sum);
            } else if (outcome.isDeterministicCacheable()) {
                if (!isCircuitOpen(site)) {
                    consecutiveFailures.remove(site);
                }
            }
        }

        synchronized long getCumulativeSolverMs() {
            return cumulativeSolverMs;
        }

        synchronized void addElapsedMs(long elapsedMs) {
            if (elapsedMs > 0L) {
                cumulativeSolverMs = Math.addExact(cumulativeSolverMs, elapsedMs);
            }
        }
    }

    /**
     * Constructs a solver using {@link GlobalState#runSession} (if any) and {@link GlobalState#config}.
     */
    public ConstraintSolver() {
        this(GlobalState.runSession, null, DEFAULT_CACHE_CAPACITY);
    }

    /**
     * Constructs a solver backed by an explicit {@link FrozenPcodeView}.
     */
    public ConstraintSolver(FrozenPcodeView pcodeView) {
        this(GlobalState.runSession, pcodeView, DEFAULT_CACHE_CAPACITY);
    }

    /**
     * Constructs a solver scoped to {@code runSession} and backed by {@code pcodeView}.
     */
    public ConstraintSolver(RunSession runSession, FrozenPcodeView pcodeView) {
        this(runSession, pcodeView, DEFAULT_CACHE_CAPACITY);
    }

    ConstraintSolver(RunSession runSession, FrozenPcodeView pcodeView, int maxCacheSize) {
        this.runSession = runSession;
        this.pcodeView = pcodeView;
        this.memoryLimitMiB = resolveZ3MemoryLimitMiB();
        this.queryTimeoutMs = resolveQueryTimeoutMs(runSession);
        this.totalBudgetMs = resolveTotalBudgetMs(runSession);
        this.runState = resolveRunState(runSession, maxCacheSize);

        com.microsoft.z3.Global.setParameter("memory_max_size", Integer.toString(memoryLimitMiB));
        Map<String, String> config = Map.of("model", "true");
        com.microsoft.z3.Context createdCtx;
        try {
            createdCtx = new com.microsoft.z3.Context(config);
        } catch (Z3Exception z3e) {
            // Reclaim any unreachable legacy Z3 contexts awaiting Cleaner before failing
            System.gc();
            try {
                Thread.sleep(10L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
            createdCtx = new com.microsoft.z3.Context(config);
        }
        try {
            this.z3Ctx = createdCtx;
            this.optimize = createdCtx.mkOptimize();
            this.cleanable = Z3_CLEANER.register(this, new Z3CleanupAction(createdCtx));
            applyTimeoutParam(this.queryTimeoutMs);
        } catch (RuntimeException e) {
            try {
                createdCtx.close();
            } catch (RuntimeException suppressed) {
                e.addSuppressed(suppressed);
            }
            this.z3Ctx = null;
            this.optimize = null;
            this.closed = true;
            throw e;
        }
    }

    /**
     * Legacy compatibility constructor initializing constraints from an explicit instruction list.
     */
    public ConstraintSolver(
            Context context, List<Instruction> instructions, PcodeOp cbranchOp, boolean condition) {
        this(GlobalState.runSession, null, DEFAULT_CACHE_CAPACITY);
        this.context = context;
        this.legacyCbranchOp = cbranchOp;
        this.legacyCondition = condition;
        if (instructions != null && !instructions.isEmpty()) {
            List<BlockInstrOps> blockOps = new ArrayList<>(instructions.size());
            PurePcodeTransfer replayTransfer = null;
            AbsEnv runningEnv = null;
            for (Instruction inst : instructions) {
                if (inst == null) {
                    continue;
                }
                Address addr = inst.getAddress();
                PcodeOp[] ops = pcodeView != null && addr != null
                        ? getOpsFromView(addr)
                        : inst.getPcode(true);
                AbsEnv env = resolveBlockStepIncomingEnv(context, addr, blockOps);
                if (env == null) {
                    if (replayTransfer == null && !blockOps.isEmpty()) {
                        replayTransfer = createReplayTransfer(context);
                    }
                    BlockInstrOps prev = blockOps.get(blockOps.size() - 1);
                    AbsEnv base = runningEnv != null ? runningEnv : prev.incomingEnv();
                    runningEnv = stepInstructionOutEnv(replayTransfer, prev, base);
                    env = runningEnv;
                } else {
                    runningEnv = null;
                }
                blockOps.add(new BlockInstrOps(addr, ops != null ? List.of(ops) : List.of(), env));
            }
            initializeFromBlockOps(blockOps, context);
        }
    }

    /**
     * Clears legacy and run-scoped solver caches, circuit-breaker states, and cumulative time trackers.
     */
    public static void resetRunStates() {
        RUN_STATES.clear();
        legacyRunState = new SolverRunState(DEFAULT_CACHE_CAPACITY);
    }

    /**
     * Resolves the Z3 {@code memory_max_size} limit in MiB per §6.4:
     * {@code floor(BAI_NATIVE_RESERVE_MIB * 0.60)} when set, defaulting to {@value #DEFAULT_Z3_MEMORY_MIB} MiB.
     */
    public static int resolveZ3MemoryLimitMiB() {
        String raw = System.getenv("BAI_NATIVE_RESERVE_MIB");
        if (raw == null || raw.isBlank()) {
            raw = System.getProperty("bai.native.reserve.mib");
        }
        if (raw != null && !raw.isBlank()) {
            try {
                long reserveMiB = Long.parseLong(raw.trim());
                if (reserveMiB > 0L) {
                    return (int) Math.max(1L, Math.min(Integer.MAX_VALUE,
                            (long) Math.floor(reserveMiB * NATIVE_RESERVE_Z3_RATIO)));
                }
            } catch (NumberFormatException ignored) {
                // Fall back to default outside valid numeric configuration
            }
        }
        return DEFAULT_Z3_MEMORY_MIB;
    }

    private static SolverRunState resolveRunState(RunSession session, int maxCacheSize) {
        if (session == null) {
            if (maxCacheSize != DEFAULT_CACHE_CAPACITY) {
                return new SolverRunState(maxCacheSize);
            }
            return legacyRunState;
        }
        synchronized (RUN_STATES) {
            return RUN_STATES.computeIfAbsent(session, ignored -> new SolverRunState(maxCacheSize));
        }
    }

    private static long resolveQueryTimeoutMs(RunSession session) {
        if (session != null && session.getEffectiveConfig() != null
                && session.getEffectiveConfig().limits() != null
                && session.getEffectiveConfig().limits().solverQueryMs() != null) {
            return Math.max(0L, session.getEffectiveConfig().limits().solverQueryMs());
        }
        if (GlobalState.config != null) {
            return Math.max(1L, GlobalState.config.getZ3TimeOut());
        }
        return 1000L;
    }

    private static long resolveTotalBudgetMs(RunSession session) {
        if (session != null && session.getEffectiveConfig() != null
                && session.getEffectiveConfig().limits() != null
                && session.getEffectiveConfig().limits().solverTotalMs() != null) {
            return Math.max(0L, session.getEffectiveConfig().limits().solverTotalMs());
        }
        return Long.MAX_VALUE;
    }

    private boolean isZ3Enabled() {
        if (runSession != null) {
            return runSession.isZ3Enabled();
        }
        return GlobalState.config == null || GlobalState.config.isEnableZ3();
    }

    private void applyTimeoutParam(long timeoutMs) {
        if (z3Ctx == null || optimize == null || closed) {
            return;
        }
        int clamped = (int) Math.min(Integer.MAX_VALUE, Math.max(1L, timeoutMs));
        Params params = z3Ctx.mkParams();
        params.add("timeout", clamped);
        optimize.setParameters(params);
    }

    /**
     * Cooperatively interrupts an active Z3 query if the solver is still open.
     */
    public void interrupt() {
        com.microsoft.z3.Context ctx = this.z3Ctx;
        if (!closed && ctx != null) {
            try {
                ctx.interrupt();
            } catch (RuntimeException ignored) {
                // Best-effort cancellation hook
            }
        }
    }

    /**
     * Returns {@code true} if {@link #close()} has disposed the underlying Z3 context.
     */
    public boolean isClosed() {
        return closed;
    }

    /**
     * Closes the native Z3 {@link com.microsoft.z3.Context} idempotently.
     */
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        optimize = null;
        z3Ctx = null;
        if (cleanable != null) {
            Cleaner.Cleanable c = cleanable;
            cleanable = null;
            c.clean();
        }
    }

    public com.microsoft.z3.Context getZ3Context() {
        return z3Ctx;
    }

    /**
     * Translates the straight-line basic block {@code addressRange} under {@code context} into Z3 constraints
     * after running a backward cone-of-influence pre-scan over the block.
     */
    public void initialize(AddressRange addressRange, Context context) {
        this.context = context;
        this.initializedFromBlock = true;
        this.blockUnsupported = false;
        this.blockDiagnostics.clear();

        if (addressRange == null || addressRange.getMinAddress() == null || addressRange.getMaxAddress() == null) {
            return;
        }

        List<BlockInstrOps> blockOps = new ArrayList<>();
        PurePcodeTransfer replayTransfer = null;
        AbsEnv runningEnv = null;
        Address cur = addressRange.getMinAddress();
        Address max = addressRange.getMaxAddress();
        while (cur != null && cur.compareTo(max) <= 0) {
            PcodeOp[] opCodes = fetchInstructionOps(cur);
            if (opCodes == null) {
                break;
            }
            AbsEnv incomingEnv = resolveBlockStepIncomingEnv(context, cur, blockOps);
            if (incomingEnv == null) {
                if (replayTransfer == null && !blockOps.isEmpty()) {
                    replayTransfer = createReplayTransfer(context);
                }
                BlockInstrOps prev = blockOps.get(blockOps.size() - 1);
                AbsEnv base = runningEnv != null ? runningEnv : prev.incomingEnv();
                runningEnv = stepInstructionOutEnv(replayTransfer, prev, base);
                incomingEnv = runningEnv;
            } else {
                runningEnv = null;
            }
            blockOps.add(new BlockInstrOps(cur, List.of(opCodes), incomingEnv));
            Instruction next = GlobalState.flatAPI != null ? GlobalState.flatAPI.getInstructionAfter(cur) : null;
            if (next == null) {
                break;
            }
            cur = next.getAddress();
        }
        initializeFromBlockOps(blockOps, context);
    }

    private AbsEnv resolveBlockStepIncomingEnv(
            Context ctx,
            Address cur,
            List<BlockInstrOps> priorOps) {
        if (ctx == null || cur == null) {
            return new AbsEnv();
        }
        AbsEnv direct = ctx.getValueBeforeOrNull(cur);
        if (direct != null) {
            return direct;
        }
        if (ctx.hasAnyInValues()) {
            if (priorOps.isEmpty()) {
                AbsEnv rec = ctx.getValueBeforeOrReconstruct(cur, pcodeView, null);
                return rec != null ? rec : new AbsEnv();
            }
            return null;
        }
        return ctx.getValueBefore(cur);
    }

    private AbsEnv stepInstructionOutEnv(
            PurePcodeTransfer replayTransfer, BlockInstrOps prev, AbsEnv baseEnv) {
        if (replayTransfer != null && prev.address() != null) {
            return replayTransfer.executeInstruction(prev.address(), new AbsEnv(baseEnv)).outEnv();
        }
        return new AbsEnv(baseEnv);
    }

    private PurePcodeTransfer createReplayTransfer(Context ctx) {
        Program program = (ctx != null && ctx.getFunction() != null)
                ? ctx.getFunction().getProgram()
                : GlobalState.currentProgram;
        if (program == null) {
            return null;
        }
        FlatProgramAPI flatApi = GlobalState.flatAPI != null
                ? GlobalState.flatAPI
                : new FlatProgramAPI(program);
        FrozenPcodeView effectiveView = pcodeView != null ? pcodeView : new FrozenPcodeView(flatApi);
        Architecture arch = GlobalState.arch != null ? GlobalState.arch : new Architecture(program);
        Config cfgObj = GlobalState.config != null ? GlobalState.config : new Config();
        GhidraAbiAdapter abi = runSession != null && runSession.getAbiAdapter() != null
                ? runSession.getAbiAdapter()
                : GhidraAbiAdapter.createLegacy(program);
        boolean writableGlobals = runSession == null || runSession.isWritableGlobalsImageBytes();
        boolean z3Enabled = runSession != null ? runSession.isZ3Enabled() : cfgObj.isEnableZ3();
        ReadOnlyRunContext roCtx = new ReadOnlyRunContext(
                program, flatApi, arch, abi, effectiveView, runSession,
                cfgObj.getK(), cfgObj.getCallStringK(), z3Enabled, writableGlobals);
        return PurePcodeTransfer.forReplay(ctx, roCtx, effectiveView, null, OpFactObserver.NOOP);
    }

    private PcodeOp[] getOpsFromView(Address addr) {
        FrozenInstructionOps frozen = pcodeView != null ? pcodeView.get(addr) : null;
        return frozen != null ? frozen.ops() : null;
    }

    private PcodeOp[] fetchInstructionOps(Address addr) {
        if (addr == null) {
            return null;
        }
        if (pcodeView != null) {
            return getOpsFromView(addr);
        }
        if (GlobalState.flatAPI == null) {
            return null;
        }
        Instruction inst = GlobalState.flatAPI.getInstructionAt(addr);
        return inst != null ? inst.getPcode(true) : null;
    }

    private void initializeFromBlockOps(List<BlockInstrOps> blockOps, Context ctx) {
        this.initializedFromBlock = true;
        List<AbsEnv.Snapshot> snapshots = new ArrayList<>(blockOps.size());
        List<IndexedOp> flatOps = new ArrayList<>();

        for (BlockInstrOps instr : blockOps) {
            snapshots.add(instr.incomingEnv().snapshot());
            Logging.debug("Address: " + instr.address());
            if (instr.ops() != null) {
                for (int i = 0; i < instr.ops().size(); i++) {
                    PcodeOp op = instr.ops().get(i);
                    if (op != null) {
                        flatOps.add(new IndexedOp(instr.address(), i, op, instr.incomingEnv()));
                    }
                }
            }
        }
        this.blockInEnvs = Collections.unmodifiableList(snapshots);
        Function fn = ctx != null ? ctx.getFunction() : null;
        if (fn == null && !blockOps.isEmpty() && GlobalState.flatAPI != null) {
            fn = GlobalState.flatAPI.getFunctionContaining(blockOps.get(blockOps.size() - 1).address());
        }
        this.blockFunctionId = toFunctionId(fn);
        this.blockCfgGeneration = resolveCfgGeneration(fn);

        if (flatOps.isEmpty()) {
            return;
        }

        int n = flatOps.size();
        IndexedOp lastIndexed = flatOps.get(n - 1);
        boolean hasTrailingCbranch = lastIndexed.op().getOpcode() == PcodeOp.CBRANCH;
        if (!hasTrailingCbranch) {
            // Standalone initialize() without trailing CBRANCH: translate all ops directly
            Address prevInstr = null;
            AbsEnv tmpEnv = null;
            for (IndexedOp idxOp : flatOps) {
                if (!idxOp.instrAddr().equals(prevInstr)) {
                    aLocExprHashMap.keySet().removeIf(aloc -> aloc.getRegion().isUnique());
                    tmpEnv = new AbsEnv(idxOp.incomingEnv());
                    prevInstr = idxOp.instrAddr();
                }
                visit(idxOp.op(), tmpEnv);
                if (blockUnsupported) {
                    return;
                }
            }
            return;
        }

        // Forward KSet pre-pass (pure Java, no Z3 allocation) to obtain pointer KSets for LOAD/STORE
        KSet[] loadPtrKSets = new KSet[n];
        int[] loadSizes = new int[n];
        KSet[] storePtrKSets = new KSet[n];
        int[] storeSizes = new int[n];

        Address prevInstr = null;
        AbsEnv simEnv = null;
        for (int i = 0; i < n - 1; i++) {
            IndexedOp idxOp = flatOps.get(i);
            if (!idxOp.instrAddr().equals(prevInstr)) {
                simEnv = new AbsEnv(idxOp.incomingEnv());
                prevInstr = idxOp.instrAddr();
            }
            PcodeOp op = idxOp.op();
            int opcode = op.getOpcode();
            if (opcode == PcodeOp.LOAD) {
                loadPtrKSets[i] = getKSet(op.getInput(1), simEnv);
                loadSizes[i] = op.getOutput() != null ? op.getOutput().getSize() : 0;
            } else if (opcode == PcodeOp.STORE) {
                storePtrKSets[i] = getKSet(op.getInput(1), simEnv);
                storeSizes[i] = op.getInput(2) != null ? op.getInput(2).getSize() : 0;
            }
            applyKSetTransfer(op, simEnv);
        }

        // Backward cone-of-influence pre-scan from trailing CBRANCH condition varnode
        boolean[] inCone = new boolean[n];
        runBackwardConeOfInfluence(
                flatOps, loadPtrKSets, loadSizes, storePtrKSets, storeSizes, inCone);
        if (blockUnsupported) {
            return;
        }

        // Forward Z3 constraint translation (only ops inside COI; skips disjoint STOREs and dead ops like x86 PF POPCOUNT)
        prevInstr = null;
        AbsEnv tmpEnv = null;
        for (int i = 0; i < n - 1; i++) {
            IndexedOp idxOp = flatOps.get(i);
            if (!idxOp.instrAddr().equals(prevInstr)) {
                aLocExprHashMap.keySet().removeIf(aloc -> aloc.getRegion().isUnique());
                tmpEnv = new AbsEnv(idxOp.incomingEnv());
                prevInstr = idxOp.instrAddr();
            }
            if (!inCone[i]) {
                continue;
            }
            visit(idxOp.op(), tmpEnv);
            if (blockUnsupported) {
                return;
            }
        }
        if (n >= 2 && !lastIndexed.instrAddr().equals(flatOps.get(n - 2).instrAddr())) {
            aLocExprHashMap.keySet().removeIf(aloc -> aloc.getRegion().isUnique());
        }
    }

    private void runBackwardConeOfInfluence(
            List<IndexedOp> flatOps,
            KSet[] loadPtrKSets,
            int[] loadSizes,
            KSet[] storePtrKSets,
            int[] storeSizes,
            boolean[] inCone) {
        int n = flatOps.size();
        PcodeOp trailingCbranch = flatOps.get(n - 1).op();
        Varnode condVarnode = trailingCbranch.getInput(1);

        List<ALoc> liveALocs = new ArrayList<>();
        if (condVarnode != null && !condVarnode.isConstant()) {
            ALoc condALoc = ALoc.getALoc(condVarnode);
            if (condALoc != null) {
                liveALocs.add(condALoc);
            }
        }
        List<MemoryAccess> liveMemoryLoads = new ArrayList<>();

        Address currentInstr = flatOps.get(n - 1).instrAddr();
        for (int i = n - 2; i >= 0; i--) {
            IndexedOp idxOp = flatOps.get(i);
            if (!idxOp.instrAddr().equals(currentInstr)) {
                liveALocs.removeIf(aloc -> aloc.getRegion().isUnique());
                currentInstr = idxOp.instrAddr();
            }

            PcodeOp op = idxOp.op();
            int opcode = op.getOpcode();

            if (opcode == PcodeOp.STORE) {
                KSet storePtr = storePtrKSets[i];
                int storeBytes = storeSizes[i];
                if (!mayStoreAliasAnyLoad(storePtr, storeBytes, liveMemoryLoads)) {
                    inCone[i] = false;
                    continue;
                }
                ALoc definiteTarget = resolveDefiniteStoreTarget(storePtr, storeBytes);
                if (definiteTarget == null) {
                    OpcodeClassification storeCls = PcodeSupportInventory.classifySolverOp(
                            PcodeOp.STORE, false, false);
                    markUnsupported(
                            storeCls.diagnosticCode() != null
                                    ? storeCls.diagnosticCode()
                                    : DiagnosticCode.SOLVER_NON_DECISIVE,
                            "Non-singleton STORE inside constraint cone of influence",
                            formatAddress(idxOp.instrAddr()));
                    return;
                }
                inCone[i] = true;
                // Definite singleton STORE inside COI: kill exact-covered singleton loads, add inputs
                removeCoveredSingletonLoads(definiteTarget, liveMemoryLoads);
                addInputALocs(op, 1, liveALocs);
                addInputALocs(op, 2, liveALocs);
                continue;
            }

            // Control-flow and side-effecting ops cannot be sliced away by value-only COI
            if (isControlOrSideEffectOp(opcode)) {
                OpcodeClassification cls = PcodeSupportInventory.classifySolverOp(opcode, true, false);
                markUnsupported(
                        cls.diagnosticCode() != null
                                ? cls.diagnosticCode()
                                : DiagnosticCode.SOLVER_NON_DECISIVE,
                        "Unsupported P-code opcode in constraint solver",
                        cls.mnemonic() + " @ " + formatAddress(idxOp.instrAddr()));
                return;
            }

            Varnode dst = op.getOutput();
            ALoc dstALoc = dst != null ? ALoc.getALoc(dst) : null;
            boolean dstLive = dstALoc != null && overlapsAny(dstALoc, liveALocs);
            if (!dstLive) {
                inCone[i] = false;
                continue;
            }

            OpcodeClassification cls = PcodeSupportInventory.classifySolverOp(opcode, true, false);
            if (cls.category() == Category.UNSUPPORTED || cls.category() == Category.UNKNOWN) {
                markUnsupported(
                        cls.diagnosticCode() != null
                                ? cls.diagnosticCode()
                                : DiagnosticCode.SOLVER_NON_DECISIVE,
                        "Unsupported P-code opcode in constraint solver",
                        cls.mnemonic() + " @ " + formatAddress(idxOp.instrAddr()));
                return;
            }

            inCone[i] = true;
            killCoveredALocs(dstALoc, liveALocs);
            if (opcode == PcodeOp.LOAD) {
                addInputALocs(op, 1, liveALocs);
                KSet loadPtr = loadPtrKSets[i];
                boolean readOnly = isReadOnlyGlobalLoad(loadPtr, loadSizes[i]);
                liveMemoryLoads.add(new MemoryAccess(loadPtr, loadSizes[i], readOnly));
            } else {
                for (int inIdx = 0; inIdx < op.getNumInputs(); inIdx++) {
                    addInputALocs(op, inIdx, liveALocs);
                }
            }
        }
    }

    private static boolean isControlOrSideEffectOp(int opcode) {
        return switch (opcode) {
            case PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND,
                    PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.RETURN,
                    PcodeOp.CALLOTHER, PcodeOp.UNIMPLEMENTED,
                    PcodeOp.NEW, PcodeOp.CPOOLREF, PcodeOp.SEGMENTOP -> true;
            default -> {
                OpcodeClassification cls = PcodeSupportInventory.classifySolverOp(opcode, true, false);
                yield cls.category() == Category.UNKNOWN;
            }
        };
    }

    private boolean mayStoreAliasAnyLoad(
            KSet storePtr, int storeBytes, List<MemoryAccess> liveLoads) {
        if (liveLoads.isEmpty()) {
            return false;
        }
        for (MemoryAccess load : liveLoads) {
            if (load.readOnlyGlobal()) {
                continue;
            }
            if (mayPtrAccessOverlap(storePtr, storeBytes, load.ptrKSet(), load.byteLen())) {
                return true;
            }
        }
        return false;
    }

    private boolean mayPtrAccessOverlap(
            KSet storePtr, int storeBytes, KSet loadPtr, int loadBytes) {
        if (storePtr == null || loadPtr == null
                || !storePtr.isNormal() || !loadPtr.isNormal()) {
            return true;
        }
        int sLen = Math.max(1, storeBytes);
        int lLen = Math.max(1, loadBytes);
        for (AbsVal sVal : storePtr) {
            if (isOpaquePointerVal(sVal, storePtr.getBits())) {
                return true;
            }
            for (AbsVal lVal : loadPtr) {
                if (isOpaquePointerVal(lVal, loadPtr.getBits())) {
                    return true;
                }
                if (sVal.getRegion().equals(lVal.getRegion())) {
                    long sBegin = sVal.getValue();
                    long sEnd = sBegin + sLen;
                    long lBegin = lVal.getValue();
                    long lEnd = lBegin + lLen;
                    if (sBegin < lEnd && lBegin < sEnd) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private boolean isOpaquePointerVal(AbsVal val, int bits) {
        if (val.isBigVal() || val.getRegion().isExternal()) {
            return true;
        }
        return !Utils.adjustLocalAbsVal(val, context, bits).isEmpty();
    }

    private boolean isReadOnlyGlobalLoad(KSet loadPtr, int loadBytes) {
        if (loadPtr == null || !loadPtr.isNormal() || !loadPtr.isSingleton()) {
            return false;
        }
        AbsVal ptr = loadPtr.iterator().next();
        if (ptr.isBigVal() || !ptr.getRegion().isGlobal()) {
            return false;
        }
        ALoc loc = ALoc.getALoc(ptr.getRegion(), ptr.getValue(), Math.max(1, loadBytes));
        return loc.isGlobalReadable() && !loc.isGlobalWritable();
    }

    private ALoc resolveDefiniteStoreTarget(KSet dstPtrKSet, int storeBytes) {
        if (dstPtrKSet == null || !dstPtrKSet.isNormal() || !dstPtrKSet.isSingleton()) {
            return null;
        }
        AbsVal ptr = dstPtrKSet.iterator().next();
        if (ptr.isBigVal() || ptr.getRegion().isExternal()) {
            return null;
        }
        if (!Utils.adjustLocalAbsVal(ptr, context, dstPtrKSet.getBits()).isEmpty()) {
            return null;
        }
        ALoc ptrALoc = ALoc.getALoc(ptr.getRegion(), ptr.getValue(), Math.max(1, storeBytes));
        if (!ptrALoc.isGlobalWritable() && !ptrALoc.getRegion().isLocal() && !ptrALoc.getRegion().isHeap()) {
            return null;
        }
        return ptrALoc;
    }

    private void removeCoveredSingletonLoads(ALoc storeLoc, List<MemoryAccess> liveLoads) {
        Iterator<MemoryAccess> it = liveLoads.iterator();
        while (it.hasNext()) {
            MemoryAccess load = it.next();
            if (load.ptrKSet() == null || !load.ptrKSet().isNormal() || !load.ptrKSet().isSingleton()) {
                continue;
            }
            AbsVal lPtr = load.ptrKSet().iterator().next();
            if (lPtr.isBigVal() || !storeLoc.getRegion().equals(lPtr.getRegion())) {
                continue;
            }
            long lBegin = lPtr.getValue();
            long lEnd = lBegin + Math.max(1, load.byteLen());
            long sBegin = storeLoc.getBegin();
            long sEnd = sBegin + storeLoc.getLen();
            if (sBegin <= lBegin && sEnd >= lEnd) {
                it.remove();
            }
        }
    }

    private static void addInputALocs(PcodeOp op, int inputIndex, List<ALoc> liveALocs) {
        if (inputIndex >= op.getNumInputs()) {
            return;
        }
        Varnode v = op.getInput(inputIndex);
        if (v == null || v.isConstant()) {
            return;
        }
        ALoc loc = ALoc.getALoc(v);
        if (loc != null && !liveALocs.contains(loc)) {
            liveALocs.add(loc);
        }
    }

    private static boolean overlapsAny(ALoc target, List<ALoc> liveALocs) {
        for (ALoc live : liveALocs) {
            if (alocsOverlap(target, live)) {
                return true;
            }
        }
        return false;
    }

    private static void killCoveredALocs(ALoc written, List<ALoc> liveALocs) {
        long wBegin = written.getBegin();
        long wEnd = wBegin + written.getLen();
        liveALocs.removeIf(live -> written.getRegion().equals(live.getRegion())
                && wBegin <= live.getBegin()
                && wEnd >= live.getBegin() + live.getLen());
    }

    private static boolean alocsOverlap(ALoc a, ALoc b) {
        if (a == null || b == null || !a.getRegion().equals(b.getRegion())) {
            return false;
        }
        long aBegin = a.getBegin();
        long aEnd = aBegin + a.getLen();
        long bBegin = b.getBegin();
        long bEnd = bBegin + b.getLen();
        return aBegin < bEnd && bBegin < aEnd;
    }

    private void markUnsupported(DiagnosticCode code, String message, String detail) {
        this.blockUnsupported = true;
        this.blockDiagnostics.add(new DiagnosticTemplate(
                code != null ? code : DiagnosticCode.SOLVER_NON_DECISIVE,
                DiagnosticSeverity.WARNING,
                message,
                detail));
    }

    @SuppressWarnings("unchecked")
    private SolverOutcome solveBoolExprBound(ALoc aLoc, BoolExpr boolExpr, Map<ALoc, Interval> aLocBoundMap) {
        boolean hasTrue = false;
        boolean hasFalse = false;

        optimize.Push();
        try {
            optimize.Add(z3Ctx.mkEq(boolExpr, z3Ctx.mkTrue()));
            Status status = optimize.Check();
            if (status == Status.UNKNOWN) {
                return classifyUnknownStatus(optimize.getReasonUnknown());
            }
            if (status == Status.SATISFIABLE) {
                hasTrue = true;
            }
        } finally {
            optimize.Pop();
        }

        optimize.Push();
        try {
            optimize.Add(z3Ctx.mkEq(boolExpr, z3Ctx.mkFalse()));
            Status status = optimize.Check();
            if (status == Status.UNKNOWN) {
                return classifyUnknownStatus(optimize.getReasonUnknown());
            }
            if (status == Status.SATISFIABLE) {
                hasFalse = true;
            }
        } finally {
            optimize.Pop();
        }

        Interval res;
        if (hasTrue && !hasFalse) {
            res = Interval.TRUE;
        } else if (!hasTrue && hasFalse) {
            res = Interval.FALSE;
        } else {
            res = Interval.UNKNOWN;
        }
        Logging.debug("Found " + aLoc + "@" + boolExpr + ": " + res);
        aLocBoundMap.put(aLoc, res);
        return (hasTrue ^ hasFalse) ? SolverOutcome.SAT_PRUNED : SolverOutcome.SAT_NO_REFINEMENT;
    }

    private long getDefaultUpperBound(ALoc aLoc) {
        if (aLoc.getLen() > 8) {
            throw new IllegalArgumentException("Expected <= 8 byte ALoc, got " + aLoc.getLen());
        }
        if (aLoc.isFlag()) {
            return 1L;
        }
        int bits = aLoc.getLen() * 8;
        return bits == 64 ? Long.MAX_VALUE : (1L << (bits - 1)) - 1;
    }

    private long getDefaultLowerBound(ALoc aLoc) {
        if (aLoc.getLen() > 8) {
            throw new IllegalArgumentException("Expected <= 8 byte ALoc, got " + aLoc.getLen());
        }
        if (aLoc.isFlag()) {
            return 0L;
        }
        int bits = aLoc.getLen() * 8;
        return bits == 64 ? Long.MIN_VALUE : -(1L << (bits - 1));
    }

    private BigInteger getDefaultUpperBoundBig(ALoc aLoc) {
        if (aLoc.isFlag()) {
            return BigInteger.ONE;
        }
        int bits = aLoc.getLen() * 8;
        return BigInteger.ONE.shiftLeft(bits - 1).subtract(BigInteger.ONE);
    }

    private BigInteger getDefaultLowerBoundBig(ALoc aLoc) {
        if (aLoc.isFlag()) {
            return BigInteger.ZERO;
        }
        int bits = aLoc.getLen() * 8;
        return BigInteger.ONE.shiftLeft(bits - 1).negate();
    }

    private static BigInteger extractIntNumBound(Handle<IntSort> handle, BigInteger fallback) {
        if (handle == null) {
            return fallback;
        }
        Expr<IntSort> valueExpr = handle.getValue();
        if (valueExpr instanceof IntNum intNum) {
            return intNum.getBigInteger();
        }
        return fallback;
    }

    @SuppressWarnings("unchecked")
    private SolverOutcome solveBVExprBound(
            ALoc aLoc, BitVecExpr bitVecExpr, Map<ALoc, Interval> aLocBoundMap) {
        BigInteger defaultUpper = BigInteger.valueOf(getDefaultUpperBound(aLoc));
        BigInteger defaultLower = BigInteger.valueOf(getDefaultLowerBound(aLoc));
        BigInteger upper = defaultUpper;
        BigInteger lower = defaultLower;

        optimize.Push();
        try {
            Handle<IntSort> maxHandle = optimize.MkMaximize(z3Ctx.mkBV2Int(bitVecExpr, true));
            Status status = optimize.Check();
            if (status == Status.SATISFIABLE) {
                upper = extractIntNumBound(maxHandle, defaultUpper);
                Logging.debug("[SAT] Found upper bound for " + aLoc + "@" + bitVecExpr + ": "
                        + upper.toString(16));
            } else if (status == Status.UNKNOWN) {
                SolverOutcome outcome = classifyUnknownStatus(optimize.getReasonUnknown());
                if (outcome == SolverOutcome.TIMEOUT) {
                    return SolverOutcome.TIMEOUT;
                }
            }
        } finally {
            optimize.Pop();
        }

        optimize.Push();
        try {
            Handle<IntSort> minHandle = optimize.MkMinimize(z3Ctx.mkBV2Int(bitVecExpr, true));
            Status status = optimize.Check();
            if (status == Status.SATISFIABLE) {
                lower = extractIntNumBound(minHandle, defaultLower);
                Logging.debug("[SAT] Found lower bound for " + aLoc + "@" + bitVecExpr + ": "
                        + lower.toString(16));
            } else if (status == Status.UNKNOWN) {
                SolverOutcome outcome = classifyUnknownStatus(optimize.getReasonUnknown());
                if (outcome == SolverOutcome.TIMEOUT) {
                    return SolverOutcome.TIMEOUT;
                }
            }
        } finally {
            optimize.Pop();
        }

        Interval res;
        if (lower.compareTo(BigInteger.valueOf(Long.MIN_VALUE)) >= 0
                && upper.compareTo(BigInteger.valueOf(Long.MAX_VALUE)) <= 0) {
            res = Interval.of(lower.longValue(), upper.longValue());
        } else {
            res = Interval.of(lower, upper);
        }
        Logging.debug("Found " + aLoc + "@" + bitVecExpr + ": " + res);
        aLocBoundMap.put(aLoc, res);
        boolean refined = lower.compareTo(defaultLower) > 0 || upper.compareTo(defaultUpper) < 0;
        return refined ? SolverOutcome.SAT_PRUNED : SolverOutcome.SAT_NO_REFINEMENT;
    }

    @SuppressWarnings("unchecked")
    private SolverOutcome solveBVExprBoundBig(
            ALoc aLoc, BitVecExpr bitVecExpr, Map<ALoc, Interval> aLocBoundMap) {
        BigInteger defaultUpperBig = getDefaultUpperBoundBig(aLoc);
        BigInteger defaultLowerBig = getDefaultLowerBoundBig(aLoc);
        BigInteger upperBoundBig = defaultUpperBig;
        BigInteger lowerBoundBig = defaultLowerBig;

        optimize.Push();
        try {
            Handle<IntSort> maxHandle = optimize.MkMaximize(z3Ctx.mkBV2Int(bitVecExpr, true));
            Status status = optimize.Check();
            if (status == Status.SATISFIABLE) {
                upperBoundBig = extractIntNumBound(maxHandle, defaultUpperBig);
                Logging.debug("[SAT] Found upper bound for " + aLoc + "@" + bitVecExpr + ": "
                        + upperBoundBig.toString(16));
            } else if (status == Status.UNKNOWN) {
                SolverOutcome outcome = classifyUnknownStatus(optimize.getReasonUnknown());
                if (outcome == SolverOutcome.TIMEOUT) {
                    return SolverOutcome.TIMEOUT;
                }
            }
        } finally {
            optimize.Pop();
        }

        optimize.Push();
        try {
            Handle<IntSort> minHandle = optimize.MkMinimize(z3Ctx.mkBV2Int(bitVecExpr, true));
            Status status = optimize.Check();
            if (status == Status.SATISFIABLE) {
                lowerBoundBig = extractIntNumBound(minHandle, defaultLowerBig);
                Logging.debug("[SAT] Found lower bound for " + aLoc + "@" + bitVecExpr + ": "
                        + lowerBoundBig.toString(16));
            } else if (status == Status.UNKNOWN) {
                SolverOutcome outcome = classifyUnknownStatus(optimize.getReasonUnknown());
                if (outcome == SolverOutcome.TIMEOUT) {
                    return SolverOutcome.TIMEOUT;
                }
            }
        } finally {
            optimize.Pop();
        }

        Interval res = Interval.of(lowerBoundBig, upperBoundBig);
        Logging.debug("Found " + aLoc + "@" + bitVecExpr + ": " + res);
        aLocBoundMap.put(aLoc, res);
        boolean refined = lowerBoundBig.compareTo(defaultLowerBig) > 0
                || upperBoundBig.compareTo(defaultUpperBig) < 0;
        return refined ? SolverOutcome.SAT_PRUNED : SolverOutcome.SAT_NO_REFINEMENT;
    }

    /**
     * Legacy compatibility overload solving bounds without explicit target pruning.
     */
    public Map<ALoc, Interval> solveBounds() {
        if (legacyCbranchOp == null || legacyCbranchOp.getSeqnum() == null) {
            return Collections.emptyMap();
        }
        return solveBounds(legacyCbranchOp.getSeqnum().getTarget(), legacyCondition);
    }

    /**
     * Solves interval bounds at {@code address} for {@code condition} without target pruning.
     */
    public Map<ALoc, Interval> solveBounds(Address address, boolean condition) {
        return solveWithResult(address, condition, null).getBounds();
    }

    /**
     * Solves interval bounds at {@code address} for {@code condition} pruned to non-TOP
     * {@link Global}-region {@link ALoc}s in {@code targetEnv}.
     */
    public Map<ALoc, Interval> solveBounds(Address address, boolean condition, AbsEnv targetEnv) {
        return solveWithResult(address, condition, targetEnv).getBounds();
    }

    /**
     * Solves the branch condition at {@code address} without {@code targetEnv} pruning.
     */
    public SolverResult solveWithResult(Address address, boolean condition) {
        return solveWithResult(address, condition, null);
    }

    /**
     * Solves the branch condition at {@code address} and returns a 7-state {@link SolverResult},
     * enforcing disabled state, circuit-breaker, bounded LRU caching, cumulative solver budget,
     * {@code optimize.Check()} pre-check, {@code IntNum.getBigInteger()} bound extraction,
     * non-TOP {@link Global}-region target pruning, and per-context diagnostic re-stamping (§6.4).
     */
    public SolverResult solveWithResult(Address address, boolean condition, AbsEnv targetEnv) {
        if (!isZ3Enabled()) {
            return SolverResult.disabled();
        }
        if (closed || z3Ctx == null || optimize == null) {
            return emitAndReturn(
                    SolverResult.of(SolverOutcome.ERROR, Collections.emptyMap(), List.of(
                            new DiagnosticTemplate(DiagnosticCode.SOLVER_NON_DECISIVE,
                                    DiagnosticSeverity.WARNING,
                                    "ConstraintSolver queried after close",
                                    formatAddress(address)))),
                    address, null, null);
        }

        ContextId queryingContextId = toContextId(context);
        Function fn = context != null ? context.getFunction() : null;
        if (fn == null && address != null && GlobalState.flatAPI != null) {
            fn = GlobalState.flatAPI.getFunctionContaining(address);
        }
        FunctionId fnId = blockFunctionId != null ? blockFunctionId : toFunctionId(fn);
        NativeInstrId instrId = toNativeInstrId(address);
        String addrKey = instrId != null ? instrId.canonicalKey() : formatAddress(address);
        SiteKey siteKey = new SiteKey(queryingContextId, addrKey);

        if (runState.isCircuitOpen(siteKey)) {
            SolverResult tripped = SolverResult.of(
                    SolverOutcome.TIMEOUT,
                    Collections.emptyMap(),
                    List.of(new DiagnosticTemplate(
                            DiagnosticCode.SOLVER_NON_DECISIVE,
                            DiagnosticSeverity.WARNING,
                            "Solver circuit breaker tripped after repeated failures",
                            addrKey)));
            return emitAndReturn(tripped, address, queryingContextId, fnId);
        }

        PcodeOp[] opCodes = fetchInstructionOps(address);
        if (opCodes == null || opCodes.length == 0
                || opCodes[opCodes.length - 1].getOpcode() != PcodeOp.CBRANCH) {
            Logging.error("Last pcode in instruction is not CBRANCH!");
            SolverResult errResult = SolverResult.of(
                    SolverOutcome.ERROR,
                    Collections.emptyMap(),
                    List.of(new DiagnosticTemplate(
                            DiagnosticCode.SOLVER_NON_DECISIVE,
                            DiagnosticSeverity.WARNING,
                            "Target instruction does not end with CBRANCH",
                            addrKey)));
            runState.recordOutcome(siteKey, SolverOutcome.ERROR);
            return emitAndReturn(errResult, address, queryingContextId, fnId);
        }

        SolverCacheKey cacheKey = initializedFromBlock
                ? new SolverCacheKey(
                        fnId,
                        addrKey,
                        condition,
                        blockCfgGeneration,
                        buildConfigDigest(),
                        blockInEnvs,
                        targetEnv != null)
                : null;

        if (cacheKey != null) {
            SolverResult cached = runState.getCached(cacheKey);
            if (cached != null) {
                SolverResult hit = cached.asCacheHit();
                return emitAndReturn(hit, address, queryingContextId, fnId);
            }
        }

        if (blockUnsupported) {
            SolverResult unsupResult = SolverResult.of(
                    SolverOutcome.UNSUPPORTED,
                    Collections.emptyMap(),
                    blockDiagnostics.isEmpty()
                            ? List.of(new DiagnosticTemplate(
                                    DiagnosticCode.SOLVER_NON_DECISIVE,
                                    DiagnosticSeverity.WARNING,
                                    "Unsupported P-code construct in constraint block",
                                    addrKey))
                            : blockDiagnostics);
            if (cacheKey != null) {
                runState.putCached(cacheKey, unsupResult);
            }
            runState.recordOutcome(siteKey, SolverOutcome.UNSUPPORTED);
            return emitAndReturn(unsupResult, address, queryingContextId, fnId);
        }

        long usedMs = runState.getCumulativeSolverMs();
        if (usedMs >= totalBudgetMs) {
            SolverResult budgetResult = SolverResult.of(
                    SolverOutcome.TIMEOUT,
                    Collections.emptyMap(),
                    List.of(new DiagnosticTemplate(
                            DiagnosticCode.SOLVER_NON_DECISIVE,
                            DiagnosticSeverity.WARNING,
                            "Cumulative solver_total_ms budget exhausted",
                            usedMs + " ms >= " + totalBudgetMs + " ms")));
            runState.recordOutcome(siteKey, SolverOutcome.TIMEOUT);
            return emitAndReturn(budgetResult, address, queryingContextId, fnId);
        }

        long remainingTotalMs = totalBudgetMs == Long.MAX_VALUE
                ? Long.MAX_VALUE
                : Math.max(1L, totalBudgetMs - usedMs);
        long effectiveTimeoutMs = Math.min(queryTimeoutMs, remainingTotalMs);
        applyTimeoutParam(effectiveTimeoutMs);

        long startNanos = System.nanoTime();
        SolverResult result;
        try {
            result = executeZ3Query(address, opCodes[opCodes.length - 1], condition, targetEnv);
        } catch (Z3Exception z3e) {
            Logging.error("Z3 exception during constraint solving @ " + addrKey + ": " + z3e.getMessage());
            result = SolverResult.of(
                    SolverOutcome.ERROR,
                    Collections.emptyMap(),
                    List.of(new DiagnosticTemplate(
                            DiagnosticCode.SOLVER_NON_DECISIVE,
                            DiagnosticSeverity.WARNING,
                            "Z3 solver error",
                            z3e.getMessage())));
        } catch (RuntimeException re) {
            Logging.error("Runtime exception during constraint solving @ " + addrKey + ": " + re.getMessage());
            result = SolverResult.of(
                    SolverOutcome.ERROR,
                    Collections.emptyMap(),
                    List.of(new DiagnosticTemplate(
                            DiagnosticCode.SOLVER_NON_DECISIVE,
                            DiagnosticSeverity.WARNING,
                            "Unexpected constraint solver error",
                            re.getMessage())));
        } finally {
            long elapsedMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
            runState.addElapsedMs(elapsedMs);
        }

        runState.recordOutcome(siteKey, result.getOutcome());
        if (cacheKey != null && result.getOutcome().isDeterministicCacheable()) {
            runState.putCached(cacheKey, result);
        }
        return emitAndReturn(result, address, queryingContextId, fnId);
    }

    @SuppressWarnings("unchecked")
    private SolverResult executeZ3Query(
            Address address, PcodeOp cbranchPcode, boolean condition, AbsEnv targetEnv) {
        Logging.debug("Solving bounds at: " + address + " with condition " + condition);
        Logging.debug(cbranchPcode.toString());
        Varnode conditionVarnode = cbranchPcode.getInput(1);
        BoolExpr conditionExpr = getBoolExprUse(conditionVarnode);
        BoolExpr targetExpr = z3Ctx.mkEq(conditionExpr, z3Ctx.mkBool(condition));

        Map<ALoc, Interval> aLocBoundMap = new LinkedHashMap<>();
        optimize.Push();
        try {
            addConstraint(targetExpr);
            Status preStatus = optimize.Check();
            if (preStatus == Status.UNSATISFIABLE) {
                return SolverResult.of(SolverOutcome.UNSAT, Collections.emptyMap());
            }
            if (preStatus != Status.SATISFIABLE) {
                return classifyNonSatStatus(preStatus, optimize.getReasonUnknown(), address);
            }

            boolean anyRefined = false;
            for (Map.Entry<ALoc, Expr> entry : aLocExprHashMap.entrySet()) {
                ALoc aLoc = entry.getKey();
                if (aLoc.getRegion().isUnique()) {
                    continue;
                }
                if (targetEnv != null && !isTargetEligibleForPruning(aLoc, targetEnv)) {
                    continue;
                }
                Expr<?> expr = entry.getValue();
                SolverOutcome varOutcome;
                if (expr.isBool()) {
                    varOutcome = solveBoolExprBound(aLoc, (BoolExpr) expr, aLocBoundMap);
                } else if (expr.isBV()) {
                    if (aLoc.getLen() <= 8) {
                        varOutcome = solveBVExprBound(aLoc, (BitVecExpr) expr, aLocBoundMap);
                    } else {
                        varOutcome = solveBVExprBoundBig(aLoc, (BitVecExpr) expr, aLocBoundMap);
                    }
                } else {
                    continue;
                }

                if (varOutcome == SolverOutcome.TIMEOUT) {
                    return SolverResult.of(
                            SolverOutcome.TIMEOUT,
                            Collections.emptyMap(),
                            List.of(new DiagnosticTemplate(
                                    DiagnosticCode.SOLVER_NON_DECISIVE,
                                    DiagnosticSeverity.WARNING,
                                    "Z3 solver timed out during bound optimization",
                                    formatAddress(address))));
                }
                if (varOutcome == SolverOutcome.SAT_PRUNED) {
                    anyRefined = true;
                }
            }
            SolverOutcome outcome = anyRefined
                    ? SolverOutcome.SAT_PRUNED
                    : SolverOutcome.SAT_NO_REFINEMENT;
            return SolverResult.of(outcome, aLocBoundMap);
        } finally {
            optimize.Pop();
        }
    }

    /**
     * Classifies a non-{@code SATISFIABLE} Z3 {@link Status} into {@link SolverOutcome#TIMEOUT},
     * {@link SolverOutcome#UNSAT}, {@link SolverOutcome#UNKNOWN}, or {@link SolverOutcome#ERROR}.
     */
    public SolverResult classifyNonSatStatus(Status status, String reasonUnknown, Address address) {
        if (status == Status.UNSATISFIABLE) {
            return SolverResult.of(SolverOutcome.UNSAT, Collections.emptyMap());
        }
        if (status == Status.UNKNOWN) {
            SolverOutcome outcome = classifyUnknownStatus(reasonUnknown);
            String msg = outcome == SolverOutcome.TIMEOUT
                    ? "Z3 solver timed out"
                    : "Z3 solver returned unknown";
            String detail = (reasonUnknown != null && !reasonUnknown.isBlank())
                    ? reasonUnknown + " @ " + formatAddress(address)
                    : formatAddress(address);
            return SolverResult.of(
                    outcome,
                    Collections.emptyMap(),
                    List.of(new DiagnosticTemplate(
                            DiagnosticCode.SOLVER_NON_DECISIVE,
                            DiagnosticSeverity.WARNING,
                            msg,
                            detail)));
        }
        return SolverResult.of(
                SolverOutcome.ERROR,
                Collections.emptyMap(),
                List.of(new DiagnosticTemplate(
                        DiagnosticCode.SOLVER_NON_DECISIVE,
                        DiagnosticSeverity.WARNING,
                        "Unexpected Z3 status",
                        String.valueOf(status) + " @ " + formatAddress(address))));
    }

    private static SolverOutcome classifyUnknownStatus(String reasonUnknown) {
        if (Context.isTaskCancelled() || Thread.currentThread().isInterrupted()) {
            return SolverOutcome.TIMEOUT;
        }
        if (reasonUnknown != null) {
            String lower = reasonUnknown.toLowerCase(java.util.Locale.ROOT);
            if (lower.contains("timeout") || lower.contains("canceled") || lower.contains("interrupted")) {
                return SolverOutcome.TIMEOUT;
            }
        }
        return SolverOutcome.UNKNOWN;
    }

    private static boolean isTargetEligibleForPruning(ALoc aLoc, AbsEnv targetEnv) {
        KSet kSet = targetEnv.get(aLoc);
        if (kSet == null || kSet.isTop() || kSet.isUninitialized() || !kSet.isNormal()) {
            return false;
        }
        for (AbsVal val : kSet) {
            if (val.getRegion().isGlobal()) {
                return true;
            }
        }
        return false;
    }

    private SolverResult emitAndReturn(
            SolverResult result, Address address, ContextId contextId, FunctionId fnId) {
        if (runSession != null && !result.isDisabled() && !result.getDiagnosticTemplates().isEmpty()) {
            result.emitDiagnosticsForContext(
                    runSession.getDiagnosticCollector(),
                    contextId,
                    fnId,
                    toNativeInstrId(address));
        }
        return result;
    }

    private String buildConfigDigest() {
        boolean writableImageBytes = runSession == null || runSession.isWritableGlobalsImageBytes();
        int k = 50;
        if (runSession != null && runSession.getEffectiveConfig() != null) {
            AnalysisSettings analysis = runSession.getEffectiveConfig().analysis();
            if (analysis != null && analysis.k() != null) {
                k = analysis.k();
            }
        } else if (GlobalState.config != null) {
            k = GlobalState.config.getK();
        }
        return "q=" + queryTimeoutMs + ";mem=" + memoryLimitMiB
                + ";w=" + writableImageBytes + ";k=" + k;
    }

    private static long resolveCfgGeneration(Function fn) {
        if (fn == null || GlobalState.flatAPI == null || fn.getEntryPoint() == null) {
            return 0L;
        }
        try {
            return CFG.getCFG(fn).getGeneration();
        } catch (RuntimeException ignored) {
            return 0L;
        }
    }

    private static FunctionId toFunctionId(Function fn) {
        if (fn == null || fn.getEntryPoint() == null) {
            return null;
        }
        Address entry = fn.getEntryPoint();
        AddressSpace spaceObj = entry.getAddressSpace();
        String space = (spaceObj != null && spaceObj.getName() != null && !spaceObj.getName().isBlank())
                ? spaceObj.getName()
                : "ram";
        return new FunctionId(space, "0x" + Long.toHexString(entry.getOffset()));
    }

    private static ContextId toContextId(Context ctx) {
        if (ctx == null) {
            return null;
        }
        FunctionId fnId = toFunctionId(ctx.getFunction());
        if (fnId == null) {
            return null;
        }
        long[] cs = ctx.getCallString();
        List<String> hex = new ArrayList<>();
        if (cs != null) {
            for (long addr : cs) {
                if (addr != 0L) {
                    hex.add("0x" + Long.toHexString(addr));
                }
            }
        }
        return new ContextId(fnId, hex);
    }

    private static NativeInstrId toNativeInstrId(Address address) {
        if (address == null) {
            return null;
        }
        return FrozenPcodeView.nativeInstrId(address);
    }

    private static String formatAddress(Address address) {
        return address != null ? address.toString() : "null";
    }

    public void printBoundMap(Map<ALoc, Interval> map) {
        for (Map.Entry<ALoc, Interval> entry : map.entrySet()) {
            ALoc aloc = entry.getKey();
            Logging.debug(aloc + "@" + aLocExprHashMap.get(aloc) + ": " + entry.getValue());
        }
    }

    public BoolExpr[] getConstraints() {
        return optimize.getAssertions();
    }

    public Optimize getOptimize() {
        return optimize;
    }

    public Map<ALoc, Expr> getALocExprHashMap() {
        return aLocExprHashMap;
    }

    private void invalidateOverlapping(ALoc written) {
        if (written == null || aLocExprHashMap.isEmpty()) {
            return;
        }
        aLocExprHashMap.keySet().removeIf(existing -> alocsOverlap(existing, written));
    }

    private BoolExpr getBoolExprDef(ALoc aloc) {
        invalidateOverlapping(aloc);
        BoolExpr res = z3Ctx.mkBoolConst("bool_" + symbolNum);
        aLocExprHashMap.put(aloc, res);
        symbolNum++;
        return res;
    }

    private BoolExpr getBoolExprDef(Varnode varnode) {
        if (varnode.isConstant()) {
            return varnode.getOffset() == 0 ? z3Ctx.mkFalse() : z3Ctx.mkTrue();
        }
        ALoc aloc = ALoc.getALoc(varnode);
        return getBoolExprDef(aloc);
    }

    @SuppressWarnings("unchecked")
    private BoolExpr getBoolExprUse(ALoc aloc) {
        Expr<?> expr = aLocExprHashMap.get(aloc);
        if (expr != null) {
            if (expr.isBV()) {
                BoolExpr res = getBoolExprDef(aloc);
                addConstraint(z3Ctx.mkIff(
                        z3Ctx.mkEq(expr, z3Ctx.mkBV(1, aloc.getLen() * 8)),
                        z3Ctx.mkEq(res, z3Ctx.mkTrue())));
                addConstraint(z3Ctx.mkIff(
                        z3Ctx.mkEq(expr, z3Ctx.mkBV(0, aloc.getLen() * 8)),
                        z3Ctx.mkEq(res, z3Ctx.mkFalse())));
                return res;
            }
            return (BoolExpr) expr;
        }
        return getBoolExprDef(aloc);
    }

    private BoolExpr getBoolExprUse(Varnode varnode) {
        if (varnode.isConstant()) {
            return varnode.getOffset() == 0 ? z3Ctx.mkBool(false) : z3Ctx.mkBool(true);
        }
        ALoc aloc = ALoc.getALoc(varnode);
        return getBoolExprUse(aloc);
    }

    private BitVecExpr getBVExprDef(ALoc aloc) {
        invalidateOverlapping(aloc);
        BitVecExpr res = z3Ctx.mkBVConst("bv_" + symbolNum, aloc.getLen() * 8);
        aLocExprHashMap.put(aloc, res);
        symbolNum++;
        return res;
    }

    private BitVecExpr getBVExprDef(Varnode varnode) {
        if (varnode.isConstant()) {
            return makeConstantBV(varnode);
        }
        ALoc aloc = ALoc.getALoc(varnode);
        return getBVExprDef(aloc);
    }

    @SuppressWarnings("unchecked")
    private BitVecExpr getBVExprUse(ALoc aloc) {
        Expr<?> expr = aLocExprHashMap.get(aloc);
        if (expr != null) {
            if (expr.isBool()) {
                BitVecExpr res = getBVExprDef(aloc);
                addConstraint(z3Ctx.mkIff(
                        z3Ctx.mkEq(expr, z3Ctx.mkTrue()),
                        z3Ctx.mkEq(res, z3Ctx.mkBV(1, aloc.getLen() * 8))));
                addConstraint(z3Ctx.mkIff(
                        z3Ctx.mkEq(expr, z3Ctx.mkFalse()),
                        z3Ctx.mkEq(res, z3Ctx.mkBV(0, aloc.getLen() * 8))));
                return res;
            }
            return (BitVecExpr) expr;
        }
        BitVecExpr sliced = findEnclosingBVExprSlice(aloc);
        if (sliced != null) {
            return sliced;
        }
        return getBVExprDef(aloc);
    }

    private BitVecExpr findEnclosingBVExprSlice(ALoc aloc) {
        if (aloc == null || aloc.getLen() <= 0 || aLocExprHashMap.isEmpty()) {
            return null;
        }
        long aBegin = aloc.getBegin();
        long aEnd = aBegin + aloc.getLen();
        for (Map.Entry<ALoc, Expr> entry : aLocExprHashMap.entrySet()) {
            ALoc parentLoc = entry.getKey();
            if (parentLoc == null
                    || parentLoc.getLen() <= aloc.getLen()
                    || !parentLoc.getRegion().equals(aloc.getRegion())) {
                continue;
            }
            long pBegin = parentLoc.getBegin();
            long pEnd = pBegin + parentLoc.getLen();
            if (pBegin > aBegin || aEnd > pEnd) {
                continue;
            }
            if (!(entry.getValue() instanceof BitVecExpr parentBv)) {
                continue;
            }
            int parentBits = parentLoc.getLen() * 8;
            if (parentBv.getSortSize() != parentBits) {
                continue;
            }
            boolean littleEndian = GlobalState.arch == null || GlobalState.arch.isLittleEndian();
            int sliceBits = aloc.getLen() * 8;
            int lowBit;
            int highBit;
            if (littleEndian) {
                lowBit = (int) ((aBegin - pBegin) * 8L);
                highBit = lowBit + sliceBits - 1;
            } else {
                highBit = parentBits - 1 - (int) ((aBegin - pBegin) * 8L);
                lowBit = highBit - sliceBits + 1;
            }
            if (lowBit >= 0 && highBit < parentBits && lowBit <= highBit) {
                return z3Ctx.mkExtract(highBit, lowBit, parentBv);
            }
        }
        return null;
    }

    private BitVecExpr getBVExprUse(Varnode varnode) {
        if (varnode.isConstant()) {
            return makeConstantBV(varnode);
        }
        ALoc aloc = ALoc.getALoc(varnode);
        return getBVExprUse(aloc);
    }

    private BitVecExpr makeConstantBV(Varnode varnode) {
        int bits = varnode.getSize() * 8;
        if (varnode.getSize() > 8) {
            return z3Ctx.mkBV(Long.toUnsignedString(varnode.getOffset()), bits);
        }
        return z3Ctx.mkBV(varnode.getOffset(), bits);
    }

    @SuppressWarnings("unchecked")
    private void addConstraint(BoolExpr expr) {
        BoolExpr simplified = (BoolExpr) expr.simplify();
        Logging.debug("      " + simplified.toString());
        optimize.Add(simplified);
    }

    private KSet getKSet(Varnode src, AbsEnv tmpEnv) {
        if (src.isConstant()) {
            return new KSet(src.getSize() * 8)
                    .insert(new AbsVal(Global.getInstance(), src.getOffset()));
        }
        ALoc srcALoc = ALoc.getALoc(src);
        if (srcALoc == null) {
            return KSet.getTop();
        }
        return tmpEnv.get(srcALoc);
    }

    private void setKSet(Varnode dst, KSet srcKSet, AbsEnv tmpEnv) {
        if (dst == null || tmpEnv == null) {
            return;
        }
        ALoc dstALoc = ALoc.getALoc(dst);
        if (dstALoc == null) {
            return;
        }
        if (srcKSet == null || srcKSet.isBot()) {
            tmpEnv.remove(dstALoc);
            return;
        }
        tmpEnv.set(dstALoc, srcKSet, true);
    }

    private boolean isBool(Expr<?> expr) {
        return expr != null && expr.isBool();
    }

    public void visit_COPY(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode src = pcode.getInput(0);
        Varnode dst = pcode.getOutput();

        ALoc srcALoc = ALoc.getALoc(src);
        Expr<?> expr = srcALoc != null ? aLocExprHashMap.get(srcALoc) : null;
        if (isBool(expr)) {
            BoolExpr srcExpr = getBoolExprUse(src);
            BoolExpr dstExpr = getBoolExprDef(dst);
            addConstraint(z3Ctx.mkEq(dstExpr, srcExpr));
        } else {
            BitVecExpr srcExpr = getBVExprUse(src);
            BitVecExpr dstExpr = getBVExprDef(dst);
            addConstraint(z3Ctx.mkEq(dstExpr, srcExpr));
        }
        KSet srcKSet = getKSet(src, tmpEnv);
        setKSet(dst, srcKSet, tmpEnv);
    }

    public void visit_LOAD(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode addressSpaceId = pcode.getInput(0);
        if (!addressSpaceId.isConstant()) {
            throw new IllegalArgumentException("LOAD address space operand must be constant");
        }

        Varnode src = pcode.getInput(1);
        Varnode dst = pcode.getOutput();
        if (dst == null) {
            return;
        }

        KSet srcPtrKSet = getKSet(src, tmpEnv);
        if (!srcPtrKSet.isNormal() || !srcPtrKSet.isSingleton()) {
            // Non-singleton LOAD: bind dst to fresh unconstrained BV, emit zero diagnostic
            getBVExprDef(dst);
            setKSet(dst, KSet.getTop(), tmpEnv);
            return;
        }

        AbsVal ptr = srcPtrKSet.iterator().next();
        if (ptr.isBigVal() || ptr.getRegion().isExternal()
                || !Utils.adjustLocalAbsVal(ptr, context, srcPtrKSet.getBits()).isEmpty()) {
            getBVExprDef(dst);
            setKSet(dst, KSet.getTop(), tmpEnv);
            return;
        }

        ALoc aLoc = ALoc.getALoc(ptr.getRegion(), ptr.getValue(), dst.getSize());
        KSet srcKSet = tmpEnv.get(aLoc);

        Expr<?> memExpr = getBVExprUse(aLoc);
        // Emit constant equality ONLY for read-only global memory (NEVER writable .data globals!)
        if (aLoc.isGlobalReadable() && !aLoc.isGlobalWritable() && srcKSet.isSingleton()) {
            AbsVal absVal = srcKSet.iterator().next();
            if (absVal.getRegion().isGlobal() && !absVal.isBigVal()) {
                int bits = dst.getSize() * 8;
                BitVecExpr constBv = dst.getSize() > 8
                        ? z3Ctx.mkBV(Long.toUnsignedString(absVal.getValue()), bits)
                        : z3Ctx.mkBV(absVal.getValue(), bits);
                addConstraint(z3Ctx.mkEq(memExpr, constBv));
            }
        }
        BitVecExpr dstExpr = getBVExprDef(dst);
        setKSet(dst, srcKSet, tmpEnv);
        addConstraint(z3Ctx.mkEq(memExpr, dstExpr));
    }

    public void visit_STORE(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode addressSpaceId = pcode.getInput(0);
        if (!addressSpaceId.isConstant()) {
            throw new IllegalArgumentException("STORE address space operand must be constant");
        }

        Varnode dst = pcode.getInput(1);
        Varnode src = pcode.getInput(2);

        KSet dstPtrKSet = getKSet(dst, tmpEnv);
        if (!dstPtrKSet.isNormal() || !dstPtrKSet.isSingleton()) {
            return;
        }

        AbsVal ptr = dstPtrKSet.iterator().next();
        if (ptr.isBigVal() || ptr.getRegion().isExternal()
                || !Utils.adjustLocalAbsVal(ptr, context, dstPtrKSet.getBits()).isEmpty()) {
            return;
        }

        int storeBytes = src.getSize();
        ALoc ptrALoc = ALoc.getALoc(ptr.getRegion(), ptr.getValue(), storeBytes);
        if (!ptrALoc.isGlobalWritable() && !ptrALoc.getRegion().isLocal() && !ptrALoc.getRegion().isHeap()) {
            return;
        }

        KSet srcKSet = getKSet(src, tmpEnv);
        BitVecExpr srcExpr = getBVExprUse(src);
        if (srcKSet.isBot()) {
            tmpEnv.remove(ptrALoc);
        } else {
            tmpEnv.set(ptrALoc, srcKSet, true);
        }
        BitVecExpr dstExpr = getBVExprDef(ptrALoc);
        addConstraint(z3Ctx.mkEq(srcExpr, dstExpr));
    }

    public void visit_INT_EQUAL(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BoolExpr equalExpr;
        Expr<?> op1Expr = ALoc.getALoc(op1) != null ? aLocExprHashMap.get(ALoc.getALoc(op1)) : null;
        Expr<?> op2Expr = ALoc.getALoc(op2) != null ? aLocExprHashMap.get(ALoc.getALoc(op2)) : null;

        if (isBool(op1Expr) || isBool(op2Expr)) {
            BoolExpr b1 = getBoolExprUse(op1);
            BoolExpr b2 = getBoolExprUse(op2);
            equalExpr = z3Ctx.mkEq(b1, b2);
        } else {
            BitVecExpr v1 = getBVExprUse(op1);
            BitVecExpr v2 = getBVExprUse(op2);
            equalExpr = z3Ctx.mkEq(v1, v2);
        }
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkIff(equalExpr, z3Ctx.mkEq(z3Ctx.mkTrue(), dstExpr)));

        KSet op1KSet = getKSet(op1, tmpEnv);
        KSet op2KSet = getKSet(op2, tmpEnv);
        setKSet(dst, op1KSet.int_equal(op2KSet), tmpEnv);
    }

    public void visit_INT_NOTEQUAL(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BoolExpr notEqualExpr;
        Expr<?> op1Expr = ALoc.getALoc(op1) != null ? aLocExprHashMap.get(ALoc.getALoc(op1)) : null;
        Expr<?> op2Expr = ALoc.getALoc(op2) != null ? aLocExprHashMap.get(ALoc.getALoc(op2)) : null;

        if (isBool(op1Expr) || isBool(op2Expr)) {
            BoolExpr b1 = getBoolExprUse(op1);
            BoolExpr b2 = getBoolExprUse(op2);
            notEqualExpr = z3Ctx.mkNot(z3Ctx.mkEq(b1, b2));
        } else {
            BitVecExpr v1 = getBVExprUse(op1);
            BitVecExpr v2 = getBVExprUse(op2);
            notEqualExpr = z3Ctx.mkNot(z3Ctx.mkEq(v1, v2));
        }
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkIff(notEqualExpr, z3Ctx.mkEq(z3Ctx.mkTrue(), dstExpr)));

        KSet op1KSet = getKSet(op1, tmpEnv);
        KSet op2KSet = getKSet(op2, tmpEnv);
        setKSet(dst, op1KSet.int_equal(op2KSet).bool_not(), tmpEnv);
    }

    public void visit_INT_LESS(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkIff(z3Ctx.mkBVULT(op1Expr, op2Expr), z3Ctx.mkEq(z3Ctx.mkTrue(), dstExpr)));

        setKSet(dst, getKSet(op1, tmpEnv).int_less(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_SLESS(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkIff(z3Ctx.mkBVSLT(op1Expr, op2Expr), z3Ctx.mkEq(z3Ctx.mkTrue(), dstExpr)));

        setKSet(dst, getKSet(op1, tmpEnv).int_sless(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_LESSEQUAL(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkIff(z3Ctx.mkBVULE(op1Expr, op2Expr), z3Ctx.mkEq(z3Ctx.mkTrue(), dstExpr)));

        setKSet(dst, getKSet(op2, tmpEnv).int_less(getKSet(op1, tmpEnv)).bool_not(), tmpEnv);
    }

    public void visit_INT_SLESSEQUAL(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkIff(z3Ctx.mkBVSLE(op1Expr, op2Expr), z3Ctx.mkEq(z3Ctx.mkTrue(), dstExpr)));

        setKSet(dst, getKSet(op2, tmpEnv).int_sless(getKSet(op1, tmpEnv)).bool_not(), tmpEnv);
    }

    public void visit_INT_ZEXT(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode src = pcode.getInput(0);
        Varnode dst = pcode.getOutput();

        BitVecExpr srcExpr = getBVExprUse(src);
        BitVecExpr dstExpr = getBVExprDef(dst);
        int deltaBits = (dst.getSize() - src.getSize()) * 8;
        BitVecExpr extended = deltaBits > 0
                ? z3Ctx.mkZeroExt(deltaBits, srcExpr)
                : (deltaBits == 0 ? srcExpr : z3Ctx.mkExtract(dst.getSize() * 8 - 1, 0, srcExpr));
        addConstraint(z3Ctx.mkEq(extended, dstExpr));

        setKSet(dst, getKSet(src, tmpEnv).int_zext(dst.getSize() * 8), tmpEnv);
    }

    public void visit_INT_SEXT(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode src = pcode.getInput(0);
        Varnode dst = pcode.getOutput();

        BitVecExpr srcExpr = getBVExprUse(src);
        BitVecExpr dstExpr = getBVExprDef(dst);
        int deltaBits = (dst.getSize() - src.getSize()) * 8;
        BitVecExpr extended = deltaBits > 0
                ? z3Ctx.mkSignExt(deltaBits, srcExpr)
                : (deltaBits == 0 ? srcExpr : z3Ctx.mkExtract(dst.getSize() * 8 - 1, 0, srcExpr));
        addConstraint(z3Ctx.mkEq(extended, dstExpr));

        setKSet(dst, getKSet(src, tmpEnv).int_sext(dst.getSize() * 8), tmpEnv);
    }

    public void visit_INT_ADD(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVAdd(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).add(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_SUB(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVSub(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).sub(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_CARRY(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);

        BoolExpr noCarry = z3Ctx.mkAnd(
                z3Ctx.mkBVAddNoUnderflow(op1Expr, op2Expr),
                z3Ctx.mkBVAddNoOverflow(op1Expr, op2Expr, false));
        addConstraint(z3Ctx.mkIff(noCarry, z3Ctx.mkEq(z3Ctx.mkFalse(), dstExpr)));

        setKSet(dst, getKSet(op1, tmpEnv).int_carry(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_SCARRY(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);

        BoolExpr noOverflow = z3Ctx.mkAnd(
                z3Ctx.mkBVAddNoUnderflow(op1Expr, op2Expr),
                z3Ctx.mkBVAddNoOverflow(op1Expr, op2Expr, true));
        addConstraint(z3Ctx.mkIff(noOverflow, z3Ctx.mkEq(z3Ctx.mkFalse(), dstExpr)));

        setKSet(dst, getKSet(op1, tmpEnv).int_scarry(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_SBORROW(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);

        BoolExpr noBorrow = z3Ctx.mkAnd(
                z3Ctx.mkBVSubNoUnderflow(op1Expr, op2Expr, true),
                z3Ctx.mkBVSubNoOverflow(op1Expr, op2Expr));
        addConstraint(z3Ctx.mkIff(noBorrow, z3Ctx.mkEq(z3Ctx.mkFalse(), dstExpr)));

        setKSet(dst, getKSet(op1, tmpEnv).int_sborrow(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_2COMP(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode src = pcode.getInput(0);
        Varnode dst = pcode.getOutput();

        BitVecExpr srcExpr = getBVExprUse(src);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(z3Ctx.mkBVNeg(srcExpr), dstExpr));

        setKSet(dst, getKSet(src, tmpEnv).int_2comp(), tmpEnv);
    }

    public void visit_INT_NEGATE(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode src = pcode.getInput(0);
        Varnode dst = pcode.getOutput();

        BitVecExpr srcExpr = getBVExprUse(src);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(z3Ctx.mkBVNot(srcExpr), dstExpr));

        setKSet(dst, getKSet(src, tmpEnv).int_negate(), tmpEnv);
    }

    public void visit_INT_XOR(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVXOR(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).int_xor(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_AND(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVAND(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).int_and(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_OR(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVOR(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).int_or(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_LEFT(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);

        int op1Bits = op1.getSize() * 8;
        int op2Bits = op2.getSize() * 8;
        BitVecExpr shiftExpr;
        if (op2Bits < op1Bits) {
            shiftExpr = z3Ctx.mkBVSHL(op1Expr, z3Ctx.mkZeroExt(op1Bits - op2Bits, op2Expr));
        } else if (op2Bits > op1Bits) {
            BitVecExpr wideShifted = z3Ctx.mkBVSHL(z3Ctx.mkZeroExt(op2Bits - op1Bits, op1Expr), op2Expr);
            shiftExpr = z3Ctx.mkExtract(op1Bits - 1, 0, wideShifted);
        } else {
            shiftExpr = z3Ctx.mkBVSHL(op1Expr, op2Expr);
        }
        addConstraint(z3Ctx.mkEq(dstExpr, shiftExpr));

        setKSet(dst, getKSet(op1, tmpEnv).lshift(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_RIGHT(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);

        int op1Bits = op1.getSize() * 8;
        int op2Bits = op2.getSize() * 8;
        BitVecExpr shiftExpr;
        if (op2Bits < op1Bits) {
            shiftExpr = z3Ctx.mkBVLSHR(op1Expr, z3Ctx.mkZeroExt(op1Bits - op2Bits, op2Expr));
        } else if (op2Bits > op1Bits) {
            BitVecExpr wideShifted = z3Ctx.mkBVLSHR(z3Ctx.mkZeroExt(op2Bits - op1Bits, op1Expr), op2Expr);
            shiftExpr = z3Ctx.mkExtract(op1Bits - 1, 0, wideShifted);
        } else {
            shiftExpr = z3Ctx.mkBVLSHR(op1Expr, op2Expr);
        }
        addConstraint(z3Ctx.mkEq(dstExpr, shiftExpr));

        setKSet(dst, getKSet(op1, tmpEnv).rshift(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_SRIGHT(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);

        int op1Bits = op1.getSize() * 8;
        int op2Bits = op2.getSize() * 8;
        BitVecExpr shiftExpr;
        if (op2Bits < op1Bits) {
            shiftExpr = z3Ctx.mkBVASHR(op1Expr, z3Ctx.mkZeroExt(op1Bits - op2Bits, op2Expr));
        } else if (op2Bits > op1Bits) {
            BitVecExpr wideShifted = z3Ctx.mkBVASHR(z3Ctx.mkSignExt(op2Bits - op1Bits, op1Expr), op2Expr);
            shiftExpr = z3Ctx.mkExtract(op1Bits - 1, 0, wideShifted);
        } else {
            shiftExpr = z3Ctx.mkBVASHR(op1Expr, op2Expr);
        }
        addConstraint(z3Ctx.mkEq(dstExpr, shiftExpr));

        setKSet(dst, getKSet(op1, tmpEnv).srshift(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_MULT(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVMul(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).mult(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_DIV(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVUDiv(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).div(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_REM(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVURem(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).rem(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_SDIV(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVSDiv(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).sdiv(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_INT_SREM(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkBVSRem(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).srem(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_BOOL_NEGATE(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode dst = pcode.getOutput();

        BoolExpr op1Expr = getBoolExprUse(op1);
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkNot(op1Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).bool_not(), tmpEnv);
    }

    private static KSet coerceBoolKSet(KSet kSet) {
        if (kSet == null || kSet.isTop() || kSet.getBits() != 8) {
            ProvenanceSet prov = kSet != null ? kSet.getProvenance() : ProvenanceSet.empty();
            boolean mayUninit = kSet != null && kSet.mayBeUninitialized();
            long taints = kSet != null ? kSet.getTaints() : 0L;
            return KSet.getUnknown(taints).withProvenance(prov).withMayUninit(mayUninit);
        }
        return kSet;
    }

    public void visit_BOOL_XOR(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BoolExpr op1Expr = getBoolExprUse(op1);
        BoolExpr op2Expr = getBoolExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkXor(op1Expr, op2Expr)));

        setKSet(dst, coerceBoolKSet(getKSet(op1, tmpEnv)).bool_xor(coerceBoolKSet(getKSet(op2, tmpEnv))), tmpEnv);
    }

    public void visit_BOOL_AND(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BoolExpr op1Expr = getBoolExprUse(op1);
        BoolExpr op2Expr = getBoolExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkAnd(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).bool_and(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_BOOL_OR(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BoolExpr op1Expr = getBoolExprUse(op1);
        BoolExpr op2Expr = getBoolExprUse(op2);
        BoolExpr dstExpr = getBoolExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkOr(op1Expr, op2Expr)));

        setKSet(dst, coerceBoolKSet(getKSet(op1, tmpEnv)).bool_or(coerceBoolKSet(getKSet(op2, tmpEnv))), tmpEnv);
    }

    public void visit_PIECE(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr op2Expr = getBVExprUse(op2);
        BitVecExpr dstExpr = getBVExprDef(dst);
        addConstraint(z3Ctx.mkEq(dstExpr, z3Ctx.mkConcat(op1Expr, op2Expr)));

        setKSet(dst, getKSet(op1, tmpEnv).piece(getKSet(op2, tmpEnv)), tmpEnv);
    }

    public void visit_SUBPIECE(PcodeOp pcode, AbsEnv tmpEnv) {
        Varnode op1 = pcode.getInput(0);
        Varnode op2 = pcode.getInput(1);
        Varnode dst = pcode.getOutput();
        if (!op2.isConstant()) {
            throw new IllegalArgumentException("SUBPIECE byte-offset operand must be constant");
        }

        BitVecExpr op1Expr = getBVExprUse(op1);
        BitVecExpr dstExpr = getBVExprDef(dst);

        int oldByte = op1.getSize();
        int throwByte = (int) op2.getOffset();
        int outputByte = dst.getSize();
        int leftByte = oldByte - throwByte;

        BitVecExpr subPieceExpr;
        if (throwByte < 0 || throwByte >= oldByte) {
            subPieceExpr = z3Ctx.mkBV(0, outputByte * 8);
        } else if (outputByte <= leftByte) {
            int low = throwByte * 8;
            int high = (throwByte + outputByte) * 8 - 1;
            subPieceExpr = z3Ctx.mkExtract(high, low, op1Expr);
        } else {
            int low = throwByte * 8;
            int high = oldByte * 8 - 1;
            BitVecExpr extracted = z3Ctx.mkExtract(high, low, op1Expr);
            subPieceExpr = z3Ctx.mkZeroExt((outputByte - leftByte) * 8, extracted);
        }
        addConstraint(z3Ctx.mkEq(dstExpr, subPieceExpr));

        setKSet(dst, getKSet(op1, tmpEnv).subPiece(getKSet(op2, tmpEnv), dst.getSize() * 8), tmpEnv);
    }

    /**
     * Dispatches {@code pcode} using {@link PcodeSupportInventory}, rejecting unsupported or
     * unknown opcodes instead of silently skipping them.
     */
    public void visit(PcodeOp pcode, AbsEnv tmpEnv) {
        Logging.debug("    " + pcode.toString());
        int opcode = pcode.getOpcode();
        OpcodeClassification cls = PcodeSupportInventory.classifySolverOp(opcode, true, false);
        if (cls.category() != Category.EXACT_SUPPORTED) {
            markUnsupported(
                    cls.diagnosticCode() != null
                            ? cls.diagnosticCode()
                            : DiagnosticCode.SOLVER_NON_DECISIVE,
                    "Unsupported P-code opcode in constraint solver",
                    cls.mnemonic() + " @ " + formatAddress(Utils.getAddress(pcode)));
            return;
        }
        switch (opcode) {
            case PcodeOp.COPY -> visit_COPY(pcode, tmpEnv);
            case PcodeOp.LOAD -> visit_LOAD(pcode, tmpEnv);
            case PcodeOp.STORE -> visit_STORE(pcode, tmpEnv);
            case PcodeOp.INT_EQUAL -> visit_INT_EQUAL(pcode, tmpEnv);
            case PcodeOp.INT_NOTEQUAL -> visit_INT_NOTEQUAL(pcode, tmpEnv);
            case PcodeOp.INT_LESS -> visit_INT_LESS(pcode, tmpEnv);
            case PcodeOp.INT_SLESS -> visit_INT_SLESS(pcode, tmpEnv);
            case PcodeOp.INT_LESSEQUAL -> visit_INT_LESSEQUAL(pcode, tmpEnv);
            case PcodeOp.INT_SLESSEQUAL -> visit_INT_SLESSEQUAL(pcode, tmpEnv);
            case PcodeOp.INT_ZEXT -> visit_INT_ZEXT(pcode, tmpEnv);
            case PcodeOp.INT_SEXT -> visit_INT_SEXT(pcode, tmpEnv);
            case PcodeOp.INT_ADD -> visit_INT_ADD(pcode, tmpEnv);
            case PcodeOp.INT_SUB -> visit_INT_SUB(pcode, tmpEnv);
            case PcodeOp.INT_CARRY -> visit_INT_CARRY(pcode, tmpEnv);
            case PcodeOp.INT_SCARRY -> visit_INT_SCARRY(pcode, tmpEnv);
            case PcodeOp.INT_SBORROW -> visit_INT_SBORROW(pcode, tmpEnv);
            case PcodeOp.INT_2COMP -> visit_INT_2COMP(pcode, tmpEnv);
            case PcodeOp.INT_NEGATE -> visit_INT_NEGATE(pcode, tmpEnv);
            case PcodeOp.INT_XOR -> visit_INT_XOR(pcode, tmpEnv);
            case PcodeOp.INT_AND -> visit_INT_AND(pcode, tmpEnv);
            case PcodeOp.INT_OR -> visit_INT_OR(pcode, tmpEnv);
            case PcodeOp.INT_LEFT -> visit_INT_LEFT(pcode, tmpEnv);
            case PcodeOp.INT_RIGHT -> visit_INT_RIGHT(pcode, tmpEnv);
            case PcodeOp.INT_SRIGHT -> visit_INT_SRIGHT(pcode, tmpEnv);
            case PcodeOp.INT_MULT -> visit_INT_MULT(pcode, tmpEnv);
            case PcodeOp.INT_DIV -> visit_INT_DIV(pcode, tmpEnv);
            case PcodeOp.INT_REM -> visit_INT_REM(pcode, tmpEnv);
            case PcodeOp.INT_SDIV -> visit_INT_SDIV(pcode, tmpEnv);
            case PcodeOp.INT_SREM -> visit_INT_SREM(pcode, tmpEnv);
            case PcodeOp.BOOL_NEGATE -> visit_BOOL_NEGATE(pcode, tmpEnv);
            case PcodeOp.BOOL_XOR -> visit_BOOL_XOR(pcode, tmpEnv);
            case PcodeOp.BOOL_AND -> visit_BOOL_AND(pcode, tmpEnv);
            case PcodeOp.BOOL_OR -> visit_BOOL_OR(pcode, tmpEnv);
            case PcodeOp.PIECE -> visit_PIECE(pcode, tmpEnv);
            case PcodeOp.SUBPIECE -> visit_SUBPIECE(pcode, tmpEnv);
            default -> markUnsupported(
                    DiagnosticCode.SOLVER_NON_DECISIVE,
                    "Unsupported P-code opcode in constraint solver",
                    cls.mnemonic() + " @ " + formatAddress(Utils.getAddress(pcode)));
        }
    }

    private void applyKSetTransfer(PcodeOp pcode, AbsEnv tmpEnv) {
        if (pcode == null || tmpEnv == null) {
            return;
        }
        switch (pcode.getOpcode()) {
            case PcodeOp.COPY -> setKSet(pcode.getOutput(), getKSet(pcode.getInput(0), tmpEnv), tmpEnv);
            case PcodeOp.LOAD -> {
                Varnode dst = pcode.getOutput();
                if (dst == null) {
                    return;
                }
                KSet ptrKSet = getKSet(pcode.getInput(1), tmpEnv);
                if (!ptrKSet.isNormal() || !ptrKSet.isSingleton()) {
                    setKSet(dst, KSet.getTop(), tmpEnv);
                    return;
                }
                AbsVal ptr = ptrKSet.iterator().next();
                if (isOpaquePointerVal(ptr, ptrKSet.getBits())) {
                    setKSet(dst, KSet.getTop(), tmpEnv);
                    return;
                }
                ALoc aLoc = ALoc.getALoc(ptr.getRegion(), ptr.getValue(), dst.getSize());
                setKSet(dst, tmpEnv.get(aLoc), tmpEnv);
            }
            case PcodeOp.STORE -> {
                KSet ptrKSet = getKSet(pcode.getInput(1), tmpEnv);
                Varnode src = pcode.getInput(2);
                ALoc target = resolveDefiniteStoreTarget(ptrKSet, src != null ? src.getSize() : 0);
                if (target != null && src != null) {
                    KSet srcKSet = getKSet(src, tmpEnv);
                    if (srcKSet.isBot()) {
                        tmpEnv.remove(target);
                    } else {
                        tmpEnv.set(target, srcKSet, true);
                    }
                } else {
                    // Non-singleton store conservatively clears writable memory in simulation tmpEnv
                    for (ALoc key : new ArrayList<>(getEnvKeys(tmpEnv))) {
                        if (key.isGlobalWritable() || key.getRegion().isLocal() || key.getRegion().isHeap()) {
                            tmpEnv.remove(key);
                        }
                    }
                }
            }
            case PcodeOp.INT_EQUAL -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_equal(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_NOTEQUAL -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_equal(getKSet(pcode.getInput(1), tmpEnv)).bool_not(),
                    tmpEnv);
            case PcodeOp.INT_LESS -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_less(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_SLESS -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_sless(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_LESSEQUAL -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(1), tmpEnv).int_less(getKSet(pcode.getInput(0), tmpEnv)).bool_not(),
                    tmpEnv);
            case PcodeOp.INT_SLESSEQUAL -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(1), tmpEnv).int_sless(getKSet(pcode.getInput(0), tmpEnv)).bool_not(),
                    tmpEnv);
            case PcodeOp.INT_ZEXT -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_zext(pcode.getOutput().getSize() * 8), tmpEnv);
            case PcodeOp.INT_SEXT -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_sext(pcode.getOutput().getSize() * 8), tmpEnv);
            case PcodeOp.INT_ADD -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).add(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_SUB -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).sub(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_CARRY -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_carry(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_SCARRY -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_scarry(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_SBORROW -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_sborrow(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_2COMP -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_2comp(), tmpEnv);
            case PcodeOp.INT_NEGATE -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_negate(), tmpEnv);
            case PcodeOp.INT_XOR -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_xor(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_AND -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_and(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_OR -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).int_or(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_LEFT -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).lshift(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_RIGHT -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).rshift(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_SRIGHT -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).srshift(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_MULT -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).mult(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_DIV -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).div(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_REM -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).rem(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_SDIV -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).sdiv(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.INT_SREM -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).srem(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.BOOL_NEGATE -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).bool_not(), tmpEnv);
            case PcodeOp.BOOL_XOR -> setKSet(pcode.getOutput(),
                    coerceBoolKSet(getKSet(pcode.getInput(0), tmpEnv))
                            .bool_xor(coerceBoolKSet(getKSet(pcode.getInput(1), tmpEnv))),
                    tmpEnv);
            case PcodeOp.BOOL_AND -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).bool_and(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.BOOL_OR -> setKSet(pcode.getOutput(),
                    coerceBoolKSet(getKSet(pcode.getInput(0), tmpEnv))
                            .bool_or(coerceBoolKSet(getKSet(pcode.getInput(1), tmpEnv))),
                    tmpEnv);
            case PcodeOp.PIECE -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).piece(getKSet(pcode.getInput(1), tmpEnv)), tmpEnv);
            case PcodeOp.SUBPIECE -> setKSet(pcode.getOutput(),
                    getKSet(pcode.getInput(0), tmpEnv).subPiece(
                            getKSet(pcode.getInput(1), tmpEnv), pcode.getOutput().getSize() * 8),
                    tmpEnv);
            default -> {
                if (pcode.getOutput() != null) {
                    setKSet(pcode.getOutput(), KSet.getTop(), tmpEnv);
                }
            }
        }
    }

    private static List<ALoc> getEnvKeys(AbsEnv env) {
        List<ALoc> keys = new ArrayList<>();
        for (org.javimmutable.collections.JImmutableMap.Entry<ALoc, KSet> entry : env.getEnvMap()) {
            keys.add(entry.getKey());
        }
        return keys;
    }
}
