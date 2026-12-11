package com.bai.checkers;

import com.bai.checkers.IntegerOverflowUnderflow.OverflowFinding;
import com.bai.checkers.MemoryCorruption.EvaluationSummary;
import com.bai.contract.Identities.NativeOpId;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.AccessExtent;
import com.bai.env.AccessExtent.LocalAccessKind;
import com.bai.env.Context;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.KSet;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.solver.CFG;
import com.bai.solver.FinalizedOpFact;
import com.bai.solver.FinalizedOpFact.FactKind;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Registry and post-convergence/offline runner for BinAbsInspector CWE checkers.
 */
public class CheckerManager {

    /**
     * Strict Phase 4 compiled-Java checker registry keyed by lowercase {@code checker_id}
     * with 1:1 parity against {@code ProfileManifest.registered_checker_ids[]}, yielding fresh
     * {@link CheckerBase} instances per run (§8).
     */
    public static final Map<String, Supplier<CheckerBase>> STRICT_CHECKER_MAP;

    static {
        Map<String, Supplier<CheckerBase>> strict = new LinkedHashMap<>();
        strict.put("memory_corruption", MemoryCorruption::new);
        strict.put("integer_overflow_underflow", IntegerOverflowUnderflow::new);
        strict.put("cwe190_alloc_pattern", CWE190::new);
        strict.put("cwe134", CWE134::new);
        strict.put("cwe467", CWE467::new);
        strict.put("cwe676", CWE676::new);
        strict.put("cwe78", CWE78::new);
        strict.put("cwe367", CWE367::new);
        strict.put("cwe426", CWE426::new);
        strict.put("cwe732", CWE732::new);
        strict.put(BenignArithmeticPropertyChecker.CHECKER_ID, BenignArithmeticPropertyChecker::new);
        STRICT_CHECKER_MAP = Collections.unmodifiableMap(strict);
    }

    /**
     * Legacy uppercase offline checker registry preserved for {@code ConfigDialog},
     * {@code Config.HeadlessParser}, and upstream script tests (§8).
     */
    public static final Map<String, CheckerBase> LEGACY_CHECKER_MAP = Map.ofEntries(
            Map.entry("CWE134", new CWE134()),
            Map.entry("CWE190", new CWE190()),
            Map.entry("CWE367", new CWE367()),
            Map.entry("CWE426", new CWE426()),
            Map.entry("CWE467", new CWE467()),
            Map.entry("CWE676", new CWE676()),
            Map.entry("CWE78", new CWE78())
    );

    /**
     * Returns all registered strict checker IDs in canonical registration order.
     */
    public static Set<String> getStrictCheckerIds() {
        return STRICT_CHECKER_MAP.keySet();
    }

    /**
     * Instantiates a fresh strict checker by {@code checkerId}, or {@code null} if unregistered.
     */
    public static CheckerBase createStrictChecker(String checkerId) {
        if (checkerId == null) {
            return null;
        }
        Supplier<CheckerBase> supplier = STRICT_CHECKER_MAP.get(checkerId);
        return supplier != null ? supplier.get() : null;
    }

    /**
     * Add all registered legacy checkers to config.
     *
     * @param config the config object.
     */
    public static void loadAllCheckers(Config config) {
        if (config == null) {
            return;
        }
        LEGACY_CHECKER_MAP.keySet().forEach(config::addChecker);
    }

    /**
     * Run all legacy offline checkers specified in config.
     *
     * @param config the config object.
     */
    public static void runCheckers(Config config) {
        if (config == null) {
            return;
        }
        for (String name : config.getCheckers()) {
            CheckerBase checker = LEGACY_CHECKER_MAP.get(name);
            if (checker != null) {
                Logging.info("Running checker " + checker.getCwe());
                checker.check();
            }
        }
    }

    /**
     * Runs post-convergence {@link MemoryCorruption} and {@link IntegerOverflowUnderflow} evaluation
     * over all converged {@link Context}s in {@link Context#getPool()} after {@code InterSolver.run()}.
     */
    public static void runLegacyPostConvergenceCheckers() {
        runLegacyPostConvergenceCheckers(Context.getPool().keySet());
    }

    /**
     * Runs post-convergence {@link MemoryCorruption} and {@link IntegerOverflowUnderflow} evaluation
     * over the supplied converged {@link Context}s without mutating {@code Context}, {@code AbsEnv},
     * or {@code Program}, forwarding strictly definite {@code OBSERVATION} records into {@link Logging}.
     *
     * @param contexts converged analysis contexts.
     */
    public static void runLegacyPostConvergenceCheckers(Collection<Context> contexts) {
        List<FinalizedOpFact> facts = replayConvergedOpFacts(contexts);
        for (FinalizedOpFact fact : facts) {
            EvaluationSummary memSummary = MemoryCorruption.evaluateOpFact(fact);
            MemoryCorruption.reportDefiniteFindings(memSummary.findings());
            List<OverflowFinding> intFindings = IntegerOverflowUnderflow.evaluateOpFact(fact);
            if (!intFindings.isEmpty()) {
                List<OverflowFinding> legacyOverflowOnly = new ArrayList<>(intFindings.size());
                for (OverflowFinding finding : intFindings) {
                    if (!IntegerOverflowUnderflow.CWE191.equals(finding.cwe())) {
                        legacyOverflowOnly.add(finding);
                    }
                }
                IntegerOverflowUnderflow.reportDefiniteFindings(legacyOverflowOnly);
            }
        }
    }

    /**
     * Runs post-convergence checkers followed by all configured offline {@link CheckerBase} checkers.
     *
     * @param config the config object.
     * @param contexts converged analysis contexts.
     */
    public static void runAllCheckers(Config config, Collection<Context> contexts) {
        runLegacyPostConvergenceCheckers(contexts);
        runCheckers(config);
    }

    static List<OverflowFinding> collectPostConvergenceIntegerFindings(Collection<Context> contexts) {
        List<OverflowFinding> findings = new ArrayList<>();
        for (FinalizedOpFact fact : replayConvergedOpFacts(contexts)) {
            findings.addAll(IntegerOverflowUnderflow.evaluateOpFact(fact));
        }
        return List.copyOf(findings);
    }

    private static List<FinalizedOpFact> replayConvergedOpFacts(Collection<Context> contexts) {
        if (contexts == null || contexts.isEmpty()) {
            return List.of();
        }
        FrozenPcodeView pcodeView = createFrozenPcodeView();
        if (pcodeView == null) {
            return List.of();
        }

        List<FinalizedOpFact> collected = new ArrayList<>();
        List<Context> contextSnapshot = new ArrayList<>(contexts);
        for (Context ctx : contextSnapshot) {
            if (ctx == null || ctx.getAbsEnvIn() == null || ctx.getAbsEnvIn().isEmpty()) {
                continue;
            }
            Function fn = ctx.getFunction();
            CFG cfg = (fn != null && fn.getProgram() != null && fn.getProgram().getListing() != null)
                    ? CFG.getCFG(fn)
                    : null;
            Set<Address> replayedAddrs = new HashSet<>();
            List<Map.Entry<Address, AbsEnv>> sortedEntries = new ArrayList<>(ctx.getAbsEnvIn().entrySet());
            sortedEntries.sort(Map.Entry.comparingByKey(Comparator.nullsLast(Comparator.naturalOrder())));
            for (Map.Entry<Address, AbsEnv> entry : sortedEntries) {
                Address addr = entry.getKey();
                AbsEnv inEnv = entry.getValue();
                if (addr == null || inEnv == null) {
                    continue;
                }
                Address cur = addr;
                AbsEnv workingOutEnv = new AbsEnv(inEnv);
                while (cur != null && replayedAddrs.add(cur)) {
                    FrozenInstructionOps instrOps = pcodeView.get(cur);
                    if (instrOps != null && !instrOps.isEmpty()) {
                        AbsEnv workingTmpEnv = new AbsEnv();
                        boolean instrHasCall = false;
                        for (int i = 0; i < instrOps.opCount(); i++) {
                            int opCode = instrOps.op(i).getOpcode();
                            if (opCode == PcodeOp.CALL || opCode == PcodeOp.CALLIND) {
                                instrHasCall = true;
                                break;
                            }
                        }
                        for (int opIdx = 0; opIdx < instrOps.opCount(); opIdx++) {
                            PcodeOp op = instrOps.op(opIdx);
                            FinalizedOpFact fact = replayOpAndBuildFact(
                                    op, opIdx, instrOps.opId(opIdx), cur, ctx, workingOutEnv, workingTmpEnv,
                                    instrHasCall);
                            if (fact != null) {
                                collected.add(fact);
                            }
                        }
                    }
                    Address next = cfg != null ? ctx.nextNonRetainedSuccessor(cfg, cur, pcodeView) : null;
                    if (next == null) {
                        break;
                    }
                    cur = next;
                }
            }
        }
        return collected;
    }

    private static FrozenPcodeView createFrozenPcodeView() {
        if (GlobalState.flatAPI != null) {
            return new FrozenPcodeView(GlobalState.flatAPI);
        }
        if (GlobalState.currentProgram != null) {
            return new FrozenPcodeView(GlobalState.currentProgram);
        }
        return null;
    }

    private static FinalizedOpFact replayOpAndBuildFact(
            PcodeOp op,
            int opIdx,
            NativeOpId opId,
            Address addr,
            Context ctx,
            AbsEnv outEnv,
            AbsEnv tmpEnv,
            boolean instrHasCall) {
        if (op == null) {
            return null;
        }
        int opcode = op.getOpcode();
        return switch (opcode) {
            case PcodeOp.LOAD -> replayLoad(op, opIdx, opId, addr, ctx, outEnv, tmpEnv);
            case PcodeOp.STORE -> replayStore(op, opIdx, opId, addr, ctx, outEnv, tmpEnv, instrHasCall);
            case PcodeOp.CALL, PcodeOp.CALLIND -> replayCall(op, opIdx, opId, addr, ctx, outEnv, tmpEnv, opcode);
            case PcodeOp.INT_ADD, PcodeOp.INT_SUB, PcodeOp.INT_MULT, PcodeOp.INT_LEFT, PcodeOp.INT_2COMP ->
                    replayTrackedAlu(op, opIdx, opId, addr, ctx, outEnv, tmpEnv, opcode);
            default -> replayDefaultAlu(op, outEnv, tmpEnv, opcode);
        };
    }

    private static FinalizedOpFact replayLoad(
            PcodeOp op,
            int opIdx,
            NativeOpId opId,
            Address addr,
            Context ctx,
            AbsEnv outEnv,
            AbsEnv tmpEnv) {
        KSet spaceKSet = readVarnode(op.getInput(0), outEnv, tmpEnv);
        KSet ptrKSet = readVarnode(op.getInput(1), outEnv, tmpEnv);
        Varnode dst = op.getOutput();
        int width = dst != null && dst.getSize() > 0 ? dst.getSize() : 1;
        AbsEnv preSnapshot = new AbsEnv(outEnv);
        List<AccessExtent> extents = buildExtents(
                ptrKSet, width, preSnapshot, LocalAccessKind.FIXED_SCALAR_SLOT);
        if (dst != null) {
            KSet loaded = readOnlyLoad(ptrKSet, dst.getSize(), outEnv, ctx);
            writeVarnode(dst, loaded, outEnv, tmpEnv);
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(opId)
                .instructionAddress(addr)
                .opIndex(opIdx)
                .pcodeOp(op)
                .opcode(PcodeOp.LOAD)
                .context(ctx)
                .function(ctx.getFunction())
                .preEnv(preSnapshot)
                .inputValues(List.of(nonNullKSet(spaceKSet), nonNullKSet(ptrKSet)))
                .accessExtents(extents)
                .build();
    }

    private static FinalizedOpFact replayStore(
            PcodeOp op,
            int opIdx,
            NativeOpId opId,
            Address addr,
            Context ctx,
            AbsEnv outEnv,
            AbsEnv tmpEnv,
            boolean instrHasCall) {
        KSet spaceKSet = readVarnode(op.getInput(0), outEnv, tmpEnv);
        KSet dstPtrKSet = readVarnode(op.getInput(1), outEnv, tmpEnv);
        KSet srcKSet = readVarnode(op.getInput(2), outEnv, tmpEnv);
        int width = op.getNumInputs() >= 3 && op.getInput(2).getSize() > 0
                ? op.getInput(2).getSize()
                : 1;
        AbsEnv preSnapshot = new AbsEnv(outEnv);
        readOnlyStore(dstPtrKSet, srcKSet, width, outEnv, ctx);
        if (instrHasCall) {
            // Skip CALL/CALLIND return-address push STORE extents (not source memory accesses).
            return null;
        }
        List<AccessExtent> extents = buildExtents(
                dstPtrKSet, width, preSnapshot, LocalAccessKind.FIXED_SCALAR_SLOT);
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(opId)
                .instructionAddress(addr)
                .opIndex(opIdx)
                .pcodeOp(op)
                .opcode(PcodeOp.STORE)
                .context(ctx)
                .function(ctx.getFunction())
                .preEnv(preSnapshot)
                .inputValues(List.of(nonNullKSet(spaceKSet), nonNullKSet(dstPtrKSet), nonNullKSet(srcKSet)))
                .accessExtents(extents)
                .build();
    }

    private static FinalizedOpFact replayCall(
            PcodeOp op,
            int opIdx,
            NativeOpId opId,
            Address addr,
            Context ctx,
            AbsEnv outEnv,
            AbsEnv tmpEnv,
            int opcode) {
        AbsEnv preSnapshot = new AbsEnv(outEnv);
        Function callee = resolveCallTarget(op, opcode, outEnv, tmpEnv);
        if (callee == null) {
            return null;
        }
        Address entry = callee.getEntryPoint();
        boolean isModeled = callee.isExternal()
                || (entry != null && FunctionModelManager.isFunctionAddressMapped(entry))
                || FunctionModelManager.isStd(callee);
        if (!isModeled) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.CALL_BOUNDARY)
                .opId(opId)
                .instructionAddress(addr)
                .opIndex(opIdx)
                .pcodeOp(op)
                .opcode(opcode)
                .context(ctx)
                .function(ctx.getFunction())
                .resolvedCallee(callee)
                .resolvedCalleeSymbol(callee.getName(false))
                .indirectCall(opcode == PcodeOp.CALLIND)
                .preEnv(preSnapshot)
                .build();
    }

    private static FinalizedOpFact replayTrackedAlu(
            PcodeOp op,
            int opIdx,
            NativeOpId opId,
            Address addr,
            Context ctx,
            AbsEnv outEnv,
            AbsEnv tmpEnv,
            int opcode) {
        AbsEnv preSnapshot = new AbsEnv(outEnv);
        KSet op1 = readVarnode(op.getInput(0), outEnv, tmpEnv);
        KSet op2 = op.getNumInputs() > 1 ? readVarnode(op.getInput(1), outEnv, tmpEnv) : null;
        KSet res = evaluatePureAlu(opcode, op1, op2, op.getOutput());
        writeVarnode(op.getOutput(), res, outEnv, tmpEnv);
        List<KSet> inputs = op2 != null
                ? List.of(nonNullKSet(op1), nonNullKSet(op2))
                : List.of(nonNullKSet(op1));
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .opId(opId)
                .instructionAddress(addr)
                .opIndex(opIdx)
                .pcodeOp(op)
                .opcode(opcode)
                .context(ctx)
                .function(ctx.getFunction())
                .preEnv(preSnapshot)
                .inputValues(inputs)
                .outputValue(res)
                .build();
    }

    private static FinalizedOpFact replayDefaultAlu(
            PcodeOp op, AbsEnv outEnv, AbsEnv tmpEnv, int opcode) {
        KSet op1 = op.getNumInputs() > 0 ? readVarnode(op.getInput(0), outEnv, tmpEnv) : null;
        KSet op2 = op.getNumInputs() > 1 ? readVarnode(op.getInput(1), outEnv, tmpEnv) : null;
        KSet res = evaluatePureAlu(opcode, op1, op2, op.getOutput());
        if (res != null && op.getOutput() != null) {
            writeVarnode(op.getOutput(), res, outEnv, tmpEnv);
        }
        return null;
    }

    private static Function resolveCallTarget(PcodeOp op, int opcode, AbsEnv outEnv, AbsEnv tmpEnv) {
        if (GlobalState.flatAPI == null || op.getNumInputs() < 1) {
            return null;
        }
        if (opcode == PcodeOp.CALL) {
            Address targetAddr = op.getInput(0).getAddress();
            if (targetAddr == null) {
                return null;
            }
            Function callee = GlobalState.flatAPI.getFunctionAt(targetAddr);
            return GhidraAbiAdapter.unwrapThunk(callee);
        }
        KSet targetKSet = readVarnode(op.getInput(0), outEnv, tmpEnv);
        if (targetKSet == null || !targetKSet.isNormal() || !targetKSet.isSingleton()) {
            return null;
        }
        AbsVal val = targetKSet.iterator().next();
        if (!val.getRegion().isGlobal() || val.isBigVal()) {
            return null;
        }
        Address targetAddr = GlobalState.flatAPI.toAddr(val.getValue());
        Function callee = targetAddr != null ? GlobalState.flatAPI.getFunctionAt(targetAddr) : null;
        return GhidraAbiAdapter.unwrapThunk(callee);
    }

    private static List<AccessExtent> buildExtents(
            KSet ptrKSet, int width, AbsEnv env, LocalAccessKind defaultLocalKind) {
        if (ptrKSet == null || !ptrKSet.isNormal()) {
            return List.of();
        }
        List<AbsVal> nonNull = new ArrayList<>();
        for (AbsVal val : ptrKSet) {
            if (!val.isGlobalZero() && !val.isBigVal()) {
                nonNull.add(val);
            }
        }
        if (nonNull.isEmpty()) {
            return List.of();
        }
        LocalAccessKind localKind = nonNull.size() > 1
                ? LocalAccessKind.INDEXED_OR_MULTI_LOCAL
                : defaultLocalKind;
        List<AccessExtent> extents = new ArrayList<>(nonNull.size());
        for (AbsVal ptr : nonNull) {
            if (ptr.getRegion() instanceof Heap heap) {
                HeapDescriptor desc = env.getHeapStateMap().get(heap);
                if (desc == null) {
                    desc = new HeapDescriptor(
                            heap.isValid()
                                    ? com.bai.env.HeapStateMap.LifetimeState.ALLOCATED
                                    : com.bai.env.HeapStateMap.LifetimeState.FREED,
                            heap.getSize() >= 0L ? heap.getSize() : HeapDescriptor.UNKNOWN_SIZE,
                            heap.isValid() ? null : heap.getFreeSite());
                }
                extents.add(AccessExtent.forHeap(heap, ptr.getOffset(), width, desc));
            } else if (ptr.getRegion() instanceof Local local) {
                extents.add(AccessExtent.forLocal(local, ptr.getOffset(), width, localKind));
            }
        }
        return extents;
    }

    private static KSet readOnlyLoad(KSet ptrKSet, int sizeBytes, AbsEnv outEnv, Context ctx) {
        int bits = Math.max(1, sizeBytes) * 8;
        if (ptrKSet == null || !ptrKSet.isNormal()) {
            return KSet.getTop();
        }
        KSet res = new KSet(bits);
        for (AbsVal ptr : ptrKSet) {
            if (ptr.isBigVal() || ptr.isGlobalZero()) {
                continue;
            }
            List<AbsVal> adjustedPtrs = Utils.adjustLocalAbsVal(ptr, ctx, ptrKSet.getBits());
            List<AbsVal> targets = adjustedPtrs.isEmpty() ? List.of(ptr) : adjustedPtrs;
            for (AbsVal target : targets) {
                KSet val = outEnv.get(ALoc.getALoc(target.getRegion(), target.getValue(), sizeBytes));
                if (val == null) {
                    continue;
                }
                if (res.isBot()) {
                    res = val;
                } else {
                    KSet joined = res.join(val);
                    if (joined != null) {
                        res = joined;
                    }
                }
            }
        }
        return res.isBot() ? KSet.getTop() : res;
    }

    private static void readOnlyStore(
            KSet dstPtrKSet, KSet srcKSet, int sizeBytes, AbsEnv outEnv, Context ctx) {
        if (dstPtrKSet == null || !dstPtrKSet.isNormal() || srcKSet == null || srcKSet.isBot()) {
            return;
        }
        boolean weak = !dstPtrKSet.isSingleton();
        for (AbsVal ptr : dstPtrKSet) {
            if (ptr.isBigVal() || ptr.isGlobalZero()) {
                continue;
            }
            List<AbsVal> adjustedPtrs = Utils.adjustLocalAbsVal(ptr, ctx, dstPtrKSet.getBits());
            List<AbsVal> targets = adjustedPtrs.isEmpty() ? List.of(ptr) : adjustedPtrs;
            for (AbsVal target : targets) {
                outEnv.set(ALoc.getALoc(target.getRegion(), target.getValue(), sizeBytes), srcKSet, !weak);
            }
        }
    }

    private static KSet readVarnode(Varnode vn, AbsEnv outEnv, AbsEnv tmpEnv) {
        if (vn == null) {
            return null;
        }
        if (vn.isConstant()) {
            return new KSet(vn.getSize() * 8).insert(new AbsVal(Global.getInstance(), vn.getOffset()));
        }
        ALoc aLoc = ALoc.getALoc(vn);
        if (aLoc == null) {
            return KSet.getTop();
        }
        return vn.isUnique() ? tmpEnv.get(aLoc) : outEnv.get(aLoc);
    }

    private static void writeVarnode(Varnode dst, KSet val, AbsEnv outEnv, AbsEnv tmpEnv) {
        if (dst == null || val == null || val.isBot()) {
            return;
        }
        ALoc dstALoc = ALoc.getALoc(dst);
        if (dstALoc == null) {
            return;
        }
        if (dst.isUnique()) {
            tmpEnv.set(dstALoc, val, true);
        } else if (dst.isRegister() || dst.isAddress()) {
            outEnv.set(dstALoc, val, true);
        }
    }

    private static KSet nonNullKSet(KSet kSet) {
        return kSet == null ? KSet.getTop() : kSet;
    }

    private static KSet evaluatePureAlu(int opcode, KSet op1, KSet op2, Varnode dst) {
        int outBits = dst != null && dst.getSize() > 0 ? dst.getSize() * 8 : 32;
        if (op1 == null) {
            return null;
        }
        return switch (opcode) {
            case PcodeOp.COPY -> op1;
            case PcodeOp.INT_ZEXT -> op1.int_zext(outBits);
            case PcodeOp.INT_SEXT -> op1.int_sext(outBits);
            case PcodeOp.INT_2COMP -> op1.int_2comp();
            case PcodeOp.INT_NEGATE -> op1.int_negate();
            case PcodeOp.BOOL_NEGATE -> op1.bool_not();
            case PcodeOp.POPCOUNT -> op1.count_bits(outBits);
            case PcodeOp.INT_ADD -> op2 != null ? op1.add(op2) : KSet.getTop();
            case PcodeOp.INT_SUB -> op2 != null ? op1.sub(op2) : KSet.getTop();
            case PcodeOp.INT_MULT -> op2 != null ? op1.mult(op2) : KSet.getTop();
            case PcodeOp.INT_DIV -> op2 != null ? op1.div(op2) : KSet.getTop();
            case PcodeOp.INT_SDIV -> op2 != null ? op1.sdiv(op2) : KSet.getTop();
            case PcodeOp.INT_REM -> op2 != null ? op1.rem(op2) : KSet.getTop();
            case PcodeOp.INT_SREM -> op2 != null ? op1.srem(op2) : KSet.getTop();
            case PcodeOp.INT_LEFT -> op2 != null ? op1.lshift(op2) : KSet.getTop();
            case PcodeOp.INT_RIGHT -> op2 != null ? op1.rshift(op2) : KSet.getTop();
            case PcodeOp.INT_SRIGHT -> op2 != null ? op1.srshift(op2) : KSet.getTop();
            case PcodeOp.INT_XOR -> op2 != null ? op1.int_xor(op2) : KSet.getTop();
            case PcodeOp.INT_AND -> op2 != null ? op1.int_and(op2) : KSet.getTop();
            case PcodeOp.INT_OR -> op2 != null ? op1.int_or(op2) : KSet.getTop();
            case PcodeOp.INT_CARRY -> op2 != null ? op1.int_carry(op2) : KSet.getTop();
            case PcodeOp.INT_SCARRY -> op2 != null ? op1.int_scarry(op2) : KSet.getTop();
            case PcodeOp.INT_SBORROW -> op2 != null ? op1.int_sborrow(op2) : KSet.getTop();
            case PcodeOp.INT_LESS -> op2 != null ? op1.int_less(op2) : KSet.getTop();
            case PcodeOp.INT_SLESS -> op2 != null ? op1.int_sless(op2) : KSet.getTop();
            case PcodeOp.INT_LESSEQUAL -> op2 != null ? op1.int_less(op2).bool_or(op1.int_equal(op2)) : KSet.getTop();
            case PcodeOp.INT_SLESSEQUAL -> op2 != null ? op1.int_sless(op2).bool_or(op1.int_equal(op2)) : KSet.getTop();
            case PcodeOp.INT_EQUAL -> op2 != null ? op1.int_equal(op2) : KSet.getTop();
            case PcodeOp.INT_NOTEQUAL -> op2 != null ? op1.int_equal(op2).bool_not() : KSet.getTop();
            case PcodeOp.BOOL_XOR -> op2 != null ? op1.bool_xor(op2) : KSet.getTop();
            case PcodeOp.BOOL_AND -> op2 != null ? op1.bool_and(op2) : KSet.getTop();
            case PcodeOp.BOOL_OR -> op2 != null ? op1.bool_or(op2) : KSet.getTop();
            case PcodeOp.PIECE -> op2 != null ? op1.piece(op2) : KSet.getTop();
            case PcodeOp.SUBPIECE -> op2 != null ? op1.subPiece(op2, outBits) : KSet.getTop();
            default -> dst != null ? KSet.getTop() : null;
        };
    }

    /**
     * Get all names of all registered checkers.
     *
     * @return a string array of checker names.
     */
    public static String[] getCheckerNames() {
        return LEGACY_CHECKER_MAP.keySet().toArray(new String[0]);
    }

    /**
     * Checks if the given checker name has registered.
     *
     * @param name the checker name.
     * @return true if the checker name has registered, false otherwise.
     */
    public static boolean hasChecker(String name) {
        return LEGACY_CHECKER_MAP.containsKey(name);
    }
}
