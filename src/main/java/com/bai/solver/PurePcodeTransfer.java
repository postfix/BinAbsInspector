package com.bai.solver;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.AccessExtent;
import com.bai.env.AccessExtent.LocalAccessKind;
import com.bai.env.Context;
import com.bai.env.FlagGuardMap.GuardEntry;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.funcs.ConservativeUnknownCallModel;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.funcs.FunctionSignatureRegistry;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.funcs.externalfuncs.VarArgsFunctionBase;
import com.bai.env.region.External;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.env.region.RegionBase;
import com.bai.solver.FinalizedOpFact.FactKind;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.PcodeSupportInventory.Category;
import com.bai.solver.PcodeSupportInventory.OpcodeClassification;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.Architecture;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GhidraAbiAdapter.CallingConventionResolution;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import com.bai.util.Utils;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.javimmutable.collections.JImmutableMap.Entry;

/**
 * Pure single-instruction and single-operation Raw P-code transfer engine shared between
 * convergence ({@link PcodeVisitor}) and read-only post-convergence replay (§6.1–§6.3, §7, §8).
 * Never mutates Ghidra {@link Program} and never invokes inline checkers.
 */
public final class PurePcodeTransfer {

    /**
     * Maximum fixed-point iterations for intra-instruction {@code REP*} backward edges (§6.1).
     */
    public static final int MAX_REP_ITERATIONS = 8;

    /**
     * Package-private callback used solely by {@link PcodeVisitor} during convergence to handle
     * inter-instruction control flow, interprocedural calls, and obligation diagnostics.
     */
    interface ControlFlowHandler {

        void onBranch(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv);

        void onCBranch(
                PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, boolean isLastOp, GuardEntry condGuard);

        void onBranchInd(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv);

        void onCall(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, int opIndex, NativeOpId opId);

        void onCallInd(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, int opIndex, NativeOpId opId);

        void onReturn(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv);

        boolean shouldAbortInstruction();

        boolean isCallInstruction();

        void onUnsupportedOp(PcodeOp pcode, NativeOpId opId, OpcodeClassification classification);

        void onRepLoopWidened(Address instrAddr, NativeInstrId instrId);
    }

    /**
     * Resolved PE IAT or external-symbol target discovered prior to {@code AbsEnv.get}.
     */
    public record ExternalResolution(String symbolName, Function externalFunction, External region) {
    }

    /**
     * Immutable instruction-level transfer result.
     */
    public record InstructionResult(
            AbsEnv outEnv,
            AbsEnv tmpEnv,
            List<FinalizedOpFact> emittedFacts,
            boolean repWidened,
            Map<ALoc, GuardEntry> uniqueFlagGuards) {
    }

    private final Context context;
    private final ReadOnlyRunContext runCtx;
    private final FrozenPcodeView pcodeView;
    private final ResolvedCallSiteIndex resolvedCallSiteIndex;
    private final boolean replay;
    private final OpFactObserver observer;
    private final ControlFlowHandler controlFlowHandler;

    public PurePcodeTransfer(
            Context context,
            ReadOnlyRunContext runCtx,
            FrozenPcodeView pcodeView,
            OpFactObserver observer) {
        this(
                context,
                runCtx,
                pcodeView,
                null,
                observer != null && observer != OpFactObserver.NOOP,
                observer,
                null);
    }

    public PurePcodeTransfer(
            Context context,
            ReadOnlyRunContext runCtx,
            FrozenPcodeView pcodeView,
            ResolvedCallSiteIndex resolvedCallSiteIndex,
            boolean replay,
            OpFactObserver observer) {
        this(context, runCtx, pcodeView, resolvedCallSiteIndex, replay, observer, null);
    }

    private PurePcodeTransfer(
            Context context,
            ReadOnlyRunContext runCtx,
            FrozenPcodeView pcodeView,
            ResolvedCallSiteIndex resolvedCallSiteIndex,
            boolean replay,
            OpFactObserver observer,
            ControlFlowHandler controlFlowHandler) {
        this.context = Objects.requireNonNull(context, "context");
        this.runCtx = Objects.requireNonNull(runCtx, "runCtx");
        this.pcodeView = pcodeView != null ? pcodeView : runCtx.pcodeView();
        this.resolvedCallSiteIndex = resolvedCallSiteIndex;
        this.replay = replay;
        this.observer = observer != null ? observer : OpFactObserver.NOOP;
        this.controlFlowHandler = controlFlowHandler;
    }

    static PurePcodeTransfer forConvergence(
            Context context,
            ReadOnlyRunContext runCtx,
            FrozenPcodeView pcodeView,
            ControlFlowHandler controlFlowHandler) {
        return new PurePcodeTransfer(
                context,
                runCtx,
                pcodeView,
                null,
                false,
                OpFactObserver.NOOP,
                Objects.requireNonNull(controlFlowHandler, "controlFlowHandler"));
    }

    public static PurePcodeTransfer forReplay(
            Context context,
            ReadOnlyRunContext runCtx,
            FrozenPcodeView pcodeView,
            ResolvedCallSiteIndex resolvedCallSiteIndex,
            OpFactObserver observer) {
        return new PurePcodeTransfer(
                context,
                runCtx,
                pcodeView,
                resolvedCallSiteIndex,
                true,
                observer,
                null);
    }

    public boolean isReplay() {
        return replay;
    }

    public Context getContext() {
        return context;
    }

    public ReadOnlyRunContext getRunContext() {
        return runCtx;
    }

    /**
     * Executes all Raw P-code ops of the instruction at {@code address} starting from {@code inEnv}.
     */
    public InstructionResult executeInstruction(Address address, AbsEnv inEnv) {
        if (address == null || pcodeView == null) {
            return new InstructionResult(new AbsEnv(inEnv), new AbsEnv(), List.of(), false, Map.of());
        }
        FrozenInstructionOps instrOps = pcodeView.get(address);
        if (instrOps == null) {
            return new InstructionResult(new AbsEnv(inEnv), new AbsEnv(), List.of(), false, Map.of());
        }
        return executeInstruction(instrOps, inEnv);
    }

    /**
     * Executes all Raw P-code ops in {@code instrOps}, handling intra-instruction constant
     * {@code BRANCH}/{@code CBRANCH} edges, {@code REP*} bounded widening, and single-emission
     * post-widening replay.
     */
    public InstructionResult executeInstruction(FrozenInstructionOps instrOps, AbsEnv inEnv) {
        Objects.requireNonNull(instrOps, "instrOps");
        AbsEnv baseInEnv = inEnv != null ? inEnv : new AbsEnv();
        int n = instrOps.opCount();
        if (n == 0) {
            return new InstructionResult(new AbsEnv(baseInEnv), new AbsEnv(), List.of(), false, Map.of());
        }

        if (!hasIntraInstructionJump(instrOps)) {
            return executeStraightLine(instrOps, baseInEnv);
        }
        return executeWithIntraJumps(instrOps, baseInEnv);
    }

    private static boolean hasIntraInstructionJump(FrozenInstructionOps instrOps) {
        Address instrAddr = instrOps.address();
        for (int i = 0; i < instrOps.opCount(); i++) {
            if (resolveIntraJumpTargetPc(instrOps.op(i), i, instrAddr) != null) {
                return true;
            }
        }
        return false;
    }

    private static Integer resolveIntraJumpTargetPc(PcodeOp op, int opPc, Address instrAddr) {
        if (op == null || op.getNumInputs() == 0 || op.getInput(0) == null) {
            return null;
        }
        int opcode = op.getOpcode();
        if (opcode != PcodeOp.BRANCH && opcode != PcodeOp.CBRANCH) {
            return null;
        }
        Varnode target = op.getInput(0);
        if (target.isConstant()) {
            return opPc + (int) target.getOffset();
        }
        if (target.isAddress() && instrAddr != null && instrAddr.equals(target.getAddress())) {
            return 0;
        }
        return null;
    }

    private InstructionResult executeStraightLine(FrozenInstructionOps instrOps, AbsEnv baseInEnv) {
        AbsEnv outEnv = new AbsEnv(baseInEnv);
        AbsEnv tmpEnv = new AbsEnv();
        IntraOpState intraState = new IntraOpState();
        List<FinalizedOpFact> facts = replay ? new ArrayList<>(instrOps.opCount()) : List.of();
        int n = instrOps.opCount();
        for (int i = 0; i < n; i++) {
            PcodeOp op = instrOps.op(i);
            NativeOpId opId = instrOps.opId(i);
            boolean isLastOp = (i == n - 1);
            FinalizedOpFact fact = executeOpInternal(
                    op, i, opId, isLastOp, outEnv, tmpEnv, intraState, false);
            if (fact != null && replay) {
                facts.add(fact);
                observer.onOpFact(fact);
            }
            if (controlFlowHandler != null && controlFlowHandler.shouldAbortInstruction()) {
                break;
            }
        }
        return new InstructionResult(
                outEnv,
                tmpEnv,
                facts,
                false,
                Collections.unmodifiableMap(new LinkedHashMap<>(intraState.uniqueFlagGuards)));
    }

    private InstructionResult executeWithIntraJumps(FrozenInstructionOps instrOps, AbsEnv baseInEnv) {
        int n = instrOps.opCount();
        AbsEnv[] pcInOut = new AbsEnv[n + 1];
        AbsEnv[] pcTmp = new AbsEnv[n + 1];
        int[] visitCount = new int[n];
        IntraOpState[] pcIntra = new IntraOpState[n + 1];
        FinalizedOpFact[] latestFacts = new FinalizedOpFact[n];

        pcInOut[0] = new AbsEnv(baseInEnv);
        pcTmp[0] = new AbsEnv();
        pcIntra[0] = new IntraOpState();

        Set<ALoc> loopWrittenALocs = new LinkedHashSet<>();
        RepStoreSummary loopStoreSummary = new RepStoreSummary();
        boolean[] concreteNonGlobalStoreSeen = new boolean[n];
        boolean sawBackEdge = false;
        KSet loopStoredVal = KSet.getBot(runCtx.architecture().getWordBits());
        boolean repWidened = false;

        Deque<Integer> pcQueue = new ArrayDeque<>();
        pcQueue.add(0);

        while (!pcQueue.isEmpty()) {
            int pc = pcQueue.poll();
            if (pc < 0 || pc >= n || pcInOut[pc] == null) {
                continue;
            }
            AbsEnv curOut = new AbsEnv(pcInOut[pc]);
            AbsEnv curTmp = new AbsEnv(pcTmp[pc]);
            IntraOpState curIntra = pcIntra[pc].copy();

            PcodeOp op = instrOps.op(pc);
            NativeOpId opId = instrOps.opId(pc);
            int opcode = op.getOpcode();

            Integer intraTargetPc = resolveIntraJumpTargetPc(op, pc, instrOps.address());
            if (opcode == PcodeOp.BRANCH && intraTargetPc != null) {
                int targetPc = intraTargetPc;
                if (replay) {
                    latestFacts[pc] = buildControlFact(op, pc, opId, curOut, curTmp, repWidened);
                }
                if (targetPc < 0 || targetPc >= n) {
                    joinPcState(n, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
                    continue;
                }
                if (targetPc <= pc) {
                    sawBackEdge = true;
                    visitCount[targetPc]++;
                    if (visitCount[targetPc] >= MAX_REP_ITERATIONS) {
                        repWidened = true;
                        applyRepWidening(curOut, curTmp, loopWrittenALocs, loopStoreSummary, loopStoredVal);
                        if (controlFlowHandler != null) {
                            controlFlowHandler.onRepLoopWidened(instrOps.address(), instrOps.instrId());
                        }
                        if (replay) {
                            stampPostWideningLoopFacts(
                                    instrOps,
                                    targetPc,
                                    pc,
                                    curOut,
                                    curTmp,
                                    curIntra,
                                    concreteNonGlobalStoreSeen,
                                    loopStoreSummary,
                                    loopStoredVal,
                                    latestFacts);
                        }
                        int exitPc = findIntraLoopExitPc(instrOps, targetPc, pc);
                        joinPcState(exitPc, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
                        continue;
                    }
                }
                joinPcState(targetPc, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
                continue;
            }

            if (opcode == PcodeOp.CBRANCH && intraTargetPc != null) {
                int targetPc = intraTargetPc;
                KSet condKSet = getKSet(op.getInput(1), curOut, curTmp, op);
                if (replay) {
                    latestFacts[pc] = buildCBranchFact(op, pc, opId, curOut, condKSet, repWidened);
                }
                boolean takeBranch = !condKSet.isFalse();
                boolean takeFall = !condKSet.isTrue();

                if (takeBranch) {
                    if (targetPc < 0 || targetPc >= n) {
                        joinPcState(n, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
                    } else if (targetPc <= pc) {
                        sawBackEdge = true;
                        visitCount[targetPc]++;
                        if (visitCount[targetPc] >= MAX_REP_ITERATIONS) {
                            repWidened = true;
                            applyRepWidening(curOut, curTmp, loopWrittenALocs, loopStoreSummary, loopStoredVal);
                            if (controlFlowHandler != null) {
                                controlFlowHandler.onRepLoopWidened(instrOps.address(), instrOps.instrId());
                            }
                            if (replay) {
                                stampPostWideningLoopFacts(
                                        instrOps,
                                        targetPc,
                                        pc,
                                        curOut,
                                        curTmp,
                                        curIntra,
                                        concreteNonGlobalStoreSeen,
                                        loopStoreSummary,
                                        loopStoredVal,
                                        latestFacts);
                            }
                            joinPcState(pc + 1, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
                        } else {
                            joinPcState(targetPc, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
                        }
                    } else {
                        joinPcState(targetPc, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
                    }
                }
                if (takeFall) {
                    joinPcState(pc + 1, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
                }
                continue;
            }

            if (op.getOutput() != null) {
                ALoc outLoc = ALoc.getALoc(op.getOutput());
                if (outLoc != null) {
                    loopWrittenALocs.add(outLoc);
                }
            }
            boolean scopedLoopStore = false;
            if (opcode == PcodeOp.STORE) {
                KSet stored = op.getNumInputs() >= 3
                        ? getKSet(op.getInput(2), curOut, curTmp, op)
                        : KSet.getTop();
                KSet joined = loopStoredVal.join(stored);
                if (joined != null) {
                    loopStoredVal = joined;
                }
                scopedLoopStore = recordLoopStoreTarget(
                        op,
                        pc,
                        stored,
                        curOut,
                        curTmp,
                        sawBackEdge,
                        concreteNonGlobalStoreSeen,
                        loopStoreSummary);
            }

            boolean isLastOp = (pc == n - 1);
            FinalizedOpFact fact = scopedLoopStore
                    ? transferScopedLoopStore(
                            op, pc, opId, curOut, curTmp, curIntra, loopStoreSummary, loopStoredVal, repWidened)
                    : executeOpInternal(op, pc, opId, isLastOp, curOut, curTmp, curIntra, repWidened);
            if (replay && fact != null) {
                latestFacts[pc] = fact;
            }
            if (controlFlowHandler != null && controlFlowHandler.shouldAbortInstruction()) {
                pcInOut[n] = curOut;
                pcTmp[n] = curTmp;
                pcIntra[n] = curIntra;
                break;
            }
            joinPcState(pc + 1, curOut, curTmp, curIntra, pcInOut, pcTmp, pcIntra, pcQueue);
        }

        AbsEnv finalOut = pcInOut[n] != null ? pcInOut[n] : new AbsEnv(baseInEnv);
        AbsEnv finalTmp = pcTmp[n] != null ? pcTmp[n] : new AbsEnv();
        Map<ALoc, GuardEntry> finalGuards = pcIntra[n] != null
                ? Collections.unmodifiableMap(new LinkedHashMap<>(pcIntra[n].uniqueFlagGuards))
                : Map.of();

        List<FinalizedOpFact> emitted = new ArrayList<>();
        if (replay) {
            for (int i = 0; i < n; i++) {
                FinalizedOpFact fact = latestFacts[i];
                if (fact != null) {
                    emitted.add(fact);
                    observer.onOpFact(fact);
                }
            }
        }
        return new InstructionResult(finalOut, finalTmp, emitted, repWidened, finalGuards);
    }

    private void stampPostWideningLoopFacts(
            FrozenInstructionOps instrOps,
            int loopStartPc,
            int loopEndPc,
            AbsEnv widenedOut,
            AbsEnv widenedTmp,
            IntraOpState intraState,
            boolean[] concreteNonGlobalStoreSeen,
            RepStoreSummary loopStoreSummary,
            KSet loopStoredVal,
            FinalizedOpFact[] latestFacts) {
        AbsEnv simOut = new AbsEnv(widenedOut);
        AbsEnv simTmp = new AbsEnv(widenedTmp);
        IntraOpState simIntra = intraState.copy();
        int limit = Math.min(loopEndPc, instrOps.opCount() - 1);
        for (int pc = loopStartPc; pc <= limit; pc++) {
            PcodeOp op = instrOps.op(pc);
            int opcode = op.getOpcode();
            if (resolveIntraJumpTargetPc(op, pc, instrOps.address()) != null) {
                latestFacts[pc] = buildControlFact(op, pc, instrOps.opId(pc), simOut, simTmp, true);
                continue;
            }
            FinalizedOpFact fact;
            if (opcode == PcodeOp.STORE
                    && pc < concreteNonGlobalStoreSeen.length
                    && concreteNonGlobalStoreSeen[pc]
                    && !loopStoreSummary.hasUncertainTarget
                    && !loopStoreSummary.regionBounds.isEmpty()) {
                fact = transferScopedLoopStore(
                        op, pc, instrOps.opId(pc), simOut, simTmp, simIntra, loopStoreSummary, loopStoredVal, true);
            } else {
                fact = executeOpInternal(
                        op,
                        pc,
                        instrOps.opId(pc),
                        pc == instrOps.opCount() - 1,
                        simOut,
                        simTmp,
                        simIntra,
                        true);
            }
            if (fact != null) {
                latestFacts[pc] = fact;
            }
        }
    }

    private static int findIntraLoopExitPc(FrozenInstructionOps instrOps, int loopStartPc, int backPc) {
        int n = instrOps.opCount();
        for (int pc = loopStartPc; pc < backPc; pc++) {
            PcodeOp op = instrOps.op(pc);
            if (op.getOpcode() == PcodeOp.CBRANCH
                    && op.getNumInputs() > 0
                    && op.getInput(0) != null
                    && op.getInput(0).isConstant()) {
                int target = pc + (int) op.getInput(0).getOffset();
                if (target > backPc || target < 0 || target >= n) {
                    return Math.max(0, Math.min(n, target));
                }
            }
        }
        return Math.min(n, backPc + 1);
    }

    private static void joinPcState(
            int targetPc,
            AbsEnv outEnv,
            AbsEnv tmpEnv,
            IntraOpState intra,
            AbsEnv[] pcInOut,
            AbsEnv[] pcTmp,
            IntraOpState[] pcIntra,
            Deque<Integer> queue) {
        if (targetPc < 0 || targetPc >= pcInOut.length) {
            return;
        }
        if (pcInOut[targetPc] == null) {
            pcInOut[targetPc] = new AbsEnv(outEnv);
            pcTmp[targetPc] = new AbsEnv(tmpEnv);
            pcIntra[targetPc] = intra.copy();
            if (targetPc < pcInOut.length - 1 && !queue.contains(targetPc)) {
                queue.add(targetPc);
            }
            return;
        }
        AbsEnv.JoinResult outJoin = AbsEnv.joinWithChange(pcInOut[targetPc], outEnv);
        AbsEnv.JoinResult tmpJoin = AbsEnv.joinWithChange(pcTmp[targetPc], tmpEnv);
        boolean intraChanged = pcIntra[targetPc].intersectWith(intra);
        if (outJoin.changed() || tmpJoin.changed() || intraChanged) {
            pcInOut[targetPc] = outJoin.merged();
            pcTmp[targetPc] = tmpJoin.merged();
            if (targetPc < pcInOut.length - 1 && !queue.contains(targetPc)) {
                queue.add(targetPc);
            }
        }
    }

    private boolean recordLoopStoreTarget(
            PcodeOp op,
            int pc,
            KSet stored,
            AbsEnv curOut,
            AbsEnv curTmp,
            boolean sawBackEdge,
            boolean[] concreteNonGlobalStoreSeen,
            RepStoreSummary summary) {
        summary.hasStore = true;
        if (op.getNumInputs() < 2 || op.getInput(0) == null || !op.getInput(0).isConstant()) {
            summary.hasUncertainTarget = true;
            return false;
        }
        KSet dstPtrKSet = getKSet(op.getInput(1), curOut, curTmp, op);
        boolean canScopeWiden = sawBackEdge
                && pc >= 0
                && pc < concreteNonGlobalStoreSeen.length
                && concreteNonGlobalStoreSeen[pc]
                && !summary.hasUncertainTarget
                && !summary.regionBounds.isEmpty();
        if (dstPtrKSet.isTop() || dstPtrKSet.isUninitialized() || dstPtrKSet.isBot()) {
            if (canScopeWiden) {
                return true;
            }
            summary.hasUncertainTarget = true;
            return false;
        }
        int widthBytes = op.getNumInputs() >= 3 && op.getInput(2) != null && op.getInput(2).getSize() > 0
                ? op.getInput(2).getSize()
                : 1;
        int storeBytes = resolveStoreByteWidth(stored, widthBytes);
        int targetCount = 0;
        boolean sawGlobal = false;
        for (AbsVal ptr : dstPtrKSet) {
            if (ptr.isGlobalZero()) {
                continue;
            }
            if (ptr.isBigVal() || ptr.getRegion().isExternal()) {
                if (canScopeWiden) {
                    return true;
                }
                summary.hasUncertainTarget = true;
                return false;
            }
            List<AbsVal> adjusted = Utils.adjustLocalAbsVal(ptr, context, dstPtrKSet.getBits());
            List<AbsVal> concrete = adjusted.isEmpty() ? List.of(ptr) : adjusted;
            targetCount += concrete.size();
            if (targetCount > runCtx.kLimit()) {
                if (canScopeWiden) {
                    return true;
                }
                summary.hasUncertainTarget = true;
                return false;
            }
            for (AbsVal target : concrete) {
                RegionBase region = target.getRegion();
                if (region.isGlobal()) {
                    sawGlobal = true;
                }
                summary.recordWrite(region, target.getValue(), storeBytes);
            }
        }
        if (targetCount == 0) {
            if (canScopeWiden) {
                return true;
            }
            summary.hasUncertainTarget = true;
            return false;
        }
        if (!sawGlobal && pc >= 0 && pc < concreteNonGlobalStoreSeen.length) {
            concreteNonGlobalStoreSeen[pc] = true;
        }
        return false;
    }

    private FinalizedOpFact transferScopedLoopStore(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            RepStoreSummary storeSummary,
            KSet storedVal,
            boolean repWidened) {
        Varnode addressSpaceId = pcode.getInput(0);
        Varnode dst = pcode.getInput(1);
        Varnode src = pcode.getInput(2);
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;

        KSet spaceKSet = getKSet(addressSpaceId, inOutEnv, tmpEnv, pcode);
        KSet dstPtrKSet = getKSet(dst, inOutEnv, tmpEnv, pcode);
        KSet srcKSet = getKSet(src, inOutEnv, tmpEnv, pcode);
        int widthBytes = src != null && src.getSize() > 0 ? src.getSize() : 1;
        List<AccessExtent> extents = buildAccessExtents(dst, dstPtrKSet, widthBytes, inOutEnv, intraState);

        ProvenanceSet widenedProv = ProvenanceSet.incomplete(DiagnosticCode.CONVERGENCE_WIDENED);
        KSet widenedTop = KSet.getTop(widenedProv);
        KSet effectiveStore = storedVal != null && !storedVal.isBot()
                ? storedVal.addProvenance(widenedProv)
                : widenedTop;
        applyKnownLoopRegionWidening(inOutEnv, storeSummary, effectiveStore, widenedTop);

        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(pcode))
                .opIndex(opIndex)
                .pcodeOp(pcode)
                .opcode(PcodeOp.STORE)
                .context(context)
                .function(context.getFunction())
                .preEnv(preSnapshot)
                .postEnv(new AbsEnv(inOutEnv))
                .inputValues(List.of(spaceKSet, dstPtrKSet, srcKSet))
                .readALocs(collectInputALocs(pcode))
                .writtenALocs(List.of())
                .accessExtents(extents)
                .repWidened(repWidened)
                .build();
    }

    private void applyRepWidening(
            AbsEnv outEnv,
            AbsEnv tmpEnv,
            Set<ALoc> writtenALocs,
            RepStoreSummary storeSummary,
            KSet storedVal) {
        ProvenanceSet widenedProv = ProvenanceSet.incomplete(DiagnosticCode.CONVERGENCE_WIDENED);
        KSet widenedTop = KSet.getTop(widenedProv);
        for (ALoc loc : writtenALocs) {
            if (loc.isPC()) {
                continue;
            }
            if (loc.getRegion().isUnique()) {
                tmpEnv.set(loc, widenedTop, true);
            } else {
                outEnv.set(loc, widenedTop, true);
            }
        }
        if (storeSummary.hasStore) {
            KSet effectiveStore = storedVal != null && !storedVal.isBot()
                    ? storedVal.addProvenance(widenedProv)
                    : widenedTop;
            applyKnownLoopRegionWidening(outEnv, storeSummary, effectiveStore, widenedTop);
        }
        if (!replay && runCtx.runSession() != null) {
            ScopeId scope = buildScopeId();
            runCtx.runSession().getDiagnosticCollector().emit(
                    DiagnosticCode.CONVERGENCE_WIDENED,
                    DiagnosticSeverity.WARNING,
                    "REP* intra-instruction loop widened after " + MAX_REP_ITERATIONS + " iterations",
                    scope,
                    null);
        }
    }

    private void applyKnownLoopRegionWidening(
            AbsEnv outEnv, RepStoreSummary storeSummary, KSet effectiveStore, KSet widenedTop) {
        if (storeSummary.hasUncertainTarget || storeSummary.regionBounds.isEmpty()) {
            outEnv.clobberWritable(effectiveStore, context);
            return;
        }
        boolean needFullWritableClobber = false;
        for (Map.Entry<RegionBase, long[]> entry : storeSummary.regionBounds.entrySet()) {
            RegionBase region = entry.getKey();
            long[] bounds = entry.getValue();
            long minBegin = bounds[0];
            long maxEnd = bounds[1];
            long firstBegin = bounds[2];
            long lastBegin = bounds[3];
            if (region instanceof Local local) {
                long extent = Math.max(local.getFrameExtent(), Local.DEFAULT_SIZE);
                long spanBegin;
                long spanEnd;
                if (minBegin < 0L) {
                    spanBegin = lastBegin < firstBegin ? Math.min(-extent, minBegin) : minBegin;
                    spanEnd = Math.max(0L, maxEnd);
                } else {
                    spanBegin = lastBegin < firstBegin ? 0L : minBegin;
                    spanEnd = Math.max(maxEnd, extent);
                }
                widenRegionSpan(outEnv, local, spanBegin, spanEnd, widenedTop);
            } else if (region instanceof Heap heap) {
                long heapSize = heap.getSize() > 0L ? heap.getSize() : Heap.DEFAULT_SIZE;
                long spanBegin = lastBegin < firstBegin ? 0L : Math.min(minBegin, heapSize);
                long spanEnd = Math.max(maxEnd, heapSize);
                widenRegionSpan(outEnv, heap, spanBegin, spanEnd, widenedTop);
            } else if (region.isGlobal()) {
                needFullWritableClobber = !widenMatchingGlobalEntries(
                        outEnv, minBegin, maxEnd, widenedTop);
                if (needFullWritableClobber) {
                    break;
                }
            } else {
                needFullWritableClobber = true;
                break;
            }
        }
        if (needFullWritableClobber) {
            outEnv.clobberWritable(effectiveStore, context);
        }
    }

    private static void widenRegionSpan(
            AbsEnv outEnv, RegionBase region, long spanBegin, long spanEnd, KSet widenedTop) {
        if (spanEnd <= spanBegin) {
            return;
        }
        long cursor = spanBegin;
        while (cursor < spanEnd) {
            int chunkLen = (int) Math.min(Integer.MAX_VALUE, spanEnd - cursor);
            if (chunkLen <= 0) {
                break;
            }
            outEnv.set(ALoc.getALoc(region, cursor, chunkLen), widenedTop, false);
            cursor += chunkLen;
        }
    }

    private boolean widenMatchingGlobalEntries(
            AbsEnv outEnv, long minBegin, long maxEnd, KSet widenedTop) {
        Program program = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        if (program == null || program.getMemory() == null) {
            return false;
        }
        List<MemoryBlock> matchingBlocks = new ArrayList<>();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            if (block == null || !block.isWrite() || block.getStart() == null) {
                continue;
            }
            long blkStart = block.getStart().getOffset();
            long blkEnd = block.getEnd() != null ? block.getEnd().getOffset() + 1L : blkStart + block.getSize();
            if (blkStart < maxEnd && minBegin < blkEnd) {
                matchingBlocks.add(block);
            }
        }
        if (matchingBlocks.isEmpty()) {
            return true;
        }
        for (MemoryBlock block : matchingBlocks) {
            long blkStart = block.getStart().getOffset();
            long blkEnd = block.getEnd() != null ? block.getEnd().getOffset() + 1L : blkStart + block.getSize();
            List<ALoc> toWiden = new ArrayList<>();
            for (Entry<ALoc, KSet> e : outEnv.getEnvMap()) {
                ALoc loc = e.getKey();
                if (loc.getRegion().isGlobal()
                        && loc.getBegin() < blkEnd
                        && blkStart < loc.getBegin() + loc.getLen()) {
                    toWiden.add(loc);
                }
            }
            for (ALoc loc : toWiden) {
                outEnv.set(loc, widenedTop, false);
            }
        }
        return true;
    }

    /**
     * Executes a single P-code operation in place against {@code inOutEnv} and {@code tmpEnv}.
     */
    public FinalizedOpFact executeSingleOp(
            PcodeOp pcode, int opIndex, NativeOpId opId, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        Objects.requireNonNull(pcode, "pcode");
        Objects.requireNonNull(inOutEnv, "inOutEnv");
        Objects.requireNonNull(tmpEnv, "tmpEnv");
        FinalizedOpFact fact = executeOpInternal(
                pcode, opIndex, opId, false, inOutEnv, tmpEnv, new IntraOpState(), false);
        if (fact != null && replay) {
            observer.onOpFact(fact);
        }
        return fact;
    }

    private FinalizedOpFact executeOpInternal(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            boolean isLastOp,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            boolean repWidened) {
        int opcode = pcode.getOpcode();
        OpcodeClassification classification = PcodeSupportInventory.classifyVisitorOp(opcode);
        if (classification.category() == Category.UNSUPPORTED
                || classification.category() == Category.UNKNOWN) {
            return handleUnsupportedOp(
                    pcode, opIndex, opId, inOutEnv, tmpEnv, intraState, classification, repWidened);
        }
        if (classification.category() == Category.NOT_APPLICABLE) {
            return handleNotApplicableOp(pcode, opIndex, opId, inOutEnv, tmpEnv, intraState, repWidened);
        }

        return switch (opcode) {
            case PcodeOp.COPY -> transferCopy(pcode, opIndex, opId, inOutEnv, tmpEnv, intraState, repWidened);
            case PcodeOp.LOAD -> transferLoad(pcode, opIndex, opId, inOutEnv, tmpEnv, intraState, repWidened);
            case PcodeOp.STORE -> transferStore(pcode, opIndex, opId, inOutEnv, tmpEnv, intraState, repWidened);
            case PcodeOp.BRANCH -> transferBranch(pcode, opIndex, opId, inOutEnv, tmpEnv, repWidened);
            case PcodeOp.CBRANCH -> transferCBranch(
                    pcode, opIndex, opId, isLastOp, inOutEnv, tmpEnv, intraState, repWidened);
            case PcodeOp.BRANCHIND -> transferBranchInd(pcode, opIndex, opId, inOutEnv, tmpEnv, repWidened);
            case PcodeOp.CALL -> transferCall(pcode, opIndex, opId, inOutEnv, tmpEnv, repWidened, false);
            case PcodeOp.CALLIND -> transferCall(pcode, opIndex, opId, inOutEnv, tmpEnv, repWidened, true);
            case PcodeOp.RETURN -> transferReturn(pcode, opIndex, opId, inOutEnv, tmpEnv, repWidened);
            default -> transferAluOp(pcode, opIndex, opId, inOutEnv, tmpEnv, intraState, repWidened);
        };
    }

    private FinalizedOpFact handleUnsupportedOp(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            OpcodeClassification classification,
            boolean repWidened) {
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;
        int opcode = pcode.getOpcode();
        Varnode dst = pcode.getOutput();
        List<KSet> inputs = readAllInputs(pcode, inOutEnv, tmpEnv);
        List<ALoc> readLocs = collectInputALocs(pcode);
        KSet widenedTop = KSet.getTop(ProvenanceSet.incomplete(DiagnosticCode.UNSUPPORTED_PCODE_OP));

        if (dst != null) {
            invalidateIntraTracking(dst, intraState);
            setKSet(dst, widenedTop, inOutEnv, tmpEnv, true);
        }
        if (opcode == PcodeOp.CALLOTHER && isPureIsaMetadataCallOther(pcode)) {
            if (!replay) {
                return null;
            }
            return FinalizedOpFact.builder(FactKind.PCODE_OP)
                    .scopeId(buildScopeId())
                    .opId(opId)
                    .instructionAddress(Utils.getAddress(pcode))
                    .opIndex(opIndex)
                    .pcodeOp(pcode)
                    .opcode(opcode)
                    .context(context)
                    .function(context.getFunction())
                    .preEnv(preSnapshot)
                    .postEnv(new AbsEnv(inOutEnv))
                    .inputValues(inputs)
                    .readALocs(readLocs)
                    .writtenALocs(List.of())
                    .repWidened(repWidened)
                    .build();
        }
        if (opcode == PcodeOp.CALLOTHER
                || opcode == PcodeOp.NEW
                || opcode == PcodeOp.SEGMENTOP
                || opcode == PcodeOp.CPOOLREF) {
            inOutEnv.clobberWritable(widenedTop, context);
        }

        if (!replay) {
            if (controlFlowHandler != null) {
                controlFlowHandler.onUnsupportedOp(pcode, opId, classification);
            } else if (runCtx.runSession() != null) {
                runCtx.runSession().getDiagnosticCollector().emit(
                        DiagnosticCode.UNSUPPORTED_PCODE_OP,
                        DiagnosticSeverity.WARNING,
                        "Unsupported P-code opcode " + classification.mnemonic(),
                        buildScopeId(),
                        opId);
            }
        }
        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(pcode))
                .opIndex(opIndex)
                .pcodeOp(pcode)
                .opcode(opcode)
                .context(context)
                .function(context.getFunction())
                .preEnv(preSnapshot)
                .postEnv(new AbsEnv(inOutEnv))
                .inputValues(inputs)
                .outputValue(dst != null ? widenedTop : null)
                .readALocs(readLocs)
                .writtenALocs(dst != null ? singleALocList(dst) : List.of())
                .repWidened(repWidened)
                .build();
    }

    /**
     * Recognizes void Sleigh metadata {@code CALLOTHER} userops (such as Ghidra 12.2 ARM's
     * {@code setISAMode(TB)} emitted on {@code pop {..., pc}} returns) that update only ISA
     * execution-mode metadata and have zero abstract memory or register side effects.
     */
    private boolean isPureIsaMetadataCallOther(PcodeOp pcode) {
        if (pcode == null || pcode.getOutput() != null || pcode.getNumInputs() < 1) {
            return false;
        }
        Varnode opIndexVn = pcode.getInput(0);
        if (opIndexVn == null || !opIndexVn.isConstant()) {
            return false;
        }
        Program program = runCtx.program();
        if (program == null || program.getLanguage() == null) {
            return false;
        }
        String opName = program.getLanguage().getUserDefinedOpName((int) opIndexVn.getOffset());
        return "setISAMode".equals(opName);
    }

    private FinalizedOpFact handleNotApplicableOp(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            boolean repWidened) {
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;
        Varnode dst = pcode.getOutput();
        List<KSet> inputs = readAllInputs(pcode, inOutEnv, tmpEnv);
        if (dst != null) {
            invalidateIntraTracking(dst, intraState);
            setKSet(dst, KSet.getTop(), inOutEnv, tmpEnv, true);
        }
        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(pcode))
                .opIndex(opIndex)
                .pcodeOp(pcode)
                .opcode(pcode.getOpcode())
                .context(context)
                .function(context.getFunction())
                .preEnv(preSnapshot)
                .postEnv(new AbsEnv(inOutEnv))
                .inputValues(inputs)
                .outputValue(dst != null ? KSet.getTop() : null)
                .readALocs(collectInputALocs(pcode))
                .writtenALocs(dst != null ? singleALocList(dst) : List.of())
                .repWidened(repWidened)
                .build();
    }

    private FinalizedOpFact transferCopy(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            boolean repWidened) {
        Varnode src = pcode.getInput(0);
        Varnode dst = pcode.getOutput();
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;
        KSet srcKSet = getKSet(src, inOutEnv, tmpEnv, pcode);

        if (dst != null) {
            invalidateIntraTracking(dst, intraState);
            setKSet(dst, srcKSet, inOutEnv, tmpEnv, true);
            updateLocalSize(dst, srcKSet);
            recordCopyAliasAndGuard(dst, src, inOutEnv, intraState);
            if (!src.isConstant()) {
                ALoc srcLoc = ALoc.getALoc(src);
                ALoc dstLoc = ALoc.getALoc(dst);
                if (srcLoc != null && dstLoc != null && intraState.indexedLocalPtrs.contains(srcLoc)) {
                    intraState.indexedLocalPtrs.add(dstLoc);
                }
            }
        }
        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(pcode))
                .opIndex(opIndex)
                .pcodeOp(pcode)
                .opcode(PcodeOp.COPY)
                .context(context)
                .function(context.getFunction())
                .preEnv(preSnapshot)
                .postEnv(new AbsEnv(inOutEnv))
                .inputValues(List.of(srcKSet))
                .outputValue(dst != null ? srcKSet : null)
                .readALocs(collectInputALocs(pcode))
                .writtenALocs(dst != null ? singleALocList(dst) : List.of())
                .repWidened(repWidened)
                .build();
    }

    private FinalizedOpFact transferLoad(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            boolean repWidened) {
        Varnode addressSpaceId = pcode.getInput(0);
        Varnode src = pcode.getInput(1);
        Varnode dst = pcode.getOutput();
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;

        if (!addressSpaceId.isConstant()) {
            KSet widened = KSet.getTop(ProvenanceSet.incomplete(DiagnosticCode.UNSUPPORTED_PCODE_OP));
            if (dst != null) {
                invalidateIntraTracking(dst, intraState);
                setKSet(dst, widened, inOutEnv, tmpEnv, true);
            }
            if (!replay && controlFlowHandler != null) {
                controlFlowHandler.onUnsupportedOp(
                        pcode, opId, PcodeSupportInventory.classifyVisitorOp(PcodeOp.CALLOTHER));
            }
            if (!replay) {
                return null;
            }
            return FinalizedOpFact.builder(FactKind.PCODE_OP)
                    .scopeId(buildScopeId())
                    .opId(opId)
                    .instructionAddress(Utils.getAddress(pcode))
                    .opIndex(opIndex)
                    .pcodeOp(pcode)
                    .opcode(PcodeOp.LOAD)
                    .context(context)
                    .function(context.getFunction())
                    .preEnv(preSnapshot)
                    .postEnv(new AbsEnv(inOutEnv))
                    .inputValues(readAllInputs(pcode, inOutEnv, tmpEnv))
                    .outputValue(widened)
                    .readALocs(collectInputALocs(pcode))
                    .writtenALocs(dst != null ? singleALocList(dst) : List.of())
                    .repWidened(repWidened)
                    .build();
        }

        KSet spaceKSet = getKSet(addressSpaceId, inOutEnv, tmpEnv, pcode);
        KSet srcPtrKSet = getKSet(src, inOutEnv, tmpEnv, pcode);
        int widthBytes = dst != null && dst.getSize() > 0 ? dst.getSize() : 1;
        List<AccessExtent> extents = buildAccessExtents(src, srcPtrKSet, widthBytes, inOutEnv, intraState);

        KSet loadedKSet = evaluateLoadTargets(srcPtrKSet, widthBytes, inOutEnv, tmpEnv);
        if (dst != null) {
            invalidateIntraTracking(dst, intraState);
            setKSet(dst, loadedKSet, inOutEnv, tmpEnv, true);
            updateLocalSize(dst, loadedKSet);
            recordSingletonLoadAlias(dst, srcPtrKSet, widthBytes, inOutEnv, intraState);
        }

        // Exclude Global@0 from post-dereference continuation when other targets remain (§6.3)
        pruneNullContinuation(src, srcPtrKSet, inOutEnv, tmpEnv);

        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(pcode))
                .opIndex(opIndex)
                .pcodeOp(pcode)
                .opcode(PcodeOp.LOAD)
                .context(context)
                .function(context.getFunction())
                .preEnv(preSnapshot)
                .postEnv(new AbsEnv(inOutEnv))
                .inputValues(List.of(spaceKSet, srcPtrKSet))
                .outputValue(loadedKSet)
                .readALocs(collectLoadReadALocs(src, srcPtrKSet, widthBytes))
                .writtenALocs(dst != null ? singleALocList(dst) : List.of())
                .accessExtents(extents)
                .repWidened(repWidened)
                .build();
    }

    private KSet evaluateLoadTargets(
            KSet srcPtrKSet, int widthBytes, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        int outBits = widthBytes * 8;
        if (srcPtrKSet == null || srcPtrKSet.isTop() || srcPtrKSet.isUninitialized() || srcPtrKSet.isBot()) {
            ProvenanceSet prov = srcPtrKSet != null ? srcPtrKSet.getProvenance() : ProvenanceSet.empty();
            boolean mayUninit = srcPtrKSet != null && srcPtrKSet.mayBeUninitialized();
            if (srcPtrKSet != null && srcPtrKSet.isUninitialized()) {
                prov = prov.markIncomplete(DiagnosticCode.UNINITIALIZED_READ);
                mayUninit = true;
            }
            return KSet.getTop(prov, mayUninit);
        }

        KSet result = new KSet(outBits, srcPtrKSet.getTaints()).withProvenance(srcPtrKSet.getProvenance());
        if (srcPtrKSet.mayBeUninitialized()) {
            result = result.withMayUninit(true);
        }

        boolean sawValidTarget = false;
        for (AbsVal ptr : srcPtrKSet) {
            if (ptr.isGlobalZero()) {
                continue;
            }
            if (ptr.isBigVal()) {
                return KSet.getTop(srcPtrKSet.getProvenance(), srcPtrKSet.mayBeUninitialized());
            }
            if (ptr.getRegion().isExternal()) {
                return KSet.getTop(
                        srcPtrKSet.getProvenance().markIncomplete(DiagnosticCode.UNCERTAIN_MEMORY_ALIAS),
                        srcPtrKSet.mayBeUninitialized());
            }
            if (ptr.getRegion().isGlobal()) {
                ExternalResolution extRes = resolveExternalIatTarget(ptr.getValue());
                if (extRes != null && widthBytes >= Math.min(4, getPointerSize())) {
                    KSet extKSet = new KSet(outBits).insert(AbsVal.of(extRes.region(), 0L));
                    result = joinIntoResult(result, extKSet);
                    sawValidTarget = true;
                    continue;
                }
            }
            List<AbsVal> adjustedPtrs = Utils.adjustLocalAbsVal(ptr, context, srcPtrKSet.getBits());
            List<AbsVal> targets = adjustedPtrs.isEmpty() ? List.of(ptr) : adjustedPtrs;
            for (AbsVal target : targets) {
                AbsEnv sourceEnv = target.getRegion().isUnique() ? tmpEnv : inOutEnv;
                KSet val = sourceEnv.get(ALoc.getALoc(target.getRegion(), target.getValue(), widthBytes));
                if (val == null || val.isBot()) {
                    val = KSet.getTop();
                }
                result = joinIntoResult(result, val);
                sawValidTarget = true;
            }
        }
        if (!sawValidTarget || result.isBot()) {
            return KSet.getTop(srcPtrKSet.getProvenance(), srcPtrKSet.mayBeUninitialized());
        }
        return result;
    }

    private FinalizedOpFact transferStore(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            boolean repWidened) {
        Varnode addressSpaceId = pcode.getInput(0);
        Varnode dst = pcode.getInput(1);
        Varnode src = pcode.getInput(2);
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;

        KSet spaceKSet = getKSet(addressSpaceId, inOutEnv, tmpEnv, pcode);
        KSet dstPtrKSet = getKSet(dst, inOutEnv, tmpEnv, pcode);
        KSet srcKSet = getKSet(src, inOutEnv, tmpEnv, pcode);
        int widthBytes = src != null && src.getSize() > 0 ? src.getSize() : 1;
        List<AccessExtent> extents = buildAccessExtents(dst, dstPtrKSet, widthBytes, inOutEnv, intraState);
        List<ALoc> writtenLocs = new ArrayList<>();

        if (!addressSpaceId.isConstant()
                || dstPtrKSet.isTop()
                || dstPtrKSet.isUninitialized()
                || dstPtrKSet.isBot()) {
            inOutEnv.clobberWritable(srcKSet, context);
        } else {
            boolean mustClobber = false;
            List<AbsVal> concreteTargets = new ArrayList<>();
            for (AbsVal ptr : dstPtrKSet) {
                if (ptr.isGlobalZero()) {
                    continue;
                }
                if (ptr.isBigVal() || ptr.getRegion().isExternal()) {
                    mustClobber = true;
                    break;
                }
                List<AbsVal> adjusted = Utils.adjustLocalAbsVal(ptr, context, dstPtrKSet.getBits());
                if (adjusted.isEmpty()) {
                    concreteTargets.add(ptr);
                } else {
                    concreteTargets.addAll(adjusted);
                }
            }

            if (mustClobber || concreteTargets.size() > runCtx.kLimit()) {
                inOutEnv.clobberWritable(srcKSet, context);
            } else if (!concreteTargets.isEmpty()) {
                boolean isStrongUpdate = concreteTargets.size() == 1 && !dstPtrKSet.mayBeUninitialized();
                int storeBytes = resolveStoreByteWidth(srcKSet, widthBytes);
                KSet normalizedSrc = normalizeKSetForWidth(srcKSet, storeBytes * 8);
                for (AbsVal target : concreteTargets) {
                    ALoc storeLoc = ALoc.getALoc(target.getRegion(), target.getValue(), storeBytes);
                    writtenLocs.add(storeLoc);
                    AbsEnv targetEnv = target.getRegion().isUnique() || storeLoc.isPC() ? tmpEnv : inOutEnv;
                    targetEnv.set(storeLoc, normalizedSrc, isStrongUpdate);
                }
            }
            pruneNullContinuation(dst, dstPtrKSet, inOutEnv, tmpEnv);
        }

        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(pcode))
                .opIndex(opIndex)
                .pcodeOp(pcode)
                .opcode(PcodeOp.STORE)
                .context(context)
                .function(context.getFunction())
                .preEnv(preSnapshot)
                .postEnv(new AbsEnv(inOutEnv))
                .inputValues(List.of(spaceKSet, dstPtrKSet, srcKSet))
                .readALocs(collectInputALocs(pcode))
                .writtenALocs(writtenLocs)
                .accessExtents(extents)
                .repWidened(repWidened)
                .build();
    }

    private FinalizedOpFact transferBranch(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            boolean repWidened) {
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;
        if (!replay && controlFlowHandler != null) {
            controlFlowHandler.onBranch(pcode, inOutEnv, tmpEnv);
            return null;
        }
        Address targetAddr = pcode.getInput(0) != null && pcode.getInput(0).isAddress()
                ? pcode.getInput(0).getAddress()
                : null;
        if (targetAddr != null && isExternalOrTailBranch(targetAddr)) {
            return replayResolvedCallSite(pcode, opIndex, opId, preSnapshot, inOutEnv, tmpEnv, false, true, repWidened);
        }
        return buildControlFact(pcode, opIndex, opId, preSnapshot, tmpEnv, repWidened);
    }

    private FinalizedOpFact transferCBranch(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            boolean isLastOp,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            boolean repWidened) {
        Varnode condVn = pcode.getInput(1);
        GuardEntry condGuard = condVn != null && !condVn.isConstant()
                ? lookupGuard(ALoc.getALoc(condVn), inOutEnv, intraState)
                : null;
        if (!replay && controlFlowHandler != null) {
            controlFlowHandler.onCBranch(pcode, inOutEnv, tmpEnv, isLastOp, condGuard);
            return null;
        }
        KSet condKSet = condVn != null ? getKSet(condVn, inOutEnv, tmpEnv, pcode) : KSet.getTop();
        return buildCBranchFact(pcode, opIndex, opId, inOutEnv, condKSet, repWidened);
    }

    private FinalizedOpFact transferBranchInd(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            boolean repWidened) {
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;
        if (!replay && controlFlowHandler != null) {
            controlFlowHandler.onBranchInd(pcode, inOutEnv, tmpEnv);
            return null;
        }
        if (isTailCallInReplay(pcode, opId, inOutEnv, tmpEnv)) {
            return replayResolvedCallSite(pcode, opIndex, opId, preSnapshot, inOutEnv, tmpEnv, true, true, repWidened);
        }
        return buildControlFact(pcode, opIndex, opId, preSnapshot, tmpEnv, repWidened);
    }

    private FinalizedOpFact transferCall(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            boolean repWidened,
            boolean indirect) {
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;
        if (!replay && controlFlowHandler != null) {
            if (indirect) {
                controlFlowHandler.onCallInd(pcode, inOutEnv, tmpEnv, opIndex, opId);
            } else {
                controlFlowHandler.onCall(pcode, inOutEnv, tmpEnv, opIndex, opId);
            }
            return null;
        }
        boolean tailCall = isCallReturnInstruction(Utils.getAddress(pcode));
        return replayResolvedCallSite(
                pcode, opIndex, opId, preSnapshot, inOutEnv, tmpEnv, indirect, tailCall, repWidened);
    }

    private FinalizedOpFact transferReturn(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            boolean repWidened) {
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;
        if (!replay && controlFlowHandler != null) {
            controlFlowHandler.onReturn(pcode, inOutEnv, tmpEnv);
            return null;
        }
        return buildControlFact(pcode, opIndex, opId, preSnapshot, tmpEnv, repWidened);
    }

    private FinalizedOpFact replayResolvedCallSite(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv preSnapshot,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            boolean indirect,
            boolean tailCall,
            boolean repWidened) {
        ContextId callerCtxId = ResolvedCallSiteIndex.toContextId(context);
        Set<ResolvedCallTarget> indexedTargets = (resolvedCallSiteIndex != null && callerCtxId != null && opId != null)
                ? resolvedCallSiteIndex.targets(callerCtxId, opId)
                : Collections.emptySet();

        List<ResolvedCallTarget> targets = new ArrayList<>(indexedTargets);
        if (targets.isEmpty()) {
            targets.addAll(resolveCallTargetsReadOnly(pcode, inOutEnv, tmpEnv, indirect, tailCall));
        }

        if (targets.isEmpty()) {
            // Unresolved indirect or external fallback
            ModelTransferResult fallbackRes = ConservativeUnknownCallModel.INSTANCE.evaluate(
                    pcode, preSnapshot, tmpEnv, context, null, runCtx);
            AbsEnv postEnv = fallbackRes.outEnv();
            applyCallPostEffects(pcode, postEnv, null, ConservativeUnknownCallModel.INSTANCE, tailCall);
            copyEnvState(inOutEnv, postEnv);
            return FinalizedOpFact.builder(FactKind.CALL_BOUNDARY)
                    .scopeId(buildScopeId())
                    .opId(opId)
                    .instructionAddress(Utils.getAddress(pcode))
                    .opIndex(opIndex)
                    .pcodeOp(pcode)
                    .opcode(pcode.getOpcode())
                    .context(context)
                    .function(context.getFunction())
                    .indirectCall(indirect)
                    .tailCall(tailCall)
                    .preEnv(preSnapshot)
                    .postEnv(new AbsEnv(inOutEnv))
                    .accessExtents(fallbackRes.accessExtents())
                    .repWidened(repWidened)
                    .build();
        }

        AbsEnv mergedPost = null;
        List<AccessExtent> combinedExtents = new ArrayList<>();
        Function primaryCallee = null;
        String primarySymbol = null;

        for (ResolvedCallTarget target : targets) {
            Function callee = target.callee();
            String sym = target.externalSymbol();
            if (primaryCallee == null && callee != null) {
                primaryCallee = callee;
            }
            if (primarySymbol == null) {
                primarySymbol = sym != null ? sym : (callee != null ? callee.getName(false) : null);
            }

            boolean isExternalTarget = (sym != null && !sym.isBlank())
                    || (callee != null && (callee.isExternal()
                    || FunctionModelManager.isFunctionAddressMapped(callee.getEntryPoint())));
            boolean isStd = callee != null && FunctionModelManager.isStd(callee);

            if (isExternalTarget || (isStd && runCtx.strictMode())) {
                ExternalFunctionBase model = resolveExternalModel(callee, sym);
                ExternalFunctionBase effectiveModel = model != null ? model : ConservativeUnknownCallModel.INSTANCE;
                Function effectiveCallee = callee != null ? callee : findExternalFunctionBySymbol(sym);
                AbsEnv branchPost;
                if (model != null || runCtx.strictMode()) {
                    ModelTransferResult res = effectiveModel.evaluate(
                            pcode, preSnapshot, tmpEnv, context, effectiveCallee, runCtx);
                    combinedExtents.addAll(res.accessExtents());
                    branchPost = res.outEnv();
                } else {
                    branchPost = new AbsEnv(preSnapshot);
                }
                applyCallPostEffects(pcode, branchPost, effectiveCallee, effectiveModel, tailCall);
                mergedPost = AbsEnv.joinWithChange(mergedPost, branchPost).merged();
            } else {
                mergedPost = AbsEnv.joinWithChange(mergedPost, preSnapshot).merged();
            }
        }

        if (mergedPost != null) {
            copyEnvState(inOutEnv, mergedPost);
        }
        return FinalizedOpFact.builder(FactKind.CALL_BOUNDARY)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(pcode))
                .opIndex(opIndex)
                .pcodeOp(pcode)
                .opcode(pcode.getOpcode())
                .context(context)
                .function(context.getFunction())
                .resolvedCallee(primaryCallee)
                .resolvedCalleeSymbol(primarySymbol)
                .indirectCall(indirect)
                .tailCall(tailCall)
                .preEnv(preSnapshot)
                .postEnv(new AbsEnv(inOutEnv))
                .accessExtents(combinedExtents)
                .repWidened(repWidened)
                .build();
    }

    private List<ResolvedCallTarget> resolveCallTargetsReadOnly(
            PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, boolean indirect, boolean tailCall) {
        List<ResolvedCallTarget> resolved = new ArrayList<>();
        if (!indirect) {
            Varnode targetVn = pcode.getNumInputs() > 0 ? pcode.getInput(0) : null;
            Address targetAddr = targetVn != null ? targetVn.getAddress() : null;
            if (targetAddr == null) {
                return resolved;
            }
            Function fn = getFunctionAt(targetAddr);
            fn = GhidraAbiAdapter.unwrapThunk(fn);
            ExternalResolution iatStub = resolveIatJumpStub(fn);
            if (iatStub != null) {
                boolean modeled = FunctionModelManager.getExternalFunction(iatStub.symbolName()) != null
                        || (iatStub.externalFunction() != null
                        && FunctionModelManager.getExternalFunction(iatStub.externalFunction()) != null);
                resolved.add(new ResolvedCallTarget(
                        iatStub.externalFunction(), null, iatStub.symbolName(), false, tailCall, modeled));
                return resolved;
            }
            String mappedSym = FunctionModelManager.getMappedSymbol(targetAddr);
            if (fn != null && (fn.isExternal()
                    || FunctionModelManager.isFunctionAddressMapped(targetAddr)
                    || isStackProbeModel(fn))) {
                String sym = mappedSym != null ? mappedSym : normalizeExternalSymbol(fn.getName());
                boolean modeled = FunctionModelManager.getExternalFunction(fn) != null
                        || (sym != null && FunctionModelManager.getExternalFunction(sym) != null);
                resolved.add(new ResolvedCallTarget(fn, null, sym, false, tailCall, modeled));
            } else if (mappedSym != null) {
                boolean modeled = FunctionModelManager.getExternalFunction(mappedSym) != null;
                resolved.add(new ResolvedCallTarget(fn, null, mappedSym, false, tailCall, modeled));
            } else if (fn != null) {
                resolved.add(new ResolvedCallTarget(fn, null, null, false, tailCall, false));
            } else {
                ExternalResolution extRes = resolveExternalIatTarget(targetAddr.getOffset());
                if (extRes != null) {
                    boolean modeled = FunctionModelManager.getExternalFunction(extRes.symbolName()) != null;
                    resolved.add(new ResolvedCallTarget(
                            extRes.externalFunction(), null, extRes.symbolName(), false, tailCall, modeled));
                }
            }
            return resolved;
        }

        Varnode targetVn = pcode.getNumInputs() > 0 ? pcode.getInput(0) : null;
        KSet targetKSet = targetVn != null ? getKSet(targetVn, inOutEnv, tmpEnv, pcode) : KSet.getTop();
        if (!targetKSet.isNormal()) {
            return resolved;
        }
        for (AbsVal val : targetKSet) {
            if (val.getRegion() instanceof External ext) {
                Function extFn = findExternalFunctionBySymbol(ext.getSymbolName());
                boolean modeled = FunctionModelManager.getExternalFunction(ext.getSymbolName()) != null;
                resolved.add(new ResolvedCallTarget(
                        extFn, null, ext.getSymbolName(), true, tailCall, modeled));
                continue;
            }
            if (!val.getRegion().isGlobal() || val.isBigVal() || val.isGlobalZero()) {
                continue;
            }
            Address targetAddr = toDefaultAddress(val.getValue());
            if (targetAddr == null || !targetAddr.isLoadedMemoryAddress()) {
                continue;
            }
            Function fn = GhidraAbiAdapter.unwrapThunk(getFunctionAt(targetAddr));
            if (fn != null) {
                String sym = (fn.isExternal()
                        || FunctionModelManager.isFunctionAddressMapped(targetAddr)
                        || isStackProbeModel(fn))
                        ? normalizeExternalSymbol(fn.getName())
                        : null;
                boolean modeled = sym != null && (FunctionModelManager.getExternalFunction(fn) != null
                        || FunctionModelManager.getExternalFunction(sym) != null);
                resolved.add(new ResolvedCallTarget(fn, null, sym, true, tailCall, modeled));
            } else {
                ExternalResolution extRes = resolveExternalIatTarget(val.getValue());
                if (extRes != null) {
                    boolean modeled = FunctionModelManager.getExternalFunction(extRes.symbolName()) != null;
                    resolved.add(new ResolvedCallTarget(
                            extRes.externalFunction(), null, extRes.symbolName(), true, tailCall, modeled));
                }
            }
        }
        return resolved;
    }

    private boolean isTailCallInReplay(PcodeOp pcode, NativeOpId opId, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        ContextId callerCtxId = ResolvedCallSiteIndex.toContextId(context);
        if (resolvedCallSiteIndex != null && callerCtxId != null && opId != null) {
            Set<ResolvedCallTarget> targets = resolvedCallSiteIndex.targets(callerCtxId, opId);
            for (ResolvedCallTarget t : targets) {
                if (t.tailCall()) {
                    return true;
                }
            }
        }
        Varnode targetVn = pcode.getNumInputs() > 0 ? pcode.getInput(0) : null;
        if (targetVn == null) {
            return false;
        }
        KSet targetKSet = getKSet(targetVn, inOutEnv, tmpEnv, pcode);
        if (!targetKSet.isNormal()) {
            return false;
        }
        Function curFn = context.getFunction();
        for (AbsVal val : targetKSet) {
            if (val.getRegion().isExternal()) {
                return true;
            }
            if (val.getRegion().isGlobal() && !val.isBigVal()) {
                Address addr = toDefaultAddress(val.getValue());
                if (addr != null && !isWithinBody(curFn, addr) && getFunctionAt(addr) != null) {
                    return true;
                }
            }
        }
        return false;
    }

    private FinalizedOpFact transferAluOp(
            PcodeOp pcode,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            IntraOpState intraState,
            boolean repWidened) {
        int opcode = pcode.getOpcode();
        AbsEnv preSnapshot = replay ? new AbsEnv(inOutEnv) : null;
        Varnode dst = pcode.getOutput();
        Varnode op1Vn = pcode.getNumInputs() > 0 ? pcode.getInput(0) : null;
        Varnode op2Vn = pcode.getNumInputs() > 1 ? pcode.getInput(1) : null;

        KSet op1 = op1Vn != null ? getKSet(op1Vn, inOutEnv, tmpEnv, pcode) : null;
        KSet op2 = op2Vn != null ? getKSet(op2Vn, inOutEnv, tmpEnv, pcode) : null;
        List<KSet> inputs = op2 != null ? List.of(op1, op2) : (op1 != null ? List.of(op1) : List.of());

        KSet result = evaluateAluKSet(opcode, op1, op2, dst);
        if (result != null && containsExternal(op1, op2) && !isExternalIdentityOp(opcode, op1, op2)) {
            result = KSet.getTop(result.getProvenance(), result.mayBeUninitialized());
        }

        if (dst != null && result != null) {
            invalidateIntraTracking(dst, intraState);
            setKSet(dst, result, inOutEnv, tmpEnv, true);
            updateLocalSize(dst, result);
            trackAluFlagGuardsAndLocalIndices(opcode, dst, op1Vn, op2Vn, op1, op2, inOutEnv, intraState);
        }

        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(pcode))
                .opIndex(opIndex)
                .pcodeOp(pcode)
                .opcode(opcode)
                .context(context)
                .function(context.getFunction())
                .preEnv(preSnapshot)
                .postEnv(new AbsEnv(inOutEnv))
                .inputValues(inputs)
                .outputValue(result)
                .readALocs(collectInputALocs(pcode))
                .writtenALocs(dst != null ? singleALocList(dst) : List.of())
                .repWidened(repWidened)
                .build();
    }

    private KSet evaluateAluKSet(int opcode, KSet op1, KSet op2, Varnode dst) {
        if (op1 == null) {
            return null;
        }
        int outBits = dst != null && dst.getSize() > 0 ? dst.getSize() * 8 : runCtx.architecture().getWordBits();
        return switch (opcode) {
            case PcodeOp.INT_EQUAL -> op2 != null ? op1.int_equal(op2) : KSet.getTop();
            case PcodeOp.INT_NOTEQUAL -> op2 != null ? op1.int_equal(op2).bool_not() : KSet.getTop();
            case PcodeOp.INT_LESS -> op2 != null ? op1.int_less(op2) : KSet.getTop();
            case PcodeOp.INT_SLESS -> op2 != null ? op1.int_sless(op2) : KSet.getTop();
            case PcodeOp.INT_LESSEQUAL -> op2 != null ? op2.int_less(op1).bool_not() : KSet.getTop();
            case PcodeOp.INT_SLESSEQUAL -> op2 != null ? op2.int_sless(op1).bool_not() : KSet.getTop();
            case PcodeOp.INT_ZEXT -> op1.int_zext(outBits);
            case PcodeOp.INT_SEXT -> op1.int_sext(outBits);
            case PcodeOp.INT_ADD -> op2 != null ? op1.add(op2) : KSet.getTop();
            case PcodeOp.INT_SUB -> op2 != null ? op1.sub(op2) : KSet.getTop();
            case PcodeOp.INT_CARRY -> op2 != null ? op1.int_carry(op2) : KSet.getTop();
            case PcodeOp.INT_SCARRY -> op2 != null ? op1.int_scarry(op2) : KSet.getTop();
            case PcodeOp.INT_SBORROW -> op2 != null ? op1.int_sborrow(op2) : KSet.getTop();
            case PcodeOp.INT_2COMP -> op1.int_2comp();
            case PcodeOp.INT_NEGATE -> op1.int_negate();
            case PcodeOp.INT_XOR -> op2 != null ? op1.int_xor(op2) : KSet.getTop();
            case PcodeOp.INT_AND -> op2 != null ? op1.int_and(op2) : KSet.getTop();
            case PcodeOp.INT_OR -> op2 != null ? op1.int_or(op2) : KSet.getTop();
            case PcodeOp.INT_LEFT -> op2 != null ? op1.lshift(op2) : KSet.getTop();
            case PcodeOp.INT_RIGHT -> op2 != null ? op1.rshift(op2) : KSet.getTop();
            case PcodeOp.INT_SRIGHT -> op2 != null ? op1.srshift(op2) : KSet.getTop();
            case PcodeOp.INT_MULT -> op2 != null ? op1.mult(op2) : KSet.getTop();
            case PcodeOp.INT_DIV -> op2 != null ? op1.div(op2) : KSet.getTop();
            case PcodeOp.INT_REM -> op2 != null ? op1.rem(op2) : KSet.getTop();
            case PcodeOp.INT_SDIV -> op2 != null ? op1.sdiv(op2) : KSet.getTop();
            case PcodeOp.INT_SREM -> op2 != null ? op1.srem(op2) : KSet.getTop();
            case PcodeOp.BOOL_NEGATE -> op1.bool_not();
            case PcodeOp.BOOL_XOR -> op2 != null ? op1.bool_xor(op2) : KSet.getTop();
            case PcodeOp.BOOL_AND -> op2 != null ? op1.bool_and(op2) : KSet.getTop();
            case PcodeOp.BOOL_OR -> op2 != null ? op1.bool_or(op2) : KSet.getTop();
            case PcodeOp.PIECE -> op2 != null ? op1.piece(op2) : KSet.getTop();
            case PcodeOp.SUBPIECE -> op2 != null ? op1.subPiece(op2, outBits) : KSet.getTop();
            case PcodeOp.POPCOUNT -> op1.count_bits(outBits);
            default -> dst != null ? KSet.getTop() : null;
        };
    }

    private static boolean containsExternal(KSet op1, KSet op2) {
        return containsExternal(op1) || containsExternal(op2);
    }

    private static boolean containsExternal(KSet kSet) {
        if (kSet == null || !kSet.isNormal()) {
            return false;
        }
        for (AbsVal val : kSet) {
            if (val.getRegion().isExternal()) {
                return true;
            }
        }
        return false;
    }

    private static boolean isExternalIdentityOp(int opcode, KSet op1, KSet op2) {
        if (opcode == PcodeOp.COPY) {
            return true;
        }
        if (opcode == PcodeOp.INT_ADD) {
            return (containsExternal(op1) && isSingletonZero(op2))
                    || (containsExternal(op2) && isSingletonZero(op1));
        }
        if (opcode == PcodeOp.INT_SUB) {
            return containsExternal(op1) && isSingletonZero(op2);
        }
        return false;
    }

    private static boolean isSingletonZero(KSet kSet) {
        if (kSet == null || !kSet.isNormal() || !kSet.isSingleton()) {
            return false;
        }
        return kSet.iterator().next().isGlobalZero();
    }

    /**
     * Reads a {@link Varnode} from {@code tmpEnv} (for {@code unique}/{@code PC}),
     * constant space, or {@code inOutEnv}.
     */
    public KSet getKSet(Varnode src, AbsEnv inOutEnv, AbsEnv tmpEnv, PcodeOp pcode) {
        if (src == null) {
            return KSet.getTop();
        }
        if (src.isConstant()) {
            return new KSet(src.getSize() * 8)
                    .insert(new AbsVal(Global.getInstance(), src.getOffset()));
        }
        Architecture arch = runCtx.architecture();
        if (src.isRegister() && src.getOffset() == arch.getPcIndex()) {
            return getPCKSet(pcode, tmpEnv);
        }
        if (src.isAddress()
                && src.getAddress() != null
                && src.getAddress().isMemoryAddress()
                && src.getSize() >= Math.min(4, getPointerSize())) {
            ExternalResolution extRes = resolveExternalIatTarget(src.getOffset());
            if (extRes != null) {
                return new KSet(src.getSize() * 8).insert(AbsVal.of(extRes.region(), 0L));
            }
        }
        ALoc srcALoc = ALoc.getALoc(src);
        if (srcALoc == null) {
            return KSet.getTop();
        }
        KSet res = src.isUnique() ? tmpEnv.get(srcALoc) : inOutEnv.get(srcALoc);
        if (res == null || res.isBot()) {
            return KSet.getTop();
        }
        return res;
    }

    private KSet getPCKSet(PcodeOp pcode, AbsEnv tmpEnv) {
        Architecture arch = runCtx.architecture();
        ALoc pcALoc = ALoc.getALoc(
                Reg.getInstance(), arch.getPcIndex(), arch.getDefaultPointerSize());
        KSet pcKSet = tmpEnv.get(pcALoc);
        if (pcKSet != null && pcKSet.isNormal()) {
            return pcKSet;
        }
        Address currentAddress = Utils.getAddress(pcode);
        KSet computed = currentAddress != null ? arch.getPcKSet(currentAddress) : null;
        if (computed == null || computed.isBot()) {
            return KSet.getTop();
        }
        return computed;
    }

    /**
     * Writes {@code srcKSet} to {@code dst} without ever storing {@code VALUE_BOT}.
     */
    public void setKSet(
            Varnode dst, KSet srcKSet, AbsEnv inOutEnv, AbsEnv tmpEnv, boolean isStrongUpdate) {
        if (dst == null) {
            return;
        }
        ALoc dstALoc = ALoc.getALoc(dst);
        if (dstALoc == null) {
            return;
        }
        KSet normalized = normalizeKSetForWidth(srcKSet, dst.getSize() * 8);
        if (dst.isUnique() || dstALoc.isPC()) {
            tmpEnv.set(dstALoc, normalized, isStrongUpdate);
        } else {
            inOutEnv.set(dstALoc, normalized, isStrongUpdate);
        }
    }

    private static KSet normalizeKSetForWidth(KSet srcKSet, int targetBits) {
        if (srcKSet == null || srcKSet.isBot()) {
            ProvenanceSet prov = srcKSet != null ? srcKSet.getProvenance() : ProvenanceSet.empty();
            boolean mayUninit = srcKSet != null && srcKSet.mayBeUninitialized();
            return KSet.getTop(prov, mayUninit);
        }
        if (srcKSet.isTop()) {
            return srcKSet;
        }
        if (srcKSet.isUninitialized()) {
            return srcKSet.getBits() == targetBits
                    ? srcKSet
                    : KSet.getUninitialized(targetBits, srcKSet.getProvenance());
        }
        if (srcKSet.getBits() == targetBits) {
            return srcKSet;
        }
        KSet resized = srcKSet.getBits() < targetBits
                ? srcKSet.int_zext(targetBits)
                : srcKSet.truncate(0, Math.max(1, targetBits / 8));
        if (resized == null || resized.isBot()) {
            return KSet.getTop(srcKSet.getProvenance(), srcKSet.mayBeUninitialized());
        }
        return resized;
    }

    /**
     * Adjusts {@link Local} offsets {@code >= 0} into caller frames via {@link Context#getOldSpKSet()}.
     */
    public KSet adjustLocalAbsVal(KSet kSet) {
        if (kSet == null || !kSet.isNormal()) {
            return null;
        }
        boolean hasAdjusted = false;
        KSet resKSet = new KSet(kSet.getBits(), kSet.getTaints()).withProvenance(kSet.getProvenance());
        if (kSet.mayBeUninitialized()) {
            resKSet = resKSet.withMayUninit(true);
        }
        for (AbsVal absVal : kSet) {
            List<AbsVal> adjustedAbsVals = Utils.adjustLocalAbsVal(absVal, context, kSet.getBits());
            if (!adjustedAbsVals.isEmpty()) {
                hasAdjusted = true;
                for (AbsVal adjusted : adjustedAbsVals) {
                    resKSet = resKSet.insert(adjusted);
                }
            } else {
                resKSet = resKSet.insert(absVal);
            }
        }
        return hasAdjusted ? resKSet : null;
    }

    /**
     * Updates {@link Local#setFrameExtent(long)} on non-call {@code SP} writes.
     */
    public void updateLocalSize(Varnode dst, KSet kSet) {
        if (replay || dst == null || kSet == null || !kSet.isNormal()) {
            return;
        }
        Architecture arch = runCtx.architecture();
        if (!(dst.isRegister() && dst.getOffset() == arch.getSpIndex())) {
            return;
        }
        if (controlFlowHandler != null && controlFlowHandler.isCallInstruction()) {
            return;
        }
        for (AbsVal absVal : kSet) {
            if (!absVal.getRegion().isLocal() || absVal.isBigVal()) {
                continue;
            }
            long off = absVal.getOffset();
            if (off == Long.MIN_VALUE) {
                continue;
            }
            long newSize = Math.abs(off);
            Local local = (Local) absVal.getRegion();
            if (local.getSize() == Local.DEFAULT_SIZE) {
                if (newSize > 0L && newSize < Local.DEFAULT_SIZE) {
                    local.setSize(newSize);
                }
            } else if (newSize > local.getSize() && newSize <= Local.DEFAULT_SIZE) {
                local.setSize(newSize);
            }
        }
    }

    /**
     * Resolves a {@code Global} RAM address carrying a PE IAT {@link ExternalReference} or
     * {@code __imp_*} import symbol into an {@link ExternalResolution} prior to {@code AbsEnv.get}.
     */
    public ExternalResolution resolveExternalIatTarget(long offset) {
        Program program = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        if (program == null) {
            return null;
        }
        Address addr;
        try {
            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
        } catch (AddressOutOfBoundsException e) {
            return null;
        }
        if (addr == null) {
            return null;
        }

        String mapped = FunctionModelManager.getMappedSymbol(addr);
        if (mapped != null && !mapped.isBlank()) {
            String norm = normalizeExternalSymbol(mapped);
            Function extFn = getFunctionAt(addr);
            return new ExternalResolution(norm, extFn, External.getExternal(norm));
        }

        Reference[] refs = program.getReferenceManager().getReferencesFrom(addr);
        ExternalResolution fromRefs = findExternalInRefs(refs, program);
        if (fromRefs != null) {
            return fromRefs;
        }

        Data data = program.getListing().getDataAt(addr);
        if (data != null) {
            ExternalResolution fromData = findExternalInRefs(data.getReferencesFrom(), program);
            if (fromData != null) {
                return fromData;
            }
        }

        for (Symbol sym : program.getSymbolTable().getSymbols(addr)) {
            if (sym == null) {
                continue;
            }
            String symName = sym.getName();
            if (symName == null || symName.isBlank()) {
                continue;
            }
            if (sym.isExternal() || symName.startsWith("__imp_") || symName.startsWith("_imp_")) {
                String norm = normalizeExternalSymbol(symName);
                Function extFn = findExternalFunctionBySymbol(norm);
                return new ExternalResolution(norm, extFn, External.getExternal(norm));
            }
        }
        return null;
    }

    /**
     * Resolves a single-instruction unconditional indirect IAT jump stub (e.g., MinGW PE32
     * {@code jmp dword ptr [IAT]} that Ghidra did not mark as a thunk) directly to its external
     * target without creating a callee stack frame that would hide caller stack arguments.
     */
    public ExternalResolution resolveIatJumpStub(Function fn) {
        if (fn == null || fn.isExternal() || fn.isThunk() || fn.getEntryPoint() == null) {
            return null;
        }
        Program program = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        if (program == null) {
            return null;
        }
        Instruction instr = program.getListing().getInstructionAt(fn.getEntryPoint());
        if (instr == null || instr.getFlowType() == null
                || !instr.getFlowType().isJump()
                || !instr.getFlowType().isComputed()
                || instr.getFlowType().isConditional()) {
            return null;
        }
        Reference[] refs = instr.getReferencesFrom();
        if (refs != null) {
            for (Reference ref : refs) {
                if (ref != null && ref.getToAddress() != null && ref.getToAddress().isMemoryAddress()) {
                    ExternalResolution res = resolveExternalIatTarget(ref.getToAddress().getOffset());
                    if (res != null) {
                        return res;
                    }
                }
            }
        }
        PcodeOp[] ops = instr.getPcode();
        if (ops != null) {
            for (PcodeOp op : ops) {
                if (op != null && op.getOpcode() == PcodeOp.LOAD && op.getNumInputs() >= 2) {
                    Varnode ptrVn = op.getInput(1);
                    if (ptrVn != null && ptrVn.isConstant()) {
                        ExternalResolution res = resolveExternalIatTarget(ptrVn.getOffset());
                        if (res != null) {
                            return res;
                        }
                    }
                }
            }
        }
        return null;
    }

    private ExternalResolution findExternalInRefs(Reference[] refs, Program program) {
        if (refs == null) {
            return null;
        }
        for (Reference ref : refs) {
            if (ref == null) {
                continue;
            }
            if (ref.isExternalReference() && ref instanceof ExternalReference extRef) {
                ExternalLocation loc = extRef.getExternalLocation();
                if (loc != null) {
                    Function extFn = loc.getFunction();
                    String rawName = loc.getLabel();
                    if ((rawName == null || rawName.isBlank()) && extFn != null) {
                        rawName = extFn.getName();
                    }
                    if (rawName != null && !rawName.isBlank()) {
                        String norm = normalizeExternalSymbol(rawName);
                        return new ExternalResolution(norm, extFn, External.getExternal(norm));
                    }
                }
            }
            Address toAddr = ref.getToAddress();
            if (toAddr != null) {
                Function targetFn = program.getListing().getFunctionAt(toAddr);
                Function unwrapped = GhidraAbiAdapter.unwrapThunk(targetFn);
                if (unwrapped != null && unwrapped.isExternal()) {
                    String norm = normalizeExternalSymbol(unwrapped.getName());
                    return new ExternalResolution(norm, unwrapped, External.getExternal(norm));
                }
            }
        }
        return null;
    }

    /**
     * Finds a Ghidra external {@link Function} matching {@code symbolName}, or {@code null} if absent.
     */
    public Function findExternalFunctionBySymbol(String symbolName) {
        if (symbolName == null || symbolName.isBlank()) {
            return null;
        }
        Program program = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        if (program == null) {
            return null;
        }
        String normTarget = normalizeExternalSymbol(symbolName);
        FunctionIterator it = program.getFunctionManager().getExternalFunctions();
        while (it != null && it.hasNext()) {
            Function candidate = it.next();
            if (candidate != null && normTarget.equals(normalizeExternalSymbol(candidate.getName()))) {
                return candidate;
            }
        }
        return null;
    }

    /**
     * Returns {@code true} if {@code fn} matches a compiler stack-probe model
     * ({@code __chkstk}, {@code ___chkstk_ms}, {@code _chkstk}, {@code _alloca_probe}).
     */
    static boolean isStackProbeModel(Function fn) {
        if (fn == null) {
            return false;
        }
        ExternalFunctionBase model = FunctionModelManager.getExternalFunction(fn);
        return model != null
                && model.getMetadata() != null
                && model.getMetadata().memoryEffectClass() == ModelMetadata.MemoryEffectClass.STACK_PROBE;
    }

    /**
     * Normalizes an external symbol name while always yielding a non-blank string.
     */
    public String normalizeExternalSymbol(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String norm = FunctionModelManager.normalizeSymbolName(raw);
        return (norm == null || norm.isBlank()) ? raw.trim() : norm;
    }

    /**
     * Applies ABI caller-saved register kills, CPU flag kills, and stack-pointer cleanup
     * after evaluating an external function model (§6.3).
     */
    public void applyCallPostEffects(
            PcodeOp pcode,
            AbsEnv inOutEnv,
            Function callee,
            ExternalFunctionBase model,
            boolean isTailCall) {
        if (inOutEnv == null) {
            return;
        }
        GhidraAbiAdapter abi = runCtx.abiAdapter();
        if (abi == null) {
            Program prog = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
            if (prog != null) {
                try {
                    abi = GhidraAbiAdapter.createLegacy(prog);
                } catch (RuntimeException ignored) {
                    abi = null;
                }
            }
        }

        ModelMetadata meta = model != null ? model.getMetadata() : null;
        boolean preservesCallerSaved = meta != null && meta.preservesCallerSaved();
        String pinnedConvention = meta != null ? meta.effectiveCallingConvention(abi) : null;
        CallingConventionResolution ccResolution = abi != null
                ? abi.resolveCallingConvention(callee, pinnedConvention)
                : null;
        PrototypeModel protoModel = ccResolution != null ? ccResolution.prototypeModel() : null;

        Architecture arch = runCtx.architecture();
        ALoc spALoc = ALoc.getALoc(
                Reg.getInstance(), arch.getSpIndex(), arch.getDefaultPointerSize());
        ALoc pcALoc = ALoc.getALoc(
                Reg.getInstance(), arch.getPcIndex(), arch.getDefaultPointerSize());
        ALoc retALoc = resolveReturnALoc(callee, model, abi, protoModel);

        if (!preservesCallerSaved && abi != null) {
            for (Register killed : abi.getKilledByCallRegisters(protoModel)) {
                if (killed == null) {
                    continue;
                }
                ALoc killedALoc = ALoc.getALoc(
                        Reg.getInstance(), killed.getOffset(), Math.max(1, killed.getBitLength() / 8));
                if (alocsOverlap(killedALoc, spALoc)
                        || alocsOverlap(killedALoc, pcALoc)
                        || alocsOverlap(killedALoc, retALoc)) {
                    continue;
                }
                inOutEnv.set(killedALoc, KSet.getTop(), true);
            }
            for (int flagIdx : arch.getFlagIndexes()) {
                ALoc flagLoc = ALoc.getALoc(Reg.getInstance(), flagIdx, 1);
                inOutEnv.set(flagLoc, KSet.getTop(), true);
            }
        } else if (!preservesCallerSaved) {
            for (int flagIdx : arch.getFlagIndexes()) {
                ALoc flagLoc = ALoc.getALoc(Reg.getInstance(), flagIdx, 1);
                inOutEnv.set(flagLoc, KSet.getTop(), true);
            }
        }

        int opcode = pcode != null ? pcode.getOpcode() : PcodeOp.CALL;
        boolean sleighPushedReturnAddr = (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND);
        if (arch.isX86() && sleighPushedReturnAddr) {
            int popBytes = resolveX86StackPopBytes(pcode, callee, model, abi, ccResolution);
            if (popBytes < 0) {
                inOutEnv.set(
                        spALoc,
                        KSet.getTop(ProvenanceSet.incomplete(DiagnosticCode.UNQUALIFIED_CALLING_CONVENTION)),
                        true);
            } else if (popBytes > 0) {
                KSet spKSet = inOutEnv.get(spALoc);
                KSet delta = new KSet(spALoc.getLen() * 8).insert(new AbsVal(popBytes));
                KSet adjusted = spKSet.add(delta);
                inOutEnv.set(spALoc, adjusted, true);
            }
        }
    }

    private int resolveX86StackPopBytes(
            PcodeOp pcode,
            Function callee,
            ExternalFunctionBase model,
            GhidraAbiAdapter abi,
            CallingConventionResolution ccResolution) {
        if (abi == null) {
            return runCtx.architecture().getDefaultPointerSize();
        }
        if (ccResolution != null && !ccResolution.isQualified()) {
            return -1;
        }
        DataType[] argTypes = resolveArgTypesForCleanup(pcode, callee, model, abi);
        int pop = abi.getCalleeStackPopBytes(ccResolution, callee, argTypes);
        if (pop >= 0) {
            return pop;
        }
        if (model != null && ccResolution != null && ccResolution.prototypeModel() != null) {
            // Fallback for varargs or unknown extrapop when prototype has stackshift
            return abi.getStackShift(ccResolution.prototypeModel());
        }
        return -1;
    }

    private DataType[] resolveArgTypesForCleanup(
            PcodeOp pcode, Function callee, ExternalFunctionBase model, GhidraAbiAdapter abi) {
        Address callSite = pcode != null ? Utils.getAddress(pcode) : null;
        FunctionSignatureRegistry registry = FunctionSignatureRegistry.forContext(runCtx);
        if (registry != null) {
            FunctionDefinition varArgsDef = callSite != null ? registry.getVarArgsOverride(callSite) : null;
            if (varArgsDef != null) {
                return paramsToTypes(varArgsDef.getArguments());
            }
            if (model != null) {
                FunctionSignature sig = registry.resolveSignature(callSite, callee, model);
                if (sig != null && sig.getArguments() != null && sig.getArguments().length > 0) {
                    return paramsToTypes(sig.getArguments());
                }
            }
        }
        if (model != null && !model.getDefaultParameters().isEmpty()) {
            var params = model.getDefaultParameters();
            DataType[] types = new DataType[params.size()];
            for (int i = 0; i < params.size(); i++) {
                types[i] = params.get(i).getDataType();
            }
            return types;
        }
        return null;
    }

    private static DataType[] paramsToTypes(ghidra.program.model.data.ParameterDefinition[] defs) {
        if (defs == null) {
            return new DataType[0];
        }
        DataType[] types = new DataType[defs.length];
        for (int i = 0; i < defs.length; i++) {
            types[i] = defs[i].getDataType();
        }
        return types;
    }

    private ALoc resolveReturnALoc(
            Function callee, ExternalFunctionBase model, GhidraAbiAdapter abi, PrototypeModel proto) {
        if (model != null && model.getReturnType() instanceof VoidDataType) {
            return null;
        }
        if (callee != null && callee.getReturnType() instanceof VoidDataType && model == null) {
            return null;
        }
        if (abi != null) {
            DataType retType = model != null ? model.getReturnType() : null;
            VariableStorage storage = retType != null
                    ? abi.getReturnStorage(proto, retType)
                    : (callee != null ? abi.getReturnStorage(callee) : abi.getReturnStorage(proto, null));
            if (storage != null && !storage.isVoidStorage() && !storage.isUnassignedStorage()
                    && !storage.isBadStorage() && storage.getLastVarnode() != null) {
                return ALoc.getALoc(storage.getLastVarnode());
            }
        }
        if (callee != null) {
            return ExternalFunctionBase.getReturnALoc(callee, true, runCtx);
        }
        return null;
    }

    private static ExternalFunctionBase resolveExternalModel(Function callee, String sym) {
        if (callee != null) {
            ExternalFunctionBase byFn = FunctionModelManager.getExternalFunction(callee);
            if (byFn != null) {
                return byFn;
            }
        }
        if (sym != null && !sym.isBlank()) {
            return FunctionModelManager.getExternalFunction(sym);
        }
        return null;
    }

    private List<AccessExtent> buildAccessExtents(
            Varnode ptrVn, KSet ptrKSet, int widthBytes, AbsEnv env, IntraOpState intraState) {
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
        boolean ptrMarkedIndexed = ptrVn != null && !ptrVn.isConstant()
                && intraState.indexedLocalPtrs.contains(ALoc.getALoc(ptrVn));
        LocalAccessKind localKind = (nonNull.size() > 1
                || ptrMarkedIndexed
                || ptrKSet.getProvenance().isIncomplete())
                ? LocalAccessKind.INDEXED_OR_MULTI_LOCAL
                : LocalAccessKind.FIXED_SCALAR_SLOT;

        List<AccessExtent> extents = new ArrayList<>(nonNull.size());
        for (AbsVal ptr : nonNull) {
            if (ptr.getRegion() instanceof Heap heap) {
                HeapDescriptor desc = env.getHeapStateMap().get(heap);
                if (desc == null) {
                    desc = new HeapDescriptor(
                            heap.isValid() ? LifetimeState.ALLOCATED : LifetimeState.FREED,
                            heap.getSize() >= 0L ? heap.getSize() : HeapDescriptor.UNKNOWN_SIZE,
                            heap.isValid() ? null : heap.getFreeSite());
                }
                extents.add(AccessExtent.forHeap(heap, ptr.getOffset(), widthBytes, desc));
            } else if (ptr.getRegion() instanceof Local local) {
                extents.add(AccessExtent.forLocal(local, ptr.getOffset(), widthBytes, localKind));
            }
        }
        return extents;
    }

    private void pruneNullContinuation(
            Varnode ptrVn, KSet ptrKSet, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        if (ptrVn == null || ptrVn.isConstant() || ptrKSet == null || !ptrKSet.isNormal()) {
            return;
        }
        if (ptrKSet.isSingleton() || ptrKSet.getInnerSet().size() <= 1) {
            return;
        }
        AbsVal zero = new AbsVal(Global.getInstance(), 0L);
        if (!ptrKSet.getInnerSet().contains(zero)) {
            return;
        }
        KSet withoutZero = ptrKSet.remove(zero);
        if (withoutZero == null || withoutZero.isBot()) {
            return;
        }
        setKSet(ptrVn, withoutZero, inOutEnv, tmpEnv, true);
    }

    private void recordCopyAliasAndGuard(
            Varnode dst, Varnode src, AbsEnv inOutEnv, IntraOpState intraState) {
        if (dst == null || src == null || src.isConstant()) {
            return;
        }
        ALoc dstLoc = ALoc.getALoc(dst);
        ALoc srcLoc = ALoc.getALoc(src);
        if (dstLoc == null || srcLoc == null) {
            return;
        }
        ALoc rootSrc = resolveSourceALoc(srcLoc, intraState);
        GuardEntry srcGuard = lookupGuard(srcLoc, inOutEnv, intraState);

        if (dst.isUnique()) {
            if (rootSrc != null && !rootSrc.getRegion().isUnique()) {
                intraState.uniqueSourceALoc.put(dstLoc, rootSrc);
            }
            if (srcGuard != null) {
                intraState.uniqueFlagGuards.put(dstLoc, srcGuard);
            }
            return;
        }
        if (!dstLoc.isPC() && !dstLoc.isSP()) {
            if (rootSrc != null && !rootSrc.getRegion().isUnique() && !rootSrc.isPC() && !rootSrc.isSP()) {
                inOutEnv.setFlagGuardMap(inOutEnv.getFlagGuardMap().recordCopyAlias(dstLoc, rootSrc));
            }
            if (srcGuard != null) {
                inOutEnv.setFlagGuardMap(inOutEnv.getFlagGuardMap().recordZeroTest(
                        dstLoc, srcGuard.testedALocs(), srcGuard.zeroWhenTrue()));
            }
        }
    }

    private void recordSingletonLoadAlias(
            Varnode dst, KSet ptrKSet, int widthBytes, AbsEnv inOutEnv, IntraOpState intraState) {
        if (dst == null || ptrKSet == null || !ptrKSet.isNormal() || !ptrKSet.isSingleton()) {
            return;
        }
        AbsVal ptr = ptrKSet.iterator().next();
        if (ptr.isGlobalZero() || ptr.isBigVal() || ptr.getRegion().isExternal()) {
            return;
        }
        List<AbsVal> adjusted = Utils.adjustLocalAbsVal(ptr, context, ptrKSet.getBits());
        AbsVal target;
        if (adjusted.isEmpty()) {
            target = ptr;
        } else if (adjusted.size() == 1) {
            target = adjusted.get(0);
        } else {
            return;
        }
        if (target.getRegion().isUnique()) {
            return;
        }
        ALoc memALoc = ALoc.getALoc(target.getRegion(), target.getValue(), widthBytes);
        ALoc dstLoc = ALoc.getALoc(dst);
        if (dstLoc == null) {
            return;
        }
        if (dst.isUnique()) {
            intraState.uniqueSourceALoc.put(dstLoc, memALoc);
        } else if (!dstLoc.isPC() && !dstLoc.isSP()) {
            inOutEnv.setFlagGuardMap(inOutEnv.getFlagGuardMap().recordCopyAlias(dstLoc, memALoc));
        }
    }

    private void trackAluFlagGuardsAndLocalIndices(
            int opcode,
            Varnode dst,
            Varnode op1Vn,
            Varnode op2Vn,
            KSet op1,
            KSet op2,
            AbsEnv inOutEnv,
            IntraOpState intraState) {
        ALoc dstLoc = ALoc.getALoc(dst);
        if (dstLoc == null) {
            return;
        }

        // Track non-constant/non-singleton index arithmetic on Local pointers
        if (opcode == PcodeOp.INT_ADD || opcode == PcodeOp.INT_SUB) {
            boolean op1HasLocal = containsLocal(op1);
            boolean op2HasLocal = containsLocal(op2);
            boolean nonConstIndex = (op1HasLocal && (op2 == null || !op2.isNormal() || !op2.isSingleton()))
                    || (op2HasLocal && (op1 == null || !op1.isNormal() || !op1.isSingleton()));
            boolean inheritedIndexed = (op1Vn != null && !op1Vn.isConstant()
                    && intraState.indexedLocalPtrs.contains(ALoc.getALoc(op1Vn)))
                    || (op2Vn != null && !op2Vn.isConstant()
                    && intraState.indexedLocalPtrs.contains(ALoc.getALoc(op2Vn)));
            if (nonConstIndex || inheritedIndexed) {
                intraState.indexedLocalPtrs.add(dstLoc);
            }
        }

        // Track FlagGuardMap patterns: INT_SUB(val, 0), INT_AND(x, x), INT_OR(x, x),
        // INT_EQUAL(val, 0), INT_NOTEQUAL(val, 0), BOOL_NEGATE(flag)
        switch (opcode) {
            case PcodeOp.INT_SUB -> {
                if (dst.isUnique() && op1Vn != null && !op1Vn.isConstant() && isConstZero(op2Vn)) {
                    ALoc root = resolveSourceALoc(ALoc.getALoc(op1Vn), intraState);
                    if (root != null && !root.getRegion().isUnique()) {
                        intraState.uniqueSourceALoc.put(dstLoc, root);
                    }
                }
            }
            case PcodeOp.INT_AND, PcodeOp.INT_OR -> {
                if (dst.isUnique() && op1Vn != null && op2Vn != null
                        && !op1Vn.isConstant() && !op2Vn.isConstant()) {
                    ALoc loc1 = ALoc.getALoc(op1Vn);
                    ALoc loc2 = ALoc.getALoc(op2Vn);
                    ALoc root1 = resolveSourceALoc(loc1, intraState);
                    ALoc root2 = resolveSourceALoc(loc2, intraState);
                    if (Objects.equals(root1, root2) && root1 != null && !root1.getRegion().isUnique()) {
                        intraState.uniqueSourceALoc.put(dstLoc, root1);
                    }
                }
            }
            case PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL -> {
                Varnode testedVn = null;
                if (op1Vn != null && !op1Vn.isConstant() && isConstZero(op2Vn)) {
                    testedVn = op1Vn;
                } else if (op2Vn != null && !op2Vn.isConstant() && isConstZero(op1Vn)) {
                    testedVn = op2Vn;
                }
                if (testedVn != null) {
                    ALoc testedLoc = ALoc.getALoc(testedVn);
                    GuardEntry existingGuard = lookupGuard(testedLoc, inOutEnv, intraState);
                    boolean zeroWhenTrue = (opcode == PcodeOp.INT_EQUAL);
                    if (existingGuard != null) {
                        boolean flippedZero = (opcode == PcodeOp.INT_EQUAL)
                                ? !existingGuard.zeroWhenTrue()
                                : existingGuard.zeroWhenTrue();
                        GuardEntry newGuard = new GuardEntry(existingGuard.testedALocs(), flippedZero);
                        storeGuard(dst, dstLoc, newGuard, inOutEnv, intraState);
                    } else {
                        ALoc root = resolveSourceALoc(testedLoc, intraState);
                        if (root != null && !root.getRegion().isUnique() && !root.isPC() && !root.isSP()) {
                            Set<ALoc> aliases = inOutEnv.getFlagGuardMap().getAliases(root);
                            storeGuard(dst, dstLoc, new GuardEntry(aliases, zeroWhenTrue), inOutEnv, intraState);
                        }
                    }
                }
            }
            case PcodeOp.BOOL_NEGATE -> {
                if (op1Vn != null && !op1Vn.isConstant()) {
                    GuardEntry existingGuard = lookupGuard(ALoc.getALoc(op1Vn), inOutEnv, intraState);
                    if (existingGuard != null) {
                        GuardEntry flipped = new GuardEntry(
                                existingGuard.testedALocs(), !existingGuard.zeroWhenTrue());
                        storeGuard(dst, dstLoc, flipped, inOutEnv, intraState);
                    }
                }
            }
            default -> {
                // Other ALU ops already invalidated dstLoc
            }
        }
    }

    private static void storeGuard(
            Varnode dst, ALoc dstLoc, GuardEntry guard, AbsEnv inOutEnv, IntraOpState intraState) {
        if (dst.isUnique()) {
            intraState.uniqueFlagGuards.put(dstLoc, guard);
        } else if (!dstLoc.isPC() && !dstLoc.isSP()) {
            inOutEnv.setFlagGuardMap(inOutEnv.getFlagGuardMap().recordZeroTest(
                    dstLoc, guard.testedALocs(), guard.zeroWhenTrue()));
        }
    }

    private static GuardEntry lookupGuard(ALoc loc, AbsEnv inOutEnv, IntraOpState intraState) {
        if (loc == null) {
            return null;
        }
        GuardEntry intra = intraState.uniqueFlagGuards.get(loc);
        if (intra != null) {
            return intra;
        }
        return inOutEnv.getFlagGuardMap().getGuard(loc);
    }

    private static ALoc resolveSourceALoc(ALoc loc, IntraOpState intraState) {
        if (loc == null) {
            return null;
        }
        ALoc mapped = intraState.uniqueSourceALoc.get(loc);
        return mapped != null ? mapped : loc;
    }

    private static void invalidateIntraTracking(Varnode dst, IntraOpState intraState) {
        if (dst == null) {
            return;
        }
        ALoc dstLoc = ALoc.getALoc(dst);
        if (dstLoc == null) {
            return;
        }
        intraState.uniqueSourceALoc.remove(dstLoc);
        intraState.uniqueFlagGuards.remove(dstLoc);
        intraState.indexedLocalPtrs.remove(dstLoc);
    }

    private static boolean isConstZero(Varnode vn) {
        return vn != null && vn.isConstant() && vn.getOffset() == 0L;
    }

    private static boolean containsLocal(KSet kSet) {
        if (kSet == null || !kSet.isNormal()) {
            return false;
        }
        for (AbsVal val : kSet) {
            if (val.getRegion().isLocal()) {
                return true;
            }
        }
        return false;
    }

    private FinalizedOpFact buildControlFact(
            PcodeOp op,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            AbsEnv tmpEnv,
            boolean repWidened) {
        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(op))
                .opIndex(opIndex)
                .pcodeOp(op)
                .opcode(op.getOpcode())
                .context(context)
                .function(context.getFunction())
                .preEnv(inOutEnv)
                .postEnv(inOutEnv)
                .inputValues(readAllInputs(op, inOutEnv, tmpEnv))
                .readALocs(collectInputALocs(op))
                .repWidened(repWidened)
                .build();
    }

    private FinalizedOpFact buildCBranchFact(
            PcodeOp op,
            int opIndex,
            NativeOpId opId,
            AbsEnv inOutEnv,
            KSet condKSet,
            boolean repWidened) {
        if (!replay) {
            return null;
        }
        return FinalizedOpFact.builder(FactKind.PCODE_OP)
                .scopeId(buildScopeId())
                .opId(opId)
                .instructionAddress(Utils.getAddress(op))
                .opIndex(opIndex)
                .pcodeOp(op)
                .opcode(PcodeOp.CBRANCH)
                .context(context)
                .function(context.getFunction())
                .preEnv(inOutEnv)
                .postEnv(inOutEnv)
                .inputValues(condKSet != null ? List.of(condKSet) : List.of())
                .readALocs(collectInputALocs(op))
                .repWidened(repWidened)
                .build();
    }

    private List<KSet> readAllInputs(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        int count = pcode.getNumInputs();
        if (count == 0) {
            return List.of();
        }
        List<KSet> res = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            res.add(getKSet(pcode.getInput(i), inOutEnv, tmpEnv, pcode));
        }
        return res;
    }

    private static List<ALoc> collectInputALocs(PcodeOp pcode) {
        int count = pcode.getNumInputs();
        if (count == 0) {
            return List.of();
        }
        List<ALoc> res = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            Varnode vn = pcode.getInput(i);
            if (vn != null && !vn.isConstant()) {
                ALoc loc = ALoc.getALoc(vn);
                if (loc != null && !res.contains(loc)) {
                    res.add(loc);
                }
            }
        }
        return res;
    }

    private List<ALoc> collectLoadReadALocs(Varnode ptrVn, KSet ptrKSet, int widthBytes) {
        List<ALoc> res = new ArrayList<>();
        if (ptrVn != null && !ptrVn.isConstant()) {
            ALoc loc = ALoc.getALoc(ptrVn);
            if (loc != null) {
                res.add(loc);
            }
        }
        if (ptrKSet != null && ptrKSet.isNormal()) {
            for (AbsVal ptr : ptrKSet) {
                if (ptr.isGlobalZero() || ptr.isBigVal() || ptr.getRegion().isExternal()) {
                    continue;
                }
                List<AbsVal> adjusted = Utils.adjustLocalAbsVal(ptr, context, ptrKSet.getBits());
                List<AbsVal> targets = adjusted.isEmpty() ? List.of(ptr) : adjusted;
                for (AbsVal target : targets) {
                    ALoc memLoc = ALoc.getALoc(target.getRegion(), target.getValue(), widthBytes);
                    if (!res.contains(memLoc)) {
                        res.add(memLoc);
                    }
                }
            }
        }
        return res;
    }

    private static List<ALoc> singleALocList(Varnode vn) {
        ALoc loc = vn != null ? ALoc.getALoc(vn) : null;
        return loc != null ? List.of(loc) : List.of();
    }

    private ScopeId buildScopeId() {
        ContextId ctxId = ResolvedCallSiteIndex.toContextId(context);
        if (ctxId != null) {
            return ScopeId.context(ctxId);
        }
        var fnId = ResolvedCallSiteIndex.toFunctionId(context.getFunction());
        return fnId != null ? ScopeId.function(fnId) : ScopeId.run();
    }

    private int getPointerSize() {
        if (runCtx.abiAdapter() != null) {
            return runCtx.abiAdapter().getPointerBytes();
        }
        return runCtx.architecture().getDefaultPointerSize();
    }

    private Function getFunctionAt(Address addr) {
        if (addr == null) {
            return null;
        }
        FlatProgramAPI api = runCtx.flatApi() != null ? runCtx.flatApi() : GlobalState.flatAPI;
        if (api != null) {
            return api.getFunctionAt(addr);
        }
        Program program = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        return program != null ? program.getListing().getFunctionAt(addr) : null;
    }

    private Address toDefaultAddress(long offset) {
        FlatProgramAPI api = runCtx.flatApi() != null ? runCtx.flatApi() : GlobalState.flatAPI;
        if (api != null) {
            return api.toAddr(offset);
        }
        Program program = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        if (program == null) {
            return null;
        }
        try {
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
        } catch (AddressOutOfBoundsException e) {
            return null;
        }
    }

    private boolean isCallReturnInstruction(Address addr) {
        if (addr == null) {
            return false;
        }
        Program program = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        if (program == null) {
            return false;
        }
        Instruction inst = program.getListing().getInstructionAt(addr);
        if (inst == null) {
            return false;
        }
        FlowType flowType = inst.getFlowType();
        return flowType != null && flowType.isCall() && flowType.isTerminal();
    }

    private boolean isExternalOrTailBranch(Address targetAddr) {
        if (targetAddr == null) {
            return false;
        }
        Function curFn = context.getFunction();
        if (isWithinBody(curFn, targetAddr)) {
            return false;
        }
        return getFunctionAt(targetAddr) != null
                || FunctionModelManager.isFunctionAddressMapped(targetAddr)
                || resolveExternalIatTarget(targetAddr.getOffset()) != null;
    }

    private static boolean isWithinBody(Function fn, Address target) {
        return fn == null || fn.getBody() == null || fn.getBody().contains(target);
    }

    private static int resolveStoreByteWidth(KSet srcKSet, int fallbackBytes) {
        if (srcKSet != null && srcKSet.isNormal()
                && srcKSet.getBits() >= 8 && (srcKSet.getBits() % 8 == 0)) {
            return srcKSet.getBits() / 8;
        }
        return Math.max(1, fallbackBytes);
    }

    private static KSet joinIntoResult(KSet acc, KSet next) {
        if (next == null) {
            return acc;
        }
        if (acc.isBot()) {
            return next;
        }
        KSet joined = acc.join(next);
        return joined != null ? joined : acc;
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

    private static void copyEnvState(AbsEnv dst, AbsEnv src) {
        List<ALoc> toRemove = new ArrayList<>();
        for (Entry<ALoc, KSet> existing : dst.getEnvMap()) {
            if (src.getEnvMap().find(existing.getKey()).isEmpty()) {
                toRemove.add(existing.getKey());
            }
        }
        for (ALoc key : toRemove) {
            dst.remove(key);
        }
        for (Entry<ALoc, KSet> entry : src.getEnvMap()) {
            dst.set(entry.getKey(), entry.getValue(), true);
        }
        dst.setClobberState(src.getClobberState());
        dst.setHeapStateMap(src.getHeapStateMap());
        dst.setFlagGuardMap(src.getFlagGuardMap());
    }

    private static final class RepStoreSummary {

        private boolean hasStore;
        private boolean hasUncertainTarget;
        private final Map<RegionBase, long[]> regionBounds = new LinkedHashMap<>();

        void recordWrite(RegionBase region, long begin, int len) {
            long end = begin + Math.max(1, len);
            long[] bounds = regionBounds.get(region);
            if (bounds == null) {
                regionBounds.put(region, new long[]{begin, end, begin, begin});
            } else {
                bounds[0] = Math.min(bounds[0], begin);
                bounds[1] = Math.max(bounds[1], end);
                bounds[3] = begin;
            }
        }
    }

    private static final class IntraOpState {

        private final Map<ALoc, ALoc> uniqueSourceALoc;
        private final Map<ALoc, GuardEntry> uniqueFlagGuards;
        private final Set<ALoc> indexedLocalPtrs;

        IntraOpState() {
            this.uniqueSourceALoc = new HashMap<>();
            this.uniqueFlagGuards = new HashMap<>();
            this.indexedLocalPtrs = new HashSet<>();
        }

        private IntraOpState(IntraOpState other) {
            this.uniqueSourceALoc = new HashMap<>(other.uniqueSourceALoc);
            this.uniqueFlagGuards = new HashMap<>(other.uniqueFlagGuards);
            this.indexedLocalPtrs = new HashSet<>(other.indexedLocalPtrs);
        }

        IntraOpState copy() {
            return new IntraOpState(this);
        }

        boolean intersectWith(IntraOpState other) {
            boolean changed = false;
            var srcIt = uniqueSourceALoc.entrySet().iterator();
            while (srcIt.hasNext()) {
                var e = srcIt.next();
                if (!Objects.equals(e.getValue(), other.uniqueSourceALoc.get(e.getKey()))) {
                    srcIt.remove();
                    changed = true;
                }
            }
            var guardIt = uniqueFlagGuards.entrySet().iterator();
            while (guardIt.hasNext()) {
                var e = guardIt.next();
                if (!Objects.equals(e.getValue(), other.uniqueFlagGuards.get(e.getKey()))) {
                    guardIt.remove();
                    changed = true;
                }
            }
            if (indexedLocalPtrs.addAll(other.indexedLocalPtrs)) {
                changed = true;
            }
            return changed;
        }
    }
}
