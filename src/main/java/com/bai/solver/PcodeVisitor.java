package com.bai.solver;

import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.ContextTransitionTable;
import com.bai.env.FlagGuardMap.GuardEntry;
import com.bai.env.Interval;
import com.bai.env.KSet;
import com.bai.env.funcs.ConservativeUnknownCallModel;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.funcs.externalfuncs.VarArgsFunctionBase;
import com.bai.env.funcs.stdfuncs.CppStdModelBase;
import com.bai.env.region.External;
import com.bai.env.region.Global;
import com.bai.env.region.Local;
import com.bai.env.region.Reg;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.PcodeSupportInventory.OpcodeClassification;
import com.bai.solver.PurePcodeTransfer.ExternalResolution;
import com.bai.solver.PurePcodeTransfer.InstructionResult;
import com.bai.solver.ResolvedCallSiteIndex.CallSiteKey;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.solver.SolverResult.SolverOutcome;
import com.bai.util.Architecture;
import com.bai.util.Config;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.RunSession;
import com.bai.util.Utils;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.javimmutable.collections.JImmutableMap;

/**
 * Abstract interpretation Raw P-code visitor for interprocedural convergence (§6, Appendix A).
 * Delegates pure single-instruction and single-op semantics to {@link PurePcodeTransfer},
 * uses {@link FrozenPcodeView}, {@link PcodeSupportInventory}, {@link FlagGuardMap} pruning,
 * explicit {@link ContextTransitionTable} return edges, and {@code try}-scoped
 * {@link ConstraintSolver#solveWithResult}, with zero inline {@code com.bai.checkers} dependencies.
 */
public class PcodeVisitor implements PurePcodeTransfer.ControlFlowHandler {

    private static final class CallStatus {
        final boolean noReturn;
        final boolean isFinished;

        CallStatus(boolean noReturn, boolean isFinished) {
            this.noReturn = noReturn;
            this.isFinished = isFinished;
        }
    }

    private final Context context;
    private final InterSolver.EngineRunState runState;
    private final ReadOnlyRunContext runCtx;
    private final FrozenPcodeView pcodeView;
    private final ResolvedCallSiteIndex resolvedCallSiteIndex;
    private final UnresolvedControlFlowLedger unresolvedLedger;
    private final PurePcodeTransfer transfer;

    private boolean isCallInstruction;
    private boolean jumpOut;
    private boolean switchContext;
    private boolean explicitFlowHandled;
    private Address currentAddress;

    public PcodeVisitor(Context context) {
        this.context = Objects.requireNonNull(context, "context");
        InterSolver.EngineRunState activeState = InterSolver.EngineRunState.current();
        this.runState = activeState;
        if (activeState != null) {
            this.runCtx = activeState.runCtx;
            this.pcodeView = activeState.pcodeView;
            this.resolvedCallSiteIndex = activeState.resolvedCallSiteIndex;
            this.unresolvedLedger = activeState.unresolvedLedger;
        } else {
            Program program = resolveProgram(context);
            FlatProgramAPI flatApi = GlobalState.flatAPI != null
                    ? GlobalState.flatAPI
                    : (program != null ? new FlatProgramAPI(program) : null);
            Architecture arch = GlobalState.arch != null
                    ? GlobalState.arch
                    : (program != null ? new Architecture(program) : null);
            Config cfg = GlobalState.config != null ? GlobalState.config : new Config();
            GhidraAbiAdapter abi = program != null ? GhidraAbiAdapter.createLegacy(program) : null;
            this.pcodeView = flatApi != null
                    ? new FrozenPcodeView(flatApi)
                    : (program != null ? new FrozenPcodeView(program) : new FrozenPcodeView());
            boolean writableGlobals = GlobalState.runSession == null
                    || GlobalState.runSession.isWritableGlobalsImageBytes();
            boolean z3Enabled = GlobalState.runSession != null
                    ? GlobalState.runSession.isZ3Enabled()
                    : cfg.isEnableZ3();
            this.runCtx = new ReadOnlyRunContext(
                    program,
                    flatApi,
                    arch,
                    abi,
                    this.pcodeView,
                    GlobalState.runSession,
                    cfg.getK(),
                    cfg.getCallStringK(),
                    z3Enabled,
                    writableGlobals);
            this.resolvedCallSiteIndex = new ResolvedCallSiteIndex();
            this.unresolvedLedger = new UnresolvedControlFlowLedger();
        }
        this.transfer = PurePcodeTransfer.forConvergence(
                this.context, this.runCtx, this.pcodeView, this);
    }

    /**
     * Visits a single instruction address inside {@link #context}'s worklist loop.
     *
     * @return {@code true} if the current loop should stop (cancellation or worklist step budget)
     */
    public boolean visit(Address address) {
        if (address == null) {
            if (Context.isTaskCancelled()) {
                context.clearWorklist();
                return true;
            }
            if (runState != null && (runState.isBudgetExceeded() || !runState.tryConsumeWorklistStep(context))) {
                context.clearWorklist();
                return true;
            }
            return false;
        }

        Address curAddr = address;
        AbsEnv curInEnv = new AbsEnv(context.getValueBefore(curAddr));
        Function fn = context.getFunction();
        CFG cfg = fn != null ? CFG.getCFG(fn) : null;
        Set<Address> visited = null;

        while (true) {
            if (Context.isTaskCancelled()) {
                context.clearWorklist();
                return true;
            }
            if (runState != null) {
                if (runState.isBudgetExceeded() || !runState.tryConsumeWorklistStep(context)) {
                    context.clearWorklist();
                    return true;
                }
            }

            this.currentAddress = curAddr;
            this.isCallInstruction = false;
            this.jumpOut = false;
            this.switchContext = false;
            this.explicitFlowHandled = false;

            Instruction instruction = getInstructionAt(curAddr);
            FrozenInstructionOps instrOps = pcodeView != null ? pcodeView.get(curAddr) : null;

            if (instruction == null && instrOps == null) {
                recordUnresolved(
                        FrozenPcodeView.nativeOpId(curAddr, 0),
                        UnresolvedControlFlowLedger.Kind.MISSING_DISASSEMBLY,
                        "Missing instruction at 0x" + Long.toHexString(curAddr.getOffset()),
                        DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH);
                processNext(curAddr, curInEnv);
                return false;
            }

            AbsEnv outEnv;
            if (instrOps == null || instrOps.opCount() == 0) {
                if (instruction != null && "hlt".equalsIgnoreCase(instruction.getMnemonicString())) {
                    return false;
                }
                outEnv = curInEnv;
            } else {
                for (int i = 0; i < instrOps.opCount(); i++) {
                    int opcode = instrOps.op(i).getOpcode();
                    if (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND) {
                        this.isCallInstruction = true;
                        break;
                    }
                }

                InstructionResult result = transfer.executeInstruction(instrOps, curInEnv);

                if (switchContext) {
                    return true;
                }
                if (shouldAbortInstruction() || explicitFlowHandled) {
                    return false;
                }
                if (instruction != null && "hlt".equalsIgnoreCase(instruction.getMnemonicString())) {
                    return false;
                }
                outEnv = result.outEnv();
            }

            Address next = (!this.isCallInstruction && cfg != null)
                    ? context.nextNonRetainedSuccessor(cfg, curAddr, pcodeView)
                    : null;
            if (next != null) {
                if (visited == null) {
                    visited = new HashSet<>();
                    visited.add(address);
                }
                if (visited.add(next)) {
                    curAddr = next;
                    curInEnv = outEnv;
                    continue;
                }
            }

            processNext(curAddr, outEnv);
            return false;
        }
    }

    /**
     * Legacy / unit-test single-PcodeOp entry point delegating to {@link PurePcodeTransfer}
     * and the visitor's control-flow callbacks.
     */
    public void visit(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        if (pcode == null) {
            return;
        }
        AbsEnv effectiveTmp = tmpEnv != null ? tmpEnv : new AbsEnv();
        int opcode = pcode.getOpcode();
        switch (opcode) {
            case PcodeOp.BRANCH -> onBranch(pcode, inOutEnv, effectiveTmp);
            case PcodeOp.CBRANCH -> onCBranch(pcode, inOutEnv, effectiveTmp, true, null);
            case PcodeOp.BRANCHIND -> onBranchInd(pcode, inOutEnv, effectiveTmp);
            case PcodeOp.CALL -> onCall(pcode, inOutEnv, effectiveTmp, 0, resolveOpId(pcode));
            case PcodeOp.CALLIND -> onCallInd(pcode, inOutEnv, effectiveTmp, 0, resolveOpId(pcode));
            case PcodeOp.RETURN -> onReturn(pcode, inOutEnv, effectiveTmp);
            default -> {
                NativeOpId opId = resolveOpId(pcode);
                transfer.executeSingleOp(pcode, 0, opId, inOutEnv, effectiveTmp);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Legacy public visit_* entry points preserved for unit tests
    // -------------------------------------------------------------------------

    private void visitWithOpcode(int expectedOpcode, PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        if (pcode == null) {
            return;
        }
        PcodeOp effective = pcode.getOpcode() == expectedOpcode
                ? pcode
                : new PcodeOp(pcode.getSeqnum(), expectedOpcode, pcode.getInputs(), pcode.getOutput());
        visit(effective, inOutEnv, tmpEnv);
    }

    public void visit_COPY(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.COPY, pcode, inOutEnv, tmpEnv);
    }

    public void visit_LOAD(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.LOAD, pcode, inOutEnv, tmpEnv);
    }

    public void visit_STORE(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.STORE, pcode, inOutEnv, tmpEnv);
    }

    public void visit_BRANCH(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.BRANCH, pcode, inOutEnv, tmpEnv);
    }

    public void visit_CBRANCH(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.CBRANCH, pcode, inOutEnv, tmpEnv);
    }

    public void visit_BRANCHIND(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.BRANCHIND, pcode, inOutEnv, tmpEnv);
    }

    public void visit_CALL(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.CALL, pcode, inOutEnv, tmpEnv);
    }

    public void visit_CALLIND(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.CALLIND, pcode, inOutEnv, tmpEnv);
    }

    public void visit_RETURN(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.RETURN, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_EQUAL(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_EQUAL, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_NOTEQUAL(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_NOTEQUAL, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_LESS(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_LESS, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SLESS(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SLESS, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_LESSEQUAL(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_LESSEQUAL, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SLESSEQUAL(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SLESSEQUAL, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_ZEXT(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_ZEXT, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SEXT(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SEXT, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_ADD(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_ADD, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SUB(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SUB, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_CARRY(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_CARRY, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SCARRY(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SCARRY, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SBORROW(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SBORROW, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_2COMP(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_2COMP, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_NEGATE(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_NEGATE, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_XOR(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_XOR, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_AND(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_AND, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_OR(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_OR, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_LEFT(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_LEFT, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_RIGHT(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_RIGHT, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SRIGHT(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SRIGHT, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_MULT(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_MULT, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_DIV(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_DIV, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_REM(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_REM, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SDIV(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SDIV, pcode, inOutEnv, tmpEnv);
    }

    public void visit_INT_SREM(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.INT_SREM, pcode, inOutEnv, tmpEnv);
    }

    public void visit_BOOL_NEGATE(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.BOOL_NEGATE, pcode, inOutEnv, tmpEnv);
    }

    public void visit_BOOL_XOR(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.BOOL_XOR, pcode, inOutEnv, tmpEnv);
    }

    public void visit_BOOL_AND(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.BOOL_AND, pcode, inOutEnv, tmpEnv);
    }

    public void visit_BOOL_OR(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.BOOL_OR, pcode, inOutEnv, tmpEnv);
    }

    public void visit_PIECE(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.PIECE, pcode, inOutEnv, tmpEnv);
    }

    public void visit_SUBPIECE(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.SUBPIECE, pcode, inOutEnv, tmpEnv);
    }

    public void visit_POPCOUNT(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        visitWithOpcode(PcodeOp.POPCOUNT, pcode, inOutEnv, tmpEnv);
    }

    // -------------------------------------------------------------------------
    // PurePcodeTransfer.ControlFlowHandler implementation
    // -------------------------------------------------------------------------

    @Override
    public boolean shouldAbortInstruction() {
        return jumpOut || switchContext || Context.isTaskCancelled();
    }

    @Override
    public boolean isCallInstruction() {
        return isCallInstruction;
    }

    @Override
    public void onUnsupportedOp(
            PcodeOp pcode, NativeOpId opId, OpcodeClassification classification) {
        RunSession session = runCtx.runSession();
        if (session == null) {
            return;
        }
        String name = classification != null && classification.mnemonic() != null
                ? classification.mnemonic()
                : String.valueOf(pcode != null ? pcode.getOpcode() : -1);
        session.getDiagnosticCollector().emit(
                DiagnosticCode.UNSUPPORTED_PCODE_OP,
                DiagnosticSeverity.WARNING,
                "Unsupported Raw P-code opcode: " + name + " (destination widened to TOP)",
                buildScopeId(),
                opId,
                null);
    }

    @Override
    public void onRepLoopWidened(Address instrAddr, NativeInstrId instrId) {
        RunSession session = runCtx.runSession();
        if (session == null) {
            return;
        }
        session.getDiagnosticCollector().emit(
                DiagnosticCode.CONVERGENCE_WIDENED,
                DiagnosticSeverity.WARNING,
                "Intra-instruction REP* loop widened after bounded iterations",
                buildScopeId(),
                instrId);
    }

    @Override
    public void onBranch(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        if (pcode == null || pcode.getNumInputs() < 1) {
            return;
        }
        Varnode dst = pcode.getInput(0);
        if (dst == null || dst.isConstant()) {
            // Constant BRANCH is intra-instruction PC-relative jump handled by PurePcodeTransfer.
            return;
        }
        Address targetAddress = dst.getAddress();
        if (targetAddress == null) {
            return;
        }
        Address site = resolveInstructionAddress(pcode);
        Function currentFn = context.getFunction();
        if (isExternalOrOutOfBodyTarget(currentFn, targetAddress)) {
            Function callee = getFunctionAt(targetAddress);
            ExternalResolution extRes = callee == null
                    ? transfer.resolveExternalIatTarget(targetAddress.getOffset())
                    : null;
            NativeOpId opId = resolveOpId(pcode);
            handleTailCallTarget(
                    pcode, inOutEnv, tmpEnv, site, callee, extRes, targetAddress, false, 0, opId);
            this.explicitFlowHandled = true;
            this.jumpOut = true;
            return;
        }

        if (currentFn != null && site != null) {
            CFG.getCFG(currentFn).addEdge(site, targetAddress);
        }
        mergeAndSchedule(targetAddress, inOutEnv);
        this.explicitFlowHandled = true;
    }

    @Override
    public void onCBranch(
            PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, boolean isLastOp, GuardEntry condGuard) {
        if (pcode == null || pcode.getNumInputs() < 2) {
            return;
        }
        Varnode dst = pcode.getInput(0);
        if (dst == null || dst.isConstant()) {
            // Constant CBRANCH is intra-instruction jump handled inside PurePcodeTransfer.
            return;
        }
        Address targetAddress = dst.getAddress();
        Address site = resolveInstructionAddress(pcode);
        Function currentFn = context.getFunction();
        List<Address> fallThroughTargets = collectFallThroughTargets(currentFn, site, targetAddress);
        if (currentFn != null && site != null) {
            CFG cfg = CFG.getCFG(currentFn);
            for (Address ft : fallThroughTargets) {
                if (ft != null && isWithinBody(currentFn, ft)) {
                    cfg.addEdge(site, ft);
                }
            }
            if (targetAddress != null && isWithinBody(currentFn, targetAddress)) {
                cfg.addEdge(site, targetAddress);
            }
        }
        AbsEnv effectiveTmp = tmpEnv != null ? tmpEnv : new AbsEnv();

        // Determine abstract condition feasibilities from FlagGuard + condition varnode + Z3.
        KSet condKSet = lookupConditionKSet(pcode.getInput(1), inOutEnv, effectiveTmp, pcode);
        boolean takenFeasible = condKSet == null || !condKSet.isFalse();
        boolean fallFeasible = condKSet == null || !condKSet.isTrue();

        GuardEntry effectiveGuard = resolveEffectiveGuard(pcode.getInput(1), inOutEnv, condGuard);
        AbsEnv takenEnv = takenFeasible ? new AbsEnv(inOutEnv) : null;
        AbsEnv fallEnv = fallFeasible ? new AbsEnv(inOutEnv) : null;

        if (effectiveGuard != null) {
            if (takenEnv != null) {
                takenEnv = pruneWithGuardEntry(takenEnv, effectiveGuard, true);
            }
            if (fallEnv != null) {
                fallEnv = pruneWithGuardEntry(fallEnv, effectiveGuard, false);
            }
        }

        if (isLastOp && site != null && (takenEnv != null || fallEnv != null)) {
            AbsEnv[] refined = processConstraints(site, pcode, inOutEnv, effectiveTmp, takenEnv, fallEnv);
            takenEnv = refined[0];
            fallEnv = refined[1];
        }

        if (takenEnv != null && targetAddress != null) {
            if (isWithinBody(currentFn, targetAddress)) {
                mergeAndSchedule(targetAddress, takenEnv);
            } else {
                Function callee = getFunctionAt(targetAddress);
                ExternalResolution extRes = callee == null
                        ? transfer.resolveExternalIatTarget(targetAddress.getOffset())
                        : null;
                handleTailCallTarget(
                        pcode, takenEnv, effectiveTmp, site, callee, extRes, targetAddress, false, 0,
                        resolveOpId(pcode));
            }
        }

        if (isLastOp) {
            if (fallEnv != null) {
                for (Address ft : fallThroughTargets) {
                    if (ft != null && isWithinBody(currentFn, ft)) {
                        mergeAndSchedule(ft, fallEnv);
                    }
                }
            }
            this.explicitFlowHandled = true;
        } else {
            if (fallEnv == null) {
                this.jumpOut = true;
            } else {
                copyAbsEnv(inOutEnv, fallEnv);
            }
        }
    }

    @Override
    public void onBranchInd(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        if (pcode == null || pcode.getNumInputs() < 1) {
            return;
        }
        AbsEnv effectiveTmp = tmpEnv != null ? tmpEnv : new AbsEnv();
        Varnode dst = pcode.getInput(0);
        KSet dstKSet = transfer.getKSet(dst, inOutEnv, effectiveTmp, pcode);
        Address site = resolveInstructionAddress(pcode);
        NativeOpId opId = resolveOpId(pcode);
        Function currentFn = context.getFunction();

        if (dstKSet == null || !dstKSet.isNormal()) {
            recordUnresolved(
                    opId,
                    UnresolvedControlFlowLedger.Kind.UNRESOLVED_BRANCHIND,
                    "Indirect branch target at " + formatAddr(site) + " is non-normal (" + dstKSet + ")",
                    DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH);
            this.explicitFlowHandled = true;
            this.jumpOut = true;
            return;
        }

        for (AbsVal absVal : dstKSet) {
            if (absVal.getRegion() instanceof External ext) {
                Function extFn = transfer.findExternalFunctionBySymbol(ext.getSymbolName());
                AbsEnv branchEnv = new AbsEnv(inOutEnv);
                handleExternalTailCall(
                        pcode, branchEnv, effectiveTmp, extFn, ext.getSymbolName(), true, 0, opId);
                continue;
            }
            if (!absVal.getRegion().isGlobal() || absVal.isBigVal() || absVal.isGlobalZero()) {
                recordUnresolved(
                        opId,
                        UnresolvedControlFlowLedger.Kind.UNRESOLVED_BRANCHIND,
                        "Indirect branch target at " + formatAddr(site) + " includes non-address " + absVal,
                        DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH);
                continue;
            }
            ExternalResolution iat = transfer.resolveExternalIatTarget(absVal.getOffset());
            if (iat != null) {
                AbsEnv branchEnv = new AbsEnv(inOutEnv);
                handleExternalTailCall(
                        pcode, branchEnv, effectiveTmp, iat.externalFunction(), iat.symbolName(), true, 0, opId);
                continue;
            }
            Address targetAddress = toDefaultAddress(absVal.getOffset());
            if (targetAddress == null) {
                recordUnresolved(
                        opId,
                        UnresolvedControlFlowLedger.Kind.UNRESOLVED_BRANCHIND,
                        "Indirect branch target 0x" + Long.toHexString(absVal.getOffset())
                                + " is out of address space",
                        DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH);
                continue;
            }
            if (isExternalOrOutOfBodyTarget(currentFn, targetAddress)) {
                Function callee = getFunctionAt(targetAddress);
                AbsEnv branchEnv = new AbsEnv(inOutEnv);
                handleTailCallTarget(
                        pcode, branchEnv, effectiveTmp, site, callee, null, targetAddress, true, 0, opId);
                continue;
            }
            MemoryBlock block = getMemoryBlock(targetAddress);
            if (block == null || !block.isExecute()) {
                recordUnresolved(
                        opId,
                        UnresolvedControlFlowLedger.Kind.UNRESOLVED_BRANCHIND,
                        "Indirect branch target 0x" + Long.toHexString(absVal.getOffset())
                                + " is not in an executable memory block",
                        DiagnosticCode.UNRESOLVED_INDIRECT_BRANCH);
                continue;
            }
            if (currentFn != null && site != null) {
                CFG.getCFG(currentFn).addEdge(site, targetAddress);
            }
            mergeAndSchedule(targetAddress, inOutEnv);
        }

        this.explicitFlowHandled = true;
        this.jumpOut = true;
    }

    @Override
    public void onCall(
            PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, int opIndex, NativeOpId opId) {
        if (pcode == null || pcode.getNumInputs() < 1) {
            return;
        }
        AbsEnv effectiveTmp = tmpEnv != null ? tmpEnv : new AbsEnv();
        Varnode dstVn = pcode.getInput(0);
        Address targetAddress = dstVn != null ? dstVn.getAddress() : null;
        if (targetAddress == null) {
            inOutEnv.clobberWritable(KSet.getTop(), context);
            transfer.applyCallPostEffects(pcode, inOutEnv, null, ConservativeUnknownCallModel.INSTANCE, false);
            return;
        }
        Address callSite = resolveInstructionAddress(pcode);
        Function callee = getFunctionAt(targetAddress);
        ExternalResolution mappedIat = callee == null
                ? transfer.resolveExternalIatTarget(targetAddress.getOffset())
                : null;
        if (callee == null && mappedIat == null && FunctionModelManager.isFunctionAddressMapped(targetAddress)) {
            String sym = FunctionModelManager.getMappedSymbol(targetAddress);
            mappedIat = new ExternalResolution(
                    transfer.normalizeExternalSymbol(sym), null, External.getExternal(sym));
        }

        CallStatus status = invokeSingleCallTarget(
                pcode,
                inOutEnv,
                effectiveTmp,
                callSite,
                callee,
                mappedIat,
                targetAddress,
                false,
                false,
                opIndex,
                opId);
        if (status.noReturn) {
            this.jumpOut = true;
        } else if (!status.isFinished) {
            this.switchContext = true;
        }
    }

    @Override
    public void onCallInd(
            PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, int opIndex, NativeOpId opId) {
        if (pcode == null || pcode.getNumInputs() < 1) {
            return;
        }
        AbsEnv effectiveTmp = tmpEnv != null ? tmpEnv : new AbsEnv();
        Address callSite = resolveInstructionAddress(pcode);
        Varnode targetVn = pcode.getInput(0);
        KSet targetKSet = transfer.getKSet(targetVn, inOutEnv, effectiveTmp, pcode);

        if (targetKSet == null || !targetKSet.isNormal()) {
            recordUnresolved(
                    opId,
                    UnresolvedControlFlowLedger.Kind.UNRESOLVED_CALLIND,
                    "Indirect call at " + formatAddr(callSite) + " has unresolved target " + targetKSet,
                    DiagnosticCode.UNRESOLVED_INDIRECT_CALL);
            inOutEnv.clobberWritable(KSet.getTop(), context);
            transfer.applyCallPostEffects(pcode, inOutEnv, null, ConservativeUnknownCallModel.INSTANCE, false);
            return;
        }

        AbsEnv snapshotIn = new AbsEnv(inOutEnv);
        AbsEnv mergedFinishedEnv = null;
        boolean allNoReturn = true;
        boolean allFinished = true;
        boolean anyTargetProcessed = false;

        for (AbsVal absVal : targetKSet) {
            if (absVal.getRegion() instanceof External ext) {
                anyTargetProcessed = true;
                AbsEnv branchEnv = new AbsEnv(snapshotIn);
                Function extFn = transfer.findExternalFunctionBySymbol(ext.getSymbolName());
                CallStatus st = handleExternalCall(
                        pcode, branchEnv, effectiveTmp, extFn, ext.getSymbolName(), true, false, opIndex, opId);
                allNoReturn &= st.noReturn;
                allFinished &= st.isFinished;
                mergedFinishedEnv = AbsEnv.joinWithChange(mergedFinishedEnv, branchEnv).merged();
                continue;
            }
            if (!absVal.getRegion().isGlobal() || absVal.isBigVal() || absVal.isGlobalZero()) {
                anyTargetProcessed = true;
                recordUnresolved(
                        opId,
                        UnresolvedControlFlowLedger.Kind.UNRESOLVED_CALLIND,
                        "Indirect call at " + formatAddr(callSite) + " includes non-address target " + absVal,
                        DiagnosticCode.UNRESOLVED_INDIRECT_CALL);
                AbsEnv branchEnv = new AbsEnv(snapshotIn);
                branchEnv.clobberWritable(KSet.getTop(), context);
                transfer.applyCallPostEffects(
                        pcode, branchEnv, null, ConservativeUnknownCallModel.INSTANCE, false);
                allNoReturn = false;
                allFinished &= true;
                mergedFinishedEnv = AbsEnv.joinWithChange(mergedFinishedEnv, branchEnv).merged();
                continue;
            }

            ExternalResolution iat = transfer.resolveExternalIatTarget(absVal.getOffset());
            Address targetAddress = toDefaultAddress(absVal.getOffset());
            Function callee = targetAddress != null ? getFunctionAt(targetAddress) : null;
            if (callee == null && iat == null
                    && (targetAddress == null || !FunctionModelManager.isFunctionAddressMapped(targetAddress))) {
                anyTargetProcessed = true;
                recordUnresolved(
                        opId,
                        UnresolvedControlFlowLedger.Kind.UNRESOLVED_CALLIND,
                        "Indirect call target 0x" + Long.toHexString(absVal.getOffset())
                                + " has no resolved function or IAT entry",
                        DiagnosticCode.UNRESOLVED_INDIRECT_CALL);
                AbsEnv branchEnv = new AbsEnv(snapshotIn);
                branchEnv.clobberWritable(KSet.getTop(), context);
                transfer.applyCallPostEffects(
                        pcode, branchEnv, null, ConservativeUnknownCallModel.INSTANCE, false);
                allNoReturn = false;
                allFinished &= true;
                mergedFinishedEnv = AbsEnv.joinWithChange(mergedFinishedEnv, branchEnv).merged();
                continue;
            }

            anyTargetProcessed = true;
            AbsEnv branchEnv = new AbsEnv(snapshotIn);
            CallStatus st = invokeSingleCallTarget(
                    pcode, branchEnv, effectiveTmp, callSite, callee, iat, targetAddress,
                    true, false, opIndex, opId);
            allNoReturn &= st.noReturn;
            allFinished &= st.isFinished;
            if (st.isFinished && !st.noReturn) {
                mergedFinishedEnv = AbsEnv.joinWithChange(mergedFinishedEnv, branchEnv).merged();
            }
        }

        if (!anyTargetProcessed) {
            recordUnresolved(
                    opId,
                    UnresolvedControlFlowLedger.Kind.UNRESOLVED_CALLIND,
                    "Indirect call at " + formatAddr(callSite) + " yielded no valid targets",
                    DiagnosticCode.UNRESOLVED_INDIRECT_CALL);
            inOutEnv.clobberWritable(KSet.getTop(), context);
            transfer.applyCallPostEffects(pcode, inOutEnv, null, ConservativeUnknownCallModel.INSTANCE, false);
            return;
        }

        if (allNoReturn) {
            this.jumpOut = true;
            return;
        }
        if (!allFinished) {
            this.switchContext = true;
            return;
        }
        if (mergedFinishedEnv != null) {
            copyAbsEnv(inOutEnv, mergedFinishedEnv);
        }
    }

    @Override
    public void onReturn(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv) {
        Function function = context.getFunction();
        if (function != null && function.hasNoReturn()) {
            return;
        }

        AbsEnv retEnv = new AbsEnv(inOutEnv);
        Architecture arch = runCtx.architecture();
        ALoc spALoc = ALoc.getALoc(Reg.getInstance(), arch.getSpIndex(), arch.getDefaultPointerSize());
        if (arch.isX86()) {
            KSet spKSet = retEnv.get(spALoc);
            KSet adjustedSp = transfer.adjustLocalAbsVal(spKSet);
            if (adjustedSp != null) {
                retEnv.set(spALoc, adjustedSp, true);
            }
        } else {
            retEnv.remove(spALoc);
        }

        if (function != null) {
            retEnv.stripRegion(Local.getLocal(function));
        }

        AbsEnv oldExitEnv = context.getExitEnv();
        AbsEnv.JoinResult joinResult = AbsEnv.joinWithChange(oldExitEnv, retEnv);
        if (!joinResult.changed()) {
            return;
        }
        context.setExitEnv(joinResult.merged());

        wakeUpCallers(function);
        this.explicitFlowHandled = true;
    }

    // -------------------------------------------------------------------------
    // Call / return / tail-call orchestration
    // -------------------------------------------------------------------------

    private CallStatus invokeSingleCallTarget(
            PcodeOp pcode,
            AbsEnv branchEnv,
            AbsEnv tmpEnv,
            Address callSite,
            Function callee,
            ExternalResolution externalRes,
            Address targetAddress,
            boolean indirect,
            boolean tailCall,
            int opIndex,
            NativeOpId opId) {
        if (callee == null) {
            if (externalRes != null) {
                return handleExternalCall(
                        pcode,
                        branchEnv,
                        tmpEnv,
                        externalRes.externalFunction(),
                        externalRes.symbolName(),
                        indirect,
                        tailCall,
                        opIndex,
                        opId);
            }
            if (targetAddress != null && FunctionModelManager.isFunctionAddressMapped(targetAddress)) {
                String mapped = transfer.normalizeExternalSymbol(FunctionModelManager.getMappedSymbol(targetAddress));
                return handleExternalCall(pcode, branchEnv, tmpEnv, null, mapped, indirect, tailCall, opIndex, opId);
            }
            recordUnresolved(
                    opId,
                    UnresolvedControlFlowLedger.Kind.EXTERNAL_OR_TAIL_CALL_FALLBACK,
                    "Call at " + formatAddr(callSite) + " target " + formatAddr(targetAddress)
                            + " has no callee function",
                    DiagnosticCode.UNMODELED_EXTERNAL_CALL);
            branchEnv.clobberWritable(KSet.getTop(), context);
            transfer.applyCallPostEffects(pcode, branchEnv, null, ConservativeUnknownCallModel.INSTANCE, tailCall);
            return new CallStatus(false, true);
        }

        if (callee.isThunk()) {
            Function thunked = callee.getThunkedFunction(true);
            if (thunked != null) {
                callee = thunked;
            }
        }

        ExternalResolution iatStub = transfer.resolveIatJumpStub(callee);
        if (iatStub != null) {
            return handleExternalCall(
                    pcode,
                    branchEnv,
                    tmpEnv,
                    iatStub.externalFunction(),
                    iatStub.symbolName(),
                    indirect,
                    tailCall,
                    opIndex,
                    opId);
        }

        boolean isMappedAddr = targetAddress != null && FunctionModelManager.isFunctionAddressMapped(targetAddress);
        boolean isMappedSym = callee.getEntryPoint() != null
                && FunctionModelManager.isFunctionAddressMapped(callee.getEntryPoint());
        if (callee.isExternal() || isMappedAddr || isMappedSym || PurePcodeTransfer.isStackProbeModel(callee)) {
            String sym = externalRes != null ? externalRes.symbolName() : null;
            if ((sym == null || sym.isBlank()) && isMappedAddr) {
                sym = FunctionModelManager.getMappedSymbol(targetAddress);
            }
            if ((sym == null || sym.isBlank()) && isMappedSym) {
                sym = FunctionModelManager.getMappedSymbol(callee.getEntryPoint());
            }
            if (sym == null || sym.isBlank()) {
                sym = transfer.normalizeExternalSymbol(callee.getName());
            }
            return handleExternalCall(pcode, branchEnv, tmpEnv, callee, sym, indirect, tailCall, opIndex, opId);
        }

        if (FunctionModelManager.isStd(callee)) {
            if (runCtx.strictMode()) {
                String sym = transfer.normalizeExternalSymbol(callee.getName());
                resolvedCallSiteIndex.record(context, opId, callee, null, sym, indirect, tailCall, false);
                recordUnresolved(
                        opId,
                        UnresolvedControlFlowLedger.Kind.EXTERNAL_OR_TAIL_CALL_FALLBACK,
                        "Strict mode routes std function " + callee.getName(true) + " via conservative model",
                        DiagnosticCode.UNMODELED_EXTERNAL_CALL);
                ModelTransferResult res = ConservativeUnknownCallModel.INSTANCE.evaluate(
                        pcode, branchEnv, tmpEnv, context, callee, runCtx);
                copyAbsEnv(branchEnv, res.outEnv());
                emitModelDiagnostics(res, opId);
                transfer.applyCallPostEffects(pcode, branchEnv, callee, ConservativeUnknownCallModel.INSTANCE, tailCall);
                return new CallStatus(callee.hasNoReturn(), true);
            }
            return handleLegacyStdCall(pcode, branchEnv, tmpEnv, callee, indirect, tailCall, opIndex, opId);
        }

        // Internal user-defined function
        AbsEnv calleeInEnv = prepareCalleeInputEnv(branchEnv);
        Context calleeCtx = Context.getContext(context, callSite, callee);
        ContextTransitionTable.getInstance().addEdge(calleeCtx, context);
        resolvedCallSiteIndex.record(context, opId, callee, calleeCtx, null, indirect, tailCall, false);

        if (callee.hasNoReturn()) {
            calleeCtx.initContext(calleeInEnv, false);
            return new CallStatus(true, true);
        }

        boolean isUpdated = calleeCtx.initContext(calleeInEnv, false);
        AbsEnv exitEnv = calleeCtx.getExitEnv();
        if (isUpdated) {
            if (callSite != null) {
                context.insertToWorklist(callSite);
            }
            scheduleCallSwitch(calleeCtx);
            return new CallStatus(false, false);
        }
        if (exitEnv == null) {
            if (Context.isWait(calleeCtx)) {
                if (callSite != null) {
                    context.insertToWorklist(callSite);
                }
                scheduleCallSwitch(calleeCtx);
            } else if (context.equals(calleeCtx)) {
                // Direct self-recursion waiting for base-case RETURN to re-schedule callSite.
                this.switchContext = true;
            }
            return new CallStatus(false, false);
        }

        adoptCalleeReturnIntoCaller(branchEnv, callee, calleeCtx, exitEnv);
        return new CallStatus(false, true);
    }

    private void handleTailCallTarget(
            PcodeOp pcode,
            AbsEnv branchEnv,
            AbsEnv tmpEnv,
            Address site,
            Function callee,
            ExternalResolution externalRes,
            Address targetAddress,
            boolean indirect,
            int opIndex,
            NativeOpId opId) {
        CallStatus status = invokeSingleCallTarget(
                pcode, branchEnv, tmpEnv, site, callee, externalRes, targetAddress,
                indirect, true, opIndex, opId);
        if (status.isFinished && !status.noReturn) {
            onReturn(pcode, branchEnv, tmpEnv);
        }
        if (!status.isFinished) {
            this.switchContext = true;
        }
    }

    private CallStatus handleExternalTailCall(
            PcodeOp pcode,
            AbsEnv branchEnv,
            AbsEnv tmpEnv,
            Function extFn,
            String symbolName,
            boolean indirect,
            int opIndex,
            NativeOpId opId) {
        CallStatus st = handleExternalCall(
                pcode, branchEnv, tmpEnv, extFn, symbolName, indirect, true, opIndex, opId);
        if (!st.noReturn) {
            onReturn(pcode, branchEnv, tmpEnv);
        }
        return st;
    }

    private CallStatus handleExternalCall(
            PcodeOp pcode,
            AbsEnv branchEnv,
            AbsEnv tmpEnv,
            Function callee,
            String symbolName,
            boolean indirect,
            boolean tailCall,
            int opIndex,
            NativeOpId opId) {
        String effectiveSym = (symbolName != null && !symbolName.isBlank())
                ? symbolName
                : (callee != null ? transfer.normalizeExternalSymbol(callee.getName()) : "");
        ExternalFunctionBase model = callee != null ? FunctionModelManager.getExternalFunction(callee) : null;
        if (model == null && !effectiveSym.isBlank()) {
            model = FunctionModelManager.getExternalFunction(effectiveSym);
        }
        boolean modeled = (model != null);
        resolvedCallSiteIndex.record(context, opId, callee, null, effectiveSym, indirect, tailCall, modeled);

        if (!runCtx.strictMode() && callee != null && model != null) {
            defineLegacyExternalSignature(pcode, branchEnv, callee, model);
        }

        ExternalFunctionBase effectiveModel = modeled ? model : ConservativeUnknownCallModel.INSTANCE;
        Function effectiveCallee = callee != null ? callee : transfer.findExternalFunctionBySymbol(effectiveSym);
        if (!modeled) {
            recordUnresolved(
                    opId,
                    UnresolvedControlFlowLedger.Kind.EXTERNAL_OR_TAIL_CALL_FALLBACK,
                    "Unmodeled external call to "
                            + (effectiveSym.isBlank() ? formatAddr(Utils.getAddress(pcode)) : effectiveSym),
                    DiagnosticCode.UNMODELED_EXTERNAL_CALL);
        }

        if (modeled || runCtx.strictMode()) {
            ModelTransferResult result = effectiveModel.evaluate(
                    pcode, branchEnv, tmpEnv, context, effectiveCallee, runCtx);
            copyAbsEnv(branchEnv, result.outEnv());
            emitModelDiagnostics(result, opId);
        }
        transfer.applyCallPostEffects(pcode, branchEnv, effectiveCallee, effectiveModel, tailCall);

        boolean noRet = effectiveCallee != null && effectiveCallee.hasNoReturn();
        return new CallStatus(noRet, true);
    }

    private CallStatus handleLegacyStdCall(
            PcodeOp pcode,
            AbsEnv branchEnv,
            AbsEnv tmpEnv,
            Function callee,
            boolean indirect,
            boolean tailCall,
            int opIndex,
            NativeOpId opId) {
        String namespace = callee.getParentNamespace() != null ? callee.getParentNamespace().getName() : "";
        CppStdModelBase stdModel = FunctionModelManager.getStdModel(namespace);
        boolean modeled = (stdModel != null);
        resolvedCallSiteIndex.record(
                context, opId, callee, null, transfer.normalizeExternalSymbol(callee.getName()),
                indirect, tailCall, modeled);

        if (stdModel != null) {
            stdModel.defineDefaultSignature(callee);
            stdModel.invoke(pcode, branchEnv, tmpEnv, context, callee);
        } else {
            branchEnv.clobberWritable(KSet.getTop(), context);
        }

        int opcode = pcode.getOpcode();
        boolean sleighPushedReturnAddr = (opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND);
        if (runCtx.architecture().isX86() && sleighPushedReturnAddr) {
            int ptrSize = runCtx.architecture().getDefaultPointerSize();
            ALoc spALoc = ALoc.getALoc(Reg.getInstance(), runCtx.architecture().getSpIndex(), ptrSize);
            KSet spKSet = branchEnv.get(spALoc);
            KSet delta = new KSet(spALoc.getLen() * 8).insert(new AbsVal(ptrSize));
            branchEnv.set(spALoc, spKSet.add(delta), true);
        }
        return new CallStatus(callee.hasNoReturn(), true);
    }

    private void defineLegacyExternalSignature(
            PcodeOp pcode, AbsEnv branchEnv, Function callee, ExternalFunctionBase externalFunction) {
        externalFunction.defineDefaultSignature(callee);
        if (externalFunction instanceof VarArgsFunctionBase varArgsModel) {
            varArgsModel.processVarArgsSignature(pcode, branchEnv, callee);
        }
    }

    private AbsEnv prepareCalleeInputEnv(AbsEnv sourceEnv) {
        AbsEnv calleeInEnv = new AbsEnv(sourceEnv);
        JImmutableMap<ALoc, KSet> currentMap = calleeInEnv.getEnvMap();
        for (JImmutableMap.Entry<ALoc, KSet> entry : currentMap) {
            KSet adjusted = transfer.adjustLocalAbsVal(entry.getValue());
            if (adjusted != null) {
                calleeInEnv.set(entry.getKey(), adjusted, true);
            }
        }
        return calleeInEnv;
    }

    private void adoptCalleeReturnIntoCaller(
            AbsEnv branchEnv, Function callee, Context calleeCtx, AbsEnv exitEnv) {
        boolean isRecursive = context.isRecursiveCallee(callee) || context.equals(calleeCtx);
        if (isRecursive) {
            branchEnv.adoptCallerLocals(exitEnv, Collections.emptySet(), true);
            return;
        }

        Set<Local> callerLocals = new LinkedHashSet<>(context.getActiveCallStackLocals());
        if (context.getFunction() != null) {
            callerLocals.add(Local.getLocal(context.getFunction()));
        }
        branchEnv.adoptCallerLocals(exitEnv, callerLocals, false);

        boolean preserveCalleeSaved = GlobalState.config != null && GlobalState.config.getPreserveCalleeSavedReg();
        Architecture arch = runCtx.architecture();
        for (JImmutableMap.Entry<ALoc, KSet> entry : exitEnv.getEnvMap()) {
            ALoc key = entry.getKey();
            if (key.getRegion().isLocal()) {
                continue;
            }
            if (preserveCalleeSaved && arch.isCalleeSavedRegister(key)) {
                continue;
            }
            branchEnv.set(key, entry.getValue(), true);
        }
    }

    private void scheduleCallSwitch(Context calleeCtx) {
        this.switchContext = true;
        if (context.equals(calleeCtx)) {
            Context.pushActive(context);
        } else {
            Context.pushPending(context);
            Context.pushActive(calleeCtx);
        }
    }

    private void wakeUpCallers(Function function) {
        Set<Context> callers = ContextTransitionTable.getInstance().getCallers(context);
        if (callers.isEmpty()) {
            return;
        }
        var calleeCtxId = ResolvedCallSiteIndex.toContextId(context);
        for (Context callerCtx : callers) {
            Set<Address> callSites = new LinkedHashSet<>();
            var callerCtxId = ResolvedCallSiteIndex.toContextId(callerCtx);
            if (callerCtxId != null) {
                for (CallSiteKey key : resolvedCallSiteIndex.keysForContext(callerCtxId)) {
                    for (ResolvedCallTarget target : resolvedCallSiteIndex.targets(callerCtxId, key.callOpId())) {
                        boolean matchesCtx = calleeCtxId != null && calleeCtxId.equals(target.calleeContextId());
                        boolean matchesFn = function != null && function.equals(target.callee())
                                && target.calleeContextId() != null;
                        if (matchesCtx || (context.isCallStringTruncated() && matchesFn)) {
                            Address resolved = resolveOpAddress(key.callOpId());
                            if (resolved != null) {
                                callSites.add(resolved);
                            }
                        }
                    }
                }
            }
            if (callSites.isEmpty()) {
                long[] cs = context.getCallString();
                if (cs != null && cs.length > 0 && cs[cs.length - 1] != 0L) {
                    Address fallbackSite = toDefaultAddress(cs[cs.length - 1]);
                    if (fallbackSite != null) {
                        callSites.add(fallbackSite);
                    }
                }
            }
            for (Address callSite : callSites) {
                callerCtx.insertToWorklist(callSite);
            }
            if (!callSites.isEmpty() && !callerCtx.equals(context) && !Context.isWait(callerCtx)) {
                Context.pushActive(callerCtx);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Sequential CFG propagation, FlagGuard pruning, and Z3 constraint solving
    // -------------------------------------------------------------------------

    private void processNext(Address address, AbsEnv inOutEnv) {
        Function function = context.getFunction();
        if (function == null) {
            return;
        }
        for (Address succ : CFG.getCFG(function).getSuccs(address)) {
            if (succ == null) {
                continue;
            }
            mergeAndSchedule(succ, inOutEnv);
        }
    }

    private void mergeAndSchedule(Address successor, AbsEnv env) {
        if (successor == null || env == null) {
            return;
        }
        AbsEnv oldEnv = context.getValueBeforeOrNull(successor);
        AbsEnv.JoinResult joinResult = AbsEnv.joinWithChange(oldEnv, env);
        if (!joinResult.changed()) {
            return;
        }
        context.setValueBefore(successor, joinResult.merged());
        context.insertToWorklist(successor);
    }

    /**
     * Collects the single-entry backward straight-line basic block ending at {@code address}
     * for {@link ConstraintSolver#initialize(AddressRange, Context)} (Appendix A repairs).
     */
    public static AddressRange getConstraintBasicBlock(Address address) {
        if (address == null || GlobalState.flatAPI == null) {
            return null;
        }
        Program program = GlobalState.currentProgram;
        if (program == null) {
            return null;
        }
        Function function = GlobalState.flatAPI.getFunctionContaining(address);
        if (function == null) {
            return null;
        }

        InterSolver.EngineRunState state = InterSolver.EngineRunState.current();
        FrozenPcodeView view = state != null ? state.pcodeView : null;
        CFG cfg = CFG.getCFG(function);

        Address start = address;
        Address cur = address;
        Set<Address> visited = new HashSet<>();
        visited.add(address);

        boolean stop = false;
        while (!stop) {
            List<Address> preds = cfg.getPreds(cur);
            if (preds.size() != 1) {
                break;
            }
            Address pred = preds.get(0);
            if (pred == null || !visited.add(pred)) {
                break;
            }
            Instruction predInst = program.getListing().getInstructionAt(pred);
            if (predInst == null) {
                break;
            }
            FrozenInstructionOps predOps = view != null ? view.get(pred) : null;
            PcodeOp[] ops = predOps != null ? predOps.ops() : predInst.getPcode(true);
            for (PcodeOp pcode : ops) {
                int opcode = pcode.getOpcode();
                if (opcode == PcodeOp.CALL
                        || opcode == PcodeOp.CALLIND
                        || opcode == PcodeOp.CBRANCH
                        || opcode == PcodeOp.CALLOTHER
                        || (opcode >= PcodeOp.FLOAT_EQUAL && opcode <= PcodeOp.FLOAT_TRUNC)) {
                    stop = true;
                    break;
                }
            }
            if (stop) {
                break;
            }
            start = pred;
            cur = pred;
        }
        return new AddressRangeImpl(start, address);
    }

    private AbsEnv[] processConstraints(
            Address address,
            PcodeOp cbranchOp,
            AbsEnv preBranchEnv,
            AbsEnv tmpEnv,
            AbsEnv takenEnv,
            AbsEnv fallEnv) {
        AbsEnv[] out = new AbsEnv[] {takenEnv, fallEnv};
        if (takenEnv == null && fallEnv == null) {
            return out;
        }
        Function currentFn = context.getFunction();
        if (!runCtx.z3Enabled()
                || currentFn == null
                || !CFG.getCFG(currentFn).isInLoop(address)) {
            return out;
        }
        Varnode dst = cbranchOp.getInput(0);
        if (dst == null || dst.isConstant()) {
            return out;
        }

        // Look up condition Varnode via tmpEnv -> preBranchEnv when non-constant.
        Varnode condVn = cbranchOp.getInput(1);
        KSet condKSet = lookupConditionKSet(condVn, preBranchEnv, tmpEnv, cbranchOp);
        if (condKSet != null && condKSet.isFalse()) {
            return new AbsEnv[] {null, fallEnv};
        }
        if (condKSet != null && condKSet.isTrue()) {
            return new AbsEnv[] {takenEnv, null};
        }

        AddressRange range = getConstraintBasicBlock(address);
        if (range == null) {
            return out;
        }

        try (ConstraintSolver solver = new ConstraintSolver(runCtx.runSession(), pcodeView)) {
            solver.initialize(range, context);
            if (takenEnv != null) {
                SolverResult takenRes = solver.solveWithResult(address, true, takenEnv);
                out[0] = applySolverResult(takenEnv, takenRes);
            }
            if (fallEnv != null) {
                SolverResult fallRes = solver.solveWithResult(address, false, fallEnv);
                out[1] = applySolverResult(fallEnv, fallRes);
            }
        } catch (RuntimeException ex) {
            Logging.debug("ConstraintSolver failed softly at " + formatAddr(address) + ": " + ex.getMessage());
        }
        return out;
    }

    private AbsEnv applySolverResult(AbsEnv candidateEnv, SolverResult result) {
        if (candidateEnv == null || result == null) {
            return candidateEnv;
        }
        SolverOutcome outcome = result.getOutcome();
        if (outcome == SolverOutcome.UNSAT) {
            return null;
        }
        if (outcome == SolverOutcome.SAT_PRUNED && !result.getBounds().isEmpty()) {
            return filterAbsEnv(candidateEnv, result.getBounds());
        }
        return candidateEnv;
    }

    /**
     * Checks whether {@code absVal} lies outside the signed Z3 {@code bound} for {@code bits}.
     * Non-{@link Global} values are never filtered by scalar numeric bounds.
     */
    static boolean isAbsValExceedBound(AbsVal absVal, Interval bound, int bits) {
        if (absVal == null || bound == null || !absVal.getRegion().isGlobal()) {
            return false;
        }
        BigInteger val = absVal.toBigInteger(bits, true);
        BigInteger lower = bound.isBig() ? bound.getLowerBig() : BigInteger.valueOf(bound.getLower());
        BigInteger upper = bound.isBig() ? bound.getUpperBig() : BigInteger.valueOf(bound.getUpper());
        return val.compareTo(lower) < 0 || val.compareTo(upper) > 0;
    }

    /**
     * Filters {@link Global} values inside {@code absEnv} against Z3 {@code boundMap}.
     * Returns {@code null} (unreachable) if any constrained normal {@link KSet} becomes empty
     * instead of deleting the key and widening it to {@code TOP} (Appendix A).
     */
    static AbsEnv filterAbsEnv(AbsEnv absEnv, Map<ALoc, Interval> boundMap) {
        if (absEnv == null || boundMap == null || boundMap.isEmpty()) {
            return absEnv;
        }
        AbsEnv filtered = new AbsEnv(absEnv);
        for (Map.Entry<ALoc, Interval> entry : boundMap.entrySet()) {
            ALoc aLoc = entry.getKey();
            Interval bound = entry.getValue();
            if (aLoc == null || bound == null) {
                continue;
            }
            KSet curKSet = filtered.get(aLoc);
            if (curKSet == null || !curKSet.isNormal()) {
                continue;
            }
            int bits = curKSet.getBits();
            KSet nextKSet = new KSet(bits, curKSet.getTaints())
                    .withProvenance(curKSet.getProvenance())
                    .withMayUninit(curKSet.mayBeUninitialized());
            for (AbsVal absVal : curKSet) {
                if (!isAbsValExceedBound(absVal, bound, bits)) {
                    nextKSet = nextKSet.insert(absVal);
                }
            }
            if (nextKSet.isBot()) {
                return null;
            }
            filtered.set(aLoc, nextKSet, true);
        }
        return filtered;
    }

    private KSet lookupConditionKSet(Varnode condVn, AbsEnv env, AbsEnv tmpEnv, PcodeOp pcode) {
        if (condVn == null) {
            return null;
        }
        if (condVn.isConstant()) {
            return new KSet(Math.max(1, condVn.getSize() * 8))
                    .insert(new AbsVal(Global.getInstance(), condVn.getOffset()));
        }
        ALoc condALoc = ALoc.getALoc(condVn);
        if (condALoc != null && condVn.isUnique()) {
            KSet inTmp = tmpEnv != null ? tmpEnv.get(condALoc) : null;
            if (inTmp != null && !inTmp.isUninitialized() && !inTmp.isBot()) {
                return inTmp;
            }
        }
        return transfer.getKSet(condVn, env, tmpEnv != null ? tmpEnv : new AbsEnv(), pcode);
    }

    private static GuardEntry resolveEffectiveGuard(
            Varnode condVn, AbsEnv inOutEnv, GuardEntry intraGuard) {
        if (intraGuard != null) {
            return intraGuard;
        }
        if (condVn != null && !condVn.isConstant() && inOutEnv != null) {
            ALoc condLoc = ALoc.getALoc(condVn);
            if (condLoc != null) {
                return inOutEnv.getFlagGuardMap().getGuard(condLoc);
            }
        }
        return null;
    }

    /**
     * Prunes {@code baseEnv} along a conditional branch using a resolved {@link GuardEntry}
     * (supporting both {@code Unique} intra-instruction guards and persisted register guards).
     */
    static AbsEnv pruneWithGuardEntry(AbsEnv baseEnv, GuardEntry guard, boolean branchTaken) {
        if (baseEnv == null || guard == null) {
            return baseEnv;
        }
        boolean expectZero = (branchTaken == guard.zeroWhenTrue());
        AbsEnv pruned = new AbsEnv(baseEnv);
        AbsVal zeroVal = new AbsVal(Global.getInstance(), 0L);
        for (ALoc target : guard.testedALocs()) {
            KSet cur = pruned.get(target);
            if (cur == null || cur.isUninitialized()) {
                continue;
            }
            if (expectZero) {
                if (cur.isNormal() && !cur.getInnerSet().contains(zeroVal)) {
                    return null;
                }
                int bits = cur.isTop() ? target.getLen() * 8 : cur.getBits();
                KSet narrowedZero = new KSet(bits)
                        .insert(zeroVal)
                        .withProvenance(cur.getProvenance())
                        .withMayUninit(cur.mayBeUninitialized());
                pruned.set(target, narrowedZero, true);
            } else if (cur.isNormal() && cur.getInnerSet().contains(zeroVal)) {
                KSet removed = cur.remove(zeroVal);
                if (removed.isBot()) {
                    return null;
                }
                pruned.set(target, removed, true);
            }
        }
        return pruned;
    }

    // -------------------------------------------------------------------------
    // Utility helpers
    // -------------------------------------------------------------------------

    private void recordUnresolved(
            NativeOpId opId,
            UnresolvedControlFlowLedger.Kind kind,
            String detail,
            DiagnosticCode code) {
        ScopeId scope = buildScopeId();
        boolean added = unresolvedLedger.record(scope, opId, kind, detail, code);
        if (added && runCtx.runSession() != null) {
            runCtx.runSession().getDiagnosticCollector().emit(
                    code,
                    DiagnosticSeverity.WARNING,
                    detail,
                    scope,
                    opId,
                    null);
        }
    }

    private void emitModelDiagnostics(ModelTransferResult result, NativeOpId opId) {
        RunSession session = runCtx.runSession();
        if (session == null || result == null || result.diagnostics().isEmpty()) {
            return;
        }
        ScopeId scope = buildScopeId();
        for (ModelTransferResult.DiagnosticRecord rec : result.diagnostics()) {
            session.getDiagnosticCollector().emit(
                    rec.code(),
                    rec.severity(),
                    rec.message(),
                    scope,
                    rec.locationId() != null ? rec.locationId() : opId);
        }
    }

    private List<Address> collectFallThroughTargets(
            Function currentFn, Address site, Address takenTarget) {
        List<Address> result = new ArrayList<>();
        if (currentFn != null && site != null) {
            for (Address succ : CFG.getCFG(currentFn).getSuccs(site)) {
                if (succ != null && !succ.equals(takenTarget) && !result.contains(succ)) {
                    result.add(succ);
                }
            }
        }
        if (result.isEmpty() && site != null) {
            Address fallThrough = null;
            Instruction inst = getInstructionAt(site);
            if (inst != null) {
                try {
                    fallThrough = inst.getFallThrough();
                } catch (UnsupportedOperationException ignored) {
                    fallThrough = null;
                }
            }
            if (fallThrough == null) {
                FlatProgramAPI api = resolveFlatApi();
                if (api != null) {
                    Instruction after = api.getInstructionAfter(site);
                    if (after != null) {
                        fallThrough = after.getAddress();
                    }
                }
            }
            if (fallThrough != null) {
                result.add(fallThrough);
            }
        }
        return result;
    }

    private Address resolveOpAddress(NativeOpId opId) {
        if (opId == null || opId.instrOffsetHex() == null) {
            return null;
        }
        String hex = opId.instrOffsetHex();
        if (hex.startsWith("0x") || hex.startsWith("0X")) {
            hex = hex.substring(2);
        }
        try {
            return toDefaultAddress(Long.parseUnsignedLong(hex, 16));
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private Address resolveInstructionAddress(PcodeOp pcode) {
        Address opAddr = Utils.getAddress(pcode);
        return opAddr != null ? opAddr : currentAddress;
    }

    private NativeOpId resolveOpId(PcodeOp pcode) {
        NativeOpId resolved = ResolvedCallSiteIndex.resolveOpId(pcodeView, pcode);
        if (resolved != null) {
            return resolved;
        }
        if (currentAddress != null) {
            return FrozenPcodeView.nativeOpId(currentAddress, 0);
        }
        return null;
    }

    private ScopeId buildScopeId() {
        var ctxId = ResolvedCallSiteIndex.toContextId(context);
        if (ctxId != null) {
            return ScopeId.context(ctxId);
        }
        var fnId = ResolvedCallSiteIndex.toFunctionId(context.getFunction());
        return fnId != null ? ScopeId.function(fnId) : ScopeId.run();
    }

    private static Program resolveProgram(Context ctx) {
        if (GlobalState.currentProgram != null) {
            return GlobalState.currentProgram;
        }
        if (ctx != null && ctx.getFunction() != null) {
            return ctx.getFunction().getProgram();
        }
        return null;
    }

    private FlatProgramAPI resolveFlatApi() {
        if (runState == null && GlobalState.flatAPI != null) {
            return GlobalState.flatAPI;
        }
        return runCtx.flatApi() != null ? runCtx.flatApi() : GlobalState.flatAPI;
    }

    private MemoryBlock getMemoryBlock(Address address) {
        if (address == null) {
            return null;
        }
        FlatProgramAPI api = resolveFlatApi();
        if (api != null) {
            return api.getMemoryBlock(address);
        }
        Program prog = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        return prog != null ? prog.getMemory().getBlock(address) : null;
    }

    private Instruction getInstructionAt(Address address) {
        if (address == null) {
            return null;
        }
        FlatProgramAPI api = resolveFlatApi();
        if (api != null) {
            return api.getInstructionAt(address);
        }
        Program prog = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        return prog != null ? prog.getListing().getInstructionAt(address) : null;
    }

    private Function getFunctionAt(Address address) {
        if (address == null) {
            return null;
        }
        FlatProgramAPI api = resolveFlatApi();
        if (api != null) {
            return api.getFunctionAt(address);
        }
        Program prog = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        return prog != null ? prog.getListing().getFunctionAt(address) : null;
    }

    private Address toDefaultAddress(long offset) {
        FlatProgramAPI api = resolveFlatApi();
        if (api != null) {
            Address addr = api.toAddr(offset);
            if (addr != null) {
                return addr;
            }
        }
        Program prog = runCtx.program() != null ? runCtx.program() : GlobalState.currentProgram;
        if (prog == null) {
            return null;
        }
        try {
            return prog.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
        } catch (AddressOutOfBoundsException ex) {
            return null;
        }
    }

    private boolean isExternalOrOutOfBodyTarget(Function currentFn, Address targetAddr) {
        if (targetAddr == null || isWithinBody(currentFn, targetAddr)) {
            return false;
        }
        return getFunctionAt(targetAddr) != null
                || FunctionModelManager.isFunctionAddressMapped(targetAddr)
                || transfer.resolveExternalIatTarget(targetAddr.getOffset()) != null;
    }

    private static boolean isWithinBody(Function fn, Address addr) {
        return fn == null || fn.getBody() == null || fn.getBody().contains(addr);
    }

    private static void copyAbsEnv(AbsEnv dst, AbsEnv src) {
        if (dst == null || src == null) {
            return;
        }
        List<ALoc> toRemove = new ArrayList<>();
        for (JImmutableMap.Entry<ALoc, KSet> entry : dst.getEnvMap()) {
            if (src.getEnvMap().find(entry.getKey()).isEmpty()) {
                toRemove.add(entry.getKey());
            }
        }
        for (ALoc key : toRemove) {
            dst.remove(key);
        }
        for (JImmutableMap.Entry<ALoc, KSet> entry : src.getEnvMap()) {
            dst.set(entry.getKey(), entry.getValue(), true);
        }
        dst.setClobberState(src.getClobberState());
        dst.setHeapStateMap(src.getHeapStateMap());
        dst.setFlagGuardMap(src.getFlagGuardMap());
    }

    private static String formatAddr(Address addr) {
        return addr != null ? "0x" + Long.toHexString(addr.getOffset()) : "<null>";
    }
}
