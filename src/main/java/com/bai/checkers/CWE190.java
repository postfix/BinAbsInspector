package com.bai.checkers;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.env.Context;
import com.bai.solver.CFG;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.FrozenPcodeView;
import com.bai.solver.FrozenPcodeView.FrozenInstructionOps;
import com.bai.solver.ResolvedCallSiteIndex.CallSiteKey;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.CWEReport;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * CWE-190: Integer Overflow or Wraparound (allocation-size pattern checker).
 */
public class CWE190 extends CheckerBase {

    public static final String CHECKER_ID = "cwe190_alloc_pattern";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            "0.1",
            "Integer Overflow or Wraparound pattern on allocation size arithmetic at malloc/calloc/realloc sites.",
            CheckerDescriptor.ALL_PROFILES,
            Set.<CapabilityId>of(),
            EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.CONVERGENCE),
            false,
            null);

    private static final Set<String> interestingSymbols = Set.of("malloc", "xmalloc", "calloc", "realloc");

    public CWE190() {
        super("CWE190", "0.1");
        description = "Integer Overflow or Wraparound: The software performs a calculation that "
                + "can produce an integer overflow or wraparound, when the logic assumes that the resulting value "
                + "will always be larger than the original value. This can introduce other weaknesses "
                + "when the calculation is used for resource management or execution control.";
    }

    @Override
    public CheckerDescriptor descriptor() {
        return DESCRIPTOR;
    }

    @Override
    public CheckerExecutionResult evaluate(CheckerContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        FrozenNativeFacts facts = ctx.nativeFacts();
        if (facts == null) {
            return ctx.toResult(DESCRIPTOR);
        }
        FrozenPcodeView pcodeView = facts.pcodeView();
        for (Map.Entry<CallSiteKey, Set<ResolvedCallTarget>> entry :
                facts.resolvedCallSiteIndex().entries().entrySet()) {
            CallSiteKey key = entry.getKey();
            ContextId callerCtxId = key.callerContextId();
            NativeOpId callOpId = key.callOpId();
            ctx.recordAccessedScope(ScopeId.context(callerCtxId));
            String allocName = null;
            for (ResolvedCallTarget target : entry.getValue()) {
                String normSym = resolveTargetSymbol(target);
                if (normSym != null && interestingSymbols.contains(normSym)) {
                    allocName = normSym;
                    break;
                }
            }
            if (allocName == null) {
                continue;
            }
            Context callerCtx = facts.context(callerCtxId);
            Function callerFn = callerCtx != null ? callerCtx.getFunction() : null;
            Address callAddr = resolveOpAddress(facts, callOpId);
            if (callerFn == null || callAddr == null || pcodeView == null) {
                continue;
            }
            CFG cfg = facts.cfg(callerFn);
            if (hasPrecedingMulOrShift(cfg, pcodeView, callAddr, callOpId.opOrdinal())) {
                ctx.emitObservation(ctx.buildObservation(
                        EvidenceKind.OBSERVATION,
                        "CWE-190",
                        null,
                        callOpId,
                        callerCtxId,
                        allocName + ":ALLOC_MUL_SHIFT",
                        "(Integer Overflow or Wraparound) Potential overflow due to multiplication/shift "
                                + "before call to " + allocName,
                        List.of()));
            }
        }
        return ctx.toResult(DESCRIPTOR);
    }

    private static boolean hasPrecedingMulOrShift(
            CFG cfg, FrozenPcodeView pcodeView, Address callAddr, int callOpOrdinal) {
        List<Address> scanAddrs = new ArrayList<>();
        if (cfg != null) {
            Address cur = callAddr;
            Set<Address> visited = new java.util.HashSet<>();
            while (cur != null && visited.add(cur)) {
                scanAddrs.add(0, cur);
                List<Address> preds = new ArrayList<>();
                for (Address pred : cfg.getPreds(cur)) {
                    preds.add(pred);
                }
                if (preds.size() != 1) {
                    break;
                }
                Address pred = preds.get(0);
                int predSuccCount = 0;
                for (Address ignored : cfg.getSuccs(pred)) {
                    predSuccCount++;
                }
                if (predSuccCount != 1) {
                    break;
                }
                cur = pred;
            }
        } else {
            scanAddrs.add(callAddr);
        }

        for (Address addr : scanAddrs) {
            FrozenInstructionOps ops = pcodeView.get(addr);
            if (ops == null) {
                continue;
            }
            int limit = addr.equals(callAddr) ? Math.min(callOpOrdinal, ops.opCount()) : ops.opCount();
            for (int i = 0; i < limit; i++) {
                int opcode = ops.op(i).getOpcode();
                if (opcode == PcodeOp.INT_LEFT || opcode == PcodeOp.INT_MULT) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean checkCodeBlock(CodeBlock codeBlock, Reference ref) {
        boolean foundWrapAround = false;
        for (Address address : codeBlock.getAddresses(true)) {
            Instruction instruction = GlobalState.flatAPI.getInstructionAt(address);
            if (instruction == null) {
                continue;
            }
            for (PcodeOp pCode : instruction.getPcode(true)) {
                if (pCode.getOpcode() == PcodeOp.INT_LEFT || pCode.getOpcode() == PcodeOp.INT_MULT) {
                    foundWrapAround = true;
                }
                if (pCode.getOpcode() == PcodeOp.CALL && foundWrapAround && pCode.getInput(0).getAddress()
                        .equals(ref.getToAddress())) {
                    CWEReport report = getNewReport(
                            "(Integer Overflow or Wraparound) Potential overflow "
                                    + "due to multiplication before call to malloc").setAddress(
                            Utils.getAddress(pCode));
                    Logging.report(report);
                    return true;
                }
            }
        }
        return false;
    }

    @Override
    public boolean check() {
        boolean hasWarning = false;
        try {
            BasicBlockModel basicBlockModel = new BasicBlockModel(GlobalState.currentProgram);
            for (Reference reference : Utils.getReferences(new ArrayList<>(interestingSymbols))) {
                Logging.debug(reference.getFromAddress() + "->" + reference.getToAddress());
                for (CodeBlock codeBlock : basicBlockModel.getCodeBlocksContaining(reference.getFromAddress(),
                        TaskMonitor.DUMMY)) {
                    hasWarning |= checkCodeBlock(codeBlock, reference);
                }
            }
        } catch (Exception exception) {
            exception.printStackTrace();
        }
        return hasWarning;
    }
}
