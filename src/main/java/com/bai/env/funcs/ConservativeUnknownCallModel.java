package com.bai.env.funcs;

import com.bai.contract.Identities;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult.DiagnosticRecord;
import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.region.Reg;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallingConventionResolution;
import com.bai.util.GlobalState;
import com.bai.util.RunSession;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.javimmutable.collections.JImmutableMap.Entry;

/**
 * Conservative transfer model for unmodeled, indirect/unresolved, or unqualified external calls
 * (§6.3): clobbers caller-saved registers per {@link GhidraAbiAdapter#getKilledByCallList},
 * widens the return register to {@code TOP}, clobbers all writable memory via
 * {@link AbsEnv#clobberWritable(KSet, Context)}, emits {@link DiagnosticCode#UNMODELED_EXTERNAL_CALL},
 * and degrades the {@code MODELS} obligation when {@link RunSession} is active.
 */
public final class ConservativeUnknownCallModel extends ExternalFunctionBase {

    /**
     * Shared stateless singleton instance.
     */
    public static final ConservativeUnknownCallModel INSTANCE = new ConservativeUnknownCallModel();

    public ConservativeUnknownCallModel() {
        super(Set.of());
        setMetadata(ModelMetadata.builder("<unknown_external>")
                .qualifiedProfiles(Set.of())
                .memoryEffectClass(MemoryEffectClass.CONSERVATIVE_UNKNOWN)
                .summary("Conservative fallback model for unmodeled/unqualified external calls")
                .build());
    }

    @Override
    public ModelTransferResult evaluate(
            PcodeOp pcode,
            AbsEnv preEnv,
            AbsEnv tmpEnv,
            Context context,
            Function calleeFunc,
            ReadOnlyRunContext runCtx) {
        AbsEnv outEnv = new AbsEnv(preEnv);
        ModelTransferResult.Builder builder = ModelTransferResult.builder(outEnv);

        GhidraAbiAdapter abi = resolveAbiAdapter(runCtx, calleeFunc);
        ALoc spALoc = resolveSpALoc(abi);
        CallingConventionResolution ccResolution = abi != null ? abi.resolveCallingConvention(calleeFunc) : null;
        PrototypeModel protoModel = ccResolution != null ? ccResolution.prototypeModel() : null;

        // 1. Clobber caller-saved registers from GhidraAbiAdapter.getKilledByCallList and any
        // non-unaffected live registers in outEnv (preserving ABI callee-saved registers, SP, PC).
        if (abi != null) {
            Varnode[] killed = abi.getKilledByCallList(protoModel);
            for (Varnode vn : killed) {
                if (vn == null || !vn.isRegister()) {
                    continue;
                }
                Register reg = abi.getProgram().getRegister(vn.getAddress(), vn.getSize());
                ALoc regALoc = reg != null
                        ? ALoc.getALoc(Reg.getInstance(), reg.getOffset(), reg.getBitLength() / 8)
                        : ALoc.getALoc(vn);
                if (regALoc != null && !regALoc.equals(spALoc)) {
                    writeALoc(outEnv, regALoc, KSet.getTop(), true, builder);
                }
            }
            Set<Register> preservedBases = new HashSet<>();
            for (Register r : abi.getUnaffectedRegisters(protoModel)) {
                if (r != null) {
                    preservedBases.add(r.getBaseRegister());
                }
            }
            Register spReg = abi.getCompilerSpec().getStackPointer();
            if (spReg != null) {
                preservedBases.add(spReg.getBaseRegister());
            }
            Register pcReg = abi.getProgram().getLanguage().getProgramCounter();
            if (pcReg != null) {
                preservedBases.add(pcReg.getBaseRegister());
            }
            List<ALoc> callerSavedLiveRegs = new ArrayList<>();
            for (Entry<ALoc, KSet> entry : outEnv.getEnvMap()) {
                ALoc key = entry.getKey();
                if (!key.getRegion().isReg() || key.equals(spALoc)) {
                    continue;
                }
                Register liveReg = abi.getProgram().getRegister(
                        abi.getProgram().getAddressFactory().getRegisterSpace().getAddress(key.getBegin()),
                        key.getLen());
                if (liveReg == null || !preservedBases.contains(liveReg.getBaseRegister())) {
                    callerSavedLiveRegs.add(key);
                }
            }
            for (ALoc callerSaved : callerSavedLiveRegs) {
                writeALoc(outEnv, callerSaved, KSet.getTop(), true, builder);
            }
        }

        // 2. Set return register to TOP
        ALoc retALoc = getReturnALoc(calleeFunc, false, runCtx);
        if (retALoc != null) {
            writeALoc(outEnv, retALoc, KSet.getTop(), true, builder);
        }

        // 3. Clobber all writable memory (Global writable blocks, existing Heap, active Locals)
        outEnv.clobberWritable(KSet.getTop(), context);
        builder.clobberedWritable(true);

        Identities.LocationId locationId = resolveLocationId(pcode);
        Identities.ScopeId scopeId = resolveScopeId(context);
        RunSession session = runCtx != null ? runCtx.runSession() : GlobalState.runSession;
        String calleeName = resolveCalleeLabel(calleeFunc);

        // 4. Widen SP on PE32 unqualified calling conventions and emit UNQUALIFIED_CALLING_CONVENTION
        if (ccResolution != null && !ccResolution.isQualified()) {
            ProvenanceSet unqualProv = ProvenanceSet.incomplete(DiagnosticCode.UNQUALIFIED_CALLING_CONVENTION);
            if (spALoc != null) {
                writeALoc(outEnv, spALoc, KSet.getTop(unqualProv), true, builder);
            }
            String ccMsg = "Unqualified calling convention for external call " + calleeName;
            builder.addDiagnostic(new DiagnosticRecord(
                    DiagnosticCode.UNQUALIFIED_CALLING_CONVENTION,
                    DiagnosticSeverity.WARNING,
                    ccMsg,
                    locationId));
            if (session != null) {
                session.getDiagnosticCollector().emit(
                        DiagnosticCode.UNQUALIFIED_CALLING_CONVENTION,
                        DiagnosticSeverity.WARNING,
                        ccMsg,
                        scopeId,
                        locationId);
            }
        }

        // 5. Emit UNMODELED_EXTERNAL_CALL diagnostic & degrade MODELS obligation
        String unmodeledMsg = "Unmodeled external call: " + calleeName;
        builder.addDiagnostic(new DiagnosticRecord(
                DiagnosticCode.UNMODELED_EXTERNAL_CALL,
                DiagnosticSeverity.WARNING,
                unmodeledMsg,
                locationId));
        if (session != null) {
            session.getDiagnosticCollector().emit(
                    DiagnosticCode.UNMODELED_EXTERNAL_CALL,
                    DiagnosticSeverity.WARNING,
                    unmodeledMsg,
                    scopeId,
                    locationId);
        }

        return builder.build();
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function calleeFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, calleeFunc);
    }

    private static ALoc resolveSpALoc(GhidraAbiAdapter abi) {
        if (GlobalState.arch != null) {
            return ALoc.getSPALoc();
        }
        if (abi != null && abi.getCompilerSpec() != null && abi.getCompilerSpec().getStackSpace() != null) {
            Register sp = abi.getCompilerSpec().getStackPointer();
            if (sp != null) {
                return ALoc.getALoc(Reg.getInstance(), sp.getOffset(), sp.getBitLength() / 8);
            }
        }
        return null;
    }

    private static String resolveCalleeLabel(Function calleeFunc) {
        if (calleeFunc == null) {
            return "<indirect/unknown>";
        }
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(calleeFunc);
        return unwrapped != null ? unwrapped.getName() : calleeFunc.getName();
    }
}
