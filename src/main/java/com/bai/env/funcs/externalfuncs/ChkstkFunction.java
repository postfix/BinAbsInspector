package com.bai.env.funcs.externalfuncs;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.funcs.FunctionModelManager;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Reg;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GlobalState;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * Models compiler stack-probe helpers ({@code __chkstk}, {@code ___chkstk_ms}, {@code _chkstk},
 * {@code _alloca_probe}). Preserves all caller-saved registers and stack/local state cleanly without
 * clobbering writable memory.
 */
public class ChkstkFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of(
            "__chkstk",
            "___chkstk_ms",
            "_chkstk",
            "_alloca_probe"
    );

    public ChkstkFunction() {
        super(staticSymbols);
        setReturnVoid();
        setMetadata(ModelMetadata.builder("__chkstk")
                .aliases(staticSymbols)
                .qualifiedProfiles(ModelMetadata.PE_PROFILES)
                .memoryEffectClass(MemoryEffectClass.STACK_PROBE)
                .preservesCallerSaved(true)
                .summary("Stack guard-page probe preserving caller-saved registers and locals")
                .build());
    }

    @Override
    public void defineDefaultSignature(Function callFunction) {
        // Intentional no-op: stack probes use non-standard RAX/EAX register ABI.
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

        int ptrBytes = getPointerSize(runCtx);
        String name = calleeFunc != null
                ? FunctionModelManager.normalizeSymbolName(calleeFunc.getName())
                : "__chkstk";

        // On 32-bit Windows MSVC/CRT, _chkstk/__chkstk/_alloca_probe adjust ESP by -EAX.
        // MinGW ___chkstk_ms and x86-64 __chkstk probe stack pages without altering SP.
        boolean adjustsEsp32 = ptrBytes == 4
                && ("__chkstk".equals(name) || "_chkstk".equals(name) || "_alloca_probe".equals(name));
        if (adjustsEsp32) {
            ALoc spALoc = resolveSpALoc(runCtx, calleeFunc, ptrBytes);
            ALoc eaxALoc = resolveEaxALoc(runCtx, calleeFunc);
            if (spALoc != null && eaxALoc != null) {
                builder.addReadALoc(spALoc);
                builder.addReadALoc(eaxALoc);
                KSet spKSet = preEnv.get(spALoc);
                KSet eaxKSet = preEnv.get(eaxALoc);
                KSet updatedSp = subtractConcreteOffset(spKSet, eaxKSet, ptrBytes * 8);
                writeALoc(outEnv, spALoc, updatedSp, true, builder);
            }
        }
        return builder.build();
    }

    private static ALoc resolveSpALoc(ReadOnlyRunContext runCtx, Function calleeFunc, int ptrBytes) {
        Program program = runCtx != null && runCtx.program() != null
                ? runCtx.program()
                : (calleeFunc != null ? calleeFunc.getProgram() : GlobalState.currentProgram);
        if (program != null && program.getCompilerSpec() != null
                && program.getCompilerSpec().getStackPointer() != null) {
            Register spReg = program.getCompilerSpec().getStackPointer();
            return ALoc.getALoc(Reg.getInstance(), spReg.getOffset(), Math.min(ptrBytes, spReg.getNumBytes()));
        }
        return ALoc.getSPALoc();
    }

    private static ALoc resolveEaxALoc(ReadOnlyRunContext runCtx, Function calleeFunc) {
        Program program = runCtx != null && runCtx.program() != null
                ? runCtx.program()
                : (calleeFunc != null ? calleeFunc.getProgram() : GlobalState.currentProgram);
        if (program == null) {
            return null;
        }
        Register eax = program.getRegister("EAX");
        return eax != null ? ALoc.getALoc(Reg.getInstance(), eax.getOffset(), 4) : null;
    }

    private static KSet subtractConcreteOffset(KSet spKSet, KSet sizeKSet, int spBits) {
        if (spKSet == null || !spKSet.isNormal() || sizeKSet == null || !sizeKSet.isNormal()) {
            return KSet.getTop();
        }
        KSet res = new KSet(spBits);
        for (AbsVal spVal : spKSet) {
            if (spVal.isBigVal()) {
                return KSet.getTop();
            }
            for (AbsVal szVal : sizeKSet) {
                if (!szVal.getRegion().isGlobal() || szVal.isBigVal()) {
                    return KSet.getTop();
                }
                long nextOffset = spVal.getValue() - szVal.getValue();
                res = res.insert(AbsVal.of(spVal.getRegion(), nextOffset));
            }
        }
        return res.isBot() ? KSet.getTop() : res;
    }
}
