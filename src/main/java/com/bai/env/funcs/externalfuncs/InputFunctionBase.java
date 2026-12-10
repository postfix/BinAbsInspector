package com.bai.env.funcs.externalfuncs;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import java.util.List;
import java.util.Set;
import org.javimmutable.collections.JImmutableMap.Entry;

/**
 * Abstract base class for input / taint-source C function models.
 */
public abstract class InputFunctionBase extends ExternalFunctionBase {

    protected int taintedBufParamIndex = -1;

    protected int sizeParamIndex = -1;

    protected boolean isReturnNewTaint = false;

    protected InputFunctionBase(Set<String> symbols) {
        super(symbols);
    }

    /**
     * Configures which parameter index holds the destination buffer pointer.
     */
    protected void setTaintedBufParamIndex(int idx) {
        this.taintedBufParamIndex = idx;
    }

    /**
     * Configures an optional parameter index supplying the byte-length bound for {@link com.bai.env.AccessExtent}.
     */
    protected void setSizeParamIndex(int idx) {
        this.sizeParamIndex = idx;
    }

    /**
     * Configures whether the return value carries newly allocated input provenance.
     */
    protected void setReturnNewTaint(boolean isReturnNewTaint) {
        this.isReturnNewTaint = isReturnNewTaint;
    }

    @Override
    public ModelTransferResult evaluate(
            PcodeOp pcode,
            AbsEnv preEnv,
            AbsEnv tmpEnv,
            Context context,
            Function callFunc,
            ReadOnlyRunContext runCtx) {
        AbsEnv outEnv = new AbsEnv(preEnv);
        ModelTransferResult.Builder builder = ModelTransferResult.builder(outEnv);

        ALoc retALoc = getModelReturnALoc(callFunc, false, runCtx);
        Address callAddress = pcode != null ? Utils.getAddress(pcode) : null;
        ProvenanceSet taintProv = TaintMap.getProvenance(callAddress, context, callFunc);

        if (taintedBufParamIndex == -1) {
            if (retALoc != null) {
                KSet retVal = isReturnNewTaint ? KSet.getTop(taintProv) : KSet.getTop();
                writeALoc(outEnv, retALoc, retVal, true, builder);
            }
            return builder.build();
        }

        int extentWidth = resolveAccessWidth(callFunc, outEnv, runCtx, builder);
        List<ALoc> bufParamALocs = getModelParamALocs(callFunc, taintedBufParamIndex, outEnv, runCtx);
        KSet res = KSet.getBot(getPointerSize(runCtx) * 8);

        for (ALoc bufALoc : bufParamALocs) {
            builder.addReadALoc(bufALoc);
            KSet bufPtrKSet = outEnv.get(bufALoc);
            if (!bufPtrKSet.isNormal()) {
                // Never overwrite the argument register/slot itself; conservatively clobber writable memory.
                outEnv.clobberWritable(KSet.getTop(taintProv), context);
                builder.clobberedWritable(true);
            } else {
                boolean multi = !bufPtrKSet.isSingleton();
                for (AbsVal bufPtr : bufPtrKSet) {
                    if (bufPtr.isBigVal()) {
                        continue;
                    }
                    recordPointerAccessExtent(builder, outEnv, bufPtr, extentWidth, true, multi);
                    if (bufPtr.getRegion().isGlobal() && bufPtr.getValue() == 0L) {
                        continue;
                    }
                    taintPointerTarget(outEnv, bufPtr, taintProv, multi, builder);
                }
            }
            KSet union = res.join(bufPtrKSet);
            res = (union == null) ? res : union;
        }

        if (retALoc != null) {
            Program program = runCtx != null && runCtx.program() != null
                    ? runCtx.program()
                    : (callFunc != null ? callFunc.getProgram() : GlobalState.currentProgram);
            DataType effectiveReturnType = resolveReturnTypeForProgram(program);
            if (isPointerDataType(effectiveReturnType)) {
                KSet retVal;
                if (res.isBot()) {
                    retVal = isReturnNewTaint ? KSet.getTop(taintProv) : KSet.getTop();
                } else {
                    retVal = isReturnNewTaint ? res.addProvenance(taintProv) : res;
                }
                writeALoc(outEnv, retALoc, retVal, true, builder);
            } else if (isIntegerDataType(effectiveReturnType)) {
                KSet retVal = isReturnNewTaint ? KSet.getTop(taintProv) : KSet.getTop();
                writeALoc(outEnv, retALoc, retVal, true, builder);
            } else {
                Logging.warn("Undefined return data type for " + callFunc);
            }
        }

        return builder.build();
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function callFunc) {
        invokeViaEvaluate(pcode, inOutEnv, tmpEnv, context, callFunc);
    }

    private int resolveAccessWidth(
            Function callFunc, AbsEnv env, ReadOnlyRunContext runCtx, ModelTransferResult.Builder builder) {
        if (sizeParamIndex < 0) {
            return 1;
        }
        KSet sizeKSet = readParam(callFunc, sizeParamIndex, env, runCtx, builder);
        long concrete = resolveMaxConcreteSize(sizeKSet, Integer.MAX_VALUE);
        return concrete > 0L ? (int) concrete : 1;
    }

    private static void taintPointerTarget(
            AbsEnv outEnv,
            AbsVal bufPtr,
            ProvenanceSet taintProv,
            boolean weak,
            ModelTransferResult.Builder builder) {
        KSet topTainted = KSet.getTop(taintProv);
        ALoc ptrALoc = ALoc.getALoc(bufPtr.getRegion(), bufPtr.getValue(), 1);
        Entry<ALoc, KSet> entry = outEnv.getOverlapEntry(ptrALoc);
        ALoc target = entry != null ? entry.getKey() : ptrALoc;
        writeALoc(outEnv, target, topTainted, !weak, builder);
    }
}
