package com.bai.env.funcs.externalfuncs;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Reg;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.util.Set;
import org.javimmutable.collections.JImmutableMap.Entry;

/**
 * Abstract base class for input format-string varargs models ({@code scanf}, {@code fscanf}, {@code sscanf}).
 */
public abstract class InputVarArgsFunctionBase extends VarArgsFunctionBase {

    protected InputVarArgsFunctionBase(Set<String> symbols) {
        super(symbols);
    }

    @Override
    public ModelTransferResult evaluate(
            PcodeOp pcodeOp,
            AbsEnv preEnv,
            AbsEnv tmpEnv,
            Context context,
            Function callFunc,
            ReadOnlyRunContext runCtx) {
        ModelTransferResult baseResult = super.evaluate(pcodeOp, preEnv, tmpEnv, context, callFunc, runCtx);
        AbsEnv outEnv = baseResult.outEnv();
        ModelTransferResult.Builder builder = ModelTransferResult.builder(outEnv);
        for (ALoc r : baseResult.readALocs()) {
            builder.addReadALoc(r);
        }
        for (ALoc w : baseResult.writtenALocs()) {
            builder.addWrittenALoc(w);
        }

        Address callAddress = pcodeOp != null ? Utils.getAddress(pcodeOp) : null;
        ProvenanceSet taintProv = TaintMap.getProvenance(callAddress, context, callFunc);
        FunctionDefinition sig = resolveOrDeriveVarArgsSignature(pcodeOp, preEnv, callFunc, runCtx);
        taintVarArgs(pcodeOp, outEnv, context, callFunc, sig, taintProv, runCtx, builder);
        return builder.build();
    }

    private void taintVarArgs(
            PcodeOp pcodeOp,
            AbsEnv outEnv,
            Context context,
            Function callFunc,
            FunctionDefinition signature,
            ProvenanceSet taintProv,
            ReadOnlyRunContext runCtx,
            ModelTransferResult.Builder builder) {
        if (signature == null) {
            Logging.error("Could not find signature for "
                    + (callFunc != null ? callFunc.getName() : getMetadata().canonicalName())
                    + " at " + (pcodeOp != null ? Utils.getAddress(pcodeOp) : "unknown"));
            return;
        }
        GhidraAbiAdapter abi = resolveAbiAdapter(runCtx, callFunc);
        Program program = runCtx != null && runCtx.program() != null
                ? runCtx.program()
                : (callFunc != null ? callFunc.getProgram() : GlobalState.currentProgram);
        PrototypeModel callingConvention = null;
        if (abi != null) {
            callingConvention = abi.resolveCallingConvention(callFunc,
                    getMetadata().effectiveCallingConvention(abi)).prototypeModel();
        } else if (callFunc != null && program != null) {
            callingConvention = callFunc.getCallingConvention();
            if (callingConvention == null) {
                callingConvention = program.getCompilerSpec().getDefaultCallingConvention();
            }
        }
        if (callingConvention == null || program == null) {
            return;
        }

        ParameterDefinition[] params = signature.getArguments();
        for (int i = defaultParameters.size(); i < params.length; i++) {
            DataType paramType = params[i].getDataType();
            DataType argPassingType = isPointerDataType(paramType)
                    ? paramType
                    : (abi != null ? abi.getPointerDataType() : PointerDataType.dataType);
            VariableStorage variableStorage = abi != null
                    ? abi.getParameterStorage(callingConvention, i, argPassingType, CallStage.AT_CALL_OP)
                    : callingConvention.getArgLocation(i, null, argPassingType, program);
            if (variableStorage == null || variableStorage.isUnassignedStorage() || variableStorage.isBadStorage()) {
                continue;
            }
            Varnode varnode = variableStorage.getLastVarnode();
            if (varnode == null) {
                continue;
            }
            int writeLen = (paramType != null && !isPointerDataType(paramType) && paramType.getLength() > 0)
                    ? paramType.getLength()
                    : 0;
            taintVarnodeWithTop(varnode, outEnv, context, taintProv, writeLen, runCtx, builder);
        }
    }

    private void taintVarnodeWithTop(
            Varnode varnode,
            AbsEnv absEnv,
            Context context,
            ProvenanceSet taintProv,
            int writeLen,
            ReadOnlyRunContext runCtx,
            ModelTransferResult.Builder builder) {
        KSet topKSet = KSet.getTop(taintProv);
        if (varnode.getAddress().isStackAddress()) {
            ALoc spALoc = ALoc.getSPALoc();
            builder.addReadALoc(spALoc);
            KSet spKSet = absEnv.get(spALoc);
            if (!spKSet.isNormal()) {
                absEnv.clobberWritable(topKSet, context);
                builder.clobberedWritable(true);
                return;
            }
            for (AbsVal spAbsVal : spKSet) {
                if (spAbsVal.isBigVal()) {
                    continue;
                }
                ALoc stackSlotALoc = ALoc.getALoc(
                        spAbsVal.getRegion(),
                        spAbsVal.getValue() + varnode.getOffset(),
                        varnode.getSize());
                builder.addReadALoc(stackSlotALoc);
                KSet varPtrKSet = absEnv.get(stackSlotALoc);
                dereferenceAndTaint(varPtrKSet, absEnv, context, taintProv, writeLen, builder);
            }
        } else if (varnode.isRegister()) {
            ALoc regALoc = ALoc.getALoc(
                    Reg.getInstance(), varnode.getOffset(), getPointerSize(runCtx));
            builder.addReadALoc(regALoc);
            KSet varPtrKSet = absEnv.get(regALoc);
            dereferenceAndTaint(varPtrKSet, absEnv, context, taintProv, writeLen, builder);
        }
    }

    private void dereferenceAndTaint(
            KSet varPtrKSet,
            AbsEnv absEnv,
            Context context,
            ProvenanceSet taintProv,
            int writeLen,
            ModelTransferResult.Builder builder) {
        KSet topKSet = KSet.getTop(taintProv);
        if (!varPtrKSet.isNormal()) {
            absEnv.clobberWritable(topKSet, context);
            builder.clobberedWritable(true);
            return;
        }
        boolean multi = !varPtrKSet.isSingleton();
        int width = writeLen > 0 ? writeLen : 1;
        for (AbsVal bufPtr : varPtrKSet) {
            if (bufPtr.isBigVal()) {
                continue;
            }
            recordPointerAccessExtent(builder, absEnv, bufPtr, width, true, multi);
            if (bufPtr.getRegion().isGlobal() && bufPtr.getValue() == 0L) {
                continue;
            }
            if (writeLen > 0) {
                ALoc dstALoc = ALoc.getALoc(bufPtr.getRegion(), bufPtr.getValue(), writeLen);
                writeALoc(absEnv, dstALoc, topKSet, !multi, builder);
            } else {
                ALoc probeALoc = ALoc.getALoc(bufPtr.getRegion(), bufPtr.getValue(), 1);
                Entry<ALoc, KSet> entry = absEnv.getOverlapEntry(probeALoc);
                ALoc targetALoc = entry != null ? entry.getKey() : probeALoc;
                writeALoc(absEnv, targetALoc, topKSet, !multi, builder);
            }
        }
    }
}
