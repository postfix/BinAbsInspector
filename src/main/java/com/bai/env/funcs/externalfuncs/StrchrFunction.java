package com.bai.env.funcs.externalfuncs;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.StringUtils;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * {@code char *strchr(const char *str, int c)}.
 */
public class StrchrFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("strchr");

    public StrchrFunction() {
        super(staticSymbols);
        addDefaultPointerParam("str");
        addDefaultIntParam("c");
        setReturnPointer();
        setMetadata(ModelMetadata.builder("strchr")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.READS_MEMORY)
                .summary("Finds first occurrence of character c in NUL-terminated str")
                .build());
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
        if (retALoc == null) {
            return builder.build();
        }
        KSet strPtrKSet = readParam(callFunc, 0, preEnv, runCtx, builder);
        KSet cKSet = readParam(callFunc, 1, preEnv, runCtx, builder);
        ProvenanceSet mergedProv = strPtrKSet.getProvenance().union(cKSet.getProvenance());
        long mergedTaints = strPtrKSet.getTaints() | cKSet.getTaints();

        if (!strPtrKSet.isNormal() || !cKSet.isNormal()) {
            KSet topRet = KSet.getTop(mergedProv);
            if (mergedTaints != 0L) {
                topRet = topRet.setTaints(mergedTaints).addProvenance(mergedProv);
            }
            writeALoc(outEnv, retALoc, topRet, true, builder);
            return builder.build();
        }

        KSet resKSet = new KSet(retALoc.getLen() * 8);
        boolean multi = !strPtrKSet.isSingleton();
        for (AbsVal ptr : strPtrKSet) {
            if (ptr.isBigVal() || (ptr.getRegion().isGlobal() && ptr.getValue() == 0L)) {
                resKSet = resKSet.insert(AbsVal.of(Global.getInstance(), 0L));
                continue;
            }
            StringSnapshot snap = snapshotNullTerminated(preEnv, ptr, StringUtils.MAX_LEN, runCtx, builder);
            mergedProv = mergedProv.union(snap.provenance());
            mergedTaints |= snap.taints();
            recordPointerAccessExtent(builder, outEnv, ptr, Math.max(1, snap.bytesWithNul()), false, multi);
            if (!snap.allConcrete()) {
                KSet topRet = KSet.getTop(mergedProv);
                if (mergedTaints != 0L) {
                    topRet = topRet.setTaints(mergedTaints).addProvenance(mergedProv);
                }
                writeALoc(outEnv, retALoc, topRet, true, builder);
                return builder.build();
            }
            for (AbsVal c : cKSet) {
                if (c.isBigVal() || c.getValue() < Character.MIN_VALUE || c.getValue() > Character.MAX_VALUE) {
                    continue;
                }
                int targetByte = ((int) c.getValue()) & 0xFF;
                int idx = -1;
                if (targetByte == 0 && snap.nullFound()) {
                    idx = snap.bytesWithoutNul().size();
                } else {
                    for (int i = 0; i < snap.bytesWithoutNul().size(); i++) {
                        int b = (int) (snap.bytesWithoutNul().get(i).iterator().next().getValue() & 0xFFL);
                        if (b == targetByte) {
                            idx = i;
                            break;
                        }
                    }
                }
                if (idx == -1) {
                    resKSet = resKSet.insert(AbsVal.of(Global.getInstance(), 0L));
                } else {
                    resKSet = resKSet.insert(AbsVal.of(ptr.getRegion(), ptr.getValue() + idx));
                }
            }
        }
        if (resKSet.isBot()) {
            resKSet = new KSet(retALoc.getLen() * 8).insert(AbsVal.of(Global.getInstance(), 0L));
        }
        resKSet = resKSet.withProvenance(mergedProv);
        if (mergedTaints != 0L) {
            resKSet = resKSet.setTaints(resKSet.getTaints() | mergedTaints);
        }
        writeALoc(outEnv, retALoc, resKSet, true, builder);
        return builder.build();
    }
}
