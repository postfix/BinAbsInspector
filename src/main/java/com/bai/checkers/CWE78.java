package com.bai.checkers;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.TaintMap;
import com.bai.env.TaintMap.OriginRecord;
import com.bai.env.TaintMap.Source;
import com.bai.util.CWEReport;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.StringUtils;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.javimmutable.collections.JImmutableMap.Entry;

/**
 * CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection').
 */
public class CWE78 extends CheckerBase {

    private record StrTaint(ProvenanceSet provenance, long legacyTaints) {
    }

    public CWE78() {
        super("CWE78", "0.1");
        description = "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection'): "
                + "The software constructs all or part of an OS command using externally-influenced input from "
                + "an upstream component, but it does not neutralize or incorrectly neutralizes special elements that "
                + "could modify the intended OS command when it is sent to a downstream component.";
    }

    private static final Map<String, int[]> taintDstSymbols = Map.of(
            "system", new int[]{0},
            "popen", new int[]{0},
            "execl", new int[]{1, 2, 3, 4, 5},
            "execlp", new int[]{1, 2, 3, 4, 5}
    );

    private static String normalizeSinkSymbol(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return null;
        }
        String candidate = rawName.trim();
        if (taintDstSymbols.containsKey(candidate)) {
            return candidate;
        }
        if (candidate.startsWith("__imp_")) {
            candidate = candidate.substring("__imp_".length());
        }
        int atIdx = candidate.indexOf('@');
        if (atIdx > 0) {
            candidate = candidate.substring(0, atIdx);
        }
        if (taintDstSymbols.containsKey(candidate)) {
            return candidate;
        }
        if (candidate.startsWith("_")) {
            String unprefixed = candidate.substring(1);
            if (taintDstSymbols.containsKey(unprefixed)) {
                return unprefixed;
            }
        }
        return null;
    }

    private StrTaint getStrTaint(AbsVal ptr, AbsEnv absEnv) {
        int len = StringUtils.strlen(ptr, absEnv);
        int offset = 0;
        while (offset < len) {
            ALoc aLoc = ALoc.getALoc(ptr.getRegion(), ptr.getValue() + offset, 1);
            Entry<ALoc, KSet> entry = absEnv.getOverlapEntry(aLoc);
            if (entry == null) {
                KSet byteKSet = absEnv.get(aLoc);
                if (byteKSet != null && byteKSet.isTaint()) {
                    return new StrTaint(byteKSet.getProvenance(), byteKSet.getTaints());
                }
                return null;
            }
            KSet val = entry.getValue();
            if (val.isTaint()) {
                return new StrTaint(val.getProvenance(), val.getTaints());
            }
            offset += entry.getKey().getLen();
        }
        return null;
    }

    private boolean reportProvenance(
            ProvenanceSet provenance, long taints, int idx, String funcName, Address address) {
        List<Source> taintSourceList = TaintMap.getTaintSourceList(taints);
        for (TaintMap.Source taintSource : taintSourceList) {
            String srcFnName = taintSource.getFunction() != null
                    ? taintSource.getFunction().getName()
                    : "unknown";
            String srcCtxStr = taintSource.getContext() != null
                    ? taintSource.getContext().toString()
                    : "entry";
            CWEReport report = getNewReport("Potential OS Command Injection "
                    + "from source of "
                    + srcFnName + "(" + srcCtxStr
                    + ") at " + Utils.getOrdinal(idx + 1) + " argument of \""
                    + funcName + "()\" call").setAddress(address);
            Logging.report(report);
            return true;
        }
        if (provenance != null && !provenance.isEmpty()) {
            for (Integer originId : provenance.knownOriginIds()) {
                OriginRecord record = TaintMap.getOrigin(originId);
                if (record == null) {
                    continue;
                }
                String srcSymbol = record.symbolName() != null
                        ? record.symbolName()
                        : record.kind().name();
                String srcCtx = record.contextId() != null
                        ? record.contextId().canonicalKey()
                        : "entry";
                CWEReport report = getNewReport("Potential OS Command Injection "
                        + "from source of "
                        + srcSymbol + "(" + srcCtx
                        + ") at " + Utils.getOrdinal(idx + 1) + " argument of \""
                        + funcName + "()\" call").setAddress(address);
                Logging.report(report);
                return true;
            }
        }
        return false;
    }

    boolean checkFunctionParameters(AbsEnv absEnv, Function callee, Address address) {
        return checkFunctionParameters(absEnv, callee, address, resolveAbiAdapter());
    }

    boolean checkFunctionParameters(
            AbsEnv absEnv, Function callee, Address address, GhidraAbiAdapter abiAdapter) {
        if (absEnv == null || callee == null) {
            return false;
        }
        Function resolvedCallee = GhidraAbiAdapter.unwrapThunk(callee);
        String rawName = resolvedCallee != null ? resolvedCallee.getName() : callee.getName();
        String name = normalizeSinkSymbol(rawName);
        if (name == null) {
            name = normalizeSinkSymbol(callee.getName());
        }
        if (name == null) {
            return false;
        }
        int[] paramIndexes = taintDstSymbols.get(name);
        if (paramIndexes == null) {
            return false;
        }

        for (int idx : paramIndexes) {
            KSet ptrKSet = getParamKSet(callee, idx, absEnv, abiAdapter, true);
            if (ptrKSet.isTop()) {
                if (ptrKSet.isTaint() && reportProvenance(
                        ptrKSet.getProvenance(), ptrKSet.getTaints(), idx, name, address)) {
                    return true;
                }
                continue;
            }
            for (AbsVal ptr : ptrKSet) {
                StrTaint strTaint = getStrTaint(ptr, absEnv);
                if (strTaint == null) {
                    continue;
                }
                if (reportProvenance(
                        strTaint.provenance(), strTaint.legacyTaints(), idx, name, address)) {
                    return true;
                }
            }
        }
        return false;
    }

    @Override
    public boolean check() {
        if (GlobalState.flatAPI == null || GlobalState.currentProgram == null) {
            return false;
        }
        GhidraAbiAdapter abiAdapter = resolveAbiAdapter();
        boolean hasWarning = false;
        for (Reference reference : Utils.getReferences(new ArrayList<>(taintDstSymbols.keySet()))) {
            Address toAddress = reference.getToAddress();
            Address fromAddress = reference.getFromAddress();
            Function callee = GlobalState.flatAPI.getFunctionAt(toAddress);
            Function caller = GlobalState.flatAPI.getFunctionContaining(fromAddress);
            if (callee == null || caller == null) {
                continue;
            }
            Logging.debug(fromAddress + " -> " + toAddress + " " + callee.getName());
            for (Context context : getContextsForFunction(caller)) {
                AbsEnv absEnv = context.getAbsEnvIn().get(fromAddress);
                if (absEnv == null) {
                    continue;
                }
                hasWarning |= checkFunctionParameters(absEnv, callee, fromAddress, abiAdapter);
            }
        }
        return hasWarning;
    }
}
