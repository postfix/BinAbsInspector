package com.bai.checkers;

import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.solver.CallGraph;
import com.bai.solver.FrozenNativeFacts;
import com.bai.solver.ResolvedCallSiteIndex.CallSiteKey;
import com.bai.solver.ResolvedCallSiteIndex.ResolvedCallTarget;
import com.bai.util.CWEReport;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.GhidraAbiAdapter.CallStage;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.StringUtils;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * CWE-426: Untrusted Search Path
 */
public class CWE426 extends CheckerBase {

    public static final String CHECKER_ID = "cwe426";

    private static final CheckerDescriptor DESCRIPTOR = new CheckerDescriptor(
            CHECKER_ID,
            "0.1",
            "Untrusted Search Path via privilege-dropping callers or relative exec paths.",
            CheckerDescriptor.LINUX_ELF64_ONLY,
            Set.<CapabilityId>of(),
            EnumSet.of(
                    NativeObligationId.SCOPE,
                    NativeObligationId.SEMANTICS,
                    NativeObligationId.DOMAIN,
                    NativeObligationId.CONVERGENCE),
            false,
            null);

    private final Set<String> privilegeFunctions = Set.of(
            "setuid", "setreuid", "setresuid", "setresgid", "seteuid", "setegid"
    );
    private final Set<String> execFunctions = Set.of(
            "system", "popen"
    );

    public CWE426() {
        super("CWE426", "0.1");
        description = "Untrusted Search Path: The application searches for critical resources "
                + "using an externally-supplied search path that can point to resources that "
                + "are not under the application's direct control.";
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
        GhidraAbiAdapter abiAdapter = facts.readOnlyRunContext() != null
                ? facts.readOnlyRunContext().abiAdapter()
                : null;
        CallGraph callGraph = facts.callGraph();

        record ExecCall(ContextId ctxId, NativeOpId opId, Function callerFn, Function callee, String sym, AbsEnv env) {
        }
        List<Function> privCallers = new ArrayList<>();
        List<ExecCall> execCalls = new ArrayList<>();

        for (Map.Entry<CallSiteKey, Set<ResolvedCallTarget>> entry :
                facts.resolvedCallSiteIndex().entries().entrySet()) {
            CallSiteKey key = entry.getKey();
            ContextId callerCtxId = key.callerContextId();
            NativeOpId callOpId = key.callOpId();
            ctx.recordAccessedScope(ScopeId.context(callerCtxId));
            Context callerCtx = facts.context(callerCtxId);
            Function callerFn = callerCtx != null ? callerCtx.getFunction() : null;
            AbsEnv absEnv = resolveCallSiteAbsEnv(facts, callerCtx, callOpId);
            for (ResolvedCallTarget target : entry.getValue()) {
                String sym = resolveTargetSymbol(target);
                Function callee = resolveTargetCallee(target);
                if (sym == null) {
                    continue;
                }
                if (privilegeFunctions.contains(sym) && callerFn != null) {
                    privCallers.add(callerFn);
                }
                if (execFunctions.contains(sym)) {
                    execCalls.add(new ExecCall(callerCtxId, callOpId, callerFn, callee, sym, absEnv));
                }
            }
        }

        for (ExecCall exec : execCalls) {
            if (exec.callerFn() != null && callGraph != null) {
                for (Function privCaller : privCallers) {
                    if (privCaller.equals(exec.callerFn()) || callGraph.hasPath(privCaller, exec.callerFn())) {
                        ctx.emitObservation(ctx.buildObservation(
                                EvidenceKind.OBSERVATION,
                                "CWE-426",
                                null,
                                exec.opId(),
                                exec.ctxId(),
                                exec.sym() + ":PRIV_EXEC",
                                "Unsafe use of system()/popen() reachable from privilege-changing function",
                                List.of()));
                        break;
                    }
                }
            }
            if (exec.callee() == null || exec.env() == null) {
                continue;
            }
            if (exec.callee().getParameterCount() > 0 && exec.callee().getParameterCount() < 1) {
                continue;
            }
            KSet argKSet = getParamKSet(exec.callee(), 0, exec.env(), abiAdapter, true, CallStage.PRE_CALL);
            if (!argKSet.isNormal()) {
                continue;
            }
            for (AbsVal ptrAbsVal : argKSet) {
                String str = StringUtils.getString(ptrAbsVal, exec.env());
                if (str != null && str.indexOf('/') != 0) {
                    ctx.emitObservation(ctx.buildObservation(
                            EvidenceKind.OBSERVATION,
                            "CWE-426",
                            null,
                            exec.opId(),
                            exec.ctxId(),
                            exec.sym() + ":REL_PATH",
                            "Relative path \"" + str + "\" found for \"" + exec.sym() + "()\" call",
                            List.of()));
                }
            }
        }
        return ctx.toResult(DESCRIPTOR);
    }

    private boolean checkFunctionParameters(AbsEnv absEnv, Function callee, Address address) {
        String name = callee.getName();
        // In case of both `system()` and `popen()` the path parameter is the first one
        if (callee.getParameterCount() < 1) {
            // Skip the call since Ghidra didn't detect suitable number of arguments
            Logging.debug("Not enough parameters for \"" + name + "()\" function");
            return false;
        }
        boolean result = false;
        KSet argKSet = getParamKSet(callee, 0, absEnv);
        if (!argKSet.isNormal()) {
            return false;
        }
        for (AbsVal ptrAbsVal : argKSet) {
            String str = StringUtils.getString(ptrAbsVal, absEnv);
            if (str == null) {
                continue;
            }
            // TODO: Improve distinction between absolute addresses and relative ones
            if (str.indexOf('/') != 0) {
                CWEReport report = getNewReport("Relative path \"" + str + "\" found for \""
                        + name + "()\" call").setAddress(address);
                Logging.report(report);
                result = true;
            }
        }
        return result;
    }

    private ArrayList<Address> hasPathToSymbols(CallGraph callGraph, Function function, ArrayList<Symbol> symbols) {
        ArrayList<Address> result = new ArrayList<>();
        for (Symbol symbol : symbols) {
            Function function2 = GlobalState.flatAPI.getFunctionAt(symbol.getAddress());
            if (function2 == null) {
                continue;
            }
            if (callGraph.hasPath(function, function2)) {
                // We get all references and check if function address matches with "To"
                for (Reference ref : symbol.getReferences()) {
                    // If a function symbol has a reference with type RefType.THUNK,
                    // then it is a thunk function.
                    if (ref.getReferenceType() == RefType.THUNK) {
                        break;
                    }
                    if (ref.getToAddress().equals(function2.getEntryPoint())) {
                        result.add(ref.getFromAddress());
                    }
                }
            }
        }
        return result;
    }

    private boolean isSymbolThunk(Symbol symbol) {
        // Find all callers of this symbol
        for (Reference ref : symbol.getReferences()) {
            // If a function symbol has a reference with type RefType.THUNK,
            // then it is a thunk function. We skip those.
            if (ref.getReferenceType() == RefType.THUNK) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean check() {
        boolean hasWarning = false;
        try {
            SymbolTable symbolTable = GlobalState.currentProgram.getSymbolTable();
            if (symbolTable == null) {
                Logging.debug("Empty symbols table");
                return false;
            }
            Function entryFunction = null;
            if (GlobalState.config.getEntryAddress() != null) {
                entryFunction = GlobalState.flatAPI.getFunctionAt(
                        GlobalState.flatAPI.toAddr(GlobalState.config.getEntryAddress()));
            } else {
                List<Function> mainFunctions = GlobalState.flatAPI.getGlobalFunctions("main");
                if (mainFunctions.isEmpty()) {
                    return false;
                }
                entryFunction = mainFunctions.get(0);
            }
            CallGraph callGraph = CallGraph.getCallGraph(entryFunction);
            // 1st strategy:
            // When we find `system()` function, we check if
            // there is a path from the functions calling privilege-dropping
            // functions to these `system()` functions.
            ArrayList<Symbol> execSymbols = new ArrayList<>();
            for (Symbol symbol : symbolTable.getAllSymbols(true)) {
                if (execFunctions.contains(symbol.getName()) && symbol.hasReferences()
                        && !isSymbolThunk(symbol)) {
                    Logging.debug("Has exec \"" + symbol.getName() + "()\" symbol at " + symbol.getAddress());
                    execSymbols.add(symbol);
                }
            }
            for (Reference reference : Utils.getReferences(new ArrayList<>(privilegeFunctions))) {
                    Address fromAddress = reference.getFromAddress();
                    Logging.debug(fromAddress + "->" + reference.getToAddress());
                    Function caller = GlobalState.flatAPI.getFunctionContaining(fromAddress);
                    if (caller == null) {
                        continue;
                    }
                    Logging.debug("Checking path from \"" + caller.getName() + "\" privilege-dropping functions");
                    ArrayList<Address> callAddresses = hasPathToSymbols(callGraph, caller, execSymbols);
                    for (Address address : callAddresses) {
                        CWEReport report = getNewReport(
                                "Unsafe use of system()/popen()\"").setAddress(address);
                        Logging.report(report);
                        hasWarning = true;
                    }
            }
            Logging.debug("Checking the exec()-like function parameters...");
            // 2nd strategy:
            // Check if the paths supplied to system()-like functions are absolute
            // Since we don't have a string domains yet, we just check if the
            // first byte of the string is `/` (only for *NIX systems)
            for (Reference reference: Utils.getReferences(new ArrayList<>(execFunctions))) {
                Address toAddress = reference.getToAddress();
                Address fromAddress = reference.getFromAddress();
                Function callee = GlobalState.flatAPI.getFunctionAt(toAddress);
                Function caller = GlobalState.flatAPI.getFunctionContaining(fromAddress);
                if (callee == null || caller == null) {
                    Logging.debug("Skipping reference");
                    continue;
                }
                Logging.debug(fromAddress + " -> " + toAddress + " " + callee.getName());
                for (Context context : getContextsForFunction(caller)) {
                    AbsEnv absEnv = context.getAbsEnvIn().get(fromAddress);
                    if (absEnv == null) {
                        continue;
                    }
                    Logging.debug("Checking parameters for " + callee.getName() + " " + fromAddress);
                    hasWarning |= checkFunctionParameters(absEnv, callee, fromAddress);
                }
            }
        } catch (Exception exception) {
            exception.printStackTrace();
        }
        return hasWarning;
    }
}
