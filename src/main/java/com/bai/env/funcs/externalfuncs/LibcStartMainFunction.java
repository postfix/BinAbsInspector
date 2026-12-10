package com.bai.env.funcs.externalfuncs;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.KSet;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.GlobalState;
import com.bai.util.Logging;
import com.bai.util.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.Set;

/**
 * Models CRT startup trampoline {@code __libc_start_main(main, argc, argv, ...)}.
 */
public class LibcStartMainFunction extends ExternalFunctionBase {

    private static final Set<String> staticSymbols = Set.of("__libc_start_main");

    public LibcStartMainFunction() {
        super(staticSymbols);
        addDefaultPointerParam("main");
        addDefaultIntParam("argc");
        addDefaultPointerParam("argv");
        setReturnInt();
        setMetadata(ModelMetadata.builder("__libc_start_main")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.PURE)
                .summary("Extracts main entry point and models CRT startup trampoline")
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

        readParam(callFunc, 0, preEnv, runCtx, builder);
        ALoc retALoc = getModelReturnALoc(callFunc, false, runCtx);
        if (retALoc != null) {
            writeALoc(outEnv, retALoc, KSet.getTop(), true, builder);
        }
        return builder.build();
    }

    @Override
    public void invoke(PcodeOp pcode, AbsEnv inOutEnv, AbsEnv tmpEnv, Context context, Function callFunc) {
        KSet mainPtrKSet = getParamKSet(callFunc, 0, inOutEnv);
        super.invoke(pcode, inOutEnv, tmpEnv, context, callFunc);
        if (!mainPtrKSet.isNormal()) {
            Logging.error("Failed to get Main function pointer.");
            return;
        }
        if (!mainPtrKSet.isSingleton()) {
            Logging.error("Multiple Main function pointer found.");
            return;
        }
        if (GlobalState.flatAPI == null) {
            return;
        }
        AbsVal mainPtr = mainPtrKSet.getInnerSet().iterator().next();
        Address mainAddress = GlobalState.flatAPI.toAddr(mainPtr.getValue());
        Function mainFunc = GlobalState.flatAPI.getFunctionAt(mainAddress);
        if (mainFunc == null) {
            Logging.error("Failed to get Main function.");
            return;
        }
        Context mainContext = Context.getContext(context, Utils.getAddress(pcode), mainFunc);
        mainContext.initContext(inOutEnv, true);
        Context.pushActive(mainContext);
    }
}
