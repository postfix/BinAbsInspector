package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code ssize_t recv(int sockfd, void *buf, size_t len, int flags)}.
 */
public class RecvFunction extends InputFunctionBase {

    private static final Set<String> staticSymbols = Set.of("recv");

    public static Set<String> getStaticSymbols() {
        return staticSymbols;
    }

    public RecvFunction() {
        super(staticSymbols);
        addDefaultIntParam("sockfd");
        addDefaultPointerParam("buf");
        addDefaultSizeTParam("len");
        addDefaultIntParam("flags");
        setTaintedBufParamIndex(1);
        setSizeParamIndex(2);
        setReturnSignedSizeT();
        setReturnNewTaint(true);
        setMetadata(ModelMetadata.builder("recv")
                .aliases(staticSymbols)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Receives up to len bytes into buf and returns tainted ssize_t")
                .build());
    }
}
