package com.bai.env.funcs.externalfuncs;

import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import java.util.Set;

/**
 * {@code int fscanf(FILE *stream, const char *format, ...)}.
 */
public class FscanfFunction extends InputVarArgsFunctionBase {

    private static final Set<String> staticNames = Set.of("fscanf", "__isoc99_fscanf");

    public static Set<String> getStaticSymbols() {
        return staticNames;
    }

    public FscanfFunction() {
        super(staticNames);
        addDefaultPointerParam("stream");
        addDefaultPointerParam("format");
        setReturnInt();
        setFormatStringParamIndex(1);
        setMetadata(ModelMetadata.builder("fscanf")
                .aliases(staticNames)
                .memoryEffectClass(MemoryEffectClass.WRITES_MEMORY)
                .modeledBufferApi(true)
                .summary("Reads formatted input from stream into vararg pointers")
                .build());
    }
}
