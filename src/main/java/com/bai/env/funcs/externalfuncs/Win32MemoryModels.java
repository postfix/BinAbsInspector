package com.bai.env.funcs.externalfuncs;

import static com.bai.util.Utils.getAddress;

import com.bai.env.ALoc;
import com.bai.env.AbsEnv;
import com.bai.env.AbsVal;
import com.bai.env.Context;
import com.bai.env.HeapStateMap;
import com.bai.env.HeapStateMap.HeapDescriptor;
import com.bai.env.HeapStateMap.LifetimeState;
import com.bai.env.KSet;
import com.bai.env.ProvenanceSet;
import com.bai.env.funcs.ModelMetadata;
import com.bai.env.funcs.ModelMetadata.MemoryEffectClass;
import com.bai.env.funcs.ModelTransferResult;
import com.bai.env.region.Global;
import com.bai.env.region.Heap;
import com.bai.solver.ReadOnlyRunContext;
import com.bai.util.StringUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import java.util.List;
import java.util.Set;

/**
 * Factory supplying Windows PE32/PE64 kernel32/ntdll/CRT memory, heap, string, and environment models
 * with {@code __stdcall} metadata on PE32 and qualified profiles restricted to {@link ModelMetadata#PE_PROFILES}.
 */
public final class Win32MemoryModels {

    private static final long HEAP_ZERO_MEMORY = 0x08L;
    private static final long GMEM_LMEM_ZEROINIT = 0x40L;
    private static final long PROCESS_HEAP_HANDLE = 0x10000L;

    private Win32MemoryModels() {}

    /**
     * Returns all qualified Win32/PE memory, heap, string, and environment function models.
     */
    public static List<ExternalFunctionBase> allModels() {
        FreeFunction freeDelegate = new FreeFunction();
        StrcpyFunction strcpyDelegate = new StrcpyFunction();
        StrncpyFunction strncpyDelegate = new StrncpyFunction();
        StrlenFunction strlenDelegate = new StrlenFunction();
        StrcatFunction strcatDelegate = new StrcatFunction();

        return List.of(
                new Win32HeapAllocModel("HeapAlloc", new String[]{"hHeap", "dwFlags", "dwBytes"},
                        1, 2, HEAP_ZERO_MEMORY, false),
                new Win32HeapReAllocModel(),
                new Win32FreeModel("HeapFree", new String[]{"hHeap", "dwFlags", "lpMem"},
                        2, true, freeDelegate),
                new Win32HeapSizeModel(),
                new Win32VirtualAllocModel(),
                new Win32FreeModel("VirtualFree", new String[]{"lpAddress", "dwSize", "dwFreeType"},
                        0, true, freeDelegate),
                new Win32HeapAllocModel("GlobalAlloc", new String[]{"uFlags", "dwBytes"},
                        0, 1, GMEM_LMEM_ZEROINIT, false),
                new Win32FreeModel("GlobalFree", new String[]{"hMem"},
                        0, false, freeDelegate),
                new Win32HeapAllocModel("LocalAlloc", new String[]{"uFlags", "uBytes"},
                        0, 1, GMEM_LMEM_ZEROINIT, false),
                new Win32FreeModel("LocalFree", new String[]{"hMem"},
                        0, false, freeDelegate),
                new Win32GetProcessHeapModel(),
                new Win32DelegateModel("lstrcpyA", new String[]{"lpString1", "lpString2"},
                        true, false, strcpyDelegate),
                new Win32LstrcpynAModel(strncpyDelegate),
                new Win32LstrlenAModel(strlenDelegate),
                new Win32DelegateModel("lstrcatA", new String[]{"lpString1", "lpString2"},
                        true, false, strcatDelegate),
                new Win32GetEnvVarAModel(),
                new Win32RawCopyModel(Set.of("CopyMemory", "RtlCopyMemory"), "CopyMemory"),
                new Win32ZeroMemoryModel(),
                new Win32RawCopyModel(Set.of("MoveMemory", "RtlMoveMemory"), "MoveMemory")
        );
    }

    private static ModelMetadata win32Meta(
            String canonical,
            Set<String> aliases,
            MemoryEffectClass effect,
            boolean bufferApi,
            String summary) {
        return ModelMetadata.builder(canonical)
                .aliases(aliases)
                .qualifiedProfiles(ModelMetadata.PE_PROFILES)
                .callingConvention("__stdcall")
                .memoryEffectClass(effect)
                .modeledBufferApi(bufferApi)
                .summary(summary)
                .build();
    }

    private static boolean hasFlagSet(KSet flagsKSet, long flagBit) {
        if (flagsKSet == null || !flagsKSet.isNormal()) {
            return false;
        }
        for (AbsVal v : flagsKSet) {
            if (v.getRegion().isGlobal() && !v.isBigVal() && (v.getValue() & flagBit) != 0L) {
                return true;
            }
        }
        return false;
    }

    private static final class Win32HeapAllocModel extends ExternalFunctionBase {

        private final int flagsIdx;
        private final int sizeIdx;
        private final long zeroFlagMask;
        private final boolean alwaysZero;

        Win32HeapAllocModel(
                String name,
                String[] paramNames,
                int flagsIdx,
                int sizeIdx,
                long zeroFlagMask,
                boolean alwaysZero) {
            super(Set.of(name));
            this.flagsIdx = flagsIdx;
            this.sizeIdx = sizeIdx;
            this.zeroFlagMask = zeroFlagMask;
            this.alwaysZero = alwaysZero;
            for (int i = 0; i < paramNames.length; i++) {
                if (i == sizeIdx) {
                    addDefaultSizeTParam(paramNames[i]);
                } else if (i == flagsIdx) {
                    addDefaultUIntParam(paramNames[i]);
                } else {
                    addDefaultPointerParam(paramNames[i]);
                }
            }
            setReturnPointer();
            setMetadata(win32Meta(name, Set.of(name), MemoryEffectClass.ALLOCATES_HEAP, true,
                    "Win32 allocator returning {HeapPtr, 0} with optional zero-initialization"));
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
            KSet flagsKSet = flagsIdx >= 0 ? readParam(callFunc, flagsIdx, preEnv, runCtx, builder) : null;
            KSet sizeKSet = readParam(callFunc, sizeIdx, preEnv, runCtx, builder);
            long concreteSize = resolveMaxConcreteSize(sizeKSet, Heap.DEFAULT_SIZE);

            long heapSize = concreteSize > 0L ? concreteSize : Heap.DEFAULT_SIZE;
            long knownSize = concreteSize > 0L ? concreteSize : HeapDescriptor.UNKNOWN_SIZE;
            Address allocAddr = getAddress(pcode);
            Heap chunk = Heap.getHeap(allocAddr, context, heapSize, true);
            outEnv.setHeapStateMap(outEnv.getHeapStateMap().allocate(chunk, knownSize));
            recordPointerAccessExtent(builder, outEnv, AbsVal.of(chunk, 0L),
                    knownSize > 0L ? (int) Math.min(knownSize, StringUtils.MAX_LEN) : 1, true, false);

            ProvenanceSet sizeProv = sizeKSet.getProvenance();
            boolean shouldZero = alwaysZero || (flagsKSet != null && hasFlagSet(flagsKSet, zeroFlagMask));
            if (shouldZero && knownSize > 0L) {
                int zeroBytes = (int) Math.min(knownSize, StringUtils.MAX_LEN);
                fillConstantBytes(outEnv, AbsVal.of(chunk, 0L), 0, zeroBytes, false, sizeProv, 0L, builder);
            } else if (!sizeKSet.isNormal()) {
                writeALoc(outEnv, ALoc.getALoc(chunk, 0L, 1), KSet.getTop(sizeProv), true, builder);
            }

            if (retALoc != null) {
                KSet retKSet = new KSet(retALoc.getLen() * 8)
                        .insert(AbsVal.of(chunk, 0L))
                        .insert(AbsVal.of(0L))
                        .withProvenance(sizeProv);
                writeALoc(outEnv, retALoc, retKSet, true, builder);
            }
            return builder.build();
        }
    }

    private static final class Win32VirtualAllocModel extends ExternalFunctionBase {

        Win32VirtualAllocModel() {
            super(Set.of("VirtualAlloc"));
            addDefaultPointerParam("lpAddress");
            addDefaultSizeTParam("dwSize");
            addDefaultUIntParam("flAllocationType");
            addDefaultUIntParam("flProtect");
            setReturnPointer();
            setMetadata(win32Meta("VirtualAlloc", Set.of("VirtualAlloc"), MemoryEffectClass.ALLOCATES_HEAP, true,
                    "Allocates virtual memory pages returning zero-initialized {HeapPtr, 0}"));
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
            KSet sizeKSet = readParam(callFunc, 1, preEnv, runCtx, builder);
            long concreteSize = resolveMaxConcreteSize(sizeKSet, Heap.DEFAULT_SIZE);

            long heapSize = concreteSize > 0L ? concreteSize : Heap.DEFAULT_SIZE;
            long knownSize = concreteSize > 0L ? concreteSize : HeapDescriptor.UNKNOWN_SIZE;
            Address allocAddr = getAddress(pcode);
            Heap chunk = Heap.getHeap(allocAddr, context, heapSize, true);
            outEnv.setHeapStateMap(outEnv.getHeapStateMap().allocate(chunk, knownSize));
            recordPointerAccessExtent(builder, outEnv, AbsVal.of(chunk, 0L),
                    knownSize > 0L ? (int) Math.min(knownSize, StringUtils.MAX_LEN) : 1, true, false);
            if (knownSize > 0L) {
                fillConstantBytes(outEnv, AbsVal.of(chunk, 0L), 0,
                        (int) Math.min(knownSize, StringUtils.MAX_LEN), false, sizeKSet.getProvenance(), 0L, builder);
            }

            if (retALoc != null) {
                KSet retKSet = new KSet(retALoc.getLen() * 8)
                        .insert(AbsVal.of(chunk, 0L))
                        .insert(AbsVal.of(0L))
                        .withProvenance(sizeKSet.getProvenance());
                writeALoc(outEnv, retALoc, retKSet, true, builder);
            }
            return builder.build();
        }
    }

    private static final class Win32HeapReAllocModel extends ExternalFunctionBase {

        Win32HeapReAllocModel() {
            super(Set.of("HeapReAlloc"));
            addDefaultPointerParam("hHeap");
            addDefaultUIntParam("dwFlags");
            addDefaultPointerParam("lpMem");
            addDefaultSizeTParam("dwBytes");
            setReturnPointer();
            setMetadata(win32Meta("HeapReAlloc", Set.of("HeapReAlloc"), MemoryEffectClass.ALLOCATES_HEAP, true,
                    "Reallocates Win32 heap block, copies prefix bytes, and updates HeapStateMap"));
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
            KSet flagsKSet = readParam(callFunc, 1, preEnv, runCtx, builder);
            KSet oldPtrKSet = readParam(callFunc, 2, preEnv, runCtx, builder);
            KSet sizeKSet = readParam(callFunc, 3, preEnv, runCtx, builder);
            Address callAddr = getAddress(pcode);

            long newSize = resolveMaxConcreteSize(sizeKSet, Heap.DEFAULT_SIZE);
            long heapSize = newSize > 0L ? newSize : Heap.DEFAULT_SIZE;
            long knownSize = newSize > 0L ? newSize : HeapDescriptor.UNKNOWN_SIZE;
            Heap newChunk = Heap.getHeap(callAddr, context, heapSize, true);

            long oldCopyLen = -1L;
            RawSnapshot oldSnap = null;
            if (oldPtrKSet.isNormal() && oldPtrKSet.isSingleton()) {
                AbsVal oldVal = oldPtrKSet.iterator().next();
                if (!oldVal.isBigVal() && !(oldVal.getRegion().isGlobal() && oldVal.getValue() == 0L)) {
                    long oldCap = StringUtils.MAX_LEN;
                    if (oldVal.getRegion() instanceof Heap oldHeap) {
                        HeapDescriptor desc = preEnv.getHeapStateMap().get(oldHeap);
                        if (desc != null && desc.hasKnownSize()) {
                            oldCap = desc.knownSize();
                        }
                    }
                    long bounded = newSize > 0L ? Math.min(oldCap, newSize) : Math.min(oldCap, StringUtils.MAX_LEN);
                    oldCopyLen = Math.min(bounded, StringUtils.MAX_LEN);
                    if (oldCopyLen > 0L) {
                        oldSnap = snapshotRawMemory(preEnv, oldVal, (int) oldCopyLen, runCtx, builder);
                    }
                }
            }

            // Transition old target in HeapStateMap.
            if (!oldPtrKSet.isNormal()) {
                if (oldPtrKSet.isTop()) {
                    outEnv.setHeapStateMap(FreeFunction.markAllAllocatedMayBeFreed(
                            outEnv.getHeapStateMap(), callAddr));
                }
            } else {
                new FreeFunction().freePointerKSet(outEnv, oldPtrKSet, callAddr, true, builder);
            }

            outEnv.setHeapStateMap(outEnv.getHeapStateMap().allocate(newChunk, knownSize));
            if (oldSnap != null) {
                writeCopiedSegments(outEnv, AbsVal.of(newChunk, 0L), oldSnap, false,
                        sizeKSet.getProvenance(), 0L, runCtx, builder);
            }
            if (hasFlagSet(flagsKSet, HEAP_ZERO_MEMORY) && knownSize > 0L) {
                long zeroStart = oldCopyLen > 0L ? oldCopyLen : 0L;
                int zeroCount = (int) Math.min(Math.max(0L, knownSize - zeroStart), StringUtils.MAX_LEN);
                if (zeroCount > 0) {
                    fillConstantBytes(outEnv, AbsVal.of(newChunk, zeroStart), 0, zeroCount, false,
                            sizeKSet.getProvenance(), 0L, builder);
                }
            }

            if (retALoc != null) {
                KSet retKSet = new KSet(retALoc.getLen() * 8)
                        .insert(AbsVal.of(newChunk, 0L))
                        .insert(AbsVal.of(0L))
                        .withProvenance(sizeKSet.getProvenance());
                writeALoc(outEnv, retALoc, retKSet, true, builder);
            }
            return builder.build();
        }
    }

    private static final class Win32FreeModel extends ExternalFunctionBase {

        private final int ptrIdx;
        private final boolean returnsBool;
        private final FreeFunction freeDelegate;

        Win32FreeModel(
                String name,
                String[] paramNames,
                int ptrIdx,
                boolean returnsBool,
                FreeFunction freeDelegate) {
            super(Set.of(name));
            this.ptrIdx = ptrIdx;
            this.returnsBool = returnsBool;
            this.freeDelegate = freeDelegate;
            for (int i = 0; i < paramNames.length; i++) {
                if (i == ptrIdx || i == 0) {
                    addDefaultPointerParam(paramNames[i]);
                } else if (paramNames[i].toLowerCase(java.util.Locale.ROOT).contains("size")) {
                    addDefaultSizeTParam(paramNames[i]);
                } else {
                    addDefaultUIntParam(paramNames[i]);
                }
            }
            if (returnsBool) {
                setReturnInt();
            } else {
                setReturnPointer();
            }
            setMetadata(win32Meta(name, Set.of(name), MemoryEffectClass.FREES_HEAP, false,
                    "Frees Win32 heap/memory region and updates HeapStateMap"));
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

            KSet ptrKSet = readParam(callFunc, ptrIdx, outEnv, runCtx, builder);
            freeDelegate.freePointerKSet(outEnv, ptrKSet, getAddress(pcode), true, builder);

            ALoc retALoc = getModelReturnALoc(callFunc, false, runCtx);
            if (retALoc != null) {
                KSet retVal;
                if (returnsBool) {
                    retVal = ptrKSet.isNormal()
                            ? new KSet(retALoc.getLen() * 8).insert(AbsVal.of(1L))
                            : new KSet(retALoc.getLen() * 8).insert(AbsVal.of(0L)).insert(AbsVal.of(1L));
                } else {
                    retVal = ptrKSet.isNormal()
                            ? new KSet(retALoc.getLen() * 8).insert(AbsVal.of(0L))
                            : KSet.getTop(ptrKSet.getProvenance());
                }
                writeALoc(outEnv, retALoc, retVal, true, builder);
            }
            return builder.build();
        }
    }

    private static final class Win32HeapSizeModel extends ExternalFunctionBase {

        Win32HeapSizeModel() {
            super(Set.of("HeapSize"));
            addDefaultPointerParam("hHeap");
            addDefaultUIntParam("dwFlags");
            addDefaultPointerParam("lpMem");
            setReturnSizeT();
            setMetadata(win32Meta("HeapSize", Set.of("HeapSize"), MemoryEffectClass.READS_MEMORY, false,
                    "Returns known allocation size from HeapStateMap for Win32 heap block"));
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
            KSet memPtr = readParam(callFunc, 2, preEnv, runCtx, builder);
            KSet sizeKSet = MallocUsableSizeFunction.resolveHeapSizeKSet(
                    outEnv, memPtr, retALoc.getLen() * 8);
            writeALoc(outEnv, retALoc, sizeKSet, true, builder);
            return builder.build();
        }
    }

    private static final class Win32GetProcessHeapModel extends ExternalFunctionBase {

        Win32GetProcessHeapModel() {
            super(Set.of("GetProcessHeap"));
            setReturnPointer();
            setMetadata(win32Meta("GetProcessHeap", Set.of("GetProcessHeap"), MemoryEffectClass.PURE, false,
                    "Returns handle to calling process default heap"));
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
            if (retALoc != null) {
                KSet handle = new KSet(retALoc.getLen() * 8)
                        .insert(AbsVal.of(Global.getInstance(), PROCESS_HEAP_HANDLE));
                writeALoc(outEnv, retALoc, handle, true, builder);
            }
            return builder.build();
        }
    }

    private static final class Win32DelegateModel extends ExternalFunctionBase {

        private final ExternalFunctionBase delegate;

        Win32DelegateModel(
                String name,
                String[] paramNames,
                boolean ptrReturn,
                boolean thirdSizeT,
                ExternalFunctionBase delegate) {
            super(Set.of(name));
            this.delegate = delegate;
            for (int i = 0; i < paramNames.length; i++) {
                if (i == 2 && thirdSizeT) {
                    addDefaultSizeTParam(paramNames[i]);
                } else {
                    addDefaultPointerParam(paramNames[i]);
                }
            }
            if (ptrReturn) {
                setReturnPointer();
            } else {
                setReturnInt();
            }
            setMetadata(win32Meta(name, Set.of(name), delegate.getMetadata().memoryEffectClass(),
                    delegate.getMetadata().isModeledBufferApi(),
                    delegate.getMetadata().summary()));
        }

        @Override
        public ModelTransferResult evaluate(
                PcodeOp pcode,
                AbsEnv preEnv,
                AbsEnv tmpEnv,
                Context context,
                Function callFunc,
                ReadOnlyRunContext runCtx) {
            return delegate.evaluate(pcode, preEnv, tmpEnv, context, callFunc, runCtx);
        }
    }

    private static final class Win32LstrcpynAModel extends ExternalFunctionBase {

        private final StrncpyFunction strncpyDelegate;

        Win32LstrcpynAModel(StrncpyFunction strncpyDelegate) {
            super(Set.of("lstrcpynA"));
            this.strncpyDelegate = strncpyDelegate;
            addDefaultPointerParam("lpString1");
            addDefaultPointerParam("lpString2");
            addDefaultIntParam("iMaxLength");
            setReturnPointer();
            setMetadata(win32Meta("lstrcpynA", Set.of("lstrcpynA"), MemoryEffectClass.WRITES_MEMORY, true,
                    "Win32 bounded ANSI string copy ensuring NUL termination"));
        }

        @Override
        public ModelTransferResult evaluate(
                PcodeOp pcode,
                AbsEnv preEnv,
                AbsEnv tmpEnv,
                Context context,
                Function callFunc,
                ReadOnlyRunContext runCtx) {
            return strncpyDelegate.evaluate(pcode, preEnv, tmpEnv, context, callFunc, runCtx);
        }
    }

    private static final class Win32LstrlenAModel extends ExternalFunctionBase {

        private final StrlenFunction strlenDelegate;

        Win32LstrlenAModel(StrlenFunction strlenDelegate) {
            super(Set.of("lstrlenA"));
            this.strlenDelegate = strlenDelegate;
            addDefaultPointerParam("lpString");
            setReturnInt();
            setMetadata(win32Meta("lstrlenA", Set.of("lstrlenA"), MemoryEffectClass.READS_MEMORY, false,
                    "Returns length of ANSI string or 0 if NULL"));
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
            KSet ptrKSet = readParam(callFunc, 0, preEnv, runCtx, builder);
            if (StrcpySFunction.isSingletonNull(ptrKSet)) {
                ALoc retALoc = getModelReturnALoc(callFunc, false, runCtx);
                if (retALoc != null) {
                    writeALoc(outEnv, retALoc, new KSet(retALoc.getLen() * 8).insert(AbsVal.of(0L)), true, builder);
                }
                return builder.build();
            }
            return strlenDelegate.evaluate(pcode, preEnv, tmpEnv, context, callFunc, runCtx);
        }
    }

    private static final class Win32GetEnvVarAModel extends InputFunctionBase {

        Win32GetEnvVarAModel() {
            super(Set.of("GetEnvironmentVariableA"));
            addDefaultPointerParam("lpName");
            addDefaultPointerParam("lpBuffer");
            addDefaultUIntParam("nSize");
            setReturnUInt();
            setTaintedBufParamIndex(1);
            setSizeParamIndex(2);
            setReturnNewTaint(false);
            setMetadata(win32Meta("GetEnvironmentVariableA", Set.of("GetEnvironmentVariableA"),
                    MemoryEffectClass.WRITES_MEMORY, true,
                    "Reads environment variable into lpBuffer and taints destination buffer"));
        }
    }

    private static final class Win32RawCopyModel extends ExternalFunctionBase {

        Win32RawCopyModel(Set<String> aliases, String canonical) {
            super(aliases);
            addDefaultPointerParam("Destination");
            addDefaultPointerParam("Source");
            addDefaultSizeTParam("Length");
            setReturnVoid();
            setMetadata(win32Meta(canonical, aliases, MemoryEffectClass.WRITES_MEMORY, true,
                    "Copies raw bytes from Source to Destination preserving embedded NULs"));
        }

        @Override
        public ModelTransferResult evaluate(
                PcodeOp pcode,
                AbsEnv preEnv,
                AbsEnv tmpEnv,
                Context context,
                Function callFunc,
                ReadOnlyRunContext runCtx) {
            return evaluateRawBlockCopy(pcode, preEnv, context, callFunc, runCtx);
        }
    }

    private static final class Win32ZeroMemoryModel extends ExternalFunctionBase {

        private static final Set<String> SYMBOLS = Set.of("ZeroMemory", "RtlZeroMemory");

        Win32ZeroMemoryModel() {
            super(SYMBOLS);
            addDefaultPointerParam("Destination");
            addDefaultSizeTParam("Length");
            setReturnVoid();
            setMetadata(win32Meta("ZeroMemory", SYMBOLS, MemoryEffectClass.WRITES_MEMORY, true,
                    "Zero-fills Length bytes at Destination"));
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

            KSet dstPtrKSet = readParam(callFunc, 0, preEnv, runCtx, builder);
            KSet sizeKSet = readParam(callFunc, 1, preEnv, runCtx, builder);
            ProvenanceSet prov = dstPtrKSet.getProvenance().union(sizeKSet.getProvenance());
            long maxSize = resolveMaxConcreteSize(sizeKSet, StringUtils.MAX_LEN);

            if (!dstPtrKSet.isNormal() || !sizeKSet.isNormal() || maxSize < 0L) {
                clobberUncertainWrite(outEnv, dstPtrKSet, prov, context, runCtx, builder);
                return builder.build();
            }
            if (maxSize == 0L) {
                return builder.build();
            }
            int count = (int) maxSize;
            boolean weak = !dstPtrKSet.isSingleton();
            for (AbsVal dstPtr : dstPtrKSet) {
                if (dstPtr.isBigVal() || (dstPtr.getRegion().isGlobal() && dstPtr.getValue() == 0L)) {
                    continue;
                }
                recordPointerAccessExtent(builder, outEnv, dstPtr, count, true, weak);
                fillConstantBytes(outEnv, dstPtr, 0, count, weak, prov, 0L, builder);
            }
            return builder.build();
        }
    }
}
