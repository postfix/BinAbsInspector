package com.bai.util;

import com.bai.contract.ProfileManifest;
import com.bai.contract.StatusEnums.DiagnosticCode;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.InvalidInputException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Read-only unified ABI adapter backed by Ghidra's {@link CompilerSpec} and {@link PrototypeModel}
 * for {@code linux-x86_64-elf-sysv-v1}, {@code win-x86_64-pe-msx64-v1}, {@code win-x86_32-pe-x86-v1},
 * and safe fallback for legacy ARM/AArch64/x86-32 ELF targets. Never mutates {@link Program}.
 */
public final class GhidraAbiAdapter {

    private static final int WIN64_HOME_SPACE_BYTES = 32;

    /**
     * Call-site / entry stack-pointer stage controlling {@link PrototypeModel#getStackshift()} adjustment.
     */
    public enum CallStage {
        /** Caller stack pointer immediately before the call instruction pushes a return address (or at tail calls). */
        PRE_CALL,
        /** Alias for {@link #PRE_CALL} representing the pre-call instruction boundary. */
        PRE_CALL_INSTR,
        /** At the P-code {@code CALL}/{@code CALLIND} op after SLEIGH has pushed the return address. */
        AT_CALL_OP,
        /** At callee entry with the return address on top of the stack. */
        CALLEE_ENTRY;

        /**
         * Returns {@code true} if the stack pointer has not yet received the call's return-address push.
         */
        public boolean isPreReturnAddressPush() {
            return this == PRE_CALL || this == PRE_CALL_INSTR;
        }
    }

    /**
     * Result of resolving a callee's calling convention without mutating the Ghidra {@link Program}.
     */
    public sealed interface CallingConventionResolution
            permits QualifiedCallingConvention, UnqualifiedCallingConvention {

        /**
         * Returns the resolved or fallback {@link PrototypeModel}.
         */
        PrototypeModel prototypeModel();

        /**
         * Returns the normalized calling-convention name.
         */
        String conventionName();

        /**
         * Returns {@code true} if the calling convention is qualified for sound ABI transfer.
         */
        boolean isQualified();

        /**
         * Returns {@link DiagnosticCode#UNQUALIFIED_CALLING_CONVENTION} when unqualified, or {@code null}.
         */
        DiagnosticCode diagnosticCode();

        /**
         * Returns {@code true} if callee stack cleanup delta is determinable for this convention.
         */
        boolean isStackCleanupKnown();
    }

    /**
     * Verified calling convention resolution.
     */
    public record QualifiedCallingConvention(
            PrototypeModel prototypeModel,
            String conventionName,
            boolean isStackCleanupKnown) implements CallingConventionResolution {

        @Override
        public boolean isQualified() {
            return true;
        }

        @Override
        public DiagnosticCode diagnosticCode() {
            return null;
        }
    }

    /**
     * Unqualified calling convention marker (e.g., PE32 external function with {@code SourceType.DEFAULT}
     * and no pinned {@code ModelMetadata} override), triggering {@code UNQUALIFIED_CALLING_CONVENTION}.
     */
    public record UnqualifiedCallingConvention(
            PrototypeModel prototypeModel,
            String conventionName,
            String reason) implements CallingConventionResolution {

        @Override
        public boolean isQualified() {
            return false;
        }

        @Override
        public DiagnosticCode diagnosticCode() {
            return DiagnosticCode.UNQUALIFIED_CALLING_CONVENTION;
        }

        @Override
        public boolean isStackCleanupKnown() {
            return false;
        }
    }

    private final Program program;
    private final ProfileManifest profileManifest;
    private final CompilerSpec compilerSpec;
    private final String processor;
    private final String compilerSpecId;
    private final int pointerBytes;

    private GhidraAbiAdapter(Program program, ProfileManifest profileManifest) {
        this.program = Objects.requireNonNull(program, "program");
        this.profileManifest = profileManifest;
        this.compilerSpec = Objects.requireNonNull(program.getCompilerSpec(), "compilerSpec");
        this.processor = program.getLanguage().getProcessor().toString();
        this.compilerSpecId = compilerSpec.getCompilerSpecID().getIdAsString();
        this.pointerBytes = program.getDefaultPointerSize();

        validateArchitecture(this.processor, this.pointerBytes);
        if (profileManifest != null) {
            List<String> mismatches = validateProgramAgainstManifest(program, profileManifest);
            if (!mismatches.isEmpty()) {
                throw new IllegalArgumentException(
                        "Program does not match profile " + profileManifest.profileId()
                                + ": " + String.join("; ", mismatches));
            }
        }
    }

    /**
     * Creates an ABI adapter validated against {@code profileManifest} (or legacy fallback when {@code null}).
     */
    public static GhidraAbiAdapter create(Program program, ProfileManifest profileManifest) {
        return new GhidraAbiAdapter(program, profileManifest);
    }

    /**
     * Creates a legacy ABI adapter inferred directly from {@code program} without a {@link ProfileManifest}.
     */
    public static GhidraAbiAdapter createLegacy(Program program) {
        return new GhidraAbiAdapter(program, null);
    }

    /**
     * Validates that {@code program} matches {@code manifest} (processor, endianness, pointer width, cspec)
     * without throwing, returning human-readable mismatch descriptions.
     */
    public static List<String> validateProgramAgainstManifest(Program program, ProfileManifest manifest) {
        Objects.requireNonNull(program, "program");
        Objects.requireNonNull(manifest, "manifest");
        List<String> mismatches = new ArrayList<>();
        String proc = program.getLanguage().getProcessor().toString();
        boolean isBigEndian = program.getMemory().isBigEndian();
        int ptrBytes = program.getDefaultPointerSize();
        String cspec = program.getCompilerSpec().getCompilerSpecID().getIdAsString();

        if (!"x86".equalsIgnoreCase(proc)) {
            mismatches.add("expected processor x86, got " + proc);
        }
        if (isBigEndian) {
            mismatches.add("expected little-endian memory, got big-endian");
        }
        if (ptrBytes != manifest.pointerBytes()) {
            mismatches.add("expected pointer_bytes=" + manifest.pointerBytes() + ", got " + ptrBytes);
        }
        if (!manifest.ghidraCspec().equalsIgnoreCase(cspec)) {
            mismatches.add("expected ghidra_cspec=" + manifest.ghidraCspec() + ", got " + cspec);
        }
        return Collections.unmodifiableList(mismatches);
    }

    /**
     * Unwraps Ghidra thunk chains recursively without mutating {@link Program}.
     */
    public static Function unwrapThunk(Function function) {
        if (function == null) {
            return null;
        }
        if (function.isThunk()) {
            Function target = function.getThunkedFunction(true);
            if (target != null) {
                return target;
            }
        }
        return function;
    }

    private static void validateArchitecture(String processor, int pointerBytes) {
        if ("ARM".equalsIgnoreCase(processor) || "AARCH64".equalsIgnoreCase(processor)) {
            return;
        }
        if ("x86".equalsIgnoreCase(processor) && (pointerBytes == 4 || pointerBytes == 8)) {
            return;
        }
        throw new UnsupportedArchitectureException(
                "Unsupported architecture: processor=" + processor + ", pointerBytes=" + pointerBytes);
    }

    public Program getProgram() {
        return program;
    }

    public ProfileManifest getProfileManifest() {
        return profileManifest;
    }

    public String getProfileId() {
        return profileManifest != null ? profileManifest.profileId() : null;
    }

    public CompilerSpec getCompilerSpec() {
        return compilerSpec;
    }

    public String getCompilerSpecId() {
        return compilerSpecId;
    }

    public int getPointerBytes() {
        return pointerBytes;
    }

    public int getWordBits() {
        return pointerBytes * 8;
    }

    /**
     * Returns byte length of C {@code size_t} / {@code ssize_t} matching target pointer width.
     */
    public int getSizeTBytes() {
        return pointerBytes;
    }

    /**
     * Returns Ghidra unsigned {@code size_t} {@link DataType} matching target pointer width.
     */
    public DataType getSizeTDataType() {
        DataTypeManager dtm = program.getDataTypeManager();
        return AbstractIntegerDataType.getUnsignedDataType(pointerBytes, dtm);
    }

    /**
     * Returns Ghidra signed {@code ssize_t} {@link DataType} matching target pointer width.
     */
    public DataType getSignedSizeTDataType() {
        DataTypeManager dtm = program.getDataTypeManager();
        return AbstractIntegerDataType.getSignedDataType(pointerBytes, dtm);
    }

    /**
     * Returns a target-width {@code void *} {@link DataType} bound to {@code program}'s {@link DataTypeManager}.
     */
    public DataType getPointerDataType() {
        return program.getDataTypeManager().getPointer(VoidDataType.dataType);
    }

    /**
     * Returns the Windows x64 32-byte shadow/home space size when running under MS x64, or {@code 0}.
     */
    public int getHomeSpaceBytes() {
        return isPe64Windows() ? WIN64_HOME_SPACE_BYTES : 0;
    }

    public boolean isPe32Windows() {
        return "x86".equalsIgnoreCase(processor)
                && pointerBytes == 4
                && "windows".equalsIgnoreCase(compilerSpecId);
    }

    public boolean isPe64Windows() {
        return "x86".equalsIgnoreCase(processor)
                && pointerBytes == 8
                && "windows".equalsIgnoreCase(compilerSpecId);
    }

    public boolean isElf64SysV() {
        return "x86".equalsIgnoreCase(processor)
                && pointerBytes == 8
                && "gcc".equalsIgnoreCase(compilerSpecId);
    }

    /**
     * Resolves a {@link PrototypeModel} by convention name (accepting both {@code cdecl} and {@code __cdecl}
     * forms) without mutating {@link Program}, falling back to {@link CompilerSpec#getDefaultCallingConvention()}
     * when {@code conventionName} is {@code null}, blank, or {@code "default"}.
     */
    public PrototypeModel resolvePrototypeModel(String conventionName) {
        if (conventionName == null || conventionName.isBlank()
                || "default".equalsIgnoreCase(conventionName.trim())) {
            return compilerSpec.getDefaultCallingConvention();
        }
        String trimmed = conventionName.trim();
        PrototypeModel direct = compilerSpec.getCallingConvention(trimmed);
        if (direct != null) {
            return direct;
        }
        String withUnderscores = trimmed.startsWith("__") ? trimmed : "__" + trimmed;
        PrototypeModel prefixed = compilerSpec.getCallingConvention(withUnderscores);
        if (prefixed != null) {
            return prefixed;
        }
        String withoutUnderscores = trimmed.startsWith("__") ? trimmed.substring(2) : trimmed;
        PrototypeModel unprefixed = compilerSpec.getCallingConvention(withoutUnderscores);
        if (unprefixed != null) {
            return unprefixed;
        }
        PrototypeModel matched = compilerSpec.matchConvention(trimmed);
        if (matched != null) {
            return matched;
        }
        for (PrototypeModel candidate : compilerSpec.getCallingConventions()) {
            String candidateName = candidate.getName();
            if (candidateName != null && (candidateName.equalsIgnoreCase(trimmed)
                    || candidateName.equalsIgnoreCase(withUnderscores)
                    || candidateName.equalsIgnoreCase(withoutUnderscores))) {
                return candidate;
            }
        }
        return null;
    }

    /**
     * Resolves a callee's calling convention without a {@code ModelMetadata} pin.
     */
    public CallingConventionResolution resolveCallingConvention(Function callee) {
        return resolveCallingConvention(callee, null);
    }

    /**
     * Resolves a callee's calling convention using optional pinned {@code pinnedModelConvention}
     * (from {@code ModelMetadata}) first, then Ghidra function metadata after thunk unwrapping.
     */
    public CallingConventionResolution resolveCallingConvention(
            Function callee, String pinnedModelConvention) {
        if (pinnedModelConvention != null && !pinnedModelConvention.isBlank()) {
            PrototypeModel pinnedModel = resolvePrototypeModel(pinnedModelConvention);
            if (pinnedModel != null) {
                return new QualifiedCallingConvention(pinnedModel, pinnedModel.getName(), true);
            }
            return new UnqualifiedCallingConvention(
                    compilerSpec.getDefaultCallingConvention(),
                    pinnedModelConvention,
                    "Unknown pinned calling convention: " + pinnedModelConvention);
        }

        Function target = unwrapThunk(callee);
        PrototypeModel defaultModel = compilerSpec.getDefaultCallingConvention();
        if (target == null) {
            return new QualifiedCallingConvention(defaultModel, defaultModel.getName(), !isPe32Windows());
        }

        boolean isExternal = target.isExternal() || (callee != null && callee.isExternal());
        String rawName = target.getCallingConventionName();
        PrototypeModel ghidraModel = target.getCallingConvention();
        SourceType effectiveSource = target.getSignatureSource();
        if (effectiveSource == SourceType.DEFAULT && callee != null && callee != target) {
            effectiveSource = callee.getSignatureSource();
        }

        if (isPe32Windows() && isExternal) {
            if (isVerifiedPe32ConventionName(rawName) && effectiveSource != SourceType.DEFAULT) {
                PrototypeModel resolved = ghidraModel != null ? ghidraModel : resolvePrototypeModel(rawName);
                if (resolved != null) {
                    return new QualifiedCallingConvention(resolved, resolved.getName(), true);
                }
            }
            return new UnqualifiedCallingConvention(
                    defaultModel,
                    rawName != null ? rawName : "unknown",
                    "PE32 external call lacks verified cdecl/stdcall/fastcall/thiscall with non-DEFAULT source");
        }

        if (ghidraModel != null && !"unknown".equalsIgnoreCase(ghidraModel.getName())) {
            return new QualifiedCallingConvention(ghidraModel, ghidraModel.getName(), true);
        }
        if (rawName != null && !rawName.isBlank()
                && !"unknown".equalsIgnoreCase(rawName)
                && !"default".equalsIgnoreCase(rawName)) {
            PrototypeModel byName = resolvePrototypeModel(rawName);
            if (byName != null) {
                return new QualifiedCallingConvention(byName, byName.getName(), true);
            }
        }
        return new QualifiedCallingConvention(defaultModel, defaultModel.getName(), true);
    }

    private static boolean isVerifiedPe32ConventionName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return false;
        }
        String norm = rawName.trim().toLowerCase(Locale.ROOT);
        if (norm.startsWith("__")) {
            norm = norm.substring(2);
        }
        return "cdecl".equals(norm)
                || "stdcall".equals(norm)
                || "fastcall".equals(norm)
                || "thiscall".equals(norm);
    }

    /**
     * Returns the return-address stack shift for {@code model} (e.g., 8 on x86-64, 4 on x86-32, 0 on ARM).
     */
    public int getStackShift(PrototypeModel model) {
        PrototypeModel effective = model != null ? model : compilerSpec.getDefaultCallingConvention();
        return effective.getStackshift();
    }

    /**
     * Returns {@code model.getExtrapop()} (or {@link PrototypeModel#UNKNOWN_EXTRAPOP}).
     */
    public int getExtraPop(PrototypeModel model) {
        PrototypeModel effective = model != null ? model : compilerSpec.getDefaultCallingConvention();
        return effective.getExtrapop();
    }

    /**
     * Adjusts a callee-entry stack offset into the requested {@link CallStage}.
     */
    public long adjustStackOffset(long calleeEntryOffset, PrototypeModel model, CallStage stage) {
        Objects.requireNonNull(stage, "stage");
        if (stage.isPreReturnAddressPush()) {
            return calleeEntryOffset - getStackShift(model);
        }
        return calleeEntryOffset;
    }

    /**
     * Adjusts stack varnodes inside {@code raw} for {@code stage} without mutating {@link Program}.
     */
    public VariableStorage adjustStorage(VariableStorage raw, PrototypeModel model, CallStage stage) {
        Objects.requireNonNull(stage, "stage");
        if (raw == null || raw.isVoidStorage() || raw.isBadStorage() || raw.isUnassignedStorage()
                || !stage.isPreReturnAddressPush()) {
            return raw;
        }
        int shift = getStackShift(model);
        if (shift == 0 || !raw.hasStackStorage()) {
            return raw;
        }
        try {
            if (raw.isStackStorage()) {
                return new VariableStorage(program, raw.getStackOffset() - shift, raw.size());
            }
            AddressSpace stackSpace = compilerSpec.getStackSpace();
            Varnode[] orig = raw.getVarnodes();
            Varnode[] adjusted = new Varnode[orig.length];
            for (int i = 0; i < orig.length; i++) {
                Varnode v = orig[i];
                if (v.getAddress().isStackAddress()) {
                    Address shiftedAddr = stackSpace.getAddress(v.getOffset() - shift);
                    adjusted[i] = new Varnode(shiftedAddr, v.getSize());
                } else {
                    adjusted[i] = v;
                }
            }
            return new VariableStorage(program, adjusted);
        } catch (InvalidInputException e) {
            throw new IllegalStateException("Failed to adjust VariableStorage for CallStage=" + stage, e);
        }
    }

    /**
     * Resolves parameter {@code paramIndex} storage under {@code model} adjusted for {@code stage}.
     */
    public VariableStorage getParameterStorage(
            PrototypeModel model, int paramIndex, DataType paramType, CallStage stage) {
        if (paramIndex < 0) {
            throw new IllegalArgumentException("paramIndex must be >= 0, got: " + paramIndex);
        }
        Objects.requireNonNull(stage, "stage");
        PrototypeModel effectiveModel = model != null ? model : compilerSpec.getDefaultCallingConvention();
        DataType wordType = getSizeTDataType();
        DataType effectiveType = paramType != null ? paramType : wordType;

        DataType[] sigTypes = new DataType[paramIndex + 2];
        sigTypes[0] = wordType;
        for (int i = 0; i < paramIndex; i++) {
            sigTypes[i + 1] = wordType;
        }
        sigTypes[paramIndex + 1] = effectiveType;

        VariableStorage[] locations = effectiveModel.getStorageLocations(program, sigTypes, false);
        VariableStorage raw = (locations != null && paramIndex + 1 < locations.length)
                ? locations[paramIndex + 1]
                : effectiveModel.getArgLocation(paramIndex, null, effectiveType, program);
        return adjustStorage(raw, effectiveModel, stage);
    }

    /**
     * Resolves all parameter storages for {@code argTypes} under {@code model} adjusted for {@code stage}.
     */
    public List<VariableStorage> getParameterStorages(
            PrototypeModel model, DataType[] argTypes, CallStage stage) {
        Objects.requireNonNull(stage, "stage");
        if (argTypes == null || argTypes.length == 0) {
            return List.of();
        }
        PrototypeModel effectiveModel = model != null ? model : compilerSpec.getDefaultCallingConvention();
        DataType wordType = getSizeTDataType();
        DataType[] sigTypes = new DataType[argTypes.length + 1];
        sigTypes[0] = wordType;
        for (int i = 0; i < argTypes.length; i++) {
            sigTypes[i + 1] = argTypes[i] != null ? argTypes[i] : wordType;
        }
        VariableStorage[] locations = effectiveModel.getStorageLocations(program, sigTypes, false);
        List<VariableStorage> result = new ArrayList<>(argTypes.length);
        for (int i = 0; i < argTypes.length; i++) {
            VariableStorage raw = (locations != null && i + 1 < locations.length)
                    ? locations[i + 1]
                    : effectiveModel.getArgLocation(i, null, sigTypes[i + 1], program);
            result.add(adjustStorage(raw, effectiveModel, stage));
        }
        return Collections.unmodifiableList(result);
    }

    /**
     * Resolves parameter {@code paramIndex} storage for {@code callee} (unwrapping thunks) at {@code stage}.
     */
    public VariableStorage getParameterStorage(Function callee, int paramIndex, CallStage stage) {
        Objects.requireNonNull(stage, "stage");
        Function target = unwrapThunk(callee);
        CallingConventionResolution cc = resolveCallingConvention(callee);
        PrototypeModel model = cc.prototypeModel();
        if (target != null) {
            Parameter param = target.getParameter(paramIndex);
            if (param != null && param.getVariableStorage() != null
                    && !param.getVariableStorage().isUnassignedStorage()
                    && !param.getVariableStorage().isBadStorage()) {
                return adjustStorage(param.getVariableStorage(), model, stage);
            }
            Parameter[] params = target.getParameters();
            if (params != null && paramIndex < params.length) {
                DataType[] types = new DataType[params.length];
                for (int i = 0; i < params.length; i++) {
                    types[i] = params[i] != null ? params[i].getDataType() : getSizeTDataType();
                }
                return getParameterStorages(model, types, stage).get(paramIndex);
            }
        }
        return getParameterStorage(model, paramIndex, getSizeTDataType(), stage);
    }

    /**
     * Resolves return storage under {@code model} for {@code returnType}.
     */
    public VariableStorage getReturnStorage(PrototypeModel model, DataType returnType) {
        PrototypeModel effectiveModel = model != null ? model : compilerSpec.getDefaultCallingConvention();
        if (returnType instanceof VoidDataType) {
            return VariableStorage.VOID_STORAGE;
        }
        DataType effectiveType = returnType != null ? returnType : getSizeTDataType();
        VariableStorage[] locations = effectiveModel.getStorageLocations(
                program, new DataType[]{effectiveType}, false);
        if (locations != null && locations.length > 0 && locations[0] != null) {
            return locations[0];
        }
        return VariableStorage.UNASSIGNED_STORAGE;
    }

    /**
     * Resolves return storage for {@code callee} (unwrapping thunks) without mutating {@link Program}.
     */
    public VariableStorage getReturnStorage(Function callee) {
        Function target = unwrapThunk(callee);
        CallingConventionResolution cc = resolveCallingConvention(callee);
        PrototypeModel model = cc.prototypeModel();
        if (target != null) {
            Parameter retParam = target.getReturn();
            if (retParam != null && retParam.getVariableStorage() != null
                    && !retParam.getVariableStorage().isUnassignedStorage()
                    && !retParam.getVariableStorage().isBadStorage()) {
                return retParam.getVariableStorage();
            }
            return getReturnStorage(model, target.getReturnType());
        }
        return getReturnStorage(model, getSizeTDataType());
    }

    /**
     * Returns a copy of {@link PrototypeModel#getUnaffectedList()} for {@code model}.
     */
    public Varnode[] getUnaffectedList(PrototypeModel model) {
        PrototypeModel effective = model != null ? model : compilerSpec.getDefaultCallingConvention();
        Varnode[] list = effective.getUnaffectedList();
        return list == null ? new Varnode[0] : Arrays.copyOf(list, list.length);
    }

    /**
     * Returns all CPU {@link Register}s listed in {@link PrototypeModel#getUnaffectedList()}.
     */
    public List<Register> getUnaffectedRegisters(PrototypeModel model) {
        return extractRegisters(getUnaffectedList(model));
    }

    /**
     * Returns a copy of {@link PrototypeModel#getKilledByCallList()} for {@code model}.
     */
    public Varnode[] getKilledByCallList(PrototypeModel model) {
        PrototypeModel effective = model != null ? model : compilerSpec.getDefaultCallingConvention();
        Varnode[] list = effective.getKilledByCallList();
        return list == null ? new Varnode[0] : Arrays.copyOf(list, list.length);
    }

    /**
     * Returns all CPU {@link Register}s listed in {@link PrototypeModel#getKilledByCallList()}.
     */
    public List<Register> getKilledByCallRegisters(PrototypeModel model) {
        return extractRegisters(getKilledByCallList(model));
    }

    /**
     * Computes total bytes popped from the stack on return from an external call
     * (including return address {@code stackshift}), or {@code -1} if stack cleanup is unknown.
     */
    public int getCalleeStackPopBytes(
            CallingConventionResolution resolution, Function callee, DataType[] argTypes) {
        if (resolution == null || !resolution.isStackCleanupKnown()) {
            return -1;
        }
        PrototypeModel model = resolution.prototypeModel();
        if (model == null) {
            return -1;
        }
        int extrapop = model.getExtrapop();
        if (extrapop != PrototypeModel.UNKNOWN_EXTRAPOP) {
            return extrapop;
        }
        Function target = unwrapThunk(callee);
        DataType[] effectiveTypes = argTypes;
        if (effectiveTypes == null && target != null) {
            if (target.hasVarArgs()) {
                return -1;
            }
            Parameter[] params = target.getParameters();
            effectiveTypes = new DataType[params.length];
            for (int i = 0; i < params.length; i++) {
                effectiveTypes[i] = params[i].getDataType();
            }
        }
        if (effectiveTypes == null) {
            return -1;
        }
        int shift = getStackShift(model);
        int align = Math.max(1, model.getStackParameterAlignment());
        int maxEnd = shift;
        for (VariableStorage storage : getParameterStorages(model, effectiveTypes, CallStage.CALLEE_ENTRY)) {
            if (storage != null && storage.hasStackStorage()) {
                for (Varnode v : storage.getVarnodes()) {
                    if (v.getAddress().isStackAddress()) {
                        int alignedSize = ((v.getSize() + align - 1) / align) * align;
                        int end = (int) v.getOffset() + alignedSize;
                        if (end > maxEnd) {
                            maxEnd = end;
                        }
                    }
                }
            }
        }
        return maxEnd;
    }

    private List<Register> extractRegisters(Varnode[] varnodes) {
        List<Register> regs = new ArrayList<>();
        for (Varnode v : varnodes) {
            if (v != null && v.isRegister()) {
                Register reg = program.getRegister(v.getAddress(), v.getSize());
                if (reg != null) {
                    regs.add(reg);
                }
            }
        }
        return Collections.unmodifiableList(regs);
    }
}
