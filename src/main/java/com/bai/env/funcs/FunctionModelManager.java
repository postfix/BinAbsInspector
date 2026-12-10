package com.bai.env.funcs;

import com.bai.env.funcs.externalfuncs.AtoiFunction;
import com.bai.env.funcs.externalfuncs.CallocFunction;
import com.bai.env.funcs.externalfuncs.ChkstkFunction;
import com.bai.env.funcs.externalfuncs.ExternalFunctionBase;
import com.bai.env.funcs.externalfuncs.FgetcFunction;
import com.bai.env.funcs.externalfuncs.FgetsFunction;
import com.bai.env.funcs.externalfuncs.FprintfFunction;
import com.bai.env.funcs.externalfuncs.FreeFunction;
import com.bai.env.funcs.externalfuncs.FscanfFunction;
import com.bai.env.funcs.externalfuncs.GetcFunction;
import com.bai.env.funcs.externalfuncs.GetenvFunction;
import com.bai.env.funcs.externalfuncs.GetsFunction;
import com.bai.env.funcs.externalfuncs.LibcStartMainFunction;
import com.bai.env.funcs.externalfuncs.MallocFunction;
import com.bai.env.funcs.externalfuncs.MallocUsableSizeFunction;
import com.bai.env.funcs.externalfuncs.MemcpyFunction;
import com.bai.env.funcs.externalfuncs.MemcpySFunction;
import com.bai.env.funcs.externalfuncs.MemmoveFunction;
import com.bai.env.funcs.externalfuncs.MemsetFunction;
import com.bai.env.funcs.externalfuncs.PrintfFunction;
import com.bai.env.funcs.externalfuncs.PutsFunction;
import com.bai.env.funcs.externalfuncs.RandFunction;
import com.bai.env.funcs.externalfuncs.ReadFunction;
import com.bai.env.funcs.externalfuncs.ReallocFunction;
import com.bai.env.funcs.externalfuncs.RecvFunction;
import com.bai.env.funcs.externalfuncs.ScanfFunction;
import com.bai.env.funcs.externalfuncs.SnprintfFunction;
import com.bai.env.funcs.externalfuncs.SprintfFunction;
import com.bai.env.funcs.externalfuncs.SscanfFunction;
import com.bai.env.funcs.externalfuncs.StrcatFunction;
import com.bai.env.funcs.externalfuncs.StrchrFunction;
import com.bai.env.funcs.externalfuncs.StrcpyFunction;
import com.bai.env.funcs.externalfuncs.StrcpySFunction;
import com.bai.env.funcs.externalfuncs.StrdupFunction;
import com.bai.env.funcs.externalfuncs.StrlenFunction;
import com.bai.env.funcs.externalfuncs.StrncpyFunction;
import com.bai.env.funcs.externalfuncs.TopResultFunction;
import com.bai.env.funcs.externalfuncs.VarArgsFunctionBase;
import com.bai.env.funcs.externalfuncs.Win32MemoryModels;
import com.bai.env.funcs.stdfuncs.CppStdModelBase;
import com.bai.env.funcs.stdfuncs.ListModel;
import com.bai.env.funcs.stdfuncs.MapModel;
import com.bai.env.funcs.stdfuncs.VectorModel;
import com.bai.util.GhidraAbiAdapter;
import com.bai.util.Logging;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Namespace;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * FunctionModelManager
 */
public class FunctionModelManager {

    private static final List<ExternalFunctionBase> EXTERNAL_FUNCTION_LIST = buildExternalFunctionList();

    private static List<ExternalFunctionBase> buildExternalFunctionList() {
        List<ExternalFunctionBase> list = new ArrayList<>(List.of(
                new LibcStartMainFunction(),
                new TopResultFunction(),
                new ChkstkFunction(),
                // Heap function
                new MallocFunction(),
                new CallocFunction(),
                new ReallocFunction(),
                new FreeFunction(),
                new MallocUsableSizeFunction(),
                // String function
                new StrcatFunction(),
                StrcatFunction.createStrncat(),
                new StrlenFunction(),
                new StrcpyFunction(),
                new StrncpyFunction(),
                new StrcpySFunction(),
                new StrdupFunction(),
                // Taint source functions
                new GetcFunction(),
                new FgetcFunction(),
                new GetsFunction(),
                new FgetsFunction(),
                new ReadFunction(),
                new RecvFunction(),
                new GetenvFunction(),
                new RandFunction(),
                // Taint source functions with varargs
                new ScanfFunction(),
                new SscanfFunction(),
                new FscanfFunction(),
                new StrchrFunction(),
                // varargs functions
                new PrintfFunction(),
                new SnprintfFunction(),
                new FprintfFunction(),
                new SprintfFunction(),
                // stdlib & raw memory
                new MemcpyFunction(),
                new MemmoveFunction(),
                new MemsetFunction(),
                new MemcpySFunction(),
                new AtoiFunction(),
                new PutsFunction()
        ));
        list.addAll(Win32MemoryModels.allModels());
        return Collections.unmodifiableList(list);
    }

    private static List<String> stdNameSpaceStringList = List.of("std");
    private static final List<CppStdModelBase<?>> STD_MODEL_LIST = List.of(
            new ListModel(),
            new MapModel(),
            new VectorModel()
    );

    private static final Pattern STL_MODEL_NAME_PATTERN = Pattern.compile("(\\w+)<.*allocator.*>");
    private static final Pattern STDCALL_ORDINAL_SUFFIX = Pattern.compile("@[0-9]+$");
    private static final Set<String> PRESERVED_UNDERSCORE_SYMBOLS = Set.of(
            "__chkstk",
            "___chkstk_ms",
            "_chkstk",
            "_alloca_probe",
            "__libc_start_main",
            "__isoc99_scanf",
            "__isoc99_sscanf",
            "__isoc99_fscanf"
    );
    private static final Set<String> FORTIFIED_BASES = Set.of(
            "memcpy", "memmove", "memset", "strcpy", "strncpy",
            "strcat", "strncat", "gets", "read", "recv",
            "sprintf", "snprintf", "printf", "fprintf"
    );
    private static final Map<String, ExternalFunctionBase> symbol2ExternalFunctionMap = new HashMap<>();
    private static final Map<Address, String> address2SymbolConfigMap = new HashMap<>();
    private static final Map<String, CppStdModelBase<?>> symbol2StdModelMap = new HashMap<>();

    /**
     * Normalizes ELF/PE external symbol names (stripping DLL qualifiers, {@code __imp_}/{@code _imp_},
     * {@code @@GLIBC*}, {@code @PLT}, {@code @N} stdcall suffixes, {@code __*_chk} fortification
     * wrappers, and leading COFF/MinGW underscores) without mutating {@code Program}.
     */
    public static String normalizeSymbolName(String rawName) {
        if (rawName == null) {
            return "";
        }
        String name = rawName.trim();
        if (name.isEmpty()) {
            return "";
        }
        int nsIdx = name.lastIndexOf("::");
        if (nsIdx > 0) {
            String qualifier = name.substring(0, nsIdx).toLowerCase(Locale.ROOT);
            if (qualifier.endsWith(".dll")
                    || qualifier.endsWith(".so")
                    || qualifier.endsWith(".exe")
                    || "external".equals(qualifier)) {
                name = name.substring(nsIdx + 2);
            }
        }
        int verIdx = name.indexOf("@@");
        if (verIdx > 0) {
            name = name.substring(0, verIdx);
        }
        if (name.toLowerCase(Locale.ROOT).endsWith("@plt") && name.length() > 4) {
            name = name.substring(0, name.length() - 4);
        }
        name = STDCALL_ORDINAL_SUFFIX.matcher(name).replaceFirst("");
        if (name.startsWith("__imp_")) {
            name = name.substring(6);
        } else if (name.startsWith("_imp_")) {
            name = name.substring(5);
        }
        if (PRESERVED_UNDERSCORE_SYMBOLS.contains(name)) {
            return name;
        }
        if (name.endsWith("_chk") && name.length() > 4) {
            String candidate = name.substring(0, name.length() - 4);
            while (candidate.startsWith("_")) {
                candidate = candidate.substring(1);
            }
            if (FORTIFIED_BASES.contains(candidate) || symbol2ExternalFunctionMap.containsKey(candidate)) {
                return candidate;
            }
        }
        if (name.startsWith("___") && name.length() > 3) {
            String stripped = name.substring(3);
            if (symbol2ExternalFunctionMap.containsKey(stripped)) {
                return stripped;
            }
            return stripped;
        }
        if (name.startsWith("__") && name.length() > 2) {
            String stripped = name.substring(2);
            if (symbol2ExternalFunctionMap.containsKey(stripped)) {
                return stripped;
            }
            return stripped;
        }
        if (name.startsWith("_") && name.length() > 1) {
            if ("_strdup".equals(name)) {
                return "strdup";
            }
            if ("_read".equals(name)) {
                return "read";
            }
            if ("_msize".equals(name)) {
                return "malloc_usable_size";
            }
            return name.substring(1);
        }
        return name;
    }


    private static void initSymbol2ExternalFunctionMap() {
        for (ExternalFunctionBase functionModel : EXTERNAL_FUNCTION_LIST) {
            for (String symbol : functionModel.getSymbols()) {
                if (symbol2ExternalFunctionMap.put(symbol, functionModel) != null) {
                    Logging.debug("\"" + symbol + "\"" + " already existed, please check.");
                }
            }
        }
    }

    private static void initSymbol2StdModelMap() {
        for (CppStdModelBase<?> stdModel : STD_MODEL_LIST) {
            for (String symbol : stdModel.getSymbols()) {
                if (symbol2StdModelMap.put(symbol, stdModel) != null) {
                    Logging.debug("C++ std::\"" + symbol + "\"" + " already existed, please check.");
                }
            }
        }
    }

    /**
     * Checks if a function is from C++ std library.
     * @param function the function.
     * @return true if it is from C++ std library, false otherwise.
     */
    public static boolean isStd(Function function) {
        Namespace namespace = function.getParentNamespace();
        if (namespace == null) {
            return false;
        }
        String namespaceString = namespace.getName(true);
        if (namespaceString == null) {
            return false;
        }
        for (String s : stdNameSpaceStringList) {
            if (namespaceString.startsWith(s)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Get registered external function model by raw or normalized symbol name without mutating {@code Program}.
     *
     * @param symbol the symbol string.
     * @return the external function model or null if not registered.
     */
    public static ExternalFunctionBase getExternalFunction(String symbol) {
        if (symbol == null || symbol.isBlank()) {
            return null;
        }
        ExternalFunctionBase direct = symbol2ExternalFunctionMap.get(symbol);
        if (direct != null) {
            return direct;
        }
        String normalized = normalizeSymbolName(symbol);
        return normalized.isEmpty() ? null : symbol2ExternalFunctionMap.get(normalized);
    }

    /**
     * Read-only lookup of a registered external function model for {@code callee}, checking
     * {@code address2SymbolConfigMap} first and then unwrapping thunks and normalizing the symbol name.
     *
     * @param callee target Ghidra function.
     * @return matching external function model, or null if unmodeled.
     */
    public static ExternalFunctionBase getExternalFunction(Function callee) {
        if (callee == null) {
            return null;
        }
        String mapped = address2SymbolConfigMap.get(callee.getEntryPoint());
        if (mapped != null) {
            ExternalFunctionBase mappedModel = getExternalFunction(mapped);
            if (mappedModel != null) {
                return mappedModel;
            }
        }
        Function unwrapped = GhidraAbiAdapter.unwrapThunk(callee);
        if (unwrapped != null && !unwrapped.equals(callee)) {
            String unwrappedMapped = address2SymbolConfigMap.get(unwrapped.getEntryPoint());
            if (unwrappedMapped != null) {
                ExternalFunctionBase mappedModel = getExternalFunction(unwrappedMapped);
                if (mappedModel != null) {
                    return mappedModel;
                }
            }
            ExternalFunctionBase byUnwrappedName = getExternalFunction(unwrapped.getName());
            if (byUnwrappedName != null) {
                return byUnwrappedName;
            }
        }
        return getExternalFunction(callee.getName());
    }

    /**
     * Returns any configured address-to-symbol override for {@code entryAddress}, or null.
     */
    public static String getMappedSymbol(Address entryAddress) {
        return entryAddress == null ? null : address2SymbolConfigMap.get(entryAddress);
    }

    /**
     * Register a mapping from address to symbol.
     * @param address the address.
     * @param symbol the symbol string.
     * @return the old symbol if address already registered, otherwise null.
     */
    public static String mapAddress2Symbol(Address address, String symbol) {
        return address2SymbolConfigMap.put(address, symbol);
    }

    /**
     * Checks if the function entry address is mapped to a symbol.
     * @param entryAddress the function entry address.
     * @return true if the address is mapped, otherwise false.
     */
    public static boolean isFunctionAddressMapped(Address entryAddress) {
        return address2SymbolConfigMap.containsKey(entryAddress);
    }

    /**
     * Reset the address to symbol mapping and session-scoped signature caches.
     */
    public static void resetConfig() {
        address2SymbolConfigMap.clear();
        FunctionSignatureRegistry.resetSessions();
        VarArgsFunctionBase.resetLegacyVarArgsOverrides();
    }

    /**
     * Get the std model.
     * @param nameSpaceString the std name space string.
     * @return the std model.
     */
    public static CppStdModelBase<?> getStdModel(String nameSpaceString) {
        String modelName;
        Matcher matcher = STL_MODEL_NAME_PATTERN.matcher(nameSpaceString);
        if (matcher.find()) {
            modelName = matcher.group(1);
            Logging.debug("Match \"" + nameSpaceString + "\" to model name: " + modelName);
        } else {
            return null;
        }
        return modelName == null ? null : symbol2StdModelMap.get(modelName);
    }

    /**
     * Reset all the containers in registered std models.
     */
    public static void resetStdContainers() {
        for (CppStdModelBase<?> stdModel : symbol2StdModelMap.values()) {
            stdModel.resetPool();
        }
    }

    /**
     * Initialize all registered function models.
     */
    public static void initAll() {
        initSymbol2ExternalFunctionMap();
        initSymbol2StdModelMap();
    }
}
