package com.bai.dex.intake;

import com.android.tools.apk.analyzer.BinaryXmlParser;
import com.bai.contract.AndroidSafetyLimits;
import com.bai.contract.StatusEnums.AndroidComponentType;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.dex.intake.AndroidManifestModel.ComponentRecord;
import com.bai.dex.intake.AndroidManifestModel.DefinedPermission;
import com.google.devrel.gmscore.tools.apk.arsc.BinaryResourceFile;
import com.google.devrel.gmscore.tools.apk.arsc.BinaryResourceValue;
import com.google.devrel.gmscore.tools.apk.arsc.Chunk;
import com.google.devrel.gmscore.tools.apk.arsc.PackageChunk;
import com.google.devrel.gmscore.tools.apk.arsc.ResourceTableChunk;
import com.google.devrel.gmscore.tools.apk.arsc.StringPoolChunk;
import com.google.devrel.gmscore.tools.apk.arsc.TypeChunk;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.DexFile;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * Stage 1b/1c APK Analyzer manifest, ARSC, XML, and {@code smali-dexlib2} duplicate-class intake (§4.1).
 *
 * <p>Operates strictly on extracted canonical files under {@code /run/work/canonical/}; never opens
 * the raw untrusted APK archive.
 */
public final class ApkAnalyzerIntake {

    private static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";

    public record Stage1cDuplicateResult(
            Map<String, String> classToFirstDexName, int duplicateClassCount) {
    }

    /**
     * Parsed {@code resources.arsc} lookup index supporting {@code @0x...}, {@code @bool/*},
     * {@code @string/*}, {@code @integer/*}, and {@code @xml/*} path resolution.
     */
    static final class ArscIndex {

        private final Map<Integer, List<ResolvedEntry>> byResourceId = new HashMap<>();
        private final Map<String, List<ResolvedEntry>> byTypeAndKey = new HashMap<>();

        private record ResolvedEntry(
                BinaryResourceValue.Type type, int data, String stringValue, boolean complex) {
        }

        static ArscIndex empty() {
            return new ArscIndex();
        }

        static ArscIndex parse(byte[] arscBytes, DexDiagnosticSink diag) {
            ArscIndex index = new ArscIndex();
            try {
                BinaryResourceFile resourceFile = new BinaryResourceFile(arscBytes);
                for (Chunk chunk : resourceFile.getChunks()) {
                    if (chunk instanceof ResourceTableChunk table) {
                        StringPoolChunk pool = table.getStringPool();
                        for (PackageChunk pkg : table.getPackages()) {
                            int pkgId = pkg.getId();
                            for (TypeChunk typeChunk : pkg.getTypeChunks()) {
                                int typeId = typeChunk.getId();
                                String typeName = typeChunk.getTypeName();
                                for (Map.Entry<Integer, TypeChunk.Entry> mapEntry :
                                        typeChunk.getEntries().entrySet()) {
                                    int entryId = mapEntry.getKey();
                                    int resId = (pkgId << 24) | (typeId << 16) | entryId;
                                    TypeChunk.Entry entry = mapEntry.getValue();
                                    BinaryResourceValue val = entry.value();
                                    if (val == null) {
                                        index.add(resId, typeName, entry.key(),
                                                new ResolvedEntry(null, 0, null, true));
                                    } else {
                                        String str = null;
                                        if (val.type() == BinaryResourceValue.Type.STRING
                                                && pool != null
                                                && val.data() >= 0
                                                && val.data() < pool.getStringCount()) {
                                            str = pool.getString(val.data());
                                        }
                                        index.add(resId, typeName, entry.key(),
                                                new ResolvedEntry(val.type(), val.data(), str, false));
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (RuntimeException e) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        "resources.arsc",
                        "Failed to parse resources.arsc: " + e.getMessage());
                return empty();
            }
            return index;
        }

        private void add(int resId, String typeName, String keyName, ResolvedEntry entry) {
            byResourceId.computeIfAbsent(resId, k -> new ArrayList<>()).add(entry);
            if (typeName != null && keyName != null) {
                byTypeAndKey.computeIfAbsent(typeName + "/" + keyName, k -> new ArrayList<>()).add(entry);
            }
        }

        boolean isEmpty() {
            return byResourceId.isEmpty() && byTypeAndKey.isEmpty();
        }

        List<String> resolveXmlPaths(String rawAttr, String attrName, DexDiagnosticSink diag) {
            List<ResolvedEntry> entries = lookupRef(rawAttr);
            if (entries == null) {
                if (rawAttr.startsWith("res/") && rawAttr.endsWith(".xml")) {
                    return List.of(rawAttr);
                }
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        "AndroidManifest.xml",
                        "Unresolved XML resource reference for " + attrName + ": " + rawAttr);
                return List.of();
            }
            Set<String> paths = new TreeSet<>();
            for (ResolvedEntry e : entries) {
                if (e.stringValue() != null && !e.stringValue().isBlank()) {
                    paths.add(e.stringValue());
                }
            }
            if (paths.isEmpty()) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        "AndroidManifest.xml",
                        "XML resource reference resolved to zero file paths for " + attrName + ": " + rawAttr);
            }
            return List.copyOf(paths);
        }

        Boolean resolveBoolean(String rawAttr, boolean defaultVal, String attrName, DexDiagnosticSink diag) {
            if (rawAttr == null || rawAttr.isBlank()) {
                return defaultVal;
            }
            String trimmed = rawAttr.trim();
            if ("true".equalsIgnoreCase(trimmed)) {
                return Boolean.TRUE;
            }
            if ("false".equalsIgnoreCase(trimmed)) {
                return Boolean.FALSE;
            }
            List<ResolvedEntry> entries = lookupRef(trimmed);
            if (entries == null || entries.isEmpty()) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        "AndroidManifest.xml",
                        "Unresolved boolean attribute " + attrName + "=" + rawAttr);
                return null;
            }
            Boolean agreed = null;
            for (ResolvedEntry e : entries) {
                Boolean candidate = extractBoolean(e);
                if (candidate == null) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            "AndroidManifest.xml",
                            "Non-boolean resource value for " + attrName + "=" + rawAttr);
                    return null;
                }
                if (agreed == null) {
                    agreed = candidate;
                } else if (!agreed.equals(candidate)) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            "AndroidManifest.xml",
                            "Conflicting boolean configurations for " + attrName + "=" + rawAttr);
                    return null;
                }
            }
            return agreed;
        }

        Integer resolveInteger(String rawAttr, String attrName, DexDiagnosticSink diag) {
            if (rawAttr == null || rawAttr.isBlank()) {
                return null;
            }
            String trimmed = rawAttr.trim();
            if (!trimmed.startsWith("@")) {
                try {
                    return trimmed.startsWith("0x") || trimmed.startsWith("0X")
                            ? Integer.parseInt(trimmed.substring(2), 16)
                            : Integer.parseInt(trimmed);
                } catch (NumberFormatException e) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            "AndroidManifest.xml",
                            "Invalid integer attribute " + attrName + "=" + rawAttr);
                    return null;
                }
            }
            List<ResolvedEntry> entries = lookupRef(trimmed);
            if (entries == null || entries.isEmpty()) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        "AndroidManifest.xml",
                        "Unresolved integer attribute " + attrName + "=" + rawAttr);
                return null;
            }
            Integer agreed = null;
            for (ResolvedEntry e : entries) {
                Integer candidate = extractInteger(e);
                if (candidate == null) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            "AndroidManifest.xml",
                            "Non-integer resource value for " + attrName + "=" + rawAttr);
                    return null;
                }
                if (agreed == null) {
                    agreed = candidate;
                } else if (!agreed.equals(candidate)) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            "AndroidManifest.xml",
                            "Conflicting integer configurations for " + attrName + "=" + rawAttr);
                    return null;
                }
            }
            return agreed;
        }

        String resolveString(String rawAttr, String attrName, DexDiagnosticSink diag) {
            if (rawAttr == null) {
                return null;
            }
            String trimmed = rawAttr.trim();
            if (!trimmed.startsWith("@")) {
                return trimmed;
            }
            List<ResolvedEntry> entries = lookupRef(trimmed);
            if (entries == null || entries.isEmpty()) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        "AndroidManifest.xml",
                        "Unresolved string attribute " + attrName + "=" + rawAttr);
                return null;
            }
            String agreed = null;
            for (ResolvedEntry e : entries) {
                if (e.stringValue() == null) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            "AndroidManifest.xml",
                            "Non-string resource value for " + attrName + "=" + rawAttr);
                    return null;
                }
                if (agreed == null) {
                    agreed = e.stringValue();
                } else if (!agreed.equals(e.stringValue())) {
                    diag.emit(
                            DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                            DiagnosticSeverity.WARNING,
                            "AndroidManifest.xml",
                            "Conflicting string configurations for " + attrName + "=" + rawAttr);
                    return null;
                }
            }
            return agreed;
        }

        private List<ResolvedEntry> lookupRef(String ref) {
            if (!ref.startsWith("@")) {
                return null;
            }
            String body = ref.substring(1).trim();
            if (body.startsWith("ref/")) {
                body = body.substring("ref/".length());
            }
            if (body.startsWith("android:")) {
                body = body.substring("android:".length());
            }
            if (body.startsWith("0x") || body.startsWith("0X")) {
                try {
                    int id = Integer.parseUnsignedInt(body.substring(2), 16);
                    return byResourceId.get(id);
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            if (isHexResourceId(body)) {
                try {
                    int id = Integer.parseUnsignedInt(body, 16);
                    return byResourceId.get(id);
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            return byTypeAndKey.get(body);
        }

        private static boolean isHexResourceId(String body) {
            if (body.length() != 8) {
                return false;
            }
            for (int i = 0; i < 8; i++) {
                char c = body.charAt(i);
                boolean hex = (c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f')
                        || (c >= 'A' && c <= 'F');
                if (!hex) {
                    return false;
                }
            }
            return true;
        }

        private static Boolean extractBoolean(ResolvedEntry e) {
            if (e.complex() || e.type() == null) {
                return null;
            }
            if (e.type() == BinaryResourceValue.Type.INT_BOOLEAN
                    || e.type() == BinaryResourceValue.Type.INT_DEC
                    || e.type() == BinaryResourceValue.Type.INT_HEX) {
                return e.data() != 0;
            }
            if (e.type() == BinaryResourceValue.Type.STRING && e.stringValue() != null) {
                if ("true".equalsIgnoreCase(e.stringValue())) {
                    return Boolean.TRUE;
                }
                if ("false".equalsIgnoreCase(e.stringValue())) {
                    return Boolean.FALSE;
                }
            }
            return null;
        }

        private static Integer extractInteger(ResolvedEntry e) {
            if (e.complex() || e.type() == null) {
                return null;
            }
            if (e.type() == BinaryResourceValue.Type.INT_DEC
                    || e.type() == BinaryResourceValue.Type.INT_HEX) {
                return e.data();
            }
            if (e.type() == BinaryResourceValue.Type.STRING && e.stringValue() != null) {
                try {
                    return Integer.parseInt(e.stringValue().trim());
                } catch (NumberFormatException ignored) {
                    return null;
                }
            }
            return null;
        }
    }

    /**
     * Decodes {@code AndroidManifest.xml} and optional {@code resources.arsc} strictly from
     * canonical extracted files under {@code /run/work/canonical/}.
     */
    public AndroidManifestModel parseManifestAndArsc(
            Path canonicalManifest, Path canonicalArsc, DexDiagnosticSink diag) throws IOException {
        Objects.requireNonNull(canonicalManifest, "canonicalManifest");
        Objects.requireNonNull(diag, "diag");

        if (!Files.isRegularFile(canonicalManifest)) {
            throw fatalManifest("Missing canonical AndroidManifest.xml");
        }
        long manifestLen = Files.size(canonicalManifest);
        if (manifestLen > AndroidSafetyLimits.MAX_MANIFEST_BYTES) {
            throw fatalManifest("AndroidManifest.xml exceeds MAX_MANIFEST_BYTES");
        }
        byte[] manifestBytes = Files.readAllBytes(canonicalManifest);

        byte[] arscBytes = null;
        if (canonicalArsc != null && Files.isRegularFile(canonicalArsc)) {
            if (Files.size(canonicalArsc) > AndroidSafetyLimits.MAX_ARSC_BYTES) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        "resources.arsc",
                        "resources.arsc exceeds MAX_ARSC_BYTES; skipping resource resolution");
            } else {
                arscBytes = Files.readAllBytes(canonicalArsc);
            }
        }

        byte[] decodedXml;
        try {
            decodedXml = BinaryXmlParser.decodeXml(manifestBytes);
        } catch (RuntimeException e) {
            throw fatalManifest("Failed to decode binary AndroidManifest.xml: " + e.getMessage(), e);
        }
        if (decodedXml == null || decodedXml.length == 0) {
            throw fatalManifest("Decoded AndroidManifest.xml is empty");
        }
        if (decodedXml.length > AndroidSafetyLimits.MAX_DECODED_XML_BYTES) {
            throw fatalManifest("Decoded AndroidManifest.xml exceeds MAX_DECODED_XML_BYTES");
        }

        return parseDecodedManifestXml(decodedXml, arscBytes, diag);
    }

    /**
     * Parses already-decoded UTF-8 {@code AndroidManifest.xml} bytes with optional raw {@code resources.arsc}
     * bytes (enabling direct unit testing of manifest exportability and resource resolution).
     */
    public AndroidManifestModel parseDecodedManifestXml(
            byte[] decodedManifestXmlBytes, byte[] arscBytes, DexDiagnosticSink diag) {
        Objects.requireNonNull(decodedManifestXmlBytes, "decodedManifestXmlBytes");
        Objects.requireNonNull(diag, "diag");

        if (decodedManifestXmlBytes.length > AndroidSafetyLimits.MAX_DECODED_XML_BYTES) {
            throw fatalManifest("Decoded AndroidManifest.xml exceeds MAX_DECODED_XML_BYTES");
        }

        ArscIndex arsc = arscBytes != null ? ArscIndex.parse(arscBytes, diag) : ArscIndex.empty();
        Document doc;
        try {
            doc = parseHardenedXml(decodedManifestXmlBytes);
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw fatalManifest("Failed to parse decoded AndroidManifest.xml DOM: " + e.getMessage(), e);
        }

        Element manifestEl = doc.getDocumentElement();
        if (manifestEl == null || !"manifest".equals(manifestEl.getTagName())) {
            throw fatalManifest("Root element of AndroidManifest.xml is not <manifest>");
        }

        String packageName = elAttribute(manifestEl, "package");
        if (packageName == null || packageName.isBlank()) {
            throw fatalManifest("<manifest> missing required non-blank package attribute");
        }
        packageName = packageName.trim();

        long versionCode = parseLongVersionCode(manifestEl, arsc, diag);

        Integer minSdk = null;
        Integer targetSdk = null;
        Set<String> permissions = new TreeSet<>();
        List<DefinedPermission> definedPermissions = new ArrayList<>();
        Set<String> referencedXmlPaths = new TreeSet<>();

        NodeList topChildren = manifestEl.getChildNodes();
        Element applicationEl = null;
        for (int i = 0; i < topChildren.getLength(); i++) {
            Node n = topChildren.item(i);
            if (!(n instanceof Element el)) {
                continue;
            }
            switch (el.getTagName()) {
                case "uses-sdk" -> {
                    String minAttr = androidAttr(el, "minSdkVersion");
                    if (minAttr != null) {
                        minSdk = arsc.resolveInteger(minAttr, "android:minSdkVersion", diag);
                    }
                    String targetAttr = androidAttr(el, "targetSdkVersion");
                    if (targetAttr != null) {
                        targetSdk = arsc.resolveInteger(targetAttr, "android:targetSdkVersion", diag);
                    }
                }
                case "uses-permission", "uses-permission-sdk-23" -> {
                    String permName = arsc.resolveString(
                            androidAttr(el, "name"), "uses-permission.name", diag);
                    if (permName != null && !permName.isBlank()) {
                        permissions.add(permName);
                    }
                }
                case "permission" -> {
                    String permName = arsc.resolveString(
                            androidAttr(el, "name"), "permission.name", diag);
                    String rawLevel = androidAttr(el, "protectionLevel");
                    String level = decodeProtectionLevel(rawLevel);
                    if (permName != null && !permName.isBlank()) {
                        definedPermissions.add(new DefinedPermission(permName, level));
                    }
                }
                case "application" -> applicationEl = el;
                default -> {
                }
            }
        }

        boolean debuggable = false;
        boolean allowBackup = true;
        boolean usesCleartextTraffic = targetSdk != null && targetSdk < 28;
        String applicationClassName = packageName.isEmpty() ? "android.app.Application" : packageName;
        List<ComponentRecord> components = new ArrayList<>();

        if (applicationEl != null) {
            String appNameAttr = androidAttr(applicationEl, "name");
            if (appNameAttr != null && !appNameAttr.isBlank()) {
                applicationClassName = resolveClassName(packageName, appNameAttr);
            }

            String dbgAttr = androidAttr(applicationEl, "debuggable");
            if (dbgAttr != null) {
                Boolean resolved = arsc.resolveBoolean(dbgAttr, false, "android:debuggable", diag);
                if (resolved != null) {
                    debuggable = resolved;
                }
            }

            String backupAttr = androidAttr(applicationEl, "allowBackup");
            if (backupAttr != null) {
                Boolean resolved = arsc.resolveBoolean(backupAttr, true, "android:allowBackup", diag);
                if (resolved != null) {
                    allowBackup = resolved;
                }
            }

            String cleartextAttr = androidAttr(applicationEl, "usesCleartextTraffic");
            if (cleartextAttr != null) {
                Boolean resolved = arsc.resolveBoolean(
                        cleartextAttr, usesCleartextTraffic, "android:usesCleartextTraffic", diag);
                if (resolved != null) {
                    usesCleartextTraffic = resolved;
                }
            }

            String netSecAttr = androidAttr(applicationEl, "networkSecurityConfig");
            if (netSecAttr != null && !netSecAttr.isBlank()) {
                referencedXmlPaths.addAll(arsc.resolveXmlPaths(
                        netSecAttr, "android:networkSecurityConfig", diag));
            }
            collectMetaDataXmlRefs(applicationEl, arsc, referencedXmlPaths, diag);

            NodeList appChildren = applicationEl.getChildNodes();
            for (int i = 0; i < appChildren.getLength(); i++) {
                Node child = appChildren.item(i);
                if (!(child instanceof Element compEl)) {
                    continue;
                }
                AndroidComponentType compType = mapComponentType(compEl.getTagName());
                if (compType == null) {
                    continue;
                }
                ComponentRecord record = parseComponent(
                        compEl,
                        compType,
                        "activity-alias".equals(compEl.getTagName()),
                        packageName,
                        targetSdk,
                        arsc,
                        referencedXmlPaths,
                        diag);
                if (record != null) {
                    components.add(record);
                }
            }
        }

        return new AndroidManifestModel(
                packageName,
                versionCode,
                minSdk,
                targetSdk,
                debuggable,
                allowBackup,
                usesCleartextTraffic,
                applicationClassName,
                List.copyOf(permissions),
                definedPermissions,
                components,
                List.copyOf(referencedXmlPaths),
                Map.of());
    }

    /**
     * Stage 1b decoding of extracted {@code @xml/*} binary XML files, enforcing
     * {@link AndroidSafetyLimits#MAX_DECODED_XML_BYTES} and hardened DOM parsing.
     */
    public Map<String, String> decodeExtractedXmlFiles(
            Map<String, Path> extractedXmlPaths, DexDiagnosticSink diag) throws IOException {
        Objects.requireNonNull(extractedXmlPaths, "extractedXmlPaths");
        Objects.requireNonNull(diag, "diag");

        Map<String, String> decoded = new LinkedHashMap<>();
        for (Map.Entry<String, Path> entry : extractedXmlPaths.entrySet()) {
            String apkPath = entry.getKey();
            Path filePath = entry.getValue();
            if (!Files.isRegularFile(filePath)) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        apkPath,
                        "Missing extracted XML file: " + apkPath);
                continue;
            }
            byte[] raw = Files.readAllBytes(filePath);
            byte[] xmlBytes;
            try {
                // Support both binary AXML and plain-text XML if already text
                if (isLikelyPlainXml(raw)) {
                    xmlBytes = raw;
                } else {
                    xmlBytes = BinaryXmlParser.decodeXml(raw);
                }
            } catch (RuntimeException e) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        apkPath,
                        "Failed to decode binary XML " + apkPath + ": " + e.getMessage());
                continue;
            }

            if (xmlBytes == null || xmlBytes.length > AndroidSafetyLimits.MAX_DECODED_XML_BYTES) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        apkPath,
                        "Decoded XML exceeds MAX_DECODED_XML_BYTES: " + apkPath);
                continue;
            }

            try {
                parseHardenedXml(xmlBytes);
            } catch (ParserConfigurationException | SAXException | IOException e) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        apkPath,
                        "Malformed XML in " + apkPath + ": " + e.getMessage());
                continue;
            }

            decoded.put(apkPath, new String(xmlBytes, StandardCharsets.UTF_8));
        }
        return Collections.unmodifiableMap(decoded);
    }

    /**
     * Stage 1c streaming {@code smali-dexlib2} duplicate-class pass in numeric DEX order (§4.1 step 3).
     * Retains ART first-wins ownership and releases all {@link DexFile} references before returning.
     */
    public Stage1cDuplicateResult scanStage1cDuplicateClasses(
            List<Path> canonicalDexFiles, DexDiagnosticSink diag) {
        Objects.requireNonNull(canonicalDexFiles, "canonicalDexFiles");
        Objects.requireNonNull(diag, "diag");

        Map<String, String> classToFirstDex = new LinkedHashMap<>();
        int duplicateCount = 0;

        for (Path dexPath : canonicalDexFiles) {
            String dexName = dexPath.getFileName().toString();
            DexFile dexFile;
            try {
                dexFile = DexFileFactory.loadDexFile(dexPath.toFile(), Opcodes.getDefault());
            } catch (IOException | RuntimeException e) {
                throw new ApkIntakeException(
                        ExecutionReasonCode.INVALID_INPUT,
                        DiagnosticCode.INPUT_VALIDATION_FAILED,
                        dexName,
                        "Corrupt DEX container in Stage 1c (" + dexName + "): " + e.getMessage(),
                        e);
            }

            for (ClassDef classDef : dexFile.getClasses()) {
                String dotClass = descriptorToDotClass(classDef.getType());
                String prevDex = classToFirstDex.putIfAbsent(dotClass, dexName);
                if (prevDex != null) {
                    duplicateCount++;
                    diag.emit(
                            DiagnosticCode.DEX_FRONTEND_LIFT_FAILED,
                            DiagnosticSeverity.WARNING,
                            dexName,
                            "Duplicate class " + dotClass + " in " + dexName
                                    + " shadowed by " + prevDex + " (ART first-wins)");
                }
            }
            // Drop DexFile reference promptly for GC before Stage 2
            dexFile = null;
        }

        return new Stage1cDuplicateResult(
                Collections.unmodifiableMap(classToFirstDex), duplicateCount);
    }

    private static ComponentRecord parseComponent(
            Element compEl,
            AndroidComponentType compType,
            boolean isAlias,
            String packageName,
            Integer targetSdk,
            ArscIndex arsc,
            Set<String> referencedXmlPaths,
            DexDiagnosticSink diag) {
        String rawName = arsc.resolveString(androidAttr(compEl, "name"), "component.name", diag);
        if (rawName == null || rawName.isBlank()) {
            diag.emit(
                    DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                    DiagnosticSeverity.WARNING,
                    "AndroidManifest.xml",
                    "Component <" + compEl.getTagName() + "> missing android:name");
            return null;
        }
        String className = resolveClassName(packageName, rawName);

        String targetActivity = null;
        if (isAlias) {
            String rawTarget = arsc.resolveString(
                    androidAttr(compEl, "targetActivity"), "activity-alias.targetActivity", diag);
            if (rawTarget == null || rawTarget.isBlank()) {
                diag.emit(
                        DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                        DiagnosticSeverity.WARNING,
                        "AndroidManifest.xml",
                        "<activity-alias> missing android:targetActivity: " + className);
            } else {
                targetActivity = resolveClassName(packageName, rawTarget);
            }
        }

        boolean enabled = true;
        String enabledAttr = androidAttr(compEl, "enabled");
        if (enabledAttr != null) {
            Boolean resolved = arsc.resolveBoolean(enabledAttr, true, "android:enabled", diag);
            if (resolved != null) {
                enabled = resolved;
            }
        }

        Boolean exportedExplicit = null;
        boolean exportedAttrInvalid = false;
        String exportedAttr = androidAttr(compEl, "exported");
        if (exportedAttr != null) {
            Boolean resolved = arsc.resolveBoolean(exportedAttr, false, "android:exported", diag);
            if (resolved != null) {
                exportedExplicit = resolved;
            } else {
                exportedAttrInvalid = true;
            }
        }

        List<String> intentActions = new ArrayList<>();
        boolean hasIntentFilter = false;
        NodeList children = compEl.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (!(child instanceof Element childEl)) {
                continue;
            }
            if ("intent-filter".equals(childEl.getTagName())) {
                hasIntentFilter = true;
                NodeList filterNodes = childEl.getChildNodes();
                for (int j = 0; j < filterNodes.getLength(); j++) {
                    Node fn = filterNodes.item(j);
                    if (fn instanceof Element actionEl && "action".equals(actionEl.getTagName())) {
                        String actionName = androidAttr(actionEl, "name");
                        if (actionName != null && !actionName.isBlank()) {
                            intentActions.add(actionName);
                        }
                    }
                }
            }
        }

        collectMetaDataXmlRefs(compEl, arsc, referencedXmlPaths, diag);

        boolean effectiveExported = false;
        boolean android12MissingExportedViolation = false;
        if (enabled) {
            if (exportedExplicit != null) {
                effectiveExported = exportedExplicit;
            } else if (!exportedAttrInvalid) {
                if (hasIntentFilter) {
                    if (targetSdk != null && targetSdk >= 31) {
                        android12MissingExportedViolation = true;
                    } else {
                        effectiveExported = true;
                    }
                } else if (compType == AndroidComponentType.PROVIDER
                        && targetSdk != null
                        && targetSdk < 17) {
                    effectiveExported = true;
                }
            }
        }

        String permission = arsc.resolveString(androidAttr(compEl, "permission"), "permission", diag);
        String readPermission = arsc.resolveString(
                androidAttr(compEl, "readPermission"), "readPermission", diag);
        String writePermission = arsc.resolveString(
                androidAttr(compEl, "writePermission"), "writePermission", diag);
        String authority = compType == AndroidComponentType.PROVIDER
                ? arsc.resolveString(androidAttr(compEl, "authorities"), "authorities", diag)
                : null;

        return new ComponentRecord(
                compType,
                className,
                enabled,
                exportedExplicit,
                effectiveExported,
                android12MissingExportedViolation,
                permission,
                readPermission,
                writePermission,
                List.copyOf(intentActions),
                authority,
                targetActivity);
    }

    private static void collectMetaDataXmlRefs(
            Element parent, ArscIndex arsc, Set<String> referencedXmlPaths, DexDiagnosticSink diag) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node n = children.item(i);
            if (n instanceof Element el && "meta-data".equals(el.getTagName())) {
                String resAttr = androidAttr(el, "resource");
                if (resAttr != null && !resAttr.isBlank()) {
                    String metaName = androidAttr(el, "name");
                    if (resAttr.startsWith("@xml/")
                            || resAttr.startsWith("@0x")
                            || resAttr.startsWith("@")
                            || resAttr.startsWith("res/xml")) {
                        // Only resolve if it looks like an XML ref or explicit xml path
                        if (resAttr.startsWith("@xml/") || resAttr.startsWith("res/xml")) {
                            referencedXmlPaths.addAll(arsc.resolveXmlPaths(
                                    resAttr, "meta-data[" + metaName + "]", diag));
                        } else if (!arsc.isEmpty()) {
                            List<String> maybePaths = arsc.resolveXmlPaths(
                                    resAttr, "meta-data[" + metaName + "]", diag);
                            for (String p : maybePaths) {
                                if (p.endsWith(".xml")) {
                                    referencedXmlPaths.add(p);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private static long parseLongVersionCode(
            Element manifestEl, ArscIndex arsc, DexDiagnosticSink diag) {
        String minorAttr = androidAttr(manifestEl, "versionCode");
        String majorAttr = androidAttr(manifestEl, "versionCodeMajor");
        int minor = 0;
        if (minorAttr != null) {
            Integer resolved = arsc.resolveInteger(minorAttr, "android:versionCode", diag);
            if (resolved != null) {
                minor = resolved;
            }
        }
        int major = 0;
        if (majorAttr != null) {
            Integer resolved = arsc.resolveInteger(majorAttr, "android:versionCodeMajor", diag);
            if (resolved != null) {
                major = resolved;
            }
        }
        return ((long) major << 32) | Integer.toUnsignedLong(minor);
    }

    static String decodeProtectionLevel(String rawLevel) {
        if (rawLevel == null || rawLevel.isBlank()) {
            return "normal";
        }
        String trimmed = rawLevel.trim();
        int numeric;
        try {
            if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
                numeric = Integer.parseUnsignedInt(trimmed.substring(2), 16);
            } else {
                numeric = Integer.parseInt(trimmed);
            }
        } catch (NumberFormatException e) {
            return trimmed;
        }
        int base = numeric & 0x0F;
        String baseName = switch (base) {
            case 0 -> "normal";
            case 1 -> "dangerous";
            case 2 -> "signature";
            case 3 -> "signatureOrSystem";
            default -> "unknown(" + base + ")";
        };
        List<String> flags = new ArrayList<>();
        flags.add(baseName);
        if ((numeric & 0x10) != 0) {
            flags.add("privileged");
        }
        if ((numeric & 0x20) != 0) {
            flags.add("development");
        }
        if ((numeric & 0x40) != 0) {
            flags.add("appop");
        }
        if ((numeric & 0x80) != 0) {
            flags.add("pre23");
        }
        if ((numeric & 0x100) != 0) {
            flags.add("installer");
        }
        if ((numeric & 0x200) != 0) {
            flags.add("verifier");
        }
        if ((numeric & 0x400) != 0) {
            flags.add("preinstalled");
        }
        if ((numeric & 0x800) != 0) {
            flags.add("setup");
        }
        if ((numeric & 0x1000) != 0) {
            flags.add("instant");
        }
        if ((numeric & 0x2000) != 0) {
            flags.add("runtime");
        }
        return String.join("|", flags);
    }

    static String resolveClassName(String packageName, String rawName) {
        String trimmed = rawName.trim();
        if (trimmed.startsWith(".")) {
            return packageName + trimmed;
        }
        if (trimmed.indexOf('.') < 0 && !packageName.isEmpty()) {
            return packageName + "." + trimmed;
        }
        return trimmed;
    }

    static String descriptorToDotClass(String descriptor) {
        if (descriptor != null && descriptor.startsWith("L") && descriptor.endsWith(";")) {
            return descriptor.substring(1, descriptor.length() - 1).replace('/', '.');
        }
        return descriptor == null ? "" : descriptor.replace('/', '.');
    }

    private static AndroidComponentType mapComponentType(String tagName) {
        return switch (tagName) {
            case "activity", "activity-alias" -> AndroidComponentType.ACTIVITY;
            case "service" -> AndroidComponentType.SERVICE;
            case "receiver" -> AndroidComponentType.RECEIVER;
            case "provider" -> AndroidComponentType.PROVIDER;
            default -> null;
        };
    }

    private static Document parseHardenedXml(byte[] xmlBytes)
            throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        dbf.setXIncludeAware(false);
        dbf.setExpandEntityReferences(false);
        DocumentBuilder builder = dbf.newDocumentBuilder();
        return builder.parse(new ByteArrayInputStream(xmlBytes));
    }

    private static boolean isLikelyPlainXml(byte[] raw) {
        for (byte b : raw) {
            if (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
                continue;
            }
            return b == '<';
        }
        return false;
    }

    private static String androidAttr(Element el, String localName) {
        if (el.hasAttributeNS(ANDROID_NS, localName)) {
            return el.getAttributeNS(ANDROID_NS, localName);
        }
        if (el.hasAttribute("android:" + localName)) {
            return el.getAttribute("android:" + localName);
        }
        NamedNodeMap attrs = el.getAttributes();
        for (int i = 0; i < attrs.getLength(); i++) {
            Node item = attrs.item(i);
            if (localName.equals(item.getLocalName()) || ("android:" + localName).equals(item.getNodeName())) {
                return item.getNodeValue();
            }
        }
        return null;
    }

    private static String elAttribute(Element el, String name) {
        return el.hasAttribute(name) ? el.getAttribute(name) : null;
    }

    private static ApkIntakeException fatalManifest(String message) {
        return new ApkIntakeException(
                ExecutionReasonCode.INVALID_INPUT,
                DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                "AndroidManifest.xml",
                message);
    }

    private static ApkIntakeException fatalManifest(String message, Throwable cause) {
        return new ApkIntakeException(
                ExecutionReasonCode.INVALID_INPUT,
                DiagnosticCode.APK_MANIFEST_DECODE_FAILED,
                "AndroidManifest.xml",
                message,
                cause);
    }
}
