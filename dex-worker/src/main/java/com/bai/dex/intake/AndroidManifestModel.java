package com.bai.dex.intake;

import com.bai.contract.StatusEnums.AndroidComponentType;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * Decoded Android manifest, resource-resolved attributes, exportability table, and
 * dot-delimited Tier-A / Tier-B class ownership model (§4.1 step 3).
 */
public final class AndroidManifestModel {

    /** Closed Tier-B framework/stdlib package prefixes excluded from app-owned promotion (§4.1). */
    public static final List<String> TIER_B_PREFIXES = List.of(
            "java.",
            "javax.",
            "android.",
            "dalvik.",
            "androidx.",
            "kotlin.",
            "kotlinx.",
            "android.support.",
            "com.google.android.material.",
            "org.jetbrains.");

    public record DefinedPermission(String name, String protectionLevel) {
    }

    public record ComponentRecord(
            AndroidComponentType componentType,
            String className,
            boolean enabled,
            Boolean exportedExplicit,
            boolean effectiveExported,
            boolean android12MissingExportedViolation,
            String permission,
            String readPermission,
            String writePermission,
            List<String> intentActions,
            String authority,
            String targetActivity) {
    }

    private final String packageName;
    private final long versionCode;
    private final Integer minSdk;
    private final Integer targetSdk;
    private final boolean debuggable;
    private final boolean allowBackup;
    private final boolean usesCleartextTraffic;
    private final String applicationClassName;
    private final List<String> permissions;
    private final List<DefinedPermission> definedPermissions;
    private final List<ComponentRecord> components;
    private final List<String> referencedXmlPaths;
    private final Map<String, String> decodedXmlFiles;
    private final Set<String> appOwnedPackages;
    private final List<ComponentRecord> tierBLifecycleRoots;

    public AndroidManifestModel(
            String packageName,
            long versionCode,
            Integer minSdk,
            Integer targetSdk,
            boolean debuggable,
            boolean allowBackup,
            boolean usesCleartextTraffic,
            String applicationClassName,
            List<String> permissions,
            List<DefinedPermission> definedPermissions,
            List<ComponentRecord> components,
            List<String> referencedXmlPaths,
            Map<String, String> decodedXmlFiles) {
        this.packageName = Objects.requireNonNull(packageName, "packageName");
        this.versionCode = versionCode;
        this.minSdk = minSdk;
        this.targetSdk = targetSdk;
        this.debuggable = debuggable;
        this.allowBackup = allowBackup;
        this.usesCleartextTraffic = usesCleartextTraffic;
        this.applicationClassName = applicationClassName;
        this.permissions = List.copyOf(permissions);
        this.definedPermissions = List.copyOf(definedPermissions);
        this.components = List.copyOf(components);
        this.referencedXmlPaths = List.copyOf(referencedXmlPaths);
        this.decodedXmlFiles = Collections.unmodifiableMap(decodedXmlFiles);

        Set<String> pkgs = new TreeSet<>();
        if (!packageName.isBlank() && !isTierBPrefix(packageName)) {
            pkgs.add(packageName);
        }
        if (applicationClassName != null && !applicationClassName.isBlank() && !isTierBPrefix(applicationClassName)) {
            addPackageOfClass(pkgs, applicationClassName);
        }

        List<ComponentRecord> tierBRoots = new ArrayList<>();
        for (ComponentRecord comp : components) {
            if (isTierBPrefix(comp.className())) {
                tierBRoots.add(comp);
            } else {
                addPackageOfClass(pkgs, comp.className());
            }
            if (comp.targetActivity() != null && !comp.targetActivity().isBlank()
                    && !isTierBPrefix(comp.targetActivity())) {
                addPackageOfClass(pkgs, comp.targetActivity());
            }
        }
        this.appOwnedPackages = Collections.unmodifiableSet(pkgs);
        this.tierBLifecycleRoots = List.copyOf(tierBRoots);
    }

    private static void addPackageOfClass(Set<String> pkgs, String className) {
        int lastDot = className.lastIndexOf('.');
        if (lastDot > 0) {
            String pkg = className.substring(0, lastDot);
            if (!isTierBPrefix(pkg)) {
                pkgs.add(pkg);
            }
        }
    }

    /**
     * Returns {@code true} if {@code classOrPackage} falls under the closed Tier-B framework prefixes.
     */
    public static boolean isTierBPrefix(String classOrPackage) {
        if (classOrPackage == null || classOrPackage.isBlank()) {
            return false;
        }
        for (String prefix : TIER_B_PREFIXES) {
            if (classOrPackage.startsWith(prefix)) {
                return true;
            }
            // Exact package match without trailing dot (e.g., "androidx")
            String noDot = prefix.substring(0, prefix.length() - 1);
            if (classOrPackage.equals(noDot)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Dot-delimited app-ownership check excluding Tier-B prefixes (§4.1 step 3).
     */
    public boolean isAppOwnedClass(String className) {
        if (className == null || className.isBlank() || isTierBPrefix(className)) {
            return false;
        }
        for (String pkg : appOwnedPackages) {
            if (className.equals(pkg) || className.startsWith(pkg + ".")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Tier-A DEX class check: all app-owned classes plus all classes outside Tier-B prefixes.
     */
    public boolean isTierAClass(String className) {
        if (className == null || className.isBlank()) {
            return false;
        }
        return isAppOwnedClass(className) || !isTierBPrefix(className);
    }

    /**
     * Returns all exported component records.
     */
    public List<ComponentRecord> exportedComponents() {
        return components.stream().filter(ComponentRecord::effectiveExported).toList();
    }

    /**
     * Returns exact Tier-B component roots (e.g. {@code androidx.*} providers) without promoting
     * their package prefixes into app-owned scope.
     */
    public List<ComponentRecord> tierBLifecycleRoots() {
        return tierBLifecycleRoots;
    }

    public Set<String> appOwnedPackages() {
        return appOwnedPackages;
    }

    public String packageName() {
        return packageName;
    }

    public long versionCode() {
        return versionCode;
    }

    public Integer minSdk() {
        return minSdk;
    }

    public Integer targetSdk() {
        return targetSdk;
    }

    public boolean debuggable() {
        return debuggable;
    }

    public boolean allowBackup() {
        return allowBackup;
    }

    public boolean usesCleartextTraffic() {
        return usesCleartextTraffic;
    }

    public String applicationClassName() {
        return applicationClassName;
    }

    public List<String> permissions() {
        return permissions;
    }

    public List<DefinedPermission> definedPermissions() {
        return definedPermissions;
    }

    public List<ComponentRecord> components() {
        return components;
    }

    public List<String> referencedXmlPaths() {
        return referencedXmlPaths;
    }

    public Map<String, String> decodedXmlFiles() {
        return decodedXmlFiles;
    }

    /**
     * Returns all manifest-declared lifecycle class names (unique, preserving declaration order).
     */
    public List<String> allDeclaredComponentClassNames() {
        Set<String> names = new LinkedHashSet<>();
        if (applicationClassName != null && !applicationClassName.isBlank()) {
            names.add(applicationClassName);
        }
        for (ComponentRecord comp : components) {
            names.add(comp.className());
            if (comp.targetActivity() != null && !comp.targetActivity().isBlank()) {
                names.add(comp.targetActivity());
            }
        }
        return List.copyOf(names);
    }

    public AndroidManifestModel withDecodedXmlFiles(Map<String, String> decoded) {
        return new AndroidManifestModel(
                packageName,
                versionCode,
                minSdk,
                targetSdk,
                debuggable,
                allowBackup,
                usesCleartextTraffic,
                applicationClassName,
                permissions,
                definedPermissions,
                components,
                referencedXmlPaths,
                decoded);
    }
}
