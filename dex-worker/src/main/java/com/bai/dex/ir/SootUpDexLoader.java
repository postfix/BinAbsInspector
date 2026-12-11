package com.bai.dex.ir;

import com.bai.contract.AndroidSafetyLimits;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.dex.intake.AndroidManifestModel;
import com.bai.dex.intake.DexDiagnosticSink;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import sootup.apk.frontend.ApkAnalysisInputLocation;
import sootup.apk.frontend.DexBodyInterceptors;
import sootup.callgraph.CallGraph;
import sootup.callgraph.CallGraphAlgorithm;
import sootup.callgraph.ClassHierarchyAnalysisAlgorithm;
import sootup.core.graph.BasicBlock;
import sootup.core.graph.MutableStmtGraph;
import sootup.core.inputlocation.AnalysisInputLocation;
import sootup.core.jimple.Jimple;
import sootup.core.jimple.basic.Local;
import sootup.core.jimple.common.constant.IntConstant;
import sootup.core.jimple.common.expr.AbstractInstanceInvokeExpr;
import sootup.core.jimple.common.expr.AbstractInvokeExpr;
import sootup.core.jimple.common.expr.JPhiExpr;
import sootup.core.jimple.common.stmt.InvokableStmt;
import sootup.core.jimple.common.stmt.JAssignStmt;
import sootup.core.jimple.common.stmt.Stmt;
import sootup.core.model.Body;
import sootup.core.model.SootClass;
import sootup.core.model.SootMethod;
import sootup.core.model.SourceType;
import sootup.core.signatures.MethodSignature;
import sootup.core.transform.BodyInterceptor;
import sootup.core.types.ArrayType;
import sootup.core.types.ClassType;
import sootup.core.types.PrimitiveType;
import sootup.core.types.Type;
import sootup.core.types.VoidType;
import sootup.interceptors.StaticSingleAssignmentFormer;
import sootup.interceptors.UnreachableCodeEliminator;
import sootup.interceptors.UnusedLocalEliminator;
import sootup.java.bytecode.frontend.inputlocation.JavaClassPathAnalysisInputLocation;
import sootup.java.bytecode.frontend.inputlocation.JrtFileSystemAnalysisInputLocation;
import sootup.java.core.JavaSootClass;
import sootup.java.core.views.JavaView;

/**
 * Stage 2 SootUp demand-driven DEX SSA loader & Gate A0 qualification engine (§4.2).
 *
 * <p>Loads validated canonical DEX inputs (via {@code dex-bundle.zip}, never raw untrusted APKs),
 * backed by Apache-2.0 AOSP API-35 public stubs and OpenJDK 25 {@code jrt:}. Enforces Tier A/B
 * lazy lifting, deterministic SSA statement ordinals, per-method lift failure isolation,
 * {@link AndroidSafetyLimits#MAX_DEX_METHODS}, {@link AndroidSafetyLimits#MAX_DEX_CALLGRAPH_EDGES},
 * and phantom-class synthesis diagnostics.
 */
public final class SootUpDexLoader {

    /**
     * Phase A0 deterministic statement identity key prior to {@code Identities.DexStmtId} freeze in Phase A1.
     */
    public record LiftedStmtKey(
            String dexName,
            String className,
            String methodName,
            String jniSignature,
            int stmtOrdinal,
            String stmtText) {
    }

    public record LiftedMethodResult(
            String dexName,
            String className,
            String methodName,
            String jniSignature,
            boolean tierA,
            boolean synthetic,
            List<LiftedStmtKey> statements) {
    }

    public record LoadSummary(
            JavaView view,
            int tierAClassCount,
            int tierBClassCount,
            int liftedMethodCount,
            int failedMethodCount,
            int skippedShadowedClassCount,
            int phantomNonReceiverCount,
            int phantomReceiverCount,
            List<LiftedMethodResult> liftedMethods,
            List<MethodSignature> entryMethodSignatures) {
    }

    private record ViewHandle(JavaView view, ApkAnalysisInputLocation apkLocation) {
    }

    /**
     * Builds SootUp's {@link JavaView} over {@code dexInputPath} (canonical directory containing
     * loose {@code classes*.dex} files or a {@code .dex} file), {@code aospStubsJar}, and JDK {@code jrt:}.
     */
    public JavaView openView(Path dexInputPath, Path aospStubsJar) {
        return openViewHandle(dexInputPath, aospStubsJar).view();
    }

    private ViewHandle openViewHandle(Path dexInputPath, Path aospStubsJar) {
        Objects.requireNonNull(dexInputPath, "dexInputPath");
        Objects.requireNonNull(aospStubsJar, "aospStubsJar");
        if (!Files.exists(dexInputPath)) {
            throw new IllegalArgumentException("Missing canonical DEX input: " + dexInputPath);
        }
        if (!Files.isRegularFile(aospStubsJar)) {
            throw new IllegalArgumentException("Missing AOSP API-35 stubs JAR: " + aospStubsJar);
        }

        List<BodyInterceptor> interceptors = new ArrayList<>(DexBodyInterceptors.Default.bodyInterceptors());
        boolean hasSsaFormer = interceptors.stream()
                .anyMatch(i -> i instanceof StaticSingleAssignmentFormer);
        if (!hasSsaFormer) {
            // Strip unreachable blocks and unused locals before SSA formation, and skip
            // empty/native/abstract method graphs (startingStmt == null) that SootUp 2.0.0 passes to interceptors.
            UnreachableCodeEliminator unreachableElim = new UnreachableCodeEliminator();
            UnusedLocalEliminator unusedElim = new UnusedLocalEliminator();
            StaticSingleAssignmentFormer ssaFormer = new StaticSingleAssignmentFormer();
            interceptors.add((builder, view) -> {
                if (builder.getStmtGraph().getStartingStmt() == null) {
                    return;
                }
                unreachableElim.interceptBody(builder, view);
                unusedElim.interceptBody(builder, view);
                if (builder.getStmtGraph().getStartingStmt() == null) {
                    return;
                }
                // SootUp 2.0.0's DominanceFinder only traverses normal CFG edges, so
                // StaticSingleAssignmentFormer throws on methods with @caughtexception
                // handler blocks that are unreachable via normal edges. For those methods,
                // retain DexBodyInterceptors.Default (which already splits def-use webs via
                // LocalSplitter) rather than failing the method or class lift.
                MutableStmtGraph stmtGraph = builder.getStmtGraph();
                if (allBlocksReachableViaNormalEdges(stmtGraph)) {
                    ssaFormer.interceptBody(builder, view);
                    canonicalizeSsaBody(builder);
                }
            });
        }

        ApkAnalysisInputLocation apkLocation = new ApkAnalysisInputLocation(
                dexInputPath,
                aospStubsJar.toAbsolutePath().toString(),
                Collections.unmodifiableList(interceptors));
        List<AnalysisInputLocation> locations = new ArrayList<>(3);
        locations.add(apkLocation);
        locations.add(new JavaClassPathAnalysisInputLocation(
                aospStubsJar.toAbsolutePath().toString(), SourceType.Library));
        locations.add(new JrtFileSystemAnalysisInputLocation());
        return new ViewHandle(new JavaView(locations), apkLocation);
    }

    /**
     * Loads and lifts Tier-A concrete methods into Jimple SSA with deterministic ordinals and
     * per-method failure isolation. Tier-B classes are not eagerly lifted.
     */
    public LoadSummary loadAndLiftTierA(
            Path dexInputPath,
            Path aospStubsJar,
            AndroidManifestModel manifest,
            Map<String, String> authoritativeDexOwners,
            DexDiagnosticSink diag) {
        Objects.requireNonNull(manifest, "manifest");
        Objects.requireNonNull(authoritativeDexOwners, "authoritativeDexOwners");
        Objects.requireNonNull(diag, "diag");

        ViewHandle handle = openViewHandle(dexInputPath, aospStubsJar);
        JavaView view = handle.view();

        // Enumerate only the APK input location's classes so AOSP stubs and JDK jrt: modules
        // are resolved lazily on demand rather than eagerly scanning 30k+ JDK classes.
        List<JavaSootClass> appClasses = new ArrayList<>();
        handle.apkLocation().getClassSources(view).forEach(cs -> {
            view.getClass(cs.getClassType()).ifPresent(sc -> {
                if (sc.isApplicationClass()) {
                    appClasses.add(sc);
                }
            });
        });
        appClasses.sort(Comparator.comparing(sc -> sc.getType().getFullyQualifiedName()));

        int tierAClasses = 0;
        int tierBClasses = 0;
        int liftedMethods = 0;
        int failedMethods = 0;
        int skippedShadowed = 0;
        int phantomNonReceiver = 0;
        int phantomReceiver = 0;
        boolean methodLimitEmitted = false;

        Set<String> seenClasses = new HashSet<>();
        Set<String> reportedPhantomRefs = new TreeSet<>();
        Set<String> reportedPhantomReceivers = new TreeSet<>();
        List<LiftedMethodResult> results = new ArrayList<>();
        List<MethodSignature> entrySignatures = new ArrayList<>();

        Set<String> lifecycleRootClasses = new HashSet<>(manifest.allDeclaredComponentClassNames());

        for (JavaSootClass sc : appClasses) {
            String className = sc.getType().getFullyQualifiedName();
            if (!seenClasses.add(className)) {
                skippedShadowed++;
                continue;
            }
            String dexName = authoritativeDexOwners.getOrDefault(className, "classes.dex");

            boolean isTierA = manifest.isTierAClass(className);
            boolean isExactTierBRoot = lifecycleRootClasses.contains(className);
            if (!isTierA && !isExactTierBRoot) {
                tierBClasses++;
                continue;
            }
            if (isTierA) {
                tierAClasses++;
            } else {
                tierBClasses++;
            }

            List<SootMethod> methods = new ArrayList<>(sc.getMethods());
            methods.sort(Comparator
                    .comparing(SootMethod::getName)
                    .thenComparing(m -> toJniMethodSignature(m.getSignature())));

            for (SootMethod method : methods) {
                if (isExactTierBRoot || manifest.isAppOwnedClass(className)) {
                    entrySignatures.add(method.getSignature());
                }
                if (method.isAbstract() || method.isNative() || !method.isConcrete()) {
                    continue;
                }
                if (liftedMethods >= AndroidSafetyLimits.MAX_DEX_METHODS) {
                    if (!methodLimitEmitted) {
                        methodLimitEmitted = true;
                        diag.emit(
                                DiagnosticCode.DEX_METHOD_LIMIT_EXCEEDED,
                                DiagnosticSeverity.WARNING,
                                dexName,
                                "Lifted DEX methods exceeded MAX_DEX_METHODS="
                                        + AndroidSafetyLimits.MAX_DEX_METHODS);
                    }
                    break;
                }

                String jniSig = toJniMethodSignature(method.getSignature());
                try {
                    Body body = method.getBody();
                    List<Stmt> stmts = body.getStmts();
                    List<LiftedStmtKey> keys = new ArrayList<>(stmts.size());
                    for (int ord = 0; ord < stmts.size(); ord++) {
                        Stmt stmt = stmts.get(ord);
                        keys.add(new LiftedStmtKey(
                                dexName,
                                className,
                                method.getName(),
                                jniSig,
                                ord,
                                stmt.toString()));

                        // Inspect invoke targets for phantom-class synthesis
                        if (stmt.isInvokableStmt()) {
                            InvokableStmt invokableStmt = stmt.asInvokableStmt();
                            Optional<AbstractInvokeExpr> invokeOpt = invokableStmt.getInvokeExpr();
                            if (invokeOpt.isPresent()) {
                                AbstractInvokeExpr invoke = invokeOpt.get();
                                MethodSignature targetSig = invoke.getMethodSignature();
                                String targetClass = targetSig.getDeclClassType().getFullyQualifiedName();
                                Optional<? extends SootClass> resolved = view.getClass(targetSig.getDeclClassType());
                                if (resolved.isEmpty()) {
                                    if (invoke instanceof AbstractInstanceInvokeExpr) {
                                        if (reportedPhantomReceivers.add(targetClass)) {
                                            phantomReceiver++;
                                            diag.emit(
                                                    DiagnosticCode.DEX_PHANTOM_CLASS_SYNTHESIZED,
                                                    DiagnosticSeverity.WARNING,
                                                    dexName,
                                                    "Phantom receiver class synthesized for call to "
                                                            + targetSig);
                                        }
                                    } else if (reportedPhantomRefs.add(targetClass)) {
                                        phantomNonReceiver++;
                                        diag.emit(
                                                DiagnosticCode.DEX_PHANTOM_CLASS_SYNTHESIZED,
                                                DiagnosticSeverity.INFO,
                                                dexName,
                                                "Non-receiver phantom class referenced: " + targetClass);
                                    }
                                }
                            }
                        }
                    }

                    boolean synthetic = isSyntheticMethod(method);
                    results.add(new LiftedMethodResult(
                            dexName,
                            className,
                            method.getName(),
                            jniSig,
                            isTierA,
                            synthetic,
                            Collections.unmodifiableList(keys)));
                    liftedMethods++;
                } catch (RuntimeException e) {
                    failedMethods++;
                    diag.emit(
                            DiagnosticCode.DEX_FRONTEND_LIFT_FAILED,
                            DiagnosticSeverity.WARNING,
                            dexName,
                            "SootUp SSA lift failed for " + className + "." + method.getName()
                                    + jniSig + ": " + e.getMessage());
                }
            }
        }

        return new LoadSummary(
                view,
                tierAClasses,
                tierBClasses,
                liftedMethods,
                failedMethods,
                skippedShadowed,
                phantomNonReceiver,
                phantomReceiver,
                Collections.unmodifiableList(results),
                Collections.unmodifiableList(entrySignatures));
    }

    /**
     * Builds a bounded CHA call graph over {@code entrySignatures}, enforcing
     * {@link AndroidSafetyLimits#MAX_DEX_CALLGRAPH_EDGES}.
     */
    public Map<MethodSignature, List<MethodSignature>> buildBoundedChaCallGraph(
            JavaView view,
            List<MethodSignature> entrySignatures,
            DexDiagnosticSink diag) {
        Objects.requireNonNull(view, "view");
        Objects.requireNonNull(entrySignatures, "entrySignatures");
        Objects.requireNonNull(diag, "diag");

        if (entrySignatures.isEmpty()) {
            return Map.of();
        }
        CallGraphAlgorithm cha = new ClassHierarchyAnalysisAlgorithm(view);
        CallGraph cg = cha.initialize(entrySignatures);

        Map<MethodSignature, List<MethodSignature>> edges = new LinkedHashMap<>();
        int totalEdges = 0;
        List<MethodSignature> sources = new ArrayList<>(cg.getMethodSignatures());
        sources.sort(Comparator.comparing(MethodSignature::toString));
        for (MethodSignature src : sources) {
            List<MethodSignature> targets = new ArrayList<>(cg.callTargetsFrom(src));
            targets.sort(Comparator.comparing(MethodSignature::toString));
            if (totalEdges + targets.size() > AndroidSafetyLimits.MAX_DEX_CALLGRAPH_EDGES) {
                int remaining = AndroidSafetyLimits.MAX_DEX_CALLGRAPH_EDGES - totalEdges;
                if (remaining > 0) {
                    edges.put(src, List.copyOf(targets.subList(0, remaining)));
                }
                diag.emit(
                        DiagnosticCode.DEX_CALLGRAPH_EDGE_LIMIT_EXCEEDED,
                        DiagnosticSeverity.WARNING,
                        null,
                        "CHA call graph exceeded MAX_DEX_CALLGRAPH_EDGES="
                                + AndroidSafetyLimits.MAX_DEX_CALLGRAPH_EDGES);
                break;
            }
            edges.put(src, List.copyOf(targets));
            totalEdges += targets.size();
        }
        return Collections.unmodifiableMap(edges);
    }

    /**
     * Converts a SootUp {@link MethodSignature} into standard JVM JNI descriptor format, e.g.
     * {@code (Ljava/lang/String;I)V}.
     */
    public static String toJniMethodSignature(MethodSignature sig) {
        Objects.requireNonNull(sig, "sig");
        StringBuilder sb = new StringBuilder();
        sb.append('(');
        for (Type paramType : sig.getParameterTypes()) {
            appendJniType(sb, paramType);
        }
        sb.append(')');
        appendJniType(sb, sig.getType());
        return sb.toString();
    }

    private static boolean allBlocksReachableViaNormalEdges(MutableStmtGraph graph) {
        Stmt start = graph.getStartingStmt();
        if (start == null) {
            return false;
        }
        BasicBlock<?> startBlock = graph.getBlockOf(start);
        Set<BasicBlock<?>> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        Deque<BasicBlock<?>> queue = new ArrayDeque<>();
        visited.add(startBlock);
        queue.add(startBlock);
        while (!queue.isEmpty()) {
            BasicBlock<?> cur = queue.removeFirst();
            for (BasicBlock<?> succ : cur.getSuccessors()) {
                if (visited.add(succ)) {
                    queue.addLast(succ);
                }
            }
        }
        return visited.size() == graph.getBlocks().size();
    }

    /**
     * Canonicalizes SootUp's {@link StaticSingleAssignmentFormer} output so phi-statement order,
     * phi argument order, and {@code <base>#<n>} SSA suffixes are 100% deterministic across runs
     * (working around internal {@code HashMap}/{@code HashSet} iteration in SootUp 2.0.0).
     */
    private static void canonicalizeSsaBody(Body.BodyBuilder builder) {
        MutableStmtGraph graph = builder.getStmtGraph();
        if (graph.getStartingStmt() == null) {
            return;
        }

        // 1. Sort any contiguous run of leading phi statements in each basic block by base local name.
        List<BasicBlock<?>> blocks = new ArrayList<>(graph.getBlocks());
        int swapSeq = 0;
        for (BasicBlock<?> block : blocks) {
            List<Stmt> blockStmts = block.getStmts();
            List<JAssignStmt> phis = new ArrayList<>();
            for (Stmt stmt : blockStmts) {
                if (stmt instanceof JAssignStmt assign && assign.getRightOp() instanceof JPhiExpr) {
                    phis.add(assign);
                } else {
                    break;
                }
            }
            if (phis.size() < 2) {
                continue;
            }
            List<JAssignStmt> sortedPhis = new ArrayList<>(phis);
            sortedPhis.sort(Comparator
                    .comparing((JAssignStmt a) -> baseLocalName(a.getLeftOp().toString()))
                    .thenComparing(a -> a.getLeftOp().getType().toString()));
            if (phis.equals(sortedPhis)) {
                continue;
            }
            List<Stmt> placeholders = new ArrayList<>(phis.size());
            for (JAssignStmt orig : phis) {
                Stmt placeholder = Jimple.newAssignStmt(
                        Jimple.newLocal("__bai_phi_swap_" + swapSeq++, orig.getLeftOp().getType()),
                        IntConstant.getInstance(swapSeq),
                        orig.getPositionInfo());
                graph.replaceNode(orig, placeholder);
                placeholders.add(placeholder);
            }
            for (int i = 0; i < placeholders.size(); i++) {
                graph.replaceNode(placeholders.get(i), sortedPhis.get(i));
            }
        }

        // 2. Canonicalize JPhiExpr argument order by predecessor block head ordinal + base local name.
        List<Stmt> orderedStmts = builder.getStmts();
        IdentityHashMap<Stmt, Integer> stmtOrdinals = new IdentityHashMap<>(orderedStmts.size());
        for (int i = 0; i < orderedStmts.size(); i++) {
            stmtOrdinals.put(orderedStmts.get(i), i);
        }
        for (Stmt stmt : orderedStmts) {
            if (stmt instanceof JAssignStmt assign && assign.getRightOp() instanceof JPhiExpr phi) {
                List<Local> origArgs = phi.getArgs();
                if (origArgs.size() < 2) {
                    continue;
                }
                List<Local> sortedArgs = new ArrayList<>(origArgs);
                sortedArgs.sort(Comparator
                        .comparingInt((Local arg) -> {
                            BasicBlock<?> pred = phi.getBlock(arg);
                            if (pred == null || pred.getStmts().isEmpty()) {
                                return Integer.MAX_VALUE;
                            }
                            return stmtOrdinals.getOrDefault(pred.getHead(), Integer.MAX_VALUE);
                        })
                        .thenComparing(arg -> baseLocalName(arg.getName()))
                        .thenComparing(Local::getName));
                if (!origArgs.equals(sortedArgs)) {
                    graph.replaceNode(assign, assign.withRValue(phi.withArgs(sortedArgs)));
                }
            }
        }

        // 3. Deterministically renumber <base>#<digits> SSA locals in canonical statement order.
        List<Stmt> canonicalStmts = builder.getStmts();
        Map<Local, Local> targetRename = new LinkedHashMap<>();
        int nextSsaIdx = 0;
        for (Stmt stmt : canonicalStmts) {
            Optional<sootup.core.jimple.basic.LValue> defOpt = stmt.getDef();
            if (defOpt.isPresent() && defOpt.get() instanceof Local defLocal) {
                String base = ssaBaseNameOrNull(defLocal.getName());
                if (base != null && !targetRename.containsKey(defLocal)) {
                    String canonName = base + "#" + nextSsaIdx++;
                    if (!canonName.equals(defLocal.getName())) {
                        targetRename.put(defLocal, Jimple.newLocal(canonName, defLocal.getType()));
                    } else {
                        targetRename.put(defLocal, defLocal);
                    }
                }
            }
        }

        Map<Local, Local> actualRenames = new LinkedHashMap<>();
        for (Map.Entry<Local, Local> e : targetRename.entrySet()) {
            if (!e.getKey().equals(e.getValue())) {
                actualRenames.put(e.getKey(), e.getValue());
            }
        }
        if (actualRenames.isEmpty()) {
            return;
        }

        // Two-phase rename via unique temporary locals to avoid name collisions when indices swap.
        Map<Local, Local> toTemp = new LinkedHashMap<>(actualRenames.size());
        Map<Local, Local> fromTemp = new LinkedHashMap<>(actualRenames.size());
        int tmpIdx = 0;
        for (Map.Entry<Local, Local> e : actualRenames.entrySet()) {
            Local temp = Jimple.newLocal("__bai_ssa_tmp_" + tmpIdx++, e.getKey().getType());
            toTemp.put(e.getKey(), temp);
            fromTemp.put(temp, e.getValue());
        }
        applyLocalRenames(builder, toTemp);
        applyLocalRenames(builder, fromTemp);
    }

    private static void applyLocalRenames(Body.BodyBuilder builder, Map<Local, Local> renames) {
        MutableStmtGraph graph = builder.getStmtGraph();
        for (Map.Entry<Local, Local> e : renames.entrySet()) {
            Local oldLocal = e.getKey();
            Local newLocal = e.getValue();
            if (builder.getLocals().contains(oldLocal)) {
                builder.replaceLocal(oldLocal, newLocal);
            }
            // Ensure JPhiExpr args and argToBlockMap are also updated if withNewUse skipped phi expressions.
            for (Stmt stmt : new ArrayList<>(graph.getNodes())) {
                if (stmt instanceof JAssignStmt assign && assign.getRightOp() instanceof JPhiExpr phi) {
                    if (!phi.getArgs().contains(oldLocal)) {
                        continue;
                    }
                    List<Local> updatedArgs = new ArrayList<>(phi.getArgs().size());
                    for (Local arg : phi.getArgs()) {
                        updatedArgs.add(arg.equals(oldLocal) ? newLocal : arg);
                    }
                    Map<Local, BasicBlock<?>> updatedMap = new HashMap<>();
                    for (Map.Entry<Local, BasicBlock<?>> mapEntry : phi.getArgToBlockMap().entrySet()) {
                        Local key = mapEntry.getKey().equals(oldLocal) ? newLocal : mapEntry.getKey();
                        updatedMap.put(key, mapEntry.getValue());
                    }
                    graph.replaceNode(assign, assign.withRValue(new JPhiExpr(updatedArgs, updatedMap)));
                }
            }
        }
    }

    private static String ssaBaseNameOrNull(String localName) {
        int hash = localName.lastIndexOf('#');
        if (hash <= 0 || hash == localName.length() - 1) {
            return null;
        }
        for (int i = hash + 1; i < localName.length(); i++) {
            char c = localName.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
        }
        return localName.substring(0, hash);
    }

    private static String baseLocalName(String localName) {
        String base = ssaBaseNameOrNull(localName);
        return base != null ? base : localName;
    }

    private static void appendJniType(StringBuilder sb, Type type) {
        switch (type) {
            case VoidType ignored -> sb.append('V');
            case PrimitiveType.BooleanType ignored -> sb.append('Z');
            case PrimitiveType.ByteType ignored -> sb.append('B');
            case PrimitiveType.ShortType ignored -> sb.append('S');
            case PrimitiveType.CharType ignored -> sb.append('C');
            case PrimitiveType.IntType ignored -> sb.append('I');
            case PrimitiveType.LongType ignored -> sb.append('J');
            case PrimitiveType.FloatType ignored -> sb.append('F');
            case PrimitiveType.DoubleType ignored -> sb.append('D');
            case ArrayType arr -> {
                for (int i = 0; i < arr.getDimension(); i++) {
                    sb.append('[');
                }
                appendJniType(sb, arr.getBaseType());
            }
            case ClassType cls -> sb.append('L')
                    .append(cls.getFullyQualifiedName().replace('.', '/'))
                    .append(';');
            default -> {
                String name = type.toString();
                sb.append('L').append(name.replace('.', '/')).append(';');
            }
        }
    }

    private static boolean isSyntheticMethod(SootMethod method) {
        return method.getName().contains("$")
                || method.getModifiers().stream().anyMatch(m -> "SYNTHETIC".equalsIgnoreCase(m.name()));
    }
}
