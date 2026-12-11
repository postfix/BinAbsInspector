package com.bai.contract;

import com.bai.contract.AnalysisConfig.EntryPoint;
import com.bai.contract.AnalysisConfig.SliceRequestSpec;
import com.bai.contract.AnalysisReport.CapabilityStatus;
import com.bai.contract.AnalysisReport.CheckerResultEntry;
import com.bai.contract.AnalysisReport.DependenciesSection;
import com.bai.contract.AnalysisReport.Diagnostic;
import com.bai.contract.AnalysisReport.EntryAssumptions;
import com.bai.contract.AnalysisReport.ExecutionSummary;
import com.bai.contract.AnalysisReport.NativeObligation;
import com.bai.contract.AnalysisReport.NativeSection;
import com.bai.contract.AnalysisReport.Observation;
import com.bai.contract.AnalysisReport.ResolvedEntry;
import com.bai.contract.AnalysisReport.Resources;
import com.bai.contract.AnalysisReport.ScopeSection;
import com.bai.contract.AnalysisReport.SliceEdge;
import com.bai.contract.AnalysisReport.SliceResultEntry;
import com.bai.contract.ContractValidator.ContractValidationException;
import com.bai.contract.DoctorReport.ProfileImageStatus;
import com.bai.contract.Identities.ContextId;
import com.bai.contract.Identities.FunctionId;
import com.bai.contract.Identities.HighPcodeOpId;
import com.bai.contract.Identities.HighVarnodeId;
import com.bai.contract.Identities.LocationId;
import com.bai.contract.Identities.NativeInstrId;
import com.bai.contract.Identities.NativeOpId;
import com.bai.contract.Identities.ScopeId;
import com.bai.contract.Identities.SliceMemberId;
import com.bai.contract.Identities.SliceSeedOrMember;
import com.bai.contract.ProfileManifest.AnalysisSettings;
import com.bai.contract.ProfileManifest.LimitsSettings;
import com.bai.contract.RuntimePins.Pin;
import com.bai.contract.SliceSeedSelector.DecompilerOpSeed;
import com.bai.contract.SliceSeedSelector.DecompilerVarnodeSeed;
import com.bai.contract.SliceSeedSelector.NativeOpSeed;
import com.bai.contract.StatusEnums.CallerMemoryAssumption;
import com.bai.contract.StatusEnums.CapabilityId;
import com.bai.contract.StatusEnums.ComponentAssessment;
import com.bai.contract.StatusEnums.CorrespondenceStatus;
import com.bai.contract.StatusEnums.DependencyKind;
import com.bai.contract.StatusEnums.DiagnosticCode;
import com.bai.contract.StatusEnums.DiagnosticSeverity;
import com.bai.contract.StatusEnums.EntryMode;
import com.bai.contract.StatusEnums.EntryRegistersAssumption;
import com.bai.contract.StatusEnums.EvidenceKind;
import com.bai.contract.StatusEnums.ExecutionOutcome;
import com.bai.contract.StatusEnums.ExecutionReasonCode;
import com.bai.contract.StatusEnums.FactOrigin;
import com.bai.contract.StatusEnums.NativeObligationId;
import com.bai.contract.StatusEnums.ObligationStatus;
import com.bai.contract.StatusEnums.OverallAssessment;
import com.bai.contract.StatusEnums.QualificationStatus;
import com.bai.contract.StatusEnums.SliceDirection;
import com.bai.contract.StatusEnums.SliceRelations;
import com.bai.contract.StatusEnums.StackPointerAssumption;
import com.bai.contract.StatusEnums.WritableGlobalsAssumption;
import com.bai.contract.VersionReport.ProfileEntry;
import com.fasterxml.jackson.databind.JsonNode;
import com.networknt.schema.Error;
import com.networknt.schema.InputFormat;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.Assert;
import org.junit.Test;

/**
 * Gate G2a unit, schema self-validation, and cross-field contract tests for {@code :contract}.
 */
public class ContractValidatorTest {

    private static final String PROFILE_SCHEMA = "schemas/profile-manifest-v1.schema.json";
    private static final String CONFIG_SCHEMA = "schemas/analysis-config-v1.schema.json";
    private static final String CANDIDATE_SCHEMA = "schemas/worker-candidate-v1.schema.json";
    private static final String REPORT_SCHEMA = "schemas/analysis-report-v1.schema.json";

    private static final SchemaRegistry SCHEMA_REGISTRY =
            SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);

    private static List<Error> validateSchema(String schemaResource, String json) {
        Schema schema = SCHEMA_REGISTRY.getSchema(SchemaLocation.of("classpath:" + schemaResource));
        return schema.validate(json, InputFormat.JSON);
    }

    private static void assertSchemaValid(String schemaResource, String json) {
        List<Error> errors = validateSchema(schemaResource, json);
        Assert.assertTrue("Expected zero schema errors for " + schemaResource + ", got: " + errors,
                errors.isEmpty());
    }

    private static void assertSchemaInvalid(String schemaResource, String json) {
        List<Error> errors = validateSchema(schemaResource, json);
        Assert.assertFalse("Expected schema validation failure for " + schemaResource, errors.isEmpty());
    }

    private static List<NativeObligation> allSatisfiedObligations() {
        List<NativeObligation> list = new ArrayList<>();
        for (NativeObligationId id : NativeObligationId.values()) {
            list.add(new NativeObligation(id, ObligationStatus.SATISFIED, List.of()));
        }
        return list;
    }

    private static List<NativeObligation> allNotEvaluatedObligations() {
        List<NativeObligation> list = new ArrayList<>();
        for (NativeObligationId id : NativeObligationId.values()) {
            list.add(new NativeObligation(id, ObligationStatus.NOT_EVALUATED, List.of()));
        }
        return list;
    }

    private static List<CapabilityStatus> allCapabilitiesNotRequired() {
        List<CapabilityStatus> list = new ArrayList<>();
        for (CapabilityId id : CapabilityId.values()) {
            list.add(new CapabilityStatus(
                    id, true, false, "unrequested", ComponentAssessment.NOT_EVALUATED, List.of()));
        }
        return list;
    }

    private static AnalysisConfig buildMaterializedElfConfig() {
        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig raw = StrictJsonCodec.readValue("""
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x401000" },
                  "checker_ids": ["memory_corruption"]
                }
                """, AnalysisConfig.class);
        return ContractValidator.validateAndMaterializeConfig(raw, elf);
    }

    private static WorkerCandidate buildCompleteCandidate() {
        FunctionId fn = new FunctionId("ram", "0x401000");
        NativeOpId op = new NativeOpId("ram", "0x401010", 0);
        NativeOpId op2 = new NativeOpId("ram", "0x401014", 1);
        NativeInstrId instr = new NativeInstrId("ram", "0x401010");
        ContextId ctx = new ContextId(fn, List.of("0x400500"));
        HighPcodeOpId highOp = new HighPcodeOpId(
                fn, "0x401010", 12, 0, CorrespondenceStatus.VERIFIED_EXACT, List.of(op));
        HighVarnodeId highVn = new HighVarnodeId(fn, "register", "0x0", 8, highOp, 42);
        String diagId = StatusEnums.computeDiagnosticId(
                DiagnosticCode.NON_TERMINATING_LOOP, ScopeId.function(fn), instr, "loop info");
        String evidenceKey = StatusEnums.computeCanonicalEvidenceKey(
                op, ctx, EvidenceKind.OBSERVATION, "CWE-476", "NULL_DEREF");
        String obsId = StatusEnums.computeObservationId("memory_corruption", "1.0.0", evidenceKey);
        String artifactSha = "a".repeat(64);
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);
        String snapshotId = StatusEnums.computeImportSnapshotId(artifactSha, manifestSha, "12.2_PUBLIC_20261016");

        List<CapabilityStatus> caps = new ArrayList<>();
        for (CapabilityId id : CapabilityId.values()) {
            boolean req = id == CapabilityId.S01 || id == CapabilityId.S03 || id == CapabilityId.S06;
            caps.add(new CapabilityStatus(
                    id,
                    true,
                    req,
                    req ? "1 function slice" : "unrequested",
                    req ? ComponentAssessment.COMPLETE : ComponentAssessment.NOT_EVALUATED,
                    List.of()));
        }

        return new WorkerCandidate(
                1,
                "12.2_PUBLIC_20261016",
                snapshotId,
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED),
                new ScopeSection(
                        new EntryPoint("ram", "0x401000"),
                        new ResolvedEntry(fn, "0x401000", 4096L),
                        ProfileManifest.PROFILE_ELF64,
                        new EntryAssumptions(
                                EntryMode.GENERIC,
                                EntryRegistersAssumption.TOP,
                                CallerMemoryAssumption.TOP,
                                WritableGlobalsAssumption.TOP,
                                StackPointerAssumption.LOCAL_BASE),
                        List.of("memory_corruption")),
                new NativeSection(
                        OverallAssessment.COMPLETE,
                        allSatisfiedObligations(),
                        List.of("COPY", "INT_ADD"),
                        List.of("COPY", "INT_ADD"),
                        2,
                        2,
                        0),
                new DependenciesSection(OverallAssessment.COMPLETE, caps),
                List.of(new SliceResultEntry(
                        "s1",
                        op,
                        SliceDirection.BACKWARD,
                        SliceRelations.DATA,
                        ScopeId.function(fn),
                        ComponentAssessment.COMPLETE,
                        List.of(op, op2, highOp, highVn),
                        List.of(new SliceEdge(
                                0,
                                1,
                                DependencyKind.DATA_REG,
                                FactOrigin.NATIVE_CONTEXT_SENSITIVE,
                                ScopeId.function(fn),
                                QualificationStatus.QUALIFIED,
                                List.of())),
                        List.of())),
                List.of(new CheckerResultEntry(
                        "memory_corruption",
                        "1.0.0",
                        ComponentAssessment.COMPLETE,
                        "frame-bounds-only for Local slots",
                        List.of(),
                        List.of(new Observation(
                                obsId,
                                EvidenceKind.OBSERVATION,
                                "CWE-476",
                                op,
                                ctx,
                                evidenceKey,
                                "Null pointer dereference",
                                List.of())))),
                List.of(new Diagnostic(
                        diagId,
                        DiagnosticCode.NON_TERMINATING_LOOP,
                        DiagnosticSeverity.INFO,
                        "loop info",
                        ScopeId.function(fn),
                        instr))
        );
    }

    @Test
    public void testEmbeddedProfileManifestsSelfValidateAgainstDraft202012Schema() {
        List<String> expectedCheckers = List.of(
                "memory_corruption",
                "integer_overflow_underflow",
                "cwe190_alloc_pattern",
                "cwe134",
                "cwe467",
                "cwe676",
                "cwe78",
                "cwe367",
                "cwe426",
                "cwe732",
                "benign_arithmetic_property");

        Assert.assertEquals(4, ProfileManifest.embeddedProfileIds().size());
        Assert.assertEquals(ProfileManifest.PROFILE_DARWIN_ARM64, ProfileManifest.embeddedProfileIds().get(0));
        for (String profileId : ProfileManifest.embeddedProfileIds()) {
            byte[] rawBytes = ProfileManifest.embeddedManifestBytes(profileId);
            String rawJson = new String(rawBytes, StandardCharsets.UTF_8);
            assertSchemaValid(PROFILE_SCHEMA, rawJson);

            ProfileManifest manifest = ProfileManifest.loadEmbedded(profileId);
            Assert.assertEquals(1, manifest.schemaVersion());
            Assert.assertEquals(profileId, manifest.profileId());
            Assert.assertEquals(expectedCheckers, manifest.registeredCheckerIds());
            Assert.assertFalse(rawJson.contains("oci_image_ref"));
            Assert.assertFalse(rawJson.contains("decompiler_checker_ids"));

            String sha = ProfileManifest.embeddedManifestSha256(profileId);
            Assert.assertTrue(sha.matches("^[0-9a-f]{64}$"));
            Assert.assertEquals(sha, StrictJsonCodec.sha256Hex(rawBytes));
        }

        ProfileManifest darwin = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_DARWIN_ARM64);
        Assert.assertEquals("MACHO64", darwin.targetFormat());
        Assert.assertEquals("Mac OS X Mach-O", darwin.ghidraLoader());
        Assert.assertEquals("AARCH64:LE:64:AppleSilicon", darwin.ghidraLanguage());
        Assert.assertEquals("default", darwin.ghidraCspec());
        Assert.assertEquals(8, darwin.pointerBytes());
        Assert.assertTrue(darwin.analyzersEnabled().contains("Mach-O Function Starts"));
        Assert.assertTrue(darwin.analyzersDisabled().isEmpty());

        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        Assert.assertEquals(8, elf.pointerBytes());
        Assert.assertEquals("gcc", elf.ghidraCspec());
        Assert.assertTrue(elf.analyzersEnabled().contains("ELF Scalar Operand References"));

        ProfileManifest pe64 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE64);
        Assert.assertEquals(8, pe64.pointerBytes());
        Assert.assertEquals("windows", pe64.ghidraCspec());
        Assert.assertTrue(pe64.analyzersEnabled().contains("WindowsResourceReference"));

        ProfileManifest pe32 = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_PE32);
        Assert.assertEquals(4, pe32.pointerBytes());
        Assert.assertEquals("windows", pe32.ghidraCspec());
        Assert.assertTrue(pe32.analyzersEnabled().contains("X86 Function Callee Purge"));

        Assert.assertThrows(IllegalArgumentException.class, () -> ProfileManifest.loadEmbedded("unknown-profile"));
        Assert.assertThrows(IllegalArgumentException.class, () -> ProfileManifest.embeddedManifestBytes(null));
    }

    @Test
    public void testProfileManifestSchemaRejectsOciImageRefAndDecompilerCheckers() {
        String baseJson = new String(
                ProfileManifest.embeddedManifestBytes(ProfileManifest.PROFILE_ELF64),
                StandardCharsets.UTF_8);
        String withOci = baseJson.substring(0, baseJson.lastIndexOf('}'))
                + ",\"oci_image_ref\":\"localhost/bai:latest\"}";
        assertSchemaInvalid(PROFILE_SCHEMA, withOci);

        String withDecompCheckers = baseJson.substring(0, baseJson.lastIndexOf('}'))
                + ",\"decompiler_checker_ids\":[\"cwe78\"]}";
        assertSchemaInvalid(PROFILE_SCHEMA, withDecompCheckers);
    }

    @Test
    public void testAnalysisConfigSchemaValidationAndMaterialization() {
        String minimalJson = """
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x401000" },
                  "checker_ids": ["memory_corruption"]
                }
                """;
        assertSchemaValid(CONFIG_SCHEMA, minimalJson);

        String fullJson = """
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x401000" },
                  "entry_mode": "C_MAIN",
                  "checker_ids": ["memory_corruption", "benign_arithmetic_property"],
                  "slice_requests": [
                    {
                      "request_id": "req-1",
                      "seed": {
                        "kind": "NATIVE_OP_SEED",
                        "space": "ram",
                        "instr_offset_hex": "0x401020",
                        "op_ordinal": 1
                      },
                      "direction": "BACKWARD",
                      "relations": "BOTH",
                      "scope": {
                        "kind": "CONTEXT",
                        "context_id": {
                          "function_id": { "kind": "FUNCTION", "space": "ram", "entry_offset_hex": "0x401000" },
                          "call_string_hex": ["0x400500"]
                        }
                      },
                      "work_budget": 5000
                    },
                    {
                      "request_id": "req-2",
                      "seed": {
                        "kind": "DECOMPILER_VARNODE_SEED",
                        "function_id": { "kind": "FUNCTION", "space": "ram", "entry_offset_hex": "0x401000" },
                        "space": "stack",
                        "offset_hex": "0x10",
                        "size": 8,
                        "unique_id": 7
                      },
                      "direction": "FORWARD",
                      "relations": "DATA",
                      "scope": {
                        "kind": "DECOMPILER_LOCAL",
                        "function_id": { "kind": "FUNCTION", "space": "ram", "entry_offset_hex": "0x401000" }
                      }
                    }
                  ],
                  "analysis": { "k": 32, "enable_z3": false },
                  "limits": { "wall_time_ms": 120000 }
                }
                """;
        assertSchemaValid(CONFIG_SCHEMA, fullJson);

        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        AnalysisConfig parsedFull = StrictJsonCodec.readValue(fullJson, AnalysisConfig.class);
        AnalysisConfig effective = ContractValidator.validateAndMaterializeConfig(parsedFull, elf);

        Assert.assertEquals(EntryMode.C_MAIN, effective.entryMode());
        Assert.assertEquals(32, effective.analysis().k().intValue());
        Assert.assertEquals(3, effective.analysis().callStringK().intValue());
        Assert.assertFalse(effective.analysis().enableZ3());
        Assert.assertEquals(120000L, effective.limits().wallTimeMs().longValue());
        Assert.assertEquals(33554432L, effective.limits().artifactBytes().longValue());
        Assert.assertEquals(5000, effective.sliceRequests().get(0).workBudget().intValue());
        Assert.assertEquals(250000, effective.sliceRequests().get(1).workBudget().intValue());

        assertSchemaInvalid(CONFIG_SCHEMA, """
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x00401000" },
                  "checker_ids": []
                }
                """);
        assertSchemaInvalid(CONFIG_SCHEMA, """
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x401000" },
                  "checker_ids": [],
                  "unknown_field": true
                }
                """);
    }

    @Test
    public void testCanonicalConfigSha256DeterministicAndOrderInvariant() {
        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        String jsonA = """
                {
                  "schema_version": 1,
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "entry": { "space": "ram", "offset": "0x401000" },
                  "checker_ids": ["memory_corruption"],
                  "analysis": { "k": 50, "call_string_k": 3 }
                }
                """;
        String jsonB = """
                {
                  "checker_ids": [ "memory_corruption" ],
                  "analysis": { "call_string_k": 3, "k": 50, "enable_z3": true },
                  "entry": { "offset": "0x401000", "space": "ram" },
                  "entry_mode": "GENERIC",
                  "profile_id": "linux-x86_64-elf-sysv-v1",
                  "schema_version": 1
                }
                """;
        AnalysisConfig effA = ContractValidator.validateAndMaterializeConfig(
                StrictJsonCodec.readValue(jsonA, AnalysisConfig.class), elf);
        AnalysisConfig effB = ContractValidator.validateAndMaterializeConfig(
                StrictJsonCodec.readValue(jsonB, AnalysisConfig.class), elf);

        String shaA = ContractValidator.computeConfigSha256(effA);
        String shaB = ContractValidator.computeConfigSha256(effB);
        Assert.assertEquals(shaA, shaB);
        Assert.assertTrue(shaA.matches("^[0-9a-f]{64}$"));

        String canonicalJson = StrictJsonCodec.writeCanonicalJson(effA);
        Assert.assertFalse(canonicalJson.contains(" "));
        Assert.assertFalse(canonicalJson.contains("\n"));

        AnalysisConfig changed = ContractValidator.validateAndMaterializeConfig(
                StrictJsonCodec.readValue("""
                        {
                          "schema_version": 1,
                          "profile_id": "linux-x86_64-elf-sysv-v1",
                          "entry": { "space": "ram", "offset": "0x401000" },
                          "checker_ids": ["memory_corruption"],
                          "analysis": { "k": 51 }
                        }
                        """, AnalysisConfig.class), elf);
        Assert.assertNotEquals(shaA, ContractValidator.computeConfigSha256(changed));
    }

    @Test
    public void testStrictJsonCodecRejectsDuplicateUnknownAndCoercedInputs() {
        String dupTop = "{\"schema_version\":1,\"schema_version\":1,\"profile_id\":\"p\","
                + "\"entry\":{\"space\":\"ram\",\"offset\":\"0x0\"},\"checker_ids\":[]}";
        Assert.assertThrows(IllegalArgumentException.class,
                () -> StrictJsonCodec.readValue(dupTop, AnalysisConfig.class));
        Assert.assertThrows(IllegalArgumentException.class, () -> StrictJsonCodec.readTree(dupTop));

        String dupNested = "{\"schema_version\":1,\"profile_id\":\"p\","
                + "\"entry\":{\"space\":\"ram\",\"space\":\"ram\",\"offset\":\"0x0\"},\"checker_ids\":[]}";
        Assert.assertThrows(IllegalArgumentException.class,
                () -> StrictJsonCodec.readValue(dupNested, AnalysisConfig.class));

        String unknownProp = "{\"schema_version\":1,\"profile_id\":\"p\",\"extra\":1,"
                + "\"entry\":{\"space\":\"ram\",\"offset\":\"0x0\"},\"checker_ids\":[]}";
        Assert.assertThrows(IllegalArgumentException.class,
                () -> StrictJsonCodec.readValue(unknownProp, AnalysisConfig.class));

        String strToInt = "{\"schema_version\":\"1\",\"profile_id\":\"p\","
                + "\"entry\":{\"space\":\"ram\",\"offset\":\"0x0\"},\"checker_ids\":[]}";
        Assert.assertThrows(IllegalArgumentException.class,
                () -> StrictJsonCodec.readValue(strToInt, AnalysisConfig.class));

        String strToBool = "{\"schema_version\":1,\"profile_id\":\"p\","
                + "\"entry\":{\"space\":\"ram\",\"offset\":\"0x0\"},\"checker_ids\":[],"
                + "\"analysis\":{\"enable_z3\":\"true\"}}";
        Assert.assertThrows(IllegalArgumentException.class,
                () -> StrictJsonCodec.readValue(strToBool, AnalysisConfig.class));

        String intToBool = "{\"schema_version\":1,\"profile_id\":\"p\","
                + "\"entry\":{\"space\":\"ram\",\"offset\":\"0x0\"},\"checker_ids\":[],"
                + "\"analysis\":{\"enable_z3\":1}}";
        Assert.assertThrows(IllegalArgumentException.class,
                () -> StrictJsonCodec.readValue(intToBool, AnalysisConfig.class));

        String intToStr = "{\"schema_version\":1,\"profile_id\":123,"
                + "\"entry\":{\"space\":\"ram\",\"offset\":\"0x0\"},\"checker_ids\":[]}";
        Assert.assertThrows(IllegalArgumentException.class,
                () -> StrictJsonCodec.readValue(intToStr, AnalysisConfig.class));

        String floatToInt = "{\"schema_version\":1.5,\"profile_id\":\"p\","
                + "\"entry\":{\"space\":\"ram\",\"offset\":\"0x0\"},\"checker_ids\":[]}";
        Assert.assertThrows(IllegalArgumentException.class,
                () -> StrictJsonCodec.readValue(floatToInt, AnalysisConfig.class));
    }

    @Test
    public void testCrossFieldConfigRejections() {
        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        FunctionId fn = new FunctionId("ram", "0x401000");
        EntryPoint entry = new EntryPoint("ram", "0x401000");

        // DECOMPILER_LOCAL + CONTROL and BOTH
        for (SliceRelations rel : List.of(SliceRelations.CONTROL, SliceRelations.BOTH)) {
            AnalysisConfig cfg = new AnalysisConfig(
                    1, elf.profileId(), entry, null, List.of(),
                    List.of(new SliceRequestSpec(
                            "s1",
                            new DecompilerOpSeed(fn, "0x401010", 1, 0),
                            SliceDirection.BACKWARD,
                            rel,
                            ScopeId.decompilerLocal(fn),
                            null)),
                    null, null);
            Assert.assertThrows(ContractValidationException.class,
                    () -> ContractValidator.validateAndMaterializeConfig(cfg, elf));
        }

        // Static seed / scope namespace mismatches
        AnalysisConfig nativeSeedInDecompScope = new AnalysisConfig(
                1, elf.profileId(), entry, null, List.of(),
                List.of(new SliceRequestSpec(
                        "s1",
                        new NativeOpSeed("ram", "0x401010", 0),
                        SliceDirection.BACKWARD,
                        SliceRelations.DATA,
                        ScopeId.decompilerLocal(fn),
                        null)),
                null, null);
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(nativeSeedInDecompScope, elf));

        AnalysisConfig decompSeedInNativeScope = new AnalysisConfig(
                1, elf.profileId(), entry, null, List.of(),
                List.of(new SliceRequestSpec(
                        "s1",
                        new DecompilerVarnodeSeed(fn, "stack", "0x8", 8, 1),
                        SliceDirection.BACKWARD,
                        SliceRelations.DATA,
                        ScopeId.function(fn),
                        null)),
                null, null);
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(decompSeedInNativeScope, elf));

        // Duplicate request_id
        AnalysisConfig dupRequestId = new AnalysisConfig(
                1, elf.profileId(), entry, null, List.of(),
                List.of(
                        new SliceRequestSpec(
                                "dup", new NativeOpSeed("ram", "0x401010", 0),
                                SliceDirection.BACKWARD, SliceRelations.DATA, ScopeId.function(fn), null),
                        new SliceRequestSpec(
                                "dup", new NativeOpSeed("ram", "0x401020", 0),
                                SliceDirection.FORWARD, SliceRelations.DATA, ScopeId.function(fn), null)),
                null, null);
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(dupRequestId, elf));

        // call_string_hex.length > call_string_k
        AnalysisConfig callStringTooDeep = new AnalysisConfig(
                1, elf.profileId(), entry, null, List.of(),
                List.of(new SliceRequestSpec(
                        "ctx-deep",
                        new NativeOpSeed("ram", "0x401010", 0),
                        SliceDirection.BACKWARD,
                        SliceRelations.DATA,
                        ScopeId.context(new ContextId(fn, List.of("0x1", "0x2", "0x3", "0x4"))),
                        null)),
                new AnalysisSettings(null, 3, null, null, null),
                null);
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(callStringTooDeep, elf));

        // work_budget > dependency_work_budget and <= 0
        AnalysisConfig budgetTooHigh = new AnalysisConfig(
                1, elf.profileId(), entry, null, List.of(),
                List.of(new SliceRequestSpec(
                        "b1", new NativeOpSeed("ram", "0x401010", 0),
                        SliceDirection.BACKWARD, SliceRelations.DATA, ScopeId.function(fn), 5000)),
                null,
                new LimitsSettings(null, null, null, null, 2000, null, null, null, null, null));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(budgetTooHigh, elf));

        AnalysisConfig budgetZero = new AnalysisConfig(
                1, elf.profileId(), entry, null, List.of(),
                List.of(new SliceRequestSpec(
                        "b0", new NativeOpSeed("ram", "0x401010", 0),
                        SliceDirection.BACKWARD, SliceRelations.DATA, ScopeId.function(fn), 0)),
                null, null);
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(budgetZero, elf));

        // RUN scope in slice_requests
        AnalysisConfig runScopeSlice = new AnalysisConfig(
                1, elf.profileId(), entry, null, List.of(),
                List.of(new SliceRequestSpec(
                        "run", new NativeOpSeed("ram", "0x401010", 0),
                        SliceDirection.BACKWARD, SliceRelations.DATA, ScopeId.run(), null)),
                null, null);
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(runScopeSlice, elf));

        // Unknown & duplicate checker_ids, profile mismatch, bad entry space
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(
                        new AnalysisConfig(1, elf.profileId(), entry, null, List.of("no_such_checker"),
                                null, null, null),
                        elf));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(
                        new AnalysisConfig(1, elf.profileId(), entry, null,
                                List.of("cwe78", "cwe78"), null, null, null),
                        elf));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(
                        new AnalysisConfig(1, ProfileManifest.PROFILE_PE64, entry, null,
                                List.of(), null, null, null),
                        elf));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(
                        new AnalysisConfig(1, elf.profileId(), new EntryPoint("register", "0x0"),
                                null, List.of(), null, null, null),
                        elf));
    }

    @Test
    public void testBudgetBoundsAndCrossLimitRejections() {
        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        EntryPoint entry = new EntryPoint("ram", "0x401000");

        List<AnalysisSettings> badAnalyses = List.of(
                new AnalysisSettings(0, null, null, null, null),
                new AnalysisSettings(257, null, null, null, null),
                new AnalysisSettings(null, 0, null, null, null),
                new AnalysisSettings(null, 9, null, null, null),
                new AnalysisSettings(null, null, 64, null, null),
                new AnalysisSettings(null, null, 65537, null, null),
                new AnalysisSettings(null, null, null, 999, null),
                new AnalysisSettings(null, null, null, 2000001, null)
        );
        for (AnalysisSettings bad : badAnalyses) {
            AnalysisConfig cfg = new AnalysisConfig(1, elf.profileId(), entry, null, List.of(), null, bad, null);
            Assert.assertThrows(ContractValidationException.class,
                    () -> ContractValidator.validateAndMaterializeConfig(cfg, elf));
        }

        List<LimitsSettings> badLimits = List.of(
                // artifact_bytes * 4 > workspace_bytes
                new LimitsSettings(300000000L, null, null, null, null, null, null, 1073741824L, null, null),
                // solver_query_ms > solver_total_ms
                new LimitsSettings(null, null, 2000L, 1000L, null, null, null, null, null, null),
                // solver_total_ms > wall_time_ms
                new LimitsSettings(null, 10000L, null, 20000L, null, null, null, null, null, null),
                // termination_grace_ms > wall_time_ms
                new LimitsSettings(null, 10000L, null, 5000L, null, null, null, null, null, 20000L),
                // worker_memory_bytes < 1536 MiB floor
                new LimitsSettings(null, null, null, null, null, 1610612735L, null, null, null, null),
                // worker_tasks < 64
                new LimitsSettings(null, null, null, null, null, null, 63, null, null, null),
                // report_bytes > workspace_bytes (when workspace_bytes < report_bytes)
                new LimitsSettings(1024L, null, null, null, null, null, null, 65536L, 131072L, null),
                // report_bytes < 65536
                new LimitsSettings(null, null, null, null, null, null, null, null, 65535L, null)
        );
        for (LimitsSettings bad : badLimits) {
            AnalysisConfig cfg = new AnalysisConfig(1, elf.profileId(), entry, null, List.of(), null, null, bad);
            Assert.assertThrows(ContractValidationException.class,
                    () -> ContractValidator.validateAndMaterializeConfig(cfg, elf));
        }
    }

    @Test
    public void testWorkerCandidateSchemaAndAllowedFailedReasonCodes() {
        WorkerCandidate complete = buildCompleteCandidate();
        String completeJson = StrictJsonCodec.writeCanonicalJson(complete);
        assertSchemaValid(CANDIDATE_SCHEMA, completeJson);
        ContractValidator.validateWorkerCandidate(complete);
        Assert.assertEquals(complete, StrictJsonCodec.readValue(completeJson, WorkerCandidate.class));

        // Verify all 5 worker-allowed FAILED reason_codes pass schema and ContractValidator
        for (ExecutionReasonCode allowed : StatusEnums.WORKER_ALLOWED_FAILED_REASON_CODES) {
            WorkerCandidate failed = new WorkerCandidate(
                    1, null, null,
                    new ExecutionSummary(ExecutionOutcome.FAILED, allowed),
                    null, null, null, List.of(), List.of(), List.of());
            String json = StrictJsonCodec.writeCanonicalJson(failed);
            assertSchemaValid(CANDIDATE_SCHEMA, json);
            ContractValidator.validateWorkerCandidate(failed);
        }

        // Verify supervisor-only FAILED codes are rejected by BOTH schema and ContractValidator
        Set<ExecutionReasonCode> supervisorOnly = Set.of(
                ExecutionReasonCode.INVALID_CONFIG,
                ExecutionReasonCode.UNSUPPORTED_PROFILE,
                ExecutionReasonCode.CONTAINMENT_UNAVAILABLE,
                ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED,
                ExecutionReasonCode.WORKSPACE_LIMIT_EXCEEDED,
                ExecutionReasonCode.WORKER_CRASHED,
                ExecutionReasonCode.MALFORMED_CANDIDATE,
                ExecutionReasonCode.PUBLICATION_FAILED
        );
        for (ExecutionReasonCode disallowed : supervisorOnly) {
            WorkerCandidate spoofed = new WorkerCandidate(
                    1, null, null,
                    new ExecutionSummary(ExecutionOutcome.FAILED, disallowed),
                    null, null, null, List.of(), List.of(), List.of());
            assertSchemaInvalid(CANDIDATE_SCHEMA, StrictJsonCodec.writeCanonicalJson(spoofed));
            Assert.assertThrows(ContractValidationException.class,
                    () -> ContractValidator.validateWorkerCandidate(spoofed));
        }

        // ABORTED rejected from worker
        WorkerCandidate abortedWorker = new WorkerCandidate(
                1, null, null,
                new ExecutionSummary(ExecutionOutcome.ABORTED, ExecutionReasonCode.CANCELLED),
                null, null, null, List.of(), List.of(), List.of());
        assertSchemaInvalid(CANDIDATE_SCHEMA, StrictJsonCodec.writeCanonicalJson(abortedWorker));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateWorkerCandidate(abortedWorker));
    }

    @Test
    public void testSyntheticSuccessNotAssessedAndFallbackSliceSeed() {
        FunctionId fn = new FunctionId("ram", "0x401000");
        NativeOpSeed fallbackSeed = new NativeOpSeed("ram", "0x401010", 0);
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);
        String artifactSha = "a".repeat(64);
        String snapshotId = StatusEnums.computeImportSnapshotId(artifactSha, manifestSha, "12.2_PUBLIC_20261016");

        // Unexecuted-stage SUCCESS + NOT_ASSESSED synthetic candidate (0 evaluated slices/checkers)
        WorkerCandidate synthNotAssessed = new WorkerCandidate(
                1,
                "12.2_PUBLIC_20261016",
                snapshotId,
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.NOT_ASSESSED),
                null,
                new NativeSection(
                        OverallAssessment.NOT_ASSESSED,
                        allNotEvaluatedObligations(),
                        List.of(),
                        List.of(),
                        0,
                        0,
                        0),
                new DependenciesSection(OverallAssessment.NOT_ASSESSED, allCapabilitiesNotRequired()),
                List.of(),
                List.of(),
                List.of());
        assertSchemaValid(CANDIDATE_SCHEMA, StrictJsonCodec.writeCanonicalJson(synthNotAssessed));
        ContractValidator.validateWorkerCandidate(synthNotAssessed);

        // Slice with SliceSeedSelector fallback on NOT_EVALUATED -> INCOMPLETE overall
        WorkerCandidate withFallbackSlice = new WorkerCandidate(
                1,
                "12.2_PUBLIC_20261016",
                snapshotId,
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.INCOMPLETE_ASSESSMENT),
                null,
                new NativeSection(
                        OverallAssessment.COMPLETE,
                        allSatisfiedObligations(),
                        List.of("COPY"),
                        List.of("COPY"),
                        1,
                        1,
                        0),
                new DependenciesSection(OverallAssessment.COMPLETE, allCapabilitiesNotRequired()),
                List.of(new SliceResultEntry(
                        "s-missing",
                        fallbackSeed,
                        SliceDirection.BACKWARD,
                        SliceRelations.DATA,
                        ScopeId.function(fn),
                        ComponentAssessment.NOT_EVALUATED,
                        List.of(),
                        List.of(),
                        List.of())),
                List.of(),
                List.of());
        assertSchemaValid(CANDIDATE_SCHEMA, StrictJsonCodec.writeCanonicalJson(withFallbackSlice));
        ContractValidator.validateWorkerCandidate(withFallbackSlice);

        AnalysisConfig effConfig = buildMaterializedElfConfig();
        AnalysisReport synthReport = new AnalysisReport(
                1,
                "run-synth",
                artifactSha,
                "1.0.0",
                manifestSha,
                "sha256:" + "b".repeat(64),
                synthNotAssessed.ghidraRevision(),
                synthNotAssessed.importSnapshotId(),
                effConfig,
                ContractValidator.computeConfigSha256(effConfig),
                synthNotAssessed.execution(),
                OverallAssessment.NOT_ASSESSED,
                new Resources(150L, 67108864L, 4096L),
                synthNotAssessed.scope(),
                synthNotAssessed.nativeSection(),
                synthNotAssessed.dependencies(),
                synthNotAssessed.slices(),
                synthNotAssessed.checkers(),
                synthNotAssessed.diagnostics());
        String reportJson = StrictJsonCodec.writeCanonicalJson(synthReport);
        assertSchemaValid(REPORT_SCHEMA, reportJson);
        ContractValidator.validateAnalysisReport(synthReport);
        Assert.assertEquals(4, ContractValidator.exitCodeFor(
                synthReport.execution().outcome(),
                synthReport.assessment(),
                synthReport.execution().reasonCode()));
    }

    @Test
    public void testAnalysisReportSchemaAndCanonicalSorting() {
        WorkerCandidate candidate = buildCompleteCandidate();
        AnalysisConfig effConfig = buildMaterializedElfConfig();
        String artifactSha = "a".repeat(64);
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);

        AnalysisReport completeReport = new AnalysisReport(
                1,
                "run-complete-1",
                artifactSha,
                "1.0.0",
                manifestSha,
                "sha256:" + "c".repeat(64),
                candidate.ghidraRevision(),
                candidate.importSnapshotId(),
                effConfig,
                ContractValidator.computeConfigSha256(effConfig),
                candidate.execution(),
                OverallAssessment.COMPLETE,
                new Resources(1234L, 134217728L, 1048576L),
                candidate.scope(),
                candidate.nativeSection(),
                candidate.dependencies(),
                candidate.slices(),
                candidate.checkers(),
                candidate.diagnostics());

        String completeJson = StrictJsonCodec.writeCanonicalJson(completeReport);
        assertSchemaValid(REPORT_SCHEMA, completeJson);
        ContractValidator.validateAnalysisReport(completeReport);
        AnalysisReport canonicalized = ContractValidator.canonicalizeReport(completeReport);
        Assert.assertEquals(completeReport, canonicalized);

        // Preflight FAILED report with nullable fields
        AnalysisReport preflightFailed = new AnalysisReport(
                1,
                "run-preflight-fail",
                null,
                "1.0.0",
                null,
                null,
                null,
                null,
                null,
                null,
                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INVALID_CONFIG),
                OverallAssessment.NOT_ASSESSED,
                new Resources(null, null, null),
                null,
                null,
                null,
                List.of(),
                List.of(),
                List.of());
        String preflightJson = StrictJsonCodec.writeCanonicalJson(preflightFailed);
        assertSchemaValid(REPORT_SCHEMA, preflightJson);
        ContractValidator.validateAnalysisReport(preflightFailed);
    }

    @Test
    public void testExitCodeDecisionTableAndInvalidTuples() {
        Assert.assertEquals(0, ContractValidator.exitCodeFor(
                ExecutionOutcome.SUCCESS, OverallAssessment.COMPLETE, ExecutionReasonCode.COMPLETED));
        Assert.assertEquals(4, ContractValidator.exitCodeFor(
                ExecutionOutcome.SUCCESS, OverallAssessment.INCOMPLETE, ExecutionReasonCode.INCOMPLETE_ASSESSMENT));
        Assert.assertEquals(4, ContractValidator.exitCodeFor(
                ExecutionOutcome.SUCCESS, OverallAssessment.NOT_ASSESSED, ExecutionReasonCode.NOT_ASSESSED));
        Assert.assertEquals(4, ContractValidator.exitCodeFor(
                ExecutionOutcome.ABORTED, OverallAssessment.NOT_ASSESSED, ExecutionReasonCode.DEADLINE_EXCEEDED));
        Assert.assertEquals(4, ContractValidator.exitCodeFor(
                ExecutionOutcome.ABORTED, OverallAssessment.NOT_ASSESSED, ExecutionReasonCode.CANCELLED));

        for (ExecutionReasonCode rc : List.of(
                ExecutionReasonCode.INVALID_INPUT,
                ExecutionReasonCode.INVALID_CONFIG,
                ExecutionReasonCode.INVALID_ENTRY)) {
            Assert.assertEquals(2, ContractValidator.exitCodeFor(
                    ExecutionOutcome.FAILED, OverallAssessment.NOT_ASSESSED, rc));
        }
        for (ExecutionReasonCode rc : List.of(
                ExecutionReasonCode.UNSUPPORTED_PROFILE,
                ExecutionReasonCode.PROFILE_MISMATCH,
                ExecutionReasonCode.CONTAINMENT_UNAVAILABLE)) {
            Assert.assertEquals(3, ContractValidator.exitCodeFor(
                    ExecutionOutcome.FAILED, OverallAssessment.NOT_ASSESSED, rc));
        }
        for (ExecutionReasonCode rc : List.of(
                ExecutionReasonCode.MEMORY_LIMIT_EXCEEDED,
                ExecutionReasonCode.WORKSPACE_LIMIT_EXCEEDED,
                ExecutionReasonCode.REPORT_LIMIT_EXCEEDED,
                ExecutionReasonCode.WORKER_CRASHED,
                ExecutionReasonCode.MALFORMED_CANDIDATE,
                ExecutionReasonCode.PUBLICATION_FAILED,
                ExecutionReasonCode.INTERNAL_ERROR)) {
            Assert.assertEquals(5, ContractValidator.exitCodeFor(
                    ExecutionOutcome.FAILED, OverallAssessment.NOT_ASSESSED, rc));
        }

        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.exitCodeFor(
                ExecutionOutcome.SUCCESS, OverallAssessment.COMPLETE, ExecutionReasonCode.INCOMPLETE_ASSESSMENT));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.exitCodeFor(
                ExecutionOutcome.ABORTED, OverallAssessment.COMPLETE, ExecutionReasonCode.CANCELLED));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.exitCodeFor(
                ExecutionOutcome.FAILED, OverallAssessment.COMPLETE, ExecutionReasonCode.INTERNAL_ERROR));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.exitCodeFor(
                ExecutionOutcome.FAILED, OverallAssessment.NOT_ASSESSED, ExecutionReasonCode.COMPLETED));
    }

    @Test
    public void testCandidateAndReportCrossChecksRejectInconsistencies() {
        FunctionId fn = new FunctionId("ram", "0x401000");
        NativeOpId op = new NativeOpId("ram", "0x401010", 0);
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);
        String artifactSha = "a".repeat(64);
        String snapshotId = StatusEnums.computeImportSnapshotId(artifactSha, manifestSha, "12.2_PUBLIC_20261016");
        String evidenceKey = StatusEnums.computeCanonicalEvidenceKey(
                op, null, EvidenceKind.INDETERMINATE, "CWE-476", "MAY_BE_NULL");
        String obsId = StatusEnums.computeObservationId("memory_corruption", "1.0.0", evidenceKey);

        // COMPLETE checker cannot emit INDETERMINATE observation
        WorkerCandidate badChecker = new WorkerCandidate(
                1,
                "12.2_PUBLIC_20261016",
                snapshotId,
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED),
                null,
                new NativeSection(
                        OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of("COPY"), List.of("COPY"), 1, 1, 0),
                new DependenciesSection(OverallAssessment.COMPLETE, allCapabilitiesNotRequired()),
                List.of(),
                List.of(new CheckerResultEntry(
                        "memory_corruption",
                        "1.0.0",
                        ComponentAssessment.COMPLETE,
                        null,
                        List.of(),
                        List.of(new Observation(
                                obsId, EvidenceKind.INDETERMINATE, "CWE-476",
                                op, null, evidenceKey, "May be null", List.of())))),
                List.of());
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateWorkerCandidate(badChecker));

        // Dangling diagnostic reference
        WorkerCandidate danglingDiag = new WorkerCandidate(
                1,
                "12.2_PUBLIC_20261016",
                snapshotId,
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.INCOMPLETE_ASSESSMENT),
                null,
                new NativeSection(
                        OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of("COPY"), List.of("COPY"), 1, 1, 0),
                new DependenciesSection(OverallAssessment.COMPLETE, allCapabilitiesNotRequired()),
                List.of(new SliceResultEntry(
                        "s1", op, SliceDirection.BACKWARD, SliceRelations.DATA,
                        ScopeId.function(fn), ComponentAssessment.INCOMPLETE,
                        List.of(op), List.of(), List.of("DIAG-000000000000"))),
                List.of(),
                List.of());
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateWorkerCandidate(danglingDiag));

        // Out-of-bounds slice edge index
        WorkerCandidate badEdge = new WorkerCandidate(
                1,
                "12.2_PUBLIC_20261016",
                snapshotId,
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED),
                null,
                new NativeSection(
                        OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of("COPY"), List.of("COPY"), 1, 1, 0),
                new DependenciesSection(OverallAssessment.COMPLETE, allCapabilitiesNotRequired()),
                List.of(new SliceResultEntry(
                        "s1", op, SliceDirection.BACKWARD, SliceRelations.DATA,
                        ScopeId.function(fn), ComponentAssessment.COMPLETE,
                        List.of(op),
                        List.of(new SliceEdge(
                                0, 5, DependencyKind.DATA_REG, FactOrigin.NATIVE_CONTEXT_SENSITIVE,
                                ScopeId.function(fn), QualificationStatus.QUALIFIED, List.of())),
                        List.of())),
                List.of(),
                List.of());
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateWorkerCandidate(badEdge));

        // Unpaired effective_config / config_sha256 in AnalysisReport
        AnalysisConfig effConfig = buildMaterializedElfConfig();
        AnalysisReport unpairedConfig = new AnalysisReport(
                1, "run-1", artifactSha, "1.0.0", manifestSha,
                "sha256:" + "b".repeat(64), "12.2", snapshotId,
                effConfig, null,
                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                OverallAssessment.NOT_ASSESSED,
                new Resources(10L, 100L, 200L),
                null, null, null, List.of(), List.of(), List.of());
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAnalysisReport(unpairedConfig));

        // Mismatched config_sha256
        AnalysisReport badConfigSha = new AnalysisReport(
                1, "run-1", artifactSha, "1.0.0", manifestSha,
                "sha256:" + "b".repeat(64), "12.2", snapshotId,
                effConfig, "f".repeat(64),
                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                OverallAssessment.NOT_ASSESSED,
                new Resources(10L, 100L, 200L),
                null, null, null, List.of(), List.of(), List.of());
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAnalysisReport(badConfigSha));

        // Canonicalize unsorted report and verify deterministic ordering
        String diagIdA = StatusEnums.computeDiagnosticId(
                DiagnosticCode.CONVERGENCE_WIDENED, ScopeId.run(), null, "widened");
        String diagIdB = StatusEnums.computeDiagnosticId(
                DiagnosticCode.SOLVER_DISABLED, ScopeId.run(), null, "disabled");
        List<NativeObligation> unsortedObs = new ArrayList<>();
        for (int i = NativeObligationId.values().length - 1; i >= 0; i--) {
            NativeObligationId oid = NativeObligationId.values()[i];
            ObligationStatus st = oid == NativeObligationId.SOLVER
                    ? ObligationStatus.NOT_EVALUATED : ObligationStatus.SATISFIED;
            List<String> drefs = oid == NativeObligationId.SOLVER ? List.of(diagIdB) : List.of();
            unsortedObs.add(new NativeObligation(oid, st, drefs));
        }
        List<CapabilityStatus> unsortedCaps = new ArrayList<>();
        for (int i = CapabilityId.values().length - 1; i >= 0; i--) {
            CapabilityId cid = CapabilityId.values()[i];
            boolean req = cid == CapabilityId.S01;
            unsortedCaps.add(new CapabilityStatus(
                    cid, false, req, "stub",
                    req ? ComponentAssessment.NOT_EVALUATED : ComponentAssessment.NOT_EVALUATED,
                    req ? List.of(diagIdA) : List.of()));
        }
        AnalysisReport unsortedReport = new AnalysisReport(
                1, "run-unsorted", artifactSha, "1.0.0", manifestSha,
                "sha256:" + "b".repeat(64), "12.2_PUBLIC_20261016", snapshotId,
                effConfig, ContractValidator.computeConfigSha256(effConfig),
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.INCOMPLETE_ASSESSMENT),
                OverallAssessment.INCOMPLETE,
                new Resources(50L, 1024L, 2048L),
                null,
                new NativeSection(
                        OverallAssessment.INCOMPLETE,
                        unsortedObs,
                        List.of("INT_ADD", "COPY"),
                        List.of("INT_ADD", "COPY"),
                        2, 2, 0),
                new DependenciesSection(OverallAssessment.INCOMPLETE, unsortedCaps),
                List.of(
                        new SliceResultEntry("s-z", op, SliceDirection.FORWARD, SliceRelations.DATA,
                                ScopeId.function(fn), ComponentAssessment.COMPLETE, List.of(op), List.of(), List.of()),
                        new SliceResultEntry("s-a", op, SliceDirection.BACKWARD, SliceRelations.DATA,
                                ScopeId.function(fn), ComponentAssessment.COMPLETE, List.of(op), List.of(), List.of())),
                List.of(
                        new CheckerResultEntry("cwe78", "1.0", ComponentAssessment.NOT_EVALUATED,
                                null, List.of(), List.of()),
                        new CheckerResultEntry("cwe134", "1.0", ComponentAssessment.ERROR,
                                null, List.of(), List.of())),
                List.of(
                        new Diagnostic(diagIdB, DiagnosticCode.SOLVER_DISABLED, DiagnosticSeverity.WARNING,
                                "disabled", ScopeId.run(), null),
                        new Diagnostic(diagIdA, DiagnosticCode.CONVERGENCE_WIDENED, DiagnosticSeverity.WARNING,
                                "widened", ScopeId.run(), null)));

        AnalysisReport sorted = ContractValidator.canonicalizeReport(unsortedReport);
        ContractValidator.validateAnalysisReport(sorted);
        Assert.assertEquals(NativeObligationId.SCOPE, sorted.nativeSection().obligations().get(0).id());
        Assert.assertEquals(CapabilityId.S01, sorted.dependencies().capabilities().get(0).id());
        Assert.assertEquals("s-a", sorted.slices().get(0).requestId());
        Assert.assertEquals("cwe134", sorted.checkers().get(0).checkerId());
        Assert.assertEquals(List.of("COPY", "INT_ADD"), sorted.nativeSection().encounteredUniqueOpcodes());
        Assert.assertEquals(DiagnosticCode.CONVERGENCE_WIDENED, sorted.diagnostics().get(0).code());
        assertSchemaValid(REPORT_SCHEMA, StrictJsonCodec.writeCanonicalJson(sorted));

        // ABORTED report schema + validation
        AnalysisReport abortedReport = new AnalysisReport(
                1, "run-aborted", artifactSha, "1.0.0", manifestSha,
                "sha256:" + "b".repeat(64), null, null, effConfig, ContractValidator.computeConfigSha256(effConfig),
                new ExecutionSummary(ExecutionOutcome.ABORTED, ExecutionReasonCode.DEADLINE_EXCEEDED),
                OverallAssessment.NOT_ASSESSED,
                new Resources(300000L, null, 4096L),
                null, null, null, List.of(), List.of(), List.of());
        assertSchemaValid(REPORT_SCHEMA, StrictJsonCodec.writeCanonicalJson(abortedReport));
        ContractValidator.validateAnalysisReport(abortedReport);
    }

    @Test
    public void testAllDtosAndIdentitiesRoundTrip() {
        FunctionId fn = new FunctionId("ram", "0x401000");
        NativeOpId op = new NativeOpId("ram", "0x401010", 1);
        NativeInstrId instr = new NativeInstrId("ram", "0x401010");
        HighPcodeOpId highOp = new HighPcodeOpId(
                fn, "0x401010", 5, 2, CorrespondenceStatus.MULTI_TARGET, List.of(op));
        HighVarnodeId highVnNoDef = new HighVarnodeId(fn, "stack", "0x18", 4, null, 9);
        HighVarnodeId highVnWithDef = new HighVarnodeId(fn, "unique", "0x100", 8, highOp, 10);

        for (LocationId loc : List.of(op, instr, fn, highOp, highVnNoDef, highVnWithDef)) {
            String json = StrictJsonCodec.writeCanonicalJson(loc);
            LocationId decoded = StrictJsonCodec.readValue(json, LocationId.class);
            Assert.assertEquals(loc, decoded);
            if (loc instanceof SliceMemberId member) {
                SliceMemberId decodedMember = StrictJsonCodec.readValue(json, SliceMemberId.class);
                Assert.assertEquals(member, decodedMember);
                SliceSeedOrMember decodedUnion = StrictJsonCodec.readValue(json, SliceSeedOrMember.class);
                Assert.assertEquals(member, decodedUnion);
            }
        }

        for (SliceSeedSelector sel : List.of(
                new NativeOpSeed("ram", "0x401010", 0),
                new DecompilerOpSeed(fn, "0x401010", 1, 0),
                new DecompilerVarnodeSeed(fn, "register", "0x0", 8, 3))) {
            String json = StrictJsonCodec.writeCanonicalJson(sel);
            Assert.assertEquals(sel, StrictJsonCodec.readValue(json, SliceSeedSelector.class));
            Assert.assertEquals(sel, StrictJsonCodec.readValue(json, SliceSeedOrMember.class));
        }

        for (ScopeId scope : List.of(
                ScopeId.run(),
                ScopeId.function(fn),
                ScopeId.context(new ContextId(fn, List.of("0x400500"))),
                ScopeId.decompilerLocal(fn))) {
            String json = StrictJsonCodec.writeCanonicalJson(scope);
            Assert.assertEquals(scope, StrictJsonCodec.readValue(json, ScopeId.class));
        }

        RuntimePins pins = new RuntimePins(1, List.of(
                new Pin(ProfileManifest.PROFILE_ELF64, "a".repeat(64), "localhost/bai@sha256:" + "b".repeat(64))));
        Assert.assertEquals(pins, StrictJsonCodec.readValue(
                StrictJsonCodec.writePrettyJson(pins), RuntimePins.class));

        VersionReport version = new VersionReport(1, "1.0.0", List.of(
                new ProfileEntry(
                        ProfileManifest.PROFILE_ELF64, "a".repeat(64), "localhost/bai@sha256:" + "b".repeat(64))));
        Assert.assertEquals(version, StrictJsonCodec.readValue(
                StrictJsonCodec.writeCompactJson(version), VersionReport.class));

        DoctorReport doctor = new DoctorReport(
                1, true, true, true, true, true, false, true, true,
                List.of(new ProfileImageStatus(
                        ProfileManifest.PROFILE_ELF64, "localhost/bai@sha256:" + "b".repeat(64), true)),
                List.of());
        Assert.assertEquals(doctor, StrictJsonCodec.readValue(
                StrictJsonCodec.writeCanonicalJson(doctor), DoctorReport.class));

        StdoutInvocationStatus status = new StdoutInvocationStatus(
                1, "run-1", "analyze", 0, ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED,
                OverallAssessment.COMPLETE, "/tmp/report.json", 0);
        Assert.assertEquals(status, StrictJsonCodec.readValue(
                StrictJsonCodec.writeCanonicalJson(status), StdoutInvocationStatus.class));

        WorkerRequest req = new WorkerRequest(
                1, "run-1", "a".repeat(64), ProfileManifest.PROFILE_ELF64, "b".repeat(64),
                buildMaterializedElfConfig());
        Assert.assertEquals(req, StrictJsonCodec.readValue(
                StrictJsonCodec.writeCanonicalJson(req), WorkerRequest.class));

        JsonNode tree = StrictJsonCodec.readTree("{\"b\":2,\"a\":1}");
        Assert.assertEquals(1, tree.get("a").asInt());

        byte[] utf8 = "{\"b\":2,\"a\":1}".getBytes(StandardCharsets.UTF_8);
        Assert.assertEquals(req, StrictJsonCodec.readValue(
                StrictJsonCodec.writeCanonicalJson(req).getBytes(StandardCharsets.UTF_8), WorkerRequest.class));
        Assert.assertTrue(utf8.length > 0);
    }

    @Test
    public void testConstructorAndIdentityValidationDefensiveBranches() {
        FunctionId fn = new FunctionId("ram", "0x401000");
        NativeOpId op = new NativeOpId("ram", "0x401010", 0);
        NativeInstrId instr = new NativeInstrId("ram", "0x401010");
        ContextId ctx1 = new ContextId(fn, List.of());
        ContextId ctx2 = new ContextId(fn, List.of("0x400500"));

        Assert.assertFalse(Identities.isValidHexOffset(null));
        Assert.assertFalse(Identities.isValidHexOffset("0x01"));
        Assert.assertTrue(op.compareTo(instr) != 0);
        Assert.assertTrue(ctx1.compareTo(ctx2) != 0);
        Assert.assertEquals(0, ctx1.compareTo(ctx1));

        Assert.assertThrows(IllegalArgumentException.class, () -> Identities.requireNonBlank(null, "f"));
        Assert.assertThrows(IllegalArgumentException.class, () -> Identities.requireNonBlank("  ", "f"));
        Assert.assertThrows(IllegalArgumentException.class, () -> new NativeOpId("ram", "0x1", -1));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> new HighPcodeOpId(fn, "0x1", -1, 0, CorrespondenceStatus.UNMAPPED, List.of()));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> new HighPcodeOpId(fn, "0x1", 0, -1, CorrespondenceStatus.UNMAPPED, List.of()));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> new HighVarnodeId(fn, "stack", "0x0", 0, null, 0));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> new HighVarnodeId(fn, "stack", "0x0", 4, null, -1));

        ScopeId brokenFn = new ScopeId(StatusEnums.ScopeKind.FUNCTION, null, null);
        ScopeId brokenCtx = new ScopeId(StatusEnums.ScopeKind.CONTEXT, null, null);
        ScopeId brokenDecomp = new ScopeId(StatusEnums.ScopeKind.DECOMPILER_LOCAL, null, null);
        Assert.assertEquals("FUNCTION:null", brokenFn.canonicalKey());
        Assert.assertEquals("CONTEXT:null", brokenCtx.canonicalKey());
        Assert.assertEquals("DECOMPILER_LOCAL:null", brokenDecomp.canonicalKey());
        Assert.assertTrue(ScopeId.run().compareTo(ScopeId.function(fn)) != 0);

        Assert.assertThrows(IllegalArgumentException.class, () -> new NativeOpSeed("ram", "0x1", -1));
        Assert.assertThrows(IllegalArgumentException.class, () -> new DecompilerOpSeed(fn, "0x1", -1, 0));
        Assert.assertThrows(IllegalArgumentException.class, () -> new DecompilerOpSeed(fn, "0x1", 0, -1));
        Assert.assertThrows(IllegalArgumentException.class, () -> new DecompilerVarnodeSeed(fn, "ram", "0x1", 0, 0));
        Assert.assertThrows(IllegalArgumentException.class, () -> new DecompilerVarnodeSeed(fn, "ram", "0x1", 4, -1));

        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        Assert.assertThrows(IllegalArgumentException.class, () -> new ProfileManifest(
                2, elf.profileId(), elf.hostOs(), elf.hostArch(), elf.targetFormat(), elf.ghidraLoader(),
                elf.ghidraLanguage(), elf.ghidraCspec(), 8, elf.analyzersEnabled(), elf.analyzersDisabled(),
                elf.defaults(), elf.ceilings(), elf.registeredCheckerIds()));
        Assert.assertThrows(IllegalArgumentException.class, () -> new ProfileManifest(
                1, elf.profileId(), elf.hostOs(), elf.hostArch(), elf.targetFormat(), elf.ghidraLoader(),
                elf.ghidraLanguage(), elf.ghidraCspec(), 16, elf.analyzersEnabled(), elf.analyzersDisabled(),
                elf.defaults(), elf.ceilings(), elf.registeredCheckerIds()));

        Assert.assertThrows(IllegalArgumentException.class, () -> new RuntimePins(2, List.of()));
        Assert.assertThrows(IllegalArgumentException.class, () -> new VersionReport(2, "1.0", List.of()));
        Assert.assertThrows(IllegalArgumentException.class,
                () -> new DoctorReport(2, true, true, true, true, true, false, true, true, List.of(), List.of()));
        Assert.assertThrows(IllegalArgumentException.class, () -> new StdoutInvocationStatus(
                2, null, "analyze", 0, ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED,
                OverallAssessment.COMPLETE, null, 0));
        Assert.assertThrows(IllegalArgumentException.class, () -> new StdoutInvocationStatus(
                1, null, "analyze", 0, ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED,
                OverallAssessment.COMPLETE, null, -1));
        Assert.assertThrows(IllegalArgumentException.class, () -> new AnalysisConfig(
                2, elf.profileId(), new EntryPoint("ram", "0x0"), null, List.of(), null, null, null));
        Assert.assertThrows(IllegalArgumentException.class, () -> new WorkerRequest(
                2, "r", "a".repeat(64), elf.profileId(), "b".repeat(64), buildMaterializedElfConfig()));
        Assert.assertThrows(IllegalArgumentException.class, () -> new WorkerCandidate(
                2, null, null, new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                null, null, null, List.of(), List.of(), List.of()));
        Assert.assertThrows(IllegalArgumentException.class, () -> new AnalysisReport(
                2, "r", null, "1.0", null, null, null, null, null, null,
                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                OverallAssessment.NOT_ASSESSED, new Resources(null, null, null),
                null, null, null, List.of(), List.of(), List.of()));

        ResolvedEntry noFileOffset = new ResolvedEntry(fn, "0x401000", null);
        Assert.assertNull(noFileOffset.fileOffset());
        Assert.assertThrows(IllegalArgumentException.class, () -> new ResolvedEntry(fn, "0x401000", -1L));

        String diagNulls = StatusEnums.computeDiagnosticId(
                DiagnosticCode.EXECUTION_ABORTED, null, null, "aborted");
        Assert.assertTrue(diagNulls.matches("^DIAG-[0-9a-f]{12}$"));
    }

    @Test
    public void testConfigMaterializationAllFieldsAndScopeBranches() {
        ProfileManifest elf = ProfileManifest.loadEmbedded(ProfileManifest.PROFILE_ELF64);
        FunctionId fn = new FunctionId("ram", "0x401000");
        EntryPoint entry = new EntryPoint("ram", "0x401000");

        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(null, elf));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(buildMaterializedElfConfig(), null));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.computeConfigSha256(null));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.validateAndMaterializeConfig(
                        new AnalysisConfig(1, elf.profileId(), entry, null, List.of(" "), null, null, null), elf));

        // Explicit all-non-null overrides vs explicit all-null override containers
        AnalysisConfig allOverrides = new AnalysisConfig(
                1,
                elf.profileId(),
                entry,
                EntryMode.C_MAIN,
                List.of("memory_corruption"),
                List.of(new SliceRequestSpec(
                        "ctx-exact",
                        new NativeOpSeed("ram", "0x401010", 0),
                        SliceDirection.BACKWARD,
                        SliceRelations.DATA,
                        ScopeId.context(new ContextId(fn, List.of("0x1", "0x2"))),
                        500)),
                new AnalysisSettings(64, 2, 128, 2000, false),
                new LimitsSettings(1024L, 20000L, 200L, 1000L, 2000, 1610612736L, 64, 131072L, 65536L, 1000L));
        AnalysisConfig matOverrides = ContractValidator.validateAndMaterializeConfig(allOverrides, elf);
        Assert.assertEquals(64, matOverrides.analysis().k().intValue());
        Assert.assertEquals(500, matOverrides.sliceRequests().get(0).workBudget().intValue());

        AnalysisConfig emptyOverrideContainers = new AnalysisConfig(
                1, elf.profileId(), entry, null, List.of(), List.of(),
                new AnalysisSettings(null, null, null, null, null),
                new LimitsSettings(null, null, null, null, null, null, null, null, null, null));
        AnalysisConfig matEmptyContainers =
                ContractValidator.validateAndMaterializeConfig(emptyOverrideContainers, elf);
        Assert.assertEquals(50, matEmptyContainers.analysis().k().intValue());
        Assert.assertEquals(33554432L, matEmptyContainers.limits().artifactBytes().longValue());

        // Malformed ScopeId combinations in slice_requests
        ContextId ctx = new ContextId(fn, List.of());
        List<ScopeId> badScopes = List.of(
                new ScopeId(StatusEnums.ScopeKind.FUNCTION, null, null),
                new ScopeId(StatusEnums.ScopeKind.FUNCTION, fn, ctx),
                new ScopeId(StatusEnums.ScopeKind.DECOMPILER_LOCAL, null, null),
                new ScopeId(StatusEnums.ScopeKind.DECOMPILER_LOCAL, fn, ctx),
                new ScopeId(StatusEnums.ScopeKind.CONTEXT, null, null),
                new ScopeId(StatusEnums.ScopeKind.CONTEXT, fn, ctx));
        for (ScopeId badScope : badScopes) {
            SliceSeedSelector sel = badScope.kind() == StatusEnums.ScopeKind.DECOMPILER_LOCAL
                    ? new DecompilerOpSeed(fn, "0x401010", 1, 0)
                    : new NativeOpSeed("ram", "0x401010", 0);
            AnalysisConfig badCfg = new AnalysisConfig(
                    1, elf.profileId(), entry, null, List.of(),
                    List.of(new SliceRequestSpec("s1", sel, SliceDirection.BACKWARD, SliceRelations.DATA,
                            badScope, null)),
                    null, null);
            Assert.assertThrows(ContractValidationException.class,
                    () -> ContractValidator.validateAndMaterializeConfig(badCfg, elf));
        }
    }

    @Test
    public void testWorkerCandidateAndReportValidationEdgeBranches() {
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);
        String artifactSha = "a".repeat(64);
        String snapshotId = StatusEnums.computeImportSnapshotId(artifactSha, manifestSha, "12.2_PUBLIC_20261016");
        AnalysisConfig effConfig = buildMaterializedElfConfig();
        String configSha = ContractValidator.computeConfigSha256(effConfig);
        FunctionId fn = new FunctionId("ram", "0x401000");
        NativeOpId op = new NativeOpId("ram", "0x401010", 0);

        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(null));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(null));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.computeNativeAssessment(null));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.computeNativeAssessment(List.of()));

        List<NativeObligation> dupObs = new ArrayList<>(allSatisfiedObligations());
        dupObs.set(1, new NativeObligation(NativeObligationId.SCOPE, ObligationStatus.SATISFIED, List.of()));
        Assert.assertThrows(ContractValidationException.class,
                () -> ContractValidator.computeNativeAssessment(dupObs));

        // computeOverallAssessment branches
        Assert.assertEquals(OverallAssessment.NOT_ASSESSED, ContractValidator.computeOverallAssessment(
                ExecutionOutcome.FAILED, null, null, List.of(), List.of()));
        Assert.assertEquals(OverallAssessment.NOT_ASSESSED, ContractValidator.computeOverallAssessment(
                ExecutionOutcome.ABORTED, null, null, List.of(), List.of()));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.computeOverallAssessment(
                ExecutionOutcome.SUCCESS, null, new DependenciesSection(
                        OverallAssessment.COMPLETE, allCapabilitiesNotRequired()), List.of(), List.of()));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.computeOverallAssessment(
                ExecutionOutcome.SUCCESS, new NativeSection(
                        OverallAssessment.COMPLETE, allSatisfiedObligations(), List.of(), List.of(), 0, 0, 0),
                null, List.of(), List.of()));

        NativeSection notAssessedNative = new NativeSection(
                OverallAssessment.NOT_ASSESSED, allNotEvaluatedObligations(), List.of(), List.of(), 0, 0, 0);
        DependenciesSection notAssessedDeps = new DependenciesSection(
                OverallAssessment.NOT_ASSESSED, allCapabilitiesNotRequired());
        SliceResultEntry notEvalSlice = new SliceResultEntry(
                "s1", op, SliceDirection.BACKWARD, SliceRelations.DATA, ScopeId.function(fn),
                ComponentAssessment.NOT_EVALUATED, List.of(), List.of(), List.of());
        CheckerResultEntry notEvalChecker = new CheckerResultEntry(
                "memory_corruption", "1.0", ComponentAssessment.NOT_EVALUATED, null, List.of(), List.of());
        Assert.assertEquals(OverallAssessment.NOT_ASSESSED, ContractValidator.computeOverallAssessment(
                ExecutionOutcome.SUCCESS, notAssessedNative, notAssessedDeps,
                List.of(notEvalSlice), List.of(notEvalChecker)));

        NativeSection completeNative = new NativeSection(
                OverallAssessment.COMPLETE, allSatisfiedObligations(), List.of(), List.of(), 0, 0, 0);
        DependenciesSection completeDeps = new DependenciesSection(
                OverallAssessment.COMPLETE, allCapabilitiesNotRequired());
        Assert.assertEquals(OverallAssessment.INCOMPLETE, ContractValidator.computeOverallAssessment(
                ExecutionOutcome.SUCCESS, completeNative, completeDeps,
                List.of(notEvalSlice), List.of()));
        Assert.assertEquals(OverallAssessment.INCOMPLETE, ContractValidator.computeOverallAssessment(
                ExecutionOutcome.SUCCESS, completeNative, completeDeps,
                List.of(), List.of(notEvalChecker)));

        // Extra exitCodeFor invalid tuples
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.exitCodeFor(
                ExecutionOutcome.SUCCESS, OverallAssessment.INCOMPLETE, ExecutionReasonCode.COMPLETED));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.exitCodeFor(
                ExecutionOutcome.SUCCESS, OverallAssessment.NOT_ASSESSED, ExecutionReasonCode.COMPLETED));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.exitCodeFor(
                ExecutionOutcome.ABORTED, OverallAssessment.NOT_ASSESSED, ExecutionReasonCode.COMPLETED));

        // WorkerCandidate invalid SUCCESS reason_code, bad snapshot, missing ghidra_revision, FAILED with sections
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId,
                        new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.INTERNAL_ERROR),
                        null, completeNative, completeDeps, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", "bad-sha",
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        null, null, null, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, null, snapshotId,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        null, null, null, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "  ", snapshotId,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        null, null, null, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, null, null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        null, completeNative, null, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, null, null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        null, null, completeDeps, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, null, null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        null, null, null, List.of(notEvalSlice), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, null, null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        null, null, null, List.of(), List.of(notEvalChecker), List.of())));

        // AnalysisReport digest, resource, and rollup mismatch branches
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                new AnalysisReport(1, "r", "bad", "1.0", null, null, null, null, null, null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        OverallAssessment.NOT_ASSESSED, new Resources(null, null, null),
                        null, null, null, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                new AnalysisReport(1, "r", artifactSha, "1.0", manifestSha, "sha256:bad", null, null, null, null,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        OverallAssessment.NOT_ASSESSED, new Resources(null, null, null),
                        null, null, null, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                new AnalysisReport(1, "r", artifactSha, "1.0", manifestSha, "sha256:" + "b".repeat(64),
                        null, null, null, configSha,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        OverallAssessment.NOT_ASSESSED, new Resources(null, null, null),
                        null, null, null, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                new AnalysisReport(1, "r", artifactSha, "1.0", manifestSha, "sha256:" + "b".repeat(64),
                        "12.2_OTHER", snapshotId, effConfig, configSha,
                        new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                        OverallAssessment.NOT_ASSESSED, new Resources(null, null, null),
                        null, null, null, List.of(), List.of(), List.of())));
        for (Resources badRes : List.of(
                new Resources(-1L, 0L, 0L),
                new Resources(0L, -1L, 0L),
                new Resources(0L, 0L, -1L))) {
            Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                    new AnalysisReport(1, "r", null, "1.0", null, null, null, null, null, null,
                            new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INTERNAL_ERROR),
                            OverallAssessment.NOT_ASSESSED, badRes,
                            null, null, null, List.of(), List.of(), List.of())));
        }
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                new AnalysisReport(1, "r", null, "1.0", null, null, null, null, null, null,
                        new ExecutionSummary(ExecutionOutcome.ABORTED, ExecutionReasonCode.CANCELLED),
                        OverallAssessment.COMPLETE, new Resources(null, null, null),
                        null, null, null, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                new AnalysisReport(1, "r", null, "1.0", null, null, null, null, null, null,
                        new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED),
                        OverallAssessment.COMPLETE, new Resources(null, null, null),
                        null, null, completeDeps, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                new AnalysisReport(1, "r", null, "1.0", null, null, null, null, null, null,
                        new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED),
                        OverallAssessment.INCOMPLETE, new Resources(null, null, null),
                        null, completeNative, completeDeps, List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateAnalysisReport(
                new AnalysisReport(1, "r", null, "1.0", null, null, null, null, null, null,
                        new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.INCOMPLETE_ASSESSMENT),
                        OverallAssessment.COMPLETE, new Resources(null, null, null),
                        null, completeNative, completeDeps, List.of(), List.of(), List.of())));
    }

    @Test
    public void testSectionValidationEdgeBranches() {
        FunctionId fn = new FunctionId("ram", "0x401000");
        NativeOpId op = new NativeOpId("ram", "0x401010", 0);
        NativeOpSeed seed = new NativeOpSeed("ram", "0x401010", 0);
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);
        String artifactSha = "a".repeat(64);
        String snapshotId = StatusEnums.computeImportSnapshotId(artifactSha, manifestSha, "12.2_PUBLIC_20261016");
        ExecutionSummary okExec = new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED);
        ExecutionSummary incExec = new ExecutionSummary(
                ExecutionOutcome.SUCCESS, ExecutionReasonCode.INCOMPLETE_ASSESSMENT);
        NativeSection okNative = new NativeSection(
                OverallAssessment.COMPLETE, allSatisfiedObligations(), List.of("COPY"), List.of("COPY"), 1, 1, 0);
        DependenciesSection okDeps = new DependenciesSection(OverallAssessment.COMPLETE, allCapabilitiesNotRequired());

        // Diagnostics: bad ID, duplicate ID, RUN scope carrying functionId
        String diagId = StatusEnums.computeDiagnosticId(DiagnosticCode.SOLVER_DISABLED, null, null, "off");
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative, okDeps, List.of(), List.of(),
                        List.of(new Diagnostic("BAD-1", DiagnosticCode.SOLVER_DISABLED,
                                DiagnosticSeverity.INFO, "off", null, null)))));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative, okDeps, List.of(), List.of(),
                        List.of(
                                new Diagnostic(diagId, DiagnosticCode.SOLVER_DISABLED,
                                        DiagnosticSeverity.INFO, "off", null, null),
                                new Diagnostic(diagId, DiagnosticCode.SOLVER_DISABLED,
                                        DiagnosticSeverity.INFO, "off", null, null)))));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative, okDeps, List.of(), List.of(),
                        List.of(new Diagnostic(diagId, DiagnosticCode.SOLVER_DISABLED,
                                DiagnosticSeverity.INFO, "off",
                                new ScopeId(StatusEnums.ScopeKind.RUN, fn, null), null)))));

        // NativeSection: mismatched assessment, dangling diagnostic, negative counts, supported > encountered, opcodes
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null,
                        new NativeSection(OverallAssessment.INCOMPLETE, allSatisfiedObligations(),
                                List.of(), List.of(), 0, 0, 0),
                        okDeps, List.of(), List.of(), List.of())));
        List<NativeObligation> danglingNativeObs = new ArrayList<>(allSatisfiedObligations());
        danglingNativeObs.set(0, new NativeObligation(
                NativeObligationId.SCOPE, ObligationStatus.SATISFIED, List.of("DIAG-000000000000")));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null,
                        new NativeSection(OverallAssessment.COMPLETE, danglingNativeObs,
                                List.of(), List.of(), 0, 0, 0),
                        okDeps, List.of(), List.of(), List.of())));
        for (NativeSection badNative : List.of(
                new NativeSection(OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of(), List.of(), -1, 0, 0),
                new NativeSection(OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of(), List.of(), 0, -1, 0),
                new NativeSection(OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of(), List.of(), 0, 0, -1),
                new NativeSection(OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of(), List.of(), 1, 2, 0),
                new NativeSection(OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of(" "), List.of(), 0, 0, 0),
                new NativeSection(OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of("COPY", "ADD"), List.of(), 0, 0, 0))) {
            Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                    new WorkerCandidate(1, "12.2", snapshotId, okExec, null, badNative, okDeps,
                            List.of(), List.of(), List.of())));
        }

        // DependenciesSection edge branches
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative,
                        new DependenciesSection(OverallAssessment.COMPLETE, List.of()),
                        List.of(), List.of(), List.of())));
        List<CapabilityStatus> dupCaps = new ArrayList<>(allCapabilitiesNotRequired());
        dupCaps.set(1, dupCaps.get(0));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative,
                        new DependenciesSection(OverallAssessment.COMPLETE, dupCaps),
                        List.of(), List.of(), List.of())));
        List<CapabilityStatus> unqualComplete = new ArrayList<>(allCapabilitiesNotRequired());
        unqualComplete.set(0, new CapabilityStatus(
                CapabilityId.S01, false, true, "stub", ComponentAssessment.COMPLETE, List.of()));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative,
                        new DependenciesSection(OverallAssessment.COMPLETE, unqualComplete),
                        List.of(), List.of(), List.of())));
        List<CapabilityStatus> reqIncomplete = new ArrayList<>(allCapabilitiesNotRequired());
        reqIncomplete.set(0, new CapabilityStatus(
                CapabilityId.S01, true, true, "incomplete", ComponentAssessment.INCOMPLETE, List.of()));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative,
                        new DependenciesSection(OverallAssessment.COMPLETE, reqIncomplete),
                        List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, incExec, null, okNative,
                        new DependenciesSection(OverallAssessment.NOT_ASSESSED, reqIncomplete),
                        List.of(), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, incExec, null, okNative,
                        new DependenciesSection(OverallAssessment.INCOMPLETE, allCapabilitiesNotRequired()),
                        List.of(), List.of(), List.of())));

        // Slices edge branches: duplicate request_id, evaluated with selector seed, negative edge indices, ERROR valid
        SliceResultEntry errorSlice = new SliceResultEntry(
                "s-err", seed, SliceDirection.BACKWARD, SliceRelations.DATA, ScopeId.function(fn),
                ComponentAssessment.ERROR, List.of(), List.of(), List.of());
        ContractValidator.validateWorkerCandidate(new WorkerCandidate(
                1, "12.2", snapshotId, incExec, null, okNative, okDeps, List.of(errorSlice), List.of(), List.of()));

        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, incExec, null, okNative, okDeps,
                        List.of(errorSlice, errorSlice), List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative, okDeps,
                        List.of(new SliceResultEntry("s-bad-seed", seed, SliceDirection.BACKWARD,
                                SliceRelations.DATA, ScopeId.function(fn), ComponentAssessment.COMPLETE,
                                List.of(op), List.of(), List.of())),
                        List.of(), List.of())));
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative, okDeps,
                        List.of(new SliceResultEntry("s-neg-edge", op, SliceDirection.BACKWARD,
                                SliceRelations.DATA, ScopeId.function(fn), ComponentAssessment.COMPLETE,
                                List.of(op),
                                List.of(new SliceEdge(-1, 0, DependencyKind.DATA_REG,
                                        FactOrigin.NATIVE_CONTEXT_SENSITIVE, ScopeId.function(fn),
                                        QualificationStatus.QUALIFIED, List.of())),
                                List.of())),
                        List.of(), List.of())));

        // Checkers edge branches: duplicate checker, ERROR/NOT_EVALUATED with observations, bad OBS ID
        String obsKey = StatusEnums.computeCanonicalEvidenceKey(
                op, null, EvidenceKind.OBSERVATION, "CWE-476", "NULL_DEREF");
        String obsId = StatusEnums.computeObservationId("memory_corruption", "1.0", obsKey);
        Observation obs = new Observation(
                obsId, EvidenceKind.OBSERVATION, "CWE-476", op, null, obsKey, "Null deref", List.of());
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative, okDeps, List.of(),
                        List.of(
                                new CheckerResultEntry("c1", "1.0", ComponentAssessment.COMPLETE,
                                        null, List.of(), List.of()),
                                new CheckerResultEntry("c1", "1.0", ComponentAssessment.COMPLETE,
                                        null, List.of(), List.of())),
                        List.of())));
        for (ComponentAssessment disObsStatus : List.of(
                ComponentAssessment.NOT_EVALUATED, ComponentAssessment.ERROR)) {
            Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                    new WorkerCandidate(1, "12.2", snapshotId, incExec, null, okNative, okDeps, List.of(),
                            List.of(new CheckerResultEntry("c1", "1.0", disObsStatus, null, List.of(), List.of(obs))),
                            List.of())));
        }
        Assert.assertThrows(ContractValidationException.class, () -> ContractValidator.validateWorkerCandidate(
                new WorkerCandidate(1, "12.2", snapshotId, okExec, null, okNative, okDeps, List.of(),
                        List.of(new CheckerResultEntry("c1", "1.0", ComponentAssessment.COMPLETE, null, List.of(),
                                List.of(new Observation("OBS-bad", EvidenceKind.OBSERVATION, "CWE-476",
                                        op, null, obsKey, "Null deref", List.of())))),
                        List.of())));
    }

    @Test
    public void testCanonicalizeReportComparatorAndNullSectionBranches() {
        FunctionId fn = new FunctionId("ram", "0x401000");
        NativeOpId op0 = new NativeOpId("ram", "0x401010", 0);
        NativeOpId op1 = new NativeOpId("ram", "0x401014", 0);
        ContextId ctx = new ContextId(fn, List.of("0x400500"));
        String manifestSha = ProfileManifest.embeddedManifestSha256(ProfileManifest.PROFILE_ELF64);
        String artifactSha = "a".repeat(64);
        String snapshotId = StatusEnums.computeImportSnapshotId(artifactSha, manifestSha, "12.2_PUBLIC_20261016");
        AnalysisConfig effConfig = buildMaterializedElfConfig();
        String configSha = ContractValidator.computeConfigSha256(effConfig);

        // Null native and dependencies in FAILED report
        AnalysisReport failed = new AnalysisReport(
                1, "run-fail", artifactSha, "1.0", manifestSha, "sha256:" + "b".repeat(64),
                null, null, effConfig, configSha,
                new ExecutionSummary(ExecutionOutcome.FAILED, ExecutionReasonCode.INVALID_ENTRY),
                OverallAssessment.NOT_ASSESSED,
                new Resources(10L, null, null),
                null, null, null, List.of(), List.of(), List.of());
        AnalysisReport canonFailed = ContractValidator.canonicalizeReport(failed);
        Assert.assertNull(canonFailed.nativeSection());
        Assert.assertNull(canonFailed.dependencies());

        // Unsorted edges and unsorted observations (null + non-null contextId)
        SliceEdge edgeB = new SliceEdge(
                1, 0, DependencyKind.DATA_REG, FactOrigin.NATIVE_CONTEXT_SENSITIVE,
                ScopeId.function(fn), QualificationStatus.QUALIFIED, List.of());
        SliceEdge edgeA = new SliceEdge(
                0, 1, DependencyKind.DATA_REG, FactOrigin.NATIVE_CONTEXT_SENSITIVE,
                ScopeId.function(fn), QualificationStatus.QUALIFIED, List.of());
        String keyA = StatusEnums.computeCanonicalEvidenceKey(
                op0, null, EvidenceKind.OBSERVATION, "CWE-476", "A");
        String keyB = StatusEnums.computeCanonicalEvidenceKey(
                op0, ctx, EvidenceKind.OBSERVATION, "CWE-476", "B");
        Observation obsA = new Observation(
                StatusEnums.computeObservationId("memory_corruption", "1.0", keyA),
                EvidenceKind.OBSERVATION, "CWE-476", op0, null, keyA, "A", List.of());
        Observation obsB = new Observation(
                StatusEnums.computeObservationId("memory_corruption", "1.0", keyB),
                EvidenceKind.OBSERVATION, "CWE-476", op0, ctx, keyB, "B", List.of());

        AnalysisReport unsortedDetails = new AnalysisReport(
                1, "run-sort", artifactSha, "1.0", manifestSha, "sha256:" + "b".repeat(64),
                "12.2_PUBLIC_20261016", snapshotId, effConfig, configSha,
                new ExecutionSummary(ExecutionOutcome.SUCCESS, ExecutionReasonCode.COMPLETED),
                OverallAssessment.COMPLETE,
                new Resources(10L, 100L, 200L),
                null,
                new NativeSection(OverallAssessment.COMPLETE, allSatisfiedObligations(),
                        List.of("COPY"), List.of("COPY"), 1, 1, 0),
                new DependenciesSection(OverallAssessment.COMPLETE, allCapabilitiesNotRequired()),
                List.of(new SliceResultEntry(
                        "s1", op0, SliceDirection.BACKWARD, SliceRelations.DATA, ScopeId.function(fn),
                        ComponentAssessment.COMPLETE, List.of(op0, op1), List.of(edgeB, edgeA), List.of())),
                List.of(new CheckerResultEntry(
                        "memory_corruption", "1.0", ComponentAssessment.COMPLETE, null,
                        List.of(), List.of(obsB, obsA))),
                List.of());
        AnalysisReport sorted = ContractValidator.canonicalizeReport(unsortedDetails);
        ContractValidator.validateAnalysisReport(sorted);
        Assert.assertEquals(0, sorted.slices().get(0).edges().get(0).fromIndex());
        Assert.assertNull(sorted.checkers().get(0).observations().get(0).contextId());
    }
}
