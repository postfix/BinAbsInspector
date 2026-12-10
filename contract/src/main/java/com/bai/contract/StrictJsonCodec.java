package com.bai.contract;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.cfg.CoercionAction;
import com.fasterxml.jackson.databind.cfg.CoercionInputShape;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.type.LogicalType;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Map;
import java.util.TreeMap;

/**
 * Strict Jackson JSON codec, canonical UTF-8 JSON serializer, and SHA-256 helper.
 */
public final class StrictJsonCodec {

    private static final ObjectMapper STRICT_MAPPER = buildStrictMapper();
    private static final ObjectMapper PRETTY_MAPPER = buildStrictMapper()
            .copy()
            .enable(SerializationFeature.INDENT_OUTPUT);
    private static final ObjectMapper CANONICAL_MAPPER = buildStrictMapper()
            .copy()
            .disable(SerializationFeature.INDENT_OUTPUT)
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);

    private StrictJsonCodec() {
    }

    private static ObjectMapper buildStrictMapper() {
        JsonMapper.Builder builder = JsonMapper.builder()
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
                .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
                .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS)
                .disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT);

        JsonMapper mapper = builder.build();
        for (LogicalType type : new LogicalType[] {
                LogicalType.Boolean,
                LogicalType.Integer,
                LogicalType.Float,
                LogicalType.Textual,
                LogicalType.Enum
        }) {
            mapper.coercionConfigFor(type)
                    .setCoercion(CoercionInputShape.String, CoercionAction.Fail)
                    .setCoercion(CoercionInputShape.Integer, CoercionAction.Fail)
                    .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                    .setCoercion(CoercionInputShape.Boolean, CoercionAction.Fail)
                    .setCoercion(CoercionInputShape.EmptyString, CoercionAction.Fail);
        }
        mapper.coercionConfigFor(LogicalType.Integer)
                .setCoercion(CoercionInputShape.Integer, CoercionAction.TryConvert);
        mapper.coercionConfigFor(LogicalType.Boolean)
                .setCoercion(CoercionInputShape.Boolean, CoercionAction.TryConvert);
        mapper.coercionConfigFor(LogicalType.Textual)
                .setCoercion(CoercionInputShape.String, CoercionAction.TryConvert)
                .setCoercion(CoercionInputShape.EmptyString, CoercionAction.TryConvert);
        mapper.coercionConfigFor(LogicalType.Enum)
                .setCoercion(CoercionInputShape.String, CoercionAction.TryConvert);
        return mapper;
    }

    /**
     * Parses a strict JSON string into {@code type}, rejecting unknown fields, duplicate keys, and scalar coercions.
     */
    public static <T> T readValue(String json, Class<T> type) {
        try {
            return STRICT_MAPPER.readValue(json, type);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Strict JSON parse error: " + e.getOriginalMessage(), e);
        }
    }

    /**
     * Parses strict UTF-8 JSON bytes into {@code type}.
     */
    public static <T> T readValue(byte[] jsonBytes, Class<T> type) {
        try {
            return STRICT_MAPPER.readValue(jsonBytes, type);
        } catch (IOException e) {
            throw new IllegalArgumentException("Strict JSON parse error: " + e.getMessage(), e);
        }
    }

    /**
     * Parses strict JSON into a {@link JsonNode} tree, rejecting duplicate keys.
     */
    public static JsonNode readTree(String json) {
        try {
            return STRICT_MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Strict JSON parse error: " + e.getOriginalMessage(), e);
        }
    }

    /**
     * Serializes {@code value} as compact JSON.
     */
    public static String writeCompactJson(Object value) {
        try {
            return STRICT_MAPPER.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("JSON serialization error: " + e.getMessage(), e);
        }
    }

    /**
     * Serializes {@code value} as pretty-printed UTF-8 JSON.
     */
    public static String writePrettyJson(Object value) {
        try {
            return PRETTY_MAPPER.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("JSON serialization error: " + e.getMessage(), e);
        }
    }

    /**
     * Serializes {@code value} into canonical UTF-8 JSON (recursively sorted object keys, no extra whitespace).
     */
    public static String writeCanonicalJson(Object value) {
        try {
            JsonNode tree = CANONICAL_MAPPER.valueToTree(value);
            JsonNode sorted = sortObjectKeysRecursively(tree);
            return CANONICAL_MAPPER.writeValueAsString(sorted);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Canonical JSON serialization error: " + e.getMessage(), e);
        }
    }

    /**
     * Computes lowercase SHA-256 hex digest over canonical UTF-8 JSON of {@code value}.
     */
    public static String canonicalSha256(Object value) {
        return sha256Hex(writeCanonicalJson(value).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Computes lowercase SHA-256 hex digest of UTF-8 bytes of {@code text}.
     */
    public static String sha256Hex(String text) {
        return sha256Hex(text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Computes lowercase SHA-256 hex digest of {@code bytes}.
     */
    public static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(bytes);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static JsonNode sortObjectKeysRecursively(JsonNode node) {
        if (node == null || node.isNull()) {
            return node;
        }
        if (node.isObject()) {
            TreeMap<String, JsonNode> sortedFields = new TreeMap<>();
            for (Map.Entry<String, JsonNode> entry : node.properties()) {
                sortedFields.put(entry.getKey(), sortObjectKeysRecursively(entry.getValue()));
            }
            ObjectNode result = JsonNodeFactory.instance.objectNode();
            for (Map.Entry<String, JsonNode> entry : sortedFields.entrySet()) {
                result.set(entry.getKey(), entry.getValue());
            }
            return result;
        }
        if (node.isArray()) {
            ArrayNode result = JsonNodeFactory.instance.arrayNode(node.size());
            for (JsonNode element : node) {
                result.add(sortObjectKeysRecursively(element));
            }
            return result;
        }
        return node;
    }
}
