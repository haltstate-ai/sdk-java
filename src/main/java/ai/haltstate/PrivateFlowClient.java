package ai.haltstate;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Server-side private read/reply decisions. Supply the dedicated scoped credential,
 * never a browser or general SDK credential. This client does not read or deliver messages.
 * Keep the exact requested reply bytes unchanged until the application sends them.
 */
public final class PrivateFlowClient {
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");
    private static final Pattern UUID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final ObjectMapper JSON = new ObjectMapper()
        .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final TypeReference<Map<String, Object>> RECEIPT_MAP = new TypeReference<>() {};
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final int MAX_RESPONSE = 128 * 1024;
    private final URI endpoint;
    private final String credential;
    private final HttpClient http;

    public record Scope(String operationId, String subjectAccount, String resourceAccount, String resourceId) {
        public Scope {
            for (var id : new String[]{operationId, subjectAccount, resourceAccount, resourceId}) {
                if (id == null || !ID.matcher(id).matches()) throw new IllegalArgumentException("Invalid private-flow identifier");
            }
        }
    }

    /** Only mayProceed is a gate. A replayed ALLOW is evidence, not permission to act again. */
    public record Result(String decision, boolean mayProceed, boolean replay, String receiptId, Map<String, Object> receipt) {}

    public PrivateFlowClient(String baseUrl, String scopedCredential) {
        URI base;
        try { base = URI.create(baseUrl); }
        catch (IllegalArgumentException | NullPointerException ex) { throw new IllegalArgumentException("Invalid private-flow base URL"); }
        String host = base.getHost();
        if (host == null || base.getRawUserInfo() != null || base.getRawQuery() != null || base.getRawFragment() != null
            || (!"https".equalsIgnoreCase(base.getScheme()) && !("http".equalsIgnoreCase(base.getScheme())
                && Set.of("127.0.0.1", "localhost", "[::1]").contains(host.toLowerCase(java.util.Locale.ROOT))))) {
            throw new IllegalArgumentException("Private-flow requires HTTPS or an explicit loopback HTTP URL");
        }
        if (scopedCredential == null || !scopedCredential.matches("hs_prr_[A-Za-z0-9_-]{43}")) {
            throw new IllegalArgumentException("Invalid private-flow scoped credential");
        }
        this.credential = scopedCredential;
        this.endpoint = URI.create(base.toASCIIString().replaceFirst("/+$", "") + "/api/haltstate/private-flow/");
        var transport = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(TIMEOUT);
        if ("http".equalsIgnoreCase(base.getScheme())) transport.proxy(HttpClient.Builder.NO_PROXY);
        this.http = transport.build();
    }

    public Result read(Scope scope) throws IOException, InterruptedException {
        return request(scope, "read", null, null);
    }

    /** Use a new reply operation ID and the prior read's receipt ID. */
    public Result reply(Scope scope, String readReceiptId, byte[] replyBytes) throws IOException, InterruptedException {
        if (readReceiptId == null || !UUID.matcher(readReceiptId).matches() || replyBytes == null) {
            throw new IllegalArgumentException("A canonical read receipt ID and the exact reply bytes are required");
        }
        return request(scope, "reply", readReceiptId, sha256(replyBytes));
    }

    private Result request(Scope scope, String phase, String readId, String replyHash) throws IOException, InterruptedException {
        Objects.requireNonNull(scope, "Private-flow scope required");
        var fields = new TreeMap<>(Map.of("operation_id", scope.operationId(), "subject_account", scope.subjectAccount(),
            "resource_account", scope.resourceAccount(), "resource_id", scope.resourceId()));
        if (readId != null) {
            fields.put("read_receipt_id", readId);
            fields.put("reply_sha256", replyHash);
        }
        // The API commits the compact, key-sorted UTF-8 request. Every identifier is ASCII.
        byte[] body = JSON.writeValueAsBytes(fields);
        var request = HttpRequest.newBuilder(endpoint.resolve(phase)).timeout(TIMEOUT)
            .header("Authorization", "Bearer " + credential).header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        var response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        try (var input = response.body()) {
            if (response.statusCode() != 200) throw new IOException("Private-flow decision unavailable (HTTP " + response.statusCode() + ")");
            byte[] bytes = input.readNBytes(MAX_RESPONSE + 1);
            if (bytes.length > MAX_RESPONSE) throw invalid();
            JsonNode envelope;
            try { envelope = JSON.readTree(bytes); }
            catch (IOException ex) { throw invalid(); }
            return validate(envelope, scope, phase, readId, replyHash, sha256(body));
        }
    }

    private static Result validate(JsonNode e, Scope scope, String phase, String readId, String replyHash, String requestHash) throws IOException {
        if (e == null || !e.isObject()) throw invalid();
        String id = text(e, "receipt_id"), decision = text(e, "decision");
        JsonNode allow = e.path("may_proceed"), replay = e.path("replay"), r = e.path("receipt");
        if (!UUID.matcher(id).matches() || !Set.of("ALLOW", "DENY").contains(decision) || !allow.isBoolean() || !replay.isBoolean()
            || allow.booleanValue() != ("ALLOW".equals(decision) && !replay.booleanValue()) || !r.isObject()
            || !"haltstate.private-read-reply.v1".equals(text(r, "schema_version"))
            || !id.equals(text(r, "receipt_id")) || !id.equals(text(r, "export_id")) || !decision.equals(text(r, "decision"))
            || !phase.equals(text(r, "phase")) || !scope.operationId().equals(text(r, "operation_id"))
            || !requestHash.equals(text(r, "request_sha256"))
            || !nullableEquals(r, "read_receipt_id", readId) || !nullableEquals(r, "reply_sha256", replyHash)) throw invalid();
        text(r, "agent_id");
        text(r, "reason_code");
        String generated = text(r, "generated_at");
        Instant issued = instant(generated), expires = instant(text(r, "expires_at"));
        Instant now = Instant.now();
        if (!expires.isAfter(issued) || (allow.booleanValue() && (issued.isAfter(now) || !expires.isAfter(now)))) throw invalid();
        validateSignedShape(r, id, generated);
        return new Result(decision, allow.booleanValue(), replay.booleanValue(), id, JSON.convertValue(r, RECEIPT_MAP));
    }

    // Structural checks for the HTTPS response, not standalone verification with a trusted signing key.
    private static void validateSignedShape(JsonNode r, String id, String generated) throws IOException {
        JsonNode s = r.path("signature"), m = s.path("manifest"), signer = m.path("signer"), i = r.path("integrity");
        String digest = text(m, "payload_sha256");
        Map<String, Object> payload = JSON.convertValue(r, RECEIPT_MAP);
        payload.remove("signature");
        payload.remove("integrity");
        String canonical = JSON.writer().with(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS).writeValueAsString(payload);
        if (!"Ed25519".equals(text(s, "algorithm")) || !"haltstate.inline-proof-export.v1".equals(text(m, "schema_version"))
            || !id.equals(text(m, "export_id")) || !text(r, "tenant_id").equals(text(m, "tenant_id"))
            || !sha256(canonical.getBytes(StandardCharsets.UTF_8)).equals(digest) || !digest.equals(text(i, "hash"))
            || !("sha256:" + digest).equals(text(s, "hash")) || !"signed".equals(text(i, "evidence_mode"))
            || !"SHA-256".equals(text(i, "algorithm")) || !generated.equals(text(i, "signed_at"))
            || !generated.equals(text(s, "signed_at")) || !text(s, "signing_key_id").equals(text(signer, "key_id"))
            || !SHA256.matcher(text(signer, "public_key_fingerprint")).matches()) throw invalid();
        String encoded = text(s, "value");
        try {
            byte[] signature = Base64.getDecoder().decode(encoded);
            if (signature.length != 64 || !Base64.getEncoder().encodeToString(signature).equals(encoded)) throw invalid();
        } catch (IllegalArgumentException ex) { throw invalid(); }
    }

    private static Instant instant(String value) throws IOException {
        try {
            var parsed = OffsetDateTime.parse(value);
            if (parsed.getOffset().getTotalSeconds() != 0) throw invalid();
            return parsed.toInstant();
        } catch (DateTimeParseException ex) { throw invalid(); }
    }

    private static boolean nullableEquals(JsonNode node, String name, String expected) {
        JsonNode value = node.path(name);
        return expected == null ? value.isNull() : value.isTextual() && expected.equals(value.textValue());
    }

    private static String text(JsonNode node, String name) throws IOException {
        JsonNode value = node.path(name);
        if (!value.isTextual() || value.textValue().isBlank()) throw invalid();
        return value.textValue();
    }

    private static IOException invalid() { return new IOException("Invalid private-flow decision receipt"); }
    private static String sha256(byte[] value) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value)); }
        catch (NoSuchAlgorithmException ex) { throw new IllegalStateException("SHA-256 unavailable", ex); }
    }
}
