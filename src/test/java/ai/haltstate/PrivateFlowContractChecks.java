package ai.haltstate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.Objects;

class PrivateFlowContractChecks {
    private static final String CREDENTIAL = "hs_prr_" + "a".repeat(43);
    private static final String READ_ID = "00000000-0000-4000-a000-000000000001";
    private static final String REPLY_ID = "00000000-0000-4000-a000-000000000002";
    private static final String READ_HASH = "1bcc7177744a25bef705eafe5a106391eda9b8cf568d4b670fcb3666535bb308";
    private static final String REPLY_HASH = "8ac18d1852640e7079511bcc50071d4c6ae0af28a66223a6fa2eb6ffb43a63ca";
    private static final String CONTENT_HASH = "f12f6491ee00fbff2f9642fadfe3135be9d78b621b56b8b35ce3bf2bc7155384";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String ALLOW = receipt(false, "2025-01-01", "2099-01-01", "825c8565bd69c2cc8546e00f8f34035d99363ffb2fbf714f600102b6a1251748");
    private static final String DENY = receipt(true, "2025-01-01", "2099-01-01", "325f4cafbf99a67f0dc85bb402d54947c5564cba3dceb604d2140141d3be468e");
    private static final String EXPIRED = receipt(false, "2025-01-01", "2025-01-03", "d43f4dec9a04c596289351bedb9a73c4ca8f461c1b3cf3fd34b813f5ef4de94c");
    private static final String FUTURE = receipt(false, "2098-01-01", "2099-01-01", "6145ee8223ebaed4454f46d8ea70f8cbdd620e9dc1290561326be909fa230fdd");

    // Fixed synthetic identifiers, byte-independent wire hashes, and a structurally signed
    // envelope. This is a transport test; offline signature verification is separate.
    private static String receipt(boolean reply, String start, String end, String digest) {
        String id = reply ? REPLY_ID : READ_ID;
        String decision = reply ? "DENY" : "ALLOW";
        String signedAt = start + "T00:00:00Z";
        var root = JSON.createObjectNode().put("decision", decision).put("may_proceed", !reply)
            .put("replay", false).put("receipt_id", id);
        var r = root.putObject("receipt").put("schema_version", "haltstate.private-read-reply.v1")
            .put("receipt_id", id).put("export_id", id).put("tenant_id", "tenant").put("agent_id", "agent")
            .put("operation_id", reply ? "op-reply" : "op").put("phase", reply ? "reply" : "read").put("decision", decision)
            .put("reason_code", reply ? "denied" : "allowed").put("request_sha256", reply ? REPLY_HASH : READ_HASH)
            .put("read_receipt_id", reply ? READ_ID : null).put("reply_sha256", reply ? CONTENT_HASH : null)
            .put("generated_at", signedAt).put("expires_at", end + "T00:00:00Z");
        var sig = r.putObject("signature").put("algorithm", "Ed25519")
            .put("value", java.util.Base64.getEncoder().encodeToString(new byte[64]))
            .put("signed_at", signedAt).put("signing_key_id", "fixture").put("hash", "sha256:" + digest);
        var manifest = sig.putObject("manifest").put("schema_version", "haltstate.inline-proof-export.v1")
            .put("export_id", id).put("tenant_id", "tenant").put("payload_sha256", digest);
        manifest.putObject("signer").put("key_id", "fixture").put("public_key_fingerprint", READ_HASH);
        r.putObject("integrity").put("evidence_mode", "signed").put("signed_at", signedAt)
            .put("algorithm", "SHA-256").put("hash", digest);
        return root.toString();
    }

    interface Checked { void run() throws Exception; }
    static void assertTrue(boolean actual) { if (!actual) throw new AssertionError("Expected true"); }
    static void assertFalse(boolean actual) { assertTrue(!actual); }
    static void assertNotNull(Object actual) { assertTrue(actual != null); }
    static void assertEquals(Object expected, Object actual) {
        if (!Objects.equals(expected, actual)) throw new AssertionError("Expected " + expected + ", got " + actual);
    }
    static void assertThrows(Class<? extends Exception> expected, Checked check) {
        try { check.run(); }
        catch (Exception e) { if (expected.isInstance(e)) return; throw new AssertionError(e); }
        throw new AssertionError("Expected " + expected.getSimpleName());
    }
    public static void main(String[] args) throws Exception {
        var checks = new PrivateFlowContractChecks();
        for (Checked check : List.<Checked>of(checks::sendsOnlyScopeAndDigestToDecisionRoutes,
                checks::rejectsMalformedOrConflictingGrants, checks::doesNotFollowRedirectOrTrustAnErrorBody,
                checks::acceptsReplayOnlyAsEvidence, checks::rejectsUnsafeConfigurationBeforeCredentialUse,
                checks::loopbackBearerNeverUsesSystemProxy)) {
            checks.setUp();
            try { check.run(); } finally { checks.stop(); }
        }
        System.out.println("6 private-flow Java SDK contract checks passed");
    }
    private final PrivateFlowClient.Scope scope =
        new PrivateFlowClient.Scope("op", "account-a", "account-a", "item");
    private HttpServer server;
    private String base;

    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }
    void stop() { server.stop(0); }

    private static void respond(HttpExchange e, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        e.getResponseHeaders().set("Content-Type", "application/json");
        e.sendResponseHeaders(status, bytes.length);
        try (var stream = e.getResponseBody()) { stream.write(bytes); }
    }

    void sendsOnlyScopeAndDigestToDecisionRoutes() throws Exception {
        var paths = new ArrayList<String>();
        var auth = new ArrayList<String>();
        var methods = new ArrayList<String>();
        var bodies = new ArrayList<JsonNode>();
        server.createContext("/", exchange -> {
            paths.add(exchange.getRequestURI().getPath());
            auth.add(exchange.getRequestHeaders().getFirst("Authorization"));
            methods.add(exchange.getRequestMethod());
            bodies.add(JSON.readTree(exchange.getRequestBody()));
            respond(exchange, 200, paths.size() == 1 ? ALLOW : DENY);
        });
        server.start();
        var flow = new PrivateFlowClient(base + "/ops/", CREDENTIAL);
        var read = flow.read(scope);
        assertTrue(read.mayProceed());
        assertEquals("ALLOW", read.decision());
        assertEquals(READ_ID, read.receiptId());
        var replyScope = new PrivateFlowClient.Scope("op-reply", "account-a", "account-a", "item");
        var reply = flow.reply(replyScope, read.receiptId(), new byte[]{0, -1, 'a', 'b', 'c', 13, 10});
        assertFalse(reply.mayProceed());
        assertEquals("DENY", reply.decision());
        assertEquals(REPLY_ID, reply.receiptId());
        assertNotNull(reply.receipt());
        assertEquals(List.of("/ops/api/haltstate/private-flow/read", "/ops/api/haltstate/private-flow/reply"), paths);
        assertEquals(List.of("POST", "POST"), methods);
        assertEquals(List.of("Bearer " + CREDENTIAL, "Bearer " + CREDENTIAL), auth);
        var expected = JSON.createObjectNode().put("operation_id", "op").put("subject_account", "account-a")
            .put("resource_account", "account-a").put("resource_id", "item");
        assertEquals(expected, bodies.get(0));
        assertEquals(expected.put("operation_id", "op-reply").put("read_receipt_id", READ_ID)
            .put("reply_sha256", "f12f6491ee00fbff2f9642fadfe3135be9d78b621b56b8b35ce3bf2bc7155384"), bodies.get(1));
    }

    void rejectsMalformedOrConflictingGrants() throws Exception {
        var response = new AtomicReference<String>();
        server.createContext("/", e -> respond(e, 200, response.get()));
        server.start();
        var flow = new PrivateFlowClient(base, CREDENTIAL);
        for (String invalid : List.of(
            ALLOW.replace("ALLOW", "UNKNOWN"), ALLOW.replace("ALLOW", "DENY"),
            ALLOW.replace("true", "\"true\""), ALLOW.replace("\"receipt_id\":\"" + READ_ID + "\",", ""),
            ALLOW.replace(READ_ID, "not-a-uuid"), EXPIRED, FUTURE, ALLOW.replace("\"allowed\"", "\"other\""),
            ALLOW.replace("Ed25519", "unsigned"), ALLOW.replace("haltstate.inline-proof-export.v1", "other"),
            ALLOW.replace("haltstate.private-read-reply.v1", "other"), ALLOW.replace(READ_HASH, REPLY_HASH),
            ALLOW.replace("\"op\"", "\"detached\""), ALLOW.replace("\"phase\":\"read\"", "\"phase\":\"reply\""),
            ALLOW.replaceFirst(READ_ID, REPLY_ID), ALLOW.replace("\"replay\":false", "\"replay\":true"),
            ALLOW.replace("signed\"", "unsigned\""), ALLOW + "{}", "not json",
            ALLOW.replace("\"may_proceed\":true", "\"may_proceed\":false,\"may_proceed\":true"))) {
            response.set(invalid);
            assertThrows(IOException.class, () -> flow.read(scope));
        }
    }

    void acceptsReplayOnlyAsEvidence() throws Exception {
        String replay = EXPIRED.replace("\"replay\":false", "\"replay\":true")
            .replace("\"may_proceed\":true", "\"may_proceed\":false");
        server.createContext("/", e -> respond(e, 200, replay));
        server.start();
        var result = new PrivateFlowClient(base, CREDENTIAL).read(scope);
        assertTrue(result.replay());
        assertFalse(result.mayProceed());
    }

    void doesNotFollowRedirectOrTrustAnErrorBody() throws Exception {
        var calls = new AtomicInteger();
        var status = new AtomicInteger(307);
        server.createContext("/", e -> {
            calls.incrementAndGet();
            if (status.get() == 307) e.getResponseHeaders().set("Location", base + "/sink");
            respond(e, status.get(), ALLOW);
        });
        server.start();
        var flow = new PrivateFlowClient(base, CREDENTIAL);
        assertThrows(IOException.class, () -> flow.read(scope));
        assertEquals(1, calls.get());
        status.set(503);
        assertThrows(IOException.class, () -> flow.read(scope));
        assertEquals(2, calls.get());
    }

    void rejectsUnsafeConfigurationBeforeCredentialUse() {
        for (String url : List.of("http://external.example", "https://user@external.example",
            "https://external.example?next=1", "https://external.example#fragment", "ftp://example.test")) {
            assertThrows(IllegalArgumentException.class, () -> new PrivateFlowClient(url, CREDENTIAL));
        }
        assertThrows(IllegalArgumentException.class, () -> new PrivateFlowClient(base, " "));
        assertThrows(IllegalArgumentException.class, () -> new PrivateFlowClient(base, "generic-test-api-key"));
    }

    void loopbackBearerNeverUsesSystemProxy() throws Exception {
        server.createContext("/", e -> respond(e, 200, ALLOW));
        server.start();
        var previous = java.net.ProxySelector.getDefault();
        try {
            java.net.ProxySelector.setDefault(java.net.ProxySelector.of(new InetSocketAddress("127.0.0.1", 1)));
            assertTrue(new PrivateFlowClient(base, CREDENTIAL).read(scope).mayProceed());
        } finally { java.net.ProxySelector.setDefault(previous); }
    }
}
