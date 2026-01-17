package ai.haltstate;

import ai.haltstate.exception.*;
import ai.haltstate.model.*;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.Set;
import java.nio.charset.StandardCharsets;

/**
 * Main client for the HaltState SDK.
 */
public class HaltStateClient implements AutoCloseable {
    private final HaltStateConfig config;
    private final HttpClient httpClient;
    private final ObjectMapper mapper;
    private final ExecutorService sseExecutor; // For background SSE threads
    private final ScheduledExecutorService killSwitchExecutor;
    private final AtomicBoolean sseStop = new AtomicBoolean(false);
    private final AtomicReference<KillSwitchTriggered> killSwitchTriggered = new AtomicReference<>();
    private final Set<String> pendingApprovals = ConcurrentHashMap.newKeySet();
    private final Object sseLock = new Object();
    private final Object killSwitchLock = new Object();
    private volatile Future<?> sseFuture;
    private volatile ScheduledFuture<?> killSwitchTask;
    private volatile Consumer<ApprovalDecision> approvalCallback;
    private volatile boolean closed = false;

    public HaltStateClient(HaltStateConfig config) {
        this.config = config;
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(config.getTimeout())
                .build();
        this.mapper = JsonMapper.builder()
                .addModule(new JavaTimeModule())
                .build();
        this.sseExecutor = Executors.newCachedThreadPool();
        this.killSwitchExecutor = Executors.newSingleThreadScheduledExecutor();
        if (config.isEnableKillSwitch()) {
            startKillSwitch(config.getKillSwitchInterval(), config.getAgentId());
        }
    }

    // --- Core Methods ---

    public CheckResult check(String action, Map<String, Object> params) {
        return check(action, params, null);
    }

    public CheckResult check(String action, Map<String, Object> params, String agentId) {
        ensureKillSwitchNotTriggered();
        String effectiveAgentId = agentId != null ? agentId : config.getAgentId();
        
        Map<String, Object> body = new HashMap<>();
        body.put("agent_id", effectiveAgentId);
        body.put("action", action);
        body.put("params", params);

        try {
            CheckResult result = post("/api/sentinel/action/check", body, CheckResult.class);
            if (result != null && result.isRequiresApproval() && result.getApprovalId() != null) {
                pendingApprovals.add(result.getApprovalId());
            }
            return result;
        } catch (HaltStateConnectionError e) {
            if (config.isFailOpen()) {
                // Fail-open: construct a dummy ALLOW result
                CheckResult result = new CheckResult();
                result.setDecision(CheckResult.Decision.ALLOW);
                result.setReason("Fail-open: Connection error ignored");
                return result;
            }
            throw e;
        }
    }

    /**
     * Idempotent guard check using the try-with-resources pattern.
     * Note: In Java, this returns a Permit which implements AutoCloseable is not quite right because
     * usage is `try (Permit p = client.guard(...))`. But Permit is data. 
     * The Contract says "Yields Permit (context manager)".
     * In Java, we can't easily do "with client.guard()". 
     * Instead, we'll return a GuardContext object that implements AutoCloseable.
     */
    public GuardContext guard(String action, Map<String, Object> params, String idempotencyKey) {
        return guard(action, params, idempotencyKey, null);
    }

    public GuardContext guard(String action, Map<String, Object> params, String idempotencyKey, String agentId) {
        ensureKillSwitchNotTriggered();
        String effectiveAgentId = agentId != null ? agentId : config.getAgentId();
        
        Map<String, Object> body = new HashMap<>();
        body.put("agent_id", effectiveAgentId);
        body.put("action", action);
        body.put("params", params);
        if (idempotencyKey != null) {
            body.put("idempotency_key", idempotencyKey);
        }

        // Response format for guard is different:
        // { "status": "allowed|denied|pending|expired", ... }
        GuardResponse response = post("/api/sentinel/action/guard", body, GuardResponse.class);

        if ("pending".equals(response.status)) {
            if (response.approvalId != null) {
                pendingApprovals.add(response.approvalId);
            }
            throw new ApprovalPending(response.approvalId, idempotencyKey, action);
        }
        if ("denied".equals(response.status)) {
            throw new ActionDenied(response.reason, response.policyId);
        }
        if ("expired".equals(response.status)) {
            throw new ActionExpired(idempotencyKey);
        }

        // If allowed, create Permit
        Permit permit = new Permit();
        permit.setApprovalId(response.approvalId);
        permit.setAction(action);
        permit.setIdempotencyKey(idempotencyKey);
        permit.setApprovedAt(response.approvedAt);
        permit.setApprover(response.approver);

        return new GuardContext(this, permit, effectiveAgentId);
    }
    
    public void report(CheckResult checkResult, String status, Map<String, Object> result) {
        report(checkResult, status, result, null, null);
    }

    public void report(CheckResult checkResult, String status, Map<String, Object> result, String agentId, String action) {
         String effectiveAgentId = agentId != null ? agentId : config.getAgentId();
         Map<String, Object> body = new HashMap<>();
         body.put("request_id", checkResult.getRequestId());
         body.put("agent_id", effectiveAgentId);
         body.put("action", action); // Optional if in checkResult, but explicit is good
         body.put("status", status);
         body.put("decision", checkResult.getDecision());
         body.put("policy_id", checkResult.getPolicyId());
         body.put("result", result);

         // Best effort - fire and forget (async) or swallow exception
         CompletableFuture.runAsync(() -> {
             try {
                post("/api/sentinel/action/report", body, Void.class);
             } catch (Exception e) {
                 // Ignore
             }
         });
    }

    public ApprovalDecision waitForApproval(String approvalId) {
        return waitForApproval(approvalId, Duration.ofHours(1));
    }

    public ApprovalDecision waitForApproval(String approvalId, Duration timeout) {
        ensureKillSwitchNotTriggered();
        long deadline = System.currentTimeMillis() + timeout.toMillis();
        long intervalMs = 5000;
        
        while (System.currentTimeMillis() < deadline) {
            ensureKillSwitchNotTriggered();
            try {
                ApprovalDecision decision = get("/api/sentinel/approval/" + approvalId, ApprovalDecision.class);
                if (decision.getStatus() != ApprovalDecision.Status.PENDING) {
                    return decision;
                }
            } catch (Exception e) {
                // Log/Ignore and retry
            }
            
            try {
                Thread.sleep(intervalMs);
                intervalMs = Math.min(intervalMs * 3 / 2, 30000); // Backoff 1.5x up to 30s
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new HaltStateError("Interrupted while waiting for approval", e);
            }
        }
        throw new HaltStateApprovalTimeoutError("Timed out waiting for approval: " + approvalId);
    }

    /**
     * Register callback for approval events via SSE.
     */
    public void onApproval(Consumer<ApprovalDecision> callback) {
        onApproval(callback, 24);
    }

    public void onApproval(Consumer<ApprovalDecision> callback, int catchUpHours) {
        ensureKillSwitchNotTriggered();
        if (callback == null) {
            throw new IllegalArgumentException("callback is required");
        }
        this.approvalCallback = callback;
        synchronized (sseLock) {
            if (sseFuture != null && !sseFuture.isDone()) {
                return;
            }
            sseStop.set(false);
            sseFuture = sseExecutor.submit(() -> runApprovalStream(catchUpHours));
        }
    }

    /**
     * Start background kill switch heartbeat polling.
     */
    public CompletableFuture<Void> startKillSwitch(Duration interval, String agentId) {
        synchronized (killSwitchLock) {
            if (killSwitchTask != null && !killSwitchTask.isDone()) {
                throw new HaltStateError("Kill switch already running");
            }
            Duration effectiveInterval = interval != null ? interval : config.getKillSwitchInterval();
            String effectiveAgentId = agentId != null ? agentId : config.getAgentId();
            CompletableFuture<Void> future = new CompletableFuture<>();
            killSwitchTask = killSwitchExecutor.scheduleWithFixedDelay(
                () -> pollKillSwitch(effectiveAgentId, future),
                0,
                Math.max(1, effectiveInterval.toMillis()),
                TimeUnit.MILLISECONDS
            );
            return future;
        }
    }

    public boolean isListening() {
        Future<?> current = sseFuture;
        return current != null && !current.isDone();
    }

    public boolean isKillSwitchActive() {
        ScheduledFuture<?> current = killSwitchTask;
        return current != null && !current.isDone();
    }

    public int pendingApprovalCount() {
        return pendingApprovals.size();
    }
    
    // Package-private for GuardContext
    void reportGuardOutcome(String idempotencyKey, String action, String agentId, boolean success, String error) {
         Map<String, Object> body = new HashMap<>();
         body.put("idempotency_key", idempotencyKey);
         body.put("action", action);
         body.put("agent_id", agentId);
         body.put("outcome", success ? "success" : "error");
         if (error != null) {
             body.put("error", error);
         }
         
         CompletableFuture.runAsync(() -> {
             try {
                post("/api/sentinel/action/guard/report", body, Void.class);
             } catch (Exception e) {
                 // Ignore
             }
         });
    }

    private void runApprovalStream(int catchUpHours) {
        Instant lastSeen = catchUpHours > 0
            ? Instant.now().minus(Duration.ofHours(catchUpHours))
            : null;

        while (!closed && !sseStop.get()) {
            String url = buildApprovalStreamUrl(lastSeen);
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Accept", "text/event-stream")
                .header("Cache-Control", "no-cache")
                .header("X-Tenant-Id", config.getTenantId())
                .header("X-API-Key", config.getApiKey())
                .GET()
                .build();

            try {
                HttpResponse<java.io.InputStream> response = httpClient.send(
                    request,
                    HttpResponse.BodyHandlers.ofInputStream()
                );
                int status = response.statusCode();
                if (status == 401 || status == 403) {
                    throw new HaltStateAuthError("Authentication failed: " + status);
                }
                if (status >= 500) {
                    throw new HaltStateConnectionError("Server error " + status, null);
                }
                if (status >= 400) {
                    throw new HaltStateError("API Error " + status);
                }

                try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(response.body(), StandardCharsets.UTF_8)
                )) {
                    String line;
                    while (!closed && !sseStop.get() && (line = reader.readLine()) != null) {
                        if (!line.startsWith("data:")) {
                            continue;
                        }
                        String payload = line.substring("data:".length()).trim();
                        if (payload.isEmpty()) {
                            continue;
                        }
                        JsonNode node = mapper.readTree(payload);
                        String type = node.path("type").asText("");
                        if (!"APPROVAL_CREATED".equals(type) && !"APPROVAL_DECISION".equals(type)) {
                            continue;
                        }

                        ApprovalDecision decision = toApprovalDecision(node);
                        if (decision.getRequestId() != null) {
                            pendingApprovals.remove(decision.getRequestId());
                        }
                        Consumer<ApprovalDecision> callback = approvalCallback;
                        if (callback != null) {
                            callback.accept(decision);
                        }

                        Instant eventTimestamp = parseEventTimestamp(node);
                        if (eventTimestamp != null) {
                            lastSeen = eventTimestamp;
                        }
                    }
                }
            } catch (Exception e) {
                // Reconnect on failure
            }

            if (!closed && !sseStop.get()) {
                try {
                    Thread.sleep(2000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    private String buildApprovalStreamUrl(Instant lastSeen) {
        StringBuilder url = new StringBuilder();
        url.append(config.getBaseUrl())
            .append("/api/sentinel/approvals/stream?tenant_id=")
            .append(urlEncode(config.getTenantId()));
        if (lastSeen != null) {
            String timestamp = DateTimeFormatter.ISO_INSTANT.format(lastSeen);
            url.append("&last_seen=").append(urlEncode(timestamp));
        }
        return url.toString();
    }

    private Instant parseEventTimestamp(JsonNode node) {
        String raw = getText(node, "decided_at");
        if (raw == null) {
            raw = getText(node, "timestamp");
        }
        return parseTimestamp(raw);
    }

    private ApprovalDecision toApprovalDecision(JsonNode node) {
        ApprovalDecision decision = new ApprovalDecision();
        decision.setRequestId(getText(node, "request_id"));
        decision.setApprover(getText(node, "approver"));
        decision.setReason(getText(node, "reason"));
        decision.setAgentId(getText(node, "agent_id"));
        decision.setAction(getText(node, "action"));
        String decidedAt = getText(node, "decided_at");
        if (decidedAt == null) {
            decidedAt = getText(node, "timestamp");
        }
        decision.setDecidedAt(decidedAt);
        decision.setStatus(parseStatus(getText(node, "status")));
        boolean catchup = node.path("catchup").asBoolean(false)
            || node.path("is_catchup").asBoolean(false);
        decision.setCatchup(catchup);
        return decision;
    }

    private ApprovalDecision.Status parseStatus(String status) {
        if (status == null) {
            return ApprovalDecision.Status.PENDING;
        }
        switch (status.toLowerCase(Locale.ROOT)) {
            case "approved":
                return ApprovalDecision.Status.APPROVED;
            case "rejected":
                return ApprovalDecision.Status.REJECTED;
            case "expired":
                return ApprovalDecision.Status.EXPIRED;
            case "pending":
            default:
                return ApprovalDecision.Status.PENDING;
        }
    }

    private String getText(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        return value.asText();
    }

    private Instant parseTimestamp(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(raw);
        } catch (Exception ignored) {
            try {
                return OffsetDateTime.parse(raw).toInstant();
            } catch (Exception ignoredAgain) {
                return null;
            }
        }
    }

    private String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private void pollKillSwitch(String agentId, CompletableFuture<Void> future) {
        try {
            String status = getKillSwitchStatus(agentId);
            if ("KILL".equals(status) || "PAUSE".equals(status)) {
                KillSwitchTriggered triggered = new KillSwitchTriggered(status);
                killSwitchTriggered.set(triggered);
                if (future != null && !future.isDone()) {
                    future.completeExceptionally(triggered);
                }
                stopKillSwitch();
            }
        } catch (Exception e) {
            // Ignore heartbeat failures
        }
    }

    private String getKillSwitchStatus(String agentId) {
        String encodedAgent = urlEncode(agentId != null ? agentId : config.getAgentId());
        HeartbeatResponse response = get(
            "/api/sentinel/heartbeat?agent_id=" + encodedAgent,
            HeartbeatResponse.class
        );
        if (response == null || response.status == null) {
            return "OK";
        }
        return response.status.toUpperCase(Locale.ROOT);
    }

    private void stopKillSwitch() {
        synchronized (killSwitchLock) {
            if (killSwitchTask != null) {
                killSwitchTask.cancel(true);
                killSwitchTask = null;
            }
        }
    }

    private void stopApprovalListener() {
        sseStop.set(true);
        Future<?> current = sseFuture;
        if (current != null) {
            current.cancel(true);
        }
    }

    private void ensureKillSwitchNotTriggered() {
        KillSwitchTriggered triggered = killSwitchTriggered.get();
        if (triggered != null) {
            throw triggered;
        }
    }

    // --- Private Helpers ---

    private <T> T post(String path, Object body, Class<T> responseType) {
        try {
            String json = mapper.writeValueAsString(body);
            String url = config.getBaseUrl() + path;
            
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .header("Content-Type", "application/json; charset=utf-8")
                    .header("X-Tenant-Id", config.getTenantId())
                    .header("X-API-Key", config.getApiKey())
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();
            
            return send(request, responseType);
        } catch (IOException e) {
            throw new HaltStateError("Failed to serialize request body", e);
        }
    }

    private <T> T get(String path, Class<T> responseType) {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(config.getBaseUrl() + path))
                .header("Content-Type", "application/json")
                .header("X-Tenant-Id", config.getTenantId())
                .header("X-API-Key", config.getApiKey())
                .GET()
                .build();
        return send(request, responseType);
    }

    private <T> T send(HttpRequest request, Class<T> responseType) {
        int attempts = 0;
        Exception lastError = null;
        
        while (attempts <= config.getRetryCount()) {
            try {
                HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
                
                int status = response.statusCode();
                if (status == 429) {
                    attempts++;
                    // Simple backoff
                    Thread.sleep(1000 * attempts);
                    continue;
                }
                if (status == 401 || status == 403) {
                    throw new HaltStateAuthError("Authentication failed: " + status);
                }
                if (status >= 500) {
                     attempts++;
                     Thread.sleep(1000 * attempts);
                     lastError = new HaltStateConnectionError("Server error " + status, null);
                     continue;
                }
                if (status >= 400) {
                     throw new HaltStateError("API Error " + status + ": " + response.body());
                }
                
                if (responseType == Void.class) return null;
                return mapper.readValue(response.body(), responseType);
                
            } catch (IOException | InterruptedException e) {
                lastError = new HaltStateConnectionError("Network error", e);
                attempts++;
                try { Thread.sleep(500 * attempts); } catch (InterruptedException ignore) {}
            }
        }
        
        if (config.isFailOpen()) {
            // Only strictly valid for check(), but if we are here in send(), we are generic.
            // HaltStateClient logic should handle fail-open at method level if semantics allow.
            // For generic send(), we throw.
        }
        
        throw new HaltStateConnectionError("Request failed after retries", lastError);
    }

    @Override
    public void close() {
        closed = true;
        stopApprovalListener();
        stopKillSwitch();
        sseExecutor.shutdownNow();
        killSwitchExecutor.shutdownNow();
        pendingApprovals.clear();
        approvalCallback = null;
    }

    // Inner class for Guard response
    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class GuardResponse {
        public String status;
        @JsonProperty("approval_id") public String approvalId;
        @JsonProperty("approved_at") public String approvedAt;
        public String approver;
        public String reason;
        @JsonProperty("policy_id") public String policyId;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class HeartbeatResponse {
        public String status;
    }
}
