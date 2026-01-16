package ai.haltstate;

import ai.haltstate.exception.*;
import ai.haltstate.model.*;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Main client for the HaltState SDK.
 */
public class HaltStateClient implements AutoCloseable {
    private final HaltStateConfig config;
    private final HttpClient httpClient;
    private final ObjectMapper mapper;
    private final ExecutorService sseExecutor; // For background SSE threads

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
    }

    // --- Core Methods ---

    public CheckResult check(String action, Map<String, Object> params) {
        return check(action, params, null);
    }

    public CheckResult check(String action, Map<String, Object> params, String agentId) {
        String effectiveAgentId = agentId != null ? agentId : config.getAgentId();
        
        Map<String, Object> body = new HashMap<>();
        body.put("agent_id", effectiveAgentId);
        body.put("action", action);
        body.put("params", params);

        try {
            return post("/api/sentinel/action/check", body, CheckResult.class);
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
        long deadline = System.currentTimeMillis() + timeout.toMillis();
        long intervalMs = 5000;
        
        while (System.currentTimeMillis() < deadline) {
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
                    .POST(HttpRequest.BodyPublishers.ofString(json, java.nio.charset.StandardCharsets.UTF_8))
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
        sseExecutor.shutdownNow();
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
}
