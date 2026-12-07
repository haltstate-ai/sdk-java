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
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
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
import java.security.MessageDigest;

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

    /** Return the immutable client configuration. It contains the API key. */
    public HaltStateConfig getConfig() {
        return config;
    }

    // --- Core Methods ---

    public CheckResult check(String action, Map<String, Object> params) {
        return check(action, params, null);
    }

    public CheckResult check(String action, Map<String, Object> params, String agentId) {
        return check(action, params, agentId, null);
    }
    public CheckResult check(String action, Map<String, Object> params, String agentId, EvidenceContext evidenceContext) {
        ensureKillSwitchNotTriggered();
        String effectiveAgentId = agentId != null ? agentId : config.getAgentId();
        
        Map<String, Object> body = new HashMap<>();
        body.put("agent_id", effectiveAgentId);
        body.put("action", action);
        body.put("params", params);
        EvidenceContext context = evidenceContext != null ? evidenceContext : new EvidenceContext(UUID.randomUUID().toString());
        if (context.correlation_id == null || context.correlation_id.isBlank()) context.correlation_id = UUID.randomUUID().toString();
        body.put("evidence_context", context);

        try {
            CheckResult result = post("/api/sentinel/action/check", body, CheckResult.class);
            result.setEvidenceContext(context); result.setAction(action); result.setAgentId(effectiveAgentId);
            if (evidenceContext != null) {
                AttachmentReceipt capture=captureSafeFields(result.getEvidenceId(),effectiveAgentId,action,"input",params);
                result.setInputCapture(capture); if (capture!=null) result.setCaptureState(capture.state);
            }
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
                result.setEvidenceContext(context); result.setAction(action); result.setAgentId(effectiveAgentId);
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
        return guard(action, params, idempotencyKey, null, null, null);
    }

    public GuardContext guard(String action, Map<String, Object> params, String idempotencyKey, String agentId) {
        return guard(action, params, idempotencyKey, agentId, null, null);
    }

    public GuardContext guard(
        String action,
        Map<String, Object> params,
        String idempotencyKey,
        String agentId,
        String resource,
        String riskClass
    ) {
        return guard(action, params, idempotencyKey, agentId, resource, riskClass, null);
    }

    /** Additive guard overload; context is audit metadata, never policy input. */
    public GuardContext guard(
        String action,
        Map<String, Object> params,
        String idempotencyKey,
        String agentId,
        String resource,
        String riskClass,
        EvidenceContext evidenceContext
    ) {
        ensureKillSwitchNotTriggered();
        rejectBlankOptional("idempotencyKey", idempotencyKey);
        rejectBlankOptional("agentId", agentId);
        rejectBlankOptional("resource", resource);
        rejectBlankOptional("riskClass", riskClass);
        String effectiveAgentId = agentId != null ? agentId : config.getAgentId();
        if (effectiveAgentId == null || effectiveAgentId.isBlank()) {
            throw new HaltStateError("agentId must be a nonblank string");
        }
        String effectiveIdempotencyKey =
            resolveGuardIdempotencyKey(idempotencyKey);
        
        Map<String, Object> body = new HashMap<>();
        body.put("agent_id", effectiveAgentId);
        body.put("action", action);
        body.put("params", params);
        EvidenceContext context = evidenceContext != null ? evidenceContext : new EvidenceContext(UUID.randomUUID().toString());
        if (context.correlation_id == null || context.correlation_id.isBlank()) context.correlation_id = UUID.randomUUID().toString();
        body.put("evidence_context", context);
        if (effectiveIdempotencyKey != null) {
            body.put("idempotency_key", effectiveIdempotencyKey);
        }
        if (resource != null) {
            body.put("resource", resource);
        }
        if (riskClass != null) {
            body.put("risk_class", riskClass);
        }

        // Response format for guard is different:
        // { "status": "allowed|denied|pending|expired", ... }
        GuardResponse response = post("/api/sentinel/action/guard", body, GuardResponse.class);
        if (response == null || response.status == null) {
            throw new HaltStateError("Unknown guard status: null");
        }

        if ("pending".equals(response.status)) {
            if (response.approvalId != null) {
                pendingApprovals.add(response.approvalId);
            }
            throw new ApprovalPending(
                response.approvalId,
                effectiveIdempotencyKey,
                action
            );
        }
        if ("denied".equals(response.status)) {
            throw new ActionDenied(response.reason, response.policyId);
        }
        if ("expired".equals(response.status)) {
            throw new ActionExpired(effectiveIdempotencyKey);
        }
        if ("already_started".equals(response.status) || "completed".equals(response.status)) {
            throw new ActionAlreadyStarted(
                response.status,
                effectiveIdempotencyKey,
                action,
                response.operationId,
                response.outcome,
                response.reason
            );
        }
        if ("allowed".equals(response.status) || "approved".equals(response.status)) {
            validateExecutableGuardResponse(
                response,
                effectiveIdempotencyKey
            );
        }
        if ("governance_inactive".equals(response.status)) {
            throw new ActionDenied(
                response.reason == null
                    ? "governance_inactive"
                    : response.reason,
                null
            );
        }
        if (!"allowed".equals(response.status) && !"approved".equals(response.status)) {
            throw new HaltStateError("Unknown guard status: " + response.status);
        }

        // If allowed, create Permit
        Permit permit = new Permit();
        permit.setApprovalId(response.approvalId);
        permit.setAction(action);
        permit.setAgentId(effectiveAgentId);
        permit.setIdempotencyKey(effectiveIdempotencyKey);
        permit.setApprovedAt(response.approvedAt);
        permit.setApprover(response.approver);
        permit.setOperationId(response.operationId);
        permit.setPolicyId(response.policyId);
        permit.setPolicyVersion(response.policyVersion);
        permit.setDecisionEventId(response.decisionEventId);
        permit.setResource(response.resource);
        permit.setRiskClass(response.riskClass);
        permit.setPermitToken(response.permitToken);
        permit.setPermitExpiresAt(response.permitExpiresAt);
        permit.setEvidenceContext(context);
        permit.setEvidenceId(response.evidenceId);
        permit.setGovernanceActive(true);
        permit.validateForExecution();

        if (evidenceContext != null) {
            AttachmentReceipt capture=captureSafeFields(response.evidenceId,effectiveAgentId,action,"input",params);
            permit.setInputCapture(capture); if (capture!=null) permit.setCaptureState(capture.state);
        }

        return new GuardContext(this, permit, effectiveAgentId);
    }

    private void rejectBlankOptional(String name, String value) {
        if (value != null && value.isBlank()) {
            throw new HaltStateError(name + " must be omitted or nonblank");
        }
    }

    private String resolveGuardIdempotencyKey(String idempotencyKey) {
        if (idempotencyKey != null) {
            return idempotencyKey;
        }
        String epoch = config.getIdempotencyEpoch();
        if (epoch == null) {
            return null;
        }
        return "hsr1:" + epoch + ":" + UUID.randomUUID();
    }

    private void validateExecutableGuardResponse(
        GuardResponse response,
        String idempotencyKey
    ) {
        List<String> missing = new ArrayList<>();
        requireNonBlank(missing, "operation_id", response.operationId);
        requireNonBlank(missing, "policy_version", response.policyVersion);
        requireNonBlank(missing, "decision_event_id", response.decisionEventId);
        requireNonBlank(missing, "resource", response.resource);
        requireNonBlank(missing, "risk_class", response.riskClass);
        requireNonBlank(missing, "permit_token", response.permitToken);
        requireNonBlank(missing, "permit_expires_at", response.permitExpiresAt);
        if ("approved".equals(response.status)) {
            requireNonBlank(missing, "approval_id", response.approvalId);
        }
        if (!missing.isEmpty()) {
            throw new HaltStateError(
                "Executable guard response is missing governed metadata: "
                    + String.join(", ", missing)
            );
        }
        if (
            !isCanonicalUuid(response.operationId)
                || !isCanonicalUuid(response.decisionEventId)
                || (
                    "approved".equals(response.status)
                        && !isCanonicalUuid(response.approvalId)
                )
        ) {
            throw new HaltStateError(
                "Executable guard response has invalid UUID authority metadata"
            );
        }

        final Instant expiresAt;
        try {
            expiresAt = OffsetDateTime.parse(response.permitExpiresAt).toInstant();
        } catch (DateTimeParseException e) {
            throw new HaltStateError(
                "Executable guard response has invalid permit_expires_at",
                e
            );
        }
        if (!expiresAt.isAfter(Instant.now())) {
            throw new ActionExpired(idempotencyKey);
        }
    }

    private void requireNonBlank(List<String> missing, String name, String value) {
        if (value == null || value.isBlank()) {
            missing.add(name);
        }
    }
    
    public void report(CheckResult checkResult, String status, Map<String, Object> result) {
        report(checkResult, status, result, null, null);
    }

    public void report(CheckResult checkResult, String status, Map<String, Object> result, String agentId, String action) {
         AttachmentReceipt capture=reportWithCapture(checkResult,status,result,agentId,action);
         checkResult.setOutputCapture(capture); if(capture!=null)checkResult.setCaptureState(capture.state);
    }

    public AttachmentReceipt reportWithCapture(CheckResult checkResult, String status, Map<String, Object> result) {
        return reportWithCapture(checkResult,status,result,null,null);
    }

    public AttachmentReceipt reportWithCapture(CheckResult checkResult, String status, Map<String, Object> result, String agentId, String action) {
         String checkedAgentId = checkResult.getAgentId();
         String effectiveAgentId = agentId != null
             ? agentId
             : checkedAgentId != null && !checkedAgentId.isBlank()
                 ? checkedAgentId
                 : config.getAgentId();
         Map<String, Object> body = new HashMap<>();
         body.put("request_id", checkResult.getRequestId());
         body.put("agent_id", effectiveAgentId);
         body.put("action", action != null ? action : checkResult.getAction());
         body.put("status", status);
         body.put("decision", checkResult.getDecision());
         body.put("policy_id", checkResult.getPolicyId());
         body.put("result", result);
         body.put("evidence_context", checkResult.getEvidenceContext());

         Map<String,Object> safe=safeContent("output",result);
         if (!safe.isEmpty() && checkResult.getEvidenceId()!=null) {
             try { post("/api/sentinel/action/report",body,Void.class); return captureSafeFields(checkResult.getEvidenceId(),effectiveAgentId,(String)body.get("action"),"output",result); }
             catch(Exception ignored){ AttachmentReceipt failed=new AttachmentReceipt(); failed.state="error"; failed.error="action report failed before capture"; return failed; }
         }
         // Existing best-effort path when there is no capture content.
         CompletableFuture.runAsync(() -> {
             try {
                post("/api/sentinel/action/report", body, Void.class);
             } catch (Exception e) {
                 // Ignore
             }
         });
         return null;
    }

    /** Explicit capture receipt/error; it does not share report's best-effort swallowing. */
    public AttachmentReceipt attachEvidence(CheckResult checkResult, String attachmentId, byte[] content, String contentKind) {
        AttachmentReceipt failed = new AttachmentReceipt();
        if (checkResult.getEvidenceId() == null || checkResult.getAgentId() == null) { failed.state = "error"; failed.error = "check result lacks persisted evidence context"; return failed; }
        try {
            Map<String, Object> body = new HashMap<>();
            body.put("attachment_id", attachmentId); body.put("evidence_id", checkResult.getEvidenceId()); body.put("agent_id", checkResult.getAgentId()); body.put("content_kind", contentKind); body.put("content_base64", java.util.Base64.getEncoder().encodeToString(content));
            return post("/api/haltstate/evidence/attachments", body, AttachmentReceipt.class);
        } catch (Exception ignored) { failed.state = "error"; failed.error = "attachment capture failed"; return failed; }
    }

    private Map<String,Object> safeContent(String direction, Map<String,Object> values) {
        Map<String,Object> safe=new HashMap<>(); if(values==null)return safe;
        List<String> allowed="output".equals(direction)?List.of("post_id","comment_id","tweet_id","reply_id","message_id","resource_id","url"):List.of("title","content");
        for(String key:allowed){Object value=values.get(key);if(value instanceof String && !((String)value).isBlank())safe.put(key,value);}
        return safe;
    }

    private AttachmentReceipt captureSafeFields(String evidenceId,String agentId,String action,String direction,Map<String,Object> values) {
        Map<String,Object> safe=safeContent(direction,values); if(evidenceId==null||evidenceId.isBlank()||safe.isEmpty())return null;
        try {
            byte[] content=mapper.writeValueAsBytes(safe); String seed=evidenceId+"\0"+direction+"\0"+action;
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(seed.getBytes(StandardCharsets.UTF_8)); StringBuilder hex=new StringBuilder(); for(int i=0;i<16;i++)hex.append(String.format("%02x",digest[i]));
            Map<String,Object> body=new HashMap<>();body.put("attachment_id","sdk-"+direction+"-"+hex);body.put("evidence_id",evidenceId);body.put("agent_id",agentId);body.put("content_kind",direction);body.put("content_base64",java.util.Base64.getEncoder().encodeToString(content));
            return post("/api/haltstate/evidence/attachments",body,AttachmentReceipt.class);
        } catch(Exception ignored) { AttachmentReceipt failed=new AttachmentReceipt();failed.state="error";failed.error="attachment capture failed";return failed; }
    }

    /** Record one non-governance observation with a stable caller event ID. */
    public ObservationReceipt recordObservation(Observation observation) {
        if (observation == null) throw new IllegalArgumentException("observation is required");
        if (observation.getAgentId() == null || observation.getAgentId().isBlank() || observation.getEventId() == null || observation.getEventId().isBlank() || observation.getAction() == null || observation.getAction().isBlank()) throw new IllegalArgumentException("agent_id, event_id, and action are required");
        if (!List.of("input","output","event").contains(observation.getDirection())) throw new IllegalArgumentException("direction must be input, output, or event");
        byte[] content=observation.getContent(); if (content != null && content.length > 256*1024) throw new IllegalArgumentException("observation content exceeds the 256 KiB limit");
        for (String key : observation.getEvidenceContext().keySet()) if (!List.of("activity_id","correlation_id","conversation_id","message_id","customer_reference","request_id","operation_id").contains(key)) throw new IllegalArgumentException("evidence context key is invalid");
        for (ExternalReference reference : observation.getExternalReferences()) if (!List.of("url","post_id","comment_id","message_id","resource_id").contains(reference.getKind()) || reference.getValue()==null || reference.getValue().isBlank()) throw new IllegalArgumentException("external reference is invalid");
        Map<String,Object> body=new HashMap<>(); body.put("agent_id",observation.getAgentId()); body.put("event_id",observation.getEventId()); body.put("action",observation.getAction()); body.put("direction",observation.getDirection()); body.put("evidence_context",observation.getEvidenceContext()); body.put("external_references",observation.getExternalReferences());
        if (observation.getOccurredAt()!=null) body.put("occurred_at",observation.getOccurredAt());
        if (content!=null) body.put("content_base64",java.util.Base64.getEncoder().encodeToString(content));
        ObservationReceipt receipt=post("/api/haltstate/evidence/observations",body,ObservationReceipt.class);
        if (receipt==null || receipt.getEvidenceId()==null || receipt.getEvidenceId().isBlank() || receipt.getActivityId()==null || receipt.getActivityId().isBlank() || !"recorded".equals(receipt.getRecordState()) || !"not_evaluated".equals(receipt.getGovernanceState()) || !List.of("available","disabled","not_submitted","error").contains(receipt.getContentState())) throw new HaltStateError("Observation response did not include a valid receipt");
        return receipt;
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
    
    /**
     * Resume or retry one exact durable outcome envelope.
     *
     * Reuse the same permit, reportId, outcome, result, and error on every
     * retry. The returned receipt is the confirmation boundary.
     */
    public GuardReceipt reportGuardOutcome(
        Permit permit,
        String reportId,
        String outcome,
        Map<String, Object> result,
        String error
    ) {
         if (permit == null) {
             throw new HaltStateError("permit is required");
         }
         permit.validateGovernedAuthority();
         if (!isCanonicalUuid(reportId)) {
             throw new HaltStateError("reportId must be a canonical UUID");
         }
         if (!"success".equals(outcome) && !"error".equals(outcome)) {
             throw new HaltStateError("outcome must be success or error");
         }
         Map<String, Object> body = new HashMap<>();
         body.put("idempotency_key", permit.getIdempotencyKey());
         body.put("action", permit.getAction());
         body.put("agent_id", permit.getAgentId());
         body.put("resource", permit.getResource());
         body.put("risk_class", permit.getRiskClass());
         body.put("permit_token", permit.getPermitToken());
         body.put("report_id", reportId);
         body.put("outcome", outcome);
         if (permit.getEvidenceContext() != null) body.put("evidence_context", permit.getEvidenceContext());
         if (result != null) {
             body.put("result", result);
         }
         if (error != null) {
             body.put("error", error);
         }

         Exception lastError = null;
         try {
             for (int attempt = 0; attempt <= config.getRetryCount(); attempt++) {
                 GuardReportResponse receipt = post(
                     "/api/sentinel/action/guard/report",
                     body,
                     GuardReportResponse.class
                 );
                 try {
                     validateGuardReportReceipt(receipt);
                     GuardReceipt accepted = new GuardReceipt(
                         true,
                         receipt.receiptEventId,
                         receipt.receiptHash,
                         receipt.duplicate.booleanValue(),
                         reportId,
                         receipt.evidenceId
                     );
                     AttachmentReceipt capture=captureSafeFields(receipt.evidenceId!=null?receipt.evidenceId:permit.getEvidenceId(),permit.getAgentId(),permit.getAction(),"output",result);
                     accepted.setOutputCapture(capture); if(capture!=null)accepted.setCaptureState(capture.state);
                     return accepted;
                 } catch (HaltStateError invalidReceipt) {
                     lastError = invalidReceipt;
                 }
             }
         } catch (Exception e) {
             lastError = e;
         }
         throw new OutcomeReportError(
             "Unable to confirm durable guard outcome receipt",
             permit.getIdempotencyKey(),
             reportId,
             lastError
         );
    }

    /** Additive explicit start helper retaining the guard's original audit context. */
    public Map<String, Object> startEvidenceGuardAction(Permit permit, String startId) {
        if (permit == null) throw new HaltStateError("permit is required");
        permit.validateForExecution();
        if (!isCanonicalUuid(startId)) throw new HaltStateError("startId must be a canonical UUID");
        Map<String, Object> body = new HashMap<>();
        body.put("idempotency_key", permit.getIdempotencyKey()); body.put("action", permit.getAction());
        body.put("agent_id", permit.getAgentId()); body.put("resource", permit.getResource());
        body.put("risk_class", permit.getRiskClass()); body.put("permit_token", permit.getPermitToken()); body.put("start_id", startId);
        if (permit.getEvidenceContext() != null) body.put("evidence_context", permit.getEvidenceContext());
        return post("/api/sentinel/action/guard/start", body, Map.class);
    }

    /** Explicit capture from the persisted guard decision; it never runs check again. */
    public AttachmentReceipt attachEvidenceForGuard(Permit permit, String attachmentId, byte[] content, String contentKind) {
        AttachmentReceipt failed = new AttachmentReceipt();
        if (permit == null || permit.getEvidenceId() == null || permit.getAgentId() == null) { failed.state = "error"; failed.error = "guard result lacks persisted evidence reference"; return failed; }
        try {
            Map<String, Object> body = new HashMap<>();
            body.put("attachment_id", attachmentId); body.put("evidence_id", permit.getEvidenceId()); body.put("agent_id", permit.getAgentId()); body.put("content_kind", contentKind); body.put("content_base64", java.util.Base64.getEncoder().encodeToString(content));
            return post("/api/haltstate/evidence/attachments", body, AttachmentReceipt.class);
        } catch (Exception error) { failed.state = "error"; failed.error = "attachment capture failed"; return failed; }
    }

    private void validateGuardReportReceipt(GuardReportResponse receipt) {
        if (
            receipt == null
                || receipt.received == null
                || !receipt.received.isBoolean()
                || !receipt.received.booleanValue()
                || !isCanonicalUuid(receipt.receiptEventId)
                || receipt.receiptHash == null
                || receipt.receiptHash.isBlank()
                || receipt.duplicate == null
                || !receipt.duplicate.isBoolean()
        ) {
            throw new HaltStateError(
                "Guard outcome response did not include a valid durable receipt"
            );
        }
    }

    private boolean isCanonicalUuid(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        try {
            return UUID.fromString(value).toString().equalsIgnoreCase(value);
        } catch (IllegalArgumentException error) {
            return false;
        }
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
        @JsonProperty("operation_id") public String operationId;
        @JsonProperty("policy_version") public String policyVersion;
        @JsonProperty("decision_event_id") public String decisionEventId;
        public String resource;
        @JsonProperty("risk_class") public String riskClass;
        @JsonProperty("permit_token") public String permitToken;
        @JsonProperty("permit_expires_at") public String permitExpiresAt;
        public String outcome;
        @JsonProperty("evidence_id") public String evidenceId;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class HeartbeatResponse {
        public String status;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class GuardReportResponse {
        public JsonNode received;
        @JsonProperty("receipt_event_id") public String receiptEventId;
        @JsonProperty("receipt_hash") public String receiptHash;
        public JsonNode duplicate;
        @JsonProperty("evidence_id") public String evidenceId;
    }
}
