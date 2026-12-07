package ai.haltstate.model;

import ai.haltstate.exception.ActionExpired;
import ai.haltstate.exception.HaltStateError;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

@JsonIgnoreProperties(ignoreUnknown = true)
public class Permit {
    @JsonProperty("approval_id")
    private String approvalId;
    private String action;
    @JsonProperty("agent_id")
    private String agentId;
    @JsonProperty("idempotency_key")
    private String idempotencyKey;
    @JsonProperty("approved_at")
    private String approvedAt;
    private String approver;
    @JsonProperty("operation_id")
    private String operationId;
    @JsonProperty("policy_id")
    private String policyId;
    @JsonProperty("policy_version")
    private String policyVersion;
    @JsonProperty("decision_event_id")
    private String decisionEventId;
    private String resource;
    @JsonProperty("risk_class")
    private String riskClass;
    @JsonIgnore
    private String permitToken;
    @JsonProperty("permit_expires_at")
    private String permitExpiresAt;
    @JsonProperty("governance_active")
    private boolean governanceActive = true;
    @JsonIgnore
    private EvidenceContext evidenceContext;
    @JsonIgnore
    private String evidenceId;
    @JsonIgnore private AttachmentReceipt inputCapture;
    @JsonIgnore private String captureState;

    // Getters
    public String getApprovalId() { return approvalId; }
    public void setApprovalId(String approvalId) { this.approvalId = approvalId; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }

    public String getIdempotencyKey() { return idempotencyKey; }
    public void setIdempotencyKey(String idempotencyKey) { this.idempotencyKey = idempotencyKey; }

    public String getApprovedAt() { return approvedAt; }
    public void setApprovedAt(String approvedAt) { this.approvedAt = approvedAt; }

    public String getApprover() { return approver; }
    public void setApprover(String approver) { this.approver = approver; }

    public String getOperationId() { return operationId; }
    public void setOperationId(String operationId) { this.operationId = operationId; }

    public String getPolicyId() { return policyId; }
    public void setPolicyId(String policyId) { this.policyId = policyId; }

    public String getPolicyVersion() { return policyVersion; }
    public void setPolicyVersion(String policyVersion) { this.policyVersion = policyVersion; }

    public String getDecisionEventId() { return decisionEventId; }
    public void setDecisionEventId(String decisionEventId) { this.decisionEventId = decisionEventId; }

    public String getResource() { return resource; }
    public void setResource(String resource) { this.resource = resource; }

    public String getRiskClass() { return riskClass; }
    public void setRiskClass(String riskClass) { this.riskClass = riskClass; }

    @JsonIgnore
    public String getPermitToken() { return permitToken; }
    public void setPermitToken(String permitToken) { this.permitToken = permitToken; }

    public String getPermitExpiresAt() { return permitExpiresAt; }
    public void setPermitExpiresAt(String permitExpiresAt) { this.permitExpiresAt = permitExpiresAt; }

    public boolean isGovernanceActive() { return governanceActive; }
    public void setGovernanceActive(boolean governanceActive) {
        this.governanceActive = governanceActive;
    }
    @JsonIgnore public EvidenceContext getEvidenceContext() { return evidenceContext; }
    public void setEvidenceContext(EvidenceContext evidenceContext) { this.evidenceContext = evidenceContext; }
    @JsonIgnore public String getEvidenceId() { return evidenceId; }
    public void setEvidenceId(String evidenceId) { this.evidenceId = evidenceId; }
    @JsonIgnore public AttachmentReceipt getInputCapture() { return inputCapture; }
    public void setInputCapture(AttachmentReceipt value) { inputCapture = value; }
    @JsonIgnore public String getCaptureState() { return captureState; }
    public void setCaptureState(String value) { captureState = value; }

    /**
     * Validate immutable permit identity without applying the execution-time
     * expiry gate. Outcome recovery may use this after a long-running action.
     */
    public void validateGovernedAuthority() {
        if (!governanceActive) {
            throw new HaltStateError(
                "Governance is inactive; there is no executable permit"
            );
        }
        requireNonBlank("action", action);
        requireNonBlank("agent_id", agentId);
        requireNonBlank("idempotency_key", idempotencyKey);
        requireUuid("operation_id", operationId);
        requireNonBlank("policy_version", policyVersion);
        requireUuid("decision_event_id", decisionEventId);
        requireNonBlank("resource", resource);
        requireNonBlank("risk_class", riskClass);
        requireNonBlank("permit_token", permitToken);
        requireNonBlank("permit_expires_at", permitExpiresAt);
        if (approvalId != null) {
            requireUuid("approval_id", approvalId);
        }
    }

    /**
     * Revalidate the exact authority immediately before starting the external
     * side effect. Delayed work must call this after acquiring the permit.
     */
    public void validateForExecution() {
        validateGovernedAuthority();
        final Instant expiresAt;
        try {
            expiresAt = OffsetDateTime.parse(permitExpiresAt).toInstant();
        } catch (DateTimeParseException error) {
            throw new HaltStateError(
                "Executable permit has invalid permit_expires_at",
                error
            );
        }
        if (!expiresAt.isAfter(Instant.now())) {
            throw new ActionExpired(idempotencyKey);
        }
    }

    private void requireNonBlank(String name, String value) {
        if (value == null || value.isBlank()) {
            throw new HaltStateError(
                "Executable permit has invalid governed metadata: " + name
            );
        }
    }

    private void requireUuid(String name, String value) {
        requireNonBlank(name, value);
        try {
            if (!UUID.fromString(value).toString().equalsIgnoreCase(value)) {
                throw new IllegalArgumentException("noncanonical UUID");
            }
        } catch (IllegalArgumentException error) {
            throw new HaltStateError(
                "Executable permit has invalid governed metadata: " + name,
                error
            );
        }
    }

    public Map<String, Object> toAuditDict() {
        Map<String, Object> audit = new HashMap<>();
        audit.put("approval_id", approvalId);
        audit.put("action", action);
        audit.put("agent_id", agentId);
        audit.put("idempotency_key", idempotencyKey);
        audit.put("approved_at", approvedAt);
        audit.put("approver", approver);
        audit.put("operation_id", operationId);
        audit.put("policy_id", policyId);
        audit.put("policy_version", policyVersion);
        audit.put("decision_event_id", decisionEventId);
        audit.put("resource", resource);
        audit.put("risk_class", riskClass);
        audit.put("permit_expires_at", permitExpiresAt);
        audit.put("governance_active", governanceActive);
        return audit;
    }
}
