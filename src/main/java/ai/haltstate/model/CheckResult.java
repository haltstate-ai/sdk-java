package ai.haltstate.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

@JsonIgnoreProperties(ignoreUnknown = true)
public class CheckResult {
    public enum Decision {
        ALLOW, DENY, APPROVAL_REQUIRED
    }

    private Decision decision;
    private String reason;
    @JsonProperty("policy_id")
    private String policyId;
    @JsonProperty("latency_ms")
    private int latencyMs;
    @JsonProperty("request_id")
    private String requestId;
    @JsonProperty("approval_id")
    private String approvalId;
    @JsonProperty("evidence_id") private String evidenceId;
    private EvidenceContext evidenceContext;
    private String action;
    private String agentId;
    private AttachmentReceipt inputCapture;
    private AttachmentReceipt outputCapture;
    private String captureState;

    // Getters and Setters
    public Decision getDecision() { return decision; }
    public void setDecision(Decision decision) { this.decision = decision; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public String getPolicyId() { return policyId; }
    public void setPolicyId(String policyId) { this.policyId = policyId; }

    public int getLatencyMs() { return latencyMs; }
    public void setLatencyMs(int latencyMs) { this.latencyMs = latencyMs; }

    public String getRequestId() { return requestId; }
    public void setRequestId(String requestId) { this.requestId = requestId; }

    public String getApprovalId() { return approvalId; }
    public void setApprovalId(String approvalId) { this.approvalId = approvalId; }
    public String getEvidenceId() { return evidenceId; }
    public void setEvidenceId(String evidenceId) { this.evidenceId = evidenceId; }
    public EvidenceContext getEvidenceContext() { return evidenceContext; }
    public void setEvidenceContext(EvidenceContext evidenceContext) { this.evidenceContext = evidenceContext; }
    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }
    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }
    public AttachmentReceipt getInputCapture() { return inputCapture; }
    public void setInputCapture(AttachmentReceipt value) { inputCapture = value; }
    public AttachmentReceipt getOutputCapture() { return outputCapture; }
    public void setOutputCapture(AttachmentReceipt value) { outputCapture = value; }
    public String getCaptureState() { return captureState; }
    public void setCaptureState(String value) { captureState = value; }

    // Computed properties
    public boolean isAllowed() { return decision == Decision.ALLOW; }
    public boolean isDenied() { return decision == Decision.DENY; }
    public boolean isRequiresApproval() { return decision == Decision.APPROVAL_REQUIRED; }
}
