package ai.haltstate.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

@JsonIgnoreProperties(ignoreUnknown = true)
public class ApprovalDecision {
    
    public enum Status {
        @JsonProperty("pending") PENDING,
        @JsonProperty("approved") APPROVED,
        @JsonProperty("rejected") REJECTED,
        @JsonProperty("expired") EXPIRED
    }

    @JsonProperty("request_id")
    private String requestId;
    private Status status;
    private String approver;
    private String reason;
    @JsonProperty("agent_id")
    private String agentId;
    private String action;
    @JsonProperty("decided_at")
    private String decidedAt; // ISO timestamp
    @JsonProperty("is_catchup")
    private boolean isCatchup;

    // Getters and Setters
    public String getRequestId() { return requestId; }
    public void setRequestId(String requestId) { this.requestId = requestId; }

    public Status getStatus() { return status; }
    public void setStatus(Status status) { this.status = status; }

    public String getApprover() { return approver; }
    public void setApprover(String approver) { this.approver = approver; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public String getAgentId() { return agentId; }
    public void setAgentId(String agentId) { this.agentId = agentId; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public String getDecidedAt() { return decidedAt; }
    public void setDecidedAt(String decidedAt) { this.decidedAt = decidedAt; }

    public boolean isCatchup() { return isCatchup; }
    public void setCatchup(boolean catchup) { isCatchup = catchup; }

    // Computed
    public boolean isApproved() { return status == Status.APPROVED; }
    public boolean isRejected() { return status == Status.REJECTED; }
    public boolean isExpired() { return status == Status.EXPIRED; }
}
