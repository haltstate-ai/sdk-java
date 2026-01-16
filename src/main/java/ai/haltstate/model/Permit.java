package ai.haltstate.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.HashMap;
import java.util.Map;

@JsonIgnoreProperties(ignoreUnknown = true)
public class Permit {
    @JsonProperty("approval_id")
    private String approvalId;
    private String action;
    @JsonProperty("idempotency_key")
    private String idempotencyKey;
    @JsonProperty("approved_at")
    private String approvedAt;
    private String approver;

    // Getters
    public String getApprovalId() { return approvalId; }
    public void setApprovalId(String approvalId) { this.approvalId = approvalId; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public String getIdempotencyKey() { return idempotencyKey; }
    public void setIdempotencyKey(String idempotencyKey) { this.idempotencyKey = idempotencyKey; }

    public String getApprovedAt() { return approvedAt; }
    public void setApprovedAt(String approvedAt) { this.approvedAt = approvedAt; }

    public String getApprover() { return approver; }
    public void setApprover(String approver) { this.approver = approver; }

    public Map<String, Object> toAuditDict() {
        Map<String, Object> audit = new HashMap<>();
        audit.put("approval_id", approvalId);
        audit.put("action", action);
        audit.put("idempotency_key", idempotencyKey);
        audit.put("approved_at", approvedAt);
        audit.put("approver", approver);
        return audit;
    }
}
