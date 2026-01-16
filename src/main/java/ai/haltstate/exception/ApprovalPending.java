package ai.haltstate.exception;

/**
 * Control flow signal: Action requires human approval.
 */
public class ApprovalPending extends HaltStateError {
    private final String approvalId;
    private final String idempotencyKey;
    private final String action;

    public ApprovalPending(String approvalId, String idempotencyKey, String action) {
        super("Approval pending for action: " + action + " (ID: " + approvalId + ")");
        this.approvalId = approvalId;
        this.idempotencyKey = idempotencyKey;
        this.action = action;
    }

    public String getApprovalId() { return approvalId; }
    public String getIdempotencyKey() { return idempotencyKey; }
    public String getAction() { return action; }
}
