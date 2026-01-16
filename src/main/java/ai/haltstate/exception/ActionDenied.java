package ai.haltstate.exception;

/**
 * Control flow signal: Action denied by policy.
 */
public class ActionDenied extends HaltStateError {
    private final String reason;
    private final String policyId;

    public ActionDenied(String reason, String policyId) {
        super("Action denied: " + reason);
        this.reason = reason;
        this.policyId = policyId;
    }

    public String getReason() { return reason; }
    public String getPolicyId() { return policyId; }
}
