package ai.haltstate.exception;

/**
 * Control flow signal: a guarded operation already received its single-use permit.
 */
public class ActionAlreadyStarted extends HaltStateError {
    private final String status;
    private final String idempotencyKey;
    private final String action;
    private final String operationId;
    private final String outcome;

    public ActionAlreadyStarted(
        String status,
        String idempotencyKey,
        String action,
        String operationId,
        String outcome,
        String reason
    ) {
        super("Action '" + action + "' cannot be started again: "
            + (reason != null ? reason : status));
        this.status = status;
        this.idempotencyKey = idempotencyKey;
        this.action = action;
        this.operationId = operationId;
        this.outcome = outcome;
    }

    public String getStatus() { return status; }
    public String getIdempotencyKey() { return idempotencyKey; }
    public String getAction() { return action; }
    public String getOperationId() { return operationId; }
    public String getOutcome() { return outcome; }
}
