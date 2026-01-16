package ai.haltstate.exception;

/**
 * Control flow signal: Previous approval expired.
 */
public class ActionExpired extends HaltStateError {
    private final String idempotencyKey;

    public ActionExpired(String idempotencyKey) {
        super("Action approval expired for key: " + idempotencyKey);
        this.idempotencyKey = idempotencyKey;
    }

    public String getIdempotencyKey() { return idempotencyKey; }
}
