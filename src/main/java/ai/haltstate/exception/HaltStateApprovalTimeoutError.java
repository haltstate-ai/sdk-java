package ai.haltstate.exception;

/**
 * Thrown when wait_for_approval times out.
 */
public class HaltStateApprovalTimeoutError extends HaltStateError {
    public HaltStateApprovalTimeoutError(String message) {
        super(message);
    }
}
