package ai.haltstate.exception;

public class HaltStateRateLimitError extends HaltStateError {
    public HaltStateRateLimitError(String message) {
        super(message);
    }
}
