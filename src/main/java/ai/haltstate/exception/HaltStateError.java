package ai.haltstate.exception;

public class HaltStateError extends RuntimeException {
    public HaltStateError(String message) {
        super(message);
    }

    public HaltStateError(String message, Throwable cause) {
        super(message, cause);
    }
}
