package ai.haltstate.exception;

/**
 * Raised when the remote kill switch is activated.
 */
public class KillSwitchTriggered extends HaltStateError {
    private final String status;

    public KillSwitchTriggered(String status) {
        super("Kill switch triggered: " + status);
        this.status = status;
    }

    public String getStatus() {
        return status;
    }
}
