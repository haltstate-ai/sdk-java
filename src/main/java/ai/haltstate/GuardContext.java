package ai.haltstate;

import ai.haltstate.model.Permit;

public class GuardContext implements AutoCloseable {
    private final HaltStateClient client;
    private final Permit permit;
    private final String agentId;
    private boolean success = true; // Default to success unless error reported
    private String errorMessage = null;

    public GuardContext(HaltStateClient client, Permit permit, String agentId) {
        this.client = client;
        this.permit = permit;
        this.agentId = agentId;
    }

    public Permit getPermit() {
        return permit;
    }

    /**
     * Mark the operation as failed.
     */
    public void checkFailed(String message) {
        this.success = false;
        this.errorMessage = message;
    }

    @Override
    public void close() {
        client.reportGuardOutcome(
            permit.getIdempotencyKey(),
            permit.getAction(),
            agentId,
            success,
            errorMessage
        );
    }
}
