package ai.haltstate;

import ai.haltstate.model.Permit;
import java.util.UUID;

public class GuardContext implements AutoCloseable {
    private final HaltStateClient client;
    private final Permit permit;
    private final String agentId;
    private final String reportId = UUID.randomUUID().toString();
    private boolean success = false;
    private boolean failed = false;
    private String errorMessage =
        "Guard context closed without explicit success completion";

    public GuardContext(HaltStateClient client, Permit permit, String agentId) {
        this.client = client;
        this.permit = permit;
        this.agentId = agentId;
    }

    public Permit getPermit() {
        return permit;
    }

    public String getReportId() {
        return reportId;
    }

    /**
     * Mark the guarded side effect as successfully completed.
     *
     * Call this only after the side effect returns successfully. An unmarked
     * governed context reports an error when closed so exception unwinding
     * cannot be mistaken for successful execution.
     */
    public void markSucceeded() {
        if (failed) {
            throw new IllegalStateException(
                "Cannot mark a guarded operation successful after failure"
            );
        }
        this.success = true;
        this.errorMessage = null;
    }

    /**
     * Mark the operation as failed.
     */
    public void checkFailed(String message) {
        this.failed = true;
        this.success = false;
        this.errorMessage = (
            message == null || message.isBlank()
                ? "Guarded operation marked failed"
                : message
        );
    }

    @Override
    public void close() {
        if (permit.isGovernanceActive()) {
            client.reportGuardOutcome(
                permit,
                reportId,
                success ? "success" : "error",
                null,
                errorMessage
            );
        }
    }
}
