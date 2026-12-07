package ai.haltstate.exception;

/**
 * Raised when the SDK cannot confirm a durable guarded-outcome receipt.
 */
public class OutcomeReportError extends HaltStateError {
    private final String idempotencyKey;
    private final String reportId;

    public OutcomeReportError(
        String message,
        String idempotencyKey,
        String reportId,
        Throwable cause
    ) {
        super(message, cause);
        this.idempotencyKey = idempotencyKey;
        this.reportId = reportId;
    }

    public String getIdempotencyKey() { return idempotencyKey; }
    public String getReportId() { return reportId; }
}
