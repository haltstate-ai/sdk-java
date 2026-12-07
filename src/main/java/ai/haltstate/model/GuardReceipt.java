package ai.haltstate.model;

/**
 * Proof that HaltState durably accepted one exact outcome envelope.
 */
public final class GuardReceipt {
    private final boolean received;
    private final String receiptEventId;
    private final String receiptHash;
    private final boolean duplicate;
    private final String reportId;
    private final String evidenceId;
    private AttachmentReceipt outputCapture;
    private String captureState;

    public GuardReceipt(
        boolean received,
        String receiptEventId,
        String receiptHash,
        boolean duplicate,
        String reportId,
        String evidenceId
    ) {
        this.received = received;
        this.receiptEventId = receiptEventId;
        this.receiptHash = receiptHash;
        this.duplicate = duplicate;
        this.reportId = reportId;
        this.evidenceId = evidenceId;
    }

    public GuardReceipt(boolean received,String receiptEventId,String receiptHash,boolean duplicate,String reportId) {
        this(received,receiptEventId,receiptHash,duplicate,reportId,null);
    }

    public boolean isReceived() { return received; }
    public String getReceiptEventId() { return receiptEventId; }
    public String getReceiptHash() { return receiptHash; }
    public boolean isDuplicate() { return duplicate; }
    public String getReportId() { return reportId; }
    public String getEvidenceId() { return evidenceId; }
    public AttachmentReceipt getOutputCapture() { return outputCapture; }
    public void setOutputCapture(AttachmentReceipt value) { outputCapture = value; }
    public String getCaptureState() { return captureState; }
    public void setCaptureState(String value) { captureState = value; }
}
