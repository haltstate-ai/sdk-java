package ai.haltstate.model;
public class EvidenceContext {
    public String activity_id; public String correlation_id; public String conversation_id; public String message_id; public String customer_reference; public String request_id; public String operation_id;
    public EvidenceContext() {}
    public EvidenceContext(String correlationId) { this.correlation_id = correlationId; }
}
