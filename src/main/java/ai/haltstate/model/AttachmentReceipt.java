package ai.haltstate.model;
import com.fasterxml.jackson.annotation.JsonProperty;
public class AttachmentReceipt {
    public String state;
    @JsonProperty("attachment_id") public String attachmentId;
    @JsonProperty("evidence_id") public String evidenceId;
    @JsonProperty("content_digest") public String contentDigest;
    @JsonProperty("expires_at") public String expiresAt;
    public String error;
}
