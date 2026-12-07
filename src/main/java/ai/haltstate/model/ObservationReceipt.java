package ai.haltstate.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

@JsonIgnoreProperties(ignoreUnknown = true)
public class ObservationReceipt {
    @JsonProperty("evidence_id") private String evidenceId;
    @JsonProperty("activity_id") private String activityId;
    @JsonProperty("record_state") private String recordState;
    @JsonProperty("content_state") private String contentState;
    @JsonProperty("governance_state") private String governanceState;
    private boolean duplicate;
    @JsonProperty("attachment_receipt") private AttachmentReceipt attachmentReceipt;
    public String getEvidenceId(){return evidenceId;} public String getActivityId(){return activityId;}
    public String getRecordState(){return recordState;} public String getContentState(){return contentState;}
    public String getGovernanceState(){return governanceState;} public boolean isDuplicate(){return duplicate;}
    public AttachmentReceipt getAttachmentReceipt(){return attachmentReceipt;}
}
