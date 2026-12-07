package ai.haltstate.model;

import java.util.List;
import java.util.Map;

/** An ordinary connected message or business event, never policy authority. */
public final class Observation {
    private final String agentId; private final String eventId; private final String action;
    private final String direction; private final String occurredAt;
    private final Map<String, String> evidenceContext; private final List<ExternalReference> externalReferences;
    private final byte[] content;
    public Observation(String agentId,String eventId,String action,String direction,String occurredAt,Map<String,String> evidenceContext,List<ExternalReference> externalReferences,byte[] content) {
        this.agentId=agentId; this.eventId=eventId; this.action=action; this.direction=direction; this.occurredAt=occurredAt;
        this.evidenceContext=evidenceContext == null ? Map.of() : Map.copyOf(evidenceContext);
        this.externalReferences=externalReferences == null ? List.of() : List.copyOf(externalReferences);
        this.content=content == null ? null : content.clone();
    }
    public String getAgentId(){return agentId;} public String getEventId(){return eventId;} public String getAction(){return action;}
    public String getDirection(){return direction;} public String getOccurredAt(){return occurredAt;}
    public Map<String,String> getEvidenceContext(){return evidenceContext;} public List<ExternalReference> getExternalReferences(){return externalReferences;}
    public byte[] getContent(){return content == null ? null : content.clone();}
}
