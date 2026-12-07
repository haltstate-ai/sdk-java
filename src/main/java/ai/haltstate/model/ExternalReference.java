package ai.haltstate.model;

/** Safe external identifier attached to an observation. */
public final class ExternalReference {
    private final String kind; private final String value;
    public ExternalReference(String kind,String value){this.kind=kind;this.value=value;}
    public String getKind(){return kind;} public String getValue(){return value;}
}
