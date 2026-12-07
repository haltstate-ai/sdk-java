package ai.haltstate;

import ai.haltstate.model.Observation;
import ai.haltstate.model.ObservationReceipt;
import ai.haltstate.model.ExternalReference;
import ai.haltstate.model.CheckResult;
import ai.haltstate.model.EvidenceContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class HaltStateObservationTest {
    @Test void evidenceCheckCapturesOnlySafePublicInput() throws Exception {
        ObjectMapper mapper=new ObjectMapper();List<JsonNode>bodies=new ArrayList<>();List<String>paths=new ArrayList<>();
        HttpServer server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);server.createContext("/",exchange->{paths.add(exchange.getRequestURI().getPath());bodies.add(mapper.readTree(exchange.getRequestBody()));if(paths.size()==1)respond(exchange,200,"{\"decision\":\"ALLOW\",\"reason\":\"ok\",\"evidence_id\":\"sentinel_action:one\"}");else respond(exchange,200,"{\"state\":\"available\"}");});server.start();
        HaltStateConfig config=HaltStateConfig.builder("tenant","key").baseUrl("http://127.0.0.1:"+server.getAddress().getPort()).retryCount(0).build();
        try(HaltStateClient client=new HaltStateClient(config)){CheckResult checked=client.check("x.post.create",Map.of("title","Hello","content","Public","api_key","SECRET","prompt","PRIVATE"),"signal-x",new EvidenceContext("corr-1"));assertNotNull(checked.getInputCapture());String encoded=bodies.get(1).get("content_base64").asText();JsonNode captured=mapper.readTree(java.util.Base64.getDecoder().decode(encoded));assertEquals("Public",captured.get("content").asText());assertFalse(captured.has("api_key"));assertFalse(captured.has("prompt"));assertEquals(List.of("/api/sentinel/action/check","/api/haltstate/evidence/attachments"),paths);}finally{server.stop(0);}
    }

    @Test void recordObservationRetriesStableEnvelopeWithoutPolicyAuthority() throws Exception {
        ObjectMapper mapper=new ObjectMapper(); List<JsonNode> bodies=new ArrayList<>();
        HttpServer server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/api/haltstate/evidence/observations", exchange -> {
            bodies.add(mapper.readTree(exchange.getRequestBody()));
            int status=bodies.size()==1?503:200; String body=status==200?"{\"evidence_id\":\"observation:1\",\"activity_id\":\"activity-1\",\"record_state\":\"recorded\",\"content_state\":\"available\",\"governance_state\":\"not_evaluated\",\"duplicate\":false}":"{\"detail\":\"later\"}";
            respond(exchange,status,body);
        }); server.start();
        HaltStateConfig config=HaltStateConfig.builder("tenant","key").baseUrl("http://127.0.0.1:"+server.getAddress().getPort()).timeout(Duration.ofSeconds(2)).retryCount(1).build();
        try(HaltStateClient client=new HaltStateClient(config)) {
            ObservationReceipt receipt=client.recordObservation(new Observation("signal-x","message-7:input","x.post.create","input",null,Map.of("message_id","message-7","activity_id","activity-1"),List.of(new ExternalReference("url","https://example.test/post/7")),"{\"content\":\"public text\"}".getBytes(StandardCharsets.UTF_8)));
            assertEquals("not_evaluated",receipt.getGovernanceState()); assertEquals(2,bodies.size()); assertEquals(bodies.get(0),bodies.get(1)); assertFalse(bodies.get(0).has("tenant_id")); assertFalse(bodies.get(0).has("decision"));
        } finally { server.stop(0); }
    }

    @Test void recordObservationRejectsOversizeBeforeTransport() throws Exception {
        HttpServer server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0); int[] calls={0}; server.createContext("/",e->{calls[0]++;respond(e,500,"{}");}); server.start();
        HaltStateConfig config=HaltStateConfig.builder("tenant","key").baseUrl("http://127.0.0.1:"+server.getAddress().getPort()).retryCount(0).build();
        try(HaltStateClient client=new HaltStateClient(config)) {
            byte[] content=new byte[256*1024+1]; IllegalArgumentException error=assertThrows(IllegalArgumentException.class,()->client.recordObservation(new Observation("a","e","message","event",null,Map.of(),List.of(),content))); assertTrue(error.getMessage().contains("256 KiB")); assertEquals(0,calls[0]);
        } finally { server.stop(0); }
    }

    private static void respond(HttpExchange exchange,int status,String body)throws IOException { byte[] bytes=body.getBytes(StandardCharsets.UTF_8); exchange.getResponseHeaders().set("Content-Type","application/json"); exchange.sendResponseHeaders(status,bytes.length); exchange.getResponseBody().write(bytes); exchange.close(); }
}
