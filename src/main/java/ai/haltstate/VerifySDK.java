package ai.haltstate;

import ai.haltstate.model.CheckResult;
import java.util.Map;

public class VerifySDK {
    public static void main(String[] args) {
        System.out.println("Verifying HaltState SDK...");
        
        try (HaltStateClient client = new HaltStateClient(HaltStateConfig.fromEnv())) {
            
            System.out.println("Client initialized for tenant: " + client.check("test.ping", Map.of()).getRequestId());
            CheckResult result = client.check("test.action", Map.of("amount", 100));
            
            System.out.println("Check Result: " + result.getDecision());
            System.out.println("Allowed: " + result.isAllowed());
            
            client.report(result, "success", Map.of("processed", true), "verify-script", "test.action");
            System.out.println("Reported success.");

        } catch (Exception e) {
            e.printStackTrace();
            System.exit(1);
        }
    }
}
