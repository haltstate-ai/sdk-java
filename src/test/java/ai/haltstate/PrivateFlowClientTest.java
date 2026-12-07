package ai.haltstate;

import org.junit.jupiter.api.Test;

class PrivateFlowClientTest {
    @Test void privateFlowWireContract() throws Exception {
        PrivateFlowContractChecks.main(new String[0]);
    }
}
