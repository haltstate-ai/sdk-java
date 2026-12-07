package ai.haltstate;

import ai.haltstate.exception.ActionAlreadyStarted;
import ai.haltstate.exception.ActionDenied;
import ai.haltstate.exception.ActionExpired;
import ai.haltstate.exception.HaltStateError;
import ai.haltstate.exception.OutcomeReportError;
import ai.haltstate.model.GuardReceipt;
import ai.haltstate.model.Permit;
import ai.haltstate.model.CheckResult;
import ai.haltstate.model.EvidenceContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HaltStateClientGuardReplayTest {
    private static final String IDEMPOTENCY_EPOCH =
        "A0000000-0000-4000-8000-000000000501";

    private StubApi api;

    @AfterEach
    void stopApi() {
        if (api != null) {
            api.close();
        }
    }

    @Test
    void replayTerminalStatusesNeverYieldAnExecutableGuardContext() throws Exception {
        api = new StubApi(
            Response.json(200, """
                {
                  "status": "already_started",
                  "operation_id": "10000000-0000-4000-8000-000000000501",
                  "reason": "Permit already issued"
                }
                """),
            Response.json(200, """
                {
                  "status": "completed",
                  "operation_id": "10000000-0000-4000-8000-000000000501",
                  "outcome": "success",
                  "reason": "Operation already completed"
                }
                """)
        );

        try (HaltStateClient client = client(0)) {
            ActionAlreadyStarted started = assertThrows(
                ActionAlreadyStarted.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of("refund_id", "refund-501"),
                    "refund-501"
                )
            );
            assertEquals("already_started", started.getStatus());
            assertEquals("10000000-0000-4000-8000-000000000501", started.getOperationId());

            ActionAlreadyStarted completed = assertThrows(
                ActionAlreadyStarted.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of("refund_id", "refund-501"),
                    "refund-501"
                )
            );
            assertEquals("completed", completed.getStatus());
            assertEquals("success", completed.getOutcome());
        }
    }

    @Test
    void evidenceContextTravelsOnCheckGuardAndOutcomeWithoutChangingParams() throws Exception {
        api = new StubApi(
            Response.json(200, "{\"decision\":\"ALLOW\",\"reason\":\"ok\",\"latency_ms\":1,\"evidence_id\":\"sentinel_action:one\"}"),
            Response.json(200, "{\"status\":\"allowed\",\"approval_id\":null,\"operation_id\":\"10000000-0000-4000-8000-000000000501\",\"policy_version\":\"v1\",\"decision_event_id\":\"20000000-0000-4000-8000-000000000501\",\"resource\":\"refund/1\",\"risk_class\":\"high\",\"permit_token\":\"token\",\"permit_expires_at\":\"2099-07-28T14:30:00+00:00\",\"evidence_id\":\"sentinel_action:guard-one\"}"),
            Response.json(200, "{\"state\":\"available\",\"attachment_id\":\"a-1\"}"),
            Response.json(200, "{\"received\":true,\"duplicate\":false,\"start_event_id\":\"30000000-0000-4000-8000-000000000501\",\"start_hash\":\"hash\"}"),
            Response.json(200, "{\"received\":true,\"duplicate\":false,\"receipt_event_id\":\"30000000-0000-4000-8000-000000000501\",\"receipt_hash\":\"hash\"}")
        );
        EvidenceContext context = new EvidenceContext("corr-1");
        try (HaltStateClient client = client(0)) {
            CheckResult check = client.check("refund.create", Map.of("amount", 5), "refund-agent", context);
            assertEquals("refund.create", check.getAction());
            GuardContext guarded = client.guard("refund.create", Map.of("amount", 5), "refund-1", "refund-agent", "refund/1", "high", context);
            assertEquals("available", client.attachEvidenceForGuard(guarded.getPermit(), "a-1", "body".getBytes(StandardCharsets.UTF_8), "input").state);
            client.startEvidenceGuardAction(guarded.getPermit(), "40000000-0000-4000-8000-000000000501");
            client.reportGuardOutcome(guarded.getPermit(), "40000000-0000-4000-8000-000000000501", "success", null, null);
        }
        api.awaitRequestCount(5);
        assertEquals("corr-1", api.requests().get(0).at("/evidence_context/correlation_id").asText());
        assertEquals(5, api.requests().get(0).at("/params/amount").asInt());
        assertEquals("corr-1", api.requests().get(1).at("/evidence_context/correlation_id").asText());
        assertEquals("sentinel_action:guard-one", api.requests().get(2).at("/evidence_id").asText());
        assertEquals("corr-1", api.requests().get(3).at("/evidence_context/correlation_id").asText());
        assertEquals("corr-1", api.requests().get(4).at("/evidence_context/correlation_id").asText());
    }

    @Test
    void reportPrefersCheckedAgentThenExplicitOverride() throws Exception {
        api = new StubApi(
            Response.json(200, "{\"decision\":\"ALLOW\",\"reason\":\"ok\",\"latency_ms\":1}"),
            Response.json(200, "{}"),
            Response.json(200, "{}"),
            Response.json(200, "{}")
        );
        try (HaltStateClient client = client(0)) {
            CheckResult checked = client.check("refund.create", Map.of("amount", 5), "checked-agent");
            client.report(checked, "success", Map.of());
            client.report(checked, "success", Map.of(), "override-agent", null);
            checked.setAgentId(null);
            client.report(checked, "success", Map.of());
            api.awaitRequestCount(4);
        }
        assertEquals(
            List.of("checked-agent", "override-agent", "refund-worker"),
            api.requests().subList(1, 4).stream()
                .map(request -> request.get("agent_id").asText())
                .sorted()
                .toList().stream().sorted().toList()
        );
    }

    @Test
    void executableGuardRetainsExactGovernedAuthority() throws Exception {
        api = new StubApi(Response.json(200, """
            {
              "status": "approved",
              "approval_id": "30000000-0000-4000-8000-000000000501",
              "approved_at": "2026-07-28T17:00:00+00:00",
              "approver": "operator@example.test",
              "operation_id": "10000000-0000-4000-8000-000000000501",
              "policy_id": "policy-refunds",
              "policy_version": "policy-version-9",
              "decision_event_id": "20000000-0000-4000-8000-000000000501",
              "resource": "refund/refund-501",
              "risk_class": "high",
              "permit_token": "permit-secret-501",
              "permit_expires_at": "2099-07-28T18:00:00+00:00"
            }
            """));

        try (HaltStateClient client = client(0)) {
            GuardContext guard = client.guard(
                "payment.refund",
                Map.of("amount", 2500),
                "refund-501",
                "refund-worker-override",
                "refund/refund-501",
                "high"
            );
            Permit permit = guard.getPermit();

            assertEquals("10000000-0000-4000-8000-000000000501", permit.getOperationId());
            assertEquals("policy-refunds", permit.getPolicyId());
            assertEquals("policy-version-9", permit.getPolicyVersion());
            assertEquals("20000000-0000-4000-8000-000000000501", permit.getDecisionEventId());
            assertEquals("refund/refund-501", permit.getResource());
            assertEquals("high", permit.getRiskClass());
            assertEquals("permit-secret-501", permit.getPermitToken());
            assertEquals(
                "2099-07-28T18:00:00+00:00",
                permit.getPermitExpiresAt()
            );
            assertFalse(permit.toAuditDict().containsKey("permit_token"));
            assertFalse(new ObjectMapper().valueToTree(permit).has("permit_token"));

            JsonNode request = api.requests().get(0);
            assertEquals("refund-worker-override", request.get("agent_id").asText());
            assertEquals("refund/refund-501", request.get("resource").asText());
            assertEquals("high", request.get("risk_class").asText());
        }
    }

    @Test
    void invalidOrExpiredGovernedAuthorityFailsClosedBeforeExecution() throws Exception {
        api = new StubApi(
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000502",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000502",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_expires_at": "2099-07-28T18:00:00+00:00"
                }
                """),
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000503",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000503",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_token": "permit-secret-501",
                  "permit_expires_at": "2099-07-28T18:00:00"
                }
                """),
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000504",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000504",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_token": "permit-secret-501",
                  "permit_expires_at": "2000-01-01T00:00:00+00:00"
                }
                """)
        );

        try (HaltStateClient client = client(0)) {
            assertThrows(
                HaltStateError.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of(),
                    "refund-missing-token"
                )
            );
            assertThrows(
                HaltStateError.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of(),
                    "refund-naive-expiry"
                )
            );
            assertThrows(
                ActionExpired.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of(),
                    "refund-expired"
                )
            );
        }
    }

    @Test
    void permitCanBeRevalidatedImmediatelyBeforeDelayedExecution() throws Exception {
        api = new StubApi(Response.json(200, """
            {
              "status": "allowed",
              "operation_id": "10000000-0000-4000-8000-000000000501",
              "policy_version": "policy-version-9",
              "decision_event_id": "20000000-0000-4000-8000-000000000501",
              "resource": "refund/refund-501",
              "risk_class": "high",
              "permit_token": "permit-secret-501",
              "permit_expires_at": "2099-07-28T18:00:00+00:00"
            }
            """));

        try (HaltStateClient client = client(0)) {
            GuardContext guard = client.guard(
                "payment.refund",
                Map.of("amount", 2500),
                "refund-501",
                "refund-worker",
                "refund/refund-501",
                "high"
            );
            Permit permit = guard.getPermit();
            permit.setPermitExpiresAt("2000-01-01T00:00:00+00:00");

            assertThrows(ActionExpired.class, permit::validateForExecution);
        }
    }

    @Test
    void blankOptionalGuardInputsAreRejectedBeforeNetworkMutation() throws Exception {
        api = new StubApi();

        try (HaltStateClient client = client(0)) {
            assertThrows(
                HaltStateError.class,
                () -> client.guard("payment.refund", Map.of(), " ", null, null, null)
            );
            assertThrows(
                HaltStateError.class,
                () -> client.guard("payment.refund", Map.of(), "refund-501", " ", null, null)
            );
            assertThrows(
                HaltStateError.class,
                () -> client.guard("payment.refund", Map.of(), "refund-501", null, " ", null)
            );
            assertThrows(
                HaltStateError.class,
                () -> client.guard("payment.refund", Map.of(), "refund-501", null, null, " ")
            );
            assertEquals(0, api.requests().size());
        }
    }

    @Test
    void publicOutcomeResumeReturnsDurableReceiptForCallerStableIdentity() throws Exception {
        api = new StubApi(
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000501",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000501",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_token": "permit-secret-501",
                  "permit_expires_at": "2099-07-28T18:00:00+00:00"
                }
                """),
            Response.json(200, """
                {
                  "received": true,
                  "receipt_event_id": "50000000-0000-4000-8000-000000000501",
                  "receipt_hash": "receipt-hash-501",
                  "duplicate": false
                }
                """)
        );
        String reportId = "40000000-0000-4000-8000-000000000501";

        try (HaltStateClient client = client(0)) {
            Permit permit = client.guard(
                "payment.refund",
                Map.of("amount", 2500),
                "refund-501",
                "refund-worker",
                "refund/refund-501",
                "high"
            ).getPermit();

            GuardReceipt receipt = client.reportGuardOutcome(
                permit,
                reportId,
                "success",
                Map.of("refund_id", "refund-501"),
                null
            );

            assertTrue(receipt.isReceived());
            assertFalse(receipt.isDuplicate());
            assertEquals(reportId, receipt.getReportId());
            assertEquals(
                "50000000-0000-4000-8000-000000000501",
                receipt.getReceiptEventId()
            );
            JsonNode report = api.requests().get(1);
            assertEquals("refund-worker", report.get("agent_id").asText());
            assertEquals(reportId, report.get("report_id").asText());
            assertEquals("refund-501", report.get("result").get("refund_id").asText());
        }
    }

    @Test
    void outcomeReportRetriesWithOneTokenBoundIdentity() throws Exception {
        api = new StubApi(
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000501",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000501",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_token": "permit-secret-501",
                  "permit_expires_at": "2099-07-28T18:00:00+00:00"
                }
                """),
            Response.json(500, """
                {"detail": "temporary_failure"}
                """),
            Response.json(200, """
                {
                  "received": true,
                  "receipt_event_id": "50000000-0000-4000-8000-000000000501",
                  "receipt_hash": "receipt-hash-501",
                  "duplicate": false
                }
                """)
        );

        try (HaltStateClient client = client(1)) {
            GuardContext guard = client.guard(
                "payment.refund",
                Map.of("amount", 2500),
                "refund-501",
                "refund-worker",
                "refund/refund-501",
                "high"
            );
            guard.markSucceeded();
            guard.close();
        }

        api.awaitRequestCount(3);
        JsonNode firstReport = api.requests().get(1);
        JsonNode retryReport = api.requests().get(2);
        String reportId = firstReport.get("report_id").asText();

        assertNotNull(reportId);
        assertFalse(reportId.isBlank());
        assertEquals(reportId, retryReport.get("report_id").asText());
        assertEquals("permit-secret-501", firstReport.get("permit_token").asText());
        assertEquals("refund/refund-501", firstReport.get("resource").asText());
        assertEquals("high", firstReport.get("risk_class").asText());
        assertEquals("success", firstReport.get("outcome").asText());
    }

    @Test
    void thrownTryWithResourcesBodyCannotBeReportedAsSuccess() throws Exception {
        api = new StubApi(
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000501",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000501",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_token": "permit-secret-501",
                  "permit_expires_at": "2099-07-28T18:00:00+00:00"
                }
                """),
            Response.json(200, """
                {
                  "received": true,
                  "receipt_event_id": "50000000-0000-4000-8000-000000000501",
                  "receipt_hash": "receipt-hash-501",
                  "duplicate": false
                }
                """)
        );

        try (HaltStateClient client = client(0)) {
            IllegalStateException actionError = assertThrows(
                IllegalStateException.class,
                () -> {
                    try (GuardContext ignored = client.guard(
                        "payment.refund",
                        Map.of("amount", 2500),
                        "refund-501",
                        "refund-worker",
                        "refund/refund-501",
                        "high"
                    )) {
                        throw new IllegalStateException("refund gateway failed");
                    }
                }
            );
            assertEquals("refund gateway failed", actionError.getMessage());
        }

        JsonNode report = api.requests().get(1);
        assertEquals("error", report.get("outcome").asText());
        assertTrue(
            report.get("error").asText().contains("explicit success completion")
        );
    }

    @Test
    void rejectedOutcomeReportIsSurfacedWithItsStableReportId() throws Exception {
        api = new StubApi(
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000501",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000501",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_token": "permit-secret-501",
                  "permit_expires_at": "2099-07-28T18:00:00+00:00"
                }
                """),
            Response.json(409, """
                {"detail": "report_id_reused_with_different_outcome"}
                """)
        );

        try (HaltStateClient client = client(0)) {
            GuardContext guard = client.guard(
                "payment.refund",
                Map.of("amount", 2500),
                "refund-501",
                "refund-worker",
                "refund/refund-501",
                "high"
            );
            guard.markSucceeded();

            OutcomeReportError error = assertThrows(
                OutcomeReportError.class,
                guard::close
            );
            assertEquals("refund-501", error.getIdempotencyKey());
            assertEquals(guard.getReportId(), error.getReportId());
            assertFalse(error.getMessage().contains("permit-secret-501"));
        }
    }

    @Test
    void missingDuplicateReceiptRetriesThenFailsClosed() throws Exception {
        api = new StubApi(
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000501",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000501",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_token": "permit-secret-501",
                  "permit_expires_at": "2099-07-28T18:00:00+00:00"
                }
                """),
            Response.json(200, """
                {
                  "received": true,
                  "receipt_event_id": "50000000-0000-4000-8000-000000000501",
                  "receipt_hash": "receipt-hash-501"
                }
                """),
            Response.json(200, """
                {
                  "received": true,
                  "receipt_event_id": "50000000-0000-4000-8000-000000000501",
                  "receipt_hash": "receipt-hash-501"
                }
                """)
        );

        try (HaltStateClient client = client(1)) {
            GuardContext guard = client.guard(
                "payment.refund",
                Map.of("amount", 2500),
                "refund-501",
                "refund-worker",
                "refund/refund-501",
                "high"
            );
            guard.markSucceeded();

            OutcomeReportError error = assertThrows(
                OutcomeReportError.class,
                guard::close
            );
            assertEquals(guard.getReportId(), error.getReportId());
        }

        api.awaitRequestCount(3);
        assertEquals(
            api.requests().get(1).get("report_id").asText(),
            api.requests().get(2).get("report_id").asText()
        );
    }

    @Test
    void malformedReceiptEventIdRetriesThenFailsClosed() throws Exception {
        api = new StubApi(
            Response.json(200, """
                {
                  "status": "allowed",
                  "operation_id": "10000000-0000-4000-8000-000000000501",
                  "policy_version": "policy-version-9",
                  "decision_event_id": "20000000-0000-4000-8000-000000000501",
                  "resource": "refund/refund-501",
                  "risk_class": "high",
                  "permit_token": "permit-secret-501",
                  "permit_expires_at": "2099-07-28T18:00:00+00:00"
                }
                """),
            Response.json(200, """
                {
                  "received": true,
                  "receipt_event_id": "not-a-uuid",
                  "receipt_hash": "receipt-hash-501",
                  "duplicate": false
                }
                """),
            Response.json(200, """
                {
                  "received": true,
                  "receipt_event_id": "not-a-uuid",
                  "receipt_hash": "receipt-hash-501",
                  "duplicate": false
                }
                """)
        );

        try (HaltStateClient client = client(1)) {
            GuardContext guard = client.guard(
                "payment.refund",
                Map.of("amount", 2500),
                "refund-501",
                "refund-worker",
                "refund/refund-501",
                "high"
            );
            guard.markSucceeded();

            OutcomeReportError error = assertThrows(
                OutcomeReportError.class,
                guard::close
            );
            assertEquals(guard.getReportId(), error.getReportId());
        }

        api.awaitRequestCount(3);
        assertEquals(
            api.requests().get(1).get("report_id").asText(),
            api.requests().get(2).get("report_id").asText()
        );
    }

    @Test
    void governanceInactiveFailsClosedAndDoesNotYieldAContext() throws Exception {
        api = new StubApi(Response.json(200, """
            {
              "status": "governance_inactive",
              "reason": "trial_expired",
              "governance_inactive": true
            }
            """));

        try (HaltStateClient client = client(0)) {
            ActionDenied denied = assertThrows(
                ActionDenied.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of("amount", 2500),
                    "refund-501",
                    "refund-worker",
                    "refund/refund-501",
                    "high"
                )
            );

            assertEquals("trial_expired", denied.getReason());
            assertEquals(1, api.requests().size());
        }
    }

    @Test
    void unknownGuardStatusFailsClosed() throws Exception {
        api = new StubApi(Response.json(200, """
            {
              "status": "reconcile_later",
              "reason": "Client and server contract versions differ"
            }
            """));

        try (HaltStateClient client = client(0)) {
            HaltStateError error = assertThrows(
                HaltStateError.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of("amount", 2500),
                    "refund-501"
                )
            );
            assertTrue(error.getMessage().contains("Unknown guard status"));
        }
    }

    @Test
    void configuredEpochGeneratesCanonicalNamespacedKeyWhenCallerOmitsOne()
        throws Exception {
        api = new StubApi(Response.json(200, """
            {
              "status": "governance_inactive",
              "reason": "controlled_preactivation_test",
              "governance_inactive": true
            }
            """));

        try (HaltStateClient client = client(0, IDEMPOTENCY_EPOCH)) {
            assertThrows(
                ActionDenied.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of("refund_id", "refund-501"),
                    null
                )
            );

            String effectiveKey = api.requests()
                .get(0)
                .get("idempotency_key")
                .asText();
            String expectedPrefix =
                "hsr1:a0000000-0000-4000-8000-000000000501:";

            assertTrue(effectiveKey.startsWith(expectedPrefix));
            UUID.fromString(effectiveKey.substring(expectedPrefix.length()));
        }
    }

    @Test
    void configuredEpochNeverTransformsAnExplicitCallerKey() throws Exception {
        api = new StubApi(Response.json(200, """
            {
              "status": "governance_inactive",
              "reason": "controlled_preactivation_test",
              "governance_inactive": true
            }
            """));

        String explicitKey = "caller-owned:refund-501:v2";
        try (HaltStateClient client = client(0, IDEMPOTENCY_EPOCH)) {
            assertThrows(
                ActionDenied.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of("refund_id", "refund-501"),
                    explicitKey
                )
            );

            assertEquals(
                explicitKey,
                api.requests().get(0).get("idempotency_key").asText()
            );
        }
    }

    @Test
    void missingEpochPreservesPreactivationKeyOmission() throws Exception {
        api = new StubApi(Response.json(200, """
            {
              "status": "governance_inactive",
              "reason": "preactivation",
              "governance_inactive": true
            }
            """));

        try (HaltStateClient client = client(0)) {
            assertThrows(
                ActionDenied.class,
                () -> client.guard(
                    "payment.refund",
                    Map.of("refund_id", "refund-501"),
                    null
                )
            );

            assertFalse(api.requests().get(0).has("idempotency_key"));
        }
    }

    @Test
    void malformedOrWhitespaceWrappedEpochIsRejected() {
        assertThrows(
            IllegalArgumentException.class,
            () -> HaltStateConfig.builder("tenant-501", "test-api-key")
                .idempotencyEpoch("not-a-uuid")
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> HaltStateConfig.builder("tenant-501", "test-api-key")
                .idempotencyEpoch(
                    " a0000000-0000-4000-8000-000000000501 "
                )
        );
    }

    private HaltStateClient client(int retryCount) {
        return client(retryCount, null);
    }

    private HaltStateClient client(int retryCount, String idempotencyEpoch) {
        HaltStateConfig config = HaltStateConfig.builder("tenant-501", "test-api-key")
            .baseUrl(api.baseUrl())
            .agentId("refund-worker")
            .timeout(Duration.ofSeconds(2))
            .retryCount(retryCount)
            .idempotencyEpoch(idempotencyEpoch)
            .build();
        return new HaltStateClient(config);
    }

    private record Response(int status, String body) {
        static Response json(int status, String body) {
            return new Response(status, body);
        }
    }

    private static final class StubApi implements AutoCloseable {
        private final HttpServer server;
        private final ObjectMapper mapper = new ObjectMapper();
        private final Deque<Response> responses = new ArrayDeque<>();
        private final List<JsonNode> requests = new CopyOnWriteArrayList<>();

        StubApi(Response... responses) throws IOException {
            for (Response response : responses) {
                this.responses.addLast(response);
            }
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", this::handle);
            server.start();
        }

        String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        List<JsonNode> requests() {
            return requests;
        }

        void awaitRequestCount(int expected) throws InterruptedException {
            long deadline = System.nanoTime() + Duration.ofSeconds(4).toNanos();
            while (requests.size() < expected && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(expected, requests.size());
        }

        private void handle(HttpExchange exchange) throws IOException {
            byte[] requestBody = exchange.getRequestBody().readAllBytes();
            requests.add(mapper.readTree(requestBody));
            Response response = responses.removeFirst();
            byte[] responseBody = response.body().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(response.status(), responseBody.length);
            exchange.getResponseBody().write(responseBody);
            exchange.close();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
