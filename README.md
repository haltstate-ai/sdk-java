# HaltState Java SDK (preview)

HaltState checks an AI agent's actions against policy before they run.
It allows the action, blocks it, or holds it for a person to review.
HaltState signs each decision as a Proof Pack that can be verified offline.

[HaltState](https://haltstate.ai) · [Documentation](https://haltstate.ai/haltstate/docs/)

Every HaltState plan starts with a 14-day trial.

[Java SDK guide](https://haltstate.ai/haltstate/docs/java-sdk)

## Installation

Use Java 17 and add this checkout as a Gradle included build. In your
application's `settings.gradle.kts`:

```kotlin
includeBuild("../sdk-java")
```

In your application's `build.gradle.kts`:

```kotlin
dependencies {
    implementation("ai.haltstate:haltstate-sdk:0.3.0-dev.3")
}
```

The included build supplies the SDK from the checkout. Run
`./gradlew --no-daemon build` from the SDK root to build and test it separately.

## Features
- `check`, `guard`, `report`, `waitForApproval`
- SSE approvals stream via `onApproval`
- Kill switch heartbeat via `startKillSwitch` or `enableKillSwitch`
- Contract error types (`ApprovalPending`, `ActionDenied`, `ActionExpired`, etc.)
- Replay-terminal `ActionAlreadyStarted` handling for issued or completed operations
- Governed permits retain operation, policy, resource, risk, and expiry metadata
- Explicit success completion prevents thrown bodies from reporting success
- Token-bound, idempotent outcome reports with durable receipt confirmation
- Env fallbacks: `HALTSTATE_TENANT_ID`, `HALTSTATE_API_KEY`, `HALTSTATE_BASE_URL`, `HALTSTATE_TIMEOUT`, `HALTSTATE_FAIL_OPEN`
- Retries on 429 and transient 5xx errors

## Usage
```java
import ai.haltstate.HaltStateClient;
import ai.haltstate.HaltStateConfig;
import ai.haltstate.exception.ApprovalPending;
import ai.haltstate.model.CheckResult;
import ai.haltstate.GuardContext;

import java.time.Duration;
import java.util.Map;

public class Example {
    public static void main(String[] args) {
        HaltStateConfig config = HaltStateConfig.builder("your-tenant", "YOUR_HALTSTATE_API_KEY")
            .agentId("payment-worker-01")
            // Set only to the UUID issued during the controlled replay cutover.
            .idempotencyEpoch("11111111-2222-4333-8444-555555555555")
            .build();

        try (HaltStateClient client = new HaltStateClient(config)) {
            CheckResult result = client.check("payment.execute", Map.of("amount", 500));
            if (result.isAllowed()) {
                // execute action
                client.report(result, "success", Map.of("processed", true));
            } else if (result.isRequiresApproval()) {
                System.out.println("Approval required: " + result.getApprovalId());
            }

            String destinationKey = "prune-2026-01-12";
            String guardKey =
                "hsr1:" + config.getIdempotencyEpoch() + ":" + destinationKey;
            try (GuardContext guard = client.guard(
                "prune_logs",
                Map.of("days", 30),
                guardKey,
                null,
                "logs/primary",
                "high"
            )) {
                guard.getPermit().validateForExecution();
                try {
                    // Execute the side effect only inside this block.
                    pruneLogs(destinationKey);
                    // This must be the final step after successful execution.
                    guard.markSucceeded();
                } catch (RuntimeException error) {
                    // Optional: preserve a specific execution error in the receipt.
                    guard.checkFailed(error.getMessage());
                    throw error;
                }
            } catch (ApprovalPending e) {
                System.out.println("Awaiting approval: " + e.getApprovalId());
            }

            client.onApproval(decision -> {
                System.out.println("Approval " + decision.getRequestId() + " -> " + decision.getStatus());
            });

            client.startKillSwitch(Duration.ofSeconds(30), "payment-worker-01");
        }
    }
}
```

Successful governed work must call `GuardContext.markSucceeded()` after the
side effect completes. An unmarked context closes as an error, so Java
try-with-resources exception unwinding cannot be recorded as success.
`GuardContext.close()` reports that outcome synchronously, reuses one
`report_id` for transient retries, and throws `OutcomeReportError` if the SDK
cannot confirm a durable receipt. A retry that receives `already_started` or
`completed` throws `ActionAlreadyStarted`; it never enters the guarded block.
The permit token is available to the SDK for reporting but is excluded from
`Permit.toAuditDict()` and normal Jackson serialization.

For recovery, persist `guard.getPermit()`, `guard.getReportId()`, the outcome,
and the exact result or error payload before closing the context. If receipt
confirmation fails, call the public
`client.reportGuardOutcome(permit, reportId, outcome, result, error)` method
again and retain the returned `GuardReceipt`. Retry only that report envelope;
never rerun the destination side effect to obtain a receipt.

## Replay-ledger activation epoch

`idempotencyEpoch(...)` is optional. When it is absent, a `guard(...)` call
with a `null` idempotency key keeps the preactivation behavior and omits the
key from the request. When it is configured, the same call generates a fresh
key in this form:

```text
hsr1:<canonical-epoch-uuid>:<random-uuid>
```

The configured epoch must be a canonical UUID. Use only the epoch issued by
the replay-ledger activation; do not invent or rotate it in application code.
For a controlled cutover, first quiesce guarded callers, schedulers, and retry
workers; then close ingress, stop legacy API workers, and drain or reconcile
old work. Apply the replay migration, distribute its epoch to newly admitted
workloads, deploy the matching API and SDK configuration while ingress remains
closed, run the delayed/replay smoke checks, and then reopen. Do not run mixed
preactivation and epoch-configured workers. After activation, do not roll back
to an old preactivation binary under open ingress: remain fail closed and roll
forward to a corrected replay-aware build while preserving the issued epoch.

An explicit non-null idempotency key is always sent exactly as the caller
provided it, even when an epoch is configured. Use an explicit stable key for
work that must survive a process restart or caller-level retry. An
SDK-generated key is stable only within that `guard(...)` invocation and its
internal HTTP retries. If the decision is pending, capture
`ApprovalPending.getIdempotencyKey()` and pass that exact key to the later
`guard(...)` retry; calling again with `null` intentionally creates a new key.
Queued preactivation work must keep its original explicit key and must not be
automatically re-keyed into the new epoch.
The qualified value is the HaltState guard identity. Keep the destination's
business idempotency key separate and unchanged across the cutover.

## Build
```bash
./gradlew build
```

## Verify (optional)
```bash
export HALTSTATE_TENANT_ID=your-tenant
export HALTSTATE_API_KEY=YOUR_HALTSTATE_API_KEY
export HALTSTATE_BASE_URL=https://haltstate.ai
./gradlew runVerify
```

## TODO
- Add async `CompletableFuture` variants for core methods

## License

[MIT](LICENSE)
