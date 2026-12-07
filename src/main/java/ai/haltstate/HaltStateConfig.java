package ai.haltstate;

import java.time.Duration;
import java.util.UUID;


/**
 * Configuration for the HaltState SDK.
 */
public class HaltStateConfig {
    private final String tenantId;
    private final String apiKey;
    private final String baseUrl;
    private final Duration timeout;
    private final boolean failOpen;
    private final int retryCount;
    private final String agentId;
    private final String idempotencyEpoch;
    private final boolean enableKillSwitch;
    private final Duration killSwitchInterval;

    private HaltStateConfig(Builder builder) {
        this.tenantId = builder.tenantId;
        this.apiKey = builder.apiKey;
        this.baseUrl = builder.baseUrl;
        this.timeout = builder.timeout;
        this.failOpen = builder.failOpen;
        this.retryCount = builder.retryCount;
        this.agentId = builder.agentId;
        this.idempotencyEpoch = builder.idempotencyEpoch;
        this.enableKillSwitch = builder.enableKillSwitch;
        this.killSwitchInterval = builder.killSwitchInterval;
    }

    public static Builder builder(String tenantId, String apiKey) {
        return new Builder(tenantId, apiKey);
    }

    /**
     * Creates a config loading fallbacks from environment variables explicitly.
     * Note: The Builder already checks env vars if values aren't provided,
     * but this factory method is provided for explicit "default" loading.
     */
    public static HaltStateConfig fromEnv() {
        String tenantId = System.getenv("HALTSTATE_TENANT_ID");
        String apiKey = System.getenv("HALTSTATE_API_KEY");
        
        if (tenantId == null || apiKey == null) {
            throw new IllegalStateException("HALTSTATE_TENANT_ID and HALTSTATE_API_KEY must be set in environment");
        }
        
        return new Builder(tenantId, apiKey).build();
    }

    public String getTenantId() { return tenantId; }
    public String getApiKey() { return apiKey; }
    public String getBaseUrl() { return baseUrl; }
    public Duration getTimeout() { return timeout; }
    public boolean isFailOpen() { return failOpen; }
    public int getRetryCount() { return retryCount; }
    public String getAgentId() { return agentId; }
    public String getIdempotencyEpoch() { return idempotencyEpoch; }
    public boolean isEnableKillSwitch() { return enableKillSwitch; }
    public Duration getKillSwitchInterval() { return killSwitchInterval; }

    public static class Builder {
        private final String tenantId;
        private final String apiKey;
        private String baseUrl;
        private Duration timeout;
        private boolean failOpen;
        private int retryCount;
        private String agentId;
        private String idempotencyEpoch;
        private boolean enableKillSwitch;
        private Duration killSwitchInterval;

        public Builder(String tenantId, String apiKey) {
            this.tenantId = getValue(tenantId, "HALTSTATE_TENANT_ID");
            this.apiKey = getValue(apiKey, "HALTSTATE_API_KEY");
            
            if (this.tenantId == null) throw new IllegalArgumentException("Tenant ID is required (arg or HALTSTATE_TENANT_ID env)");
            if (this.apiKey == null) throw new IllegalArgumentException("API Key is required (arg or HALTSTATE_API_KEY env)");

            this.baseUrl = getValue(null, "HALTSTATE_BASE_URL", "https://haltstate.ai/ops");
            
            String timeoutSec = getValue(null, "HALTSTATE_TIMEOUT", "5.0");
            this.timeout = Duration.ofMillis((long)(Double.parseDouble(timeoutSec) * 1000));
            
            String failOpenStr = getValue(null, "HALTSTATE_FAIL_OPEN", "false");
            this.failOpen = Boolean.parseBoolean(failOpenStr);
            
            this.retryCount = 2;
            this.agentId = "default";
            this.idempotencyEpoch = null;
            this.enableKillSwitch = false;
            this.killSwitchInterval = Duration.ofSeconds(30);
        }
        
        private String getValue(String arg, String envVar) {
            if (arg != null) return arg;
            return System.getenv(envVar);
        }
        
        private String getValue(String arg, String envVar, String defaultVal) {
            if (arg != null) return arg;
            String env = System.getenv(envVar);
            return env != null ? env : defaultVal;
        }

        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        public Builder timeout(Duration timeout) {
            this.timeout = timeout;
            return this;
        }

        public Builder failOpen(boolean failOpen) {
            this.failOpen = failOpen;
            return this;
        }

        public Builder retryCount(int retryCount) {
            this.retryCount = retryCount;
            return this;
        }

        public Builder agentId(String agentId) {
            this.agentId = agentId;
            return this;
        }

        /**
         * Configure the operator-issued replay-ledger activation epoch.
         *
         * When set, guard calls without an explicit idempotency key generate a
         * key in the {@code hsr1:<epoch>:<uuid>} namespace. Explicit caller
         * keys are never transformed.
         */
        public Builder idempotencyEpoch(String idempotencyEpoch) {
            this.idempotencyEpoch =
                canonicalizeIdempotencyEpoch(idempotencyEpoch);
            return this;
        }

        private String canonicalizeIdempotencyEpoch(String idempotencyEpoch) {
            if (idempotencyEpoch == null) {
                return null;
            }

            final UUID parsed;
            try {
                parsed = UUID.fromString(idempotencyEpoch);
            } catch (IllegalArgumentException error) {
                throw new IllegalArgumentException(
                    "Idempotency epoch must be a canonical UUID",
                    error
                );
            }

            String canonical = parsed.toString();
            if (!canonical.equalsIgnoreCase(idempotencyEpoch)) {
                throw new IllegalArgumentException(
                    "Idempotency epoch must be a canonical UUID"
                );
            }
            return canonical;
        }

        public Builder enableKillSwitch(boolean enableKillSwitch) {
            this.enableKillSwitch = enableKillSwitch;
            return this;
        }

        public Builder killSwitchInterval(Duration killSwitchInterval) {
            this.killSwitchInterval = killSwitchInterval;
            return this;
        }

        public HaltStateConfig build() {
            return new HaltStateConfig(this);
        }
    }
}
