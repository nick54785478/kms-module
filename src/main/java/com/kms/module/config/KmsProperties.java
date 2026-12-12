package com.kms.module.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * KMS 模組全域組態屬性類別（集中存放於 Configuration Layer）。
 *
 * <p>對應宿主 Spring Boot 4.1.0 應用程式的 {@code application.yml} 中 {@code kms.*} 設定區段，
 * 支援一行切換主力 OpenBao 引擎與單元測試／本機開發用記憶體引擎。
 */
@ConfigurationProperties(prefix = "kms")
public class KmsProperties {

    /**
     * 主力後端引擎識別（支援 {@code openbao} 或 {@code in-memory}，預設為 {@code openbao}）。
     */
    private String provider = "openbao";

    /**
     * 稽核相關組態。
     */
    private AuditProperties audit = new AuditProperties();

    /**
     * 本地安全快取組態。
     */
    private CacheProperties cache = new CacheProperties();

    /**
     * OpenBao 連線組態。
     */
    private OpenBaoProperties openbao = new OpenBaoProperties();

    /**
     * Presentation Web API 暴露組態。
     */
    private WebProperties web = new WebProperties();

    /**
     * 選配資料庫持久化（JPA）組態。
     */
    private PersistenceProperties persistence = new PersistenceProperties();

    /**
     * 信封加密與 DEK 三維安全快取組態。
     */
    private EnvelopeProperties envelope = new EnvelopeProperties();

    /**
     * 多後端路由與雙讀單寫組態。
     */
    private RoutingProperties routing = new RoutingProperties();

    /**
     * 遠端引擎容錯重試與逾時組態。
     */
    private ResilienceProperties resilience = new ResilienceProperties();

    /**
     * 取得主力後端引擎識別名稱。
     *
     * @return 引擎識別名稱（{@code openbao} 或 {@code in-memory}）
     */
    public String getProvider() {
        return provider;
    }

    /**
     * 設定主力後端引擎識別名稱。
     *
     * @param provider 引擎識別名稱
     */
    public void setProvider(String provider) {
        this.provider = provider;
    }

    /**
     * 取得稽核設定。
     *
     * @return {@link AuditProperties}
     */
    public AuditProperties getAudit() {
        return audit;
    }

    /**
     * 設定稽核組態。
     *
     * @param audit 稽核組態
     */
    public void setAudit(AuditProperties audit) {
        this.audit = audit;
    }

    /**
     * 取得本地安全快取組態。
     *
     * @return {@link CacheProperties}
     */
    public CacheProperties getCache() {
        return cache;
    }

    /**
     * 設定本地安全快取組態。
     *
     * @param cache 快取組態
     */
    public void setCache(CacheProperties cache) {
        this.cache = cache;
    }

    /**
     * 取得 OpenBao 連線組態。
     *
     * @return {@link OpenBaoProperties}
     */
    public OpenBaoProperties getOpenbao() {
        return openbao;
    }

    /**
     * 設定 OpenBao 連線組態。
     *
     * @param openbao OpenBao 連線組態
     */
    public void setOpenbao(OpenBaoProperties openbao) {
        this.openbao = openbao;
    }

    /**
     * 取得 Presentation Web API 組態。
     *
     * @return {@link WebProperties}
     */
    public WebProperties getWeb() {
        return web;
    }

    /**
     * 設定 Presentation Web API 組態。
     *
     * @param web Web API 組態
     */
    public void setWeb(WebProperties web) {
        this.web = web;
    }

    /**
     * 取得選配持久化組態。
     *
     * @return {@link PersistenceProperties}
     */
    public PersistenceProperties getPersistence() {
        return persistence;
    }

    /**
     * 設定選配持久化組態。
     *
     * @param persistence 持久化組態
     */
    public void setPersistence(PersistenceProperties persistence) {
        this.persistence = persistence;
    }

    /**
     * 取得信封加密組態。
     *
     * @return {@link EnvelopeProperties}
     */
    public EnvelopeProperties getEnvelope() {
        return envelope;
    }

    /**
     * 設定信封加密組態。
     *
     * @param envelope 信封加密組態
     */
    public void setEnvelope(EnvelopeProperties envelope) {
        this.envelope = envelope;
    }

    /**
     * 取得多後端路由組態。
     *
     * @return {@link RoutingProperties}
     */
    public RoutingProperties getRouting() {
        return routing;
    }

    /**
     * 設定多後端路由組態。
     *
     * @param routing 多後端路由組態
     */
    public void setRouting(RoutingProperties routing) {
        this.routing = routing;
    }

    /**
     * 取得遠端引擎容錯重試組態。
     *
     * @return {@link ResilienceProperties}
     */
    public ResilienceProperties getResilience() {
        return resilience;
    }

    /**
     * 設定遠端引擎容錯重試組態。
     *
     * @param resilience 容錯重試組態
     */
    public void setResilience(ResilienceProperties resilience) {
        this.resilience = resilience;
    }

    /**
     * 多後端路由與雙讀單寫組態區段（{@code kms.routing.*}）。
     */
    public static class RoutingProperties {

        /**
         * 選填：覆寫初始主力寫入引擎識別（若未設定或為空則沿用 {@code kms.provider}）。
         */
        private String primaryProvider = "";

        /**
         * 當主力為 {@code openbao} 時，是否額外註冊 {@code in-memory} 副後端供雙引擎遷移與演練測試（預設 {@code false}）。
         */
        private boolean registerInMemorySecondary = false;

        /**
         * 取得覆寫之初始主力寫入引擎識別。
         *
         * @return 引擎識別或空字串
         */
        public String getPrimaryProvider() {
            return primaryProvider;
        }

        /**
         * 設定初始主力寫入引擎識別。
         *
         * @param primaryProvider 引擎識別
         */
        public void setPrimaryProvider(String primaryProvider) {
            this.primaryProvider = primaryProvider;
        }

        /**
         * 取得是否額外註冊記憶體副後端。
         *
         * @return {@code true} 表示註冊
         */
        public boolean isRegisterInMemorySecondary() {
            return registerInMemorySecondary;
        }

        /**
         * 設定是否額外註冊記憶體副後端。
         *
         * @param registerInMemorySecondary 是否註冊
         */
        public void setRegisterInMemorySecondary(boolean registerInMemorySecondary) {
            this.registerInMemorySecondary = registerInMemorySecondary;
        }
    }

    /**
     * 遠端引擎容錯重試與逾時組態區段（{@code kms.resilience.*}）。
     */
    public static class ResilienceProperties {

        /**
         * 是否啟用遠端呼叫重試與逾時保護（預設 {@code true}）。
         */
        private boolean enabled = true;

        /**
         * 最大嘗試次數（含首次呼叫，預設 {@code 3}）。
         */
        private int maxAttempts = 3;

        /**
         * 初始退避毫秒數（預設 {@code 50ms}）。
         */
        private long initialBackoffMs = 50L;

        /**
         * 最大退避毫秒數（預設 {@code 500ms}）。
         */
        private long maxBackoffMs = 500L;

        /**
         * 隨機抖動比例（預設 {@code 0.2}）。
         */
        private double jitterFactor = 0.2d;

        /**
         * 單次遠端呼叫逾時毫秒數（預設 {@code 5000ms}）。
         */
        private long timeoutMs = 5_000L;

        /**
         * 取得是否啟用容錯保護。
         *
         * @return {@code true} 表示啟用
         */
        public boolean isEnabled() {
            return enabled;
        }

        /**
         * 設定是否啟用容錯保護。
         *
         * @param enabled 是否啟用
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        /**
         * 取得最大嘗試次數。
         *
         * @return 最大嘗試次數
         */
        public int getMaxAttempts() {
            return maxAttempts;
        }

        /**
         * 設定最大嘗試次數。
         *
         * @param maxAttempts 最大嘗試次數
         */
        public void setMaxAttempts(int maxAttempts) {
            this.maxAttempts = maxAttempts;
        }

        /**
         * 取得初始退避毫秒數。
         *
         * @return 初始退避毫秒數
         */
        public long getInitialBackoffMs() {
            return initialBackoffMs;
        }

        /**
         * 設定初始退避毫秒數。
         *
         * @param initialBackoffMs 初始退避毫秒數
         */
        public void setInitialBackoffMs(long initialBackoffMs) {
            this.initialBackoffMs = initialBackoffMs;
        }

        /**
         * 取得最大退避毫秒數。
         *
         * @return 最大退避毫秒數
         */
        public long getMaxBackoffMs() {
            return maxBackoffMs;
        }

        /**
         * 設定最大退避毫秒數。
         *
         * @param maxBackoffMs 最大退避毫秒數
         */
        public void setMaxBackoffMs(long maxBackoffMs) {
            this.maxBackoffMs = maxBackoffMs;
        }

        /**
         * 取得隨機抖動比例。
         *
         * @return 抖動比例
         */
        public double getJitterFactor() {
            return jitterFactor;
        }

        /**
         * 設定隨機抖動比例。
         *
         * @param jitterFactor 抖動比例
         */
        public void setJitterFactor(double jitterFactor) {
            this.jitterFactor = jitterFactor;
        }

        /**
         * 取得單次遠端呼叫逾時毫秒數。
         *
         * @return 逾時毫秒數
         */
        public long getTimeoutMs() {
            return timeoutMs;
        }

        /**
         * 設定單次遠端呼叫逾時毫秒數。
         *
         * @param timeoutMs 逾時毫秒數
         */
        public void setTimeoutMs(long timeoutMs) {
            this.timeoutMs = timeoutMs;
        }
    }

    /**
     * 信封加密組態區段（{@code kms.envelope.*}）。
     */
    public static class EnvelopeProperties {

        /**
         * DEK 三維安全快取子組態（{@code kms.envelope.dek-cache.*}）。
         */
        private DekCacheProperties dekCache = new DekCacheProperties();

        /**
         * 取得 DEK 快取子組態。
         *
         * @return {@link DekCacheProperties}
         */
        public DekCacheProperties getDekCache() {
            return dekCache;
        }

        /**
         * 設定 DEK 快取子組態。
         *
         * @param dekCache DEK 快取子組態
         */
        public void setDekCache(DekCacheProperties dekCache) {
            this.dekCache = dekCache;
        }
    }

    /**
     * DEK 三維安全快取子組態（{@code kms.envelope.dek-cache.*}）。
     */
    public static class DekCacheProperties {

        /**
         * 是否啟用本地 Caffeine DEK 三維安全快取（預設 {@code true}）。
         */
        private boolean enabled = true;

        /**
         * 單一 DEK 最大存活時間（預設 5 分鐘）。
         */
        private Duration ttl = Duration.ofMinutes(5);

        /**
         * 單一 DEK 最大允許加密筆數（預設 1,000 筆）。
         */
        private long maxMessages = 1_000L;

        /**
         * 單一 DEK 最大允許加密位元組總量（預設 64 MiB）。
         */
        private long maxBytes = 64L * 1024L * 1024L;

        /**
         * 取得是否啟用 DEK 快取。
         *
         * @return {@code true} 表示啟用
         */
        public boolean isEnabled() {
            return enabled;
        }

        /**
         * 設定是否啟用 DEK 快取。
         *
         * @param enabled 是否啟用
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        /**
         * 取得單一 DEK 最大存活時間。
         *
         * @return 存活時間
         */
        public Duration getTtl() {
            return ttl;
        }

        /**
         * 設定單一 DEK 最大存活時間。
         *
         * @param ttl 存活時間
         */
        public void setTtl(Duration ttl) {
            this.ttl = ttl;
        }

        /**
         * 取得單一 DEK 最大加密筆數上限。
         *
         * @return 最大筆數
         */
        public long getMaxMessages() {
            return maxMessages;
        }

        /**
         * 設定單一 DEK 最大加密筆數上限。
         *
         * @param maxMessages 最大筆數
         */
        public void setMaxMessages(long maxMessages) {
            this.maxMessages = maxMessages;
        }

        /**
         * 取得單一 DEK 最大加密位元組總量上限。
         *
         * @return 最大位元組總量
         */
        public long getMaxBytes() {
            return maxBytes;
        }

        /**
         * 設定單一 DEK 最大加密位元組總量上限。
         *
         * @param maxBytes 最大位元組總量
         */
        public void setMaxBytes(long maxBytes) {
            this.maxBytes = maxBytes;
        }
    }

    /**
     * 選配持久化組態區段（{@code kms.persistence.*}）。
     */
    public static class PersistenceProperties {

        /**
         * JPA 持久化子組態（{@code kms.persistence.jpa.*}）。
         */
        private JpaProperties jpa = new JpaProperties();

        /**
         * 取得 JPA 子組態。
         *
         * @return {@link JpaProperties}
         */
        public JpaProperties getJpa() {
            return jpa;
        }

        /**
         * 設定 JPA 子組態。
         *
         * @param jpa JPA 子組態
         */
        public void setJpa(JpaProperties jpa) {
            this.jpa = jpa;
        }
    }

    /**
     * JPA 持久化子組態（{@code kms.persistence.jpa.*}）。
     */
    public static class JpaProperties {

        /**
         * 是否啟用 JPA 持久化（將金鑰目錄 {@code kms_key_catalog} 與防竄改稽核雜湊鏈 {@code kms_audit_log} 寫入資料庫，預設 {@code false}）。
         */
        private boolean enabled = false;

        /**
         * 稽核事件寫入資料庫過濾模式（支援 {@code ALL}、{@code ADMIN_AND_FAILURES}、{@code ADMIN_ONLY}，預設 {@code ALL}）。
         */
        private String auditPersistMode = "ALL";

        /**
         * 取得是否啟用 JPA 持久化。
         *
         * @return {@code true} 表示啟用
         */
        public boolean isEnabled() {
            return enabled;
        }

        /**
         * 設定是否啟用 JPA 持久化。
         *
         * @param enabled 是否啟用
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        /**
         * 取得 JPA 稽核寫入過濾模式。
         *
         * @return {@code ALL}、{@code ADMIN_AND_FAILURES} 或 {@code ADMIN_ONLY}
         */
        public String getAuditPersistMode() {
            return auditPersistMode;
        }

        /**
         * 設定 JPA 稽核寫入過濾模式。
         *
         * @param auditPersistMode 過濾模式字串
         */
        public void setAuditPersistMode(String auditPersistMode) {
            this.auditPersistMode = auditPersistMode;
        }
    }

    /**
     * Presentation Web API 區段（{@code kms.web.*}）。
     */
    public static class WebProperties {

        /**
         * 是否自動註冊內建測試／管理用 REST Controller（預設 {@code true}）。
         */
        private boolean enabled = true;

        /**
         * 取得是否啟用 REST Controller。
         *
         * @return {@code true} 表示啟用
         */
        public boolean isEnabled() {
            return enabled;
        }

        /**
         * 設定是否啟用 REST Controller。
         *
         * @param enabled 是否啟用
         */
        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }
    }

    /**
     * 稽核組態區段（{@code kms.audit.*}）。
     */
    public static class AuditProperties {

        /**
         * 是否啟用 Fail-Closed 稽核策略（若為 {@code true}，稽核寫入失敗將中止敏感操作）。
         */
        private boolean failClosed = false;

        /**
         * 記憶體稽核雜湊鏈保留之最大近期條目數（預設 10,000）。
         */
        private int maxInMemoryEntries = 10_000;

        /**
         * 選填：防竄改 JSONL 稽核檔落盤路徑（例如 {@code ./logs/kms-audit.jsonl}；留空表示僅存記憶體與 SLF4J）。
         */
        private String jsonlPath = "";

        /**
         * 取得是否啟用 Fail-Closed 稽核策略。
         *
         * @return {@code true} 表示啟用
         */
        public boolean isFailClosed() {
            return failClosed;
        }

        /**
         * 設定是否啟用 Fail-Closed 稽核策略。
         *
         * @param failClosed 是否啟用
         */
        public void setFailClosed(boolean failClosed) {
            this.failClosed = failClosed;
        }

        /**
         * 取得記憶體稽核雜湊鏈保留最大條目數。
         *
         * @return 最大條目數
         */
        public int getMaxInMemoryEntries() {
            return maxInMemoryEntries;
        }

        /**
         * 設定記憶體稽核雜湊鏈保留最大條目數。
         *
         * @param maxInMemoryEntries 最大條目數
         */
        public void setMaxInMemoryEntries(int maxInMemoryEntries) {
            this.maxInMemoryEntries = maxInMemoryEntries;
        }

        /**
         * 取得 JSONL 稽核檔落盤路徑。
         *
         * @return 檔案路徑字串（空白表示不寫磁碟檔）
         */
        public String getJsonlPath() {
            return jsonlPath;
        }

        /**
         * 設定 JSONL 稽核檔落盤路徑。
         *
         * @param jsonlPath 檔案路徑字串
         */
        public void setJsonlPath(String jsonlPath) {
            this.jsonlPath = jsonlPath;
        }
    }

    /**
     * 本地安全快取組態區段（{@code kms.cache.*}）。
     */
    public static class CacheProperties {

        /**
         * 最大快取條目數（預設 2,048）。
         */
        private long maxEntries = 2048L;

        /**
         * 預設快取 TTL（預設 5 分鐘）。
         */
        private Duration defaultTtl = Duration.ofMinutes(5);

        /**
         * 取得最大快取條目數。
         *
         * @return 最大快取條目數
         */
        public long getMaxEntries() {
            return maxEntries;
        }

        /**
         * 設定最大快取條目數。
         *
         * @param maxEntries 最大快取條目數
         */
        public void setMaxEntries(long maxEntries) {
            this.maxEntries = maxEntries;
        }

        /**
         * 取得預設快取存活時間。
         *
         * @return 存活時間
         */
        public Duration getDefaultTtl() {
            return defaultTtl;
        }

        /**
         * 設定預設快取存活時間。
         *
         * @param defaultTtl 存活時間
         */
        public void setDefaultTtl(Duration defaultTtl) {
            this.defaultTtl = defaultTtl;
        }
    }

    /**
     * OpenBao 連線組態區段（{@code kms.openbao.*}）。
     */
    public static class OpenBaoProperties {

        /**
         * OpenBao 服務端點 URI（預設 {@code http://localhost:8200}）。
         */
        private String uri = "http://localhost:8200";

        /**
         * OpenBao Transit Secrets Engine 掛載路徑（預設 {@code transit}）。
         */
        private String transitMount = "transit";

        /**
         * OpenBao 認證 Token（選填；建議透過環境變數 {@code KMS_OPENBAO_TOKEN} 注入，首次初始化前可為空字串）。
         */
        private String token = "";

        /**
         * 是否於首次使用 Transit API 時自動檢查並冪等啟用 {@code transit} Secrets Engine（預設 {@code true}）。
         */
        private boolean autoEnableTransit = true;

        /**
         * OpenBao HTTP 連線逾時時間（預設 5 秒）。
         */
        private Duration connectionTimeout = Duration.ofSeconds(5);

        /**
         * OpenBao HTTP 讀取逾時時間（預設 10 秒）。
         */
        private Duration readTimeout = Duration.ofSeconds(10);

        /**
         * 取得 OpenBao 服務端點 URI。
         *
         * @return 端點 URI 字串
         */
        public String getUri() {
            return uri;
        }

        /**
         * 設定 OpenBao 服務端點 URI。
         *
         * @param uri 端點 URI 字串
         */
        public void setUri(String uri) {
            this.uri = uri;
        }

        /**
         * 取得 Transit Secrets Engine 掛載路徑。
         *
         * @return 掛載路徑
         */
        public String getTransitMount() {
            return transitMount;
        }

        /**
         * 設定 Transit Secrets Engine 掛載路徑。
         *
         * @param transitMount 掛載路徑
         */
        public void setTransitMount(String transitMount) {
            this.transitMount = transitMount;
        }

        /**
         * 取得 OpenBao 認證 Token。
         *
         * @return Token 字串
         */
        public String getToken() {
            return token;
        }

        /**
         * 設定 OpenBao 認證 Token。
         *
         * @param token Token 字串
         */
        public void setToken(String token) {
            this.token = token;
        }

        /**
         * 取得是否自動啟用 Transit Secrets Engine。
         *
         * @return {@code true} 表示啟用
         */
        public boolean isAutoEnableTransit() {
            return autoEnableTransit;
        }

        /**
         * 設定是否自動啟用 Transit Secrets Engine。
         *
         * @param autoEnableTransit 是否啟用
         */
        public void setAutoEnableTransit(boolean autoEnableTransit) {
            this.autoEnableTransit = autoEnableTransit;
        }

        /**
         * 取得 HTTP 連線逾時時間。
         *
         * @return 連線逾時時間
         */
        public Duration getConnectionTimeout() {
            return connectionTimeout;
        }

        /**
         * 設定 HTTP 連線逾時時間。
         *
         * @param connectionTimeout 連線逾時時間
         */
        public void setConnectionTimeout(Duration connectionTimeout) {
            this.connectionTimeout = connectionTimeout;
        }

        /**
         * 取得 HTTP 讀取逾時時間。
         *
         * @return 讀取逾時時間
         */
        public Duration getReadTimeout() {
            return readTimeout;
        }

        /**
         * 設定 HTTP 讀取逾時時間。
         *
         * @param readTimeout 讀取逾時時間
         */
        public void setReadTimeout(Duration readTimeout) {
            this.readTimeout = readTimeout;
        }
    }
}
