package com.kms.module.config;

import com.kms.module.application.assembler.BarrierResultAssembler;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.barrier.BarrierProviderPort;
import com.kms.module.application.port.out.cache.CacheCleanerPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.service.barrier.BarrierCommandService;
import com.kms.module.application.service.barrier.BarrierQueryService;
import com.kms.module.infrastructure.adapter.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.InMemoryBarrierProviderAdapter;
import com.kms.module.infrastructure.adapter.OpenBaoBarrierProviderAdapter;
import com.kms.module.infrastructure.adapter.Slf4jAuditRecorderAdapter;
import com.kms.module.infrastructure.adapter.SystemClockProviderAdapter;
import com.kms.module.infrastructure.audit.Slf4jAuditSink;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.openbao.OpenBaoSysClient;
import com.kms.module.infrastructure.openbao.OpenBaoSysExceptionTranslator;
import com.kms.module.infrastructure.openbao.SpringVaultOpenBaoSysClient;
import java.net.URI;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.vault.authentication.TokenAuthentication;
import org.springframework.vault.client.VaultEndpoint;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.core.VaultTemplate;

/**
 * KMS 模組 Spring Boot 4.1.0 全域自動配置類別（Configuration Layer — Composition Root）。
 *
 * <p>集中負責組裝 Application Layer（UseCase Services、Assembler）與 Infrastructure Layer
 * （OpenBao / InMemory Adapters、Caffeine 清零快取、稽核與時鐘），讓宿主應用程式引入本模組後即可
 * 依最小權限直接注入所需之 UseCase 介面（例如 {@code InitializeBarrierUseCase}、{@code SealBarrierUseCase}）。
 */
@AutoConfiguration
@EnableConfigurationProperties(KmsProperties.class)
public class KmsAutoConfiguration {

    /**
     * 註冊本地自動清零 Caffeine 快取。
     *
     * @param properties KMS 組態屬性
     * @return {@link ZeroizingCaffeineCache}
     */
    @Bean
    @ConditionalOnMissingBean
    public ZeroizingCaffeineCache zeroizingCaffeineCache(KmsProperties properties) {
        return new ZeroizingCaffeineCache(
                properties.getCache().getMaxEntries(),
                properties.getCache().getDefaultTtl()
        );
    }

    /**
     * 註冊本地快取清理 Outbound Adapter。
     *
     * @param cache 自動清零 Caffeine 快取
     * @return {@link CacheCleanerPort}
     */
    @Bean
    @ConditionalOnMissingBean
    public CacheCleanerPort cacheCleanerPort(ZeroizingCaffeineCache cache) {
        return new CaffeineCacheCleanerAdapter(cache);
    }

    /**
     * 註冊預設 SLF4J 稽核事件記錄 Outbound Adapter（宿主系統可自行宣告 Bean 覆寫）。
     *
     * @return {@link AuditRecorderPort}
     */
    @Bean
    @ConditionalOnMissingBean
    public AuditRecorderPort auditRecorderPort() {
        return new Slf4jAuditRecorderAdapter(new Slf4jAuditSink());
    }

    /**
     * 註冊系統 UTC 時間來源 Outbound Adapter。
     *
     * @return {@link ClockProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean
    public ClockProviderPort clockProviderPort() {
        return new SystemClockProviderAdapter();
    }

    /**
     * 註冊記憶體保險箱儲存庫（當 {@code kms.provider=in-memory} 時啟用）。
     *
     * @return {@link InMemoryBarrierStore}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "in-memory")
    public InMemoryBarrierStore inMemoryBarrierStore() {
        return new InMemoryBarrierStore();
    }

    /**
     * 註冊記憶體保險箱驅動 Adapter（當 {@code kms.provider=in-memory} 時啟用）。
     *
     * @param barrierStore 記憶體保險箱儲存庫
     * @return {@link BarrierProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(BarrierProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "in-memory")
    public BarrierProviderPort inMemoryBarrierProviderAdapter(InMemoryBarrierStore barrierStore) {
        return new InMemoryBarrierProviderAdapter(barrierStore);
    }

    /**
     * 註冊 OpenBao 連線用之 {@link VaultOperations}（當 {@code kms.provider=openbao} 或未指定時預設啟用）。
     *
     * @param properties KMS 組態屬性
     * @return {@link VaultOperations}
     */
    @Bean
    @ConditionalOnMissingBean(VaultOperations.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public VaultOperations kmsVaultOperations(KmsProperties properties) {
        VaultEndpoint endpoint = VaultEndpoint.from(URI.create(properties.getOpenbao().getUri()));
        String token = properties.getOpenbao().getToken();
        if (token != null && !token.isBlank()) {
            return new VaultTemplate(endpoint, new TokenAuthentication(token));
        }
        return new VaultTemplate(endpoint);
    }

    /**
     * 註冊 OpenBao Sys API 客戶端。
     *
     * @param vaultOperations Spring Vault 核心操作物件
     * @return {@link OpenBaoSysClient}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public OpenBaoSysClient openBaoSysClient(VaultOperations vaultOperations) {
        return new SpringVaultOpenBaoSysClient(vaultOperations, new OpenBaoSysExceptionTranslator());
    }

    /**
     * 註冊 OpenBao 保險箱驅動 Adapter（預設主力實作）。
     *
     * @param openBaoSysClient OpenBao Sys API 客戶端
     * @return {@link BarrierProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(BarrierProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public BarrierProviderPort openBaoBarrierProviderAdapter(OpenBaoSysClient openBaoSysClient) {
        return new OpenBaoBarrierProviderAdapter(openBaoSysClient);
    }

    /**
     * 註冊保險箱結果 DTO 組裝器。
     *
     * @return {@link BarrierResultAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public BarrierResultAssembler barrierResultAssembler() {
        return new BarrierResultAssembler();
    }

    /**
     * 註冊保險箱命令應用服務（實作 Initialize / Unseal / Seal / Rekey UseCases）。
     *
     * @param barrierProviderPort 底層保險箱驅動 Port
     * @param cacheCleanerPort    本地快取清理 Port
     * @param auditRecorderPort   稽核記錄 Port
     * @param clockProviderPort   時間來源 Port
     * @param assembler           結果組裝器
     * @param properties          KMS 組態屬性
     * @return {@link BarrierCommandService}
     */
    @Bean
    @ConditionalOnMissingBean
    public BarrierCommandService barrierCommandService(
            BarrierProviderPort barrierProviderPort,
            CacheCleanerPort cacheCleanerPort,
            AuditRecorderPort auditRecorderPort,
            ClockProviderPort clockProviderPort,
            BarrierResultAssembler assembler,
            KmsProperties properties
    ) {
        return new BarrierCommandService(
                barrierProviderPort,
                cacheCleanerPort,
                auditRecorderPort,
                clockProviderPort,
                assembler,
                properties.getAudit().isFailClosed()
        );
    }

    /**
     * 註冊保險箱查詢應用服務（實作 {@code GetBarrierStatusUseCase}）。
     *
     * @param barrierProviderPort 底層保險箱驅動 Port
     * @param assembler           結果組裝器
     * @return {@link BarrierQueryService}
     */
    @Bean
    @ConditionalOnMissingBean
    public BarrierQueryService barrierQueryService(
            BarrierProviderPort barrierProviderPort,
            BarrierResultAssembler assembler
    ) {
        return new BarrierQueryService(barrierProviderPort, assembler);
    }

    /**
     * 註冊優雅關閉清理鉤子，確保 Spring Context 關閉時強制清零所有本地安全快取。
     *
     * @param cacheCleanerPort 本地快取清理 Port
     * @return {@link DisposableBean}
     */
    @Bean
    public DisposableBean kmsCacheShutdownHook(CacheCleanerPort cacheCleanerPort) {
        return cacheCleanerPort::clearAll;
    }
}
