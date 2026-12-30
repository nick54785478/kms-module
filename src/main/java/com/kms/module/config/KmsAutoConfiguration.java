package com.kms.module.config;

import com.kms.module.application.assembler.AsymmetricCryptoResultAssembler;
import com.kms.module.application.assembler.AuditResultAssembler;
import com.kms.module.application.assembler.BarrierResultAssembler;
import com.kms.module.application.assembler.EnvelopeCryptoResultAssembler;
import com.kms.module.application.assembler.KeyLifecycleResultAssembler;
import com.kms.module.application.assembler.MacAndRandomResultAssembler;
import com.kms.module.application.assembler.RoutingResultAssembler;
import com.kms.module.application.assembler.SymmetricCryptoResultAssembler;
import com.kms.module.application.port.in.audit.RecordAuditEventUseCase;
import com.kms.module.application.port.out.asymmetric.AsymmetricCryptoProviderPort;
import com.kms.module.application.port.out.asymmetric.LocalSignatureVerifierPort;
import com.kms.module.application.port.out.asymmetric.PublicKeyCacheProviderPort;
import com.kms.module.application.port.out.audit.AuditEventPublisherPort;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.port.out.barrier.BarrierProviderPort;
import com.kms.module.application.port.out.cache.CacheCleanerPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.port.out.crypto.SymmetricCryptoProviderPort;
import com.kms.module.application.port.out.envelope.DataKeyGeneratorPort;
import com.kms.module.application.port.out.envelope.DekCacheProviderPort;
import com.kms.module.application.port.out.envelope.LocalAeadEncryptorPort;
import com.kms.module.application.port.out.key.KeyCatalogRepositoryPort;
import com.kms.module.application.port.out.key.KeyLifecycleProviderPort;
import com.kms.module.application.port.out.mac.MacAndRandomProviderPort;
import com.kms.module.application.port.out.routing.CryptoBackendRouterPort;
import com.kms.module.application.port.out.routing.ResilientCallExecutorPort;
import com.kms.module.application.service.asymmetric.AsymmetricCryptoCommandService;
import com.kms.module.application.service.asymmetric.AsymmetricCryptoQueryService;
import com.kms.module.application.service.audit.AuditCommandService;
import com.kms.module.application.service.audit.AuditQueryService;
import com.kms.module.application.service.barrier.BarrierCommandService;
import com.kms.module.application.service.barrier.BarrierQueryService;
import com.kms.module.application.service.crypto.SymmetricCryptoCommandService;
import com.kms.module.application.service.envelope.EnvelopeCryptoCommandService;
import com.kms.module.application.service.key.KeyLifecycleCommandService;
import com.kms.module.application.service.key.KeyLifecycleQueryService;
import com.kms.module.application.service.mac.MacAndRandomCommandService;
import com.kms.module.application.service.routing.RoutingCommandService;
import com.kms.module.application.service.routing.RoutingQueryService;
import com.kms.module.application.shared.dto.barrier.BarrierStatus;
import com.kms.module.application.shared.security.DekCachePolicy;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.application.shared.security.ResiliencePolicy;
import com.kms.module.infrastructure.adapter.cache.CaffeineCacheCleanerAdapter;
import com.kms.module.infrastructure.adapter.envelope.CaffeineDekCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.CaffeinePublicKeyCacheProviderAdapter;
import com.kms.module.infrastructure.adapter.audit.HashChainAuditTrailRepositoryAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.InMemoryAsymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.barrier.InMemoryBarrierProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.InMemoryDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.key.InMemoryKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.mac.InMemoryMacAndRandomProviderAdapter;
import com.kms.module.infrastructure.adapter.crypto.InMemorySymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.JcaLocalSignatureVerifierAdapter;
import com.kms.module.infrastructure.adapter.envelope.JcaTinkLocalAeadEncryptorAdapter;
import com.kms.module.infrastructure.adapter.routing.MultiBackendCryptoRouterAdapter;
import com.kms.module.infrastructure.adapter.key.NoopKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.adapter.asymmetric.OpenBaoAsymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.barrier.OpenBaoBarrierProviderAdapter;
import com.kms.module.infrastructure.adapter.envelope.OpenBaoDataKeyGeneratorAdapter;
import com.kms.module.infrastructure.adapter.key.OpenBaoKeyLifecycleProviderAdapter;
import com.kms.module.infrastructure.adapter.mac.OpenBaoMacAndRandomProviderAdapter;
import com.kms.module.infrastructure.adapter.crypto.OpenBaoSymmetricCryptoProviderAdapter;
import com.kms.module.infrastructure.adapter.routing.ResilientCallExecutorAdapter;
import com.kms.module.infrastructure.adapter.audit.SpringEventAuditPublisherAdapter;
import com.kms.module.infrastructure.adapter.clock.SystemClockProviderAdapter;
import com.kms.module.infrastructure.audit.HashChainAuditStore;
import com.kms.module.infrastructure.audit.Slf4jAuditEventListener;
import com.kms.module.infrastructure.audit.Slf4jAuditSink;
import com.kms.module.infrastructure.cache.ZeroizingCaffeineCache;
import com.kms.module.infrastructure.crypto.JcaAndTinkLocalAeadEngine;
import com.kms.module.infrastructure.crypto.JcaLocalSignatureVerifier;
import com.kms.module.infrastructure.memory.InMemoryBarrierStore;
import com.kms.module.infrastructure.memory.InMemoryKeyStore;
import com.kms.module.infrastructure.openbao.client.OpenBaoSysClient;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitAsymmetricClient;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitCryptoClient;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitDataKeyClient;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitKeyClient;
import com.kms.module.infrastructure.openbao.client.OpenBaoTransitMacClient;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoSysClient;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitAsymmetricClient;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitCryptoClient;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitDataKeyClient;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitKeyClient;
import com.kms.module.infrastructure.openbao.client.impl.SpringVaultOpenBaoTransitMacClient;
import com.kms.module.infrastructure.openbao.mapper.OpenBaoKeyNameMapper;
import com.kms.module.infrastructure.openbao.translator.OpenBaoSysExceptionTranslator;
import com.kms.module.infrastructure.openbao.translator.OpenBaoTransitExceptionTranslator;
import com.kms.module.infrastructure.routing.CryptoBackendRegistration;
import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.vault.authentication.SimpleSessionManager;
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
     * 註冊執行緒安全 SHA-256 雜湊鏈稽核儲存引擎（支援選配 JSONL 檔案落盤）。
     *
     * @param properties KMS 組態屬性
     * @return {@link HashChainAuditStore}
     */
    @Bean
    @ConditionalOnMissingBean
    public HashChainAuditStore hashChainAuditStore(KmsProperties properties) {
        KmsProperties.AuditProperties audit = properties.getAudit();
        Path jsonlPath = (audit.getJsonlPath() == null || audit.getJsonlPath().isBlank())
                ? null
                : Path.of(audit.getJsonlPath().trim());
        return new HashChainAuditStore(audit.getMaxInMemoryEntries(), jsonlPath);
    }

    /**
     * 註冊防竄改雜湊鏈稽核儲存庫 Outbound Adapter。
     *
     * @param store 雜湊鏈稽核儲存引擎
     * @return {@link AuditTrailRepositoryPort}
     */
    @Bean
    @ConditionalOnMissingBean(AuditTrailRepositoryPort.class)
    public AuditTrailRepositoryPort auditTrailRepositoryPort(HashChainAuditStore store) {
        return new HashChainAuditTrailRepositoryAdapter(store);
    }

    /**
     * 註冊基於 Spring Event Bus 之稽核事件發布 Outbound Adapter。
     *
     * @param applicationEventPublisher Spring 應用事件發布器
     * @return {@link AuditEventPublisherPort}
     */
    @Bean
    @ConditionalOnMissingBean(AuditEventPublisherPort.class)
    public AuditEventPublisherPort auditEventPublisherPort(ApplicationEventPublisher applicationEventPublisher) {
        return new SpringEventAuditPublisherAdapter(applicationEventPublisher);
    }

    /**
     * 註冊預設之 SLF4J 結構化稽核日誌事件監聽器（訂閱 {@code AuditEventRecordedEvent} 寫入 {@code KMS_AUDIT}）。
     *
     * @return {@link Slf4jAuditEventListener}
     */
    @Bean
    @ConditionalOnMissingBean
    public Slf4jAuditEventListener slf4jAuditEventListener() {
        return new Slf4jAuditEventListener(new Slf4jAuditSink());
    }

    /**
     * 註冊安全稽核寫入與 EDA 事件發布應用服務（實作 {@link RecordAuditEventUseCase}）。
     *
     * @param auditTrailRepositoryPort 防竄改雜湊鏈稽核儲存庫 Port
     * @param auditEventPublisherPort  稽核事件發布器 Port
     * @param clockProviderPort        時間來源 Port
     * @param properties               KMS 組態屬性
     * @return {@link AuditCommandService}
     */
    @Bean
    @ConditionalOnMissingBean(RecordAuditEventUseCase.class)
    public AuditCommandService auditCommandService(
            AuditTrailRepositoryPort auditTrailRepositoryPort,
            AuditEventPublisherPort auditEventPublisherPort,
            ClockProviderPort clockProviderPort,
            KmsProperties properties
    ) {
        return new AuditCommandService(
                auditTrailRepositoryPort,
                auditEventPublisherPort,
                clockProviderPort,
                properties.getAudit().isFailClosed()
        );
    }

    /**
     * 註冊安全稽核應用層結果組裝器。
     *
     * @return {@link AuditResultAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public AuditResultAssembler auditResultAssembler() {
        return new AuditResultAssembler();
    }

    /**
     * 註冊安全稽核查詢、雜湊鏈驗證與觀測指標應用服務（實作模組 08 全部 3 個 UseCase）。
     *
     * @param auditTrailRepositoryPort 雜湊鏈稽核儲存庫 Port
     * @param assembler                稽核結果組裝器
     * @return {@link AuditQueryService}
     */
    @Bean
    @ConditionalOnMissingBean
    public AuditQueryService auditQueryService(
            AuditTrailRepositoryPort auditTrailRepositoryPort,
            AuditResultAssembler assembler
    ) {
        return new AuditQueryService(auditTrailRepositoryPort, assembler);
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
     * 註冊遠端引擎容錯與重試策略。
     *
     * @param properties KMS 組態屬性
     * @return {@link ResiliencePolicy}
     */
    @Bean
    @ConditionalOnMissingBean
    public ResiliencePolicy kmsResiliencePolicy(KmsProperties properties) {
        KmsProperties.ResilienceProperties res = properties.getResilience();
        return new ResiliencePolicy(
                res.isEnabled(),
                res.getMaxAttempts(),
                res.getInitialBackoffMs(),
                res.getMaxBackoffMs(),
                res.getJitterFactor(),
                res.getTimeoutMs()
        );
    }

    /**
     * 註冊遠端引擎容錯執行器 Outbound Adapter（針對暫時性錯誤執行指數退避＋Jitter 重試與單次逾時保護）。
     *
     * @param policy 容錯與重試策略
     * @return {@link ResilientCallExecutorPort}
     */
    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean(ResilientCallExecutorPort.class)
    public ResilientCallExecutorAdapter resilientCallExecutorAdapter(ResiliencePolicy policy) {
        return new ResilientCallExecutorAdapter(policy);
    }

    /**
     * 註冊預設無資料庫依賴之金鑰目錄適配器（當未啟用 JPA 或未自訂 Bean 時生效）。
     *
     * @return {@link KeyCatalogRepositoryPort}
     */
    @Bean
    @ConditionalOnMissingBean(KeyCatalogRepositoryPort.class)
    public KeyCatalogRepositoryPort noopKeyCatalogRepositoryAdapter() {
        return new NoopKeyCatalogRepositoryAdapter();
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
     * 註冊記憶體金鑰儲存庫（當 {@code kms.provider=in-memory} 時啟用）。
     *
     * @param barrierStore 關聯之記憶體保險箱儲存庫
     * @return {@link InMemoryKeyStore}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "in-memory")
    public InMemoryKeyStore inMemoryKeyStore(InMemoryBarrierStore barrierStore) {
        return new InMemoryKeyStore(barrierStore);
    }

    /**
     * 註冊記憶體金鑰生命週期驅動 Adapter（當 {@code kms.provider=in-memory} 時啟用）。
     *
     * @param keyStore 記憶體金鑰儲存庫
     * @return {@link KeyLifecycleProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(KeyLifecycleProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "in-memory")
    public KeyLifecycleProviderPort inMemoryKeyLifecycleProviderAdapter(InMemoryKeyStore keyStore) {
        return new InMemoryKeyLifecycleProviderAdapter(keyStore);
    }

    /**
     * 註冊記憶體對稱加解密驅動 Adapter（當 {@code kms.provider=in-memory} 時啟用）。
     *
     * @param keyStore 記憶體金鑰儲存庫
     * @return {@link SymmetricCryptoProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(SymmetricCryptoProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "in-memory")
    public SymmetricCryptoProviderPort inMemorySymmetricCryptoProviderAdapter(InMemoryKeyStore keyStore) {
        return new InMemorySymmetricCryptoProviderAdapter(keyStore);
    }

    /**
     * 註冊記憶體資料金鑰（DataKey）驅動 Adapter（當 {@code kms.provider=in-memory} 時啟用）。
     *
     * @param keyStore 記憶體金鑰儲存庫
     * @return {@link DataKeyGeneratorPort}
     */
    @Bean
    @ConditionalOnMissingBean(DataKeyGeneratorPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "in-memory")
    public DataKeyGeneratorPort inMemoryDataKeyGeneratorAdapter(InMemoryKeyStore keyStore) {
        return new InMemoryDataKeyGeneratorAdapter(keyStore);
    }

    /**
     * 註冊記憶體非對稱簽章與解密驅動 Adapter（當 {@code kms.provider=in-memory} 時啟用）。
     *
     * @param keyStore 記憶體金鑰儲存庫
     * @return {@link AsymmetricCryptoProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(AsymmetricCryptoProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "in-memory")
    public AsymmetricCryptoProviderPort inMemoryAsymmetricCryptoProviderAdapter(InMemoryKeyStore keyStore) {
        return new InMemoryAsymmetricCryptoProviderAdapter(keyStore);
    }

    /**
     * 註冊記憶體 HMAC 與安全隨機數驅動 Adapter（當 {@code kms.provider=in-memory} 時啟用）。
     *
     * @param keyStore 記憶體金鑰儲存庫
     * @return {@link MacAndRandomProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(MacAndRandomProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "in-memory")
    public MacAndRandomProviderPort inMemoryMacAndRandomProviderAdapter(InMemoryKeyStore keyStore) {
        return new InMemoryMacAndRandomProviderAdapter(keyStore);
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
        KmsProperties.OpenBaoProperties openBao = properties.getOpenbao();
        VaultEndpoint endpoint = VaultEndpoint.from(URI.create(openBao.getUri()));
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        if (openBao.getConnectionTimeout() != null) {
            requestFactory.setConnectTimeout(openBao.getConnectionTimeout());
        }
        if (openBao.getReadTimeout() != null) {
            requestFactory.setReadTimeout(openBao.getReadTimeout());
        }
        String token = openBao.getToken();
        if (token != null && !token.isBlank()) {
            return new VaultTemplate(endpoint, requestFactory, new SimpleSessionManager(new TokenAuthentication(token)));
        }
        return new VaultTemplate(endpoint, requestFactory);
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
     * 註冊 OpenBao 金鑰名稱與演算法映射器。
     *
     * @return {@link OpenBaoKeyNameMapper}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public OpenBaoKeyNameMapper openBaoKeyNameMapper() {
        return new OpenBaoKeyNameMapper();
    }

    /**
     * 註冊 OpenBao Transit 金鑰生命週期客戶端。
     *
     * @param vaultOperations Spring Vault 核心操作物件
     * @param properties      KMS 組態屬性
     * @param keyNameMapper   金鑰路徑與演算法映射器
     * @return {@link OpenBaoTransitKeyClient}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public OpenBaoTransitKeyClient openBaoTransitKeyClient(
            VaultOperations vaultOperations,
            KmsProperties properties,
            OpenBaoKeyNameMapper keyNameMapper
    ) {
        return new SpringVaultOpenBaoTransitKeyClient(
                vaultOperations,
                properties.getOpenbao().getTransitMount(),
                keyNameMapper,
                new OpenBaoTransitExceptionTranslator(),
                properties.getOpenbao().isAutoEnableTransit()
        );
    }

    /**
     * 註冊 OpenBao 金鑰生命週期驅動 Adapter（預設主力實作）。
     *
     * @param transitKeyClient OpenBao Transit 金鑰客戶端
     * @return {@link KeyLifecycleProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(KeyLifecycleProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public KeyLifecycleProviderPort openBaoKeyLifecycleProviderAdapter(OpenBaoTransitKeyClient transitKeyClient) {
        return new OpenBaoKeyLifecycleProviderAdapter(transitKeyClient);
    }

    /**
     * 註冊 OpenBao Transit 對稱加解密客戶端。
     *
     * @param vaultOperations Spring Vault 核心操作物件
     * @param properties      KMS 組態屬性
     * @param keyNameMapper   金鑰路徑與演算法映射器
     * @return {@link OpenBaoTransitCryptoClient}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public OpenBaoTransitCryptoClient openBaoTransitCryptoClient(
            VaultOperations vaultOperations,
            KmsProperties properties,
            OpenBaoKeyNameMapper keyNameMapper
    ) {
        return new SpringVaultOpenBaoTransitCryptoClient(
                vaultOperations,
                properties.getOpenbao().getTransitMount(),
                keyNameMapper,
                new OpenBaoTransitExceptionTranslator()
        );
    }

    /**
     * 註冊 OpenBao 對稱加解密驅動 Adapter（預設主力實作，整合容錯重試與逾時保護）。
     *
     * @param transitCryptoClient OpenBao Transit 對稱加解密客戶端
     * @param resilientExecutor   容錯執行器 Port
     * @return {@link SymmetricCryptoProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(SymmetricCryptoProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public SymmetricCryptoProviderPort openBaoSymmetricCryptoProviderAdapter(
            OpenBaoTransitCryptoClient transitCryptoClient,
            ResilientCallExecutorPort resilientExecutor
    ) {
        return new OpenBaoSymmetricCryptoProviderAdapter(transitCryptoClient, resilientExecutor);
    }

    /**
     * 註冊 OpenBao Transit DataKey 客戶端。
     *
     * @param vaultOperations Spring Vault 核心操作物件
     * @param properties      KMS 組態屬性
     * @param keyNameMapper   金鑰路徑映射器
     * @return {@link OpenBaoTransitDataKeyClient}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public OpenBaoTransitDataKeyClient openBaoTransitDataKeyClient(
            VaultOperations vaultOperations,
            KmsProperties properties,
            OpenBaoKeyNameMapper keyNameMapper
    ) {
        return new SpringVaultOpenBaoTransitDataKeyClient(
                vaultOperations,
                properties.getOpenbao().getTransitMount(),
                keyNameMapper,
                new OpenBaoTransitExceptionTranslator()
        );
    }

    /**
     * 註冊 OpenBao 資料金鑰（DataKey）驅動 Adapter（預設主力實作，整合容錯重試與逾時保護）。
     *
     * @param dataKeyClient     OpenBao Transit DataKey 客戶端
     * @param resilientExecutor 容錯執行器 Port
     * @return {@link DataKeyGeneratorPort}
     */
    @Bean
    @ConditionalOnMissingBean(DataKeyGeneratorPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public DataKeyGeneratorPort openBaoDataKeyGeneratorAdapter(
            OpenBaoTransitDataKeyClient dataKeyClient,
            ResilientCallExecutorPort resilientExecutor
    ) {
        return new OpenBaoDataKeyGeneratorAdapter(dataKeyClient, resilientExecutor);
    }

    /**
     * 註冊 OpenBao Transit 非對稱簽章與解密客戶端。
     *
     * @param vaultOperations Spring Vault 核心操作物件
     * @param properties      KMS 組態屬性
     * @param keyNameMapper   金鑰路徑映射器
     * @return {@link OpenBaoTransitAsymmetricClient}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public OpenBaoTransitAsymmetricClient openBaoTransitAsymmetricClient(
            VaultOperations vaultOperations,
            KmsProperties properties,
            OpenBaoKeyNameMapper keyNameMapper
    ) {
        return new SpringVaultOpenBaoTransitAsymmetricClient(
                vaultOperations,
                properties.getOpenbao().getTransitMount(),
                keyNameMapper,
                new OpenBaoTransitExceptionTranslator()
        );
    }

    /**
     * 註冊 OpenBao 非對稱簽章與解密驅動 Adapter（預設主力實作）。
     *
     * @param asymmetricClient OpenBao Transit 非對稱客戶端
     * @return {@link AsymmetricCryptoProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(AsymmetricCryptoProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public AsymmetricCryptoProviderPort openBaoAsymmetricCryptoProviderAdapter(
            OpenBaoTransitAsymmetricClient asymmetricClient
    ) {
        return new OpenBaoAsymmetricCryptoProviderAdapter(asymmetricClient);
    }

    /**
     * 註冊 OpenBao Transit HMAC 與安全隨機數客戶端。
     *
     * @param vaultOperations Spring Vault 核心操作物件
     * @param properties      KMS 組態屬性
     * @param keyNameMapper   金鑰路徑映射器
     * @return {@link OpenBaoTransitMacClient}
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public OpenBaoTransitMacClient openBaoTransitMacClient(
            VaultOperations vaultOperations,
            KmsProperties properties,
            OpenBaoKeyNameMapper keyNameMapper
    ) {
        return new SpringVaultOpenBaoTransitMacClient(
                vaultOperations,
                properties.getOpenbao().getTransitMount(),
                keyNameMapper,
                new OpenBaoTransitExceptionTranslator()
        );
    }

    /**
     * 註冊 OpenBao HMAC 與安全隨機數驅動 Adapter（預設主力實作）。
     *
     * @param macClient OpenBao Transit MAC 與隨機數客戶端
     * @return {@link MacAndRandomProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(MacAndRandomProviderPort.class)
    @ConditionalOnProperty(prefix = "kms", name = "provider", havingValue = "openbao", matchIfMissing = true)
    public MacAndRandomProviderPort openBaoMacAndRandomProviderAdapter(OpenBaoTransitMacClient macClient) {
        return new OpenBaoMacAndRandomProviderAdapter(macClient);
    }

    /**
     * 註冊基於共享 Caffeine 快取之本地公鑰快取適配器。
     *
     * @param cache 共享 Caffeine 快取
     * @return {@link PublicKeyCacheProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(PublicKeyCacheProviderPort.class)
    public PublicKeyCacheProviderPort publicKeyCacheProviderPort(ZeroizingCaffeineCache cache) {
        return new CaffeinePublicKeyCacheProviderAdapter(cache);
    }

    /**
     * 註冊本地 JDK JCA 數位簽章驗證器適配器。
     *
     * @return {@link LocalSignatureVerifierPort}
     */
    @Bean
    @ConditionalOnMissingBean(LocalSignatureVerifierPort.class)
    public LocalSignatureVerifierPort localSignatureVerifierPort() {
        return new JcaLocalSignatureVerifierAdapter(new JcaLocalSignatureVerifier());
    }

    /**
     * 註冊 DEK 三維安全快取策略物件。
     *
     * @param properties KMS 組態屬性
     * @return {@link DekCachePolicy}
     */
    @Bean
    @ConditionalOnMissingBean
    public DekCachePolicy dekCachePolicy(KmsProperties properties) {
        KmsProperties.DekCacheProperties cfg = properties.getEnvelope().getDekCache();
        return new DekCachePolicy(cfg.isEnabled(), cfg.getTtl(), cfg.getMaxMessages(), cfg.getMaxBytes());
    }

    /**
     * 註冊基於共享 Caffeine 快取之 DEK 三維安全快取適配器。
     *
     * @param cache             共享自動清零 Caffeine 快取
     * @param dekCachePolicy    DEK 三維安全快取策略
     * @param clockProviderPort 時間來源 Port
     * @return {@link DekCacheProviderPort}
     */
    @Bean
    @ConditionalOnMissingBean(DekCacheProviderPort.class)
    public DekCacheProviderPort dekCacheProviderPort(
            ZeroizingCaffeineCache cache,
            DekCachePolicy dekCachePolicy,
            ClockProviderPort clockProviderPort
    ) {
        return new CaffeineDekCacheProviderAdapter(cache, dekCachePolicy, clockProviderPort);
    }

    /**
     * 註冊本地 JCA AES-GCM 與 Google Tink 串流 AEAD 加密器適配器。
     *
     * @return {@link LocalAeadEncryptorPort}
     */
    @Bean
    @ConditionalOnMissingBean(LocalAeadEncryptorPort.class)
    public LocalAeadEncryptorPort localAeadEncryptorPort() {
        return new JcaTinkLocalAeadEncryptorAdapter(new JcaAndTinkLocalAeadEngine());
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
     * 註冊金鑰生命週期結果 DTO 組裝器。
     *
     * @return {@link KeyLifecycleResultAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public KeyLifecycleResultAssembler keyLifecycleResultAssembler() {
        return new KeyLifecycleResultAssembler();
    }

    /**
     * 註冊對稱加解密結果 DTO 組裝器。
     *
     * @return {@link SymmetricCryptoResultAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public SymmetricCryptoResultAssembler symmetricCryptoResultAssembler() {
        return new SymmetricCryptoResultAssembler();
    }

    /**
     * 註冊信封加密結果 DTO 組裝器。
     *
     * @return {@link EnvelopeCryptoResultAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public EnvelopeCryptoResultAssembler envelopeCryptoResultAssembler() {
        return new EnvelopeCryptoResultAssembler();
    }

    /**
     * 註冊非對稱加密與簽章結果 DTO 組裝器。
     *
     * @return {@link AsymmetricCryptoResultAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public AsymmetricCryptoResultAssembler asymmetricCryptoResultAssembler() {
        return new AsymmetricCryptoResultAssembler();
    }

    /**
     * 註冊訊息驗證碼與安全隨機數結果 DTO 組裝器。
     *
     * @return {@link MacAndRandomResultAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public MacAndRandomResultAssembler macAndRandomResultAssembler() {
        return new MacAndRandomResultAssembler();
    }

    /**
     * 註冊保險箱命令應用服務（實作 Initialize / Unseal / Seal / Rekey UseCases）。
     *
     * @param barrierProviderPort     底層保險箱驅動 Port
     * @param cacheCleanerPort        本地快取清理 Port
     * @param recordAuditEventUseCase 稽核事件記錄 UseCase
     * @param clockProviderPort       時間來源 Port
     * @param assembler               結果組裝器
     * @return {@link BarrierCommandService}
     */
    @Bean
    @ConditionalOnMissingBean
    public BarrierCommandService barrierCommandService(
            BarrierProviderPort barrierProviderPort,
            CacheCleanerPort cacheCleanerPort,
            RecordAuditEventUseCase recordAuditEventUseCase,
            ClockProviderPort clockProviderPort,
            BarrierResultAssembler assembler
    ) {
        return new BarrierCommandService(
                barrierProviderPort,
                cacheCleanerPort,
                recordAuditEventUseCase,
                clockProviderPort,
                assembler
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
     * 註冊金鑰生命週期命令應用服務（實作 Create / Rotate / UpdateConfig / Trim / Purge / Import UseCases）。
     *
     * @param keyLifecycleProviderPort 底層金鑰生命週期驅動 Port
     * @param keyCatalogRepositoryPort 選配金鑰目錄儲存庫 Port
     * @param cacheCleanerPort         本地安全快取清理 Port
     * @param recordAuditEventUseCase  稽核事件記錄 UseCase
     * @param clockProviderPort        時間來源 Port
     * @param assembler                金鑰生命週期結果組裝器
     * @return {@link KeyLifecycleCommandService}
     */
    @Bean
    @ConditionalOnMissingBean
    public KeyLifecycleCommandService keyLifecycleCommandService(
            KeyLifecycleProviderPort keyLifecycleProviderPort,
            KeyCatalogRepositoryPort keyCatalogRepositoryPort,
            CacheCleanerPort cacheCleanerPort,
            RecordAuditEventUseCase recordAuditEventUseCase,
            ClockProviderPort clockProviderPort,
            KeyLifecycleResultAssembler assembler
    ) {
        return new KeyLifecycleCommandService(
                keyLifecycleProviderPort,
                keyCatalogRepositoryPort,
                cacheCleanerPort,
                recordAuditEventUseCase,
                clockProviderPort,
                assembler
        );
    }

    /**
     * 註冊金鑰生命週期查詢應用服務（實作 {@code GetKeyMaterialUseCase} 與 {@code ListKeyMaterialsUseCase}）。
     *
     * @param keyLifecycleProviderPort 底層金鑰生命週期驅動 Port
     * @param assembler                金鑰生命週期結果組裝器
     * @return {@link KeyLifecycleQueryService}
     */
    @Bean
    @ConditionalOnMissingBean
    public KeyLifecycleQueryService keyLifecycleQueryService(
            KeyLifecycleProviderPort keyLifecycleProviderPort,
            KeyLifecycleResultAssembler assembler
    ) {
        return new KeyLifecycleQueryService(keyLifecycleProviderPort, assembler);
    }

    /**
     * 註冊預設主要後端引擎之路由記述體（自動納入 {@link CryptoBackendRouterPort}）。
     *
     * @param symmetricProviderPort 主對稱加解密驅動 Port
     * @param dataKeyGeneratorPort  主信封 DataKey 驅動 Port
     * @param barrierProviderPort   主保險箱健康探測 Port
     * @return {@link CryptoBackendRegistration}
     */
    @Bean
    public CryptoBackendRegistration primaryCryptoBackendRegistration(
            SymmetricCryptoProviderPort symmetricProviderPort,
            DataKeyGeneratorPort dataKeyGeneratorPort,
            BarrierProviderPort barrierProviderPort
    ) {
        String id = symmetricProviderPort.providerId();
        String displayName = "openbao".equals(id)
                ? "OpenBao Transit Secrets Engine"
                : "In-Memory Software KMS Engine";
        return new CryptoBackendRegistration(
                id,
                displayName,
                ProtectionLevel.SOFTWARE,
                List.of(KeyAlgorithm.values()),
                symmetricProviderPort,
                dataKeyGeneratorPort,
                () -> barrierProviderPort.getStatus().status() == BarrierStatus.UNSEALED
        );
    }

    /**
     * 註冊多後端加密引擎雙讀單寫路由器 Outbound Adapter（自動匯集所有 {@link CryptoBackendRegistration} Bean）。
     *
     * @param registrations 所有已註冊之後端記述體（含宿主自訂之 HSM／Cloud KMS／Remote 引擎）
     * @param properties    KMS 組態屬性
     * @return {@link CryptoBackendRouterPort}
     */
    @Bean
    @ConditionalOnMissingBean(CryptoBackendRouterPort.class)
    public CryptoBackendRouterPort cryptoBackendRouterPort(
            List<CryptoBackendRegistration> registrations,
            KmsProperties properties
    ) {
        List<CryptoBackendRegistration> effective = new ArrayList<>(registrations);
        boolean hasInMemory = effective.stream().anyMatch(r -> "in-memory".equals(r.providerId()));
        if (properties.getRouting().isRegisterInMemorySecondary() && !hasInMemory) {
            InMemoryBarrierStore secondaryBarrier = new InMemoryBarrierStore();
            var init = secondaryBarrier.initialize(1, 1);
            secondaryBarrier.unseal(init.unsealShares().get(0));
            InMemoryKeyStore secondaryKeyStore = new InMemoryKeyStore(secondaryBarrier);
            effective.add(new CryptoBackendRegistration(
                    "in-memory",
                    "In-Memory Secondary Software Engine (Migration/Drill)",
                    ProtectionLevel.SOFTWARE,
                    List.of(KeyAlgorithm.values()),
                    new InMemorySymmetricCryptoProviderAdapter(secondaryKeyStore),
                    new InMemoryDataKeyGeneratorAdapter(secondaryKeyStore),
                    () -> true
            ));
        }
        String configuredPrimary = properties.getRouting().getPrimaryProvider();
        String initialPrimary = (configuredPrimary != null && !configuredPrimary.isBlank())
                ? configuredPrimary.trim()
                : effective.get(0).providerId();
        return new MultiBackendCryptoRouterAdapter(effective, initialPrimary);
    }

    /**
     * 註冊多後端路由結果組裝器。
     *
     * @return {@link RoutingResultAssembler}
     */
    @Bean
    @ConditionalOnMissingBean
    public RoutingResultAssembler routingResultAssembler() {
        return new RoutingResultAssembler();
    }

    /**
     * 註冊多後端查詢應用服務（實作 {@code ListCryptoBackendsUseCase}）。
     *
     * @param routerPort 多後端路由器 Port
     * @param assembler  路由結果組裝器
     * @return {@link RoutingQueryService}
     */
    @Bean
    @ConditionalOnMissingBean
    public RoutingQueryService routingQueryService(
            CryptoBackendRouterPort routerPort,
            RoutingResultAssembler assembler
    ) {
        return new RoutingQueryService(routerPort, assembler);
    }

    /**
     * 註冊多後端路由切換與跨後端密文遷移應用服務（實作 {@code SwitchPrimaryBackendUseCase} 與
     * {@code MigrateCiphertextBackendUseCase}）。
     *
     * @param routerPort              多後端路由器 Port
     * @param localAeadEncryptorPort  本地 AEAD 加密器 Port
     * @param cacheCleanerPort        本地安全快取清理 Port
     * @param recordAuditEventUseCase 稽核事件記錄 UseCase
     * @param clockProviderPort       時間來源 Port
     * @param assembler               路由結果組裝器
     * @return {@link RoutingCommandService}
     */
    @Bean
    @ConditionalOnMissingBean
    public RoutingCommandService routingCommandService(
            CryptoBackendRouterPort routerPort,
            LocalAeadEncryptorPort localAeadEncryptorPort,
            CacheCleanerPort cacheCleanerPort,
            RecordAuditEventUseCase recordAuditEventUseCase,
            ClockProviderPort clockProviderPort,
            RoutingResultAssembler assembler
    ) {
        return new RoutingCommandService(
                routerPort,
                localAeadEncryptorPort,
                cacheCleanerPort,
                recordAuditEventUseCase,
                clockProviderPort,
                assembler
        );
    }

    /**
     * 註冊對稱加解密與重加密命令應用服務（支援多後端雙讀單寫路由）。
     *
     * @param routerPort              多後端加密路由器 Port
     * @param recordAuditEventUseCase 稽核事件記錄 UseCase
     * @param clockProviderPort       時間來源 Port
     * @param assembler               對稱加解密結果組裝器
     * @return {@link SymmetricCryptoCommandService}
     */
    @Bean
    @ConditionalOnMissingBean
    public SymmetricCryptoCommandService symmetricCryptoCommandService(
            CryptoBackendRouterPort routerPort,
            RecordAuditEventUseCase recordAuditEventUseCase,
            ClockProviderPort clockProviderPort,
            SymmetricCryptoResultAssembler assembler
    ) {
        return new SymmetricCryptoCommandService(
                routerPort,
                recordAuditEventUseCase,
                clockProviderPort,
                assembler
        );
    }

    /**
     * 註冊信封加密與大檔案串流加密應用服務（支援多後端雙讀單寫路由）。
     *
     * @param routerPort              多後端加密路由器 Port
     * @param dekCacheProviderPort    DEK 三維安全快取 Port
     * @param localAeadEncryptorPort  本地 AES-GCM 與串流 AEAD 加密器 Port
     * @param recordAuditEventUseCase 稽核事件記錄 UseCase
     * @param clockProviderPort       時間來源 Port
     * @param assembler               信封加密結果組裝器
     * @param dekCachePolicy          DEK 三維安全快取策略
     * @return {@link EnvelopeCryptoCommandService}
     */
    @Bean
    @ConditionalOnMissingBean
    public EnvelopeCryptoCommandService envelopeCryptoCommandService(
            CryptoBackendRouterPort routerPort,
            DekCacheProviderPort dekCacheProviderPort,
            LocalAeadEncryptorPort localAeadEncryptorPort,
            RecordAuditEventUseCase recordAuditEventUseCase,
            ClockProviderPort clockProviderPort,
            EnvelopeCryptoResultAssembler assembler,
            DekCachePolicy dekCachePolicy
    ) {
        return new EnvelopeCryptoCommandService(
                routerPort,
                dekCacheProviderPort,
                localAeadEncryptorPort,
                recordAuditEventUseCase,
                clockProviderPort,
                assembler,
                dekCachePolicy
        );
    }

    /**
     * 註冊非對稱加密與簽章命令應用服務（實作 Sign / Verify / AsymmetricDecrypt UseCases）。
     *
     * @param providerPort               底層非對稱驅動 Port
     * @param publicKeyCachePort         本地公鑰快取 Port
     * @param localSignatureVerifierPort 本地簽章驗證器 Port
     * @param recordAuditEventUseCase    稽核事件記錄 UseCase
     * @param clockProviderPort          時間來源 Port
     * @param assembler                  結果組裝器
     * @return {@link AsymmetricCryptoCommandService}
     */
    @Bean
    @ConditionalOnMissingBean
    public AsymmetricCryptoCommandService asymmetricCryptoCommandService(
            AsymmetricCryptoProviderPort providerPort,
            PublicKeyCacheProviderPort publicKeyCachePort,
            LocalSignatureVerifierPort localSignatureVerifierPort,
            RecordAuditEventUseCase recordAuditEventUseCase,
            ClockProviderPort clockProviderPort,
            AsymmetricCryptoResultAssembler assembler
    ) {
        return new AsymmetricCryptoCommandService(
                providerPort,
                publicKeyCachePort,
                localSignatureVerifierPort,
                recordAuditEventUseCase,
                clockProviderPort,
                assembler
        );
    }

    /**
     * 註冊非對稱公鑰查詢應用服務（實作 {@code GetPublicKeyUseCase}）。
     *
     * @param providerPort       底層非對稱驅動 Port
     * @param publicKeyCachePort 本地公鑰快取 Port
     * @param assembler          結果組裝器
     * @return {@link AsymmetricCryptoQueryService}
     */
    @Bean
    @ConditionalOnMissingBean
    public AsymmetricCryptoQueryService asymmetricCryptoQueryService(
            AsymmetricCryptoProviderPort providerPort,
            PublicKeyCacheProviderPort publicKeyCachePort,
            AsymmetricCryptoResultAssembler assembler
    ) {
        return new AsymmetricCryptoQueryService(providerPort, publicKeyCachePort, assembler);
    }

    /**
     * 註冊訊息驗證碼（HMAC）與安全隨機數命令應用服務（實作 MacSign / MacVerify / GenerateRandomBytes UseCases）。
     *
     * @param providerPort            底層 MAC 與隨機數驅動 Port
     * @param recordAuditEventUseCase 稽核事件記錄 UseCase
     * @param clockProviderPort       時間來源 Port
     * @param assembler               結果組裝器
     * @return {@link MacAndRandomCommandService}
     */
    @Bean
    @ConditionalOnMissingBean
    public MacAndRandomCommandService macAndRandomCommandService(
            MacAndRandomProviderPort providerPort,
            RecordAuditEventUseCase recordAuditEventUseCase,
            ClockProviderPort clockProviderPort,
            MacAndRandomResultAssembler assembler
    ) {
        return new MacAndRandomCommandService(
                providerPort,
                recordAuditEventUseCase,
                clockProviderPort,
                assembler
        );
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
