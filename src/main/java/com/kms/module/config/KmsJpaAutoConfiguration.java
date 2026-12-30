package com.kms.module.config;

import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.port.out.key.KeyCatalogRepositoryPort;
import com.kms.module.infrastructure.adapter.audit.JpaAuditTrailRepositoryAdapter;
import com.kms.module.infrastructure.adapter.key.JpaKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.persistence.audit.repository.AuditLogJpaRepository;
import com.kms.module.infrastructure.persistence.key.repository.KeyCatalogJpaRepository;
import jakarta.persistence.EntityManagerFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.context.annotation.Bean;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * KMS 模組 JPA（MySQL / H2）持久化自動配置類別（Configuration Layer）。
 *
 * <p>於 {@code kms.persistence.jpa.enabled=true} 且 Classpath 具備 JPA 環境時啟用，
 * 負責掃描 {@code com.kms.module.infrastructure.persistence} 內之非敏感中繼資料與稽核實體：
 * <ul>
 *   <li>以 {@link JpaKeyCatalogRepositoryAdapter} 持久化金鑰目錄至 {@code kms_key_catalog}。</li>
 *   <li>以 {@link JpaAuditTrailRepositoryAdapter} 持久化防竄改 SHA-256 稽核雜湊鏈至 {@code kms_audit_log}。</li>
 * </ul>
 */
@AutoConfiguration(before = KmsAutoConfiguration.class)
@ConditionalOnClass({EntityManagerFactory.class, JpaRepository.class})
@ConditionalOnProperty(prefix = "kms.persistence.jpa", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(KmsProperties.class)
@EntityScan(basePackages = "com.kms.module.infrastructure.persistence")
@EnableJpaRepositories(basePackages = "com.kms.module.infrastructure.persistence")
public class KmsJpaAutoConfiguration {

    /**
     * 註冊基於 Spring Data JPA 之金鑰目錄儲存庫適配器（Outbound Adapter）。
     *
     * @param keyCatalogJpaRepository Spring Data JPA 金鑰目錄儲存庫
     * @return {@link KeyCatalogRepositoryPort}
     */
    @Bean
    @ConditionalOnMissingBean(KeyCatalogRepositoryPort.class)
    public KeyCatalogRepositoryPort jpaKeyCatalogRepositoryAdapter(
            KeyCatalogJpaRepository keyCatalogJpaRepository
    ) {
        return new JpaKeyCatalogRepositoryAdapter(keyCatalogJpaRepository);
    }

    /**
     * 註冊基於 Spring Data JPA（MySQL / H2）之防竄改雜湊鏈稽核儲存庫適配器（Outbound Adapter）。
     *
     * @param auditLogJpaRepository Spring Data JPA 稽核儲存庫
     * @param properties            KMS 組態屬性
     * @return {@link AuditTrailRepositoryPort}
     */
    @Bean
    @ConditionalOnMissingBean(AuditTrailRepositoryPort.class)
    public AuditTrailRepositoryPort jpaAuditTrailRepositoryAdapter(
            AuditLogJpaRepository auditLogJpaRepository,
            KmsProperties properties
    ) {
        return new JpaAuditTrailRepositoryAdapter(
                auditLogJpaRepository,
                properties.getPersistence().getJpa().getAuditPersistMode()
        );
    }
}
