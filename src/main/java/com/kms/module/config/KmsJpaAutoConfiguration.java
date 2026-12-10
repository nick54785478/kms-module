package com.kms.module.config;

import com.kms.module.application.port.out.key.KeyCatalogRepositoryPort;
import com.kms.module.infrastructure.adapter.JpaKeyCatalogRepositoryAdapter;
import com.kms.module.infrastructure.persistence.key.repository.KeyCatalogJpaRepository;
import jakarta.persistence.EntityManagerFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.context.annotation.Bean;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * KMS 模組選配 JPA 持久化自動配置類別（Configuration Layer）。
 *
 * <p>僅於宿主專案明確開啟 {@code kms.persistence.jpa.enabled=true} 且 Classpath 具備 JPA 環境時啟用，
 * 負責掃描 {@code com.kms.module.infrastructure.persistence} 內之非敏感中繼資料實體與儲存庫，
 * 並以 {@link JpaKeyCatalogRepositoryAdapter} 取代預設之無資料庫 No-Op 適配器。
 */
@AutoConfiguration(before = KmsAutoConfiguration.class)
@ConditionalOnClass({EntityManagerFactory.class, JpaRepository.class})
@ConditionalOnProperty(prefix = "kms.persistence.jpa", name = "enabled", havingValue = "true")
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
}
