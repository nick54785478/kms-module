package com.kms.module.infrastructure.adapter.key;

import com.kms.module.application.port.out.key.KeyCatalogRepositoryPort;
import com.kms.module.application.shared.dto.provider.KeyCatalogRecord;
import com.kms.module.application.shared.security.KeyPurpose;
import java.util.List;
import java.util.Optional;

/**
 * 零資料庫依賴之預設無操作（No-Op）金鑰目錄適配器（Outbound Adapter）。
 *
 * <p>當宿主系統未啟用 {@code kms.persistence.jpa.enabled=true} 時自動裝配本適配器，
 * 確保輕量 SDK 使用者完全無須設定資料庫或建立資料表。
 */
public class NoopKeyCatalogRepositoryAdapter implements KeyCatalogRepositoryPort {

    /**
     * {@inheritDoc}
     */
    @Override
    public void upsert(KeyCatalogRecord record) {
        // Intentionally no-op when JPA catalog persistence is disabled.
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<KeyCatalogRecord> findByKeyRef(String keyRef) {
        return Optional.empty();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public List<KeyCatalogRecord> findByPrefix(String prefixFilter) {
        return List.of();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public List<KeyCatalogRecord> findByPurpose(KeyPurpose purpose) {
        return List.of();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void deleteByKeyRef(String keyRef) {
        // Intentionally no-op when JPA catalog persistence is disabled.
    }
}
