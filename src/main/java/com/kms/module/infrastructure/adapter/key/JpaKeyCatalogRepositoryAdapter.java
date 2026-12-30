package com.kms.module.infrastructure.adapter.key;

import com.kms.module.application.port.out.key.KeyCatalogRepositoryPort;
import com.kms.module.application.shared.dto.provider.KeyCatalogRecord;
import com.kms.module.application.shared.security.KeyAlgorithm;
import com.kms.module.application.shared.security.KeyPurpose;
import com.kms.module.application.shared.security.ProtectionLevel;
import com.kms.module.infrastructure.persistence.key.entity.KeyCatalogEntity;
import com.kms.module.infrastructure.persistence.key.repository.KeyCatalogJpaRepository;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * 基於 Spring Data JPA 之金鑰目錄儲存庫適配器（Outbound Adapter）。
 *
 * <p>實作 {@link KeyCatalogRepositoryPort}，協調呼叫 {@link KeyCatalogJpaRepository}，
 * 負責純資料載體 {@link KeyCatalogRecord} 與 {@link KeyCatalogEntity} 之雙向映射。
 */
public class JpaKeyCatalogRepositoryAdapter implements KeyCatalogRepositoryPort {

    private final KeyCatalogJpaRepository jpaRepository;

    /**
     * 建立 JPA 金鑰目錄適配器。
     *
     * @param jpaRepository Spring Data JPA 儲存庫
     */
    public JpaKeyCatalogRepositoryAdapter(KeyCatalogJpaRepository jpaRepository) {
        this.jpaRepository = Objects.requireNonNull(jpaRepository, "jpaRepository must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void upsert(KeyCatalogRecord record) {
        Objects.requireNonNull(record, "record must not be null");
        Optional<KeyCatalogEntity> existingOpt = jpaRepository.findById(record.keyRef());
        if (existingOpt.isPresent()) {
            KeyCatalogEntity entity = existingOpt.get();
            entity.syncMutableMetadata(
                    record.latestVersion(),
                    record.minDecryptionVersion(),
                    record.minEncryptionVersion(),
                    record.minAvailableVersion(),
                    record.deletionAllowed(),
                    record.updatedAtMs()
            );
            jpaRepository.save(entity);
            return;
        }
        KeyCatalogEntity created = new KeyCatalogEntity(
                record.keyRef(),
                record.purpose().name(),
                record.algorithm().name(),
                record.protectionLevel().name(),
                record.providerId(),
                record.latestVersion(),
                record.minDecryptionVersion(),
                record.minEncryptionVersion(),
                record.minAvailableVersion(),
                record.deletionAllowed(),
                record.imported(),
                record.createdAtMs(),
                record.updatedAtMs()
        );
        jpaRepository.save(created);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Optional<KeyCatalogRecord> findByKeyRef(String keyRef) {
        Objects.requireNonNull(keyRef, "keyRef must not be null");
        return jpaRepository.findById(keyRef).map(this::toRecord);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public List<KeyCatalogRecord> findByPrefix(String prefixFilter) {
        List<KeyCatalogEntity> entities = (prefixFilter == null || prefixFilter.isBlank())
                ? jpaRepository.findAllByOrderByKeyRefAsc()
                : jpaRepository.findByKeyRefStartingWithOrderByKeyRefAsc(prefixFilter);
        return entities.stream().map(this::toRecord).toList();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public List<KeyCatalogRecord> findByPurpose(KeyPurpose purpose) {
        Objects.requireNonNull(purpose, "purpose must not be null");
        return jpaRepository.findByPurposeOrderByKeyRefAsc(purpose.name())
                .stream()
                .map(this::toRecord)
                .toList();
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void deleteByKeyRef(String keyRef) {
        Objects.requireNonNull(keyRef, "keyRef must not be null");
        if (jpaRepository.existsById(keyRef)) {
            jpaRepository.deleteById(keyRef);
        }
    }

    private KeyCatalogRecord toRecord(KeyCatalogEntity entity) {
        return new KeyCatalogRecord(
                entity.getKeyRef(),
                KeyPurpose.valueOf(entity.getPurpose()),
                KeyAlgorithm.valueOf(entity.getAlgorithm()),
                ProtectionLevel.valueOf(entity.getProtectionLevel()),
                entity.getProviderId(),
                entity.getLatestVersion(),
                entity.getMinDecryptionVersion(),
                entity.getMinEncryptionVersion(),
                entity.getMinAvailableVersion(),
                entity.isDeletionAllowed(),
                entity.isImported(),
                entity.getCreatedAtMs(),
                entity.getUpdatedAtMs()
        );
    }
}
