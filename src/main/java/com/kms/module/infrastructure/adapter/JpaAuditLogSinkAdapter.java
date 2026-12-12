package com.kms.module.infrastructure.adapter;

import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.infrastructure.persistence.audit.entity.AuditLogEntity;
import com.kms.module.infrastructure.persistence.audit.repository.AuditLogJpaRepository;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * 選配 JPA 稽核雜湊鏈寫入適配器（Outbound Adapter，當 {@code kms.persistence.jpa.enabled=true} 時啟用）。
 *
 * <p>將每一筆已完成雜湊串接之 {@link AuditChainEntryRecord} 同步寫入關聯式資料庫 {@code kms_audit_log} 資料表。
 */
public class JpaAuditLogSinkAdapter implements Consumer<AuditChainEntryRecord> {

    private final AuditLogJpaRepository repository;

    /**
     * 建立 JPA 稽核寫入適配器。
     *
     * @param repository Spring Data JPA 稽核儲存庫
     */
    public JpaAuditLogSinkAdapter(AuditLogJpaRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
    }

    /**
     * 將雜湊鏈稽核條目轉換為 {@link AuditLogEntity} 並持久化至資料庫。
     *
     * @param entry 已串接雜湊鏈之稽核紀錄
     */
    @Override
    public void accept(AuditChainEntryRecord entry) {
        Objects.requireNonNull(entry, "entry must not be null");
        AuditEventRecord ev = entry.event();
        AuditLogEntity entity = new AuditLogEntity(
                ev.eventId(),
                entry.sequenceNumber(),
                ev.category().name(),
                ev.operation(),
                ev.keyRef(),
                ev.keyVersion(),
                ev.providerId(),
                ev.cacheHit(),
                ev.outcome().name(),
                ev.errorCode() != null ? ev.errorCode().name() : null,
                ev.durationMs(),
                ev.timestampMs(),
                entry.prevHash(),
                entry.entryHash()
        );
        repository.save(entity);
    }
}
