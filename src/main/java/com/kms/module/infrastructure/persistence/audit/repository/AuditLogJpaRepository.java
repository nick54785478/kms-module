package com.kms.module.infrastructure.persistence.audit.repository;

import com.kms.module.infrastructure.persistence.audit.entity.AuditLogEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * 選配 JPA 稽核雜湊鏈資料表（{@code kms_audit_log}）之 Spring Data 儲存庫介面。
 */
public interface AuditLogJpaRepository extends JpaRepository<AuditLogEntity, String> {

    /**
     * 依雜湊鏈序號遞增查詢全部稽核紀錄（供資料庫完整性重建驗證）。
     *
     * @return 依序號排序之稽核實體清單
     */
    List<AuditLogEntity> findAllByOrderBySequenceNumberAsc();
}
