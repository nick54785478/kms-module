package com.kms.module.application.shared.event.audit;

import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import java.util.Objects;

/**
 * 稽核事件上鏈完成領域／應用事件（純 Java 事件載體，遵循 {@code N + Ved + Event} 命名規範）。
 *
 * <p>當 {@code AuditCommandService} 同步將稽核事件寫入 {@code AuditTrailRepositoryPort}
 * 並計算出不可竄改之 SHA-256 雜湊鏈條目後，透過 {@code AuditEventPublisherPort}
 * 發布此事件，供下游監聽者（如 SLF4J 日誌、Kafka、SIEM 或即時資安告警）以事件驅動（EDA）方式訂閱處理。
 *
 * @param chainEntry 已完成序號編排與 SHA-256 雜湊計算之稽核鏈條目（不含任何明文或密鑰）
 */
public record AuditEventRecordedEvent(AuditChainEntryRecord chainEntry) {

    /**
     * 建構期驗證上鏈條目不可為 {@code null}。
     */
    public AuditEventRecordedEvent {
        Objects.requireNonNull(chainEntry, "chainEntry must not be null");
    }
}
