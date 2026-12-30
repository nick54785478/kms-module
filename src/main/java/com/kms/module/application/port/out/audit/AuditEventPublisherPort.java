package com.kms.module.application.port.out.audit;

import com.kms.module.application.shared.event.audit.AuditEventRecordedEvent;

/**
 * 安全稽核事件發布器之 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>作為應用層與事件匯流排（如 Spring Event、Kafka 或內部訊息代理）間的純 Java 防腐邊界：
 * 應用層僅負責透過此 Port 發布已完成 SHA-256 上鏈之 {@link AuditEventRecordedEvent}，
 * 不直接依賴任何框架型事件發布器。
 */
@FunctionalInterface
public interface AuditEventPublisherPort {

    /**
     * 發布已完成上鏈之安全稽核事件供所有訂閱者處理（例如 SLF4J 稽核日誌、SIEM、告警或指標統計）。
     *
     * @param event 已上鏈之稽核事件載體
     */
    void publish(AuditEventRecordedEvent event);
}
