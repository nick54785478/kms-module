package com.kms.module.infrastructure.audit;

import com.kms.module.application.shared.event.audit.AuditEventRecordedEvent;
import java.util.Objects;
import org.springframework.context.event.EventListener;

/**
 * 基於 Spring Event 之 SLF4J 結構化稽核日誌監聽器（EDA Subscriber）。
 *
 * <p>訂閱 {@link AuditEventRecordedEvent}，將已上鏈之脫敏稽核事件轉交 {@link Slf4jAuditSink}
 * 寫入獨立的 {@code KMS_AUDIT} 日誌通道，與雜湊鏈持久化及外部擴充監聽器完全解耦。
 */
public class Slf4jAuditEventListener {

    private final Slf4jAuditSink auditSink;

    /**
     * 建立 SLF4J 稽核事件監聽器。
     *
     * @param auditSink SLF4J 稽核日誌輸出器
     */
    public Slf4jAuditEventListener(Slf4jAuditSink auditSink) {
        this.auditSink = Objects.requireNonNull(auditSink, "auditSink must not be null");
    }

    /**
     * 監聽稽核上鏈完成事件並輸出脫敏之結構化日誌。
     *
     * @param recordedEvent 已完成 SHA-256 上鏈之稽核事件
     */
    @EventListener
    public void onAuditEventRecorded(AuditEventRecordedEvent recordedEvent) {
        Objects.requireNonNull(recordedEvent, "recordedEvent must not be null");
        auditSink.write(recordedEvent.chainEntry().event());
    }
}
