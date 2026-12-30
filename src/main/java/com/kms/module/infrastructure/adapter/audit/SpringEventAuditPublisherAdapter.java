package com.kms.module.infrastructure.adapter.audit;

import com.kms.module.application.port.out.audit.AuditEventPublisherPort;
import com.kms.module.application.shared.event.audit.AuditEventRecordedEvent;
import java.util.Objects;
import org.springframework.context.ApplicationEventPublisher;

/**
 * 基於 Spring Event Bus 之安全稽核事件發布適配器（Outbound Adapter）。
 *
 * <p>實作 {@link AuditEventPublisherPort}，將應用層上鏈完成後之純 Java {@link AuditEventRecordedEvent}
 * 橋接至 Spring {@link ApplicationEventPublisher} 發布，使內建 SLF4J 監聽器以及外部宿主系統之
 * {@code @EventListener}（如 Kafka、SIEM、Micrometer 或異常告警）皆可零侵入訂閱。
 */
public class SpringEventAuditPublisherAdapter implements AuditEventPublisherPort {

    private final ApplicationEventPublisher applicationEventPublisher;

    /**
     * 建立 Spring Event 安全稽核事件發布適配器。
     *
     * @param applicationEventPublisher Spring 應用事件發布器
     */
    public SpringEventAuditPublisherAdapter(ApplicationEventPublisher applicationEventPublisher) {
        this.applicationEventPublisher = Objects.requireNonNull(
                applicationEventPublisher,
                "applicationEventPublisher must not be null"
        );
    }

    /**
     * 將已上鏈之稽核事件發布至 Spring Event Bus。
     *
     * @param event 已完成 SHA-256 上鏈之稽核事件載體
     */
    @Override
    public void publish(AuditEventRecordedEvent event) {
        Objects.requireNonNull(event, "event must not be null");
        applicationEventPublisher.publishEvent(event);
    }
}
