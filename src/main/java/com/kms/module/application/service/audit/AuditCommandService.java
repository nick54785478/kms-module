package com.kms.module.application.service.audit;

import com.kms.module.application.port.in.audit.RecordAuditEventUseCase;
import com.kms.module.application.port.out.audit.AuditEventPublisherPort;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.port.out.clock.ClockProviderPort;
import com.kms.module.application.shared.command.audit.RecordAuditEventCommand;
import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.shared.event.audit.AuditEventRecordedEvent;
import com.kms.module.application.shared.exception.AuditRecordingFailedException;
import java.util.Objects;
import java.util.UUID;

/**
 * 安全稽核寫入與事件驅動發布應用服務（CQRS Command Service）。
 *
 * <p>實作 {@link RecordAuditEventUseCase}，統一收斂模組 01～07 之稽核紀錄編排：
 * <ol>
 *   <li><b>統一建構事件</b>：產生事件 UUID、透過 {@link ClockProviderPort} 計算耗時並封裝 {@link AuditEventRecord}。</li>
 *   <li><b>同步上鏈持久化</b>：同步呼叫 {@link AuditTrailRepositoryPort#append(AuditEventRecord)} 寫入
 *       SHA-256 防竄改雜湊鏈（MySQL JPA 或記憶體／JSONL），以嚴格守住序號連續性與 {@code Fail-Closed} 安全保護。</li>
 *   <li><b>EDA 事件發布</b>：上鏈成功後透過 {@link AuditEventPublisherPort} 發布 {@link AuditEventRecordedEvent}，
 *       供 SLF4J 日誌監聽器、外部 SIEM、Kafka 或即時告警等訂閱者解耦擴充。</li>
 * </ol>
 */
public class AuditCommandService implements RecordAuditEventUseCase {

    private final AuditTrailRepositoryPort auditTrailRepositoryPort;
    private final AuditEventPublisherPort auditEventPublisherPort;
    private final ClockProviderPort clockProviderPort;
    private final boolean auditFailClosed;

    /**
     * 建立安全稽核命令應用服務。
     *
     * @param auditTrailRepositoryPort 防竄改雜湊鏈稽核儲存庫 Port
     * @param auditEventPublisherPort  稽核事件發布器 Port（EDA 出口）
     * @param clockProviderPort        系統時間來源 Port
     * @param auditFailClosed          是否啟用 Fail-Closed 保護（為 {@code true} 時稽核失敗必拋出例外中止業務操作）
     */
    public AuditCommandService(
            AuditTrailRepositoryPort auditTrailRepositoryPort,
            AuditEventPublisherPort auditEventPublisherPort,
            ClockProviderPort clockProviderPort,
            boolean auditFailClosed
    ) {
        this.auditTrailRepositoryPort = Objects.requireNonNull(
                auditTrailRepositoryPort,
                "auditTrailRepositoryPort must not be null"
        );
        this.auditEventPublisherPort = Objects.requireNonNull(
                auditEventPublisherPort,
                "auditEventPublisherPort must not be null"
        );
        this.clockProviderPort = Objects.requireNonNull(clockProviderPort, "clockProviderPort must not be null");
        this.auditFailClosed = auditFailClosed;
    }

    /**
     * 將脫敏操作中繼資料同步寫入防竄改 SHA-256 雜湊鏈，並於上鏈成功後發布 {@link AuditEventRecordedEvent}。
     *
     * @param command 稽核記錄命令
     * @throws AuditRecordingFailedException 當 {@code auditFailClosed = true} 且上鏈或事件發布發生異常時拋出
     */
    @Override
    public void record(RecordAuditEventCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        long nowMs = clockProviderPort.nowEpochMillis();
        long durationMs = Math.max(0L, nowMs - command.startMs());
        AuditEventRecord event = new AuditEventRecord(
                UUID.randomUUID().toString(),
                command.category(),
                command.operation(),
                command.keyRef(),
                command.keyVersion(),
                command.providerId(),
                command.cacheHit(),
                command.outcome(),
                command.errorCode(),
                durationMs,
                nowMs
        );

        // Step 1：同步寫入 SHA-256 雜湊鏈（絕不非同步化，以確保 Fail-Closed 與嚴格序號連續性）
        AuditChainEntryRecord chainedEntry;
        try {
            chainedEntry = auditTrailRepositoryPort.append(event);
        } catch (RuntimeException auditEx) {
            if (auditFailClosed) {
                throw new AuditRecordingFailedException(
                        "Failed to record mandatory audit event for operation: " + command.operation(),
                        auditEx
                );
            }
            return;
        }

        // Step 2：上鏈成功後透過 Outbound Port 發布領域／應用事件供下游監聽者訂閱（EDA）
        try {
            auditEventPublisherPort.publish(new AuditEventRecordedEvent(chainedEntry));
        } catch (RuntimeException publishEx) {
            if (auditFailClosed) {
                throw new AuditRecordingFailedException(
                        "Failed to publish mandatory audit event for operation: " + command.operation(),
                        publishEx
                );
            }
        }
    }
}
