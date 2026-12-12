package com.kms.module.infrastructure.adapter;

import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.application.port.out.audit.AuditTrailRepositoryPort;
import com.kms.module.application.shared.dto.audit.AuditChainEntryRecord;
import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.infrastructure.audit.Slf4jAuditSink;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * 複合式安全稽核記錄適配器（Outbound Adapter，雙層稽核核心分發器）。
 *
 * <p>將來自模組 01～07 的每一筆脫敏 {@link AuditEventRecord}（含遠端 OpenBao 呼叫與本地快取命中）
 * 統一寫入：
 * <ol>
 *   <li>{@link AuditTrailRepositoryPort}（SHA-256 防竄改雜湊鏈＋選配 JSONL 落盤＋即時觀測指標）。</li>
 *   <li>{@link Slf4jAuditSink}（獨立 {@code KMS_AUDIT} 結構化日誌通道）。</li>
 *   <li>任何選配之額外 {@link Consumer} 持久化鉤子（例如啟用 JPA 時寫入 {@code kms_audit_log} 表）。</li>
 * </ol>
 */
public class CompositeAuditRecorderAdapter implements AuditRecorderPort {

    private final AuditTrailRepositoryPort auditTrailRepositoryPort;
    private final Slf4jAuditSink slf4jAuditSink;
    private final List<Consumer<AuditChainEntryRecord>> extraChainConsumers;

    /**
     * 建立複合式稽核記錄適配器。
     *
     * @param auditTrailRepositoryPort 雜湊鏈稽核儲存庫 Port
     * @param slf4jAuditSink           SLF4J 稽核日誌輸出器
     * @param extraChainConsumers      選配之額外雜湊鏈條目消費者清單（例如 JPA 持久化）
     */
    public CompositeAuditRecorderAdapter(
            AuditTrailRepositoryPort auditTrailRepositoryPort,
            Slf4jAuditSink slf4jAuditSink,
            List<Consumer<AuditChainEntryRecord>> extraChainConsumers
    ) {
        this.auditTrailRepositoryPort = Objects.requireNonNull(
                auditTrailRepositoryPort,
                "auditTrailRepositoryPort must not be null"
        );
        this.slf4jAuditSink = Objects.requireNonNull(slf4jAuditSink, "slf4jAuditSink must not be null");
        this.extraChainConsumers = (extraChainConsumers == null) ? List.of() : List.copyOf(extraChainConsumers);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void record(AuditEventRecord event) {
        Objects.requireNonNull(event, "event must not be null");
        AuditChainEntryRecord chainedEntry = auditTrailRepositoryPort.append(event);
        slf4jAuditSink.write(event);
        for (Consumer<AuditChainEntryRecord> consumer : extraChainConsumers) {
            consumer.accept(chainedEntry);
        }
    }
}
