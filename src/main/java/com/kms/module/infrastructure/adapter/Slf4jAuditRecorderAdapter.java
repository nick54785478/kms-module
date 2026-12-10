package com.kms.module.infrastructure.adapter;

import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import com.kms.module.application.port.out.audit.AuditRecorderPort;
import com.kms.module.infrastructure.audit.Slf4jAuditSink;
import java.util.Objects;

/**
 * 基於 SLF4J 之應用層稽核記錄適配器（Outbound Adapter）。
 *
 * <p>實作 {@link AuditRecorderPort}，將脫敏後的白名單稽核事件轉交 {@link Slf4jAuditSink} 輸出。
 */
public class Slf4jAuditRecorderAdapter implements AuditRecorderPort {

    private final Slf4jAuditSink auditSink;

    /**
     * 建立 SLF4J 稽核適配器。
     *
     * @param auditSink SLF4J 稽核輸出器
     */
    public Slf4jAuditRecorderAdapter(Slf4jAuditSink auditSink) {
        this.auditSink = Objects.requireNonNull(auditSink, "auditSink must not be null");
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void record(AuditEventRecord event) {
        Objects.requireNonNull(event, "event must not be null");
        auditSink.write(event);
    }
}
