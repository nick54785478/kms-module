package com.kms.module.infrastructure.audit;

import com.kms.module.application.shared.dto.audit.AuditEventRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 基於 SLF4J 之預設結構化稽核事件輸出器。
 *
 * <p>僅輸出 {@link AuditEventRecord} 中的白名單中繼資料欄位，絕不輸出任何機密資訊。
 */
public class Slf4jAuditSink {

    private static final Logger AUDIT_LOGGER = LoggerFactory.getLogger("KMS_AUDIT");

    /**
     * 將脫敏後的稽核事件寫入獨立的 {@code KMS_AUDIT} 日誌通道。
     *
     * @param event 稽核事件資料載體
     */
    public void write(AuditEventRecord event) {
        AUDIT_LOGGER.info(
                "eventId={} category={} operation={} provider={} keyRef={} keyVersion={} cacheHit={} outcome={} errorCode={} durationMs={} timestampMs={}",
                event.eventId(),
                event.category(),
                event.operation(),
                event.providerId(),
                event.keyRef(),
                event.keyVersion(),
                event.cacheHit(),
                event.outcome(),
                event.errorCode(),
                event.durationMs(),
                event.timestampMs()
        );
    }
}
