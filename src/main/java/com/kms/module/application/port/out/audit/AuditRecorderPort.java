package com.kms.module.application.port.out.audit;

import com.kms.module.application.shared.dto.audit.AuditEventRecord;

/**
 * 應用層稽核事件記錄器之 Outbound Port（遵循 {@code N + Ver + Port} 命名規範）。
 *
 * <p>
 * 將脫敏後的白名單操作事件輸出至外部稽核系統（如 JSONL Hash Chain 檔、Kafka 或 SIEM）。
 */
public interface AuditRecorderPort {

    /**
     * 記錄單筆脫敏後之 KMS 操作稽核事件。
     *
     * @param event 稽核事件資料載體（不含任何明文或密鑰）
     */
    void record(AuditEventRecord event);
}
