package com.kms.module.application.shared.dto.audit;

import com.kms.module.application.shared.exception.KmsErrorCode;
import java.util.Objects;

/**
 * KMS 稽核事件純資料載體 DTO（嚴格白名單欄位，絕不包含任何明文、密文或解封分片）。
 *
 * @param eventId     事件唯一識別碼（UUID）
 * @param category    稽核雙軌分類（管理活動或資料存取）
 * @param operation   操作名稱（例如 {@code barrier.initialize}、{@code barrier.seal}）
 * @param keyRef      邏輯金鑰路徑（可為 {@code null}，例如保險箱層級操作）
 * @param keyVersion  金鑰版本號（可為 {@code null}）
 * @param providerId  底層後端引擎識別（例如 {@code openbao}、{@code in-memory}）
 * @param cacheHit    是否命中本地快取（未實際打到遠端 KMS）
 * @param outcome     執行結果（成功或失敗）
 * @param errorCode   失敗時的標準錯誤碼（成功時為 {@code null}）
 * @param durationMs  操作耗時（毫秒）
 * @param timestampMs 事件發生時間（UTC Epoch 毫秒）
 */
public record AuditEventRecord(
        String eventId,
        AuditCategory category,
        String operation,
        String keyRef,
        Integer keyVersion,
        String providerId,
        boolean cacheHit,
        AuditOutcome outcome,
        KmsErrorCode errorCode,
        long durationMs,
        long timestampMs
) {

    /**
     * 建構期檢核必要欄位不可為空。
     */
    public AuditEventRecord {
        Objects.requireNonNull(eventId, "eventId must not be null");
        Objects.requireNonNull(category, "category must not be null");
        Objects.requireNonNull(operation, "operation must not be null");
        Objects.requireNonNull(outcome, "outcome must not be null");
    }
}
