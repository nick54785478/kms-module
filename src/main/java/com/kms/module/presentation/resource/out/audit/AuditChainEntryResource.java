package com.kms.module.presentation.resource.out.audit;

/**
 * 單筆脫敏稽核事件雜湊鏈回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param sequenceNumber 雜湊鏈單調遞增序號
 * @param eventId        事件 UUID
 * @param category       雙軌分類（{@code ADMIN_ACTIVITY} 或 {@code DATA_ACCESS}）
 * @param operation      操作名稱
 * @param keyRef         邏輯金鑰路徑
 * @param keyVersion     金鑰版本號
 * @param providerId     後端引擎識別
 * @param cacheHit       是否命中本地快取（未打到遠端 OpenBao）
 * @param outcome        結果（{@code SUCCESS} 或 {@code FAILURE}）
 * @param errorCode      失敗時標準錯誤碼
 * @param durationMs     操作耗時毫秒
 * @param timestampMs    事件 UTC Epoch 毫秒
 * @param prevHash       前一筆紀錄之 SHA-256 雜湊
 * @param entryHash      本筆紀錄之 SHA-256 雜湊
 */
public record AuditChainEntryResource(
        long sequenceNumber,
        String eventId,
        String category,
        String operation,
        String keyRef,
        Integer keyVersion,
        String providerId,
        boolean cacheHit,
        String outcome,
        String errorCode,
        long durationMs,
        long timestampMs,
        String prevHash,
        String entryHash
) {
}
