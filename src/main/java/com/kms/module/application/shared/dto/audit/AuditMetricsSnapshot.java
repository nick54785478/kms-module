package com.kms.module.application.shared.dto.audit;

import java.util.Map;
import java.util.Objects;

/**
 * KMS 操作稽核與快取觀測指標快照純資料載體 DTO。
 *
 * @param totalOperations 總操作次數
 * @param successCount    成功次數
 * @param failureCount    失敗次數
 * @param cacheHitCount   命中本地 DEK／公鑰快取次數
 * @param cacheMissCount  未命中本地快取（實際呼叫底層引擎）次數
 * @param cacheHitRatio   本地快取命中率（{@code 0.0 ~ 1.0}）
 * @param operationCounts 各操作名稱（例如 {@code envelope.seal}）累計次數
 * @param errorCodeCounts 各標準錯誤碼累計次數
 */
public record AuditMetricsSnapshot(
        long totalOperations,
        long successCount,
        long failureCount,
        long cacheHitCount,
        long cacheMissCount,
        double cacheHitRatio,
        Map<String, Long> operationCounts,
        Map<String, Long> errorCodeCounts
) {

    /**
     * 建構期防禦性複製統計 Map。
     */
    public AuditMetricsSnapshot {
        operationCounts = Map.copyOf(Objects.requireNonNull(operationCounts, "operationCounts must not be null"));
        errorCodeCounts = Map.copyOf(Objects.requireNonNull(errorCodeCounts, "errorCodeCounts must not be null"));
    }
}
