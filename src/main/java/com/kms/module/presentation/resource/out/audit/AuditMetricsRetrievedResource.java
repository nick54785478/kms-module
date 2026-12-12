package com.kms.module.presentation.resource.out.audit;

import java.util.Map;

/**
 * KMS 稽核與本地快取觀測指標回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param totalOperations 總操作次數
 * @param successCount    成功次數
 * @param failureCount    失敗次數
 * @param cacheHitCount   本地快取命中次數
 * @param cacheMissCount  未命中本地快取次數
 * @param cacheHitRatio   本地快取命中率（{@code 0.0 ~ 1.0}）
 * @param operationCounts 各操作名稱累計次數
 * @param errorCodeCounts 各標準錯誤碼累計次數
 */
public record AuditMetricsRetrievedResource(
        long totalOperations,
        long successCount,
        long failureCount,
        long cacheHitCount,
        long cacheMissCount,
        double cacheHitRatio,
        Map<String, Long> operationCounts,
        Map<String, Long> errorCodeCounts
) {
}
