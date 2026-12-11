package com.kms.module.presentation.resource.out;

/**
 * 金鑰保險箱解封操作回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param status      本次提交後之保險箱狀態名稱
 * @param progress    累計已通過驗證之分片數
 * @param threshold   解封門檻分片數
 * @param totalShares 分片總數
 */
public record BarrierUnsealedResource(
        String status,
        int progress,
        int threshold,
        int totalShares
) {
}
