package com.kms.module.application.shared.dto.barrier;

/**
 * 保險箱解封操作結果 DTO（純資料載體）。
 *
 * @param status      本次操作後之保險箱狀態（若已達門檻則為 {@link BarrierStatus#UNSEALED}，否則維持 {@link BarrierStatus#SEALED}）
 * @param progress    目前累計已驗證通過之分片數（解封完成後歸零）
 * @param threshold   解封門檻分片數
 * @param totalShares 分片總數
 */
public record BarrierUnsealedResult(
        BarrierStatus status,
        int progress,
        int threshold,
        int totalShares
) {
}
