package com.kms.module.presentation.resource.out;

/**
 * 查詢金鑰保險箱狀態回應載體（Presentation Response Resource，純資料載體）。
 *
 * @param status      目前保險箱狀態名稱
 * @param initialized 是否已完成初始化
 * @param sealed      是否處於封存鎖定狀態
 * @param progress    目前解封分片進度
 * @param threshold   解封門檻分片數
 * @param totalShares 分片總數
 */
public record BarrierRetrievedResource(
        String status,
        boolean initialized,
        boolean sealed,
        int progress,
        int threshold,
        int totalShares
) {
}
