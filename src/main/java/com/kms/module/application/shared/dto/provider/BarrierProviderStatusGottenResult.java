package com.kms.module.application.shared.dto.provider;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;

/**
 * Outbound Port ({@code BarrierProviderPort}) 回傳之底層保險箱狀態載體（純資料載體，無框架相依）。
 *
 * @param status      底層保險箱狀態
 * @param progress    目前解封進度
 * @param threshold   解封門檻數
 * @param totalShares 分片總數
 */
public record BarrierProviderStatusGottenResult(
        BarrierStatus status,
        int progress,
        int threshold,
        int totalShares
) {
}
