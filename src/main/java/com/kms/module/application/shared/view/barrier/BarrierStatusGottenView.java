package com.kms.module.application.shared.view.barrier;

import com.kms.module.application.shared.dto.barrier.BarrierStatus;

/**
 * 查詢金鑰保險箱狀態之唯讀投影視圖（CQRS Read Projection View，純資料載體）。
 *
 * @param status      目前保險箱狀態（{@code UNINITIALIZED} / {@code SEALED} / {@code UNSEALED}）
 * @param initialized 保險箱是否已完成初始化
 * @param sealed      保險箱是否處於封存鎖定狀態
 * @param progress    目前解封分片收集進度
 * @param threshold   解封門檻數
 * @param totalShares 解封分片總數
 */
public record BarrierStatusGottenView(
        BarrierStatus status,
        boolean initialized,
        boolean sealed,
        int progress,
        int threshold,
        int totalShares
) {
}
